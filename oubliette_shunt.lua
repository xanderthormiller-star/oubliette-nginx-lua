--[[
  Oubliette Architecture — OpenResty / NGINX Lua Edge Shunt (Layer 0 -> Layer 1)
  Copyright (c) 2026 SiSu

  Permission is hereby granted, free of charge, to any person obtaining a copy
  of this software and associated documentation files (the "Software"), to deal
  in the Software without restriction, including without limitation the rights
  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  copies of the Software, and to permit persons to whom the Software is
  furnished to do so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in all
  copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
  SOFTWARE.
--]]

local _M = {}

local ok_bit, bit = pcall(require, "bit")
local ok_sha256, resty_sha256 = pcall(require, "resty.sha256")
if not (ok_sha256 and type(resty_sha256) == "table" and type(resty_sha256.new) == "function") then
  ok_sha256 = false
  resty_sha256 = nil
end

local DEFAULT_SANDBOX_URL = "https://sandbox.getoubliette.com"
local DEFAULT_SANDBOX_HOST = "sandbox.getoubliette.com"
local PRODUCTION_LAYER = "Layer-0-Production"
local MIN_FOLD_WIDTH = 64

local DEFAULT_PASS_THROUGH_PATHS = "/health,/ready,/.well-known,/auth/refresh,/login"
local DEFAULT_LURE_PATHS = "/api/v1/export/records,/api/v1/internal/keys,/api/v1/admin/ledger"
local ALWAYS_LURE_PATHS = {
  "/api/v1/keys/fragment",
  "/dashboard",
  "/telemetry",
}
local DEFAULT_CURSOR_SECRET = "northstar-edge-cursor-v1"

local MOD32 = 4294967296
local B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

local POW2 = {}
do
  local p = 1
  for i = 0, 32 do
    POW2[i] = p
    p = p * 2
  end
end

local decoy_sequence = 0
local request_id_sequence = 0
local STICKY_CURSOR_VERSION = "v2"
local STICKY_MAC_LEN = 16

local B64URL_DECODE_MAP = {}
do
  for i = 1, #B64URL_ALPHABET do
    B64URL_DECODE_MAP[string.byte(B64URL_ALPHABET, i)] = i - 1
  end
end

local ROBOTS_TXT_BODY = table.concat({
  "User-agent: *",
  "Disallow: /api/v1/export/records",
  "Disallow: /api/v1/internal/keys",
  "Disallow: /api/v1/admin/ledger",
}, "\n")

local LURE_HTML_BODY = table.concat({
  "<!DOCTYPE html>",
  '<html lang="en-GB">',
  "<head>",
  '  <meta charset="utf-8">',
  '  <meta name="viewport" content="width=device-width, initial-scale=1">',
  "  <title>Northstar Data Exchange — Partner Records Directory</title>",
  "</head>",
  "<body>",
  "  <main>",
  "    <h1>Northstar Data Exchange — Partner Records Directory</h1>",
  "    <p>Authorised integration endpoints for partner catalogue synchronisation and scheduled ledger extracts.</p>",
  "    <ul>",
  '      <li><a href="/api/v1/records">Partner Records Feed (/api/v1/records)</a></li>',
  '      <li><a href="/api/v1/export/records">Bulk Records Export (/api/v1/export/records)</a></li>',
  "    </ul>",
  "    <p>Use your partner credentials when retrieving programme datasets or archive manifests.</p>",
  "  </main>",
  "</body>",
  "</html>",
}, "\n")

_M.DEFAULT_SANDBOX_URL = DEFAULT_SANDBOX_URL
_M.DEFAULT_SANDBOX_HOST = DEFAULT_SANDBOX_HOST
_M.DEFAULT_PASS_THROUGH_PATHS = DEFAULT_PASS_THROUGH_PATHS
_M.DEFAULT_LURE_PATHS = DEFAULT_LURE_PATHS
_M.ROBOTS_TXT_BODY = ROBOTS_TXT_BODY
_M.LURE_HTML_BODY = LURE_HTML_BODY

local function trim(s)
  if type(s) ~= "string" then
    return ""
  end
  return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function pure_bxor(x, y)
  local res = 0
  local bitval = 1
  for _ = 1, 16 do
    local rx = x % 2
    local ry = y % 2
    res = res + ((rx + ry) % 2) * bitval
    x = (x - rx) / 2
    y = (y - ry) / 2
    bitval = bitval * 2
  end
  return res
end

local function pure_bor(x, y)
  local res = 0
  local bitval = 1
  for _ = 1, 16 do
    local rx = x % 2
    local ry = y % 2
    res = res + (rx + ry - rx * ry) * bitval
    x = (x - rx) / 2
    y = (y - ry) / 2
    bitval = bitval * 2
  end
  return res
end

local bxor = (ok_bit and bit and bit.bxor) and bit.bxor or pure_bxor
local bor = (ok_bit and bit and bit.bor) and bit.bor or pure_bor

local function u32(n)
  local v = math.floor(n) % MOD32
  if v < 0 then
    v = v + MOD32
  end
  return v
end

local function pure_bxor32(x, y)
  x = u32(x)
  y = u32(y)
  local res = 0
  local bitval = 1
  for _ = 1, 32 do
    local rx = x % 2
    local ry = y % 2
    if rx ~= ry then
      res = res + bitval
    end
    x = (x - rx) / 2
    y = (y - ry) / 2
    bitval = bitval * 2
  end
  return res
end

local function bxor32(x, y)
  if ok_bit and bit and bit.bxor then
    return u32(bit.bxor(x, y))
  end
  return pure_bxor32(x, y)
end

local function rotl32(x, n)
  x = u32(x)
  if ok_bit and bit and bit.rol then
    return u32(bit.rol(x, n))
  end
  local shift = n % 32
  if shift == 0 then
    return x
  end
  local low_bits = x % POW2[32 - shift]
  local high_bits = math.floor(x / POW2[32 - shift])
  return (low_bits * POW2[shift]) + high_bits
end

--- Constant-time string equality check using bit.bxor (or pure-Lua fallback).
--- Pads/iterates across a minimum fixed buffer width without early return.
function _M.constant_time_equals(a, b)
  if type(a) ~= "string" or type(b) ~= "string" then
    return false
  end

  local la = #a
  local lb = #b
  if la == 0 or lb == 0 then
    return false
  end

  local bound = math.max(MIN_FOLD_WIDTH, la, lb)
  local diff = bxor(la, lb)

  for i = 1, bound do
    local ba = (i <= la) and string.byte(a, i) or 0
    local bb = (i <= lb) and string.byte(b, i) or 0
    diff = bor(diff, bxor(ba, bb))
  end

  return diff == 0
end

local function escape_json_string(s)
  local value = tostring(s or "")
  value = value:gsub("\\", "\\\\")
  value = value:gsub('"', '\\"')
  value = value:gsub("\n", "\\n")
  value = value:gsub("\r", "\\r")
  value = value:gsub("\t", "\\t")
  value = value:gsub("[%z\1-\31]", function(c)
    return string.format("\\u%04x", string.byte(c))
  end)
  return value
end

local function escape_html(s)
  local value = tostring(s or "")
  value = value:gsub("&", "&amp;")
  value = value:gsub("<", "&lt;")
  value = value:gsub(">", "&gt;")
  value = value:gsub('"', "&quot;")
  value = value:gsub("'", "&#39;")
  return value
end

local function resolve_setting(var_name, env_name, default_value)
  if ngx and ngx.var then
    local val = ngx.var[var_name]
    if type(val) == "boolean" then
      return val and "true" or "false"
    end
    if type(val) == "string" and trim(val) ~= "" then
      return val
    end
  end

  local env_val = os.getenv(env_name)
  if type(env_val) == "string" and trim(env_val) ~= "" then
    return env_val
  end

  return default_value
end

local function resolve_tenant_key()
  if ngx and ngx.var then
    if type(ngx.var.sisu_tenant_key) == "string" and trim(ngx.var.sisu_tenant_key) ~= "" then
      return trim(ngx.var.sisu_tenant_key)
    end
    if type(ngx.var.oubliette_tenant_key) == "string" and trim(ngx.var.oubliette_tenant_key) ~= "" then
      return trim(ngx.var.oubliette_tenant_key)
    end
  end

  local env_sisu = os.getenv("SISU_TENANT_KEY")
  if type(env_sisu) == "string" and trim(env_sisu) ~= "" then
    return trim(env_sisu)
  end

  local env_oubliette = os.getenv("OUBLIETTE_TENANT_KEY")
  if type(env_oubliette) == "string" and trim(env_oubliette) ~= "" then
    return trim(env_oubliette)
  end

  local env_legacy = os.getenv("TENANT_KEY")
  if type(env_legacy) == "string" and trim(env_legacy) ~= "" then
    return trim(env_legacy)
  end

  if ngx and ngx.var and type(ngx.var.http_x_sisu_tenant_key) == "string" and trim(ngx.var.http_x_sisu_tenant_key) ~= "" then
    return trim(ngx.var.http_x_sisu_tenant_key)
  end

  return ""
end

local function resolve_cursor_secret()
  local configured = resolve_setting("oubliette_cursor_secret", "OUBLIETTE_CURSOR_SECRET", "")
  if trim(configured) ~= "" then
    return trim(configured)
  end

  local tenant_key = resolve_tenant_key()
  if tenant_key ~= "" then
    return tenant_key
  end

  return DEFAULT_CURSOR_SECRET
end

local function normalize_request_path()
  local raw = nil
  if ngx and ngx.var then
    if type(ngx.var.uri) == "string" and ngx.var.uri ~= "" then
      raw = ngx.var.uri
    elseif type(ngx.var.request_uri) == "string" and ngx.var.request_uri ~= "" then
      raw = ngx.var.request_uri
    end
  end
  local path = (raw or "/"):match("^([^?]+)") or "/"
  if path == "" then
    return "/"
  end
  return path
end

local function normalize_path_entry(raw)
  local entry = trim(raw)
  if entry == "" then
    return ""
  end
  if entry:sub(1, 1) ~= "/" then
    entry = "/" .. entry
  end
  while #entry > 1 and entry:sub(-1) == "/" do
    entry = entry:sub(1, -2)
  end
  return entry
end

local function parse_path_list(csv)
  local list = {}
  local seen = {}
  if type(csv) ~= "string" or csv == "" then
    return list
  end
  for raw in string.gmatch(csv, "[^,]+") do
    local entry = normalize_path_entry(raw)
    if entry ~= "" and not seen[entry] then
      seen[entry] = true
      list[#list + 1] = entry
    end
  end
  return list
end

local function path_matches_entry(path, entry)
  if type(path) ~= "string" or type(entry) ~= "string" or entry == "" then
    return false
  end
  if entry == "/" then
    return path:sub(1, 1) == "/"
  end
  return path == entry or path:sub(1, #entry + 1) == entry .. "/"
end

local function path_matches_list(path, entries)
  for i = 1, #entries do
    if path_matches_entry(path, entries[i]) then
      return true
    end
  end
  return false
end

local function is_lure_path(path, lure_paths)
  if path_matches_list(path, ALWAYS_LURE_PATHS) then
    return true
  end
  return path_matches_list(path, lure_paths)
end

local function pure_base64url_encode(data)
  local out = {}
  local len = #data
  local idx = 1
  local i = 1
  while i <= len do
    local b1 = string.byte(data, i)
    local b2 = (i + 1 <= len) and string.byte(data, i + 1) or nil
    local b3 = (i + 2 <= len) and string.byte(data, i + 2) or nil

    local c1 = math.floor(b1 / 4)
    local c2 = (b1 % 4) * 16 + math.floor((b2 or 0) / 16)
    out[idx] = B64URL_ALPHABET:sub(c1 + 1, c1 + 1)
    out[idx + 1] = B64URL_ALPHABET:sub(c2 + 1, c2 + 1)
    idx = idx + 2

    if b2 ~= nil then
      local c3 = (b2 % 16) * 4 + math.floor((b3 or 0) / 64)
      out[idx] = B64URL_ALPHABET:sub(c3 + 1, c3 + 1)
      idx = idx + 1
    end
    if b3 ~= nil then
      local c4 = b3 % 64
      out[idx] = B64URL_ALPHABET:sub(c4 + 1, c4 + 1)
      idx = idx + 1
    end

    i = i + 3
  end
  return table.concat(out)
end

local function base64url_encode(raw_bytes)
  if ngx and type(ngx.encode_base64) == "function" then
    local ok, encoded = pcall(ngx.encode_base64, raw_bytes)
    if ok and type(encoded) == "string" and #encoded > 0 then
      return (encoded:gsub("%+", "-"):gsub("/", "_"):gsub("=", ""))
    end
  end
  return pure_base64url_encode(raw_bytes)
end

local function pure_base64url_decode(str)
  if type(str) ~= "string" or #str == 0 then
    return nil
  end
  local clean = str:gsub("=+$", "")
  local len = #clean
  if len == 0 or (len % 4) == 1 then
    return nil
  end

  local out = {}
  local out_idx = 1
  local i = 1
  while i <= len do
    local v1 = B64URL_DECODE_MAP[string.byte(clean, i)]
    local v2 = B64URL_DECODE_MAP[string.byte(clean, i + 1)]
    if v1 == nil or v2 == nil then
      return nil
    end

    local has_3 = (i + 2 <= len)
    local has_4 = (i + 3 <= len)
    local v3 = has_3 and B64URL_DECODE_MAP[string.byte(clean, i + 2)] or nil
    local v4 = has_4 and B64URL_DECODE_MAP[string.byte(clean, i + 3)] or nil

    if (has_3 and v3 == nil) or (has_4 and v4 == nil) then
      return nil
    end
    if not has_3 and (v2 % 16) ~= 0 then
      return nil
    end
    if has_3 and not has_4 and (v3 % 4) ~= 0 then
      return nil
    end

    local b1 = v1 * 4 + math.floor(v2 / 16)
    out[out_idx] = string.char(b1)
    out_idx = out_idx + 1

    if v3 ~= nil then
      local b2 = (v2 % 16) * 16 + math.floor(v3 / 4)
      out[out_idx] = string.char(b2)
      out_idx = out_idx + 1
    end

    if v4 ~= nil then
      local b3 = (v3 % 4) * 64 + v4
      out[out_idx] = string.char(b3)
      out_idx = out_idx + 1
    end

    i = i + 4
  end

  return table.concat(out)
end

local function base64url_decode(str)
  if type(str) ~= "string" or #str == 0 then
    return nil
  end
  if str:find("[^A-Za-z0-9_%-=]") then
    return nil
  end
  local clean = str:gsub("=+$", "")
  local len = #clean
  if len == 0 or (len % 4) == 1 then
    return nil
  end

  -- Reject non-canonical trailing padding bits before decoding
  local tail_mod = len % 4
  if tail_mod == 2 then
    local last_v = B64URL_DECODE_MAP[string.byte(clean, len)]
    if last_v == nil or (last_v % 16) ~= 0 then
      return nil
    end
  elseif tail_mod == 3 then
    local last_v = B64URL_DECODE_MAP[string.byte(clean, len)]
    if last_v == nil or (last_v % 4) ~= 0 then
      return nil
    end
  end

  if ngx and type(ngx.decode_base64) == "function" then
    local std = clean:gsub("-", "+"):gsub("_", "/")
    if tail_mod == 2 then
      std = std .. "=="
    elseif tail_mod == 3 then
      std = std .. "="
    end
    local ok, decoded = pcall(ngx.decode_base64, std)
    if ok and type(decoded) == "string" then
      return decoded
    end
  end

  return pure_base64url_decode(clean)
end

local function hmac_with_hash_fn(hash_fn, key, msg)
  local block_size = 64
  if #key > block_size then
    key = hash_fn(key)
  end
  if #key < block_size then
    key = key .. string.rep("\0", block_size - #key)
  end

  local o_pad = {}
  local i_pad = {}
  for i = 1, block_size do
    local kb = string.byte(key, i)
    o_pad[i] = string.char(bxor(kb, 0x5c))
    i_pad[i] = string.char(bxor(kb, 0x36))
  end

  local inner_digest = hash_fn(table.concat(i_pad) .. msg)
  return hash_fn(table.concat(o_pad) .. inner_digest)
end

local function pure_keyed_mix_round(state)
  local mults = { 0x9e37, 0x85eb, 0xc2b2, 0x27d4, 0x1657, 0x7f4a }
  local rots = { 7, 11, 13, 17, 19, 5 }
  for k = 1, 6 do
    local next_k = (k % 6) + 1
    local prev_k = ((k + 4) % 6) + 1
    local mixed = bxor32(state[k], rotl32(state[next_k], rots[k]))
    mixed = u32(mixed + state[prev_k] + k * 0x1f3d)
    state[k] = u32(mixed * mults[k])
  end
end

local function pure_keyed_absorb(state, data, domain_tag)
  local len = #data
  state[1] = bxor32(state[1], u32(domain_tag * 0x0101 + len))
  for i = 1, len do
    local b = string.byte(data, i)
    local lane = ((i - 1) % 6) + 1
    local peer = (lane % 6) + 1
    local v = bxor32(state[lane], u32(b * 257 + i * 131 + domain_tag))
    v = rotl32(v, ((i * 5) % 19) + 1)
    state[lane] = u32((v + state[peer]) * 0x9e37)
    if i % 6 == 0 then
      pure_keyed_mix_round(state)
    end
  end
  for _ = 1, 4 do
    pure_keyed_mix_round(state)
  end
end

local function serialize_lanes(state)
  local out = {}
  for k = 1, 6 do
    local v = u32(state[k])
    out[k] = string.char(
      math.floor(v / 16777216) % 256,
      math.floor(v / 65536) % 256,
      math.floor(v / 256) % 256,
      v % 256
    )
  end
  return table.concat(out)
end

local function pure_keyed_digest(key, msg)
  local inner_state = {
    0x6a09e667,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
    0x510e527f,
    0x9b05688c,
  }
  pure_keyed_absorb(inner_state, key, 0x36)
  pure_keyed_absorb(inner_state, msg, 0x3c)
  local inner_bytes = serialize_lanes(inner_state)

  local outer_state = {
    0x1f83d9ab,
    0x5be0cd19,
    0x6a09e667,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
  }
  pure_keyed_absorb(outer_state, key, 0x5c)
  pure_keyed_absorb(outer_state, inner_bytes, 0x5a)
  return serialize_lanes(outer_state)
end

local function compute_keyed_digest(secret, message)
  local key = tostring(secret or DEFAULT_CURSOR_SECRET)
  local msg = tostring(message or "")

  if ngx and type(ngx.hmac_sha1) == "function" then
    local ok, mac = pcall(ngx.hmac_sha1, key, msg)
    if ok and type(mac) == "string" and #mac > 0 then
      return mac
    end
  end

  if ok_sha256 and resty_sha256 then
    local ok, mac = pcall(function()
      return hmac_with_hash_fn(function(input)
        local h = resty_sha256:new()
        h:update(input)
        return h:final()
      end, key, msg)
    end)
    if ok and type(mac) == "string" and #mac > 0 then
      return mac
    end
  end

  if ngx and type(ngx.sha1_bin) == "function" then
    local ok, mac = pcall(function()
      return hmac_with_hash_fn(ngx.sha1_bin, key, msg)
    end)
    if ok and type(mac) == "string" and #mac > 0 then
      return mac
    end
  end

  return pure_keyed_digest(key, msg)
end

local function bytes_to_hex(raw)
  local out = {}
  for i = 1, #raw do
    out[i] = string.format("%02x", string.byte(raw, i))
  end
  return table.concat(out)
end

local function now_ms()
  if ngx and type(ngx.now) == "function" then
    local ok, ts = pcall(ngx.now)
    if ok and type(ts) == "number" and ts == ts and ts > 0 and ts < 1e12 then
      return math.floor(ts * 1000 + 0.5)
    end
  end
  return os.time() * 1000
end

local function now_seconds()
  return math.floor(now_ms() / 1000)
end

local function format_iso_utc_ms(ts_ms)
  local total = math.floor(tonumber(ts_ms) or now_ms())
  if total < 0 then
    total = 0
  end
  local sec = math.floor(total / 1000)
  local ms = total % 1000
  return string.format("%s.%03dZ", os.date("!%Y-%m-%dT%H:%M:%S", sec), ms)
end

--- Generate an opaque URL-safe base64url keyed HMAC/digest cursor token.
function _M.generate_opaque_cursor(seed, path, step, secret)
  local s_seed = tostring(seed or "session")
  local s_path = tostring(path or "/")
  local s_step = tostring(step or 1)
  local key = (type(secret) == "string" and trim(secret) ~= "") and trim(secret) or resolve_cursor_secret()
  local message = table.concat({ "c1", s_seed, s_path, s_step }, "|")
  local digest = compute_keyed_digest(key, message)
  return base64url_encode(digest)
end

local function xor_with_mac_mask(key, mac, data)
  local len = #data
  if len == 0 then
    return ""
  end
  local mask_parts = {}
  local mask_len = 0
  local block = 0
  while mask_len < len do
    block = block + 1
    local chunk = compute_keyed_digest(key, "cursor-mask|" .. mac .. "|" .. tostring(block))
    mask_parts[block] = chunk
    mask_len = mask_len + #chunk
  end
  local mask = table.concat(mask_parts)
  local out = {}
  for i = 1, len do
    out[i] = string.char(bxor(string.byte(data, i), string.byte(mask, i)))
  end
  return table.concat(out)
end

--- Encode an HMAC-signed sticky pagination cursor token carrying session_id,
--- schema_idx (0..2), region, monotonic page, and jittered UTC ts_ms.
function _M.encode_sticky_cursor(state, secret)
  local s = type(state) == "table" and state or {}
  local session_id = tostring(s.session_id or "s000000000000"):gsub("[^A-Za-z0-9_%-]", "")
  if session_id == "" then
    session_id = "s000000000000"
  end

  local schema_idx = math.floor(tonumber(s.schema_idx) or 0) % 3
  if schema_idx < 0 then
    schema_idx = (schema_idx + 3) % 3
  end

  local region = tostring(s.region or "iad-01"):gsub("[^A-Za-z0-9_%-]", "")
  if region == "" then
    region = "iad-01"
  end

  local page = math.floor(tonumber(s.page) or 1)
  if page < 1 then
    page = 1
  end

  local ts_ms = math.floor(tonumber(s.ts_ms) or now_ms())
  if ts_ms < 1 then
    ts_ms = 1
  end

  local key = (type(secret) == "string" and trim(secret) ~= "") and trim(secret) or resolve_cursor_secret()
  local payload = table.concat({
    STICKY_CURSOR_VERSION,
    session_id,
    tostring(schema_idx),
    region,
    string.format("%.0f", page),
    string.format("%.0f", ts_ms),
  }, "|")

  local mac = compute_keyed_digest(key, "sticky-cursor-v2|" .. payload):sub(1, STICKY_MAC_LEN)
  local opaque_payload = xor_with_mac_mask(key, mac, payload)
  return base64url_encode(opaque_payload .. mac)
end

--- Decode and verify an HMAC-signed sticky cursor token in constant time.
--- Returns { session_id, schema_idx, region, page, ts_ms } or nil if invalid/tampered.
function _M.decode_sticky_cursor(token, secret)
  if type(token) ~= "string" or #token < 20 then
    return nil
  end
  local raw = base64url_decode(token)
  if type(raw) ~= "string" or #raw <= STICKY_MAC_LEN then
    return nil
  end

  local opaque_payload = raw:sub(1, #raw - STICKY_MAC_LEN)
  local provided_mac = raw:sub(#raw - STICKY_MAC_LEN + 1)
  local key = (type(secret) == "string" and trim(secret) ~= "") and trim(secret) or resolve_cursor_secret()
  local payload = xor_with_mac_mask(key, provided_mac, opaque_payload)
  local expected_mac = compute_keyed_digest(key, "sticky-cursor-v2|" .. payload):sub(1, STICKY_MAC_LEN)

  if not _M.constant_time_equals(provided_mac, expected_mac) then
    return nil
  end

  local version, session_id, schema_str, region, page_str, ts_str =
    payload:match("^([^|]+)|([^|]+)|([0-2])|([^|]+)|([0-9]+)|([0-9]+)$")
  if version ~= STICKY_CURSOR_VERSION then
    return nil
  end

  local schema_idx = tonumber(schema_str)
  local page = tonumber(page_str)
  local ts_ms = tonumber(ts_str)
  if not schema_idx or schema_idx < 0 or schema_idx > 2 then
    return nil
  end
  if not page or page < 1 then
    return nil
  end
  if not ts_ms or ts_ms <= 0 then
    return nil
  end

  return {
    session_id = session_id,
    schema_idx = schema_idx,
    region = region,
    page = page,
    ts_ms = ts_ms,
  }
end

--- Build a realistic continuation URL using ?cursor=<base64url-hmac>.
function _M.build_continuation_url(request_path, cursor, next_id)
  local raw = tostring(request_path or "/")
  local clean = raw:match("^([^?]+)") or "/"
  while #clean > 1 and clean:sub(-1) == "/" do
    clean = clean:sub(1, -2)
  end

  local token = tostring(cursor or "")
  if clean == "" or clean == "/" then
    return "/api/v1/records?cursor=" .. token
  end

  if clean == "/api/v1/keys/fragment" or clean:sub(1, 22) == "/api/v1/keys/fragment/" then
    local frag_id = (type(next_id) == "string" and next_id ~= "") and next_id or nil
    if not frag_id then
      local derived = token:gsub("[^A-Za-z0-9]", ""):lower():sub(1, 12)
      frag_id = (#derived > 0) and derived or "a1b2c3d4e5f6"
    end
    return "/api/v1/keys/fragment/" .. frag_id .. "?cursor=" .. token
  end

  return clean .. "?cursor=" .. token
end

local REGIONS = { "eu-west-2", "us-east-1", "us-central-1", "edge-global-01", "eu-central-1", "ap-southeast-1", "iad-01" }
local STREAMS = { "partner-ledger", "catalogue-sync", "settlement-feed", "account-events" }
local CATEGORIES = { "settlement", "invoicing", "reconciliation", "directory" }
local DEFAULT_RATE_LIMIT = 120

local function extract_effective_host()
  if ngx and ngx.var then
    local xfh = ngx.var.http_x_forwarded_host
    if type(xfh) == "string" and trim(xfh) ~= "" then
      local first = trim(xfh:match("^([^,]+)") or xfh)
      if first ~= "" then
        return first
      end
    end
    local http_host = ngx.var.http_host
    if type(http_host) == "string" and trim(http_host) ~= "" then
      return trim(http_host)
    end
    local host = ngx.var.host
    if type(host) == "string" and trim(host) ~= "" then
      return trim(host)
    end
  end
  return ""
end

--- Deterministically align default region metadata with the incoming Host/edge endpoint.
function _M.resolve_host_region(raw_host)
  local host_str = (type(raw_host) == "string" and trim(raw_host) ~= "") and raw_host or extract_effective_host()
  local normalized = string.lower(trim((host_str or ""):match("^([^,]+)") or host_str or ""))
  if normalized == "" then
    return "eu-west-2"
  end
  local hostname = trim(normalized:match("^([^:]+)") or normalized)
  if hostname:sub(-6) == ".co.uk" or hostname:sub(-3) == ".uk" then
    return "eu-west-2"
  end
  if hostname:sub(-3) == ".eu" or hostname:sub(-3) == ".de" or hostname:sub(-3) == ".fr" then
    return "eu-central-1"
  end
  if normalized:find("cf%-edge", 1) or normalized:find(":8787", 1, true) or normalized:find("cloudflare", 1, true) then
    return "edge-global-01"
  end
  if normalized:find("nginx%-edge", 1) or normalized:find(":8081", 1, true) or normalized:find("openresty", 1, true) then
    return "eu-west-2"
  end
  if normalized:find("traefik%-edge", 1) or normalized:find(":8082", 1, true) or normalized:find("traefik", 1, true) then
    return "us-east-1"
  end
  if normalized:find("py%-edge", 1) or normalized:find(":8083", 1, true) or normalized:find("python", 1, true) then
    return "us-central-1"
  end
  local acc = 0
  for i = 1, #normalized do
    acc = (acc * 31 + string.byte(normalized, i)) % 2147483647
  end
  local fallback = { "eu-west-2", "us-east-1", "us-central-1", "eu-central-1", "ap-southeast-1" }
  return fallback[(acc % #fallback) + 1]
end

local function extract_path_slug(clean_path)
  local path = tostring(clean_path or "/"):match("^([^?]+)") or "/"
  while #path > 1 and path:sub(-1) == "/" do
    path = path:sub(1, -2)
  end
  if path == "" or path == "/" then
    return "records"
  end
  local parts = {}
  for seg in string.gmatch(path, "[^/]+") do
    parts[#parts + 1] = seg
  end
  for i = #parts, 1, -1 do
    local cleaned = string.lower(parts[i]):gsub("[^a-z0-9%-]", "")
    if cleaned ~= "" and cleaned ~= "api" and not cleaned:match("^v%d+$") and not cleaned:match("^[0-9a-f%-]+$") then
      return cleaned:sub(1, 24)
    end
  end
  return "catalog"
end

local function extend_hex(secret, digest, salt, min_len)
  local hex = bytes_to_hex(digest)
  local round = 0
  while #hex < min_len do
    round = round + 1
    hex = hex .. bytes_to_hex(pure_keyed_digest(secret, hex .. "|" .. tostring(salt or "") .. "|" .. tostring(round)))
  end
  return hex
end

local function advance_sticky_state(incoming_cursor, clean_path, seed_hint, secret, opts)
  opts = type(opts) == "table" and opts or {}
  local key = (type(secret) == "string" and trim(secret) ~= "") and trim(secret) or resolve_cursor_secret()

  decoy_sequence = (decoy_sequence + 1) % 1000000
  local base_now_ms = now_ms()
  local decoded = nil
  if type(incoming_cursor) == "string" and incoming_cursor ~= "" then
    decoded = _M.decode_sticky_cursor(incoming_cursor, key)
  end

  local pid = (ngx and ngx.worker and type(ngx.worker.pid) == "function" and ngx.worker.pid()) or 0
  local entropy_input = table.concat({
    tostring(seed_hint or ""),
    tostring(clean_path or "/"),
    tostring(incoming_cursor or ""),
    string.format("%.0f", base_now_ms),
    tostring(decoy_sequence),
    tostring(pid),
    tostring({}),
  }, "|")
  local entropy_digest = compute_keyed_digest(key, "jitter|" .. entropy_input)
  local j0 = string.byte(entropy_digest, 1) or 19
  local j1 = string.byte(entropy_digest, 2) or 73
  local j2 = string.byte(entropy_digest, 3) or 131
  local j3 = string.byte(entropy_digest, 4) or 47

  -- Varying non-zero jitter in [1117, 4891] ms so both ms and second advance non-identically
  local hop_jitter_ms = 1117 + ((j0 * 257 + j1 * 13 + decoy_sequence * 37) % 3775)

  if decoded then
    local ts_ms = base_now_ms + (hop_jitter_ms % 947) + 41
    if ts_ms <= decoded.ts_ms or (ts_ms - decoded.ts_ms) < 500 then
      ts_ms = decoded.ts_ms + hop_jitter_ms
    end
    return {
      session_id = decoded.session_id,
      schema_idx = decoded.schema_idx,
      region = decoded.region,
      page = decoded.page,
      ts_ms = ts_ms,
      prev_ts_ms = decoded.ts_ms,
      from_cursor = true,
    }
  end

  local init_seed
  if seed_hint ~= nil and tostring(seed_hint) ~= "" then
    init_seed = tostring(seed_hint)
  else
    local remote_addr = (ngx and ngx.var and ngx.var.remote_addr) or "edge"
    local req_hdr = (ngx and ngx.var and ngx.var.http_x_request_id) or ""
    init_seed = table.concat({
      resolve_tenant_key(),
      tostring(clean_path or "/"),
      remote_addr,
      req_hdr,
      string.format("%.0f", base_now_ms),
      tostring(decoy_sequence),
    }, ":")
  end

  local init_digest = compute_keyed_digest(key, "session|" .. init_seed .. "|" .. tostring(clean_path or "/"))
  local init_hex = extend_hex(key, init_digest, "sid", 24)
  local b0 = string.byte(init_digest, 1) or 0
  local b1 = string.byte(init_digest, 2) or 1

  local session_id = "s" .. init_hex:sub(1, 12)
  local schema_idx
  if opts.schema_idx ~= nil then
    schema_idx = math.floor(tonumber(opts.schema_idx) or 0) % 3
  elseif seed_hint ~= nil and tostring(seed_hint) ~= "" then
    schema_idx = b0 % 3
  else
    schema_idx = (b0 + decoy_sequence) % 3
  end

  local region = opts.default_region or _M.resolve_host_region()
  local init_jitter_ms = 137 + ((j2 * 19 + j3 * 7 + decoy_sequence * 29) % 851)
  local ts_ms = base_now_ms + init_jitter_ms

  return {
    session_id = session_id,
    schema_idx = schema_idx,
    region = region,
    page = 1,
    ts_ms = ts_ms,
    prev_ts_ms = nil,
    from_cursor = false,
  }
end

local function compute_page_item_count(secret, session_id, page, clean_path)
  local page_num = math.max(1, math.floor(tonumber(page) or 1))
  local digest = compute_keyed_digest(
    secret,
    table.concat({ "page-size", tostring(session_id or ""), tostring(page_num), tostring(clean_path or "/") }, "|")
  )
  local b0 = string.byte(digest, 1) or 0
  local b1 = string.byte(digest, 2) or 0
  local b2 = string.byte(digest, 3) or 0
  return 3 + ((b0 + b1 + b2) % 3)
end

local function compute_page_start_offset(secret, session_id, page, clean_path)
  local page_num = math.max(1, math.floor(tonumber(page) or 1))
  if page_num <= 1 then
    return 0
  end
  local offset = 0
  local limit = math.min(page_num - 1, 500)
  for p = 1, limit do
    offset = offset + compute_page_item_count(secret, session_id, p, clean_path)
  end
  local overflow = math.max(0, page_num - 501)
  if overflow > 0 then
    offset = offset + (overflow * 4)
  end
  return offset
end

_M.compute_page_item_count = compute_page_item_count
_M.compute_page_start_offset = compute_page_start_offset

--- Build polymorphic strict RFC-8259 business-domain decoy JSON across 3 sticky schemas:
---   0: records[] + pagination.next_page_token
---   1: items[] + shard_cursor
---   2: snapshots[] + continuation_token
function _M.build_polymorphic_decoy_json(shunt_reason, request_path, optional_seed)
  local raw_uri = tostring(request_path or "/")
  local clean_path = raw_uri:match("^([^?]+)") or "/"
  if clean_path == "" then
    clean_path = "/"
  end
  local incoming_cursor = raw_uri:match("[?&]cursor=([A-Za-z0-9_%-]+)") or ""
  local secret = resolve_cursor_secret()

  local state = advance_sticky_state(incoming_cursor, clean_path, optional_seed, secret)
  if ngx and type(ngx.ctx) == "table" then
    ngx.ctx.oubliette_page = state.page
  end
  local path_slug = extract_path_slug(clean_path)
  local code_prefix = string.upper(path_slug:gsub("[^a-zA-Z0-9]", "")):sub(1, 4)
  if code_prefix == "" then
    code_prefix = "NS"
  end

  local hop_seed = table.concat({
    "hop",
    state.session_id,
    tostring(state.page),
    clean_path,
    string.format("%.0f", state.ts_ms),
  }, "|")
  local hop_digest = compute_keyed_digest(secret, hop_seed)
  local hop_hex = extend_hex(secret, hop_digest, state.session_id, 64)

  -- Deterministic realistic batch size in {3, 4, 5} and contiguous cross-page offset
  local item_count = compute_page_item_count(secret, state.session_id, state.page, clean_path)
  local start_offset = compute_page_start_offset(secret, state.session_id, state.page, clean_path)

  local session_digest = compute_keyed_digest(
    secret,
    table.concat({ "session-meta", state.session_id, clean_path }, "|")
  )
  local sb0 = string.byte(session_digest, 1) or 1
  local sb1 = string.byte(session_digest, 2) or 2
  local sb2 = string.byte(session_digest, 3) or 3

  local next_cursor = _M.encode_sticky_cursor({
    session_id = state.session_id,
    schema_idx = state.schema_idx,
    region = state.region,
    page = state.page + 1,
    ts_ms = state.ts_ms,
  }, secret)

  local next_id = hop_hex:sub(1, 12)
  local next_url = _M.build_continuation_url(clean_path, next_cursor, next_id)
  local self_url = (clean_path == "/") and "/api/v1/records" or raw_uri

  local region = state.region
  local stream_name = path_slug ~= "records" and path_slug or STREAMS[(sb2 % #STREAMS) + 1]
  local category = path_slug ~= "records" and path_slug or CATEGORIES[(sb1 % #CATEGORIES) + 1]
  local generated_at = format_iso_utc_ms(state.ts_ms)

  local esc_cursor = escape_json_string(next_cursor)
  local esc_next = escape_json_string(next_url)
  local esc_self = escape_json_string(self_url)
  local esc_region = escape_json_string(region)

  if state.schema_idx == 0 then
    -- Schema 0: Partner Records Feed (records[] + pagination.next_page_token)
    local partner_base = 1000 + ((sb0 * 31 + sb1) % 8000)
    local records_parts = {}

    for idx = 1, item_count do
      local seq = start_offset + idx
      local item_digest = compute_keyed_digest(
        secret,
        table.concat({ "rec", state.session_id, tostring(state.page), tostring(idx), clean_path }, "|")
      )
      local item_hex = extend_hex(secret, item_digest, "rec" .. tostring(idx), 48)
      local ib0 = string.byte(item_digest, 1) or idx
      local ib1 = string.byte(item_digest, 2) or (idx * 3)
      local age_ms = ((item_count - idx + 1) * 19433) + ((ib0 * 173 + ib1 * 19) % 15000)
      local updated_at = format_iso_utc_ms(state.ts_ms - age_ms)
      local item_status = (ib1 % 5 == 0) and "pending_sync" or "active"

      records_parts[idx] = table.concat({
        '{',
          '"record_id":"rec_', item_hex:sub(1, 12), '",',
          '"partner_code":"', escape_json_string(code_prefix), '-', tostring(partner_base + seq), '",',
          '"resource":"', escape_json_string(path_slug), '",',
          '"region":"', esc_region, '",',
          '"status":"', item_status, '",',
          '"revision":', tostring(100 + seq), ',',
          '"checksum":"sha256:', item_hex:sub(13, 44), '",',
          '"updated_at":"', updated_at, '"',
        '}',
      })
    end

    return table.concat({
      "{",
      '"status":"ok",',
      '"request_id":"req_', hop_hex:sub(1, 16), '",',
      '"region":"', esc_region, '",',
      '"generated_at":"', generated_at, '",',
      '"records":[', table.concat(records_parts, ","), '],',
      '"pagination":{',
        '"page":', tostring(state.page), ',',
        '"page_size":', tostring(item_count), ',',
        '"has_more":true,',
        '"next_page_token":"', esc_cursor, '",',
        '"next_url":"', esc_next, '"',
      '}',
      "}",
    })
  elseif state.schema_idx == 1 then
    -- Schema 1: Sync Event Stream (items[] + shard_cursor)
    local items_parts = {}

    for idx = 1, item_count do
      local seq = start_offset + idx
      local item_digest = compute_keyed_digest(
        secret,
        table.concat({ "itm", state.session_id, tostring(state.page), tostring(idx), clean_path }, "|")
      )
      local item_hex = extend_hex(secret, item_digest, "itm" .. tostring(idx), 40)
      local ib0 = string.byte(item_digest, 1) or idx
      local ib1 = string.byte(item_digest, 2) or (idx * 5)
      local age_ms = ((item_count - idx + 1) * 14717) + ((ib0 * 139 + ib1 * 23) % 12000)
      local committed_at = format_iso_utc_ms(state.ts_ms - age_ms)

      items_parts[idx] = table.concat({
        '{',
          '"item_id":"itm_', item_hex:sub(1, 12), '",',
          '"stream":"', escape_json_string(stream_name), '",',
          '"region":"', esc_region, '",',
          '"sequence":', tostring(seq), ',',
          '"revision":', tostring(100 + seq), ',',
          '"state":"committed",',
          '"digest":"', item_hex:sub(13, 36), '",',
          '"committed_at":"', committed_at, '"',
        '}',
      })
    end

    return table.concat({
      "{",
      '"ok":true,',
      '"correlation_id":"cor_', hop_hex:sub(3, 18), '",',
      '"region":"', esc_region, '",',
      '"page":', tostring(state.page), ',',
      '"synced_at":"', generated_at, '",',
      '"items":[', table.concat(items_parts, ","), '],',
      '"shard_cursor":"', esc_cursor, '",',
      '"has_more":true,',
      '"links":{',
        '"self":"', esc_self, '",',
        '"next":"', esc_next, '"',
      '}',
      "}",
    })
  else
    -- Schema 2: Ledger / Catalogue Snapshots (snapshots[] + continuation_token)
    local snap_parts = {}

    for idx = 1, item_count do
      local seq = start_offset + idx
      local item_digest = compute_keyed_digest(
        secret,
        table.concat({ "snp", state.session_id, tostring(state.page), tostring(idx), clean_path }, "|")
      )
      local item_hex = extend_hex(secret, item_digest, "snp" .. tostring(idx), 48)
      local ib0 = string.byte(item_digest, 1) or idx
      local ib1 = string.byte(item_digest, 2) or (idx * 7)
      local age_ms = ((item_count - idx + 1) * 23197) + ((ib0 * 151 + ib1 * 29) % 18000)
      local captured_at = format_iso_utc_ms(state.ts_ms - age_ms)

      snap_parts[idx] = table.concat({
        '{',
          '"snapshot_id":"snp_', item_hex:sub(1, 12), '",',
          '"partition":"', escape_json_string(path_slug), '-p', string.format("%03d", seq), '",',
          '"category":"', escape_json_string(category), '",',
          '"region":"', esc_region, '",',
          '"version":', tostring(seq), ',',
          '"published":true,',
          '"checksum":"sha256:', item_hex:sub(13, 44), '",',
          '"captured_at":"', captured_at, '"',
        '}',
      })
    end

    return table.concat({
      "{",
      '"result":"ok",',
      '"trace_id":"trc_', hop_hex:sub(5, 20), '",',
      '"region":"', esc_region, '",',
      '"page":', tostring(state.page), ',',
      '"captured_at":"', generated_at, '",',
      '"snapshots":[', table.concat(snap_parts, ","), '],',
      '"continuation_token":"', esc_cursor, '",',
      '"has_more":true,',
      '"links":{',
        '"self":"', esc_self, '",',
        '"next":"', esc_next, '"',
      '}',
      "}",
    })
  end
end

local function generate_csrf_nonce(clean_path, secret)
  decoy_sequence = (decoy_sequence + 1) % 1000000
  local pid = (ngx and ngx.worker and type(ngx.worker.pid) == "function" and ngx.worker.pid()) or 0
  local req_id = (ngx and ngx.var and ngx.var.request_id) or ""
  local remote_addr = (ngx and ngx.var and ngx.var.remote_addr) or "edge"
  local seed = table.concat({
    "csrf",
    tostring(clean_path or "/dashboard"),
    string.format("%.0f", now_ms()),
    tostring(decoy_sequence),
    tostring(pid),
    tostring(req_id),
    tostring(remote_addr),
    tostring({}),
  }, "|")
  local digest = compute_keyed_digest(secret or resolve_cursor_secret(), seed)
  return base64url_encode(digest:sub(1, 18))
end

--- Build a benign enterprise SSO / Workspace Sign-In HTML shell for /dashboard probes.
function _M.build_dashboard_decoy_html(request_path, cursor)
  local raw_uri = tostring(request_path or "/dashboard")
  local clean_path = raw_uri:match("^([^?]+)") or "/dashboard"
  if clean_path == "" or clean_path == "/" then
    clean_path = "/dashboard"
  end

  local secret = resolve_cursor_secret()
  local incoming_cursor = raw_uri:match("[?&]cursor=([A-Za-z0-9_%-]+)") or ""
  local host_region = _M.resolve_host_region()
  local state_token
  if type(cursor) == "string" and trim(cursor) ~= "" then
    state_token = trim(cursor)
  else
    local state = advance_sticky_state(incoming_cursor, clean_path, nil, secret, { default_region = host_region })
    host_region = state.region
    if ngx and type(ngx.ctx) == "table" then
      ngx.ctx.oubliette_page = state.page
    end
    state_token = _M.encode_sticky_cursor({
      session_id = state.session_id,
      schema_idx = state.schema_idx,
      region = state.region,
      page = state.page + 1,
      ts_ms = state.ts_ms,
    }, secret)
  end

  local csrf_nonce = generate_csrf_nonce(clean_path, secret)
  local safe_csrf = escape_html(csrf_nonce)
  local safe_state = escape_html(state_token)
  local safe_path = escape_html(clean_path)
  local safe_region = escape_html(host_region)

  return table.concat({
    "<!DOCTYPE html>",
    '<html lang="en-GB">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1">',
    "  <title>Northstar Workspace — Sign In</title>",
    "</head>",
    "<body>",
    '  <main data-region="' .. safe_region .. '">',
    "    <h1>Northstar Workspace</h1>",
    "    <p>Sign in with your enterprise single sign-on credentials to continue.</p>",
    '    <form method="post" action="/auth/session">',
    '      <input type="hidden" name="csrf_nonce" value="' .. safe_csrf .. '">',
    '      <input type="hidden" name="state" value="' .. safe_state .. '">',
    '      <input type="hidden" name="return_to" value="' .. safe_path .. '">',
    "      <div>",
    '        <label for="email">Work email</label>',
    '        <input id="email" name="email" type="email" autocomplete="username" required>',
    "      </div>",
    "      <div>",
    '        <label for="org">Workspace domain</label>',
    '        <input id="org" name="org" type="text" autocomplete="organization" placeholder="company.example">',
    "      </div>",
    '      <button type="submit">Continue with SSO</button>',
    "    </form>",
    '    <p><a href="/auth/sso?state=' .. safe_state .. '">Sign in using your identity provider</a></p>',
    '    <p class="meta">Region: ' .. safe_region .. '</p>',
    "  </main>",
    "</body>",
    "</html>",
  }, "\n")
end

--- Build a synthetic service-metrics JSON stub for /telemetry probes.
function _M.build_telemetry_decoy_json(request_path, cursor)
  local raw_uri = tostring(request_path or "/telemetry")
  local clean_path = raw_uri:match("^([^?]+)") or "/telemetry"
  if clean_path == "" or clean_path == "/" then
    clean_path = "/telemetry"
  end

  local secret = resolve_cursor_secret()
  local incoming_cursor = raw_uri:match("[?&]cursor=([A-Za-z0-9_%-]+)") or ""
  local state = advance_sticky_state(incoming_cursor, clean_path, nil, secret, { default_region = _M.resolve_host_region() })
  if ngx and type(ngx.ctx) == "table" then
    ngx.ctx.oubliette_page = state.page
  end

  local next_cursor
  if type(cursor) == "string" and trim(cursor) ~= "" then
    next_cursor = trim(cursor)
  else
    next_cursor = _M.encode_sticky_cursor({
      session_id = state.session_id,
      schema_idx = state.schema_idx,
      region = state.region,
      page = state.page + 1,
      ts_ms = state.ts_ms,
    }, secret)
  end

  local digest = compute_keyed_digest(
    secret,
    table.concat({
      "metrics",
      state.session_id,
      tostring(state.page),
      string.format("%.0f", state.ts_ms),
      clean_path,
      next_cursor,
    }, "|")
  )
  local b0 = string.byte(digest, 1) or 12
  local b1 = string.byte(digest, 2) or 24
  local b2 = string.byte(digest, 3) or 36
  local b3 = string.byte(digest, 4) or 48
  local b4 = string.byte(digest, 5) or 60
  local b5 = string.byte(digest, 6) or 72

  local samples_lat = 820 + ((b0 * 11 + b3 * 3 + state.page * 17) % 740)
  local samples_cache = 860 + ((b1 * 13 + b4 * 5 + state.page * 23) % 790)
  if samples_cache == samples_lat then
    samples_cache = samples_cache + 19
  end
  local samples_pool = 780 + ((b2 * 17 + b5 * 7 + state.page * 29) % 710)
  if samples_pool == samples_lat or samples_pool == samples_cache then
    samples_pool = samples_pool + 31
  end

  local p50_ms = string.format("%.1f", 11.2 + ((b0 * 7 + b3) % 140) * 0.1)
  local p95_ms = string.format("%.1f", 31.5 + ((b1 * 9 + b4) % 260) * 0.1)
  local hit_p50 = string.format("%.3f", 0.880 + ((b2 * 5 + b5) % 85) * 0.001)
  local hit_p95 = string.format("%.3f", 0.945 + ((b3 * 3 + b0) % 48) * 0.001)
  local pool_p50 = string.format("%.3f", 0.210 + ((b4 * 7 + b1) % 210) * 0.001)
  local pool_p95 = string.format("%.3f", 0.420 + ((b5 * 11 + b2) % 270) * 0.001)

  local next_url = _M.build_continuation_url(clean_path, next_cursor)
  local generated_at = format_iso_utc_ms(state.ts_ms)

  return table.concat({
    "{",
    '"status":"ok",',
    '"service":"northstar-api-gateway",',
    '"service_health":"healthy",',
    '"region":"', escape_json_string(state.region), '",',
    '"window_seconds":300,',
    '"generated_at":"', generated_at, '",',
    '"series":[',
      '{',
        '"metric":"http_request_duration_ms",',
        '"unit":"ms",',
        '"p50":', p50_ms, ',',
        '"p95":', p95_ms, ',',
        '"samples":', tostring(samples_lat),
      '},',
      '{',
        '"metric":"edge_cache_hit_ratio",',
        '"unit":"ratio",',
        '"p50":', hit_p50, ',',
        '"p95":', hit_p95, ',',
        '"samples":', tostring(samples_cache),
      '},',
      '{',
        '"metric":"upstream_pool_utilization",',
        '"unit":"ratio",',
        '"p50":', pool_p50, ',',
        '"p95":', pool_p95, ',',
        '"samples":', tostring(samples_pool),
      '}',
    '],',
    '"next_cursor":"', escape_json_string(next_cursor), '",',
    '"links":{',
      '"self":"', escape_json_string(raw_uri), '",',
      '"next":"', escape_json_string(next_url), '"',
    '}',
    "}",
  })
end

local EGRESS_OUBLIETTE_HEADERS = {
  "X-Oubliette-Layer",
  "X-Oubliette-Trap-Id",
  "X-Oubliette-Compute-Sink-Ms",
  "X-Oubliette-Tenant",
  "X-Oubliette-Trap",
  "X-Oubliette-Shunt-Reason",
  "X-Oubliette-Session",
  "X-Oubliette-Verified",
  "X-Oubliette-Reason",
}

--- Strip all egress X-Oubliette-* headers (case-insensitive) from ngx.header.
function _M.strip_egress_headers()
  if not ngx or not ngx.header then
    return
  end

  local to_clear = {}

  -- In real OpenResty, ngx.header is a userdata-backed metamethod proxy whose
  -- pairs() does not enumerate upstream response headers; inspect ngx.resp.get_headers(0, true) too.
  if ngx.resp and type(ngx.resp.get_headers) == "function" then
    local ok, resp_headers = pcall(ngx.resp.get_headers, 0, true)
    if ok and type(resp_headers) == "table" then
      for name, _ in pairs(resp_headers) do
        if type(name) == "string" and string.lower(name):sub(1, 12) == "x-oubliette-" then
          to_clear[name] = true
        end
      end
    end
  end

  for name, _ in pairs(ngx.header) do
    if type(name) == "string" and string.lower(name):sub(1, 12) == "x-oubliette-" then
      to_clear[name] = true
    end
  end

  for _, name in ipairs(EGRESS_OUBLIETTE_HEADERS) do
    to_clear[name] = true
  end

  for name, _ in pairs(to_clear) do
    ngx.header[name] = nil
  end
end

local function has_response_header(header_name)
  if not ngx or not ngx.header then
    return false
  end
  local target_lower = string.lower(header_name)

  local direct = ngx.header[header_name]
  if (type(direct) == "string" and trim(direct) ~= "") or (type(direct) == "table" and #direct > 0) then
    return true
  end

  local lower_direct = ngx.header[target_lower]
  if (type(lower_direct) == "string" and trim(lower_direct) ~= "") or (type(lower_direct) == "table" and #lower_direct > 0) then
    return true
  end

  for k, v in pairs(ngx.header) do
    if type(k) == "string" and string.lower(k) == target_lower then
      if (type(v) == "string" and trim(v) ~= "") or (type(v) == "table" and #v > 0) then
        return true
      end
    end
  end

  if ngx.resp and type(ngx.resp.get_headers) == "function" then
    local ok, resp_headers = pcall(ngx.resp.get_headers, 0, true)
    if ok and type(resp_headers) == "table" then
      for k, v in pairs(resp_headers) do
        if type(k) == "string" and string.lower(k) == target_lower then
          if (type(v) == "string" and trim(v) ~= "") or (type(v) == "table" and #v > 0) then
            return true
          end
        end
      end
    end
  end

  return false
end

local function generate_request_id()
  request_id_sequence = (request_id_sequence + 1) % 2147483647
  local native_req_id = (ngx and ngx.var and type(ngx.var.request_id) == "string" and trim(ngx.var.request_id)) or ""
  local pid = (ngx and ngx.worker and type(ngx.worker.pid) == "function" and ngx.worker.pid()) or 0
  local remote_addr = (ngx and ngx.var and ngx.var.remote_addr) or "edge"
  local req_uri = (ngx and ngx.var and (ngx.var.request_uri or ngx.var.uri)) or "/"
  local seed = table.concat({
    "reqid",
    native_req_id,
    string.format("%.0f", now_ms()),
    tostring(request_id_sequence),
    tostring(pid),
    tostring(remote_addr),
    tostring(req_uri),
    tostring({}),
  }, "|")
  local raw = compute_keyed_digest(resolve_cursor_secret(), seed)
  local b = {}
  for i = 1, 16 do
    b[i] = string.byte(raw, i) or ((i * 37 + request_id_sequence) % 256)
  end
  b[7] = (b[7] % 16) + 0x40
  b[9] = (b[9] % 64) + 0x80
  return string.format(
    "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
    b[1], b[2], b[3], b[4],
    b[5], b[6],
    b[7], b[8],
    b[9], b[10],
    b[11], b[12], b[13], b[14], b[15], b[16]
  )
end

--- Strip all egress X-Oubliette-* headers and set realistic OpenResty/app response headers
--- without overriding headers already supplied by upstream or route handlers.
function _M.apply_egress_headers()
  _M.strip_egress_headers()

  if not ngx or not ngx.header then
    return
  end

  if not has_response_header("X-Request-ID") then
    ngx.header["X-Request-ID"] = generate_request_id()
  end

  local path = normalize_request_path()
  local is_public_dir = (path == "/robots.txt" or path == "/lure")

  if not is_public_dir then
    if not has_response_header("X-RateLimit-Limit") then
      ngx.header["X-RateLimit-Limit"] = tostring(DEFAULT_RATE_LIMIT)
    end
    if not has_response_header("X-RateLimit-Remaining") then
      local page = 1
      if ngx and type(ngx.ctx) == "table" and tonumber(ngx.ctx.oubliette_page) then
        page = math.max(1, math.floor(tonumber(ngx.ctx.oubliette_page)))
      end
      ngx.header["X-RateLimit-Remaining"] = tostring(math.max(1, DEFAULT_RATE_LIMIT - page))
    end
    if not has_response_header("X-RateLimit-Reset") then
      local now_sec = (ngx and type(ngx.time) == "function" and ngx.time()) or now_seconds()
      local reset_epoch = (math.floor(now_sec / 60) + 1) * 60
      ngx.header["X-RateLimit-Reset"] = tostring(reset_epoch)
    end
  end

  if not has_response_header("X-Powered-By") then
    ngx.header["X-Powered-By"] = "OpenResty"
  end

  if not has_response_header("X-Content-Type-Options") then
    ngx.header["X-Content-Type-Options"] = "nosniff"
  end

  if not has_response_header("Cache-Control") then
    if is_public_dir then
      ngx.header["Cache-Control"] = "public, max-age=300"
    else
      ngx.header["Cache-Control"] = "no-store"
    end
  end
end

--- Fail-closed embedded 200 OK /robots.txt helper.
function _M.serve_robots()
  ngx.status = ngx.HTTP_OK
  ngx.header["Content-Type"] = "text/plain; charset=utf-8"
  ngx.header["Cache-Control"] = "public, max-age=300"
  _M.strip_egress_headers()
  _M.apply_egress_headers()
  local method = (ngx and ngx.req and type(ngx.req.get_method) == "function" and ngx.req.get_method()) or "GET"
  if method ~= "HEAD" then
    if ngx.print then
      ngx.print(ROBOTS_TXT_BODY)
    elseif ngx.say then
      ngx.say(ROBOTS_TXT_BODY)
    end
  end
  return ngx.exit(ngx.HTTP_OK)
end

--- Fail-closed embedded 200 OK /lure directory HTML helper.
function _M.serve_lure()
  ngx.status = ngx.HTTP_OK
  ngx.header["Content-Type"] = "text/html; charset=utf-8"
  ngx.header["Cache-Control"] = "public, max-age=300"
  _M.strip_egress_headers()
  _M.apply_egress_headers()
  local method = (ngx and ngx.req and type(ngx.req.get_method) == "function" and ngx.req.get_method()) or "GET"
  if method ~= "HEAD" then
    if ngx.print then
      ngx.print(LURE_HTML_BODY)
    elseif ngx.say then
      ngx.say(LURE_HTML_BODY)
    end
  end
  return ngx.exit(ngx.HTTP_OK)
end

--- Fail-closed embedded 200 OK route-shaped decoy fallback helper.
function _M.fallback_trap(shunt_reason)
  local normalized_path = normalize_request_path()
  local raw_uri = (ngx and ngx.var and ngx.var.request_uri) or normalized_path

  ngx.status = ngx.HTTP_OK
  ngx.header["Cache-Control"] = "no-store"

  if path_matches_entry(normalized_path, "/dashboard") then
    local body = _M.build_dashboard_decoy_html(raw_uri)
    ngx.header["Content-Type"] = "text/html; charset=utf-8"
    _M.strip_egress_headers()
    _M.apply_egress_headers()
    ngx.say(body)
    return ngx.exit(ngx.HTTP_OK)
  end

  if path_matches_entry(normalized_path, "/telemetry") then
    local body = _M.build_telemetry_decoy_json(raw_uri)
    ngx.header["Content-Type"] = "application/json; charset=utf-8"
    _M.strip_egress_headers()
    _M.apply_egress_headers()
    ngx.say(body)
    return ngx.exit(ngx.HTTP_OK)
  end

  local body = _M.build_polymorphic_decoy_json(shunt_reason, raw_uri)
  ngx.header["Content-Type"] = "application/json; charset=utf-8"
  _M.strip_egress_headers()
  _M.apply_egress_headers()
  ngx.say(body)
  return ngx.exit(ngx.HTTP_OK)
end

--- Emit an RFC-6750 401 Unauthorized JSON response with zero X-Oubliette-* egress headers.
function _M.emit_unauthorized()
  local status = (ngx and ngx.HTTP_UNAUTHORIZED) or 401
  ngx.status = status
  ngx.header["WWW-Authenticate"] = 'Bearer realm="SiSu", error="invalid_token", error_description="The access token expired or is invalid"'
  ngx.header["Content-Type"] = "application/json; charset=utf-8"
  ngx.header["Cache-Control"] = "no-store"
  _M.strip_egress_headers()
  _M.apply_egress_headers()
  ngx.say('{"error":"invalid_token","error_description":"Authentication required or token expired. Refresh credentials and retry."}')
  return ngx.exit(status)
end

--- Strip all incoming X-Oubliette-* headers (case-insensitive) prior to authentication.
local function strip_untrusted_oubliette_headers()
  local raw_headers = ngx.req.get_headers(0, true)
  local spoofed = false

  for name, _ in pairs(raw_headers) do
    if type(name) == "string" and string.lower(name):sub(1, 12) == "x-oubliette-" then
      ngx.req.clear_header(name)
      spoofed = true
    end
  end

  return spoofed
end

local function normalize_token(raw)
  if type(raw) ~= "string" then
    return ""
  end
  local stripped = raw:gsub("^%s*[Bb][Ee][Aa][Rr][Ee][Rr]%s+", "")
  return trim(stripped)
end

local function add_token(tokens, seen, raw)
  local token = normalize_token(raw)
  if token ~= "" and not seen[token] then
    seen[token] = true
    tokens[#tokens + 1] = token
  end
end

local function resolve_authorized_tokens()
  local tokens = {}
  local seen = {}

  local csv_tokens = resolve_setting("oubliette_authorized_tokens", "AUTHORIZED_TOKENS", "")
  if csv_tokens ~= "" then
    for entry in string.gmatch(csv_tokens, "[^,]+") do
      add_token(tokens, seen, entry)
    end
  end

  if ngx and ngx.var and type(ngx.var.oubliette_expected_token) == "string" and ngx.var.oubliette_expected_token ~= "" then
    add_token(tokens, seen, ngx.var.oubliette_expected_token)
  end

  local env_auth_token = os.getenv("AUTHORIZED_TOKEN")
  if type(env_auth_token) == "string" and env_auth_token ~= "" then
    add_token(tokens, seen, env_auth_token)
  end

  local env_bearer_token = os.getenv("OUBLIETTE_BEARER_TOKEN")
  if type(env_bearer_token) == "string" and env_bearer_token ~= "" then
    add_token(tokens, seen, env_bearer_token)
  end

  return tokens
end

--- Check candidate token against all configured tokens in constant time without early exit.
local function verify_authorized_token(provided_token, expected_tokens)
  if type(provided_token) ~= "string" or provided_token == "" then
    return false
  end
  if type(expected_tokens) ~= "table" or #expected_tokens == 0 then
    return false
  end

  local matched = false
  for i = 1, #expected_tokens do
    local eq = _M.constant_time_equals(provided_token, expected_tokens[i])
    if eq then
      matched = true
    end
  end

  return matched
end

local function is_auth_401_on_expired_enabled()
  local raw = resolve_setting("oubliette_auth_401_on_expired", "AUTH_401_ON_EXPIRED", "true")
  local lowered = string.lower(trim(raw))
  if lowered == "false" or lowered == "0" or lowered == "no" or lowered == "off" then
    return false
  end
  return true
end

local function route_to_sandbox(reason)
  local tenant_key = resolve_tenant_key()

  ngx.var.oubliette_upstream = "sandbox_killzone"
  ngx.var.oubliette_upstream_scheme = "https"
  ngx.var.oubliette_upstream_host = DEFAULT_SANDBOX_HOST
  ngx.req.clear_header("Authorization")
  ngx.req.set_header("X-SiSu-Plugin", "nginx-lua")
  if tenant_key ~= "" then
    ngx.req.set_header("X-SiSu-Tenant-Key", tenant_key)
  else
    ngx.req.clear_header("X-SiSu-Tenant-Key")
  end
  ngx.req.set_header("X-Oubliette-Shunt-Reason", reason)
end

--- Inspect incoming request during access_by_lua_block.
function _M.inspect()
  -- 1. Untrusted Header Sanitization BEFORE path classification or authentication
  local spoofed_header_detected = strip_untrusted_oubliette_headers()
  if spoofed_header_detected then
    return route_to_sandbox("spoofed_oubliette_header")
  end

  local request_path = normalize_request_path()
  local pass_through_paths = parse_path_list(
    resolve_setting("oubliette_pass_through_paths", "PASS_THROUGH_PATHS", DEFAULT_PASS_THROUGH_PATHS)
  )

  -- 2. Pass-through health/auth/well-known routes straight to Layer-0 without X-Oubliette-Layer
  if path_matches_list(request_path, pass_through_paths) then
    ngx.var.oubliette_upstream = "production_origin"
    ngx.var.oubliette_upstream_scheme = "http"
    ngx.var.oubliette_upstream_host = ngx.var.host or ""
    return
  end

  local lure_paths = parse_path_list(
    resolve_setting("oubliette_lure_paths", "LURE_PATHS", DEFAULT_LURE_PATHS)
  )
  local auth_401_paths = parse_path_list(
    resolve_setting("oubliette_auth_401_paths", "AUTH_401_PATHS", "")
  )
  local lure = is_lure_path(request_path, lure_paths)
  local auth_401_path = path_matches_list(request_path, auth_401_paths)

  -- 3. Check Authorization header
  local auth_header = ngx.var.http_authorization
  if type(auth_header) ~= "string" or trim(auth_header) == "" then
    if auth_401_path and not lure then
      return _M.emit_unauthorized()
    end
    return route_to_sandbox("missing_authorization")
  end

  local provided_token = auth_header:match("^%s*[Bb][Ee][Aa][Rr][Ee][Rr]%s+(.+)$")
  if provided_token then
    provided_token = trim(provided_token)
  end

  if not provided_token or provided_token == "" then
    if lure then
      return route_to_sandbox("malformed_authorization")
    end
    if is_auth_401_on_expired_enabled() or auth_401_path then
      return _M.emit_unauthorized()
    end
    return route_to_sandbox("malformed_authorization")
  end

  -- 4. Constant-time comparison across all configured tokens without early exit
  local expected_tokens = resolve_authorized_tokens()
  if verify_authorized_token(provided_token, expected_tokens) then
    ngx.var.oubliette_upstream = "production_origin"
    ngx.var.oubliette_upstream_scheme = "http"
    ngx.var.oubliette_upstream_host = ngx.var.host or ""
    ngx.req.set_header("X-Oubliette-Layer", PRODUCTION_LAYER)
    return
  end

  -- 5. Invalid or expired Bearer token: lure/decoy paths always shunt; non-lure paths return 401 when guarded
  if lure then
    return route_to_sandbox("invalid_bearer_token")
  end
  if is_auth_401_on_expired_enabled() or auth_401_path then
    return _M.emit_unauthorized()
  end
  return route_to_sandbox("invalid_bearer_token")
end

return _M
