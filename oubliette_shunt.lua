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

local _M = {
  VERSION = "1.7.0",
}

local ok_bit, bit = pcall(require, "bit")
local ok_sha256, resty_sha256 = pcall(require, "resty.sha256")
if not (ok_sha256 and type(resty_sha256) == "table" and type(resty_sha256.new) == "function") then
  ok_sha256 = false
  resty_sha256 = nil
end
local ok_openssl_hmac, resty_openssl_hmac = pcall(require, "resty.openssl.hmac")
if not (ok_openssl_hmac and type(resty_openssl_hmac) == "table" and type(resty_openssl_hmac.new) == "function") then
  ok_openssl_hmac = false
  resty_openssl_hmac = nil
end
local ok_resty_hmac, resty_hmac = pcall(require, "resty.hmac")
if not (ok_resty_hmac and type(resty_hmac) == "table" and type(resty_hmac.new) == "function") then
  ok_resty_hmac = false
  resty_hmac = nil
end
local ok_resty_http, resty_http = pcall(require, "resty.http")
if not (ok_resty_http and type(resty_http) == "table" and type(resty_http.new) == "function") then
  ok_resty_http = false
  resty_http = nil
end
local ok_resty_random, resty_random = pcall(require, "resty.random")
if not (ok_resty_random and type(resty_random) == "table" and type(resty_random.bytes) == "function") then
  ok_resty_random = false
  resty_random = nil
end
local ok_resty_str, resty_str = pcall(require, "resty.string")
if not (ok_resty_str and type(resty_str) == "table" and type(resty_str.to_hex) == "function") then
  ok_resty_str = false
  resty_str = nil
end
local ok_cjson, cjson = pcall(require, "cjson.safe")
if not (ok_cjson and type(cjson) == "table" and type(cjson.encode) == "function") then
  ok_cjson, cjson = pcall(require, "cjson")
  if not (ok_cjson and type(cjson) == "table" and type(cjson.encode) == "function") then
    ok_cjson = false
    cjson = nil
  end
end

local _logged_unconfigured_auth_tokens = false
local _logged_incomplete_access = {}
local _logged_origin_access_rejected = {}
local _worker_shunt_window = { sec = 0, count = 0 }

local DEFAULT_SANDBOX_URL = "https://sandbox.getoubliette.com"
local DEFAULT_SANDBOX_HOST = "sandbox.getoubliette.com"
local DEFAULT_MODE = "shadow-log-only"
local DEFAULT_DECOY_EXECUTION = "edge-local"
local DEFAULT_DECOY_SCHEMA_PROFILE = "generic-api"
local VALID_DECOY_SCHEMA_PROFILES = {
  ["generic-api"] = true,
  ["catalog"] = true,
  ["ledger"] = true,
  ["metrics-series"] = true,
}
local CANARY_DERIVATION_PREFIX = "oubliette-canary-v1:"
local DEFAULT_PROTECTED_PATH_PREFIXES = "/api/"
local DEFAULT_EDGE_MAX_SHUNT_RPS = 100
local PRODUCTION_LAYER = "Layer-0-Production"
local MIN_FOLD_WIDTH = 64

local DEFAULT_PASS_THROUGH_PATHS = "/health,/ready,/.well-known,/auth/refresh,/login"
local DEFAULT_LURE_PATHS = "/api/v1/export/records,/api/v1/internal/keys,/api/v1/admin/ledger"
local ALWAYS_LURE_PATHS = {
  "/api/v1/keys/fragment",
  "/dashboard",
  "/telemetry",
}
local EPHEMERAL_CURSOR_SECRET = nil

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

local DEFAULT_DECOY_API_VERSION = "2026-04-01"
local DEFAULT_TELEMETRY_DECOY_STYLE = "status-summary"
local VALID_TELEMETRY_DECOY_STYLES = {
  ["status-summary"] = true,
  ["auth-shell"] = true,
  ["metrics-stub"] = true,
}

local function build_lure_html(brand_name)
  local brand = (tostring(brand_name or ""):gsub("^%s+", ""):gsub("%s+$", ""))
  if brand == "" then
    brand = "API Workspace"
  end
  local safe_brand = brand:gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"):gsub('"', "&quot;")
  return table.concat({
    "<!DOCTYPE html>",
    '<html lang="en-GB">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1">',
    "  <title>" .. safe_brand .. " — Partner Records Directory</title>",
    "</head>",
    "<body>",
    "  <main>",
    "    <h1>" .. safe_brand .. " — Partner Records Directory</h1>",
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
end

local LURE_HTML_BODY = build_lure_html("API Workspace")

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

local function pure_band32(a, b)
  a = u32(a)
  b = u32(b)
  local res = 0
  local bit_val = 1
  for _ = 0, 31 do
    local a_bit = a % 2
    local b_bit = b % 2
    if a_bit == 1 and b_bit == 1 then
      res = res + bit_val
    end
    a = (a - a_bit) / 2
    b = (b - b_bit) / 2
    bit_val = bit_val * 2
  end
  return res
end

local band32 = (ok_bit and bit and bit.band) and function(a, b) return u32(bit.band(a, b)) end or pure_band32

local function rshift32(x, n)
  if ok_bit and bit and bit.rshift then
    return u32(bit.rshift(x, n))
  end
  return math.floor(u32(x) / POW2[n])
end

local function rotr32(x, n)
  if ok_bit and bit and bit.ror then
    return u32(bit.ror(x, n))
  end
  local v = u32(x)
  local right = math.floor(v / POW2[n])
  local left = (v % POW2[n]) * POW2[32 - n]
  return u32(left + right)
end

local SHA256_K = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

local function pure_sha256_raw(input)
  local msg = tostring(input or "")
  local len = #msg
  local bit_len = len * 8
  local pad_len = 64 - ((len + 9) % 64)
  if pad_len == 64 then
    pad_len = 0
  end
  local hi_bits = math.floor(bit_len / MOD32)
  local lo_bits = bit_len % MOD32
  local padded = msg
    .. "\128"
    .. string.rep("\0", pad_len)
    .. string.char(
      math.floor(hi_bits / 16777216) % 256,
      math.floor(hi_bits / 65536) % 256,
      math.floor(hi_bits / 256) % 256,
      hi_bits % 256,
      math.floor(lo_bits / 16777216) % 256,
      math.floor(lo_bits / 65536) % 256,
      math.floor(lo_bits / 256) % 256,
      lo_bits % 256
    )

  local h0 = 0x6a09e667
  local h1 = 0xbb67ae85
  local h2 = 0x3c6ef372
  local h3 = 0xa54ff53a
  local h4 = 0x510e527f
  local h5 = 0x9b05688c
  local h6 = 0x1f83d9ab
  local h7 = 0x5be0cd19

  local w = {}
  for offset = 1, #padded, 64 do
    for i = 1, 16 do
      local pos = offset + (i - 1) * 4
      local b1, b2, b3, b4 = string.byte(padded, pos, pos + 3)
      w[i] = ((b1 * 256 + b2) * 256 + b3) * 256 + b4
    end
    for i = 17, 64 do
      local v15 = w[i - 15]
      local s0 = bxor32(bxor32(rotr32(v15, 7), rotr32(v15, 18)), rshift32(v15, 3))
      local v2 = w[i - 2]
      local s1 = bxor32(bxor32(rotr32(v2, 17), rotr32(v2, 19)), rshift32(v2, 10))
      w[i] = u32(w[i - 16] + s0 + w[i - 7] + s1)
    end

    local a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7
    for i = 1, 64 do
      local S1 = bxor32(bxor32(rotr32(e, 6), rotr32(e, 11)), rotr32(e, 25))
      local ch = bxor32(band32(e, f), band32(u32(MOD32 - 1 - e), g))
      local temp1 = u32(h + S1 + ch + SHA256_K[i] + w[i])
      local S0 = bxor32(bxor32(rotr32(a, 2), rotr32(a, 13)), rotr32(a, 22))
      local maj = bxor32(bxor32(band32(a, b), band32(a, c)), band32(b, c))
      local temp2 = u32(S0 + maj)

      h = g
      g = f
      f = e
      e = u32(d + temp1)
      d = c
      c = b
      b = a
      a = u32(temp1 + temp2)
    end

    h0 = u32(h0 + a)
    h1 = u32(h1 + b)
    h2 = u32(h2 + c)
    h3 = u32(h3 + d)
    h4 = u32(h4 + e)
    h5 = u32(h5 + f)
    h6 = u32(h6 + g)
    h7 = u32(h7 + h)
  end

  local words = { h0, h1, h2, h3, h4, h5, h6, h7 }
  local out = {}
  for i = 1, 8 do
    local v = words[i]
    out[i] = string.char(
      math.floor(v / 16777216) % 256,
      math.floor(v / 65536) % 256,
      math.floor(v / 256) % 256,
      v % 256
    )
  end
  return table.concat(out)
end

local function sha256_raw(input)
  local msg = tostring(input or "")
  if ok_sha256 and resty_sha256 then
    local ok, digest = pcall(function()
      local h = resty_sha256:new()
      h:update(msg)
      return h:final()
    end)
    if ok and type(digest) == "string" and #digest == 32 then
      return digest
    end
  end
  return pure_sha256_raw(msg)
end

local function sha256_hex(input)
  local raw = sha256_raw(input)
  if ok_resty_str and resty_str then
    local ok, hex = pcall(resty_str.to_hex, raw)
    if ok and type(hex) == "string" and #hex == 64 then
      return hex
    end
  end
  local out = {}
  for i = 1, #raw do
    out[i] = string.format("%02x", string.byte(raw, i))
  end
  return table.concat(out)
end

_M.sha256_hex = sha256_hex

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

local function normalize_host_seed(raw)
  if type(raw) ~= "string" then
    return ""
  end
  local s = raw:gsub("[\r\n]", "")
  s = trim(s)
  if s == "" or s == "_" or s:find("*", 1, true) then
    return ""
  end
  if s:sub(1, 1) == "[" then
    local bracket_end = s:find("]", 1, true)
    if bracket_end then
      s = s:sub(1, bracket_end)
    end
  else
    s = s:gsub(":%d+$", "")
  end
  s = string.lower(s)
  s = s:gsub("%.+$", "")
  return trim(s)
end

local function resolve_host_seed(explicit_host)
  local candidate = normalize_host_seed(explicit_host)
  if candidate ~= "" then
    return candidate
  end
  if ngx and ngx.var then
    candidate = normalize_host_seed(ngx.var.server_name)
    if candidate ~= "" then
      return candidate
    end
    candidate = normalize_host_seed(ngx.var.host)
    if candidate ~= "" then
      return candidate
    end
    candidate = normalize_host_seed(ngx.var.http_host)
    if candidate ~= "" then
      return candidate
    end
  end
  return "localhost"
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

local function encode_structured_log(payload)
  if ok_cjson and cjson then
    local ok, encoded = pcall(cjson.encode, payload)
    if ok and type(encoded) == "string" then
      return encoded
    end
  end
  local parts = { "{" }
  local first = true
  for k, v in pairs(payload) do
    if not first then
      parts[#parts + 1] = ","
    end
    first = false
    if type(v) == "boolean" or type(v) == "number" then
      parts[#parts + 1] = '"' .. escape_json_string(k) .. '":' .. tostring(v)
    else
      parts[#parts + 1] = '"' .. escape_json_string(k) .. '":"' .. escape_json_string(v) .. '"'
    end
  end
  parts[#parts + 1] = "}"
  return table.concat(parts)
end

local function get_ephemeral_cursor_secret()
  if EPHEMERAL_CURSOR_SECRET then
    return EPHEMERAL_CURSOR_SECRET
  end
  if ok_resty_random and resty_random then
    local ok, bytes = pcall(resty_random.bytes, 32, true)
    if ok and type(bytes) == "string" and #bytes == 32 then
      EPHEMERAL_CURSOR_SECRET = sha256_hex(bytes)
      return EPHEMERAL_CURSOR_SECRET
    end
  end
  local pid = (ngx and ngx.worker and type(ngx.worker.pid) == "function" and ngx.worker.pid()) or 0
  local seed = table.concat({
    tostring(os.time()),
    tostring(os.clock()),
    tostring(pid),
    tostring({}),
  }, "|")
  EPHEMERAL_CURSOR_SECRET = sha256_hex(seed)
  return EPHEMERAL_CURSOR_SECRET
end

local function resolve_configured_tenant_key()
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

  return ""
end

local function resolve_tenant_id()
  local tid = trim(resolve_setting("sisu_tenant_id", "SISU_TENANT_ID", ""))
  if tid ~= "" then
    return tid
  end
  return resolve_configured_tenant_key()
end

local function resolve_oubliette_keys(host)
  local host_seed = resolve_host_seed(host)
  local tenant_key = resolve_configured_tenant_key()

  local configured_cursor_secret = trim(resolve_setting("oubliette_cursor_secret", "OUBLIETTE_CURSOR_SECRET", ""))
  local cursor_secret = configured_cursor_secret
  if cursor_secret == "" then
    if tenant_key ~= "" then
      cursor_secret = sha256_hex("oubliette-cursor:" .. tenant_key)
    else
      cursor_secret = get_ephemeral_cursor_secret()
    end
  end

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
    for entry in string.gmatch(env_auth_token, "[^,]+") do
      add_token(tokens, seen, entry)
    end
  end

  local env_bearer_token = os.getenv("OUBLIETTE_BEARER_TOKEN")
  if type(env_bearer_token) == "string" and env_bearer_token ~= "" then
    for entry in string.gmatch(env_bearer_token, "[^,]+") do
      add_token(tokens, seen, entry)
    end
  end

  local raw_tokens = table.concat(tokens, ",")

  return {
    host_seed = host_seed,
    sisu_tenant_key = tenant_key,
    sisu_tenant_id = resolve_tenant_id(),
    oubliette_cursor_secret = cursor_secret,
    authorized_tokens = tokens,
    raw_authorized_tokens = raw_tokens,
  }
end

_M.resolve_oubliette_keys = resolve_oubliette_keys

local function resolve_mode_config(keys)
  local resolved_keys = keys or resolve_oubliette_keys()
  local raw_mode = string.lower(trim(resolve_setting("oubliette_mode", "OUBLIETTE_MODE", DEFAULT_MODE)))
  local requested_mode = DEFAULT_MODE
  if raw_mode == "shadow-log-only" or raw_mode == "api-closed" or raw_mode == "web-selective" then
    requested_mode = raw_mode
  end

  local effective_mode = requested_mode
  local unconfigured_fail_safe = false
  if requested_mode == "api-closed" and #(resolved_keys.authorized_tokens or {}) == 0 then
    effective_mode = "shadow-log-only"
    unconfigured_fail_safe = true
    if not _logged_unconfigured_auth_tokens then
      _logged_unconfigured_auth_tokens = true
      if ngx and type(ngx.log) == "function" then
        local warn_level = ngx.WARN or 5
        ngx.log(warn_level, encode_structured_log({
          event = "oubliette_unconfigured_auth_tokens",
          requested_mode = requested_mode,
          effective_mode = effective_mode,
          warning = "AUTHORIZED_TOKENS is empty or unset while OUBLIETTE_MODE=api-closed; failing safe to shadow-log-only.",
        }))
      end
    end
  end

  return {
    requested_mode = requested_mode,
    effective_mode = effective_mode,
    unconfigured_fail_safe = unconfigured_fail_safe,
  }
end

_M.resolve_mode_config = resolve_mode_config

local function resolve_tenant_key()
  return resolve_oubliette_keys().sisu_tenant_key
end

local function resolve_cursor_secret()
  return resolve_oubliette_keys().oubliette_cursor_secret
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

local function bytes_to_hex(raw)
  local out = {}
  for i = 1, #raw do
    out[i] = string.format("%02x", string.byte(raw, i))
  end
  return table.concat(out)
end

local function compute_hmac_sha256_raw(secret, message)
  local key = tostring(secret or "")
  if key == "" then
    key = get_ephemeral_cursor_secret()
  end
  local msg = tostring(message or "")

  if ok_openssl_hmac and resty_openssl_hmac then
    local ok, mac = pcall(function()
      local h = resty_openssl_hmac.new(key, "sha256")
      h:update(msg)
      return h:final()
    end)
    if ok and type(mac) == "string" and #mac == 32 then
      return mac
    end
  end

  if ok_resty_hmac and resty_hmac then
    local ok, mac = pcall(function()
      local algo = (resty_hmac.ALGOS and resty_hmac.ALGOS.SHA256) or "sha256"
      local h = resty_hmac:new(key, algo)
      h:update(msg)
      return h:final(nil, false)
    end)
    if ok and type(mac) == "string" and #mac == 32 then
      return mac
    end
  end

  return hmac_with_hash_fn(sha256_raw, key, msg)
end

local function compute_hmac_sha256_hex(secret, message)
  return bytes_to_hex(compute_hmac_sha256_raw(secret, message))
end

_M.hmac_sha256_raw = compute_hmac_sha256_raw
_M.hmac_sha256_hex = compute_hmac_sha256_hex

local function compute_keyed_digest(secret, message)
  local key = tostring(secret or "")
  if key == "" then
    key = get_ephemeral_cursor_secret()
  end
  return compute_hmac_sha256_raw(key, tostring(message or ""))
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

local BASE62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

local function format_base62_id(prefix, digest, length)
  local len = length or 10
  local chars = {}
  local dlen = #digest
  for i = 1, len do
    local b = string.byte(digest, ((i - 1) % dlen) + 1) or (i * 17)
    local b2 = string.byte(digest, ((i + 3) % dlen) + 1) or (i * 31)
    local idx = ((b * 7 + b2) % 62) + 1
    chars[i] = BASE62_ALPHABET:sub(idx, idx)
  end
  return tostring(prefix or "rec_") .. table.concat(chars)
end

--- Encode a compact base64url HMAC-signed cursor: {"p":<page>,"t":<epoch>,"s":"<8-byte-hmac-tag>"}.
function _M.encode_compact_cursor(page, epoch, secret, route_key)
  local p = math.max(1, math.floor(tonumber(page) or 1))
  local t = math.max(1, math.floor(tonumber(epoch) or now_seconds()))
  local rkey = tostring(route_key or "/")
  local key = (type(secret) == "string" and trim(secret) ~= "") and trim(secret) or resolve_cursor_secret()
  local sig_hex = compute_hmac_sha256_hex(key, string.format("c3|%d|%d|%s", p, t, rkey))
  local tag = sig_hex:sub(1, 16)
  local json_payload = string.format('{"p":%d,"t":%d,"s":"%s"}', p, t, tag)
  return base64url_encode(json_payload)
end

--- Decode and verify a compact base64url cursor in constant time.
function _M.decode_compact_cursor(token, secret, route_key)
  if type(token) ~= "string" or #token < 16 then
    return nil
  end
  local raw = base64url_decode(token)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local p_str, t_str, tag = raw:match('^%{"p":([0-9]+),"t":([0-9]+),"s":"([0-9a-f]+)"%}$')
  if not p_str or not t_str or not tag or #tag ~= 16 then
    if ok_cjson and cjson and type(cjson.decode) == "function" then
      local ok, obj = pcall(cjson.decode, raw)
      if ok and type(obj) == "table" and tonumber(obj.p) and tonumber(obj.t) and type(obj.s) == "string" then
        p_str = tostring(math.floor(tonumber(obj.p)))
        t_str = tostring(math.floor(tonumber(obj.t)))
        tag = obj.s
      end
    end
  end
  if not p_str or not t_str or type(tag) ~= "string" or #tag ~= 16 then
    return nil
  end
  local p = tonumber(p_str)
  local t = tonumber(t_str)
  if not p or p < 1 or not t or t < 1 then
    return nil
  end
  local rkey = tostring(route_key or "/")
  local key = (type(secret) == "string" and trim(secret) ~= "") and trim(secret) or resolve_cursor_secret()
  local expected_tag = compute_hmac_sha256_hex(key, string.format("c3|%d|%d|%s", p, t, rkey)):sub(1, 16)
  if not _M.constant_time_equals(tag, expected_tag) then
    return nil
  end
  return {
    page = p,
    epoch = t,
    tag = tag,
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

local function resolve_decoy_brand_name(raw_host)
  local explicit = trim(resolve_setting("oubliette_decoy_brand_name", "DECOY_BRAND_NAME", ""))
  if explicit ~= "" then
    return explicit
  end
  local host_str = (type(raw_host) == "string" and trim(raw_host) ~= "") and raw_host or extract_effective_host()
  local normalized = string.lower(trim((host_str or ""):match("^([^,]+)") or host_str or ""))
  local hostname = trim(normalized:match("^([^:]+)") or normalized)
  if hostname == "" or hostname == "_" or hostname == "localhost"
     or hostname:match("^%d+%.%d+%.%d+%.%d+$") or hostname:find(":", 1, true) then
    return "API Workspace"
  end
  local parts = {}
  for seg in hostname:gmatch("[^%.]+") do
    parts[#parts + 1] = seg
  end
  local label = parts[1] or ""
  if #parts >= 2 then
    local idx = #parts - 1
    if (parts[idx] == "co" or parts[idx] == "com" or parts[idx] == "org" or parts[idx] == "net") and #parts >= 3 then
      idx = #parts - 2
    end
    label = parts[idx] or label
  end
  label = label:gsub("[^a-z0-9%-_]", "")
  if label == "" or label == "oubliette" then
    return "API Workspace"
  end
  local words = {}
  for w in label:gmatch("[^%-_]+") do
    words[#words + 1] = string.upper(w:sub(1, 1)) .. w:sub(2)
  end
  if #words == 0 then
    return "API Workspace"
  end
  return table.concat(words, " ") .. " Workspace"
end

local function slugify_service_name(brand_name)
  local s = string.lower(tostring(brand_name or "API Workspace"))
  s = s:gsub("%s+workspace$", "")
  s = s:gsub("[^a-z0-9]+", "-"):gsub("^%-+", ""):gsub("%-+$", "")
  if s == "" or s == "oubliette" then
    return "edge-api-gateway"
  end
  return s .. "-api-gateway"
end

local function resolve_telemetry_decoy_style()
  local raw = string.lower(trim(resolve_setting(
    "oubliette_telemetry_decoy_style",
    "TELEMETRY_DECOY_STYLE",
    DEFAULT_TELEMETRY_DECOY_STYLE
  )))
  if VALID_TELEMETRY_DECOY_STYLES[raw] then
    return raw
  end
  return DEFAULT_TELEMETRY_DECOY_STYLE
end

local function resolve_decoy_api_version()
  local raw = trim(resolve_setting("oubliette_decoy_api_version", "DECOY_API_VERSION", DEFAULT_DECOY_API_VERSION))
  if raw == "" then
    return DEFAULT_DECOY_API_VERSION
  end
  return raw
end

local function resolve_decoy_latency_jitter_ms()
  local raw = trim(resolve_setting("oubliette_decoy_latency_jitter_ms", "DECOY_LATENCY_JITTER_MS", "0"))
  local n = tonumber(raw)
  if not n or n <= 0 then
    return 0
  end
  return math.min(5000, math.floor(n))
end

_M.resolve_decoy_brand_name = resolve_decoy_brand_name
_M.resolve_telemetry_decoy_style = resolve_telemetry_decoy_style
_M.resolve_decoy_api_version = resolve_decoy_api_version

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

local CATALOG_TITLES = {
  "Enterprise Gateway License",
  "Edge Telemetry Sensor",
  "Managed Archive Storage",
  "Regional Failover Node",
  "API Quota Pack",
  "Audit Log Retention",
  "Dedicated Ingress Tunnel",
  "Partner Sync Connector",
}

local CATALOG_CURRENCIES = { "USD", "EUR", "GBP" }

local function resolve_decoy_schema_profile()
  local raw = string.lower(trim(resolve_setting(
    "oubliette_decoy_schema_profile",
    "DECOY_SCHEMA_PROFILE",
    DEFAULT_DECOY_SCHEMA_PROFILE
  )))
  if VALID_DECOY_SCHEMA_PROFILES[raw] then
    return raw
  end
  return DEFAULT_DECOY_SCHEMA_PROFILE
end

local function is_canary_enabled()
  local raw = string.lower(trim(resolve_setting(
    "oubliette_canary_enabled",
    "CANARY_ENABLED",
    "true"
  )))
  if raw == "false" or raw == "0" or raw == "no" or raw == "off" then
    return false
  end
  return true
end

local function resolve_canary_secret()
  local explicit = trim(resolve_setting("oubliette_canary_secret", "CANARY_SECRET", ""))
  if explicit ~= "" then
    return explicit
  end
  local cursor_secret = resolve_cursor_secret()
  return compute_hmac_sha256_raw(cursor_secret, CANARY_DERIVATION_PREFIX)
end

local function build_canary_provenance(session_id, page, clean_path, preferred_style)
  if not is_canary_enabled() then
    return nil, nil
  end
  local key = resolve_canary_secret()
  local tag_digest = compute_hmac_sha256_hex(
    key,
    table.concat({ "tag", tostring(session_id or ""), tostring(page or 1), tostring(clean_path or "/") }, "|")
  )
  local tag4 = tag_digest:sub(1, 4)
  if preferred_style == "trace_code" then
    local mac_hex = compute_hmac_sha256_hex(key, "trace_code:" .. tag4)
    return "trace_code", "TC-" .. string.upper(tag4) .. "-" .. string.upper(mac_hex:sub(1, 6))
  end
  local field_name = "reference_id"
  if preferred_style == "external_ref" or preferred_style == "acct_ref" or preferred_style == "reference_id" then
    field_name = preferred_style
  end
  local mac_hex = compute_hmac_sha256_hex(key, "acct_ref:" .. tag4)
  return field_name, "ref_" .. tag4 .. mac_hex:sub(1, 6)
end

function _M.verify_canary_provenance(value, secret_override)
  if type(value) ~= "string" then
    return false, nil
  end
  local v = trim(value)
  local key = (type(secret_override) == "string" and trim(secret_override) ~= "")
    and trim(secret_override)
    or resolve_canary_secret()

  local tag4, mac6 = v:match("^ref_([0-9a-f][0-9a-f][0-9a-f][0-9a-f])([0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])$")
  if tag4 and mac6 then
    local expected = compute_hmac_sha256_hex(key, "acct_ref:" .. tag4):sub(1, 6)
    return expected == mac6, "acct_ref"
  end

  local utag4, umac6 = v:match("^TC%-([0-9A-F][0-9A-F][0-9A-F][0-9A-F])%-([0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F])$")
  if utag4 and umac6 then
    local expected = string.upper(compute_hmac_sha256_hex(key, "trace_code:" .. string.lower(utag4)):sub(1, 6))
    return expected == umac6, "trace_code"
  end

  return false, nil
end

_M.resolve_decoy_schema_profile = resolve_decoy_schema_profile
_M.is_canary_enabled = is_canary_enabled
_M.resolve_canary_secret = resolve_canary_secret
_M.build_canary_provenance = build_canary_provenance

local COUNTERPARTIES = {
  "Meridian Logistics Ltd",
  "Kestrel Cloud Services",
  "Halcyon Freight Group",
  "Boreal Telemetry Systems",
  "Vanguard Settlement Corp",
  "Cairn Data Infrastructure",
  "Solstice Networks",
  "Alder Financial Clearing",
  "Linden Supply Chain",
  "Corvus Maritime Holdings",
}
local RECORD_STATUSES = { "settled", "posted", "active", "pending_review", "reconciled", "archived" }
local CATALOG_STATUSES = { "in_stock", "backordered", "active", "scheduled" }

local function resolve_deterministic_page_state(incoming_cursor, clean_path, optional_seed, secret)
  local tenant_id = resolve_tenant_id()
  if tenant_id == "" then
    tenant_id = "default"
  end
  local daily_bucket = math.floor(now_seconds() / 86400)
  local route_key = tostring(clean_path or "/")
  local page = 1
  local anchor_epoch = nil

  if type(incoming_cursor) == "string" and incoming_cursor ~= "" then
    local decoded_compact = _M.decode_compact_cursor(incoming_cursor, secret, route_key)
    if decoded_compact then
      page = decoded_compact.page
      anchor_epoch = decoded_compact.epoch
    else
      local decoded_sticky = _M.decode_sticky_cursor(incoming_cursor, secret)
      if decoded_sticky then
        page = decoded_sticky.page
        anchor_epoch = math.floor(decoded_sticky.ts_ms / 1000)
      end
    end
  end

  local seed_str = table.concat({
    tenant_id,
    route_key,
    tostring(daily_bucket),
    tostring(optional_seed or ""),
  }, "|")
  local session_digest = compute_keyed_digest(secret, "session|" .. seed_str)
  local session_hex = extend_hex(secret, session_digest, "sid", 24)
  local session_id = "s" .. session_hex:sub(1, 12)

  if not anchor_epoch then
    local b0 = string.byte(session_digest, 1) or 11
    local b1 = string.byte(session_digest, 2) or 29
    anchor_epoch = ((daily_bucket - 1) * 86400) + 43200 + ((b0 * 256 + b1) % 43200)
  end

  local region = _M.resolve_host_region()
  if ngx and type(ngx.ctx) == "table" then
    ngx.ctx.oubliette_page = page
    ngx.ctx.oubliette_anchor_epoch = anchor_epoch
    ngx.ctx.oubliette_session_id = session_id
    ngx.ctx.oubliette_cursor_token = incoming_cursor or ""
  end

  return {
    tenant_id = tenant_id,
    daily_bucket = daily_bucket,
    session_id = session_id,
    session_digest = session_digest,
    page = page,
    anchor_epoch = anchor_epoch,
    ts_ms = anchor_epoch * 1000,
    region = region,
  }
end

--- Build route-specific, deterministic RFC-8259 decoy JSON for /api/v1/records,
--- /api/v1/export/records, and other API routes tailored to DECOY_SCHEMA_PROFILE.
function _M.build_polymorphic_decoy_json(shunt_reason, request_path, optional_seed)
  local raw_uri = tostring(request_path or "/")
  local clean_path = raw_uri:match("^([^?]+)") or "/"
  if clean_path == "" then
    clean_path = "/"
  end
  local incoming_cursor = raw_uri:match("[?&]cursor=([A-Za-z0-9_%-]+)") or ""
  local secret = resolve_cursor_secret()

  local state = resolve_deterministic_page_state(incoming_cursor, clean_path, optional_seed, secret)
  local path_slug = extract_path_slug(clean_path)
  local code_prefix = string.upper(path_slug:gsub("[^a-zA-Z0-9]", "")):sub(1, 4)
  if code_prefix == "" then
    code_prefix = "REC"
  end

  local hop_seed = table.concat({
    "hop",
    state.session_id,
    tostring(state.page),
    clean_path,
    tostring(state.anchor_epoch),
  }, "|")
  local hop_digest = compute_keyed_digest(secret, hop_seed)
  local hop_hex = extend_hex(secret, hop_digest, state.session_id, 64)

  local item_count = compute_page_item_count(secret, state.session_id, state.page, clean_path)
  local start_offset = compute_page_start_offset(secret, state.session_id, state.page, clean_path)

  local sb0 = string.byte(state.session_digest, 1) or 1
  local sb1 = string.byte(state.session_digest, 2) or 2
  local sb2 = string.byte(state.session_digest, 3) or 3

  local next_cursor = _M.encode_compact_cursor(state.page + 1, state.anchor_epoch, secret, clean_path)
  local next_id = hop_hex:sub(1, 12)
  local next_url = _M.build_continuation_url(clean_path, next_cursor, next_id)

  local region = state.region
  local category = path_slug ~= "records" and path_slug or CATEGORIES[(sb1 % #CATEGORIES) + 1]
  local request_ts_ms = (state.anchor_epoch * 1000) - ((state.page - 1) * 300000)
  local generated_at = format_iso_utc_ms(request_ts_ms)

  local esc_cursor = escape_json_string(next_cursor)
  local esc_next = escape_json_string(next_url)
  local esc_clean = escape_json_string(clean_path)
  local esc_region = escape_json_string(region)

  local profile = resolve_decoy_schema_profile()
  local canary_style = (profile == "ledger" or profile == "metrics-series") and "trace_code" or "reference_id"
  if clean_path:find("/export", 1, true) then
    canary_style = "external_ref"
  end
  local canary_field, canary_val = build_canary_provenance(state.session_id, state.page, clean_path, canary_style)
  local canary_json_kv = canary_field
    and ('"' .. canary_field .. '":"' .. escape_json_string(canary_val) .. '",')
    or ""

  -- /api/v1/export/records: distinct export_job manifest vs batch-chunk records on ?part= / ?cursor=
  if clean_path == "/api/v1/export/records" or clean_path:sub(1, 22) == "/api/v1/export/records" then
    local part_param = raw_uri:match("[?&]part=(%d+)")
    if not part_param and incoming_cursor == "" then
      local exp_id = format_base62_id("exp_", hop_digest, 12)
      local row_count = 8400 + ((sb0 * 193 + sb1 * 17) % 14000)
      local byte_size = row_count * (340 + (sb2 % 85))
      local created_at = format_iso_utc_ms((state.anchor_epoch - 184) * 1000)
      local completed_at = format_iso_utc_ms((state.anchor_epoch - 12) * 1000)
      local expires_at = format_iso_utc_ms((state.anchor_epoch + 86400) * 1000)
      local dl_url = "/api/v1/export/records?part=1&cursor=" .. esc_cursor
      return table.concat({
        "{",
        '"id":"', exp_id, '",',
        '"object":"export_job",',
        '"format":"jsonl",',
        '"status":"completed",',
        canary_json_kv,
        '"row_count":', tostring(row_count), ',',
        '"byte_size":', tostring(byte_size), ',',
        '"created_at":"', created_at, '",',
        '"completed_at":"', completed_at, '",',
        '"expires_at":"', expires_at, '",',
        '"checksum_sha256":"', hop_hex:sub(1, 64), '",',
        '"download_url":"', escape_json_string(dl_url), '"',
        "}",
      })
    end

    local part_num = math.max(1, math.floor(tonumber(part_param) or state.page))
    local exp_id = format_base62_id("exp_", state.session_digest, 12)
    local chunk_parts = {}
    for idx = 1, item_count do
      local item_digest = compute_keyed_digest(
        secret,
        table.concat({ "expchunk", state.session_id, tostring(part_num), tostring(idx), clean_path }, "|")
      )
      local ib0 = string.byte(item_digest, 1) or idx
      local ib1 = string.byte(item_digest, 2) or (idx * 3)
      local item_ts_ms = request_ts_ms - (idx * 17321) - ((ib0 * 97 + ib1 * 13) % 8000)
      local created_at = format_iso_utc_ms(item_ts_ms)
      local counterparty = COUNTERPARTIES[((ib0 + idx + part_num) % #COUNTERPARTIES) + 1]
      local currency = CATALOG_CURRENCIES[(ib1 % #CATALOG_CURRENCIES) + 1]
      local whole = 45 + ((ib0 * 37 + ib1 * 11 + idx * 19) % 4200)
      local cents = ((ib0 + ib1 * 3 + idx * 7) % 97) + 1
      local amount = string.format("%d.%02d", whole, cents)
      local status = RECORD_STATUSES[((ib0 + ib1) % #RECORD_STATUSES) + 1]

      chunk_parts[idx] = table.concat({
        '{',
          '"id":"', format_base62_id("rec_", item_digest, 10), '",',
          '"counterparty":"', escape_json_string(counterparty), '",',
          '"currency":"', currency, '",',
          '"amount":', amount, ',',
          '"status":"', status, '",',
          '"created_at":"', created_at, '"',
        '}',
      })
    end
    local next_part_url = "/api/v1/export/records?part=" .. tostring(part_num + 1) .. "&cursor=" .. esc_cursor
    return table.concat({
      "{",
      '"object":"export_chunk",',
      '"export_id":"', exp_id, '",',
      '"part":', tostring(part_num), ',',
      '"format":"jsonl",',
      canary_json_kv,
      '"has_more":true,',
      '"next_cursor":"', esc_cursor, '",',
      '"next_url":"', escape_json_string(next_part_url), '",',
      '"request_timestamp":"', generated_at, '",',
      '"records":[', table.concat(chunk_parts, ","), ']',
      "}",
    })
  end

  if profile == "catalog" then
    local catalog_parts = {}
    for idx = 1, item_count do
      local seq = start_offset + idx
      local item_digest = compute_keyed_digest(
        secret,
        table.concat({ "cat", state.session_id, tostring(state.page), tostring(idx), clean_path }, "|")
      )
      local ib0 = string.byte(item_digest, 1) or idx
      local ib1 = string.byte(item_digest, 2) or (idx * 3)
      local item_ts_ms = request_ts_ms - (idx * 17321) - ((ib0 * 97 + ib1 * 13) % 8000)
      local created_at = format_iso_utc_ms(item_ts_ms)
      local title = CATALOG_TITLES[((ib0 + seq) % #CATALOG_TITLES) + 1]
      local currency = CATALOG_CURRENCIES[(ib1 % #CATALOG_CURRENCIES) + 1]
      local whole = 19 + ((ib0 * 7 + ib1 * 3 + seq) % 480)
      local cents = ((ib0 + ib1 * 5 + idx * 11) % 97) + 1
      local unit_price = string.format("%d.%02d", whole, cents)
      local status = CATALOG_STATUSES[((ib0 + idx) % #CATALOG_STATUSES) + 1]

      catalog_parts[idx] = table.concat({
        '{',
          '"id":"', format_base62_id("itm_", item_digest, 10), '",',
          '"sku":"SKU-', escape_json_string(code_prefix), '-', string.format("%04d", 1000 + seq), '",',
          '"title":"', escape_json_string(title), '",',
          '"category":"', escape_json_string(category), '",',
          '"region":"', esc_region, '",',
          '"currency":"', currency, '",',
          '"unit_price":', unit_price, ',',
          '"status":"', status, '",',
          '"created_at":"', created_at, '"',
        '}',
      })
    end

    return table.concat({
      "{",
      '"object":"list",',
      '"url":"', esc_clean, '",',
      '"request_id":"', format_base62_id("req_", hop_digest, 12), '",',
      canary_json_kv,
      '"region":"', esc_region, '",',
      '"limit":', tostring(item_count), ',',
      '"has_more":true,',
      '"next_cursor":"', esc_cursor, '",',
      '"next_url":"', esc_next, '",',
      '"request_timestamp":"', generated_at, '",',
      '"items":[', table.concat(catalog_parts, ","), ']',
      "}",
    })
  elseif profile == "ledger" then
    local entry_parts = {}
    for idx = 1, item_count do
      local seq = start_offset + idx
      local item_digest = compute_keyed_digest(
        secret,
        table.concat({ "ldg", state.session_id, tostring(state.page), tostring(idx), clean_path }, "|")
      )
      local ib0 = string.byte(item_digest, 1) or idx
      local ib1 = string.byte(item_digest, 2) or (idx * 5)
      local item_ts_ms = request_ts_ms - (idx * 17321) - ((ib0 * 97 + ib1 * 13) % 8000)
      local created_at = format_iso_utc_ms(item_ts_ms)
      local currency = CATALOG_CURRENCIES[(ib0 % #CATALOG_CURRENCIES) + 1]
      local whole = 12 + ((ib0 * 97 + ib1 * 43 + seq * 19) % 8500)
      local cents = ((ib0 * 3 + ib1 + idx * 7) % 97) + 1
      local amount = string.format("%d.%02d", whole, cents)
      local direction = (ib1 % 2 == 0) and "credit" or "debit"
      local entry_status = (ib0 % 6 == 0) and "pending_settlement" or "posted"
      local counterparty = COUNTERPARTIES[((ib0 + seq) % #COUNTERPARTIES) + 1]

      entry_parts[idx] = table.concat({
        '{',
          '"id":"', format_base62_id("ldg_", item_digest, 10), '",',
          '"account_code":"GL-', string.format("%04d", 2000 + ((ib0 + seq) % 900)), '",',
          '"counterparty":"', escape_json_string(counterparty), '",',
          '"region":"', esc_region, '",',
          '"currency":"', currency, '",',
          '"amount":', amount, ',',
          '"direction":"', direction, '",',
          '"status":"', entry_status, '",',
          '"created_at":"', created_at, '"',
        '}',
      })
    end

    return table.concat({
      "{",
      '"object":"list",',
      '"url":"', esc_clean, '",',
      '"request_id":"', format_base62_id("req_", hop_digest, 12), '",',
      canary_json_kv,
      '"region":"', esc_region, '",',
      '"limit":', tostring(item_count), ',',
      '"has_more":true,',
      '"next_cursor":"', esc_cursor, '",',
      '"next_url":"', esc_next, '",',
      '"request_timestamp":"', generated_at, '",',
      '"data":[', table.concat(entry_parts, ","), ']',
      "}",
    })
  end

  -- generic-api & metrics-series list envelope for /api/v1/records and general API routes
  local data_parts = {}
  for idx = 1, item_count do
    local seq = start_offset + idx
    local item_digest = compute_keyed_digest(
      secret,
      table.concat({ "rec", state.session_id, tostring(state.page), tostring(idx), clean_path }, "|")
    )
    local ib0 = string.byte(item_digest, 1) or idx
    local ib1 = string.byte(item_digest, 2) or (idx * 3)
    local item_ts_ms = request_ts_ms - (idx * 17321) - ((ib0 * 97 + ib1 * 13) % 8000)
    local created_at = format_iso_utc_ms(item_ts_ms)
    local counterparty = COUNTERPARTIES[((ib0 + seq) % #COUNTERPARTIES) + 1]
    local currency = CATALOG_CURRENCIES[(ib1 % #CATALOG_CURRENCIES) + 1]
    local whole = 38 + ((ib0 * 53 + ib1 * 17 + seq * 13) % 4900)
    local cents = ((ib0 + ib1 * 7 + idx * 11) % 97) + 1
    local amount = string.format("%d.%02d", whole, cents)
    local item_status = RECORD_STATUSES[((ib0 + ib1 + idx) % #RECORD_STATUSES) + 1]

    data_parts[idx] = table.concat({
      '{',
        '"id":"', format_base62_id("rec_", item_digest, 10), '",',
        '"counterparty":"', escape_json_string(counterparty), '",',
        '"category":"', escape_json_string(category), '",',
        '"region":"', esc_region, '",',
        '"currency":"', currency, '",',
        '"amount":', amount, ',',
        '"status":"', item_status, '",',
        '"revision":', tostring(100 + seq), ',',
        '"created_at":"', created_at, '"',
      '}',
    })
  end

  return table.concat({
    "{",
    '"object":"list",',
    '"url":"', esc_clean, '",',
    '"request_id":"', format_base62_id("req_", hop_digest, 12), '",',
    canary_json_kv,
    '"region":"', esc_region, '",',
    '"limit":', tostring(item_count), ',',
    '"has_more":true,',
    '"next_cursor":"', esc_cursor, '",',
    '"next_url":"', esc_next, '",',
    '"request_timestamp":"', generated_at, '",',
    '"data":[', table.concat(data_parts, ","), ']',
    "}",
  })
end

local function generate_deterministic_csrf_token(state, clean_path, secret)
  local seed = table.concat({
    "csrf-v1",
    tostring(state.tenant_id or "default"),
    tostring(clean_path or "/dashboard"),
    tostring(state.daily_bucket or 0),
    tostring(state.page or 1),
  }, "|")
  local digest = compute_keyed_digest(secret or resolve_cursor_secret(), seed)
  return base64url_encode(digest:sub(1, 24))
end

--- Build a minimal SSO / Workspace Sign-In HTML shell for /dashboard probes.
function _M.build_dashboard_decoy_html(request_path, cursor)
  local raw_uri = tostring(request_path or "/dashboard")
  local clean_path = raw_uri:match("^([^?]+)") or "/dashboard"
  if clean_path == "" or clean_path == "/" then
    clean_path = "/dashboard"
  end

  local secret = resolve_cursor_secret()
  local incoming_cursor = raw_uri:match("[?&]cursor=([A-Za-z0-9_%-]+)") or ""
  local state = resolve_deterministic_page_state(incoming_cursor, clean_path, nil, secret)
  local brand_name = resolve_decoy_brand_name()
  local state_token = (type(cursor) == "string" and trim(cursor) ~= "")
    and trim(cursor)
    or _M.encode_compact_cursor(state.page + 1, state.anchor_epoch, secret, clean_path)

  local csrf_token = generate_deterministic_csrf_token(state, clean_path, secret)
  local _, canary_val = build_canary_provenance(state.session_id, state.page, clean_path, "reference_id")
  local canary_input = canary_val
    and ('\n      <input type="hidden" name="reference_id" value="' .. escape_html(canary_val) .. '">')
    or ""
  local safe_brand = escape_html(brand_name)
  local safe_csrf = escape_html(csrf_token)
  local safe_state = escape_html(state_token)
  local safe_path = escape_html(clean_path)
  local safe_region = escape_html(state.region)

  return table.concat({
    "<!DOCTYPE html>",
    '<html lang="en-GB">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1">',
    "  <title>" .. safe_brand .. " — Sign In</title>",
    "</head>",
    "<body>",
    '  <main data-region="' .. safe_region .. '">',
    "    <h1>" .. safe_brand .. "</h1>",
    "    <p>Sign in with your workspace credentials or single sign-on provider to continue.</p>",
    '    <form method="post" action="/auth/session">',
    '      <input type="hidden" name="csrf_token" value="' .. safe_csrf .. '">',
    '      <input type="hidden" name="state" value="' .. safe_state .. '">',
    '      <input type="hidden" name="return_to" value="' .. safe_path .. '">' .. canary_input,
    "      <div>",
    '        <label for="email">Work email</label>',
    '        <input id="email" name="email" type="email" autocomplete="username" required>',
    "      </div>",
    "      <div>",
    '        <label for="password">Password</label>',
    '        <input id="password" name="password" type="password" autocomplete="current-password" required>',
    "      </div>",
    '      <button type="submit">Sign in</button>',
    "    </form>",
    '    <p><a href="/auth/sso?state=' .. safe_state .. '">Continue with SSO</a></p>',
    '    <p class="meta">Region: ' .. safe_region .. "</p>",
    "  </main>",
    "</body>",
    "</html>",
  }, "\n")
end

--- Build a route-specific /telemetry JSON response according to TELEMETRY_DECOY_STYLE:
--- "status-summary" (default), "auth-shell", or "metrics-stub".
function _M.build_telemetry_decoy_json(request_path, cursor)
  local raw_uri = tostring(request_path or "/telemetry")
  local clean_path = raw_uri:match("^([^?]+)") or "/telemetry"
  if clean_path == "" or clean_path == "/" then
    clean_path = "/telemetry"
  end

  local secret = resolve_cursor_secret()
  local incoming_cursor = raw_uri:match("[?&]cursor=([A-Za-z0-9_%-]+)") or ""
  local state = resolve_deterministic_page_state(incoming_cursor, clean_path, nil, secret)
  local style = resolve_telemetry_decoy_style()
  local brand_name = resolve_decoy_brand_name()
  local service_name = slugify_service_name(brand_name)
  local api_version = resolve_decoy_api_version()
  local checked_at = format_iso_utc_ms(state.anchor_epoch * 1000)

  local canary_field, canary_val = build_canary_provenance(state.session_id, state.page, clean_path, "trace_code")
  local canary_json_kv = canary_field
    and ('"' .. canary_field .. '":"' .. escape_json_string(canary_val) .. '",')
    or ""

  if style == "auth-shell" then
    return table.concat({
      "{",
      '"service":"', escape_json_string(service_name), '",',
      '"status":"authentication_required",',
      canary_json_kv,
      '"sso_enabled":true,',
      '"login_url":"/dashboard",',
      '"region":"', escape_json_string(state.region), '",',
      '"api_version":"', escape_json_string(api_version), '",',
      '"checked_at":"', checked_at, '"',
      "}",
    })
  elseif style == "status-summary" then
    local b0 = string.byte(state.session_digest, 1) or 12
    local build_num = 1 + (b0 % 9)
    local build_str = "2026.04.18-r" .. tostring(build_num)
    return table.concat({
      "{",
      '"service":"', escape_json_string(service_name), '",',
      '"status":"operational",',
      canary_json_kv,
      '"region":"', escape_json_string(state.region), '",',
      '"api_version":"', escape_json_string(api_version), '",',
      '"uptime_pct":99.98,',
      '"build":"', build_str, '",',
      '"checked_at":"', checked_at, '"',
      "}",
    })
  end

  local next_cursor = (type(cursor) == "string" and trim(cursor) ~= "")
    and trim(cursor)
    or _M.encode_compact_cursor(state.page + 1, state.anchor_epoch, secret, clean_path)

  local digest = compute_keyed_digest(
    secret,
    table.concat({
      "metrics",
      state.session_id,
      tostring(state.page),
      tostring(state.anchor_epoch),
      clean_path,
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
  local generated_at = format_iso_utc_ms((state.anchor_epoch * 1000) - ((state.page - 1) * 300000))

  return table.concat({
    "{",
    '"service":"', escape_json_string(service_name), '",',
    '"status":"operational",',
    canary_json_kv,
    '"region":"', escape_json_string(state.region), '",',
    '"api_version":"', escape_json_string(api_version), '",',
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

local function parse_url_parts(raw_url)
  local url = trim(raw_url)
  if url == "" then
    return nil
  end
  local scheme, rest = url:match("^([a-zA-Z][a-zA-Z0-9+.-]*)://(.+)$")
  if not scheme or not rest then
    return nil
  end
  scheme = string.lower(scheme)
  local host_port, path = rest:match("^([^/]+)(/.*)$")
  if not host_port then
    host_port = rest
    path = ""
  end
  local host = host_port:gsub(":%d+$", "")
  local port_str = host_port:match(":(%d+)$")
  local port = tonumber(port_str) or (scheme == "https" and 443 or 80)
  return {
    scheme = scheme,
    host = host,
    host_port = host_port,
    port = port,
    path = path,
  }
end

local function is_cloudflare_access_url(raw_location)
  if type(raw_location) ~= "string" or trim(raw_location) == "" then
    return false
  end
  local parsed = parse_url_parts(raw_location)
  local loc_host = parsed and string.lower(parsed.host) or ""
  if loc_host == "" then
    return false
  end
  return loc_host == "cloudflareaccess.com" or loc_host:sub(-19) == ".cloudflareaccess.com"
end

--- Architecture 1 Zero Trust: Resolve optional CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET
--- (uppercase env vars only). Attached ONLY on verified ORIGIN_URL requests when both are non-empty.
function _M.get_origin_access_config()
  local cf_id = trim(os.getenv("CF_ACCESS_CLIENT_ID") or "")
  local cf_secret = trim(os.getenv("CF_ACCESS_CLIENT_SECRET") or "")
  local has_auth = (cf_id ~= "" and cf_secret ~= "")

  if (cf_id ~= "") ~= (cf_secret ~= "") then
    local missing_var = (cf_id ~= "") and "CF_ACCESS_CLIENT_SECRET" or "CF_ACCESS_CLIENT_ID"
    if not _logged_incomplete_access[missing_var] then
      _logged_incomplete_access[missing_var] = true
      if ngx and type(ngx.log) == "function" then
        local warn_level = ngx.WARN or 5
        ngx.log(warn_level, encode_structured_log({
          event = "oubliette_incomplete_origin_access_config",
          missing_var = missing_var,
          warning = "Both CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET must be set to enable Cloudflare Access service token auth; omitting Access headers.",
        }))
      end
    end
  end

  return {
    cf_access_client_id = cf_id,
    cf_access_client_secret = cf_secret,
    has_origin_access_auth = has_auth,
  }
end

local function strip_cf_access_client_headers()
  if not ngx or not ngx.req then
    return
  end
  if type(ngx.req.get_headers) == "function" then
    local ok, raw_headers = pcall(ngx.req.get_headers, 0, true)
    if ok and type(raw_headers) == "table" then
      for name, _ in pairs(raw_headers) do
        if type(name) == "string" and string.lower(name):sub(1, 17) == "cf-access-client-" then
          ngx.req.clear_header(name)
        end
      end
    end
  end
  ngx.req.clear_header("CF-Access-Client-Id")
  ngx.req.clear_header("CF-Access-Client-Secret")
end

local function check_origin_access_rejection()
  if not ngx or type(ngx.ctx) ~= "table" or ngx.ctx.oubliette_routed_to ~= "origin" then
    return
  end
  local status = tonumber(ngx.status) or 0
  local access_cfg = _M.get_origin_access_config()
  local location = ""
  if ngx.header then
    location = ngx.header["Location"] or ngx.header["location"] or ""
    if type(location) == "table" then
      location = location[1] or ""
    end
  end
  if location == "" and ngx.resp and type(ngx.resp.get_headers) == "function" then
    local ok, resp_headers = pcall(ngx.resp.get_headers, 0, true)
    if ok and type(resp_headers) == "table" then
      for k, v in pairs(resp_headers) do
        if type(k) == "string" and string.lower(k) == "location" then
          location = type(v) == "table" and (v[1] or "") or tostring(v or "")
          break
        end
      end
    end
  end

  local is_redirect = (status == 301 or status == 302 or status == 303 or status == 307 or status == 308)
    and is_cloudflare_access_url(location)
  local is_rejected = access_cfg.has_origin_access_auth and (status == 401 or status == 403)

  if is_redirect or is_rejected then
    local origin_key = tostring(ngx.var and ngx.var.oubliette_upstream_host or "origin")
    if not _logged_origin_access_rejected[origin_key] then
      _logged_origin_access_rejected[origin_key] = true
      if type(ngx.log) == "function" then
        local warn_level = ngx.WARN or 5
        ngx.log(warn_level, encode_structured_log({
          event = "oubliette_origin_access_rejected",
          origin = origin_key,
          status = status,
          has_service_token = access_cfg.has_origin_access_auth,
          warning = "Origin Cloudflare Access rejected or redirected the request. Verify CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET match a valid Service Auth policy (required under post-October 5, 2026 strict service token auth).",
        }))
      end
    end
  end
end

local function compute_ratelimit_remaining(path, page)
  local cursor_tok = (ngx and type(ngx.ctx) == "table" and tostring(ngx.ctx.oubliette_cursor_token or "")) or ""
  local sess_id = (ngx and type(ngx.ctx) == "table" and tostring(ngx.ctx.oubliette_session_id or "")) or ""
  local remote_addr = (ngx and ngx.var and tostring(ngx.var.remote_addr or "")) or ""
  local seed = table.concat({ "rl", tostring(path or "/"), cursor_tok, sess_id, remote_addr, tostring(page or 1) }, "|")
  local digest = compute_keyed_digest(resolve_cursor_secret(), seed)
  local b0 = string.byte(digest, 1) or 7
  local used = (b0 % 37) + math.max(1, math.floor(tonumber(page) or 1))
  return math.max(1, DEFAULT_RATE_LIMIT - used)
end

local function is_no_store_route(normalized_path, raw_uri)
  if path_matches_entry(normalized_path, "/dashboard") or normalized_path:sub(1, 5) == "/auth" then
    return true
  end
  if normalized_path == "/api/v1/export/records" or normalized_path:sub(1, 22) == "/api/v1/export/records" then
    local uri = tostring(raw_uri or "")
    if uri:match("[?&]part=") or uri:match("[?&]cursor=") then
      return true
    end
  end
  if path_matches_entry(normalized_path, "/telemetry") and resolve_telemetry_decoy_style() == "auth-shell" then
    return true
  end
  return false
end

local function apply_decoy_body_headers(normalized_path, raw_uri, body)
  if not ngx or not ngx.header then
    return
  end
  if type(body) == "string" and body ~= "" then
    ngx.header["ETag"] = '"' .. sha256_hex(body):sub(1, 24) .. '"'
  end
  local anchor_sec = (ngx and type(ngx.ctx) == "table" and tonumber(ngx.ctx.oubliette_anchor_epoch)) or now_seconds()
  ngx.header["Last-Modified"] = os.date("!%a, %d %b %Y %H:%M:%S GMT", math.floor(anchor_sec))
  if is_no_store_route(normalized_path, raw_uri) then
    ngx.header["Cache-Control"] = "no-store"
  else
    ngx.header["Cache-Control"] = "private, max-age=15"
  end
  if path_matches_entry(normalized_path, "/dashboard") then
    ngx.header["X-Frame-Options"] = "DENY"
    ngx.header["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    ngx.header["Referrer-Policy"] = "no-referrer"
  end
end

local function maybe_apply_latency_jitter()
  local max_ms = resolve_decoy_latency_jitter_ms()
  if max_ms <= 0 or not ngx or type(ngx.sleep) ~= "function" then
    return
  end
  local seed = tostring(now_ms()) .. "|" .. tostring(decoy_sequence)
  local digest = compute_keyed_digest(resolve_cursor_secret(), seed)
  local b0 = string.byte(digest, 1) or 1
  local b1 = string.byte(digest, 2) or 1
  local jitter_ms = ((b0 * 256 + b1) % max_ms) + 1
  pcall(ngx.sleep, jitter_ms / 1000)
end

--- Strip all egress X-Oubliette-* headers and set realistic OpenResty/app response headers
--- without overriding headers already supplied by upstream or route handlers.
function _M.apply_egress_headers()
  check_origin_access_rejection()
  _M.strip_egress_headers()

  if not ngx or not ngx.header then
    return
  end

  if not has_response_header("X-Request-Id") then
    ngx.header["X-Request-Id"] = generate_request_id()
  end

  local path = normalize_request_path()
  local raw_uri = (ngx and ngx.var and ngx.var.request_uri) or path
  local is_public_dir = (path == "/robots.txt" or path == "/lure")

  if not is_public_dir then
    if not has_response_header("RateLimit-Limit") then
      ngx.header["RateLimit-Limit"] = tostring(DEFAULT_RATE_LIMIT)
    end
    if not has_response_header("RateLimit-Remaining") then
      local page = 1
      if ngx and type(ngx.ctx) == "table" and tonumber(ngx.ctx.oubliette_page) then
        page = math.max(1, math.floor(tonumber(ngx.ctx.oubliette_page)))
      end
      ngx.header["RateLimit-Remaining"] = tostring(compute_ratelimit_remaining(path, page))
    end
    if not has_response_header("RateLimit-Reset") then
      local now_sec = (ngx and type(ngx.time) == "function" and ngx.time()) or now_seconds()
      local reset_epoch = (math.floor(now_sec / 60) + 1) * 60
      ngx.header["RateLimit-Reset"] = tostring(reset_epoch)
    end
  end

  if not has_response_header("Vary") then
    ngx.header["Vary"] = "Accept-Encoding, Authorization"
  end

  if not has_response_header("X-Api-Version") then
    ngx.header["X-Api-Version"] = resolve_decoy_api_version()
  end

  if not has_response_header("X-Content-Type-Options") then
    ngx.header["X-Content-Type-Options"] = "nosniff"
  end

  if not has_response_header("Cache-Control") then
    if is_public_dir then
      ngx.header["Cache-Control"] = "public, max-age=300"
    elseif is_no_store_route(path, raw_uri) then
      ngx.header["Cache-Control"] = "no-store"
    else
      ngx.header["Cache-Control"] = "private, max-age=15"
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
  local body = build_lure_html(resolve_decoy_brand_name())
  ngx.status = ngx.HTTP_OK
  ngx.header["Content-Type"] = "text/html; charset=utf-8"
  ngx.header["Cache-Control"] = "public, max-age=300"
  _M.strip_egress_headers()
  _M.apply_egress_headers()
  local method = (ngx and ngx.req and type(ngx.req.get_method) == "function" and ngx.req.get_method()) or "GET"
  if method ~= "HEAD" then
    if ngx.print then
      ngx.print(body)
    elseif ngx.say then
      ngx.say(body)
    end
  end
  return ngx.exit(ngx.HTTP_OK)
end

--- Neutral paginated fallback for upstream errors (proxy_intercept_errors on).
function _M.build_neutral_paginated_fallback(request_path)
  local clean_path = normalize_path_entry(request_path or "/")
  if clean_path == "" then
    clean_path = "/"
  end
  local secret = resolve_cursor_secret()
  local daily_bucket = math.floor(now_seconds() / 86400)
  local anchor_epoch = (daily_bucket - 1) * 86400 + 43200
  local next_token = _M.encode_compact_cursor(1, anchor_epoch, secret, clean_path)
  local canary_field, canary_val = build_canary_provenance("fallback", 1, clean_path, "reference_id")
  local canary_json_kv = canary_field
    and ('"' .. canary_field .. '":"' .. escape_json_string(canary_val) .. '",')
    or ""
  return table.concat({
    "{",
    '"object":"list",',
    '"url":"', escape_json_string(clean_path), '",',
    canary_json_kv,
    '"data":[],',
    '"has_more":false,',
    '"next_cursor":"', escape_json_string(next_token), '"',
    "}",
  })
end

--- Fail-closed embedded 200 OK route-shaped decoy fallback helper.
function _M.fallback_trap(shunt_reason)
  maybe_apply_latency_jitter()
  local normalized_path = normalize_request_path()
  local raw_uri = (ngx and ngx.var and ngx.var.request_uri) or normalized_path

  ngx.status = ngx.HTTP_OK

  if path_matches_entry(normalized_path, "/dashboard") then
    local body = _M.build_dashboard_decoy_html(raw_uri)
    ngx.header["Content-Type"] = "text/html; charset=utf-8"
    apply_decoy_body_headers(normalized_path, raw_uri, body)
    _M.strip_egress_headers()
    _M.apply_egress_headers()
    ngx.say(body)
    return ngx.exit(ngx.HTTP_OK)
  end

  if path_matches_entry(normalized_path, "/telemetry") then
    local body = _M.build_telemetry_decoy_json(raw_uri)
    ngx.header["Content-Type"] = "application/json; charset=utf-8"
    apply_decoy_body_headers(normalized_path, raw_uri, body)
    _M.strip_egress_headers()
    _M.apply_egress_headers()
    ngx.say(body)
    return ngx.exit(ngx.HTTP_OK)
  end

  local body
  if shunt_reason == "upstream_error_shunted" then
    body = _M.build_neutral_paginated_fallback(raw_uri)
  else
    body = _M.build_polymorphic_decoy_json(shunt_reason, raw_uri)
  end
  ngx.header["Content-Type"] = "application/json; charset=utf-8"
  apply_decoy_body_headers(normalized_path, raw_uri, body)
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

local function resolve_authorized_tokens()
  return resolve_oubliette_keys().authorized_tokens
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

local function parse_ipv4(ip_str)
  local a, b, c, d = tostring(ip_str or ""):match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
  if not a or a > 255 or b > 255 or c > 255 or d > 255 then
    return nil
  end
  return { a, b, c, d }
end

local function expand_ipv6(ip_str)
  local s = trim(tostring(ip_str or ""))
  if s == "" or s:find("[^0-9a-fA-F:]") then
    return nil
  end
  local double_idx = s:find("::", 1, true)
  local left_parts = {}
  local right_parts = {}
  if double_idx then
    if s:find("::", double_idx + 2, true) then
      return nil
    end
    local left_str = s:sub(1, double_idx - 1)
    local right_str = s:sub(double_idx + 2)
    if left_str ~= "" then
      for seg in left_str:gmatch("([^:]+)") do
        if #seg > 4 then return nil end
        left_parts[#left_parts + 1] = tonumber(seg, 16)
      end
    end
    if right_str ~= "" then
      for seg in right_str:gmatch("([^:]+)") do
        if #seg > 4 then return nil end
        right_parts[#right_parts + 1] = tonumber(seg, 16)
      end
    end
    local missing = 8 - (#left_parts + #right_parts)
    if missing < 0 then return nil end
    local groups = {}
    for _, v in ipairs(left_parts) do groups[#groups + 1] = v end
    for _ = 1, missing do groups[#groups + 1] = 0 end
    for _, v in ipairs(right_parts) do groups[#groups + 1] = v end
    return groups
  else
    local groups = {}
    for seg in s:gmatch("([^:]+)") do
      if #seg > 4 then return nil end
      groups[#groups + 1] = tonumber(seg, 16)
    end
    if #groups ~= 8 then return nil end
    return groups
  end
end

local function ip_in_cidr(ip_str, cidr_str)
  local cidr = trim(tostring(cidr_str or ""))
  if cidr == "" then
    return false
  end
  local net_str, prefix_str = cidr:match("^([^/]+)/(%d+)$")
  if not net_str then
    net_str = cidr
    prefix_str = nil
  end

  local ip4 = parse_ipv4(ip_str)
  local net4 = parse_ipv4(net_str)
  if ip4 and net4 then
    local prefix = tonumber(prefix_str) or 32
    if prefix < 0 or prefix > 32 then return false end
    local full_bytes = math.floor(prefix / 8)
    for i = 1, full_bytes do
      if ip4[i] ~= net4[i] then return false end
    end
    local rem = prefix % 8
    if rem > 0 then
      local shift = POW2[8 - rem]
      if math.floor(ip4[full_bytes + 1] / shift) ~= math.floor(net4[full_bytes + 1] / shift) then
        return false
      end
    end
    return true
  end

  local ip6 = expand_ipv6(ip_str)
  local net6 = expand_ipv6(net_str)
  if ip6 and net6 then
    local prefix = tonumber(prefix_str) or 128
    if prefix < 0 or prefix > 128 then return false end
    local full_groups = math.floor(prefix / 16)
    for i = 1, full_groups do
      if ip6[i] ~= net6[i] then return false end
    end
    local rem = prefix % 16
    if rem > 0 then
      local shift = POW2[16 - rem]
      if math.floor(ip6[full_groups + 1] / shift) ~= math.floor(net6[full_groups + 1] / shift) then
        return false
      end
    end
    return true
  end

  return false
end

_M.ip_in_cidr = ip_in_cidr

local function is_verified_crawler()
  local cidrs_csv = trim(resolve_setting("oubliette_verified_crawler_cidrs", "VERIFIED_CRAWLER_CIDRS", ""))
  if cidrs_csv == "" then
    return false
  end
  local client_ip = trim((ngx and ngx.var and ngx.var.remote_addr) or "")
  if client_ip == "" then
    return false
  end
  for cidr in string.gmatch(cidrs_csv, "[^,]+") do
    if ip_in_cidr(client_ip, cidr) then
      return true
    end
  end
  return false
end

local function is_shunt_html_navigation_enabled()
  local raw = resolve_setting("oubliette_shunt_html_navigation", "SHUNT_HTML_NAVIGATION", "false")
  local lowered = string.lower(trim(raw))
  return lowered == "true" or lowered == "1" or lowered == "yes" or lowered == "on"
end

local function is_html_navigation_request()
  if not ngx or not ngx.req then
    return false
  end
  local method = (type(ngx.req.get_method) == "function" and ngx.req.get_method()) or "GET"
  if method ~= "GET" and method ~= "HEAD" then
    return false
  end
  local headers = (type(ngx.req.get_headers) == "function" and ngx.req.get_headers(0, true)) or {}
  local sec_fetch_mode = ""
  local accept = ""
  for k, v in pairs(headers) do
    if type(k) == "string" then
      local kl = string.lower(k)
      local val = type(v) == "table" and (v[1] or "") or tostring(v or "")
      if kl == "sec-fetch-mode" then
        sec_fetch_mode = string.lower(trim(val))
      elseif kl == "accept" then
        accept = string.lower(val)
      end
    end
  end
  if sec_fetch_mode == "navigate" then
    return true
  end
  if accept:find("text/html", 1, true) and not accept:find("application/json", 1, true) then
    return true
  end
  return false
end

local function has_valid_cf_access_jwt()
  local jwt = ""
  if ngx and ngx.var and type(ngx.var.http_cf_access_jwt_assertion) == "string" then
    jwt = trim(ngx.var.http_cf_access_jwt_assertion)
  end
  if jwt == "" and ngx and ngx.req and type(ngx.req.get_headers) == "function" then
    local ok, headers = pcall(ngx.req.get_headers, 0, true)
    if ok and type(headers) == "table" then
      for k, v in pairs(headers) do
        if type(k) == "string" and string.lower(k) == "cf-access-jwt-assertion" then
          jwt = trim(type(v) == "table" and (v[1] or "") or tostring(v or ""))
          break
        end
      end
    end
  end
  if jwt == "" then
    return false
  end
  local h_b64, p_b64, s_b64 = jwt:match("^([A-Za-z0-9_-]+)%.([A-Za-z0-9_-]+)%.([A-Za-z0-9_-]+)$")
  if not h_b64 or not p_b64 or not s_b64 then
    return false
  end
  local p_json = base64url_decode(p_b64)
  if type(p_json) ~= "string" or p_json == "" then
    return false
  end
  if ok_cjson and cjson and type(cjson.decode) == "function" then
    local ok, claims = pcall(cjson.decode, p_json)
    if not ok or type(claims) ~= "table" then
      return false
    end
    if type(claims.exp) == "number" and claims.exp <= now_seconds() then
      return false
    end
  end
  return true
end

_M.has_valid_cf_access_jwt = has_valid_cf_access_jwt

local function resolve_edge_max_shunt_rps()
  local raw = trim(resolve_setting("oubliette_edge_max_shunt_rps", "EDGE_MAX_SHUNT_RPS", tostring(DEFAULT_EDGE_MAX_SHUNT_RPS)))
  local parsed = tonumber(raw)
  if not parsed then
    return DEFAULT_EDGE_MAX_SHUNT_RPS
  end
  parsed = math.floor(parsed)
  if parsed < 0 then
    return DEFAULT_EDGE_MAX_SHUNT_RPS
  end
  return parsed
end

local function check_shunt_rate_limit()
  local limit = resolve_edge_max_shunt_rps()
  if limit == 0 then
    return true
  end
  local sec = now_seconds()
  if ngx and ngx.shared and ngx.shared.oubliette_ratelimit then
    local dict = ngx.shared.oubliette_ratelimit
    local key = "shunt:" .. tostring(sec)
    local new_val, _ = dict:incr(key, 1, 0, 2)
    if type(new_val) == "number" then
      return new_val <= limit
    end
  end
  if _worker_shunt_window.sec ~= sec then
    _worker_shunt_window.sec = sec
    _worker_shunt_window.count = 0
  end
  _worker_shunt_window.count = _worker_shunt_window.count + 1
  return _worker_shunt_window.count <= limit
end

_M.check_shunt_rate_limit = check_shunt_rate_limit

local function emit_rate_limited()
  local status = (ngx and ngx.HTTP_TOO_MANY_REQUESTS) or 429
  ngx.status = status
  ngx.header["Retry-After"] = "1"
  ngx.header["Content-Type"] = "application/json; charset=utf-8"
  ngx.header["Cache-Control"] = "no-store"
  _M.strip_egress_headers()
  _M.apply_egress_headers()
  ngx.say('{"error":"rate_limit_exceeded","retry_after":1}')
  return ngx.exit(status)
end

local function hash_client_ip_daily(client_ip, secret)
  local day_key = os.date("!%Y-%m-%d", now_seconds())
  local salt_key = tostring(secret or "")
  if salt_key == "" then
    salt_key = get_ephemeral_cursor_secret()
  end
  local daily_salt = sha256_hex("oubliette-daily-ip-salt:" .. day_key .. ":" .. salt_key)
  return sha256_hex(daily_salt .. ":" .. tostring(client_ip or ""))
end

_M.hash_client_ip_daily = hash_client_ip_daily

--- Scrub PII from request metadata before telemetry emission:
--- strips Cookie, Set-Cookie, Authorization, Proxy-Authorization, CF-Access-Client-*,
--- body, raw query values (sorted keys only), and hashes client IP with daily-rotated salt.
function _M.scrub_telemetry_request(action, reason, mode_info, raw_headers_override, raw_query_override, client_ip_override)
  local keys = resolve_oubliette_keys()
  local headers_in = raw_headers_override
  if not headers_in and ngx and ngx.req and type(ngx.req.get_headers) == "function" then
    local ok, h = pcall(ngx.req.get_headers, 0, true)
    if ok and type(h) == "table" then
      headers_in = h
    end
  end
  headers_in = headers_in or {}

  local safe_headers = {}
  for name, val in pairs(headers_in) do
    if type(name) == "string" then
      local lower = string.lower(name)
      local is_sensitive = (
        lower == "cookie"
        or lower == "set-cookie"
        or lower == "authorization"
        or lower == "proxy-authorization"
        or lower:sub(1, 17) == "cf-access-client-"
      )
      if not is_sensitive then
        safe_headers[lower] = type(val) == "table" and tostring(val[1] or "") or tostring(val or "")
      end
    end
  end

  local raw_query = raw_query_override
  if raw_query == nil and ngx and ngx.var then
    raw_query = ngx.var.args or ""
    if raw_query == "" and type(ngx.var.request_uri) == "string" then
      local q = ngx.var.request_uri:match("%?(.+)$")
      raw_query = q or ""
    end
  end
  raw_query = tostring(raw_query or "")

  local query_keys = {}
  local seen_qkeys = {}
  for pair in raw_query:gmatch("[^&]+") do
    local k = pair:match("^([^=]+)")
    if k and k ~= "" and not seen_qkeys[k] then
      seen_qkeys[k] = true
      query_keys[#query_keys + 1] = k
    end
  end
  table.sort(query_keys)

  local client_ip = client_ip_override
  if client_ip == nil and ngx and ngx.var then
    client_ip = ngx.var.remote_addr or ""
  end

  local method = (ngx and ngx.req and type(ngx.req.get_method) == "function" and ngx.req.get_method()) or "GET"
  local path = normalize_request_path()
  local mode = (type(mode_info) == "table" and mode_info.effective_mode) or DEFAULT_MODE

  return {
    plugin = "nginx-lua",
    plugin_version = _M.VERSION,
    tenant_id = keys.sisu_tenant_id,
    mode = mode,
    action = tostring(action or "pass"),
    reason = tostring(reason or ""),
    method = method,
    path = path,
    query_keys = query_keys,
    client_ip_hash = hash_client_ip_daily(client_ip or "", keys.oubliette_cursor_secret),
    headers = safe_headers,
    timestamp_ms = now_ms(),
  }
end

function _M.sign_telemetry_payload(body_json, secret, timestamp, nonce)
  local body_str = tostring(body_json or "")
  local ts_str = tostring(timestamp or now_seconds())
  local nonce_str = tostring(nonce or "")
  local body_sha256 = sha256_hex(body_str)
  local signing_input = ts_str .. "." .. nonce_str .. "." .. body_sha256
  local signature = compute_hmac_sha256_hex(secret, signing_input)
  return signature, body_sha256
end

local function encode_telemetry_json(event_payload)
  if ok_cjson and cjson and type(cjson.encode) == "function" then
    local ok, encoded = pcall(cjson.encode, event_payload)
    if ok and type(encoded) == "string" then
      return encoded
    end
  end
  local qk_parts = {}
  for i, k in ipairs(event_payload.query_keys or {}) do
    qk_parts[i] = '"' .. escape_json_string(k) .. '"'
  end
  local hdr_parts = {}
  for k, v in pairs(event_payload.headers or {}) do
    hdr_parts[#hdr_parts + 1] = '"' .. escape_json_string(k) .. '":"' .. escape_json_string(v) .. '"'
  end
  table.sort(hdr_parts)
  return table.concat({
    "{",
    '"plugin":"', escape_json_string(event_payload.plugin), '",',
    '"plugin_version":"', escape_json_string(event_payload.plugin_version), '",',
    '"tenant_id":"', escape_json_string(event_payload.tenant_id), '",',
    '"mode":"', escape_json_string(event_payload.mode), '",',
    '"action":"', escape_json_string(event_payload.action), '",',
    '"reason":"', escape_json_string(event_payload.reason), '",',
    '"method":"', escape_json_string(event_payload.method), '",',
    '"path":"', escape_json_string(event_payload.path), '",',
    '"query_keys":[', table.concat(qk_parts, ","), "],",
    '"client_ip_hash":"', escape_json_string(event_payload.client_ip_hash), '",',
    '"headers":{', table.concat(hdr_parts, ","), "},",
    '"timestamp_ms":', tostring(event_payload.timestamp_ms or 0),
    "}",
  })
end

local function send_telemetry_timer(premature, sandbox_url, tenant_id, ingest_secret, body_json)
  if premature then
    return
  end
  local parsed = parse_url_parts(sandbox_url)
  if not parsed then
    return
  end
  local target_path = (parsed.path ~= "" and parsed.path:gsub("/+$", "") or "") .. "/api/v1/ingest/events"
  local ts = tostring(now_seconds())
  local nonce = string.sub(sha256_hex("nonce:" .. ts .. ":" .. generate_request_id()), 1, 24)
  local signature = _M.sign_telemetry_payload(body_json, ingest_secret, ts, nonce)

  if ok_resty_http and resty_http then
    local httpc = resty_http.new()
    httpc:set_timeout(3000)
    local ok, err = httpc:request_uri(sandbox_url:gsub("/+$", "") .. "/api/v1/ingest/events", {
      method = "POST",
      body = body_json,
      headers = {
        ["Content-Type"] = "application/json",
        ["X-SiSu-Tenant-Id"] = tenant_id,
        ["X-SiSu-Timestamp"] = ts,
        ["X-SiSu-Nonce"] = nonce,
        ["X-SiSu-Signature"] = signature,
      },
      ssl_verify = true,
    })
    if not ok and ngx and type(ngx.log) == "function" then
      ngx.log(ngx.DEBUG or 7, "oubliette telemetry http error: ", tostring(err))
    end
    return
  end

  if ngx and ngx.socket and type(ngx.socket.tcp) == "function" then
    local sock = ngx.socket.tcp()
    sock:settimeout(3000)
    local ok, err = sock:connect(parsed.host, parsed.port)
    if not ok then
      return
    end
    if parsed.scheme == "https" then
      local ssl_ok = sock:sslhandshake(nil, parsed.host, true)
      if not ssl_ok then
        sock:close()
        return
      end
    end
    local req = table.concat({
      "POST " .. target_path .. " HTTP/1.1\r\n",
      "Host: " .. parsed.host_port .. "\r\n",
      "Content-Type: application/json\r\n",
      "Content-Length: " .. tostring(#body_json) .. "\r\n",
      "X-SiSu-Tenant-Id: " .. tenant_id .. "\r\n",
      "X-SiSu-Timestamp: " .. ts .. "\r\n",
      "X-SiSu-Nonce: " .. nonce .. "\r\n",
      "X-SiSu-Signature: " .. signature .. "\r\n",
      "Connection: close\r\n\r\n",
      body_json,
    })
    sock:send(req)
    sock:close()
  end
end

local function dispatch_telemetry_async(action, reason, mode_info)
  local ingest_secret = trim(resolve_setting("sisu_ingest_secret", "SISU_INGEST_SECRET", ""))
  if ingest_secret == "" then
    return false
  end
  local keys = resolve_oubliette_keys()
  local tenant_id = keys.sisu_tenant_id
  if tenant_id == "" then
    return false
  end
  local sandbox_url = trim(resolve_setting("oubliette_sandbox_url", "SANDBOX_URL", DEFAULT_SANDBOX_URL))
  if sandbox_url == "" then
    sandbox_url = DEFAULT_SANDBOX_URL
  end
  local event_payload = _M.scrub_telemetry_request(action, reason, mode_info)
  local body_json = encode_telemetry_json(event_payload)
  if ngx and ngx.timer and type(ngx.timer.at) == "function" then
    pcall(ngx.timer.at, 0, send_telemetry_timer, sandbox_url, tenant_id, ingest_secret, body_json)
    return true
  end
  return false
end

local function route_to_origin(attach_layer_header, action_name, reason, mode_info)
  local origin_url = trim(resolve_setting("oubliette_origin_url", "ORIGIN_URL", ""))
  local parsed_origin = origin_url ~= "" and parse_url_parts(origin_url) or nil

  if parsed_origin then
    ngx.var.oubliette_upstream = parsed_origin.host_port
    ngx.var.oubliette_upstream_scheme = parsed_origin.scheme
    ngx.var.oubliette_upstream_host = parsed_origin.host
  else
    ngx.var.oubliette_upstream = "production_origin"
    ngx.var.oubliette_upstream_scheme = "http"
    ngx.var.oubliette_upstream_host = (ngx and ngx.var and ngx.var.host) or ""
  end

  if ngx and type(ngx.ctx) == "table" then
    ngx.ctx.oubliette_routed_to = "origin"
  end

  local access_cfg = _M.get_origin_access_config()
  if access_cfg.has_origin_access_auth then
    ngx.req.set_header("CF-Access-Client-Id", access_cfg.cf_access_client_id)
    ngx.req.set_header("CF-Access-Client-Secret", access_cfg.cf_access_client_secret)
  end

  if attach_layer_header then
    ngx.req.set_header("X-Oubliette-Layer", PRODUCTION_LAYER)
  end

  dispatch_telemetry_async(action_name or "allow", reason or "origin", mode_info)
end

local function serve_edge_decoy(reason)
  maybe_apply_latency_jitter()
  local normalized_path = normalize_request_path()
  local raw_uri = (ngx and ngx.var and ngx.var.request_uri) or normalized_path

  ngx.status = ngx.HTTP_OK

  if path_matches_entry(normalized_path, "/dashboard") then
    local body = _M.build_dashboard_decoy_html(raw_uri)
    ngx.header["Content-Type"] = "text/html; charset=utf-8"
    apply_decoy_body_headers(normalized_path, raw_uri, body)
    _M.strip_egress_headers()
    _M.apply_egress_headers()
    ngx.say(body)
    return ngx.exit(ngx.HTTP_OK)
  end

  if path_matches_entry(normalized_path, "/telemetry") then
    local body = _M.build_telemetry_decoy_json(raw_uri)
    ngx.header["Content-Type"] = "application/json; charset=utf-8"
    apply_decoy_body_headers(normalized_path, raw_uri, body)
    _M.strip_egress_headers()
    _M.apply_egress_headers()
    ngx.say(body)
    return ngx.exit(ngx.HTTP_OK)
  end

  local body = _M.build_polymorphic_decoy_json(reason, raw_uri)
  ngx.header["Content-Type"] = "application/json; charset=utf-8"
  apply_decoy_body_headers(normalized_path, raw_uri, body)
  _M.strip_egress_headers()
  _M.apply_egress_headers()
  ngx.say(body)
  return ngx.exit(ngx.HTTP_OK)
end

local function route_to_sandbox(reason, mode_info)
  if not check_shunt_rate_limit() then
    dispatch_telemetry_async("rate_limited", reason, mode_info)
    return emit_rate_limited()
  end

  strip_cf_access_client_headers()
  ngx.req.clear_header("Authorization")

  dispatch_telemetry_async("shunt", reason, mode_info)

  local decoy_exec = string.lower(trim(resolve_setting("oubliette_decoy_execution", "DECOY_EXECUTION", DEFAULT_DECOY_EXECUTION)))
  if decoy_exec ~= "remote" then
    return serve_edge_decoy(reason)
  end

  local tenant_key = resolve_tenant_key()
  local sandbox_url = trim(resolve_setting("oubliette_sandbox_url", "SANDBOX_URL", DEFAULT_SANDBOX_URL))
  local parsed_sandbox = parse_url_parts(sandbox_url)

  if parsed_sandbox and sandbox_url ~= DEFAULT_SANDBOX_URL then
    ngx.var.oubliette_upstream = parsed_sandbox.host_port
    ngx.var.oubliette_upstream_scheme = parsed_sandbox.scheme
    ngx.var.oubliette_upstream_host = parsed_sandbox.host
  else
    ngx.var.oubliette_upstream = "sandbox_killzone"
    ngx.var.oubliette_upstream_scheme = "https"
    ngx.var.oubliette_upstream_host = DEFAULT_SANDBOX_HOST
  end

  if ngx and type(ngx.ctx) == "table" then
    ngx.ctx.oubliette_routed_to = "sandbox"
  end

  ngx.req.set_header("X-SiSu-Plugin", "nginx-lua")
  ngx.req.set_header("X-SiSu-Schema-Profile", resolve_decoy_schema_profile())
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
  strip_cf_access_client_headers()
  local spoofed_header_detected = strip_untrusted_oubliette_headers()

  local keys = resolve_oubliette_keys()
  local mode_info = resolve_mode_config(keys)
  local mode = mode_info.effective_mode

  if spoofed_header_detected then
    if mode == "shadow-log-only" then
      return route_to_origin(false, "shadow_shunt", "spoofed_oubliette_header", mode_info)
    end
    return route_to_sandbox("spoofed_oubliette_header", mode_info)
  end

  local request_path = normalize_request_path()
  local pass_through_paths = parse_path_list(
    resolve_setting("oubliette_pass_through_paths", "PASS_THROUGH_PATHS", DEFAULT_PASS_THROUGH_PATHS)
  )

  -- 2. Pass-through health/auth/well-known routes straight to Layer-0 without X-Oubliette-Layer
  if path_matches_list(request_path, pass_through_paths) then
    return route_to_origin(false, "pass_through", "pass_through_path", mode_info)
  end

  local lure_paths = parse_path_list(
    resolve_setting("oubliette_lure_paths", "LURE_PATHS", DEFAULT_LURE_PATHS)
  )
  local auth_401_paths = parse_path_list(
    resolve_setting("oubliette_auth_401_paths", "AUTH_401_PATHS", "")
  )
  local protected_prefixes = parse_path_list(
    resolve_setting("oubliette_protected_path_prefixes", "PROTECTED_PATH_PREFIXES", DEFAULT_PROTECTED_PATH_PREFIXES)
  )
  local lure = is_lure_path(request_path, lure_paths)
  local auth_401_path = path_matches_list(request_path, auth_401_paths)
  local is_protected_path = path_matches_list(request_path, protected_prefixes)

  -- 3. Web-selective mode: non-lure, non-protected paths, verified crawlers, and HTML navigation (unless enabled) pass through
  if mode == "web-selective" and not lure then
    if not is_protected_path then
      return route_to_origin(false, "allow", "unprotected_web_path", mode_info)
    end
    if is_verified_crawler() then
      return route_to_origin(false, "allow", "verified_crawler_cidr", mode_info)
    end
    if not is_shunt_html_navigation_enabled() and is_html_navigation_request() then
      return route_to_origin(false, "allow", "html_navigation_pass_through", mode_info)
    end
  end

  -- 4. Cloudflare Access JWT Assertion awareness (non-lure or authenticated Access session)
  if has_valid_cf_access_jwt() then
    return route_to_origin(true, "allow", "cf_access_jwt_assertion", mode_info)
  end

  -- 5. Check Authorization header
  local auth_header = ngx.var.http_authorization
  if type(auth_header) ~= "string" or trim(auth_header) == "" then
    if mode == "shadow-log-only" then
      return route_to_origin(false, "shadow_shunt", "missing_authorization", mode_info)
    end
    if auth_401_path and not lure then
      dispatch_telemetry_async("unauthorized", "missing_authorization", mode_info)
      return _M.emit_unauthorized()
    end
    return route_to_sandbox("missing_authorization", mode_info)
  end

  local provided_token = auth_header:match("^%s*[Bb][Ee][Aa][Rr][Ee][Rr]%s+(.+)$")
  if provided_token then
    provided_token = trim(provided_token)
  end

  if not provided_token or provided_token == "" then
    if mode == "shadow-log-only" then
      return route_to_origin(false, "shadow_shunt", "malformed_authorization", mode_info)
    end
    if lure then
      return route_to_sandbox("malformed_authorization", mode_info)
    end
    if is_auth_401_on_expired_enabled() or auth_401_path then
      dispatch_telemetry_async("unauthorized", "malformed_authorization", mode_info)
      return _M.emit_unauthorized()
    end
    return route_to_sandbox("malformed_authorization", mode_info)
  end

  -- 6. Constant-time comparison across all configured tokens without early exit
  if verify_authorized_token(provided_token, keys.authorized_tokens) then
    return route_to_origin(true, "allow", "valid_bearer_token", mode_info)
  end

  -- 7. Invalid or expired Bearer token
  if mode == "shadow-log-only" then
    return route_to_origin(false, "shadow_shunt", "invalid_bearer_token", mode_info)
  end
  if lure then
    return route_to_sandbox("invalid_bearer_token", mode_info)
  end
  if is_auth_401_on_expired_enabled() or auth_401_path then
    dispatch_telemetry_async("unauthorized", "invalid_bearer_token", mode_info)
    return _M.emit_unauthorized()
  end
  return route_to_sandbox("invalid_bearer_token", mode_info)
end

return _M
