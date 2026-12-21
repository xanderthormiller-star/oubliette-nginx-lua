#!/usr/bin/env python3
"""
Automated v1.7.0 verification suite for the Oubliette NGINX + Lua / OpenResty plugin.
Tests static invariants, config/packaging/docs requirements, and full runtime
behavior of oubliette_shunt.lua (via local LuaJIT/Lua or Docker OpenResty).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LUA_FILE = ROOT / "oubliette_shunt.lua"
NGINX_CONF = ROOT / "nginx.conf"
NGINX_LIVE_CONF = ROOT / "nginx.live.conf"
DOCKERFILE = ROOT / "Dockerfile"
ROCKSPEC = ROOT / "oubliette-shunt-1.7.0-1.rockspec"
README = ROOT / "README.md"
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"


def assert_true(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def verify_canary_python(val: str, canary_secret: bytes) -> bool:
    m = re.fullmatch(r"ref_([0-9a-f]{4})([0-9a-f]{6})", val)
    if m:
        expected = hmac.new(canary_secret, f"acct_ref:{m.group(1)}".encode(), hashlib.sha256).hexdigest()[:6]
        return hmac.compare_digest(expected, m.group(2))
    m = re.fullmatch(r"TC-([0-9A-F]{4})-([0-9A-F]{6})", val)
    if m:
        expected = hmac.new(canary_secret, f"trace_code:{m.group(1).lower()}".encode(), hashlib.sha256).hexdigest()[:6].upper()
        return hmac.compare_digest(expected, m.group(2))
    return False


def test_forbidden_legacy_patterns() -> None:
    lua_src = LUA_FILE.read_text(encoding="utf-8")
    forbidden = [
        "tok_auto_",
        "ngx.hmac_sha1",
        "4423",
        "mersenne",
        "rgp_data_matrix",
        "pqc_4096",
        "depth=infinite",
        "Northstar",
        "northstar",
    ]
    for pat in forbidden:
        assert_true(pat not in lua_src, f"Forbidden legacy pattern found in oubliette_shunt.lua: {pat}")


def test_lua_v170_symbols_and_invariants() -> None:
    lua_src = LUA_FILE.read_text(encoding="utf-8")
    required_symbols = [
        'VERSION = "1.7.0"',
        "oubliette_unconfigured_auth_tokens",
        "oubliette_incomplete_origin_access_config",
        "oubliette_origin_access_rejected",
        "shadow-log-only",
        "api-closed",
        "web-selective",
        "DECOY_BRAND_NAME",
        "TELEMETRY_DECOY_STYLE",
        "DECOY_API_VERSION",
        "DECOY_LATENCY_JITTER_MS",
        "API Workspace",
        "status-summary",
        "auth-shell",
        "metrics-stub",
        "encode_compact_cursor",
        "decode_compact_cursor",
        "X-Frame-Options",
        "Content-Security-Policy",
        "Referrer-Policy",
        "RateLimit-Limit",
        "RateLimit-Remaining",
        "RateLimit-Reset",
        "X-Api-Version",
        "Last-Modified",
        "ETag",
        "CANARY_ENABLED",
        "CANARY_SECRET",
        "oubliette-canary-v1:",
        "sign_telemetry_payload",
        "scrub_telemetry_request",
        "build_neutral_paginated_fallback",
        "/api/v1/ingest/events",
        "october 5, 2026",
    ]
    lower_src = lua_src.lower()
    for sym in required_symbols:
        assert_true(
            sym.lower() in lower_src if sym == "october 5, 2026" else sym in lua_src,
            f"Missing required v1.7.0 symbol/string in oubliette_shunt.lua: {sym}",
        )


def test_nginx_conf_invariants() -> None:
    conf = NGINX_CONF.read_text(encoding="utf-8")
    required_directives = [
        "env OUBLIETTE_MODE;",
        "env DECOY_EXECUTION;",
        "env DECOY_SCHEMA_PROFILE;",
        "env DECOY_BRAND_NAME;",
        "env TELEMETRY_DECOY_STYLE;",
        "env DECOY_API_VERSION;",
        "env DECOY_LATENCY_JITTER_MS;",
        "env CANARY_ENABLED;",
        "env CANARY_SECRET;",
        "env ORIGIN_URL;",
        "env SANDBOX_URL;",
        "env CF_ACCESS_CLIENT_ID;",
        "env CF_ACCESS_CLIENT_SECRET;",
        "env EDGE_MAX_SHUNT_RPS;",
        "env SISU_TENANT_ID;",
        "env SISU_INGEST_SECRET;",
        "lua_shared_dict oubliette_ratelimit",
        "proxy_intercept_errors on;",
        "more_clear_headers 'X-Oubliette-*';",
        "error_page 400 403 404 500 502 503 504 =200 @fallback_trap;",
    ]
    for d in required_directives:
        assert_true(d in conf, f"Missing required nginx.conf directive: {d}")

    if NGINX_LIVE_CONF.exists():
        live_conf = NGINX_LIVE_CONF.read_text(encoding="utf-8")
        for d in (
            "env OUBLIETTE_MODE;",
            "env DECOY_EXECUTION;",
            "env DECOY_SCHEMA_PROFILE;",
            "env DECOY_BRAND_NAME;",
            "env TELEMETRY_DECOY_STYLE;",
            "env DECOY_API_VERSION;",
            "env DECOY_LATENCY_JITTER_MS;",
            "env CANARY_ENABLED;",
            "env CANARY_SECRET;",
            "more_clear_headers 'X-Oubliette-*';",
        ):
            assert_true(d in live_conf, f"Missing required nginx.live.conf directive: {d}")


def test_packaging_ci_and_docs() -> None:
    assert_true(ROCKSPEC.exists(), f"Missing {ROCKSPEC.name}")
    for old_name in (
        "oubliette-shunt-1.0.0-1.rockspec",
        "oubliette-shunt-1.3.0-1.rockspec",
        "oubliette-shunt-1.5.0-1.rockspec",
        "oubliette-shunt-1.6.0-1.rockspec",
    ):
        assert_true(not (ROOT / old_name).exists(), f"Old rockspec should be removed: {old_name}")

    rock_txt = ROCKSPEC.read_text(encoding="utf-8")
    assert_true('version = "1.7.0-1"' in rock_txt, "Rockspec version must be 1.7.0-1")
    assert_true('tag = "v1.7.0"' in rock_txt, "Rockspec tag must be v1.7.0")

    docker_txt = DOCKERFILE.read_text(encoding="utf-8")
    assert_true("AS builder" in docker_txt and "AS runtime" in docker_txt, "Dockerfile must be multi-stage")
    assert_true('version="1.7.0"' in docker_txt, "Dockerfile version label must be 1.7.0")
    assert_true("USER nobody" in docker_txt, "Dockerfile must drop to non-root USER nobody")
    assert_true("openresty -t" in docker_txt, "Dockerfile builder should validate openresty -t")

    assert_true(CI_YML.exists(), "Missing .github/workflows/ci.yml")
    ci_txt = CI_YML.read_text(encoding="utf-8")
    assert_true("docker build" in ci_txt and "openresty -t" in ci_txt, "CI workflow must run docker build and openresty -t")
    assert_true("test_nginx_v170.py" in ci_txt, "CI workflow must run test_nginx_v170.py")

    readme_txt = README.read_text(encoding="utf-8")
    required_readme = [
        "What's New in v1.7.0",
        "Canary Verifier CLI",
        "DECOY_BRAND_NAME",
        "TELEMETRY_DECOY_STYLE",
        "DECOY_API_VERSION",
        "DECOY_LATENCY_JITTER_MS",
        "50,000",
        "https://sandbox.getoubliette.com/dashboard?tenant=<YOUR_SISU_TENANT_ID>",
        "openssl rand -hex 32",
        "Architecture 1",
        "October 5, 2026",
        "Cloudflare AI Labyrinth",
        "For any comments, suggestions or help, please email xanderthor@sisuworldwide.com",
    ]
    for item in required_readme:
        assert_true(item in readme_txt, f"Missing required README content: {item}")


def _run_lua_script(lua_code: str) -> str:
    lua_bin = shutil.which("luajit") or shutil.which("lua")
    if lua_bin:
        env = os.environ.copy()
        env["OUBLIETTE_TEST_ROOT"] = str(ROOT)
        proc = subprocess.run([lua_bin, "-e", lua_code], env=env, capture_output=True, text=True, check=True)
        return proc.stdout

    docker_bin = shutil.which("docker")
    if docker_bin:
        probe = subprocess.run([docker_bin, "info"], capture_output=True, text=True)
        if probe.returncode == 0:
            proc = subprocess.run(
                [
                    docker_bin,
                    "run",
                    "--rm",
                    "-e",
                    "OUBLIETTE_TEST_ROOT=/etc/nginx/lua",
                    "-v",
                    f"{LUA_FILE}:/etc/nginx/lua/oubliette_shunt.lua:ro",
                    "openresty/openresty:1.25.3.2-alpine",
                    "/usr/local/openresty/luajit/bin/luajit",
                    "-e",
                    lua_code,
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            return proc.stdout
    return ""


def test_lua_runtime() -> None:
    lua_test = r"""
package.path = os.getenv("OUBLIETTE_TEST_ROOT") .. "/?.lua;" .. package.path

local logs = {}
local cleared_req = {}
local set_req = {}
local resp_headers = {}
local printed = {}
local exited_status = nil
local timer_calls = {}

local function reset_ngx(opts)
  opts = opts or {}
  logs = {}
  cleared_req = {}
  set_req = {}
  resp_headers = opts.resp_headers or {}
  printed = {}
  exited_status = nil
  timer_calls = {}

  _G.ngx = {
    WARN = 5,
    DEBUG = 7,
    HTTP_OK = 200,
    HTTP_UNAUTHORIZED = 401,
    HTTP_TOO_MANY_REQUESTS = 429,
    status = opts.status or 200,
    ctx = opts.ctx or {},
    var = {
      request_uri = opts.request_uri or "/api/v1/records?b=secret&a=123",
      uri = opts.uri or "/api/v1/records",
      args = opts.args or "b=secret&a=123",
      host = opts.host or "api.example.com",
      http_host = opts.http_host or opts.host or "api.example.com",
      server_name = opts.server_name or "api.example.com",
      remote_addr = opts.remote_addr or "203.0.113.10",
      http_authorization = opts.http_authorization,
      http_cf_access_jwt_assertion = opts.http_cf_access_jwt_assertion,
      oubliette_mode = opts.oubliette_mode or "",
      oubliette_decoy_execution = opts.oubliette_decoy_execution or "",
      oubliette_decoy_schema_profile = opts.oubliette_decoy_schema_profile or "",
      oubliette_decoy_brand_name = opts.oubliette_decoy_brand_name or "",
      oubliette_telemetry_decoy_style = opts.oubliette_telemetry_decoy_style or "",
      oubliette_decoy_api_version = opts.oubliette_decoy_api_version or "",
      oubliette_decoy_latency_jitter_ms = opts.oubliette_decoy_latency_jitter_ms or "",
      oubliette_canary_enabled = opts.oubliette_canary_enabled or "",
      oubliette_canary_secret = opts.oubliette_canary_secret or "",
      oubliette_authorized_tokens = opts.oubliette_authorized_tokens or "",
      oubliette_origin_url = opts.oubliette_origin_url or "",
      oubliette_sandbox_url = opts.oubliette_sandbox_url or "",
      oubliette_protected_path_prefixes = opts.oubliette_protected_path_prefixes or "",
      oubliette_shunt_html_navigation = opts.oubliette_shunt_html_navigation or "",
      oubliette_verified_crawler_cidrs = opts.oubliette_verified_crawler_cidrs or "",
      oubliette_edge_max_shunt_rps = opts.oubliette_edge_max_shunt_rps or "",
      sisu_tenant_id = opts.sisu_tenant_id or "",
      sisu_tenant_key = opts.sisu_tenant_key or "",
      sisu_ingest_secret = opts.sisu_ingest_secret or "",
      oubliette_cursor_secret = opts.oubliette_cursor_secret or "test-cursor-secret",
    },
    header = resp_headers,
    req = {
      get_method = function() return opts.method or "GET" end,
      get_headers = function() return opts.req_headers or {} end,
      clear_header = function(name) cleared_req[name] = true end,
      set_header = function(name, val) set_req[name] = val end,
    },
    resp = {
      get_headers = function() return resp_headers end,
    },
    timer = {
      at = function(delay, fn, ...)
        timer_calls[#timer_calls + 1] = { delay = delay, fn = fn, args = {...} }
        return true
      end
    },
    log = function(level, msg) logs[#logs + 1] = { level = level, msg = msg } end,
    say = function(s) printed[#printed + 1] = s end,
    print = function(s) printed[#printed + 1] = s end,
    exit = function(code) exited_status = code; return code end,
    now = function() return 1700000000.123 end,
    time = function() return 1700000000 end,
  }
end

reset_ngx()
local m = require("oubliette_shunt")
assert(m.VERSION == "1.7.0", "VERSION must be 1.7.0")

-- 1. api-closed with empty AUTHORIZED_TOKENS fails safe to shadow-log-only
reset_ngx({ oubliette_mode = "api-closed", oubliette_authorized_tokens = "" })
m.inspect()
assert(ngx.ctx.oubliette_routed_to == "origin")
assert(#logs == 1 and logs[1].msg:find("oubliette_unconfigured_auth_tokens", 1, true))

-- 2. api-closed with valid Bearer token routes to origin
reset_ngx({
  oubliette_mode = "api-closed",
  oubliette_authorized_tokens = "tok-prod-1,tok-prod-2",
  http_authorization = "Bearer tok-prod-2",
})
m.inspect()
assert(ngx.ctx.oubliette_routed_to == "origin")
assert(set_req["X-Oubliette-Layer"] == "Layer-0-Production")

-- 3. api-closed with invalid Bearer token returns 401 on non-lure path
reset_ngx({
  oubliette_mode = "api-closed",
  oubliette_authorized_tokens = "tok-prod-1",
  http_authorization = "Bearer wrong",
})
m.inspect()
assert(exited_status == 401)

-- 4. /api/v1/records across all 4 profiles + repeat ETag stability + X-Oubliette-* strip
local profiles = { "generic-api", "catalog", "ledger", "metrics-series" }
for _, prof in ipairs(profiles) do
  reset_ngx({
    oubliette_mode = "api-closed",
    oubliette_authorized_tokens = "tok-prod-1",
    oubliette_decoy_schema_profile = prof,
    oubliette_cursor_secret = "test-cursor-secret",
    uri = "/api/v1/records",
    request_uri = "/api/v1/records",
    oubliette_decoy_execution = "edge-local",
    resp_headers = { ["X-Oubliette-Trap"] = "leak", ["x-oubliette-layer"] = "leak" },
  })
  m.inspect()
  assert(exited_status == 200)
  assert(resp_headers["X-Oubliette-Trap"] == nil and resp_headers["x-oubliette-layer"] == nil, "X-Oubliette-* must be stripped")
  assert(resp_headers["ETag"] and resp_headers["ETag"] ~= "")
  assert(resp_headers["Cache-Control"] == "private, max-age=15")
  assert(resp_headers["X-Api-Version"] == "2026-04-01")
  assert(resp_headers["X-Content-Type-Options"] == "nosniff")
  assert(resp_headers["Vary"] == "Accept-Encoding, Authorization")
  assert(resp_headers["RateLimit-Limit"] == "120")
  assert(tonumber(resp_headers["RateLimit-Remaining"]) < 120)
  local body1 = printed[1] or ""
  local etag1 = resp_headers["ETag"]

  -- Repeat hit must yield identical ETag and body
  reset_ngx({
    oubliette_mode = "api-closed",
    oubliette_authorized_tokens = "tok-prod-1",
    oubliette_decoy_schema_profile = prof,
    oubliette_cursor_secret = "test-cursor-secret",
    uri = "/api/v1/records",
    request_uri = "/api/v1/records",
    oubliette_decoy_execution = "edge-local",
  })
  m.inspect()
  assert(printed[1] == body1, "Repeat hit body must be identical for " .. prof)
  assert(resp_headers["ETag"] == etag1, "Repeat hit ETag must be identical for " .. prof)
  print("PROFILE_JSON[" .. prof .. "]=" .. body1)
end

-- 5. Monotonic timestamps across page 1 -> page 2 + RateLimit-Remaining variance
reset_ngx({
  oubliette_mode = "api-closed",
  oubliette_authorized_tokens = "tok-prod-1",
  oubliette_decoy_schema_profile = "generic-api",
  oubliette_cursor_secret = "test-cursor-secret",
  uri = "/api/v1/records",
  request_uri = "/api/v1/records",
})
m.inspect()
local p1_body = printed[1] or ""
local rl1 = resp_headers["RateLimit-Remaining"]
local c1 = p1_body:match('"next_cursor":"([^"]+)"')
assert(c1 and #c1 > 10, "expected compact next_cursor")
print("COMPACT_CURSOR=" .. c1)

reset_ngx({
  oubliette_mode = "api-closed",
  oubliette_authorized_tokens = "tok-prod-1",
  oubliette_decoy_schema_profile = "generic-api",
  oubliette_cursor_secret = "test-cursor-secret",
  uri = "/api/v1/records",
  request_uri = "/api/v1/records?cursor=" .. c1,
  remote_addr = "198.51.100.42",
})
m.inspect()
local p2_body = printed[1] or ""
local rl2 = resp_headers["RateLimit-Remaining"]
assert(rl1 ~= rl2, "RateLimit-Remaining must vary across cursors/sessions")
print("PAGE1_JSON=" .. p1_body)
print("PAGE2_JSON=" .. p2_body)

-- 6. /api/v1/export/records manifest vs ?part=1&cursor=... chunk
reset_ngx({
  oubliette_mode = "api-closed",
  oubliette_authorized_tokens = "tok-prod-1",
  oubliette_cursor_secret = "test-cursor-secret",
  uri = "/api/v1/export/records",
  request_uri = "/api/v1/export/records",
})
m.inspect()
assert(exited_status == 200)
assert(resp_headers["Cache-Control"] == "private, max-age=15")
local exp_manifest = printed[1] or ""
print("EXPORT_MANIFEST=" .. exp_manifest)
local dl_url = exp_manifest:match('"download_url":"([^"]+)"')
assert(dl_url and dl_url:find("part=1&cursor=", 1, true), "expected export download_url")

reset_ngx({
  oubliette_mode = "api-closed",
  oubliette_authorized_tokens = "tok-prod-1",
  oubliette_cursor_secret = "test-cursor-secret",
  uri = "/api/v1/export/records",
  request_uri = dl_url,
})
m.inspect()
assert(exited_status == 200)
assert(resp_headers["Cache-Control"] == "no-store", "export download chunk must be no-store")
print("EXPORT_CHUNK=" .. (printed[1] or ""))

-- 7. /dashboard HTML (explicit DECOY_BRAND_NAME + Host fallback)
reset_ngx({
  oubliette_mode = "api-closed",
  oubliette_authorized_tokens = "tok-prod-1",
  oubliette_decoy_brand_name = "Meridian Portal",
  uri = "/dashboard",
  request_uri = "/dashboard",
})
m.inspect()
assert(exited_status == 200)
assert(resp_headers["X-Frame-Options"] == "DENY")
assert(resp_headers["Content-Security-Policy"] and resp_headers["Content-Security-Policy"] ~= "")
assert(resp_headers["Referrer-Policy"] == "no-referrer")
assert(resp_headers["Cache-Control"] == "no-store")
local dash_explicit = printed[1] or ""
assert(dash_explicit:find("Meridian Portal", 1, true))
assert(dash_explicit:find('type="password"', 1, true))
assert(dash_explicit:find('name="csrf_token"', 1, true))
assert(dash_explicit:find("Continue with SSO", 1, true))
assert(not dash_explicit:find("<!--", 1, true), "dashboard must have zero HTML comments")
assert(not dash_explicit:lower():find("northstar", 1, true))
assert(not dash_explicit:lower():find("oubliette", 1, true))

reset_ngx({ host = "127.0.0.1:8080", http_host = "127.0.0.1:8080" })
assert(m.resolve_decoy_brand_name() == "API Workspace", "IP/localhost must fallback to API Workspace")

-- 8. /telemetry across all 3 TELEMETRY_DECOY_STYLEs
reset_ngx({
  oubliette_mode = "api-closed",
  oubliette_authorized_tokens = "tok-prod-1",
  uri = "/telemetry",
  request_uri = "/telemetry",
})
m.inspect()
assert(resp_headers["Cache-Control"] == "private, max-age=15")
print("TEL_STATUS=" .. (printed[1] or ""))

reset_ngx({ oubliette_telemetry_decoy_style = "auth-shell" })
print("TEL_AUTH=" .. m.build_telemetry_decoy_json("/telemetry"))

reset_ngx({ oubliette_telemetry_decoy_style = "metrics-stub" })
print("TEL_METRICS=" .. m.build_telemetry_decoy_json("/telemetry"))

-- 9. CANARY_ENABLED=false omits canary
reset_ngx({ oubliette_canary_enabled = "false" })
local no_canary = m.build_polymorphic_decoy_json("test", "/api/v1/records")
assert(not no_canary:find('"reference_id"', 1, true) and not no_canary:find('"trace_code"', 1, true))

-- 10. PII scrubber + HMAC-SHA256 telemetry signature
local scrubbed = m.scrub_telemetry_request("shunt", "missing_authorization", { effective_mode = "api-closed" }, {
  ["Cookie"] = "sid=secret",
  ["Authorization"] = "Bearer secret",
  ["CF-Access-Client-Id"] = "id",
  ["User-Agent"] = "test-agent",
}, "z=1&a=secret&m=2", "203.0.113.5")
assert(scrubbed.headers["cookie"] == nil and scrubbed.headers["authorization"] == nil)
assert(scrubbed.headers["user-agent"] == "test-agent")
assert(#scrubbed.client_ip_hash == 64)

local sig, body_sha = m.sign_telemetry_payload('{"ok":true}', "my-ingest-secret", "1700000000", "nonce123")
print("SIG_CHECK=" .. sig .. ":" .. body_sha)
"""
    stdout = _run_lua_script(lua_test)
    if not stdout:
        print("INFO: luajit/lua/docker not available; skipping live Lua VM execution.")
        return

    derived_key = hmac.new(b"test-cursor-secret", b"oubliette-canary-v1:", hashlib.sha256).digest()
    cliches = ("Acme", "John Doe", "Example Corp", "dummy", "Northstar", "Oubliette")

    for prof in ("generic-api", "catalog", "ledger", "metrics-series"):
        m = re.search(rf"PROFILE_JSON\[{re.escape(prof)}\]=(.+)", stdout)
        assert_true(m is not None, f"Missing PROFILE_JSON output for {prof}")
        raw_json = m.group(1)
        for bad in cliches:
            assert_true(bad.lower() not in raw_json.lower(), f"Forbidden token {bad} in {prof} JSON")
        parsed = json.loads(raw_json)
        assert_true(parsed.get("object") == "list", f"{prof} must have object=list")
        assert_true(parsed.get("has_more") is True, f"{prof} must have has_more=true")
        assert_true(isinstance(parsed.get("next_cursor"), str), f"{prof} must have next_cursor")
        assert_true(isinstance(parsed.get("limit"), int), f"{prof} must have integer limit")
        assert_true(isinstance(parsed.get("request_timestamp"), str), f"{prof} must have request_timestamp")
        canary_val = parsed.get("reference_id") or parsed.get("external_ref") or parsed.get("trace_code")
        assert_true(isinstance(canary_val, str), f"Missing canary in {prof} JSON")
        assert_true(verify_canary_python(canary_val, derived_key), f"Canary verification failed for {prof}: {canary_val}")
        # 0 FP check
        assert_true(not verify_canary_python("ref_0000000000", derived_key), "Canary 0 FP check failed")

    # Compact cursor format check
    cm = re.search(r"COMPACT_CURSOR=(.+)", stdout)
    assert_true(cm is not None, "Missing COMPACT_CURSOR")
    c_tok = cm.group(1).strip()
    padded = c_tok + "=" * ((4 - len(c_tok) % 4) % 4)
    c_obj = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    assert_true(c_obj["p"] == 2 and isinstance(c_obj["t"], int) and len(c_obj["s"]) == 16, f"Bad compact cursor: {c_obj}")

    # Monotonic descending timestamps within page 1 and across page 1 -> page 2
    p1 = json.loads(re.search(r"PAGE1_JSON=(.+)", stdout).group(1))
    p2 = json.loads(re.search(r"PAGE2_JSON=(.+)", stdout).group(1))
    ts1 = [r["created_at"] for r in p1["data"]]
    ts2 = [r["created_at"] for r in p2["data"]]
    assert_true(ts1 == sorted(ts1, reverse=True) and len(set(ts1)) == len(ts1), "Page 1 timestamps not strictly descending")
    assert_true(ts2 == sorted(ts2, reverse=True) and len(set(ts2)) == len(ts2), "Page 2 timestamps not strictly descending")
    assert_true(ts1[-1] > ts2[0], "Page 2 timestamps must be strictly older than Page 1")
    # Base62 ID check
    for r in p1["data"]:
        assert_true(re.fullmatch(r"rec_[0-9A-Za-z]{10}", r["id"]) is not None, f"Invalid base62 ID: {r['id']}")

    # Export manifest vs chunk
    exp_m = json.loads(re.search(r"EXPORT_MANIFEST=(.+)", stdout).group(1))
    assert_true(exp_m["object"] == "export_job" and exp_m["format"] == "jsonl" and exp_m["status"] == "completed", "Bad export manifest")
    assert_true(exp_m["id"].startswith("exp_") and "download_url" in exp_m, "Missing export manifest fields")
    exp_c = json.loads(re.search(r"EXPORT_CHUNK=(.+)", stdout).group(1))
    assert_true(exp_c["object"] == "export_chunk" and exp_c["part"] == 1 and len(exp_c["records"]) >= 1, "Bad export chunk")

    # Telemetry styles
    tel_status = json.loads(re.search(r"TEL_STATUS=(.+)", stdout).group(1))
    assert_true(tel_status["status"] == "operational" and tel_status["uptime_pct"] == 99.98, "Bad status-summary")
    assert_true("northstar" not in json.dumps(tel_status).lower() and "oubliette" not in json.dumps(tel_status).lower(), "Forbidden brand in telemetry")
    tel_auth = json.loads(re.search(r"TEL_AUTH=(.+)", stdout).group(1))
    assert_true(tel_auth["status"] == "authentication_required", "Bad auth-shell")
    tel_metrics = json.loads(re.search(r"TEL_METRICS=(.+)", stdout).group(1))
    assert_true(isinstance(tel_metrics.get("series"), list), "Bad metrics-stub")

    match = re.search(r"SIG_CHECK=([0-9a-f]{64}):([0-9a-f]{64})", stdout)
    assert_true(match is not None, f"Missing SIG_CHECK in Lua output: {stdout}")
    lua_sig, lua_sha = match.group(1), match.group(2)
    expected_sha = hashlib.sha256(b'{"ok":true}').hexdigest()
    expected_sig = hmac.new(
        b"my-ingest-secret",
        f"1700000000.nonce123.{expected_sha}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    assert_true(lua_sha == expected_sha and lua_sig == expected_sig, "HMAC-SHA256 mismatch")
    print("PASS: Live Lua VM runtime tests + Python JSON/canary/cursor/HMAC-SHA256 cross-check passed.")


def test_openresty_config_if_available() -> None:
    openresty_bin = shutil.which("openresty") or shutil.which("nginx")
    if openresty_bin:
        with tempfile.TemporaryDirectory() as tmpdir:
            subprocess.run([openresty_bin, "-t", "-p", tmpdir, "-c", str(NGINX_CONF)], check=True)
            print(f"PASS: {openresty_bin} -t passed.")
            return

    docker_bin = shutil.which("docker")
    if docker_bin:
        probe = subprocess.run([docker_bin, "info"], capture_output=True, text=True)
        if probe.returncode == 0:
            subprocess.run(
                [
                    docker_bin,
                    "run",
                    "--rm",
                    "-v",
                    f"{LUA_FILE}:/etc/nginx/lua/oubliette_shunt.lua:ro",
                    "-v",
                    f"{NGINX_CONF}:/usr/local/openresty/nginx/conf/nginx.conf:ro",
                    "openresty/openresty:1.25.3.2-alpine",
                    "/usr/local/openresty/bin/openresty",
                    "-t",
                ],
                check=True,
            )
            print("PASS: Docker openresty -t passed.")
            return
    print("INFO: openresty/nginx/docker daemon not accessible in sandbox; skipping nginx -t.")


def main() -> int:
    test_forbidden_legacy_patterns()
    test_lua_v170_symbols_and_invariants()
    test_nginx_conf_invariants()
    test_packaging_ci_and_docs()
    test_lua_runtime()
    test_openresty_config_if_available()
    print("ALL_V170_CHECKS_PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
