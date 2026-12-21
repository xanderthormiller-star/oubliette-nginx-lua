#!/usr/bin/env python3
"""
Automated v1.5.0 verification suite for the Oubliette NGINX + Lua / OpenResty plugin.
Tests static invariants, config/packaging/docs requirements, and (when LuaJIT/Lua
or OpenResty/Docker is available) full runtime behavior of oubliette_shunt.lua.
"""

from __future__ import annotations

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
DOCKERFILE = ROOT / "Dockerfile"
ROCKSPEC = ROOT / "oubliette-shunt-1.5.0-1.rockspec"
README = ROOT / "README.md"
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"


def assert_true(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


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
    ]
    for pat in forbidden:
        assert_true(pat not in lua_src, f"Forbidden legacy pattern found in oubliette_shunt.lua: {pat}")


def test_lua_v150_symbols_and_invariants() -> None:
    lua_src = LUA_FILE.read_text(encoding="utf-8")
    required_symbols = [
        'VERSION = "1.5.0"',
        "oubliette_unconfigured_auth_tokens",
        "oubliette_incomplete_origin_access_config",
        "oubliette_origin_access_rejected",
        "shadow-log-only",
        "api-closed",
        "web-selective",
        "PROTECTED_PATH_PREFIXES",
        "SHUNT_HTML_NAVIGATION",
        "VERIFIED_CRAWLER_CIDRS",
        "AUTH_401_ON_EXPIRED",
        "PASS_THROUGH_PATHS",
        "CF_ACCESS_CLIENT_ID",
        "CF_ACCESS_CLIENT_SECRET",
        "cf-access-jwt-assertion",
        "DECOY_EXECUTION",
        "edge-local",
        "EDGE_MAX_SHUNT_RPS",
        "resty.openssl.hmac",
        "resty.hmac",
        "sign_telemetry_payload",
        "scrub_telemetry_request",
        "build_neutral_paginated_fallback",
        "/api/v1/ingest/events",
        "X-SiSu-Tenant-Id",
        "X-SiSu-Timestamp",
        "X-SiSu-Nonce",
        "X-SiSu-Signature",
        "october 5, 2026",
    ]
    lower_src = lua_src.lower()
    for sym in required_symbols:
        assert_true(
            sym.lower() in lower_src if sym == "october 5, 2026" else sym in lua_src,
            f"Missing required v1.5.0 symbol/string in oubliette_shunt.lua: {sym}",
        )


def test_nginx_conf_invariants() -> None:
    conf = NGINX_CONF.read_text(encoding="utf-8")
    required_directives = [
        "env OUBLIETTE_MODE;",
        "env DECOY_EXECUTION;",
        "env ORIGIN_URL;",
        "env SANDBOX_URL;",
        "env PROTECTED_PATH_PREFIXES;",
        "env SHUNT_HTML_NAVIGATION;",
        "env VERIFIED_CRAWLER_CIDRS;",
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


def test_packaging_ci_and_docs() -> None:
    assert_true(ROCKSPEC.exists(), f"Missing {ROCKSPEC.name}")
    for old_name in ("oubliette-shunt-1.0.0-1.rockspec", "oubliette-shunt-1.3.0-1.rockspec"):
        assert_true(not (ROOT / old_name).exists(), f"Old rockspec should be removed: {old_name}")

    rock_txt = ROCKSPEC.read_text(encoding="utf-8")
    assert_true('version = "1.5.0-1"' in rock_txt, "Rockspec version must be 1.5.0-1")
    assert_true('tag = "v1.5.0"' in rock_txt, "Rockspec tag must be v1.5.0")

    docker_txt = DOCKERFILE.read_text(encoding="utf-8")
    assert_true("AS builder" in docker_txt and "AS runtime" in docker_txt, "Dockerfile must be multi-stage")
    assert_true("USER nobody" in docker_txt, "Dockerfile must drop to non-root USER nobody")
    assert_true("openresty -t" in docker_txt, "Dockerfile builder should validate openresty -t")

    assert_true(CI_YML.exists(), "Missing .github/workflows/ci.yml")
    ci_txt = CI_YML.read_text(encoding="utf-8")
    assert_true("docker build" in ci_txt and "openresty -t" in ci_txt, "CI workflow must run docker build and openresty -t")

    readme_txt = README.read_text(encoding="utf-8")
    required_readme = [
        "What's New in v1.5.0",
        "50,000",
        "https://sandbox.getoubliette.com/dashboard?tenant=<YOUR_SISU_TENANT_ID>",
        "openssl rand -hex 32",
        "Architecture 1",
        "October 5, 2026",
        "Cloudflare AI Labyrinth",
        "For feedback, suggestions, and help, please email [XanderThor@sisuworldwide.com](mailto:XanderThor@sisuworldwide.com).",
    ]
    for item in required_readme:
        assert_true(item in readme_txt, f"Missing required README content: {item}")


def test_lua_runtime_if_available() -> None:
    lua_bin = shutil.which("luajit") or shutil.which("lua")
    if not lua_bin:
        print("INFO: luajit/lua not installed locally; skipping live Lua VM execution.")
        return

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
      server_name = opts.server_name or "api.example.com",
      remote_addr = opts.remote_addr or "203.0.113.10",
      http_authorization = opts.http_authorization,
      http_cf_access_jwt_assertion = opts.http_cf_access_jwt_assertion,
      oubliette_mode = opts.oubliette_mode or "",
      oubliette_decoy_execution = opts.oubliette_decoy_execution or "",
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
assert(m.VERSION == "1.5.0", "VERSION must be 1.5.0")

-- 1. api-closed with empty AUTHORIZED_TOKENS fails safe to shadow-log-only with deduplicated warning
reset_ngx({ oubliette_mode = "api-closed", oubliette_authorized_tokens = "" })
m.inspect()
assert(ngx.ctx.oubliette_routed_to == "origin", "api-closed without tokens must fail safe to origin")
assert(#logs == 1 and logs[1].msg:find("oubliette_unconfigured_auth_tokens", 1, true), "expected single unconfigured warning")
m.inspect()
assert(#logs == 1, "unconfigured warning must be deduplicated")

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
assert(exited_status == 401, "expected 401 on invalid token")

-- 4. api-closed edge-local decoy on lure path
reset_ngx({
  oubliette_mode = "api-closed",
  oubliette_authorized_tokens = "tok-prod-1",
  uri = "/api/v1/export/records",
  request_uri = "/api/v1/export/records",
  oubliette_decoy_execution = "edge-local",
})
m.inspect()
assert(exited_status == 200, "expected 200 edge-local decoy")
assert(cleared_req["CF-Access-Client-Id"] == true)

-- 5. web-selective mode: non-protected path, HTML nav, verified crawler IPv4 & IPv6
reset_ngx({
  oubliette_mode = "web-selective",
  oubliette_authorized_tokens = "tok-prod-1",
  uri = "/pricing",
  request_uri = "/pricing",
})
m.inspect()
assert(ngx.ctx.oubliette_routed_to == "origin", "unprotected path must pass in web-selective")

reset_ngx({
  oubliette_mode = "web-selective",
  oubliette_authorized_tokens = "tok-prod-1",
  uri = "/api/v1/items",
  request_uri = "/api/v1/items",
  req_headers = { ["Sec-Fetch-Mode"] = "navigate", ["Accept"] = "text/html" },
})
m.inspect()
assert(ngx.ctx.oubliette_routed_to == "origin", "HTML navigation must pass when SHUNT_HTML_NAVIGATION=false")

assert(m.ip_in_cidr("66.249.66.1", "66.249.64.0/19") == true)
assert(m.ip_in_cidr("1.2.3.4", "66.249.64.0/19") == false)
assert(m.ip_in_cidr("2001:4860:4801:10::1", "2001:4860:4801::/48") == true)

-- 6. Neutral paginated fallback
reset_ngx({ uri = "/api/v1/data", request_uri = "/api/v1/data" })
local fb = m.build_neutral_paginated_fallback("/api/v1/data")
assert(fb:find('"records":[]', 1, true) and fb:find('"has_more":false', 1, true), "neutral fallback mismatch")

-- 7. PII scrubber + HMAC-SHA256 telemetry signature
local scrubbed = m.scrub_telemetry_request("shunt", "missing_authorization", { effective_mode = "api-closed" }, {
  ["Cookie"] = "sid=secret",
  ["Set-Cookie"] = "sid=secret",
  ["Authorization"] = "Bearer secret",
  ["Proxy-Authorization"] = "Basic secret",
  ["CF-Access-Client-Id"] = "id",
  ["User-Agent"] = "test-agent",
}, "z=1&a=secret&m=2", "203.0.113.5")
assert(scrubbed.headers["cookie"] == nil and scrubbed.headers["authorization"] == nil)
assert(scrubbed.headers["cf-access-client-id"] == nil and scrubbed.headers["user-agent"] == "test-agent")
assert(#scrubbed.query_keys == 3 and scrubbed.query_keys[1] == "a" and scrubbed.query_keys[2] == "m" and scrubbed.query_keys[3] == "z")
assert(#scrubbed.client_ip_hash == 64 and not scrubbed.client_ip_hash:find("203.0.113.5", 1, true))

local sig, body_sha = m.sign_telemetry_payload('{"ok":true}', "my-ingest-secret", "1700000000", "nonce123")
print("SIG_CHECK=" .. sig .. ":" .. body_sha)
"""
    env = os.environ.copy()
    env["OUBLIETTE_TEST_ROOT"] = str(ROOT)
    proc = subprocess.run(
        [lua_bin, "-e", lua_test],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    match = re.search(r"SIG_CHECK=([0-9a-f]{64}):([0-9a-f]{64})", proc.stdout)
    assert_true(match is not None, f"Missing SIG_CHECK in Lua output: {proc.stdout}")
    lua_sig, lua_sha = match.group(1), match.group(2)
    expected_sha = hashlib.sha256(b'{"ok":true}').hexdigest()
    expected_sig = hmac.new(
        b"my-ingest-secret",
        f"1700000000.nonce123.{expected_sha}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    assert_true(lua_sha == expected_sha, f"SHA256 mismatch: {lua_sha} != {expected_sha}")
    assert_true(lua_sig == expected_sig, f"HMAC-SHA256 mismatch: {lua_sig} != {expected_sig}")
    print("PASS: Live Lua VM runtime tests + Python HMAC-SHA256 cross-check passed.")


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
    test_lua_v150_symbols_and_invariants()
    test_nginx_conf_invariants()
    test_packaging_ci_and_docs()
    test_lua_runtime_if_available()
    test_openresty_config_if_available()
    print("ALL_V150_CHECKS_PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
