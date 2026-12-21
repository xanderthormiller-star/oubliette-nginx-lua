package = "oubliette-shunt"
version = "1.7.0-1"

source = {
   url = "git+https://github.com/xanderthormiller-star/oubliette-nginx-lua.git",
   tag = "v1.7.0",
}

description = {
   summary = "OpenResty / NGINX Lua edge shunt for Oubliette (v1.7.0)",
   detailed = [[
      Inspects inbound bearer tokens, Cloudflare Access JWT assertions, and route
      classifications at the OpenResty edge. Supports shadow-log-only (default),
      api-closed (fail-safe to shadow-log-only when AUTHORIZED_TOKENS is unset),
      and web-selective modes with Architecture 1 Zero Trust origin auth,
      O(1) edge-local route-specific decoys with dynamic DECOY_BRAND_NAME,
      compact base64url HMAC-SHA256 cursors, repeat-stable ETags, and
      non-repeating cryptographic canary provenance IDs, bounded
      EDGE_MAX_SHUNT_RPS rate limiting, PII-scrubbed signed telemetry, and
      strict X-Oubliette-* header stripping on ingress and egress.
   ]],
   homepage = "https://github.com/xanderthormiller-star/oubliette-nginx-lua",
   license = "MIT",
}

dependencies = {
   "lua >= 5.1",
}

build = {
   type = "builtin",
   modules = {
      ["oubliette_shunt"] = "oubliette_shunt.lua",
   },
}
