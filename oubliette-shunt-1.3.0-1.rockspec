package = "oubliette-shunt"
version = "1.3.0-1"

source = {
   url = "git+https://github.com/xanderthormiller-star/oubliette-nginx-lua.git",
   tag = "v1.3.0",
}

description = {
   summary = "OpenResty / NGINX Lua edge shunt for Oubliette",
   detailed = [[
      Inspects inbound bearer tokens and route classifications at the OpenResty
      edge. Approved agents pass through to Layer-0 production; expired sessions
      on standard API routes receive RFC-6750 401 Unauthorized; rogue, spoofed,
      or lure-path traffic is silently shunted to https://sandbox.getoubliette.com
      with fail-closed 200 OK route-shaped polymorphic decoys. Supports
      Zero-Config Deterministic Key Derivation for instant bootstrap.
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
