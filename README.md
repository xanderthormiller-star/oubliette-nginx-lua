# Oubliette Edge Shunt for OpenResty / NGINX (`oubliette-nginx-lua`)

Lightweight OpenResty / NGINX Lua edge shunt for the [Oubliette](https://oubliettetrap.com) architecture. It inspects inbound bearer tokens and route classifications at the reverse-proxy edge:

- **Approved agents** pass straight through to your Layer-0 production origin.
- **Expired or malformed tokens** on standard API routes receive an RFC-6750 `401 Unauthorized` response so legitimate clients can refresh credentials cleanly.
- **Rogue, unauthenticated, spoofed, or lure-path traffic** is silently shunted over verified TLS to `https://sandbox.getoubliette.com` with fail-closed `200 OK` route-shaped polymorphic decoy responses.

## Quick Start (Zero-Config Docker One-Liner)

Run the pre-built multi-arch (`linux/amd64`, `linux/arm64`) OpenResty drop-in image (`v1.3.0`) from GitHub Container Registry with zero configuration:

```bash
docker run --rm -p 8080:8080 ghcr.io/xanderthormiller-star/oubliette-nginx-lua:latest
```

With **Zero-Config Deterministic Key Derivation (`1.3.0`)**, Oubliette automatically derives a deterministic `SISU_TENANT_KEY`, `OUBLIETTE_CURSOR_SECRET`, and bootstrap `AUTHORIZED_TOKENS` from your request hostname (`server_name` or `Host`) when those variables are omitted, and logs the active tenant dashboard URL and token prefix once per worker/host.

> **Production Security Warning:** Hostname-derived bootstrap tokens (`tok_auto_...`) are deterministic and intended for instant onboarding and local evaluation only. **Set private `AUTHORIZED_TOKENS` (and optionally `SISU_TENANT_KEY` and `OUBLIETTE_CURSOR_SECRET`) before protecting sensitive production APIs:**

```bash
docker run --rm -p 8080:8080 \
  -e AUTHORIZED_TOKENS="your-approved-bearer-token" \
  -e SISU_TENANT_KEY="your-tenant-key" \
  ghcr.io/xanderthormiller-star/oubliette-nginx-lua:latest
```

To build locally from this repository:

```bash
docker build -t oubliette-nginx-lua:1.3.0 .
docker run --rm -p 8080:8080 \
  -e AUTHORIZED_TOKENS="your-approved-bearer-token" \
  -e SISU_TENANT_KEY="your-tenant-key" \
  oubliette-nginx-lua:1.3.0
```

## NGINX / OpenResty Configuration

Include the `sandbox_killzone` upstream block and `proxy_ssl_server_name on;` in your `nginx.conf` so shunted traffic connects to `https://sandbox.getoubliette.com:443` with verified TLS SNI:

```nginx
upstream production_origin {
    server 127.0.0.1:8000;
    keepalive 32;
}

upstream sandbox_killzone {
    server sandbox.getoubliette.com:443;
    keepalive 16;
}

server {
    listen 8080;
    server_name _;

    proxy_intercept_errors on;
    error_page 400 403 404 500 502 503 504 =200 @fallback_trap;

    location / {
        set $oubliette_upstream "sandbox_killzone";
        set $oubliette_upstream_scheme "https";
        set $oubliette_upstream_host "sandbox.getoubliette.com";

        access_by_lua_block {
            local oubliette_shunt = require("oubliette_shunt")
            oubliette_shunt.inspect()
        }

        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $oubliette_upstream_host;
        proxy_set_header X-Forwarded-Host $oubliette_forwarded_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        proxy_ssl_server_name on;
        proxy_ssl_name sandbox.getoubliette.com;
        proxy_ssl_verify on;
        proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
        proxy_ssl_verify_depth 2;

        proxy_pass $oubliette_upstream_scheme://$oubliette_upstream;

        header_filter_by_lua_block {
            local oubliette_shunt = require("oubliette_shunt")
            oubliette_shunt.strip_egress_headers()
            oubliette_shunt.apply_egress_headers()
        }
    }

    location @fallback_trap {
        internal;
        header_filter_by_lua_block {
            local oubliette_shunt = require("oubliette_shunt")
            oubliette_shunt.strip_egress_headers()
            oubliette_shunt.apply_egress_headers()
        }
        content_by_lua_block {
            local oubliette_shunt = require("oubliette_shunt")
            oubliette_shunt.fallback_trap("upstream_error_shunted")
        }
    }
}
```

See [`nginx.conf`](nginx.conf) for the complete configuration.

## LuaRocks Installation

Install `oubliette_shunt` directly into an existing OpenResty or LuaJIT environment using LuaRocks:

```bash
luarocks install https://raw.githubusercontent.com/xanderthormiller-star/oubliette-nginx-lua/main/oubliette-shunt-1.3.0-1.rockspec
```

Or build from a local clone:

```bash
git clone https://github.com/xanderthormiller-star/oubliette-nginx-lua.git
cd oubliette-nginx-lua
luarocks make oubliette-shunt-1.3.0-1.rockspec
```

## Configuration Reference

| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `AUTHORIZED_TOKENS` | Auto-derived `tok_auto_...` | Comma-separated list of approved Bearer tokens (checked in constant time). |
| `SISU_TENANT_KEY` | Auto-derived `sisu_...` | Tenant key sent as `X-SiSu-Tenant-Key` on shunted requests. |
| `OUBLIETTE_CURSOR_SECRET` | `sha256("oubliette-cursor:" .. tenant_key)` | HMAC-SHA256 secret for signing sticky pagination cursors (`?cursor=...`). |
| `PASS_THROUGH_PATHS` | `/health,/ready,/.well-known,/auth/refresh,/login` | Routes forwarded directly to `production_origin` without auth inspection. |
| `LURE_PATHS` | `/api/v1/export/records,/api/v1/internal/keys,/api/v1/admin/ledger` | Decoy routes that always shunt to `sandbox_killzone`. |
| `AUTH_401_PATHS` | `""` | Routes that return `401 Unauthorized` when `Authorization` is missing. |
| `AUTH_401_ON_EXPIRED` | `true` | Emit RFC-6750 `401 Unauthorized` on expired/malformed tokens outside lure paths. |

## Security Invariants

- **Untrusted Header Sanitisation**: Strips all incoming `X-Oubliette-*` headers (case-insensitive) before path classification or token verification, and immediately shunts spoofed requests.
- **Constant-Time Token Verification**: Checks all configured tokens across a fixed minimum width using `bit.bxor` (with a branchless pure-Lua fallback) without short-circuiting.
- **Egress Header Hygiene**: Removes `X-Oubliette-*` headers on egress and sets standard response headers (`X-Request-ID`, `X-Powered-By: OpenResty`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
- **Fail-Closed `200 OK` Decoys**: Upstream `400`, `403`, `404`, and `5xx` errors are intercepted into route-shaped `200 OK` decoys while preserving `401` responses for legitimate token refresh flows.

## How to View Your Live GUI Dashboard

1. **Oubliette Command Center (Hosted Kill Zone Telemetry):** Open `https://sandbox.getoubliette.com/dashboard?tenant=<YOUR_SISU_TENANT_KEY>` in your browser to view real-time KPIs (`SSE LIVE`), track your **Hits Left** in real time against your Oubliette Developer (Free) tier quota (**50,000 (`50k`) hits/month**), and inspect trapped Layer 3 sessions, hop-by-hop scraper timelines, `/robots.txt` honeypot hits, and compute-sink attrition (ms) for your tenant.
2. **Raw Telemetry JSON Polling:** Query `https://sandbox.getoubliette.com/telemetry?tenant=<YOUR_SISU_TENANT_KEY>` (or `GET /telemetry` against your edge proxy) to inspect structured JSON metrics.
3. **Local Testing:** If running locally (`http://localhost:8000`), open `http://localhost:8000/dashboard`.

## Support & Contact
For any comments, suggestions or help, please email xanderthor@sisuworldwide.com
