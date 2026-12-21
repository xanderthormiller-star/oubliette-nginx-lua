# Oubliette Edge Shunt — OpenResty / NGINX Lua Module (v1.5.0, MIT)

Hardened OpenResty / NGINX reverse-proxy ingress implementing SiSu's Oubliette Architecture Layer-0 / Layer-1 edge shunt with zero predictable auth defaults, false-positive protection, Architecture 1 Zero Trust origin auth, O(1) edge-local polymorphic decoys, and PII-scrubbed signed telemetry.

## What's New in v1.5.0

- **Zero Predictable Auth Defaults**: Removed all `tok_auto_*` deterministic token generation. If `AUTHORIZED_TOKENS` is empty or unset while `OUBLIETTE_MODE=api-closed`, the plugin fails safe into `shadow-log-only` with a single deduplicated `oubliette_unconfigured_auth_tokens` warning.
- **Three Operational Modes (`OUBLIETTE_MODE`)**:
  - `shadow-log-only` *(default)*: Inspects traffic, scrubs PII, and emits signed telemetry without blocking or shunting requests.
  - `api-closed`: Enforces constant-time XOR Bearer validation and `Cf-Access-Jwt-Assertion` awareness with `AUTH_401_ON_EXPIRED=true` and `PASS_THROUGH_PATHS`.
  - `web-selective`: Protects `PROTECTED_PATH_PREFIXES` (default `/api/`) and lure paths while allowing non-protected web routes, `VERIFIED_CRAWLER_CIDRS` (IPv4/IPv6), and browser HTML navigation (`SHUNT_HTML_NAVIGATION=false` by default).
- **Architecture 1 Zero Trust Origin Auth**: Optional `CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET` (uppercase only) are attached **only** on verified `ORIGIN_URL` requests when both are non-empty; incoming `CF-Access-Client-*` headers are stripped before `SANDBOX_URL` shunts; deduplicated warnings fire on incomplete pairs or `302 -> *.cloudflareaccess.com` / `401` / `403` rejections.
- **Edge-Local O(1) Polymorphic Decoys & Bounded Rate Limiting**: `DECOY_EXECUTION=edge-local` (default; optional `remote` to `SANDBOX_URL`) serves domain-rotated polymorphic JSON + HMAC-SHA256 `?cursor=<base64url-hmac>` tokens (via `resty.openssl.hmac` / `lua-resty-hmac` with pure-Lua HMAC-SHA256 fallback — never `ngx.hmac_sha1`), route-shaped `/dashboard` & `/telemetry` decoys, neutral paginated fallback (`{"status":"ok","records":[],"pagination":{"next_page_token":"...","has_more":false}}`) on upstream errors (`proxy_intercept_errors on`), and bounded `EDGE_MAX_SHUNT_RPS` rate limiting.
- **PII Scrubber & Signed Async Telemetry**: Strips `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization`, `CF-Access-Client-*`, body, and raw query values (keeping sorted keys only), hashes client IP with a daily-rotated salt, and signs async `ngx.timer.at` telemetry (`POST <SANDBOX_URL>/api/v1/ingest/events`) with `X-SiSu-Tenant-Id`, `X-SiSu-Timestamp`, `X-SiSu-Nonce`, and `X-SiSu-Signature` = HMAC-SHA256(`SISU_INGEST_SECRET`, `timestamp + "." + nonce + "." + bodySha256`).
- **Strict Header Isolation**: Clears `X-Oubliette-*` headers on both ingress and egress (`more_clear_headers 'X-Oubliette-*'`).

## Developer Quota & Dashboard

- **Developer Plan**: Includes **50,000 hits/month** on the managed SiSu Sandbox (`https://sandbox.getoubliette.com`).
- **Live Telemetry Dashboard**: View shunted traffic, cursor depth, and tenant metrics at:
  `https://sandbox.getoubliette.com/dashboard?tenant=<YOUR_SISU_TENANT_ID>`

## Generating Secrets (CSPRNG)

Never use predictable strings or hostname-derived tokens in production. Generate high-entropy secrets with a CSPRNG before configuring `AUTHORIZED_TOKENS`, `OUBLIETTE_CURSOR_SECRET`, and `SISU_INGEST_SECRET`:

```bash
# Generate a 256-bit hex secret (run separately for each token/secret)
openssl rand -hex 32
```

## Zero Trust (Architecture 1) & October 5, 2026 Note

Putting an inbound Cloudflare Access login policy in front of your public edge proxy intercepts requests before Oubliette runs, returning `302` redirects that break API clients and `401` refresh flows.

**Architecture 1** keeps the public OpenResty edge open for inspection and places Cloudflare Access on your Layer-0 `ORIGIN_URL`, authenticating from OpenResty to the origin using a Service Token:

1. Set `CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET` (uppercase only) in your environment.
2. Attach a Cloudflare Access **Service Auth** policy matching that Service Token on your `ORIGIN_URL` application.
3. **October 5, 2026 Strict Service Token Auth Note**: Under post-October 5, 2026 Cloudflare Access strict service token enforcement, mismatched or missing Service Auth policies return `302 -> *.cloudflareaccess.com` or `401`/`403`. Oubliette emits a single deduplicated `oubliette_origin_access_rejected` warning when this occurs and never forwards `CF-Access-Client-*` credentials to `SANDBOX_URL`.

## Honest Differentiation vs. Cloudflare AI Labyrinth

Cloudflare AI Labyrinth is an effective built-in **HTTP tarpit for HTML web crawlers**: when enabled on a Cloudflare zone, it injects hidden `rel="nofollow"` links to AI-generated decoy HTML pages to waste scraping crawler budgets.

**Oubliette (`nginx-lua`)** solves a different problem:
- **API-First & Protocol-Native**: Inspects Bearer tokens and `Cf-Access-Jwt-Assertion` headers on JSON/REST APIs, serving domain-rotated polymorphic JSON schemas and HMAC-SHA256 `?cursor=` pagination chains rather than HTML link graphs.
- **False-Positive Guard**: Preserves `PASS_THROUGH_PATHS`, RFC-6750 `401 Unauthorized` token-refresh recovery (`AUTH_401_ON_EXPIRED=true`), `VERIFIED_CRAWLER_CIDRS`, and `SHUNT_HTML_NAVIGATION=false` in `web-selective` mode so legitimate SDKs, browsers, and verified search crawlers are not trapped.
- **Runs Anywhere OpenResty Runs**: Operates on your own NGINX/OpenResty ingress or container with O(1) edge-local decoy execution (`DECOY_EXECUTION=edge-local`) and PII-scrubbed, HMAC-signed async telemetry.

## Configuration

| Environment Variable | Default | Purpose |
| --- | --- | --- |
| `OUBLIETTE_MODE` | `shadow-log-only` | `shadow-log-only`, `api-closed`, or `web-selective`. |
| `DECOY_EXECUTION` | `edge-local` | `edge-local` (O(1) in-process decoys) or `remote` (proxy to `SANDBOX_URL`). |
| `ORIGIN_URL` | `""` | Optional Layer-0 origin URL (falls back to `production_origin` upstream). |
| `SANDBOX_URL` | `https://sandbox.getoubliette.com` | SiSu Layer-1 Sandbox and telemetry ingest base URL. |
| `AUTHORIZED_TOKENS` | `""` | Comma-separated Bearer tokens (checked in constant-time XOR; `api-closed` fails safe to `shadow-log-only` if empty). |
| `PASS_THROUGH_PATHS` | `/health,/ready,/.well-known,/auth/refresh,/login` | Paths routed straight to Layer-0 without auth. |
| `PROTECTED_PATH_PREFIXES` | `/api/` | Protected prefixes enforced in `web-selective` mode. |
| `SHUNT_HTML_NAVIGATION` | `false` | Whether browser HTML navigations on protected paths can be shunted in `web-selective` mode. |
| `VERIFIED_CRAWLER_CIDRS` | `""` | Comma-separated IPv4/IPv6 CIDRs allowed to pass through in `web-selective` mode. |
| `LURE_PATHS` | `/api/v1/export/records,/api/v1/internal/keys,/api/v1/admin/ledger` | Decoy paths (`/api/v1/keys/fragment`, `/dashboard`, `/telemetry` always included). |
| `AUTH_401_PATHS` | `""` | Non-lure paths that return `401 Unauthorized` even when `Authorization` is missing. |
| `AUTH_401_ON_EXPIRED` | `true` | Emit RFC-6750 `401 Unauthorized` on expired/malformed tokens for non-lure paths. |
| `OUBLIETTE_CURSOR_SECRET` | `""` | HMAC-SHA256 key for `?cursor=` tokens (falls back to `SISU_TENANT_KEY`, then ephemeral per-worker CSPRNG). |
| `EDGE_MAX_SHUNT_RPS` | `100` | Bounded per-second shunt rate limit before returning `429 Too Many Requests`. |
| `CF_ACCESS_CLIENT_ID` | `""` | Optional Cloudflare Access Service Token Client ID for `ORIGIN_URL` only. |
| `CF_ACCESS_CLIENT_SECRET` | `""` | Optional Cloudflare Access Service Token Client Secret for `ORIGIN_URL` only. |
| `SISU_TENANT_ID` / `SISU_TENANT_KEY` | `""` | Tenant identifier sent in `X-SiSu-Tenant-Id` / `X-SiSu-Tenant-Key`. |
| `SISU_INGEST_SECRET` | `""` | HMAC-SHA256 secret for signing async `POST /api/v1/ingest/events` telemetry. |

## Usage

```bash
export OUBLIETTE_MODE="api-closed"
export DECOY_EXECUTION="edge-local"
export AUTHORIZED_TOKENS="$(openssl rand -hex 32)"
export OUBLIETTE_CURSOR_SECRET="$(openssl rand -hex 32)"
export SISU_TENANT_ID="your-sisu-tenant-id"
export SISU_INGEST_SECRET="$(openssl rand -hex 32)"
openresty -p "$(pwd)" -c nginx.conf
```

## Support & Feedback

For feedback, suggestions, and help, please email [XanderThor@sisuworldwide.com](mailto:XanderThor@sisuworldwide.com).
