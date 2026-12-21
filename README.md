# Oubliette Edge Shunt — OpenResty / NGINX Lua Module (v1.7.0, MIT)

Hardened OpenResty / NGINX reverse-proxy ingress implementing SiSu's Oubliette Architecture Layer-0 / Layer-1 edge shunt with zero predictable auth defaults, false-positive protection, Architecture 1 Zero Trust origin auth, O(1) route-specific edge-local decoys with dynamic neutral branding, repeat-stable ETags, compact HMAC-SHA256 cursors, cryptographic canary provenance, and PII-scrubbed signed telemetry.

## What's New in v1.7.0

- **Dynamic Neutral Branding (`DECOY_BRAND_NAME`)**: Removes all hardcoded brand strings from `/dashboard`, `/telemetry`, `/lure`, HTML titles, and JSON metadata. Derives a neutral workspace label from the `Host` header when `DECOY_BRAND_NAME` is unset (fallback `"API Workspace"`).
- **Differentiated Route-Specific Schemas**:
  - `/api/v1/records`: Paginated list envelope (`object: "list"`, `data[]`/`items[]`, `has_more`, `next_cursor`, `limit`, `request_timestamp`) with realistic base62 IDs (`rec_...`), non-round amounts, and monotonically descending ISO-8601 UTC timestamps across pages.
  - `/api/v1/export/records`: Distinct `export_job` manifest (`id: "exp_..."`, `format: "jsonl"`, `row_count`, `byte_size`, `checksum_sha256`, `download_url`) and `export_chunk` batch-chunk records on `?part=`/`?cursor=`.
  - `/dashboard`: Minimal SSO/Workspace sign-in HTML with email/password form, deterministic `csrf_token`, `"Continue with SSO"`, `X-Frame-Options: DENY`, `Content-Security-Policy`, and `Referrer-Policy`.
  - `/telemetry` (`TELEMETRY_DECOY_STYLE`): Defaults to `"status-summary"` (`service`, `status: "operational"`, `region`, `api_version`, `uptime_pct: 99.98`, `build`, `checked_at`) with zero fake tenant counters; also supports `"auth-shell"` and `"metrics-stub"`.
- **Realistic Headers, Compact Cursors & Repeat Stability**: Emits `X-Request-Id`, repeat-stable `ETag`, `Last-Modified`, `Vary: Accept-Encoding, Authorization`, `RateLimit-Limit`, `RateLimit-Remaining` (varying per cursor/session hash from `120`), `RateLimit-Reset`, `X-Content-Type-Options: nosniff`, `Cache-Control` (`private, max-age=15` on list/status routes; `no-store` on dashboard/auth/export-download), and `X-Api-Version: 2026-04-01` (`DECOY_API_VERSION`). Uses compact `base64url` cursors (`{"p":<page>,"t":<epoch>,"s":"<8-byte-hmac-tag>"}`), non-repeating provenance canaries (`reference_id`/`external_ref`/`trace_code`), and optional `DECOY_LATENCY_JITTER_MS` (default `"0"`).

## Canary Verifier CLI

Verify any `acct_ref` (`ref_<10-hex>`) or `trace_code` (`TC-<4>-<6>`) found in scraped or leaked data against your `CANARY_SECRET` (or `OUBLIETTE_CURSOR_SECRET` when `CANARY_SECRET` is unset):

```bash
python3 - <<'PY' "$CANARY_VALUE"
import hashlib, hmac, os, re, sys

val = sys.argv[1].strip()
canary_secret = os.environ.get("CANARY_SECRET", "").encode()
if not canary_secret:
    cursor_secret = os.environ["OUBLIETTE_CURSOR_SECRET"].encode()
    canary_secret = hmac.new(cursor_secret, b"oubliette-canary-v1:", hashlib.sha256).digest()

if m := re.fullmatch(r"ref_([0-9a-f]{4})([0-9a-f]{6})", val):
    expected = hmac.new(canary_secret, f"acct_ref:{m.group(1)}".encode(), hashlib.sha256).hexdigest()[:6]
    ok = hmac.compare_digest(expected, m.group(2))
elif m := re.fullmatch(r"TC-([0-9A-F]{4})-([0-9A-F]{6})", val):
    expected = hmac.new(canary_secret, f"trace_code:{m.group(1).lower()}".encode(), hashlib.sha256).hexdigest()[:6].upper()
    ok = hmac.compare_digest(expected, m.group(2))
else:
    ok = False

print("VALID CANARY" if ok else "INVALID CANARY")
sys.exit(0 if ok else 1)
PY
```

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
| `DECOY_SCHEMA_PROFILE` | `generic-api` | Decoy payload template: `generic-api`, `catalog`, `ledger`, or `metrics-series` (also sent as `X-SiSu-Schema-Profile` when `DECOY_EXECUTION=remote`). |
| `DECOY_BRAND_NAME` | `""` | Optional workspace brand label for `/dashboard`, `/telemetry`, and `/lure` (derived from `Host` when unset; fallback `"API Workspace"`). |
| `TELEMETRY_DECOY_STYLE` | `status-summary` | `/telemetry` decoy response style: `status-summary`, `auth-shell`, or `metrics-stub`. |
| `DECOY_API_VERSION` | `2026-04-01` | Value emitted in `X-Api-Version` and `/telemetry` `api_version`. |
| `DECOY_LATENCY_JITTER_MS` | `0` | Optional bounded latency jitter (ms) applied before serving edge-local decoys. |
| `CANARY_ENABLED` | `true` | Embeds one format-valid synthetic provenance ID (`acct_ref` or `trace_code`) per decoy response. |
| `CANARY_SECRET` | `""` | Optional HMAC-SHA256 secret for canary IDs (defaults to key derived from `OUBLIETTE_CURSOR_SECRET` with `"oubliette-canary-v1:"`). |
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

For any comments, suggestions or help, please email xanderthor@sisuworldwide.com
