# MoleTLS

🐭 A minimal HTTP reverse proxy with embedded WASM frontend, written in pure Rust.

## Features

- Dynamic reverse proxy with configurable routing rules
- Domain-based virtual hosting (match by Host header)
- CRUD API for proxy configuration (`/api/services`)
- Admin login required for every management operation (HTTP Basic)
- Single admin account persisted to `account.json` with bcrypt hash, editable from the UI
- ACME (RFC 8555) certificate automation with configurable directory + EAB and Cloudflare DNS-01 validation
- Header passthrough with Host override
- Query string preservation
- Connection pooling (reuse HTTP client)
- Embedded WASM frontend (single binary deployment)
- i18n support (Chinese / English)

## Quick Start

```bash
# Build
./build.sh debug     # debug mode

# Run
./target/debug/mole-tls

# Open http://localhost:7999/
```

Default admin credentials are `admin` / `admin` (defined in `src/auth.rs`). On first run
the account is written to `account.json` in the working directory (bcrypt hash, owner-only
permissions). Change the username/password from the Settings page (账户管理) or the account
API below; `account.json` survives restarts.

### ACME certificates

Open the 证书管理 (Certificates) page to configure the ACME directory URL, optional EAB
credentials (key ID + HMAC key, needed by some CAs such as FreeSSL/TrustAsia), the Cloudflare
API token and certificate domains, then click "申请/续期" to issue or renew. Certificates
are stored under `certs/<domain>/fullchain.pem` and `certs/<domain>/privkey.pem`; the ACME
account key lives in `certs/account_key.pem` and settings in `certs/config.json`.

DNS-01 validation via Cloudflare requires:

- A Cloudflare API token with `Zone:DNS:Edit` permission stored in the settings.
- The domain's DNS zone hosted on Cloudflare. During issuance MoleTLS creates a temporary
  `_acme-challenge.<domain>` TXT record, waits for it to propagate, lets the CA validate, then
  removes the record. No inbound port (80/443) is needed, so it works behind CGNAT or a proxy.
- Any RFC 8555 ACME server can be used by filling in its directory URL (e.g. FreeSSL
  `https://acme.freessl.cn/directory` with its EAB key ID / HMAC key, or a self-hosted Pebble).

## Testing

```bash
# Frontend page
curl http://localhost:7999/

# Admin API (login required)
curl -u admin:admin http://localhost:7999/api/status
# {"status":"running","backend":"httpbin.org","port":7999}

# Without credentials -> 401
curl http://localhost:7999/api/status

# List proxy configs
curl -u admin:admin http://localhost:7999/api/services
# []

# Add a proxy rule
curl -u admin:admin -X POST http://localhost:7999/api/services \
  -H 'Content-Type: application/json' \
  -d '{"name":"test","domain":"test.local","target_url":"http://httpbin.org"}'

# Delete a proxy rule
curl -u admin:admin -X DELETE http://localhost:7999/api/services/test

# Show current account
curl -u admin:admin http://localhost:7999/api/account
# {"username":"admin"}

# Change username/password (new_password omitted or empty keeps the current password)
curl -u admin:admin -X POST http://localhost:7999/api/account \
  -H 'Content-Type: application/json' \
  -d '{"current_password":"admin","username":"admin","new_password":"newsecret"}'
# Use -u admin:newsecret from now on

# Show ACME settings and certificate domains
curl -u admin:admin http://localhost:7999/api/certs

# Update ACME settings (directory URL, EAB credentials, Cloudflare API token)
curl -u admin:admin -X POST http://localhost:7999/api/certs/settings \
  -H 'Content-Type: application/json' \
  -d '{"directory_url":"https://acme.freessl.cn/directory","eab_kid":"kid","eab_hmac_key":"hmac","cf_api_token":"cf-token"}'

# Add a certificate domain
curl -u admin:admin -X POST http://localhost:7999/api/certs/domains \
  -H 'Content-Type: application/json' \
  -d '{"domain":"kk.test.cn"}'

# Issue or renew a certificate (runs Cloudflare DNS-01 validation synchronously)
curl -u admin:admin -X POST http://localhost:7999/api/certs/domains/kk.test.cn/issue

# Delete a certificate domain and its stored certificate
curl -u admin:admin -X DELETE http://localhost:7999/api/certs/domains/kk.test.cn
```

## Tech Stack

### Backend

| Crate | Purpose |
|-------|---------|
| tokio | Async runtime |
| axum | Web framework |
| hyper | HTTP protocol |
| hyper-util | HTTP client |
| rust-embed | Embed frontend assets |
| serde / serde_json | JSON serialization |
| base64 | Basic auth header |
| bcrypt | Password hash storage/verification |
| reqwest | ACME HTTPS client (rustls) |
| ring | ES256 JWS signing + account key |
| rcgen | Certificate key / CSR generation |
| pem | PEM encode/decode |
| x509-parser | Certificate expiry parsing |
| tracing | Logging |

### Frontend

| Crate | Purpose |
|-------|---------|
| leptos | WASM UI framework |
| gloo-net | HTTP client for WASM |
| serde | JSON deserialization |
| base64 | Basic auth header |

## Project Structure

```
MoleTLS/
├── Cargo.toml          # Workspace + backend dependencies
├── build.sh            # Build script (debug/release)
├── README.md
├── src/
│   ├── main.rs         # Routing + fallback dispatcher
│   ├── auth.rs         # Admin account + Basic auth middleware
│   ├── acme.rs         # ACME client (RFC 8555) + issuance flow
│   ├── dns.rs          # DNS-01 provider abstraction + TXT propagation check
│   ├── dns/
│   │   └── cloudflare.rs # Cloudflare DNS provider
│   ├── proxy.rs        # AppState + proxy forwarding
│   ├── services.rs     # /api/services handlers
│   ├── status.rs       # /api/status handler
│   └── assets.rs       # Embedded frontend serving
├── frontend/
│   ├── Cargo.toml      # Frontend dependencies
│   ├── Trunk.toml      # Trunk build config
│   ├── index.html      # HTML entry
│   ├── style.css       # Global styles
│   └── src/
│       ├── main.rs     # App entry, routing, sidebar
│       ├── auth.rs     # Login page + admin session
│       ├── services.rs # Proxy config management page
│       ├── certs.rs    # ACME certificate management page
│       ├── settings.rs # Settings page
│       ├── status.rs   # Status page
│       ├── i18n.rs     # i18n loader
│       └── lang/
│           ├── mod.rs
│           ├── zh.rs   # Chinese translations
│           └── en.rs   # English translations
└── target/
    ├── frontend/       # Trunk build output (embedded at compile time)
    ├── release/        # Backend binary
    └── debug/          # Debug builds
```

Runtime files (working directory): `account.json` for the admin account and `certs/` for ACME
config, account key and issued certificates.

## Architecture

```
Single Binary (mole-tls)
├── Embedded Frontend (WASM + JS + HTML)
├── Admin API (HTTP Basic, account stored in account.json)
│   ├── GET    /api/status       → Server status
│   ├── GET    /api/services     → List proxy configs
│   ├── POST   /api/services     → Add proxy config
│   ├── DELETE /api/services/:name → Delete proxy config
│   ├── GET    /api/account      → Current account name
│   ├── POST   /api/account      → Update username/password
│   ├── GET    /api/certs        → ACME settings + certificate domain status
│   ├── POST   /api/certs/settings → Update directory URL / EAB / Cloudflare token
│   ├── POST   /api/certs/domains → Add certificate domain
│   ├── DELETE /api/certs/domains/:domain → Remove domain + stored cert
│   └── POST   /api/certs/domains/:domain/issue → Issue/renew via ACME DNS-01 (Cloudflare)
└── Dynamic Reverse Proxy (domain-based virtual hosting)

Request Flow:
localhost:7999/         → Serve index.html (embedded)
localhost:7999/*.js,wasm → Serve assets (embedded)
localhost:7999/api/*    → Admin API (401 without credentials)
<domain>:7999/*         → Proxy to matched target_url
* (no match)            → 404
```

## Learning Goals

This project is built incrementally to learn Rust:

1. [x] Basic HTTP reverse proxy
2. [x] Query params & Host header handling
3. [x] Connection pooling (LazyLock client)
4. [x] Admin API endpoint
5. [x] WASM frontend (Leptos)
6. [x] Single binary deployment (rust-embed)
7. [x] Configurable backend (dynamic proxy rules)
8. [x] Multiple routing rules (domain-based virtual hosting)
9. [ ] TLS/SSL support
10. [x] Authentication (admin login for management API)
11. [ ] Tunnel (NAT traversal)
12. [x] ACME certificate automation (Cloudflare DNS-01)

## License

MIT
