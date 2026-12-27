# MoleTLS

🐭 A minimal HTTP reverse proxy with embedded WASM frontend, written in pure Rust.

## Features

- Dynamic reverse proxy with configurable routing rules, listen ports and per-entry TLS
- Proxy entries persisted to `proxies.json` and listeners restored on startup
- Domain-based virtual hosting (match by Host header)
- CRUD API for proxy configuration (`/api/services`)
- Admin login required for every management operation (HttpOnly session cookie; HTTP Basic also accepted for API clients)
- Single admin account persisted to `account.json` with bcrypt hash, editable from the UI
- ACME secrets stay server-side (`certs/config.json`, 0600) and are never echoed back by GET
- Security headers on admin responses (CSP, nosniff, frame denial, HSTS over TLS)
- ACME (RFC 8555) certificate automation with configurable directory + EAB and Cloudflare DNS-01 validation
- Per-proxy listen port; entries with TLS enabled terminate HTTPS using the domain's SNI certificate
- STUN TCP NAT traversal (IPv4, NAT1 / full-cone NAT) with automatic mapping refresh and reconnect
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

# Cross-compile for aarch64 (requires rustup target + cross gcc)
./build.sh release aarch64         # aarch64-unknown-linux-gnu
./build.sh release aarch64-musl    # aarch64-unknown-linux-musl
# Output: ./target/aarch64-unknown-linux-gnu/release/mole-tls (or ...-musl/...)

# Open http://localhost:7999/ (admin UI + API defaults to 127.0.0.1;
# use the TLS reverse proxy for remote access)
# Proxies listen on the ports configured per entry
```

Admin UI/API listens on `127.0.0.1:7999` by default. For first-time setup on a
headless router where no reverse proxy exists yet, bind it to a reachable address
temporarily:

```bash
MOLETLS_ADMIN_BIND=0.0.0.0 ./mole-tls
# or: ./mole-tls --admin-bind 0.0.0.0
# or a specific address/port: ./mole-tls --admin-bind 192.168.1.2:7999
# then open http://<router-ip>:7999/
```

This exposes the admin UI over plaintext HTTP; use it only during initial setup
(or inside a trusted LAN), change the default password, and switch back to the
loopback default (or firewall the port) once the TLS reverse proxy is configured.

Default admin credentials are `admin` / `admin` (defined in `src/auth.rs`). On first run
the account is written to `account.json` in the working directory (bcrypt hash, owner-only
permissions). **When signing in with the default password, changing it is mandatory**: until
a new password is set, the admin UI only shows the change-password form and every admin API
other than `GET/POST /api/account` returns `403 password_change_required`. While the default
password is active, only direct loopback/LAN connections are accepted; requests through the TLS
reverse proxy or from public peers return `403 local_setup_required`, so change the password
locally (or via the temporary LAN admin bind) before exposing the proxy. After changing it,
use the Settings page (账户管理) or the account API below; `account.json` survives restarts.
New passwords must be at least 8 characters.
The browser UI signs in via `POST /api/login` and gets a 12-hour HttpOnly `SameSite=Strict`
session cookie (marked `Secure` when accessed through a TLS reverse proxy); passwords are no
longer stored in browser storage. Logging out, changing credentials, or restarting the server
invalidates sessions. Five consecutive failed login/Basic attempts within 15 minutes from the
same client IP trigger temporary rate limiting (`429 too_many_attempts`) for that client only;
the client IP comes from the socket peer, or from the `X-Forwarded-For` header written by
MoleTLS's own reverse-proxy listeners when the connection arrives over loopback. HTTP Basic
remains available for curl/API clients over TLS.

### STUN NAT traversal

Open the 内网穿透 (NAT Traversal) page to add a STUN tunnel rule. Each rule has a
**channel listen port** and a **forward to target** switch:

- **Enabled (default)**: the rule listens on the channel port and forwards every accepted TCP
  connection to the target `host:port` (usually this host's TLS reverse proxy port such as
  `127.0.0.1:8448`).
- **Disabled (mapping only)**: no local listener or forwarding is started; the rule only keeps
  the STUN mapping alive and reports the mapped public `IP:port`, e.g. when a router port
  forward already points directly at the reverse proxy port (which avoids the extra
  userspace forwarding hop).

In the background the rule keeps a TCP keep-alive connection from the channel port to establish
and refresh a full-cone NAT mapping, queries a TCP STUN server (RFC 5389 Binding request) for
the public mapped `IP:port`, re-checks the mapping periodically, and shows it in the UI.

Requirements:

- The WAN must be NAT1 / full-cone NAT; symmetric NAT (NAT4) will not work. If you can configure
  router port forwarding, forwarding directly to the reverse proxy port is faster and does not
  depend on the NAT type.
- With forwarding enabled, the NAT mapping itself normally delivers inbound traffic to the
  channel port on NAT1; otherwise forward the same channel port to this host (or run MoleTLS
  on the router). UPnP/NAT-PMP is not implemented yet.
- STUN and keep-alive servers must be reachable over TCP. Leaving the fields blank uses a
  built-in TCP STUN server list and `www.baidu.com:80` as keep-alive; enter a custom
  `host:port` if your network blocks them (for example `turn.cloud-rtc.com:80`).
- The mapped public port can change when the WAN reconnects; access uses
  `public_ip:public_port` (or your own redirect/DDNS setup pointing at that address).

Rules are persisted to `tunnels.json` (0600) and restored on startup. Access to the exposed
target is not authenticated by MoleTLS itself; expose your TLS reverse proxy port (not the
plaintext admin port) and keep authentication in the target service. Forwarding rules whose
target points at the local admin bind port are rejected with `tunnel_target_reserved`.

Each rule can set an optional **Webhook URL** (`webhook_url`). When the tunnel first becomes
active and whenever the public mapped address changes, MoleTLS sends a request to that URL.
Options:

- `webhook_method`: `POST` (default), `PUT`, `PATCH` or `GET`.
- `webhook_headers`: optional custom headers, one `Name: value` per line (for example
  `Authorization: Bearer <token>`).
- `webhook_body`: optional body template with `{public_ip}`, `{public_port}`, `{public_addr}`,
  `{name}`, `{listen_port}`, `{target_host}`, `{target_port}` placeholders. When blank, non-GET
  requests send the default JSON payload below and GET requests send no body. `Content-Type:
  application/json` is added unless a custom header already sets it.
- `webhook_success`: optional substring that must be present in the response body in addition
  to an HTTP 2xx status.

The URL itself also supports the same placeholders (values are percent-encoded). Default JSON
payload:

```json
{
  "event": "stun_public_address",
  "name": "tunnel-name",
  "listen_port": 6000,
  "target_host": "127.0.0.1",
  "target_port": 8448,
  "forward": true,
  "public_ip": "203.0.113.10",
  "public_port": 32145,
  "public_addr": "203.0.113.10:32145"
}
```

Failed deliveries (network error, non-2xx, or missing success string) are retried every 15
seconds until succeeding; the URL must be `http://` or `https://`.

Example: updating a Cloudflare Page Rule redirect port directly via the API:

- `webhook_url`: `https://api.cloudflare.com/client/v4/zones/<ZONE_ID>/pagerules/<RULE_ID>`
- `webhook_method`: `PUT`
- `webhook_headers`: `Authorization: Bearer <API_TOKEN>` (token needs Page Rules write / Zone
  write permission)
- `webhook_success`: `"success":true`
- `webhook_body`:

```json
{
  "targets": [
    {"target": "url", "constraint": {"operator": "matches", "value": "*.alonginwind.top/*"}}
  ],
  "actions": [
    {
      "id": "forwarding_url",
      "value": {"url": "https://$1.alonginwind.eu.org:{public_port}/$2", "status_code": 302}
    }
  ],
  "priority": 1,
  "status": "active"
}
```

This only updates the redirect port; updating a DNS `A` record (DDNS) for the target hostname
is a separate Cloudflare API call and can be handled by a Cloudflare Worker webhook instead.

### ACME certificates

Open the 证书管理 (Certificates) page to configure the ACME directory URL, optional EAB
credentials (key ID + HMAC key, needed by some CAs such as FreeSSL/TrustAsia), the Cloudflare
API token and certificate domains, then click "申请/续期" to issue or renew. Existing
certificates are also renewed automatically when they have less than 2 days left (checked
every 12 hours). Wildcard domains (`*.example.com`) are supported through DNS-01. Certificates are stored under
`certs/<domain>/fullchain.pem` and `certs/<domain>/privkey.pem` (wildcards use `_` in place
of `*`, e.g. `certs/_.example.com/`); the ACME account key lives in `certs/account_key.pem`
and settings (including the EAB Key ID, EAB HMAC key and Cloudflare token) in
`certs/config.json` with owner-only permissions. EAB credentials and secrets are write-only
through the API: responses only report `has_eab_kid` / `has_eab_hmac_key` /
`has_cf_api_token`, and leaving those fields empty on save keeps the stored value. Restrict
the Cloudflare token to `Zone:DNS:Edit` for the required zone(s).

DNS-01 validation via Cloudflare requires:

- A Cloudflare API token with `Zone:DNS:Edit` permission stored in the settings.
- The domain's DNS zone hosted on Cloudflare. During issuance MoleTLS creates a temporary
  `_acme-challenge.<domain>` TXT record (for `*.example.com` this is `_acme-challenge.example.com`),
  waits for it to propagate, lets the CA validate, then removes the record. No inbound port
  (80/443) is needed, so it works behind CGNAT or a proxy.
- Any RFC 8555 ACME server can be used by filling in its directory URL (e.g. FreeSSL
  `https://acme.freessl.cn/directory` with its EAB key ID / HMAC key, or a self-hosted Pebble).

### Proxy entries and TLS

Each reverse proxy entry has a name, domain, target URL, listen port and TLS toggle. Entries are
saved to `proxies.json` on add/delete and reloaded at startup, which re-binds their listeners.
Adding an
entry binds its listen port (port 7999 is reserved for the admin UI); deleting the last entry on
a port stops that listener. Entries sharing a port share one listener and are dispatched by SNI
(TLS) / Host header (HTTP); a port cannot mix TLS and plaintext entries. When TLS is enabled the
certificate for the Host is loaded by SNI from `certs/<domain>/fullchain.pem` + `privkey.pem`
(issue it from the Certificates page first) and cached in memory; renewal refreshes the cache.
If no exact certificate exists, a matching single-label wildcard certificate (e.g.
`*.example.com` for `a.example.com`) is used instead. A proxy entry's domain may itself be
a single-label wildcard (e.g. `*.example.com`): it then matches any one-label subdomain for
both Host dispatch and SNI certificate selection (exact-domain entries win over wildcard
entries on the same port; the base domain itself does not match).

## Testing

```bash
# Mandatory first step after a fresh start: default password must be changed first
# (other admin APIs return 403 password_change_required until then; the forced
# change does not re-verify the current password)
curl -u admin:admin -X POST http://localhost:7999/api/account \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","new_password":"newsecret"}'

# Frontend page
curl http://localhost:7999/

# Admin API (login required; Basic auth still works for scripts)
curl -u admin:newsecret http://localhost:7999/api/status
# {"status":"running","backend":"httpbin.org","port":7999}

# Cookie session flow used by the browser (cookie jar holds the session)
curl -c cookies.txt -X POST http://localhost:7999/api/login \
  -H 'Content-Type: application/json' -d '{"username":"admin","password":"newsecret"}'
curl -b cookies.txt http://localhost:7999/api/status
curl -b cookies.txt -X POST http://localhost:7999/api/logout

# Without credentials -> 401
curl http://localhost:7999/api/status

# List proxy configs
curl -u admin:newsecret http://localhost:7999/api/services
# []

# Add a proxy rule (listens on port 8080, plain HTTP)
curl -u admin:newsecret -X POST http://localhost:7999/api/services \
  -H 'Content-Type: application/json' \
  -d '{"name":"test","domain":"test.local","target_url":"http://httpbin.org","port":8080,"tls":false}'

# Add a TLS proxy rule (HTTPS on port 443 using the ACME cert for kk.test.cn)
curl -u admin:newsecret -X POST http://localhost:7999/api/services \
  -H 'Content-Type: application/json' \
  -d '{"name":"https-test","domain":"kk.test.cn","target_url":"http://localhost:8080","port":443,"tls":true}'

# Delete a proxy rule
curl -u admin:newsecret -X DELETE http://localhost:7999/api/services/test

# Show current account
curl -u admin:newsecret http://localhost:7999/api/account
# {"username":"admin"}

# Change username/password (new_password omitted or empty keeps the current password)
curl -u admin:newsecret -X POST http://localhost:7999/api/account \
  -H 'Content-Type: application/json' \
  -d '{"current_password":"newsecret","username":"admin","new_password":"newsecret2"}'
# Use -u admin:newsecret2 from now on

# Show ACME settings and certificate domains
curl -u admin:newsecret http://localhost:7999/api/certs

# Update ACME settings (empty/omitted secret fields keep their stored values)
curl -u admin:newsecret -X POST http://localhost:7999/api/certs/settings \
  -H 'Content-Type: application/json' \
  -d '{"directory_url":"https://acme.freessl.cn/directory","eab_kid":"kid","eab_hmac_key":"hmac","cf_api_token":"cf-token"}'

# Add a certificate domain
curl -u admin:newsecret -X POST http://localhost:7999/api/certs/domains \
  -H 'Content-Type: application/json' \
  -d '{"domain":"kk.test.cn"}'

# Issue or renew a certificate (runs Cloudflare DNS-01 validation synchronously)
curl -u admin:newsecret -X POST http://localhost:7999/api/certs/domains/kk.test.cn/issue

# Delete a certificate domain and its stored certificate
curl -u admin:newsecret -X DELETE http://localhost:7999/api/certs/domains/kk.test.cn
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
| base64 | Basic auth parsing and session token encoding |
| bcrypt | Password hash storage/verification |
| reqwest | ACME HTTPS client (rustls) |
| aws-lc-rs | ES256 JWS signing, account key, SHA-256/HMAC, random and TLS provider |
| rcgen | Certificate key / CSR generation (aws-lc-rs backend) |
| pem | PEM encode/decode |
| x509-parser | Certificate expiry parsing |
| rustls / tokio-rustls | TLS 1.2/1.3 termination (aws-lc-rs provider, post-quantum key exchange) |
| rustls-pemfile | PEM certificate/key loading |
| tower | Router as hyper service |
| tracing | Logging |

### Frontend

| Crate | Purpose |
|-------|---------|
| leptos | WASM UI framework |
| gloo-net | HTTP client for WASM |
| serde | JSON deserialization |

## Project Structure

```
MoleTLS/
├── Cargo.toml          # Workspace + backend dependencies
├── build.sh            # Build script (debug/release, optional target)
├── .cargo/config.toml  # aarch64 cross-compile linker settings
├── README.md
├── src/
│   ├── main.rs         # Routing + security headers + fallback dispatcher
│   ├── auth.rs         # Admin account + login sessions + auth middleware
│   ├── acme.rs         # ACME client (RFC 8555) + issuance flow
│   ├── tls.rs          # SNI certificate resolver for HTTPS listeners
│   ├── listeners.rs    # Dynamic per-port HTTP/TLS proxy listeners
│   ├── stun.rs         # STUN TCP NAT traversal rules + runtime
│   ├── dns.rs          # DNS-01 provider abstraction + TXT propagation check
│   ├── dns/
│   │   └── cloudflare.rs # Cloudflare DNS provider
│   ├── proxy.rs        # AppState + proxy config + per-port forwarding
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
│       ├── tunnels.rs  # STUN NAT traversal page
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

Runtime files (working directory): `account.json` for the admin account, `proxies.json` for
reverse proxy entries, `tunnels.json` for STUN tunnel rules and `certs/` for ACME config,
account key and issued certificates.

## Architecture

```
Single Binary (mole-tls)
├── Embedded Frontend (WASM + JS + HTML)
├── Admin API (session cookie or HTTP Basic, account stored in account.json)
│   ├── POST   /api/login        → Sign in, sets HttpOnly session cookie
│   ├── POST   /api/logout       → Revoke session and clear cookie
│   ├── GET    /api/session      → Check whether the session cookie is valid
│   ├── GET    /api/status       → Server status
│   ├── GET    /api/services     → List proxy configs
│   ├── POST   /api/services     → Add proxy config
│   ├── DELETE /api/services/:name → Delete proxy config
│   ├── GET    /api/tunnels      → List STUN tunnel rules + mapping status
│   ├── POST   /api/tunnels      → Add STUN tunnel rule
│   ├── DELETE /api/tunnels/:name → Delete STUN tunnel rule
│   ├── GET    /api/account      → Current account name
│   ├── POST   /api/account      → Update username/password
│   ├── GET    /api/certs        → ACME settings + certificate domain status
│   ├── POST   /api/certs/settings → Update directory URL / EAB / Cloudflare token
│   ├── POST   /api/certs/domains → Add certificate domain
│   ├── DELETE /api/certs/domains/:domain → Remove domain + stored cert
│   └── POST   /api/certs/domains/:domain/issue → Issue/renew via ACME DNS-01 (Cloudflare)
└── Per-Port Reverse Proxy Listeners (HTTP / HTTPS with SNI)

Request Flow:
localhost:7999/         → Serve index.html (embedded admin UI)
localhost:7999/*.js,wasm → Serve assets (embedded)
localhost:7999/api/*    → Admin API (401 without credentials)
<domain>:<port>/*       → Listener for the port: Host (HTTP) or SNI (TLS) match → target_url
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
9. [x] TLS/SSL support
10. [x] Authentication (admin login for management API)
11. [x] Tunnel (STUN TCP NAT traversal, NAT1)
12. [x] ACME certificate automation (Cloudflare DNS-01)

## License

MIT
