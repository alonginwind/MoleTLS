# MoleTLS

🐭 A minimal HTTP reverse proxy with embedded WASM frontend, written in pure Rust.

## Features

- Dynamic reverse proxy with grouped web services: one listen port, TLS switch, common domain suffix and default action per service, plus sub-rules forwarding to different backends
- Web services persisted to `proxies.json` and listeners restored on startup (legacy flat entries are auto-migrated)
- Domain-based virtual hosting (match by Host header; exact domains win over single-label wildcard sub-rules) with an optional path prefix written in the domain field (e.g. `log/ws/id`, matched on segment boundaries, longest prefix wins, request path forwarded unchanged)
- CRUD API for web services and sub-rules (`/api/services`, `/api/services/:name/settings`, `/api/services/:name/rules`)
- Per-rule in-memory connection logs (last 1000 requests with time, client IP, method, host/path, status and duration), including unmatched requests that hit the service's default action and listener-level events (every accepted TCP connection is logged immediately, plus TLS handshake failures and HTTP/HTTPS connection errors), viewable and clearable from the UI
- Admin login required for every management operation (HttpOnly session cookie; HTTP Basic also accepted for API clients)
- Single admin account persisted to `account.json` with bcrypt hash, editable from the UI
- ACME secrets stay server-side (`certs/config.json`, 0600) and are never echoed back by GET
- Security headers on admin responses (CSP, nosniff, frame denial, HSTS over TLS)
- ACME (RFC 8555) certificate automation with configurable directory + EAB and Cloudflare DNS-01 validation
- Per-service listen port; TLS-enabled services terminate HTTPS using the domain's SNI certificate and apply the default action to unmatched SNI
- STUN TCP NAT traversal (IPv4, NAT1 / full-cone NAT) with automatic mapping refresh and reconnect
- DDNS: periodically detects the public IPv4 over HTTPS and keeps Cloudflare `A` records in sync, updating only when the address changes
- Header passthrough with Host override
- Query string preservation
- Connection pooling (reuse HTTP client)
- Embedded WASM frontend (single binary deployment)
- About page showing the running version and self-update (upload a new mole-tls binary to replace and restart itself)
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
(or inside a trusted LAN), change the initial password, and switch back to the
loopback default (or firewall the port) once the TLS reverse proxy is configured.

On first run a random initial password is generated for username `admin` and printed to
the console (start the server in a terminal to read it); it is shown only once. The
account is written to `account.json` in the working directory (bcrypt hash, owner-only
permissions). Change the password from the Settings page (账户管理) or the account API
below; `account.json` survives restarts. New passwords must be at least 8 characters.
The browser UI signs in via `POST /api/login` and gets a 12-hour HttpOnly `SameSite=Lax`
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

Each tunnel keeps an in-memory log (last 1000 entries with local time, level and message)
covering startup/restore failures, session setup, public address changes, keepalive/recheck
failures, accepted forwarding connections and webhook delivery attempts; hover the 日志 button
for a preview or click it to open, refresh or clear the full log.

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
is a separate Cloudflare API call and is handled by the built-in DDNS page below (or by a
Cloudflare Worker webhook).

### DNS providers

Open the DNS 服务商 (DNS Providers) page to add a DNS provider entry per domain
(choose the provider, currently only Cloudflare, and fill in its API token with
`Zone:DNS:Edit` permission). ACME DNS-01 validation and DDNS pick the entry whose domain
is the longest suffix match for the certificate / record domain (for example an
`example.com` entry covers `home.example.com` and `*.example.com`).

Entries are persisted to `dns.json` (0600) in the working directory and tokens are
write-only through the API: `GET /api/dns` only reports `has_cf_api_token`, and leaving
the token empty on update keeps the stored value.

### DDNS

Open the DDNS 动态域名 page to keep a Cloudflare `A` record pointed at this host's public
IPv4 address:

- Add a record with the hostname (single host or wildcard such as `*.example.com`) and an
  optional **Proxied** (orange cloud) switch; the Cloudflare API token comes from the DNS
  provider entry matching the record's domain.
- Every 5 minutes (plus on add and on "立即检测") MoleTLS probes the public IPv4 over HTTPS
  using the probe endpoints configured on the DDNS page (editable, one `http`/`https` URL per
  line, ordered, with a 10-second timeout per endpoint; the first valid IPv4 answer wins).
  Defaults: `https://api.ipify.org`, `https://www.cloudflare.com/cdn-cgi/trace` and
  `https://ipv4.icanhazip.com`. Each response may be a plain IPv4 body or a `cdn-cgi/trace`
  style body containing an `ip=` line.
- It compares the probed IPv4 (and the record's Proxied flag) with the last successfully
  synced state kept in memory. Unchanged rounds make no Cloudflare API requests at all.
  When it changed (or on the first check after startup), it looks up the zone by name
  and the existing `A` record via the Cloudflare API, caches their ids, and updates (or
  creates when missing) the record; later changes are pushed directly by id without
  re-listing records. Failed writes clear the cached ids so the next round rediscovers
  the record. The update is logged. Clicking "立即检测" forces a sync regardless of the
  local unchanged-state shortcut.
- Probe or API failures keep the existing DNS record untouched, show the error on the page
  and in the record log, and are retried on the next round (or via "立即检测").
- With Proxied enabled Cloudflare only accepts HTTP/HTTPS ports (e.g. 80/443/8080/8443), so
  a custom reverse-proxy port needs Proxied disabled and a Cloudflare redirect rule.

Records are persisted to `ddns.json` (0600) and the probe endpoints to `ddns_probes.json`
(0600), both restored on startup; the Cloudflare token
is never echoed back by GET. Each record keeps an in-memory log (last 1000 entries) covering
probe results, record creation/updates and failures; hover the 日志 button for a preview or
click it to open, refresh or clear the full log. Records can be paused/resumed, checked
immediately or deleted from the page.

### Self-update

Open the 关于 (About) page to see the running version and update MoleTLS in place. Choose a
new `mole-tls` executable and click "上传并更新": the server verifies the upload is a valid
ELF executable matching the current binary's class, endianness and machine, atomically replaces
the running executable (same directory, preserving permissions) and restarts itself in place
with the same arguments, working directory and environment. The browser reloads shortly after;
existing login sessions are invalidated by the restart. Uploads are limited to 64 MiB and the
process needs write permission on the directory containing the executable. The upload is
protected by the same admin authentication as the rest of `/api/*`.

### ACME certificates

Open the 证书管理 (Certificates) page to configure the ACME directory URL, optional EAB
credentials (key ID + HMAC key, needed by some CAs such as FreeSSL/TrustAsia) and certificate
domains, then click "申请/续期" to issue or renew (the Cloudflare token comes from the
DNS provider entry matching the domain). Existing
certificates are also renewed automatically when they have less than 2 days left (checked
every 12 hours). Wildcard domains (`*.example.com`) are supported through DNS-01. Certificates are stored under
`certs/<domain>/fullchain.pem` and `certs/<domain>/privkey.pem` (wildcards use `_` in place
of `*`, e.g. `certs/_.example.com/`); the ACME account key lives in `certs/account_key.pem`
and settings (including the EAB Key ID and EAB HMAC key) in
`certs/config.json` with owner-only permissions. EAB credentials and secrets are write-only
through the API: responses only report `has_eab_kid` / `has_eab_hmac_key`, and leaving those
fields empty on save keeps the stored value. Restrict
the Cloudflare token to `Zone:DNS:Edit` for the required zone(s).

DNS-01 validation via Cloudflare requires:

- A Cloudflare API token with `Zone:DNS:Edit` permission in a DNS provider entry matching
  the domain (DNS providers page).
- The domain's DNS zone hosted on Cloudflare. During issuance MoleTLS creates a temporary
  `_acme-challenge.<domain>` TXT record (for `*.example.com` this is `_acme-challenge.example.com`),
  waits for it to propagate, lets the CA validate, then removes the record. No inbound port
  (80/443) is needed, so it works behind CGNAT or a proxy.
- Any RFC 8555 ACME server can be used by filling in its directory URL (e.g. FreeSSL
  `https://acme.freessl.cn/directory` with its EAB key ID / HMAC key, or a self-hosted Pebble).

### Web services and TLS

A web service groups sub-rules that share one listener port, one TLS switch and an optional
common domain suffix:

- `name` (unique), `port` (unique, 1-65535; port 7999 is reserved for the admin UI), `tls`.
- `domain_suffix` (optional): common suffix such as `test.cn`. A sub-rule's `host` is then
  combined as `<host>.<suffix>`; `@` or empty means the suffix itself; a full domain that
  already ends with the suffix is used as-is; when the suffix is empty, `host` is the full
  domain. `host` may be a single-label wildcard such as `*.test.cn`.
- `rules`: sub-rules with `name`, `host` and `target_url`, forwarded with the
  original path and query string. Rule names and effective domains must be unique within a
  service. By default the client's `Host` header is passed through; `rewrite_host` (default
  `false`) rewrites it to the target URL's host instead, for backends that check a fixed
  Host whitelist or expect the internal hostname.
- `target_url` takes one of these forms:
  - `http://host[:port]`: normal HTTP reverse proxy sub-rule as described above (append an entry
    path as below to land visitors on a specific page).
  - `http://host[:port][/path]` as an entry address (an optional fragment after `#` is kept in the
    entry redirect): when the path is not the root path, requests to `/` (GET/HEAD) get a 302 to
    the target's path, query and fragment (for example `/ui/metacubexd/`), while every other
    request is forwarded to the target's origin (`scheme://host[:port]`) with its original path
    and query unchanged. This fits dashboards served under a fixed sub-path whose assets and
    APIs live at the origin root; a target on the root path (with or without a fragment) forwards
    everything as-is.
  - `tcp://host:port`: raw TCP tunnel sub-rule for HTTP `CONNECT` (e.g. SSH). It only accepts
    `CONNECT` requests, routed by TLS SNI on a TLS service (plain HTTP listeners have no SNI
    and never match); the CONNECT request-target is ignored and the connection is always
    tunneled to the configured `host:port`. Ordinary HTTP requests hitting a `tcp://` rule
    return 405, `CONNECT` hitting an `http://` rule returns 405, and port 7999 is rejected.
    Client example: `ssh -o ProxyCommand="proxytunnel -p ssh.example.com:8448 -E -d 127.0.0.1:22" user@ssh.example.com`.
- `default_action` for requests whose Host (or TLS SNI) matches no sub-rule: `close` (default:
  HTTP 404 with `Connection: close`; for TLS the handshake is rejected), or `redirect`
  (302 to `default_target`, which supports `{host}` and `{port}` placeholders).

Services are saved to `proxies.json`; adding a service binds its port, and deleting it stops
the listener. Changing a service's port or TLS switch rebinds the listener (and rolls back on
failure). When TLS is enabled the certificate for the Host is loaded by SNI from
`certs/<domain>/fullchain.pem` + `privkey.pem` (issue it from the Certificates page first) and
cached in memory; renewal refreshes the cache. If no exact certificate exists, a matching
single-label wildcard certificate (e.g. `*.example.com` for `a.example.com`) is used instead.
When TLS SNI matches no sub-rule and the default action is `redirect`, MoleTLS still tries to
complete the handshake with an existing certificate (exact or wildcard parent) so the HTTP layer
can return 302; with `close` (or no usable certificate) the handshake is rejected.

Existing flat `proxies.json` entries (one entry per domain) are migrated automatically on
startup: entries are grouped by `(port, tls)`, the common suffix is left empty, each old
`domain` becomes a sub-rule `host`, duplicate domains are skipped, the default action is
`close`, and the new format is written back.

## Testing

```bash
# Change the random initial password that was printed to the console on first start
# (replace <initial-password> below).
curl -u admin:<initial-password> -X POST http://localhost:7999/api/account \
  -H 'Content-Type: application/json' \
  -d '{"current_password":"<initial-password>","username":"admin","new_password":"newsecret"}'

# Frontend page
curl http://localhost:7999/

# Admin API (login required; Basic auth still works for scripts)
curl -u admin:newsecret http://localhost:7999/api/status
# {"status":"running","cpu_percent":1.2,"mem_total_bytes":...,"mem_used_bytes":...,"mem_percent":...}

# Cookie session flow used by the browser (cookie jar holds the session)
curl -c cookies.txt -X POST http://localhost:7999/api/login \
  -H 'Content-Type: application/json' -d '{"username":"admin","password":"newsecret"}'
curl -b cookies.txt http://localhost:7999/api/status
curl -b cookies.txt -X POST http://localhost:7999/api/logout

# Without credentials -> 401
curl http://localhost:7999/api/status

# List web services
curl -u admin:newsecret http://localhost:7999/api/services
# []

# Add a web service (plain HTTP on port 8080 with common suffix test.cn, default close)
curl -u admin:newsecret -X POST http://localhost:7999/api/services \
  -H 'Content-Type: application/json' \
  -d '{"name":"web","port":8080,"tls":false,"domain_suffix":"test.cn","default_action":"close","default_target":"","rules":[]}'

# Add sub-rules (web.test.cn -> 127.0.0.1:8001, api.test.cn -> 127.0.0.1:8002)
curl -u admin:newsecret -X POST http://localhost:7999/api/services/web/rules \
  -H 'Content-Type: application/json' \
  -d '{"name":"web","host":"web","target_url":"http://127.0.0.1:8001"}'
curl -u admin:newsecret -X POST http://localhost:7999/api/services/web/rules \
  -H 'Content-Type: application/json' \
  -d '{"name":"api","host":"api","target_url":"http://127.0.0.1:8002"}'

# Add a TCP tunnel sub-rule (CONNECT ssh.test.cn -> 127.0.0.1:22, TLS service required)
curl -u admin:newsecret -X POST http://localhost:7999/api/services/web/rules \
  -H 'Content-Type: application/json' \
  -d '{"name":"ssh","host":"ssh","target_url":"tcp://127.0.0.1:22"}'

# Update service settings (port, TLS, suffix, default action)
curl -u admin:newsecret -X POST http://localhost:7999/api/services/web/settings \
  -H 'Content-Type: application/json' \
  -d '{"port":443,"tls":true,"domain_suffix":"test.cn","default_action":"redirect","default_target":"https://{host}:{port}"}'

# Delete a sub-rule / delete a web service
curl -u admin:newsecret -X DELETE http://localhost:7999/api/services/web/rules/api
curl -u admin:newsecret -X DELETE http://localhost:7999/api/services/web

# Show current account
curl -u admin:newsecret http://localhost:7999/api/account
# {"username":"admin"}

# Change username/password (new_password omitted or empty keeps the current password)
curl -u admin:newsecret -X POST http://localhost:7999/api/account \
  -H 'Content-Type: application/json' \
  -d '{"current_password":"newsecret","username":"admin","new_password":"newsecret2"}'
# Use -u admin:newsecret2 from now on

# List per-domain DNS provider entries (tokens are never returned)
curl -u admin:newsecret http://localhost:7999/api/dns

# Add a Cloudflare DNS provider entry for a domain
curl -u admin:newsecret -X POST http://localhost:7999/api/dns/entries \
  -H 'Content-Type: application/json' \
  -d '{"domain":"example.com","provider":"cloudflare","cf_api_token":"cf-token"}'

# Update the token of a domain entry (empty keeps the stored value)
curl -u admin:newsecret -X POST http://localhost:7999/api/dns/entries/example.com \
  -H 'Content-Type: application/json' \
  -d '{"cf_api_token":"new-cf-token"}'

# Delete a domain entry
curl -u admin:newsecret -X DELETE http://localhost:7999/api/dns/entries/example.com

# Show ACME settings and certificate domains
curl -u admin:newsecret http://localhost:7999/api/certs

# Update ACME settings (empty/omitted secret fields keep their stored values)
curl -u admin:newsecret -X POST http://localhost:7999/api/certs/settings \
  -H 'Content-Type: application/json' \
  -d '{"directory_url":"https://acme.freessl.cn/directory","eab_kid":"kid","eab_hmac_key":"hmac"}'

# Add a certificate domain
curl -u admin:newsecret -X POST http://localhost:7999/api/certs/domains \
  -H 'Content-Type: application/json' \
  -d '{"domain":"kk.test.cn"}'

# Issue or renew a certificate (runs Cloudflare DNS-01 validation synchronously)
curl -u admin:newsecret -X POST http://localhost:7999/api/certs/domains/kk.test.cn/issue

# Delete a certificate domain and its stored certificate
curl -u admin:newsecret -X DELETE http://localhost:7999/api/certs/domains/kk.test.cn

# List DDNS records and their sync status (tokens are never returned)
curl -u admin:newsecret http://localhost:7999/api/ddns

# Add a DDNS record (Cloudflare A record for home.example.com)
curl -u admin:newsecret -X POST http://localhost:7999/api/ddns/records \
  -H 'Content-Type: application/json' \
  -d '{"domain":"home.example.com","proxied":false}'

# List or update the public IP probe endpoints (one URL per entry, ordered)
curl -u admin:newsecret http://localhost:7999/api/ddns/probes
curl -u admin:newsecret -X POST http://localhost:7999/api/ddns/probes \
  -H 'Content-Type: application/json' \
  -d '{"probes":["https://api.ipify.org","https://www.cloudflare.com/cdn-cgi/trace"]}'

# Trigger an immediate public IP probe + A record sync, pause the record, delete it
curl -u admin:newsecret -X POST http://localhost:7999/api/ddns/records/home.example.com/check
curl -u admin:newsecret -X POST http://localhost:7999/api/ddns/records/home.example.com \
  -H 'Content-Type: application/json' -d '{"enabled":false}'
curl -u admin:newsecret -X DELETE http://localhost:7999/api/ddns/records/home.example.com

# Current version
curl -u admin:newsecret http://localhost:7999/api/version

# Self-update: upload a new mole-tls binary (raw request body; server replaces itself and restarts)
curl -u admin:newsecret -X POST http://localhost:7999/api/update \
  -H 'Content-Type: application/octet-stream' \
  --data-binary @target/release/mole-tls
# {"status":"restarting"}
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
│   ├── ddns.rs         # DDNS background sync (HTTPS public IP probe + Cloudflare A records)
│   ├── dns.rs          # DNS-01 provider abstraction + TXT propagation check
│   ├── dns/
│   │   ├── cloudflare.rs # Cloudflare DNS provider
│   │   └── settings.rs # Per-domain DNS provider settings (/api/dns)
│   ├── proxy.rs        # AppState + proxy config + per-port forwarding
│   ├── logs.rs         # Per-rule in-memory connection logs
│   ├── services.rs     # /api/services handlers
│   ├── status.rs       # /api/status handler
│   ├── update.rs       # /api/version and self-update (/api/update) + restart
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
│       ├── ddns.rs     # DDNS dynamic domain management page
│       ├── dns.rs      # DNS provider settings page
│       ├── settings.rs # Settings page
│       ├── about.rs    # About page (version + self-update)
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
web services and sub-rules, `tunnels.json` for STUN tunnel rules, `ddns.json` for DDNS records,
`ddns_probes.json` for the custom public IP probe endpoints, `dns.json` for per-domain DNS
provider entries and `certs/` for ACME config, account key and issued certificates.

## Architecture

```
Single Binary (mole-tls)
├── Embedded Frontend (WASM + JS + HTML)
├── Admin API (session cookie or HTTP Basic, account stored in account.json)
│   ├── POST   /api/login        → Sign in, sets HttpOnly session cookie
│   ├── POST   /api/logout       → Revoke session and clear cookie
│   ├── GET    /api/session      → Check whether the session cookie is valid
│   ├── GET    /api/status       → Server status
│   ├── GET    /api/version      → Running version
│   ├── POST   /api/update       → Upload a new executable, replace and restart
│   ├── GET    /api/services     → List web services (grouped rules)
│   ├── POST   /api/services     → Add web service
│   ├── POST   /api/services/:name/settings → Update port/TLS/suffix/default action
│   ├── DELETE /api/services/:name → Delete web service
│   ├── POST   /api/services/:name/rules → Add sub-rule
│   ├── PUT    /api/services/:name/rules/:rule_name → Update (or rename) sub-rule
│   ├── POST   /api/services/:name/rules/:rule_name/move → Move sub-rule up/down
│   ├── DELETE /api/services/:name/rules/:rule_name → Delete sub-rule
│   ├── GET    /api/services/:name/rules/:rule_name/logs → List rule connection logs (newest first)
│   ├── DELETE /api/services/:name/rules/:rule_name/logs → Clear rule connection logs
│   ├── GET    /api/services/:name/logs → List default-action connection logs
│   ├── DELETE /api/services/:name/logs → Clear default-action connection logs
│   ├── GET    /api/tunnels      → List STUN tunnel rules + mapping status
│   ├── POST   /api/tunnels      → Add STUN tunnel rule
│   ├── DELETE /api/tunnels/:name → Delete STUN tunnel rule
│   ├── GET    /api/tunnels/:name/logs → List STUN tunnel logs (newest first)
│   ├── DELETE /api/tunnels/:name/logs → Clear STUN tunnel logs
│   ├── GET    /api/ddns         → List DDNS records + sync status
│   ├── GET    /api/ddns/probes  → Get the public IP probe endpoints
│   ├── POST   /api/ddns/probes  → Replace the public IP probe endpoints
│   ├── POST   /api/ddns/records → Add DDNS record
│   ├── POST   /api/ddns/records/:domain → Update DDNS record (enable/proxied)
│   ├── DELETE /api/ddns/records/:domain → Delete DDNS record
│   ├── POST   /api/ddns/records/:domain/check → Probe public IP and sync now
│   ├── GET    /api/ddns/records/:domain/logs → List DDNS record logs (newest first)
│   ├── DELETE /api/ddns/records/:domain/logs → Clear DDNS record logs
│   ├── GET    /api/dns          → List DNS provider entries (tokens masked)
│   ├── POST   /api/dns/entries  → Add DNS provider entry (domain + provider + token)
│   ├── POST   /api/dns/entries/:domain → Update entry token
│   ├── DELETE /api/dns/entries/:domain → Delete entry
│   ├── GET    /api/account      → Current account name
│   ├── POST   /api/account      → Update username/password
│   ├── GET    /api/certs        → ACME settings + certificate domain status
│   ├── POST   /api/certs/settings → Update directory URL / EAB
│   ├── POST   /api/certs/domains → Add certificate domain
│   ├── DELETE /api/certs/domains/:domain → Remove domain + stored cert
│   └── POST   /api/certs/domains/:domain/issue → Issue/renew via ACME DNS-01 (provider token by domain)
└── Per-Port Reverse Proxy Listeners (HTTP / HTTPS with SNI)

Request Flow:
localhost:7999/         → Serve index.html (embedded admin UI)
localhost:7999/*.js,wasm → Serve assets (embedded)
localhost:7999/api/*    → Admin API (401 without credentials)
<domain>:<port>/*       → Listener for the port: Host/SNI match against sub-rules → target_url
<domain>:<port> CONNECT → TLS SNI match against tcp:// sub-rules → raw TCP tunnel to target host:port
* (no match)            → Service default action (close: 404 + Connection: close; redirect: 302)
```

## Roadmap

Implemented milestones:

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
13. [x] DDNS (HTTPS public IP probe + Cloudflare A records)

## License

MIT
