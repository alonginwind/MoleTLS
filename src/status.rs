// Health/status endpoint (/api/status).

use axum::response::Json;
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};

pub const LISTEN_PORT: u16 = 7999;

/// Admin UI/API listen address. Defaults to loopback; override with
/// `--admin-bind <ip[:port]>` or `MOLETLS_ADMIN_BIND` (e.g. `0.0.0.0`) for
/// first-time setup on a headless router.
pub fn admin_bind_addr() -> SocketAddr {
    let raw = cli_arg("--admin-bind")
        .or_else(|| std::env::var("MOLETLS_ADMIN_BIND").ok())
        .filter(|v| !v.trim().is_empty());
    let Some(raw) = raw else {
        return SocketAddr::from(([127, 0, 0, 1], LISTEN_PORT));
    };
    match parse_bind(raw.trim()) {
        Some(addr) => addr,
        None => {
            eprintln!("invalid admin bind address `{raw}` (expected IP or IP:PORT)");
            std::process::exit(2);
        }
    }
}

fn cli_arg(flag: &str) -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == flag {
            return args.next();
        }
        if let Some(rest) = arg.strip_prefix(flag).and_then(|v| v.strip_prefix('=')) {
            return Some(rest.to_string());
        }
    }
    None
}

fn parse_bind(raw: &str) -> Option<SocketAddr> {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Some(addr);
    }
    raw.parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, LISTEN_PORT))
}

#[derive(Serialize)]
pub struct Status {
    status: &'static str,
    backend: &'static str,
    port: u16,
}

pub async fn status() -> Json<Status> {
    Json(Status {
        status: "running",
        backend: "httpbin.org",
        port: LISTEN_PORT,
    })
}
