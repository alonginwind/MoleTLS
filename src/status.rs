// Health/status endpoint (/api/status).

use axum::response::Json;
use serde::Serialize;
#[cfg(target_os = "linux")]
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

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

#[derive(Clone, Copy)]
struct MetricSample {
    at: Instant,
    cpu_total: u64,
    cpu_idle: u64,
    net_rx: u64,
    net_tx: u64,
}

static PREV_SAMPLE: LazyLock<Mutex<Option<MetricSample>>> = LazyLock::new(|| Mutex::new(None));

#[derive(Serialize)]
pub struct Status {
    status: &'static str,
    cpu_percent: f64,
    mem_total_bytes: u64,
    mem_used_bytes: u64,
    mem_percent: f64,
    net_rx_bytes_per_sec: f64,
    net_tx_bytes_per_sec: f64,
    process_mem_bytes: u64,
    process_mem_percent: f64,
}

fn cpu_usage(prev_total: u64, prev_idle: u64, total: u64, idle: u64) -> f64 {
    let delta_total = total.saturating_sub(prev_total);
    if delta_total == 0 {
        return 0.0;
    }
    let delta_idle = idle.saturating_sub(prev_idle);
    ((delta_total.saturating_sub(delta_idle)) as f64 * 100.0 / delta_total as f64).clamp(0.0, 100.0)
}

pub async fn status() -> Json<Status> {
    let (mem_total, mem_used) = read_meminfo();
    let process_mem = read_process_rss();
    let mem_percent = if mem_total > 0 {
        mem_used as f64 * 100.0 / mem_total as f64
    } else {
        0.0
    };
    let process_mem_percent = if mem_total > 0 {
        process_mem as f64 * 100.0 / mem_total as f64
    } else {
        0.0
    };

    let mut cpu = read_cpu_times();
    let net = read_net_times();
    let previous = *PREV_SAMPLE.lock().unwrap();
    let mut cpu_percent = 0.0;
    let mut net_rx_rate = 0.0;
    let mut net_tx_rate = 0.0;

    match previous {
        Some(prev) => {
            if let Some(cur) = cpu {
                cpu_percent = cpu_usage(prev.cpu_total, prev.cpu_idle, cur.0, cur.1);
            }
            let elapsed = prev.at.elapsed().as_secs_f64();
            if elapsed > 0.001 {
                net_rx_rate = net.0.saturating_sub(prev.net_rx) as f64 / elapsed;
                net_tx_rate = net.1.saturating_sub(prev.net_tx) as f64 / elapsed;
            }
        }
        None => {
            // First sample: take a short CPU delta so the initial value is meaningful.
            if let Some(first) = cpu {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let second = read_cpu_times().unwrap_or(first);
                cpu = Some(second);
                cpu_percent = cpu_usage(first.0, first.1, second.0, second.1);
            }
        }
    }

    let final_cpu = cpu.unwrap_or((0, 0));
    *PREV_SAMPLE.lock().unwrap() = Some(MetricSample {
        at: Instant::now(),
        cpu_total: final_cpu.0,
        cpu_idle: final_cpu.1,
        net_rx: net.0,
        net_tx: net.1,
    });

    Json(Status {
        status: "running",
        cpu_percent,
        mem_total_bytes: mem_total,
        mem_used_bytes: mem_used,
        mem_percent,
        net_rx_bytes_per_sec: net_rx_rate,
        net_tx_bytes_per_sec: net_tx_rate,
        process_mem_bytes: process_mem,
        process_mem_percent,
    })
}

#[cfg(target_os = "linux")]
fn read_cpu_times() -> Option<(u64, u64)> {
    let text = fs::read_to_string("/proc/stat").ok()?;
    let rest = text.lines().next()?.strip_prefix("cpu ")?;
    let vals: Vec<u64> = rest
        .split_whitespace()
        .take(8)
        .filter_map(|v| v.parse::<u64>().ok())
        .collect();
    if vals.len() < 4 {
        return None;
    }
    let idle = vals[3] + vals.get(4).copied().unwrap_or(0);
    let total: u64 = vals.iter().sum();
    Some((total, idle))
}

#[cfg(not(target_os = "linux"))]
fn read_cpu_times() -> Option<(u64, u64)> {
    None
}

#[cfg(target_os = "linux")]
fn read_meminfo() -> (u64, u64) {
    let Ok(text) = fs::read_to_string("/proc/meminfo") else {
        return (0, 0);
    };
    let mut total = 0u64;
    let mut free = 0u64;
    let mut buffers = 0u64;
    let mut cached = 0u64;
    let mut available = 0u64;
    let mut has_available = false;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        let bytes = val.saturating_mul(1024);
        match key {
            "MemTotal:" => total = bytes,
            "MemAvailable:" => {
                available = bytes;
                has_available = true;
            }
            "MemFree:" => free = bytes,
            "Buffers:" => buffers = bytes,
            "Cached:" => cached = bytes,
            _ => {}
        }
    }
    if !has_available {
        available = free.saturating_add(buffers).saturating_add(cached);
    }
    (total, total.saturating_sub(available))
}

#[cfg(not(target_os = "linux"))]
fn read_meminfo() -> (u64, u64) {
    (0, 0)
}

#[cfg(target_os = "linux")]
fn read_net_times() -> (u64, u64) {
    let Ok(text) = fs::read_to_string("/proc/net/dev") else {
        return (0, 0);
    };
    let mut rx = 0u64;
    let mut tx = 0u64;
    for line in text.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name.trim() == "lo" {
            continue;
        }
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() >= 9 {
            rx = rx.saturating_add(fields[0].parse::<u64>().unwrap_or(0));
            tx = tx.saturating_add(fields[8].parse::<u64>().unwrap_or(0));
        }
    }
    (rx, tx)
}

#[cfg(not(target_os = "linux"))]
fn read_net_times() -> (u64, u64) {
    (0, 0)
}

#[cfg(target_os = "linux")]
fn read_process_rss() -> u64 {
    let Ok(text) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            return kb.saturating_mul(1024);
        }
    }
    0
}

#[cfg(not(target_os = "linux"))]
fn read_process_rss() -> u64 {
    0
}
