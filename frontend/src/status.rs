use crate::i18n::I18n;
use gloo_net::http::Request;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::Deserialize;
use std::time::Duration;

const HISTORY_LEN: usize = 60;
const CHART_W: f64 = 200.0;
const CHART_H: f64 = 60.0;

#[derive(Deserialize, Clone)]
struct Status {
    cpu_percent: f64,
    mem_total_bytes: u64,
    mem_used_bytes: u64,
    mem_percent: f64,
    net_rx_bytes_per_sec: f64,
    net_tx_bytes_per_sec: f64,
    process_mem_bytes: u64,
    process_mem_percent: f64,
}

#[derive(Default, Clone)]
struct MetricHistory {
    cpu: Vec<f64>,
    mem: Vec<f64>,
    net_rx: Vec<f64>,
    net_tx: Vec<f64>,
    process_mem: Vec<f64>,
}

fn format_bytes(bytes: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    if bytes >= GB {
        format!("{:.2} GB", bytes / GB)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes / MB)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes / KB)
    } else {
        format!("{:.0} B", bytes)
    }
}

fn push_sample(buf: &mut Vec<f64>, value: f64) {
    if buf.len() >= HISTORY_LEN {
        buf.remove(0);
    }
    buf.push(value);
}

fn scale_max(a: &[f64], b: &[f64], min_scale: f64) -> f64 {
    let max = a
        .iter()
        .chain(b.iter())
        .cloned()
        .fold(0.0_f64, f64::max);
    let raw = (max * 1.2).max(min_scale).max(1.0);
    let exp = raw.log10().floor();
    let base = 10f64.powf(exp);
    let frac = raw / base;
    let nice = if frac <= 1.0 {
        1.0
    } else if frac <= 2.0 {
        2.0
    } else if frac <= 5.0 {
        5.0
    } else {
        10.0
    };
    nice * base
}

fn axis_labels(max: f64, suffix: &str) -> [String; 5] {
    [
        format!("{}{}", format_bytes(max), suffix),
        format!("{}{}", format_bytes(max * 0.75), suffix),
        format!("{}{}", format_bytes(max * 0.5), suffix),
        format!("{}{}", format_bytes(max * 0.25), suffix),
        format!("0{}", suffix),
    ]
}

/// Builds SVG line and area paths, newest sample at the right edge.
fn chart_paths(data: &[f64], max: f64, total: usize) -> (String, String) {
    if data.is_empty() {
        return (String::new(), String::new());
    }
    let max = if max > 0.0 { max } else { 1.0 };
    let step = CHART_W / (total.saturating_sub(1).max(1) as f64);
    let start = total.saturating_sub(data.len());
    let mut pts = Vec::with_capacity(data.len());
    for (i, v) in data.iter().enumerate() {
        let x = (start + i) as f64 * step;
        let ratio = (v / max).clamp(0.0, 1.0);
        let y = CHART_H - ratio * CHART_H;
        pts.push((x, y));
    }
    let mut line = String::new();
    for (i, (x, y)) in pts.iter().enumerate() {
        if i == 0 {
            line.push_str(&format!("M {:.2} {:.2}", x, y));
        } else {
            line.push_str(&format!(" L {:.2} {:.2}", x, y));
        }
    }
    let (first_x, _) = pts[0];
    let (last_x, _) = pts[pts.len() - 1];
    let area = format!(
        "{} L {:.2} {:.2} L {:.2} {:.2} Z",
        line, last_x, CHART_H, first_x, CHART_H
    );
    (line, area)
}

fn reload(status: RwSignal<Option<Status>>, history: RwSignal<MetricHistory>) {
    spawn_local(async move {
        if let Ok(resp) = Request::get("/api/status").send().await {
            if let Ok(s) = resp.json::<Status>().await {
                history.update(|h| {
                    push_sample(&mut h.cpu, s.cpu_percent);
                    push_sample(&mut h.mem, s.mem_percent);
                    push_sample(&mut h.net_rx, s.net_rx_bytes_per_sec);
                    push_sample(&mut h.net_tx, s.net_tx_bytes_per_sec);
                    push_sample(&mut h.process_mem, s.process_mem_bytes as f64);
                });
                status.set(Some(s));
            }
        }
    });
}

#[component]
pub fn StatusPage() -> impl IntoView {
    let i18n = use_context::<I18n>().expect("i18n context");
    let status = RwSignal::new(None::<Status>);
    let history = RwSignal::new(MetricHistory::default());

    Effect::new(move |_| reload(status, history));
    if let Ok(interval) = set_interval_with_handle(
        move || reload(status, history),
        Duration::from_secs(2),
    ) {
        on_cleanup(move || interval.clear());
    }

    let cpu_line = move || history.with(|h| chart_paths(&h.cpu, 100.0, HISTORY_LEN).0);
    let cpu_area = move || history.with(|h| chart_paths(&h.cpu, 100.0, HISTORY_LEN).1);
    let mem_line = move || history.with(|h| chart_paths(&h.mem, 100.0, HISTORY_LEN).0);
    let mem_area = move || history.with(|h| chart_paths(&h.mem, 100.0, HISTORY_LEN).1);
    let net_rx_line = move || {
        history.with(|h| {
            let max = scale_max(&h.net_rx, &h.net_tx, 1024.0);
            chart_paths(&h.net_rx, max, HISTORY_LEN).0
        })
    };
    let net_rx_area = move || {
        history.with(|h| {
            let max = scale_max(&h.net_rx, &h.net_tx, 1024.0);
            chart_paths(&h.net_rx, max, HISTORY_LEN).1
        })
    };
    let net_tx_line = move || {
        history.with(|h| {
            let max = scale_max(&h.net_rx, &h.net_tx, 1024.0);
            chart_paths(&h.net_tx, max, HISTORY_LEN).0
        })
    };
    let net_tx_area = move || {
        history.with(|h| {
            let max = scale_max(&h.net_rx, &h.net_tx, 1024.0);
            chart_paths(&h.net_tx, max, HISTORY_LEN).1
        })
    };
    let proc_mem_line = move || {
        history.with(|h| {
            let max = scale_max(&h.process_mem, &[], 1024.0 * 1024.0);
            chart_paths(&h.process_mem, max, HISTORY_LEN).0
        })
    };
    let proc_mem_area = move || {
        history.with(|h| {
            let max = scale_max(&h.process_mem, &[], 1024.0 * 1024.0);
            chart_paths(&h.process_mem, max, HISTORY_LEN).1
        })
    };

    view! {
        <div>
            <div class="card">
                <h2 class="card-title">{move || i18n.t("system_status")}</h2>
                {move || match status.get() {
                    Some(s) => view! {
                        <div class="metric-grid">
                            <div class="metric-card">
                                <div class="metric-head">
                                    <span class="metric-label">{move || i18n.t("cpu_usage")}</span>
                                    <span class="metric-value">{format!("{:.1}%", s.cpu_percent)}</span>
                                </div>
                                <div class="metric-chart-row">
                                    <div class="metric-axis">
                                        <span>"100%"</span>
                                        <span>"75%"</span>
                                        <span>"50%"</span>
                                        <span>"25%"</span>
                                        <span>"0%"</span>
                                    </div>
                                    <svg class="metric-chart" viewBox="0 0 200 60" preserveAspectRatio="none">
                                        <path class="chart-area chart-cpu-area" d=cpu_area />
                                        <path class="chart-line chart-cpu" d=cpu_line />
                                    </svg>
                                </div>
                            </div>
                            <div class="metric-card">
                                <div class="metric-head">
                                    <span class="metric-label">{move || i18n.t("mem_usage")}</span>
                                    <span class="metric-value">{format!("{:.1}%", s.mem_percent)}</span>
                                </div>
                                <div class="metric-chart-row">
                                    <div class="metric-axis">
                                        <span>"100%"</span>
                                        <span>"75%"</span>
                                        <span>"50%"</span>
                                        <span>"25%"</span>
                                        <span>"0%"</span>
                                    </div>
                                    <svg class="metric-chart" viewBox="0 0 200 60" preserveAspectRatio="none">
                                        <path class="chart-area chart-mem-area" d=mem_area />
                                        <path class="chart-line chart-mem" d=mem_line />
                                    </svg>
                                </div>
                                <div class="metric-sub">
                                    {format!(
                                        "{} / {}",
                                        format_bytes(s.mem_used_bytes as f64),
                                        format_bytes(s.mem_total_bytes as f64),
                                    )}
                                </div>
                            </div>
                            <div class="metric-card">
                                <div class="metric-head">
                                    <span class="metric-label">{move || i18n.t("net_usage")}</span>
                                    <span class="metric-value net-values">
                                        <span class="net-rx">{"↓ "}{format!("{}/s", format_bytes(s.net_rx_bytes_per_sec))}</span>
                                        <span class="net-tx">{"↑ "}{format!("{}/s", format_bytes(s.net_tx_bytes_per_sec))}</span>
                                    </span>
                                </div>
                                <div class="metric-chart-row">
                                    <div class="metric-axis">
                                        {move || {
                                            let labels = history.with(|h| {
                                                scale_max(&h.net_rx, &h.net_tx, 1024.0)
                                            });
                                            let labels = axis_labels(labels, "/s");
                                            view! {
                                                <span>{labels[0].clone()}</span>
                                                <span>{labels[1].clone()}</span>
                                                <span>{labels[2].clone()}</span>
                                                <span>{labels[3].clone()}</span>
                                                <span>{labels[4].clone()}</span>
                                            }
                                        }}
                                    </div>
                                    <svg class="metric-chart" viewBox="0 0 200 60" preserveAspectRatio="none">
                                        <path class="chart-area chart-net-rx-area" d=net_rx_area />
                                        <path class="chart-line chart-net-rx" d=net_rx_line />
                                        <path class="chart-area chart-net-tx-area" d=net_tx_area />
                                        <path class="chart-line chart-net-tx" d=net_tx_line />
                                    </svg>
                                </div>
                            </div>
                            <div class="metric-card">
                                <div class="metric-head">
                                    <span class="metric-label">{move || i18n.t("process_mem")}</span>
                                    <span class="metric-value">{format_bytes(s.process_mem_bytes as f64)}</span>
                                </div>
                                <div class="metric-chart-row">
                                    <div class="metric-axis">
                                        {move || {
                                            let max = history.with(|h| {
                                                scale_max(&h.process_mem, &[], 1024.0 * 1024.0)
                                            });
                                            let labels = axis_labels(max, "");
                                            view! {
                                                <span>{labels[0].clone()}</span>
                                                <span>{labels[1].clone()}</span>
                                                <span>{labels[2].clone()}</span>
                                                <span>{labels[3].clone()}</span>
                                                <span>{labels[4].clone()}</span>
                                            }
                                        }}
                                    </div>
                                    <svg class="metric-chart" viewBox="0 0 200 60" preserveAspectRatio="none">
                                        <path class="chart-area chart-proc-area" d=proc_mem_area />
                                        <path class="chart-line chart-proc" d=proc_mem_line />
                                    </svg>
                                </div>
                                <div class="metric-sub">
                                    {format!(
                                        "{:.1}% {}",
                                        s.process_mem_percent,
                                        i18n.t("of_system_memory"),
                                    )}
                                </div>
                            </div>
                        </div>
                    }.into_any(),
                    None => view! { <p>{move || i18n.t("loading")}</p> }.into_any(),
                }}
            </div>
        </div>
    }
}
