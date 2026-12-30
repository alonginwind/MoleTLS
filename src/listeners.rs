// Per-port listeners for web services.

use crate::proxy::{self, AppState};
use crate::status::LISTEN_PORT;
use crate::tls;
use axum::body::Body;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnectionBuilder;
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

struct ListenerHandle {
    tls: bool,
    task: JoinHandle<()>,
}

/// Running listeners keyed by port. Each web service owns its port and
/// protocol (HTTP or TLS) and dispatches requests by Host / SNI.
#[derive(Clone, Default)]
pub struct Listeners {
    inner: Arc<Mutex<HashMap<u16, ListenerHandle>>>,
}

impl Listeners {
    /// Starts the listener for `port` unless it is already running.
    pub async fn ensure(&self, state: &AppState, port: u16, tls: bool) -> io::Result<()> {
        let mut listeners = self.inner.lock().await;
        if let Some(handle) = listeners.get(&port) {
            if handle.tls != tls {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "port already used with a different protocol",
                ));
            }
            return Ok(());
        }
        let listener = TcpListener::bind(("0.0.0.0", port)).await?;
        let task = if tls {
            tokio::spawn(serve_tls(listener, state.clone(), port))
        } else {
            tokio::spawn(serve_http(listener, state.clone(), port))
        };
        listeners.insert(port, ListenerHandle { tls, task });
        let scheme = if tls { "HTTPS" } else { "HTTP" };
        tracing::info!("{} listener started on port {}", scheme, port);
        Ok(())
    }

    /// Starts listeners for all web services loaded from disk at startup.
    pub async fn restore(&self, state: &AppState) {
        let targets: Vec<(u16, bool)> = {
            let proxies = state.proxies.read().unwrap();
            let mut targets = Vec::new();
            for p in proxies.iter() {
                if p.port == 0 || p.port == LISTEN_PORT {
                    tracing::warn!(
                        "skipping persisted web service {} with reserved port {}",
                        p.name,
                        p.port
                    );
                    continue;
                }
                let target = (p.port, p.tls);
                if !targets.contains(&target) {
                    targets.push(target);
                }
            }
            targets
        };
        for (port, tls) in targets {
            if let Err(e) = self.ensure(state, port, tls).await {
                tracing::error!("failed to restore listener on port {}: {}", port, e);
            }
        }
    }

    /// Stops the listener for `port` immediately.
    pub async fn stop(&self, port: u16) {
        let mut listeners = self.inner.lock().await;
        if let Some(handle) = listeners.remove(&port) {
            handle.task.abort();
            tracing::info!("listener on port {} stopped", port);
        }
    }

    /// Stops the listener for `port` once no web service uses it anymore.
    pub async fn release(&self, state: &AppState, port: u16) {
        if state.proxies.read().unwrap().iter().any(|p| p.port == port) {
            return;
        }
        self.stop(port).await;
    }
}

// Proxy traffic bypasses axum's Router on purpose: axum injects a
// Content-Length header into every response, which hyper rejects for a 2xx
// reply to CONNECT (RFC 7231 forbids it), aborting the tunnel upgrade.
fn port_router(
    state: AppState,
    port: u16,
    peer: IpAddr,
    sni: String,
) -> impl hyper::service::Service<
    hyper::Request<hyper::body::Incoming>,
    Response = axum::response::Response,
    Error = Infallible,
    Future = Pin<Box<dyn Future<Output = Result<axum::response::Response, Infallible>> + Send>>,
> {
    service_fn(
        move |req: hyper::Request<hyper::body::Incoming>| -> Pin<
            Box<dyn Future<Output = Result<axum::response::Response, Infallible>> + Send>,
        > {
            let state = state.clone();
            let sni = sni.clone();
            Box::pin(async move {
                let req = req.map(Body::new);
                Ok::<_, Infallible>(proxy::handle_on_port(req, state, port, peer, &sni).await)
            })
        },
    )
}

async fn serve_http(listener: TcpListener, state: AppState, port: u16) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                proxy::record_connection_event(
                    &state,
                    port,
                    peer.ip(),
                    "TCP",
                    "",
                    "connection accepted".to_string(),
                    0,
                    0,
                );
                let state = state.clone();
                tokio::spawn(async move {
                    let started = Instant::now();
                    let router = port_router(state.clone(), port, peer.ip(), String::new());
                    let result = ConnectionBuilder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(TokioIo::new(stream), router)
                        .await;
                    if let Err(e) = result {
                        tracing::debug!("proxy connection error on port {}: {}", port, e);
                        proxy::record_connection_event(
                            &state,
                            port,
                            peer.ip(),
                            "HTTP",
                            "",
                            format!("connection error: {e}"),
                            0,
                            started.elapsed().as_millis() as u64,
                        );
                    }
                });
            }
            Err(e) => tracing::warn!("accept failed on port {}: {}", port, e),
        }
    }
}

async fn serve_tls(listener: TcpListener, state: AppState, port: u16) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                proxy::record_connection_event(
                    &state,
                    port,
                    peer.ip(),
                    "TCP",
                    "",
                    "connection accepted".to_string(),
                    0,
                    0,
                );
                let state = state.clone();
                tokio::spawn(async move {
                    let started = Instant::now();
                    let captured_sni = Arc::new(std::sync::Mutex::new(None::<String>));
                    let acceptor = TlsAcceptor::from(Arc::new(tls::server_config(
                        state.clone(),
                        port,
                        captured_sni.clone(),
                    )));
                    let tls_stream = match acceptor.accept(stream).await {
                        Ok(stream) => stream,
                        Err(e) => {
                            tracing::debug!("TLS handshake failed from {}: {}", peer, e);
                            let sni = captured_sni.lock().unwrap().clone().unwrap_or_default();
                            proxy::record_connection_event(
                                &state,
                                port,
                                peer.ip(),
                                "TLS",
                                &sni,
                                format!("TLS handshake failed: {e}"),
                                0,
                                started.elapsed().as_millis() as u64,
                            );
                            return;
                        }
                    };
                    let sni = captured_sni.lock().unwrap().clone().unwrap_or_default();
                    let router = port_router(state.clone(), port, peer.ip(), sni);
                    let result = ConnectionBuilder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(TokioIo::new(tls_stream), router)
                        .await;
                    if let Err(e) = result {
                        tracing::debug!("HTTPS connection error from {}: {}", peer, e);
                        let sni = captured_sni.lock().unwrap().clone().unwrap_or_default();
                        proxy::record_connection_event(
                            &state,
                            port,
                            peer.ip(),
                            "HTTPS",
                            &sni,
                            format!("connection error: {e}"),
                            0,
                            started.elapsed().as_millis() as u64,
                        );
                    }
                });
            }
            Err(e) => tracing::warn!("accept failed on port {}: {}", port, e),
        }
    }
}
