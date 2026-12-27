// Per-port listeners for web services.

use crate::proxy::{self, AppState};
use crate::status::LISTEN_PORT;
use crate::tls;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnectionBuilder;
use hyper_util::service::TowerToHyperService;
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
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
            let acceptor = TlsAcceptor::from(Arc::new(tls::server_config(state.clone(), port)));
            tokio::spawn(serve_tls(listener, acceptor, state.clone(), port))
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
                    tracing::warn!("skipping persisted web service {} with reserved port {}", p.name, p.port);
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

fn port_router(state: AppState, port: u16, peer: IpAddr) -> Router {
    Router::new().fallback(move |req: axum::extract::Request| {
        let state = state.clone();
        async move { proxy::handle_on_port(req, state, port, peer).await }
    })
}

async fn serve_http(listener: TcpListener, state: AppState, port: u16) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let router = port_router(state.clone(), port, peer.ip());
                tokio::spawn(async move {
                    let service = TowerToHyperService::new(router);
                    if let Err(e) = ConnectionBuilder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(TokioIo::new(stream), service)
                        .await
                    {
                        tracing::debug!("proxy connection error on port {}: {}", port, e);
                    }
                });
            }
            Err(e) => tracing::warn!("accept failed on port {}: {}", port, e),
        }
    }
}

async fn serve_tls(listener: TcpListener, acceptor: TlsAcceptor, state: AppState, port: u16) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let acceptor = acceptor.clone();
                let router = port_router(state.clone(), port, peer.ip());
                tokio::spawn(async move {
                    let tls_stream = match acceptor.accept(stream).await {
                        Ok(stream) => stream,
                        Err(e) => {
                            tracing::debug!("TLS handshake failed from {}: {}", peer, e);
                            return;
                        }
                    };
                    let service = TowerToHyperService::new(router);
                    if let Err(e) = ConnectionBuilder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(TokioIo::new(tls_stream), service)
                        .await
                    {
                        tracing::debug!("HTTPS connection error from {}: {}", peer, e);
                    }
                });
            }
            Err(e) => tracing::warn!("accept failed on port {}: {}", port, e),
        }
    }
}
