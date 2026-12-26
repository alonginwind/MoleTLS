// TLS certificate resolution for per-port HTTPS listeners.

use crate::acme::{cert_dir_name, CERTS_DIR};
use crate::proxy::{domain_matches, AppState};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::sync::{Arc, LazyLock, RwLock};

static CRYPTO_PROVIDER: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

// None entries cache missing/invalid certificates until `invalidate` clears them.
static CERT_CACHE: LazyLock<RwLock<HashMap<String, Option<Arc<CertifiedKey>>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Drops the cached certificate for `domain` so the next handshake reloads it.
pub fn invalidate(domain: &str) {
    CERT_CACHE.write().unwrap().remove(domain);
}

fn load_certified_key(domain: &str) -> Option<Arc<CertifiedKey>> {
    let dir = format!("{CERTS_DIR}/{}", cert_dir_name(domain));
    let cert_pem = fs::read(format!("{dir}/fullchain.pem")).ok()?;
    let key_pem = fs::read(format!("{dir}/privkey.pem")).ok()?;

    let certs = rustls_pemfile::certs(&mut cert_pem.as_slice())
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
        .ok()?;
    if certs.is_empty() {
        tracing::warn!("TLS: {}/fullchain.pem contains no certificates", dir);
        return None;
    }
    let key = match rustls_pemfile::private_key(&mut key_pem.as_slice()) {
        Ok(Some(key)) => key,
        Ok(None) => {
            tracing::warn!("TLS: {}/privkey.pem contains no private key", dir);
            return None;
        }
        Err(e) => {
            tracing::warn!("TLS: invalid private key in {}/privkey.pem: {}", dir, e);
            return None;
        }
    };
    match CertifiedKey::from_der(certs, key, &CRYPTO_PROVIDER) {
        Ok(certified) => Some(Arc::new(certified)),
        Err(e) => {
            tracing::warn!("TLS: certificate/key mismatch for {}: {}", domain, e);
            None
        }
    }
}

/// Returns the wildcard parent of `domain` (`a.example.com` -> `*.example.com`).
/// Only single-label wildcards match, and the base domain itself never matches.
fn wildcard_parent(domain: &str) -> Option<String> {
    let (label, rest) = domain.split_once('.')?;
    if label.is_empty() || label == "*" || !rest.contains('.') {
        return None;
    }
    Some(format!("*.{rest}"))
}

fn cached_or_load(domain: &str) -> Option<Arc<CertifiedKey>> {
    if let Some(cached) = CERT_CACHE.read().unwrap().get(domain) {
        return cached.clone();
    }
    let loaded = load_certified_key(domain);
    if loaded.is_some() {
        tracing::info!("TLS: loaded certificate for {}", domain);
    }
    CERT_CACHE
        .write()
        .unwrap()
        .insert(domain.to_string(), loaded.clone());
    loaded
}

/// Serves `certs/<domain>/` (or a wildcard parent's certificate) only for
/// domains that have a TLS proxy entry bound to `port`.
struct SniCertResolver {
    state: AppState,
    port: u16,
}

impl fmt::Debug for SniCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SniCertResolver")
            .field("port", &self.port)
            .finish()
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        let domain = client_hello.server_name()?.to_ascii_lowercase();
        let has_proxy = self
            .state
            .proxies
            .read()
            .unwrap()
            .iter()
            .any(|c| c.port == self.port && c.tls && domain_matches(&c.domain, &domain));
        if !has_proxy {
            tracing::warn!("TLS: no TLS proxy for SNI {} on port {}", domain, self.port);
            return None;
        }
        if let Some(cert) = cached_or_load(&domain) {
            return Some(cert);
        }
        if let Some(parent) = wildcard_parent(&domain) {
            if let Some(cert) = cached_or_load(&parent) {
                tracing::info!("TLS: using wildcard certificate {} for {}", parent, domain);
                return Some(cert);
            }
        }
        tracing::warn!("TLS: no usable certificate for SNI {}", domain);
        None
    }
}

pub fn server_config(state: AppState, port: u16) -> ServerConfig {
    ServerConfig::builder_with_provider(CRYPTO_PROVIDER.clone())
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs provider supports TLS 1.2 and 1.3")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SniCertResolver { state, port }))
}
