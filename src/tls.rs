// TLS certificate resolution for per-port HTTPS listeners.

use crate::acme::{cert_dir_name, CERTS_DIR};
use crate::proxy::{domain_matches, rule_domain, AppState};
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

pub(crate) fn crypto_provider() -> Arc<CryptoProvider> {
    CRYPTO_PROVIDER.clone()
}

// Only loaded certificates are cached (missing ones are re-checked so the cache
// cannot grow without bound from arbitrary SNI values).
static CERT_CACHE: LazyLock<RwLock<HashMap<String, Arc<CertifiedKey>>>> =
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
        return Some(cached.clone());
    }
    let loaded = load_certified_key(domain);
    if let Some(cert) = &loaded {
        tracing::info!("TLS: loaded certificate for {}", domain);
        CERT_CACHE
            .write()
            .unwrap()
            .insert(domain.to_string(), cert.clone());
    }
    loaded
}

/// Serves `certs/<domain>/` (or a wildcard parent's certificate) for the web
/// service bound to `port`. SNI values that match no sub-rule follow the
/// service's default action: `close` rejects the handshake; `redirect` still
/// completes it (when a certificate exists) so the HTTP layer can answer 302.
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
        let decision = {
            let proxies = self.state.proxies.read().unwrap();
            proxies
                .iter()
                .find(|g| g.port == self.port && g.tls)
                .map(|group| {
                    let matched = group
                        .rules
                        .iter()
                        .any(|r| domain_matches(&rule_domain(group, r), &domain));
                    (matched, group.default_action != "redirect")
                })
        };
        match decision {
            None => {
                tracing::warn!(
                    "TLS: no TLS web service for SNI {} on port {}",
                    domain,
                    self.port
                );
                return None;
            }
            Some((false, true)) => {
                tracing::warn!(
                    "TLS: SNI {} matches no rule on port {}; default action is close, rejecting handshake",
                    domain,
                    self.port
                );
                return None;
            }
            Some((false, false)) => {
                tracing::debug!(
                    "TLS: SNI {} matches no rule on port {}; applying default action after handshake",
                    domain,
                    self.port
                );
            }
            Some((true, _)) => {}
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

/// Returns true when `sni` matches a sub-rule with mTLS enabled on `port`.
fn rule_requires_mtls(state: &AppState, port: u16, sni: &str) -> bool {
    if sni.is_empty() {
        return false;
    }
    let proxies = state.proxies.read().unwrap();
    proxies
        .iter()
        .find(|g| g.port == port && g.tls)
        .map(|group| {
            let mut has_exact = false;
            let mut exact_mtls = false;
            let mut wildcard_mtls = false;
            for rule in &group.rules {
                let domain = rule_domain(group, rule);
                if domain.starts_with("*.") {
                    if domain_matches(&domain, sni) && rule.mtls {
                        wildcard_mtls = true;
                    }
                } else if domain_matches(&domain, sni) {
                    has_exact = true;
                    if rule.mtls {
                        exact_mtls = true;
                    }
                }
            }
            if has_exact {
                exact_mtls
            } else {
                wildcard_mtls
            }
        })
        .unwrap_or(false)
}

/// Builds the per-connection server config for `port`; when `sni` matches an
/// mTLS sub-rule the handshake requires a valid client certificate issued by
/// the built-in mTLS CA.
pub fn server_config(state: AppState, port: u16, sni: &str) -> Result<ServerConfig, String> {
    let builder = ServerConfig::builder_with_provider(CRYPTO_PROVIDER.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol versions: {e}"))?;
    let builder = if rule_requires_mtls(&state, port, sni) {
        let verifier = crate::mtls::client_verifier(&state.mtls)?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    Ok(builder.with_cert_resolver(Arc::new(SniCertResolver { state, port })))
}
