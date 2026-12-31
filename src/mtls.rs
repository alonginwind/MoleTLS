// Mutual TLS (mTLS): built-in client certificate authority and management.

use crate::api::api_error;
use crate::proxy::AppState;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Json, Response},
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SerialNumber,
};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error as RustlsError, RootCertStore, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::Path as FsPath;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use time::{Duration as TimeDuration, OffsetDateTime};

// Client certificate files (relative to the working directory).
const MTLS_DIR: &str = "mtls";
const CA_CERT_FILE: &str = "mtls/ca-cert.pem";
const CA_KEY_FILE: &str = "mtls/ca-key.pem";
const CLIENTS_FILE: &str = "mtls/clients.json";
const CA_COMMON_NAME: &str = "MoleTLS mTLS CA";
const DEFAULT_CLIENT_VALID_DAYS: i64 = 365;
const MAX_CLIENT_VALID_DAYS: i64 = 3650;
const CA_VALID_DAYS: i64 = 3650;
const DEFAULT_P12_PASSWORD: &str = "moletls";

#[derive(Clone, Serialize, Deserialize)]
struct ClientRecord {
    serial: String,
    name: String,
    created_at: i64,
    expires_at: i64,
    revoked: bool,
    revoked_at: Option<i64>,
    cert_pem: String,
    key_pem: String,
}

#[derive(Deserialize)]
pub struct IssueClientRequest {
    pub name: String,
    pub valid_days: Option<i64>,
}

#[derive(Deserialize)]
pub struct P12Query {
    pub password: Option<String>,
}

#[derive(Deserialize)]
pub struct P12Request {
    pub password: Option<String>,
}

#[derive(Serialize)]
pub struct MtlsClientView {
    serial: String,
    name: String,
    created_at: String,
    expires_at: String,
    revoked_at: Option<String>,
    status: &'static str,
    revoked: bool,
}

#[derive(Serialize)]
pub struct MtlsOverview {
    ca_cert_pem: String,
    clients: Vec<MtlsClientView>,
}

/// Built-in mTLS CA and issued client certificates.
pub struct MtlsState {
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    ca_key: KeyPair,
    // In-memory issuer rebuilt from the persisted CA key; subjects and key ids
    // match the persisted CA certificate used as the trust anchor.
    ca_issuer: Certificate,
    clients: RwLock<Vec<ClientRecord>>,
    revoked: Arc<RwLock<HashSet<String>>>,
    verifier: OnceLock<Arc<dyn ClientCertVerifier>>,
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn format_timestamp(secs: i64) -> String {
    crate::logs::format_time_local(secs.max(0) as u64 * 1000)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn serial_from_der(der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    Some(hex_lower(cert.tbs_certificate.raw_serial()))
}

fn random_serial() -> Option<Vec<u8>> {
    let mut bytes = vec![0u8; 16];
    SystemRandom::new().fill(&mut bytes).ok()?;
    // Keep the DER INTEGER positive and non-zero.
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    Some(bytes)
}

fn ca_params() -> CertificateParams {
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, CA_COMMON_NAME);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.not_before = now - TimeDuration::days(1);
    params.not_after = now + TimeDuration::days(CA_VALID_DAYS);
    params
}

fn normalize_client_name(raw: &str) -> Option<String> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return None;
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '"'))
    {
        return None;
    }
    Some(name.to_string())
}

impl MtlsState {
    /// Loads the built-in CA and issued clients from disk, creating the CA on
    /// first run. Corrupt files fail startup instead of silently dropping
    /// revocations.
    pub fn load_or_init() -> Result<Self, String> {
        fs::create_dir_all(MTLS_DIR).map_err(|e| format!("failed to create {MTLS_DIR}: {e}"))?;
        let cert_exists = FsPath::new(CA_CERT_FILE).exists();
        let key_exists = FsPath::new(CA_KEY_FILE).exists();
        let (ca_key, ca_issuer) = match (cert_exists, key_exists) {
            (true, true) => {
                let key_pem = fs::read_to_string(CA_KEY_FILE)
                    .map_err(|e| format!("failed to read {CA_KEY_FILE}: {e}"))?;
                let key = KeyPair::from_pem(&key_pem)
                    .map_err(|e| format!("failed to parse {CA_KEY_FILE}: {e}"))?;
                let issuer = ca_params()
                    .self_signed(&key)
                    .map_err(|e| format!("failed to load mTLS CA key: {e}"))?;
                (key, issuer)
            }
            (false, false) => {
                let key = KeyPair::generate()
                    .map_err(|e| format!("failed to generate mTLS CA key: {e}"))?;
                let cert = ca_params()
                    .self_signed(&key)
                    .map_err(|e| format!("failed to generate mTLS CA certificate: {e}"))?;
                crate::storage::write_atomic(CA_CERT_FILE, cert.pem().as_bytes(), true)
                    .map_err(|e| format!("failed to write {CA_CERT_FILE}: {e}"))?;
                crate::storage::write_atomic(CA_KEY_FILE, key.serialize_pem().as_bytes(), true)
                    .map_err(|e| format!("failed to write {CA_KEY_FILE}: {e}"))?;
                tracing::info!("mTLS: generated client certificate authority at {CA_CERT_FILE}");
                (key, cert)
            }
            _ => {
                return Err(format!(
                    "incomplete mTLS CA files: {CA_CERT_FILE} and {CA_KEY_FILE} must both exist"
                ));
            }
        };
        let ca_cert_pem = fs::read_to_string(CA_CERT_FILE)
            .map_err(|e| format!("failed to read {CA_CERT_FILE}: {e}"))?;
        let ca_cert_der = rustls_pemfile::certs(&mut ca_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("failed to parse {CA_CERT_FILE}: {e}"))?
            .into_iter()
            .next()
            .ok_or_else(|| format!("{CA_CERT_FILE} contains no certificate"))?;
        let clients = if FsPath::new(CLIENTS_FILE).exists() {
            let raw = fs::read_to_string(CLIENTS_FILE)
                .map_err(|e| format!("failed to read {CLIENTS_FILE}: {e}"))?;
            serde_json::from_str::<Vec<ClientRecord>>(&raw)
                .map_err(|e| format!("failed to parse {CLIENTS_FILE}: {e}"))?
        } else {
            Vec::new()
        };
        let revoked = clients
            .iter()
            .filter(|c| c.revoked)
            .map(|c| c.serial.to_ascii_lowercase())
            .collect::<HashSet<String>>();
        Ok(Self {
            ca_cert_pem,
            ca_cert_der,
            ca_key,
            ca_issuer,
            clients: RwLock::new(clients),
            revoked: Arc::new(RwLock::new(revoked)),
            verifier: OnceLock::new(),
        })
    }

    fn save_clients(&self, clients: &[ClientRecord]) -> std::io::Result<()> {
        let data = serde_json::to_string_pretty(clients).unwrap();
        crate::storage::write_atomic(CLIENTS_FILE, data.as_bytes(), true)
    }

    fn sign_client(&self, name: &str, valid_days: i64) -> Result<ClientRecord, String> {
        let serial_bytes =
            random_serial().ok_or_else(|| "failed to generate serial number".to_string())?;
        let key = KeyPair::generate().map_err(|e| format!("failed to generate client key: {e}"))?;
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::NoCa;
        params.serial_number = Some(SerialNumber::from(serial_bytes));
        params.not_before = now - TimeDuration::minutes(5);
        params.not_after = now + TimeDuration::days(valid_days);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.use_authority_key_identifier_extension = true;
        let cert = params
            .signed_by(&key, &self.ca_issuer, &self.ca_key)
            .map_err(|e| format!("failed to sign client certificate: {e}"))?;
        // Use the serial parsed from the issued certificate so revocation
        // checks compare the exact same bytes the verifier sees.
        let serial = serial_from_der(cert.der().as_ref())
            .ok_or_else(|| "failed to read issued certificate serial".to_string())?;
        let expires_at = cert.params().not_after.unix_timestamp();
        Ok(ClientRecord {
            serial,
            name: name.to_string(),
            created_at: now_secs(),
            expires_at,
            revoked: false,
            revoked_at: None,
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        })
    }
}

/// Returns the shared client certificate verifier for mTLS-enabled rules,
/// lazily built from the built-in CA and the in-memory revocation set.
pub fn client_verifier(mtls: &MtlsState) -> Result<Arc<dyn ClientCertVerifier>, String> {
    if let Some(verifier) = mtls.verifier.get() {
        return Ok(verifier.clone());
    }
    let mut roots = RootCertStore::empty();
    roots
        .add(mtls.ca_cert_der.clone())
        .map_err(|e| format!("failed to load mTLS CA certificate: {e}"))?;
    let inner =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crate::tls::crypto_provider())
            .build()
            .map_err(|e| format!("failed to build mTLS client verifier: {e}"))?;
    let verifier: Arc<dyn ClientCertVerifier> = Arc::new(RevokedClientVerifier {
        inner,
        revoked: mtls.revoked.clone(),
    });
    let stored = mtls.verifier.get_or_init(|| verifier.clone());
    Ok(stored.clone())
}

/// Wraps the WebPKI client verifier with an in-memory revocation set so
/// revocations take effect on the next handshake without rebuilding configs.
struct RevokedClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    revoked: Arc<RwLock<HashSet<String>>>,
}

impl fmt::Debug for RevokedClientVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevokedClientVerifier").finish()
    }
}

impl ClientCertVerifier for RevokedClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        let serial = serial_from_der(end_entity.as_ref());
        let revoked = match &serial {
            Some(serial) => match self.revoked.read() {
                Ok(set) => set.contains(serial),
                // Fail closed if the revocation set cannot be read.
                Err(_) => true,
            },
            None => false,
        };
        if revoked {
            tracing::warn!(
                "mTLS: rejected revoked client certificate (serial {})",
                serial.unwrap_or_default()
            );
            return Err(RustlsError::General(
                "client certificate has been revoked".to_string(),
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn build_overview(mtls: &MtlsState) -> MtlsOverview {
    let now = now_secs();
    let clients = mtls.clients.read().unwrap().clone();
    let clients = clients
        .into_iter()
        .map(|c| {
            let status = if c.revoked {
                "revoked"
            } else if c.expires_at <= now {
                "expired"
            } else {
                "valid"
            };
            MtlsClientView {
                serial: c.serial,
                name: c.name,
                created_at: format_timestamp(c.created_at),
                expires_at: format_timestamp(c.expires_at),
                revoked_at: c.revoked_at.map(format_timestamp),
                status,
                revoked: c.revoked,
            }
        })
        .collect();
    MtlsOverview {
        ca_cert_pem: mtls.ca_cert_pem.clone(),
        clients,
    }
}

fn normalize_serial(raw: &str) -> Option<String> {
    let serial = raw.trim().to_ascii_lowercase();
    if serial.is_empty() || !serial.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(serial)
}

fn find_client(state: &AppState, serial: &str) -> Option<ClientRecord> {
    state
        .mtls
        .clients
        .read()
        .unwrap()
        .iter()
        .find(|c| c.serial.eq_ignore_ascii_case(serial))
        .cloned()
}

fn pem_attachment(pem: &str, filename: &str) -> Response<Body> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-pem-file")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .body(Body::from(pem.to_string()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub async fn get_overview(State(state): State<AppState>) -> Json<MtlsOverview> {
    Json(build_overview(&state.mtls))
}

pub async fn issue_client(
    State(state): State<AppState>,
    Json(req): Json<IssueClientRequest>,
) -> Response<Body> {
    let Some(name) = normalize_client_name(&req.name) else {
        return api_error(StatusCode::BAD_REQUEST, "mtls_name_invalid");
    };
    let valid_days = match req.valid_days {
        None => DEFAULT_CLIENT_VALID_DAYS,
        Some(days) if days < 1 => {
            return api_error(StatusCode::BAD_REQUEST, "mtls_valid_days_invalid");
        }
        Some(days) => days.min(MAX_CLIENT_VALID_DAYS),
    };
    let record = match state.mtls.sign_client(&name, valid_days) {
        Ok(record) => record,
        Err(e) => {
            tracing::error!("mTLS: failed to issue client certificate: {}", e);
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "mtls_failed");
        }
    };
    {
        let mut clients = state.mtls.clients.write().unwrap();
        let mut candidate = clients.clone();
        candidate.push(record.clone());
        if let Err(e) = state.mtls.save_clients(&candidate) {
            tracing::error!("failed to persist {CLIENTS_FILE}: {}", e);
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed");
        }
        *clients = candidate;
    }
    tracing::info!(
        "mTLS client certificate issued: {} (serial {})",
        record.name,
        record.serial
    );
    (StatusCode::OK, Json(build_overview(&state.mtls))).into_response()
}

pub async fn revoke_client(
    State(state): State<AppState>,
    Path(serial): Path<String>,
) -> Response<Body> {
    let Some(serial) = normalize_serial(&serial) else {
        return api_error(StatusCode::NOT_FOUND, "mtls_client_not_found");
    };
    let revoked_at = now_secs();
    let revoked_serial = {
        let mut clients = state.mtls.clients.write().unwrap();
        let Some(pos) = clients
            .iter()
            .position(|c| c.serial.eq_ignore_ascii_case(&serial))
        else {
            return api_error(StatusCode::NOT_FOUND, "mtls_client_not_found");
        };
        if clients[pos].revoked {
            return api_error(StatusCode::CONFLICT, "mtls_already_revoked");
        }
        let mut candidate = clients.clone();
        candidate[pos].revoked = true;
        candidate[pos].revoked_at = Some(revoked_at);
        if let Err(e) = state.mtls.save_clients(&candidate) {
            tracing::error!("failed to persist {CLIENTS_FILE}: {}", e);
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "save_failed");
        }
        let revoked_serial = candidate[pos].serial.to_ascii_lowercase();
        *clients = candidate;
        revoked_serial
    };
    match state.mtls.revoked.write() {
        Ok(mut set) => {
            set.insert(revoked_serial.clone());
        }
        Err(e) => tracing::error!("mTLS: revocation set lock poisoned: {}", e),
    }
    tracing::info!("mTLS client certificate revoked: {}", revoked_serial);
    (StatusCode::OK, Json(build_overview(&state.mtls))).into_response()
}

pub async fn download_ca(State(state): State<AppState>) -> Response<Body> {
    // Served as .crt with the CA certificate MIME type so iOS/macOS treat it
    // as an installable certificate profile (a .pem download is only saved to
    // Files and never offered for installation).
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-x509-ca-cert")
        .header(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"moletls-mtls-ca.crt\"",
        )
        .body(Body::from(state.mtls.ca_cert_pem.clone()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub async fn download_client_cert(
    State(state): State<AppState>,
    Path(serial): Path<String>,
) -> Response<Body> {
    let Some(serial) = normalize_serial(&serial) else {
        return api_error(StatusCode::NOT_FOUND, "mtls_client_not_found");
    };
    let Some(client) = find_client(&state, &serial) else {
        return api_error(StatusCode::NOT_FOUND, "mtls_client_not_found");
    };
    // The user certificate MIME type lets iOS/macOS offer the .crt as an
    // installable certificate profile instead of a plain PEM download.
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-x509-user-cert")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"mtls-client-{}.crt\"", client.serial),
        )
        .body(Body::from(client.cert_pem))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub async fn download_client_key(
    State(state): State<AppState>,
    Path(serial): Path<String>,
) -> Response<Body> {
    let Some(serial) = normalize_serial(&serial) else {
        return api_error(StatusCode::NOT_FOUND, "mtls_client_not_found");
    };
    let Some(client) = find_client(&state, &serial) else {
        return api_error(StatusCode::NOT_FOUND, "mtls_client_not_found");
    };
    pem_attachment(
        &client.key_pem,
        &format!("mtls-client-{}.key", client.serial),
    )
}

fn pem_contents(pem_text: &str, tag: &str) -> Result<Vec<u8>, String> {
    let block = pem::parse(pem_text).map_err(|e| format!("failed to parse {tag} PEM: {e}"))?;
    if block.tag != tag {
        return Err(format!(
            "unexpected PEM tag \"{}\", expected \"{tag}\"",
            block.tag
        ));
    }
    Ok(block.contents)
}

pub async fn download_client_p12(
    State(state): State<AppState>,
    Path(serial): Path<String>,
    Query(query): Query<P12Query>,
) -> Response<Body> {
    p12_response(&state, &serial, query.password.as_deref())
}

pub async fn download_client_p12_post(
    State(state): State<AppState>,
    Path(serial): Path<String>,
    Json(req): Json<P12Request>,
) -> Response<Body> {
    p12_response(&state, &serial, req.password.as_deref())
}

fn p12_response(state: &AppState, serial: &str, password: Option<&str>) -> Response<Body> {
    let Some(serial) = normalize_serial(serial) else {
        return api_error(StatusCode::NOT_FOUND, "mtls_client_not_found");
    };
    let Some(client) = find_client(state, &serial) else {
        return api_error(StatusCode::NOT_FOUND, "mtls_client_not_found");
    };
    let password = password
        .filter(|p| !p.is_empty())
        .unwrap_or(DEFAULT_P12_PASSWORD);
    let cert_der = match pem_contents(&client.cert_pem, "CERTIFICATE") {
        Ok(der) => der,
        Err(e) => {
            tracing::error!(
                "mTLS: invalid stored certificate for {}: {}",
                client.serial,
                e
            );
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "mtls_failed");
        }
    };
    let key_der = match pem_contents(&client.key_pem, "PRIVATE KEY") {
        Ok(der) => der,
        Err(e) => {
            tracing::error!("mTLS: invalid stored key for {}: {}", client.serial, e);
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "mtls_failed");
        }
    };
    let ca_cert_der = state.mtls.ca_cert_der.as_ref();
    let p12 = match crate::pkcs12::build_p12(
        &cert_der,
        &key_der,
        Some((ca_cert_der, CA_COMMON_NAME)),
        &client.name,
        password,
    ) {
        Ok(data) => data,
        Err(e) => {
            tracing::error!("mTLS: failed to build PKCS#12 for {}: {}", client.serial, e);
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "mtls_failed");
        }
    };
    let filename = format!("mtls-client-{}.p12", client.serial);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-pkcs12")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .body(Body::from(p12))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
