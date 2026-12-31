// Self-update: upload a new executable, replace the running binary and restart in place.

use crate::api::api_error;
use crate::proxy::AppState;
use axum::{
    body::{Body, Bytes},
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Maximum accepted upload size for a replacement binary.
pub const MAX_UPDATE_SIZE: usize = 64 * 1024 * 1024;

#[derive(Serialize)]
pub struct VersionInfo {
    pub version: &'static str,
    pub build_time: String,
    /// Whether restarting in place is available on this platform.
    pub restart_supported: bool,
}

/// Returns the running binary's version, build time and restart support.
pub async fn version() -> Json<VersionInfo> {
    let build_time = match env!("MOLETLS_BUILD_TIME").parse::<u64>() {
        Ok(secs) => crate::logs::format_time_local(secs.saturating_mul(1000)),
        Err(_) => String::new(),
    };
    Json(VersionInfo {
        version: env!("CARGO_PKG_VERSION"),
        build_time,
        restart_supported: cfg!(unix),
    })
}

/// Shared signal used to ask main to restart after an update.
#[derive(Default)]
pub struct RestartState {
    notify: tokio::sync::Notify,
    requested: AtomicBool,
    executable: std::sync::Mutex<Option<PathBuf>>,
}

impl RestartState {
    /// Records the replacement executable path and notifies main.
    pub fn request(&self, executable: PathBuf) {
        *self.executable.lock().unwrap() = Some(executable);
        self.requested.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }

    pub fn is_requested(&self) -> bool {
        self.requested.load(Ordering::SeqCst)
    }

    pub fn executable(&self) -> Option<PathBuf> {
        self.executable.lock().unwrap().clone()
    }

    pub async fn wait(&self) {
        self.notify.notified().await;
    }
}

#[derive(Serialize)]
struct UpdateResponse {
    status: &'static str,
}

/// Guards against concurrent uploads while a binary is being written.
struct BusyGuard<'a>(&'a AtomicBool);

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

fn read_header(path: &Path) -> std::io::Result<[u8; 20]> {
    use std::io::Read;
    let mut header = [0u8; 20];
    let mut file = fs::File::open(path)?;
    file.read_exact(&mut header)?;
    Ok(header)
}

/// Returns `(class, endianness, e_machine)` for a valid ELF executable header.
fn elf_identity(header: &[u8]) -> Option<(u8, u8, u16)> {
    if header.len() < 20 || &header[0..4] != b"\x7fELF" {
        return None;
    }
    let class = header[4];
    let endian = header[5];
    if !matches!(class, 1 | 2) || !matches!(endian, 1 | 2) {
        return None;
    }
    let read_u16 = |offset: usize| {
        let bytes = [header[offset], header[offset + 1]];
        if endian == 1 {
            u16::from_le_bytes(bytes)
        } else {
            u16::from_be_bytes(bytes)
        }
    };
    let e_type = read_u16(16);
    // Only relocatable-free executable images (ET_EXEC / ET_DYN) are valid.
    if e_type != 2 && e_type != 3 {
        return None;
    }
    Some((class, endian, read_u16(18)))
}

#[cfg(unix)]
fn write_and_replace(exe: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut tmp_os = exe.as_os_str().to_os_string();
    tmp_os.push(".update.tmp");
    let tmp = PathBuf::from(tmp_os);
    let mode = fs::metadata(exe)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o755)
        | 0o100;
    let result = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)?;
        // Also tighten an existing temp file left over from a failed update.
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, exe)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(not(unix))]
fn write_and_replace(exe: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let mut tmp_os = exe.as_os_str().to_os_string();
    tmp_os.push(".update.tmp");
    let tmp = PathBuf::from(tmp_os);
    let result = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, exe)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Replaces the running executable with the uploaded binary, then schedules a restart.
pub async fn upload_update(State(state): State<AppState>, data: Bytes) -> Response<Body> {
    if state.restart.is_requested() || state.updating.swap(true, Ordering::SeqCst) {
        return api_error(StatusCode::CONFLICT, "update_in_progress");
    }
    let _guard = BusyGuard(&state.updating);

    if data.len() < 20 || data.len() > MAX_UPDATE_SIZE {
        return api_error(StatusCode::BAD_REQUEST, "invalid_binary");
    }
    let Some(uploaded_id) = elf_identity(&data[..20]) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_binary");
    };
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            tracing::error!("failed to resolve current executable: {e}");
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "update_write_failed");
        }
    };
    let current_id = match read_header(&exe) {
        Ok(header) => elf_identity(&header),
        Err(e) => {
            tracing::error!("failed to read current executable {}: {e}", exe.display());
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "update_write_failed");
        }
    };
    if current_id.is_none() || current_id != Some(uploaded_id) {
        return api_error(StatusCode::BAD_REQUEST, "invalid_binary");
    }
    if let Err(e) = write_and_replace(&exe, &data) {
        tracing::error!("failed to replace executable {}: {e}", exe.display());
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "update_write_failed");
    }

    tracing::info!(
        "updated executable {} ({} bytes); restarting",
        exe.display(),
        data.len()
    );
    let restart = state.restart.clone();
    let restart_exe = exe.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        restart.request(restart_exe);
    });
    (
        StatusCode::OK,
        Json(UpdateResponse {
            status: "restarting",
        }),
    )
        .into_response()
}

/// Restarts the service in place by re-executing the current binary.
pub async fn restart(State(state): State<AppState>) -> Response<Body> {
    if state.restart.is_requested() || state.updating.load(Ordering::SeqCst) {
        return api_error(StatusCode::CONFLICT, "restart_in_progress");
    }
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            tracing::error!("failed to resolve current executable: {e}");
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "restart_failed");
        }
    };
    tracing::info!("restart requested; restarting {}", exe.display());
    let restart = state.restart.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        restart.request(exe);
    });
    (
        StatusCode::OK,
        Json(UpdateResponse {
            status: "restarting",
        }),
    )
        .into_response()
}

/// Replaces the current process image with the updated binary.
#[cfg(unix)]
pub fn exec_self(exe: &Path) -> ! {
    use std::os::unix::process::CommandExt;
    let err = std::process::Command::new(exe)
        .args(std::env::args_os().skip(1))
        .exec();
    tracing::error!("failed to execute updated binary {}: {err}", exe.display());
    std::process::exit(1);
}

#[cfg(not(unix))]
pub fn exec_self(_exe: &Path) -> ! {
    tracing::error!("self-update restart is not supported on this platform");
    std::process::exit(1);
}
