// Atomic file persistence helpers.

use std::fs;
use std::io;

/// Writes `data` to `path` atomically via a sibling temp file and rename.
/// When `private` is true the file is made owner-readable only on Unix before
/// replacing the target, so secrets are never world-readable on disk.
pub fn write_atomic(path: &str, data: &[u8], private: bool) -> io::Result<()> {
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, data)?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, path)
}
