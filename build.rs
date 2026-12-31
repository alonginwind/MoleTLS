// Captures the build timestamp (epoch seconds, UTC) so the about page can show
// when this binary was compiled, converted to local time at display time.

use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    println!("cargo:rustc-env=MOLETLS_BUILD_TIME={secs}");
}
