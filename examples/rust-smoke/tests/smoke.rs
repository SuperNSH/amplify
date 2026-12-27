use std::time::{Duration, Instant};

use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

#[test]
fn sign_in_and_signed_in_storage_persist_through_the_secure_store() -> Result<(), String> {
    #[cfg(windows)]
    set_app_id();
    let config = EngineConfig::new(Root::of::<rust_smoke::SmokeScreen>());
    let mut app = Headless::start(config).map_err(|e| format!("the engine did not start: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if app.wait_for("passed").is_ok() {
            return Ok(());
        }
        if let Err(error) = app.wait_for("running") {
            return Err(error.to_string());
        }
        assert!(Instant::now() < deadline, "the checks did not finish");
    }
}

// why: Windows secure storage is keyed by the app id that a window sets, and a headless engine has none.
#[cfg(windows)]
fn set_app_id() {
    let id: Vec<u16> = "com.example.amplifyrustsmoke\0".encode_utf16().collect();
    // SAFETY: `id` is a NUL-terminated UTF-16 string that outlives the call.
    let status = unsafe {
        windows_sys::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID(id.as_ptr())
    };
    assert_eq!(status, 0, "the app id was not set");
}
