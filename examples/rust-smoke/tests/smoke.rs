use std::time::{Duration, Instant, SystemTime};

use nsh_engine::{Clock, EngineConfig, Root};
use nsh_testing::Headless;

#[test]
fn sign_in_and_signed_in_storage_persist_through_the_secure_store() -> Result<(), String> {
    let config = EngineConfig {
        clock: Clock::manual(SystemTime::UNIX_EPOCH),
        ..EngineConfig::new(Root::of::<rust_smoke::SmokeScreen>())
    };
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
