use std::sync::{Arc, Mutex};

use crate::{bus::EventBus, config::AmplifyOutputs, error::AmplifyError};

#[derive(Clone)]
pub struct AmplifyApp(Arc<AppState>);

struct AppState {
    outputs: AmplifyOutputs,
    events: EventBus,
}

impl AmplifyApp {
    /// An app outside the global slot: for tests and for hosts that hold several.
    pub fn new(outputs: AmplifyOutputs) -> Self {
        Self(Arc::new(AppState {
            outputs,
            events: EventBus::new(),
        }))
    }

    pub fn outputs(&self) -> &AmplifyOutputs {
        &self.0.outputs
    }

    pub fn events(&self) -> &EventBus {
        &self.0.events
    }

    pub fn ptr_eq(&self, other: &AmplifyApp) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl std::fmt::Debug for AmplifyApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AmplifyApp")
            .field("version", &self.0.outputs.version)
            .finish_non_exhaustive()
    }
}

static APP: Mutex<Option<AmplifyApp>> = Mutex::new(None);

/// Replaces the configured app, as `Amplify.configure` does.
pub fn configure(outputs: AmplifyOutputs) -> AmplifyApp {
    let app = AmplifyApp::new(outputs);
    *APP.lock().expect("app slot lock") = Some(app.clone());
    app
}

pub fn get_app() -> Result<AmplifyApp, AmplifyError> {
    APP.lock().expect("app slot lock").clone().ok_or_else(|| {
        AmplifyError::new(
            crate::error::NO_APP,
            "no app is configured; call configure first",
        )
    })
}

pub fn reset_app() {
    *APP.lock().expect("app slot lock") = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    // One test owns the global slot so parallel tests never race on it.
    #[test]
    fn the_global_slot_configures_replaces_and_resets() {
        reset_app();
        assert_eq!(get_app().unwrap_err().code, crate::error::NO_APP);
        let first = configure(crate::config::from_config(r#"{"version":"1"}"#).unwrap());
        assert!(get_app().unwrap().ptr_eq(&first));
        let second = configure(crate::config::from_config(r#"{"version":"1.5"}"#).unwrap());
        let current = get_app().unwrap();
        assert!(current.ptr_eq(&second) && !current.ptr_eq(&first));
        assert_eq!(current.outputs().version, "1.5");
        reset_app();
        assert_eq!(get_app().unwrap_err().code, crate::error::NO_APP);
    }
}
