use std::path::{Path, PathBuf};

use nsh_amplify_core::error::AmplifyError;
use nsh_core::prelude::*;

use crate::files;

#[class]
pub struct NativeFiles;

// why: NSH makes a method an instance method only when its first parameter is named `this`.
#[allow(unused_variables)]
#[class]
impl NativeFiles {
    #[allow(clippy::new_without_default)]
    pub fn new() -> NativeFiles {
        NativeFiles
    }

    pub async fn size(this: Instance<Self>, path: String) -> Result<f64, JsError> {
        let size = files::len(PathBuf::from(path)).await.map_err(into_js)?;
        Ok(size as f64)
    }

    pub async fn read(
        this: Instance<Self>,
        path: String,
        start: f64,
        end: f64,
    ) -> Result<Vec<u8>, JsError> {
        files::read_range(PathBuf::from(path), start as u64..end as u64)
            .await
            .map_err(into_js)
    }

    pub async fn resume_point(
        this: Instance<Self>,
        destination: String,
        etag: Option<String>,
        size: f64,
    ) -> Result<f64, JsError> {
        files::available().map_err(into_js)?;
        let (partial, marker) = partial_files(Path::new(&destination));
        let at = files::resume_point(partial, marker, etag, size as u64)
            .await
            .map_err(into_js)?;
        Ok(at as f64)
    }

    pub async fn append(
        this: Instance<Self>,
        destination: String,
        bytes: Vec<u8>,
    ) -> Result<(), JsError> {
        let (partial, _) = partial_files(Path::new(&destination));
        files::append(partial, bytes).await.map_err(into_js)
    }

    pub async fn finish(this: Instance<Self>, destination: String) -> Result<(), JsError> {
        let destination = PathBuf::from(destination);
        let (partial, marker) = partial_files(&destination);
        files::finish(partial, destination, marker)
            .await
            .map_err(into_js)
    }

    pub async fn discard(this: Instance<Self>, destination: String) -> Result<(), JsError> {
        let (partial, marker) = partial_files(Path::new(&destination));
        files::discard(partial, marker).await;
        Ok(())
    }
}

fn partial_files(destination: &Path) -> (PathBuf, PathBuf) {
    (
        files::suffixed(destination, ".part"),
        files::suffixed(destination, ".part.etag"),
    )
}

fn into_js(error: AmplifyError) -> JsError {
    let code = error.native_code.unwrap_or(error.code);
    JsError::Error(error.message).with_code(&code)
}
