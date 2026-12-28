use std::{
    io::{self, Read, Seek, SeekFrom, Write},
    ops::Range,
    path::{Path, PathBuf},
};

#[cfg(not(target_arch = "wasm32"))]
use nsh_amplify_core::error::ACCESS_DENIED;
use nsh_amplify_core::error::{AmplifyError, UNAVAILABLE};

#[cfg(not(target_arch = "wasm32"))]
use crate::wire::FILE_ERROR;

pub(crate) fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

pub(crate) fn available() -> Result<(), AmplifyError> {
    if cfg!(target_arch = "wasm32") {
        Err(unavailable())
    } else {
        Ok(())
    }
}

fn unavailable() -> AmplifyError {
    AmplifyError::new(UNAVAILABLE, "the web has no file paths; use the byte APIs")
}

#[cfg(not(target_arch = "wasm32"))]
fn io_error(error: &io::Error) -> AmplifyError {
    let code = if error.kind() == io::ErrorKind::PermissionDenied {
        ACCESS_DENIED
    } else {
        FILE_ERROR
    };
    AmplifyError::new(code, format!("the local file failed: {}", error.kind()))
}

#[cfg(not(target_arch = "wasm32"))]
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, AmplifyError> {
    match nsh_core::element::blocking(work).await {
        Ok(done) => done.map_err(|error| io_error(&error)),
        Err(_) => Err(AmplifyError::new(
            FILE_ERROR,
            "the file task did not finish",
        )),
    }
}

#[cfg(target_arch = "wasm32")]
async fn blocking<T: 'static>(
    _work: impl FnOnce() -> io::Result<T> + 'static,
) -> Result<T, AmplifyError> {
    Err(unavailable())
}

pub(crate) async fn len(path: PathBuf) -> Result<u64, AmplifyError> {
    available()?;
    blocking(move || {
        let metadata = std::fs::metadata(path)?;
        if metadata.is_file() {
            Ok(metadata.len())
        } else {
            Err(io::Error::from(io::ErrorKind::InvalidInput))
        }
    })
    .await
}

pub(crate) async fn read_range(path: PathBuf, range: Range<u64>) -> Result<Vec<u8>, AmplifyError> {
    blocking(move || {
        let length = usize::try_from(range.end - range.start)
            .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        let mut file = std::fs::File::open(path)?;
        file.seek(SeekFrom::Start(range.start))?;
        let mut bytes = vec![0; length];
        file.read_exact(&mut bytes)?;
        Ok(bytes)
    })
    .await
}

pub(crate) async fn resume_point(
    partial: PathBuf,
    marker: PathBuf,
    etag: Option<String>,
    size: u64,
) -> Result<u64, AmplifyError> {
    blocking(move || {
        let same = etag
            .as_deref()
            .is_some_and(|etag| std::fs::read_to_string(&marker).is_ok_and(|kept| kept == etag));
        if same
            && let Ok(metadata) = std::fs::metadata(&partial)
            && metadata.is_file()
            && metadata.len() <= size
        {
            return Ok(metadata.len());
        }
        std::fs::File::create(&partial)?;
        match etag {
            Some(etag) => std::fs::write(&marker, etag)?,
            None => {
                let _ = std::fs::remove_file(&marker);
            }
        }
        Ok(0)
    })
    .await
}

pub(crate) async fn append(path: PathBuf, bytes: Vec<u8>) -> Result<(), AmplifyError> {
    blocking(move || {
        let mut file = std::fs::OpenOptions::new().append(true).open(path)?;
        file.write_all(&bytes)?;
        file.flush()
    })
    .await
}

pub(crate) async fn finish(
    partial: PathBuf,
    destination: PathBuf,
    marker: PathBuf,
) -> Result<(), AmplifyError> {
    blocking(move || {
        std::fs::rename(partial, destination)?;
        let _ = std::fs::remove_file(marker);
        Ok(())
    })
    .await
}

pub(crate) async fn discard(partial: PathBuf, marker: PathBuf) {
    let _ = blocking(move || {
        let _ = std::fs::remove_file(partial);
        let _ = std::fs::remove_file(marker);
        Ok(())
    })
    .await;
}
