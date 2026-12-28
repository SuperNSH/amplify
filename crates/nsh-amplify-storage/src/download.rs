use std::{
    ops::Range,
    path::{Path, PathBuf},
    rc::Rc,
};

use nsh_amplify_core::error::AmplifyError;

use crate::{
    config::Permission,
    control::{check, until_stopped},
    files,
    storage::{
        AmplifyStorage, Call, CancelToken, DownloadResult, Plan, TransferProgress, deadline_ms,
        object_size, report,
    },
    wire::{self, DEFAULT_CHUNK_SIZE, ObjectProperties, UNKNOWN},
};

#[derive(Clone, Default)]
pub struct DownloadOptions {
    pub bucket: Option<String>,
    pub on_progress: Option<Rc<dyn Fn(TransferProgress)>>,
    pub cancel: Option<CancelToken>,
    pub chunk_size: Option<u64>,
}

impl DownloadOptions {
    fn chunk(&self, at: u64, size: u64) -> Range<u64> {
        let length = self.chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE).max(1);
        at..size.min(at.saturating_add(length))
    }
}

impl AmplifyStorage {
    pub async fn download_data(
        &self,
        path: &str,
        bucket: Option<&str>,
    ) -> Result<DownloadResult, AmplifyError> {
        let call = self.prepare(path, bucket, &[Permission::Get]).await?;
        let response = self
            .request_ok(&call, Plan::LARGE, |signer| signer.get_object(&call.key))
            .await?;
        let properties = ObjectProperties::from_headers(&call.key, &response.head.headers);
        Ok(DownloadResult {
            body: response.body,
            properties,
        })
    }

    pub async fn download_data_with(
        &self,
        path: &str,
        options: DownloadOptions,
    ) -> Result<DownloadResult, AmplifyError> {
        let cancel = options.cancel.as_ref();
        let (call, properties, size) = self.stat_object(path, &options).await?;
        let mut body = Vec::new();
        let mut at = 0;
        while at < size {
            let range = options.chunk(at, size);
            at = range.end;
            let etag = properties.etag.as_deref();
            let bytes =
                until_stopped(cancel, &call.key, self.chunk(&call, range, size, etag)).await?;
            body.extend_from_slice(&bytes);
            report(options.on_progress.as_ref(), at, size);
        }
        Ok(DownloadResult { body, properties })
    }

    pub async fn download_file(
        &self,
        path: &str,
        destination: impl AsRef<Path>,
        options: DownloadOptions,
    ) -> Result<ObjectProperties, AmplifyError> {
        files::available()?;
        let destination = destination.as_ref().to_path_buf();
        let partial = files::suffixed(&destination, ".part");
        let marker = files::suffixed(&destination, ".part.etag");
        let outcome = self
            .fetch_into(path, destination, &partial, &marker, &options)
            .await;
        if outcome.is_err()
            && options
                .cancel
                .as_ref()
                .is_some_and(CancelToken::is_cancelled)
        {
            files::discard(partial, marker).await;
        }
        outcome
    }

    async fn fetch_into(
        &self,
        path: &str,
        destination: PathBuf,
        partial: &Path,
        marker: &Path,
        options: &DownloadOptions,
    ) -> Result<ObjectProperties, AmplifyError> {
        let cancel = options.cancel.as_ref();
        let (call, properties, size) = self.stat_object(path, options).await?;
        let mut at = files::resume_point(
            partial.to_path_buf(),
            marker.to_path_buf(),
            properties.etag.clone(),
            size,
        )
        .await?;
        if at > 0 {
            report(options.on_progress.as_ref(), at, size);
        }
        while at < size {
            let range = options.chunk(at, size);
            at = range.end;
            let etag = properties.etag.as_deref();
            let bytes =
                until_stopped(cancel, &call.key, self.chunk(&call, range, size, etag)).await?;
            files::append(partial.to_path_buf(), bytes).await?;
            report(options.on_progress.as_ref(), at, size);
        }
        check(cancel, &call.key)?;
        files::finish(partial.to_path_buf(), destination, marker.to_path_buf()).await?;
        Ok(properties)
    }

    async fn stat_object(
        &self,
        path: &str,
        options: &DownloadOptions,
    ) -> Result<(Call, ObjectProperties, u64), AmplifyError> {
        let cancel = options.cancel.as_ref();
        let call = until_stopped(
            cancel,
            path,
            self.prepare(path, options.bucket.as_deref(), &[Permission::Get]),
        )
        .await?;
        let properties = until_stopped(cancel, &call.key, self.head(&call)).await?;
        let size = object_size(&properties)?;
        Ok((call, properties, size))
    }

    async fn chunk(
        &self,
        call: &Call,
        range: Range<u64>,
        size: u64,
        etag: Option<&str>,
    ) -> Result<Vec<u8>, AmplifyError> {
        let length = range.end - range.start;
        let expected = usize::try_from(length).unwrap_or(usize::MAX);
        let plan = Plan::within(deadline_ms(self.request_timeout_ms, expected));
        let response = self
            .request(call, plan, |signer| {
                signer.get_range(&call.key, range.clone(), etag)
            })
            .await?;
        let response = wire::ensure_ok(response, &call.key)?;
        let partial = response.status() == 206 || length == size;
        if !partial || response.body.len() != expected {
            return Err(AmplifyError::new(
                UNKNOWN,
                format!("S3 did not answer the asked range of {}", call.key),
            ));
        }
        Ok(response.body)
    }
}
