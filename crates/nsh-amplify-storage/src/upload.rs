use std::{
    collections::BTreeMap,
    ops::Range,
    path::{Path, PathBuf},
};

use nsh_amplify_core::error::{AmplifyError, INVALID_ARGUMENT};

use crate::{
    config::Permission,
    control::{check, until_stopped},
    files,
    storage::{AmplifyStorage, Call, CancelToken, Plan, UploadOptions, UploadResult, report},
    wire::{self, MIN_PART_SIZE, NOT_FOUND, UNKNOWN, UploadedPart},
};

enum Source {
    Bytes(Vec<u8>),
    File(PathBuf),
}

impl Source {
    async fn read(&self, range: Range<u64>) -> Result<Vec<u8>, AmplifyError> {
        match self {
            Source::Bytes(data) => Ok(data[range.start as usize..range.end as usize].to_vec()),
            Source::File(path) => files::read_range(path.clone(), range).await,
        }
    }
}

impl AmplifyStorage {
    pub async fn upload_data(
        &self,
        path: &str,
        data: Vec<u8>,
        options: UploadOptions,
    ) -> Result<UploadResult, AmplifyError> {
        let total = data.len() as u64;
        self.upload(path, Source::Bytes(data), total, options).await
    }

    pub async fn upload_file(
        &self,
        path: &str,
        source: impl AsRef<Path>,
        options: UploadOptions,
    ) -> Result<UploadResult, AmplifyError> {
        let source = source.as_ref().to_path_buf();
        check(options.cancel.as_ref(), path)?;
        let total = files::len(source.clone()).await?;
        self.upload(path, Source::File(source), total, options)
            .await
    }

    pub async fn abort_upload(
        &self,
        path: &str,
        upload_id: &str,
        bucket: Option<&str>,
    ) -> Result<(), AmplifyError> {
        let call = self.prepare(path, bucket, &[Permission::Write]).await?;
        let response = self
            .request(&call, Plan::REPEATABLE, |signer| {
                signer.abort_multipart(&call.key, upload_id)
            })
            .await?;
        match wire::ensure_ok(response, &call.key) {
            Err(error) if error.code != NOT_FOUND => Err(error),
            _ => Ok(()),
        }
    }

    async fn upload(
        &self,
        path: &str,
        source: Source,
        total: u64,
        options: UploadOptions,
    ) -> Result<UploadResult, AmplifyError> {
        check_metadata_names(&options.metadata)?;
        let cancel = options.cancel.as_ref();
        let call = until_stopped(
            cancel,
            path,
            self.prepare(path, options.bucket.as_deref(), &[Permission::Write]),
        )
        .await?;
        let content_type = options
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream");
        let progress = |transferred| report(options.on_progress.as_ref(), transferred, total);
        let etag = if total <= MIN_PART_SIZE as u64 && options.resume_upload_id.is_none() {
            let body = match source {
                Source::Bytes(data) => data,
                file => file.read(0..total).await?,
            };
            let response = until_stopped(
                cancel,
                &call.key,
                self.request_ok(&call, Plan::REPEATABLE, |signer| {
                    signer.put_object(&call.key, body.clone(), content_type, &options.metadata)
                }),
            )
            .await?;
            progress(total);
            response.header("etag").map(str::to_owned)
        } else {
            Some(
                self.multipart(&call, &source, total, content_type, &options, &progress)
                    .await?,
            )
        };
        Ok(UploadResult {
            path: call.key,
            etag,
            size: total,
        })
    }

    async fn multipart(
        &self,
        call: &Call,
        source: &Source,
        total: u64,
        content_type: &str,
        options: &UploadOptions,
        progress: &dyn Fn(u64),
    ) -> Result<String, AmplifyError> {
        let cancel = options.cancel.as_ref();
        let upload_id = match &options.resume_upload_id {
            Some(upload_id) => upload_id.clone(),
            None => {
                check(cancel, &call.key)?;
                // why: dropping this request could leave an upload on S3 whose id nobody knows
                let response = self
                    .request_ok(call, Plan::CREATE, |signer| {
                        signer.create_multipart(&call.key, content_type, &options.metadata)
                    })
                    .await?;
                wire::parse_upload_id(&response.text())?
            }
        };
        if let Some(on_upload_id) = &options.on_upload_id {
            on_upload_id(&upload_id);
        }
        let outcome = self
            .upload_parts(call, &upload_id, source, total, options, progress)
            .await;
        if outcome.is_err() {
            let resumable = options.resume_upload_id.is_some() || options.on_upload_id.is_some();
            if !resumable || cancel.is_some_and(CancelToken::is_cancelled) {
                // Best effort: the upload's own error matters more than a failed abort.
                self.discard_upload(call, &upload_id).await;
            }
        }
        outcome
    }

    async fn upload_parts(
        &self,
        call: &Call,
        upload_id: &str,
        source: &Source,
        total: u64,
        options: &UploadOptions,
        progress: &dyn Fn(u64),
    ) -> Result<String, AmplifyError> {
        let cancel = options.cancel.as_ref();
        let done = if options.resume_upload_id.is_some() {
            until_stopped(cancel, &call.key, self.uploaded_parts(call, upload_id)).await?
        } else {
            BTreeMap::new()
        };
        let mut ranges = wire::ranges(total, MIN_PART_SIZE as u64);
        if ranges.is_empty() {
            ranges.push(0..0);
        }
        let mut transferred: u64 = ranges
            .iter()
            .zip(1_u16..)
            .filter(|(range, number)| kept(&done, *number, range).is_some())
            .map(|(range, _)| range.end - range.start)
            .sum();
        if transferred > 0 {
            progress(transferred);
        }
        let mut etags = Vec::with_capacity(ranges.len());
        for (range, part_number) in ranges.into_iter().zip(1_u16..) {
            check(cancel, &call.key)?;
            if let Some(part) = kept(&done, part_number, &range) {
                etags.push(part.etag.clone());
                continue;
            }
            let length = range.end - range.start;
            let body = source.read(range).await?;
            let response = until_stopped(
                cancel,
                &call.key,
                self.request_ok(call, Plan::REPEATABLE, |signer| {
                    signer.upload_part(&call.key, part_number, upload_id, body.clone())
                }),
            )
            .await?;
            let etag = response.header("etag").ok_or_else(|| {
                AmplifyError::new(
                    UNKNOWN,
                    format!("part {part_number} came back without an ETag; the bucket CORS must expose ETag"),
                )
            })?;
            etags.push(etag.to_owned());
            transferred += length;
            progress(transferred);
        }
        check(cancel, &call.key)?;
        self.complete(call, upload_id, &etags).await
    }

    pub(crate) async fn complete(
        &self,
        call: &Call,
        upload_id: &str,
        etags: &[String],
    ) -> Result<String, AmplifyError> {
        let response = self
            .request_ok(call, Plan::FINISH, |signer| {
                signer.complete_multipart(&call.key, upload_id, etags)
            })
            .await?;
        wire::parse_complete(&response.text(), &call.key)
    }

    pub(crate) async fn discard_upload(&self, call: &Call, upload_id: &str) {
        let _ = self
            .request(call, Plan::REPEATABLE, |signer| {
                signer.abort_multipart(&call.key, upload_id)
            })
            .await;
    }

    async fn uploaded_parts(
        &self,
        call: &Call,
        upload_id: &str,
    ) -> Result<BTreeMap<u16, UploadedPart>, AmplifyError> {
        let mut parts = BTreeMap::new();
        let mut marker = None;
        loop {
            let response = self
                .request_ok(call, Plan::REPEATABLE, |signer| {
                    signer.list_parts(&call.key, upload_id, marker)
                })
                .await?;
            let page = wire::parse_parts_page(&response.text())?;
            parts.extend(page.parts.into_iter().map(|part| (part.number, part)));
            if page.next_marker.is_none() || page.next_marker <= marker {
                return Ok(parts);
            }
            marker = page.next_marker;
        }
    }
}

fn kept<'a>(
    done: &'a BTreeMap<u16, UploadedPart>,
    number: u16,
    range: &Range<u64>,
) -> Option<&'a UploadedPart> {
    done.get(&number)
        .filter(|part| part.size == range.end - range.start)
}

/// Two keys that differ only by case sign one header twice, which S3 refuses.
fn check_metadata_names(metadata: &BTreeMap<String, String>) -> Result<(), AmplifyError> {
    let mut names: Vec<String> = metadata
        .keys()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    names.sort();
    if names.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(AmplifyError::new(
            INVALID_ARGUMENT,
            "two metadata keys differ only by case",
        ));
    }
    Ok(())
}
