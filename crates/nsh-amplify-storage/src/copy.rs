use std::rc::Rc;

use nsh_amplify_core::error::AmplifyError;
use nsh_core::element::HttpResponse;

use crate::{
    config::Permission,
    control::{check, until_stopped},
    storage::{AmplifyStorage, Call, CancelToken, Plan, TransferProgress, object_size, report},
    wire::{self, COPY_PART_SIZE, MAX_COPY_SIZE, ObjectProperties},
};

const CARRIED_HEADERS: [&str; 4] = [
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
];

#[derive(Clone, Default)]
pub struct CopyOptions {
    pub source_bucket: Option<String>,
    pub destination_bucket: Option<String>,
    pub on_progress: Option<Rc<dyn Fn(TransferProgress)>>,
    pub cancel: Option<CancelToken>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyResult {
    pub path: String,
    pub etag: Option<String>,
    pub size: u64,
}

impl AmplifyStorage {
    pub async fn copy(
        &self,
        source: &str,
        destination: &str,
        options: CopyOptions,
    ) -> Result<CopyResult, AmplifyError> {
        let cancel = options.cancel.as_ref();
        let from = until_stopped(
            cancel,
            source,
            self.prepare(source, options.source_bucket.as_deref(), &[Permission::Get]),
        )
        .await?;
        let to = until_stopped(
            cancel,
            destination,
            self.prepare(
                destination,
                options.destination_bucket.as_deref(),
                &[Permission::Write],
            ),
        )
        .await?;
        let head = until_stopped(
            cancel,
            &from.key,
            self.request_ok(&from, Plan::REPEATABLE, |signer| {
                signer.head_object(&from.key)
            }),
        )
        .await?;
        let size = object_size(&ObjectProperties::from_headers(
            &from.key,
            &head.head.headers,
        ))?;
        let copy_source = wire::copy_source(&from.bucket.bucket_name, &from.key);
        let etag = if size <= MAX_COPY_SIZE {
            let response = until_stopped(
                cancel,
                &to.key,
                self.request_ok(&to, Plan::FINISH, |signer| {
                    signer.copy_object(&to.key, &copy_source)
                }),
            )
            .await?;
            let etag = wire::parse_copy(&response.text(), &to.key)?;
            report(options.on_progress.as_ref(), size, size);
            etag
        } else {
            self.copy_parts(&to, &copy_source, &head, size, &options)
                .await?
        };
        Ok(CopyResult {
            path: to.key,
            etag: Some(etag),
            size,
        })
    }

    async fn copy_parts(
        &self,
        to: &Call,
        copy_source: &str,
        head: &HttpResponse,
        size: u64,
        options: &CopyOptions,
    ) -> Result<String, AmplifyError> {
        let cancel = options.cancel.as_ref();
        let source = ObjectProperties::from_headers(&to.key, &head.head.headers);
        let content_type = source
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream");
        let carried: Vec<(String, String)> = head
            .head
            .headers
            .iter()
            .filter(|(name, _)| {
                CARRIED_HEADERS
                    .iter()
                    .any(|carried| name.eq_ignore_ascii_case(carried))
            })
            .cloned()
            .collect();
        check(cancel, &to.key)?;
        let response = self
            .request_ok(to, Plan::CREATE, |signer| {
                let mut request = signer.create_multipart(&to.key, content_type, &source.metadata);
                request.headers.extend(carried.iter().cloned());
                request
            })
            .await?;
        let upload_id = wire::parse_upload_id(&response.text())?;
        let etag = source.etag.as_deref();
        let outcome = async {
            let mut etags = Vec::new();
            for (range, part_number) in wire::ranges(size, COPY_PART_SIZE).into_iter().zip(1_u16..)
            {
                let copied = range.end;
                let response = until_stopped(
                    cancel,
                    &to.key,
                    self.request_ok(to, Plan::FINISH, |signer| {
                        signer.upload_part_copy(
                            &to.key,
                            part_number,
                            &upload_id,
                            copy_source,
                            range.clone(),
                            etag,
                        )
                    }),
                )
                .await?;
                etags.push(wire::parse_copy(&response.text(), &to.key)?);
                report(options.on_progress.as_ref(), copied, size);
            }
            check(cancel, &to.key)?;
            self.complete(to, &upload_id, &etags).await
        }
        .await;
        if outcome.is_err() {
            self.discard_upload(to, &upload_id).await;
        }
        outcome
    }
}
