pub mod config;
mod control;
mod copy;
mod download;
mod files;
mod native;
pub mod paths;
pub mod storage;
mod upload;
pub mod wire;

pub use crate::native::NativeFiles;
pub use crate::{
    config::{AccessRules, BucketConfig, Permission, bucket, storage_outputs},
    copy::{CopyOptions, CopyResult},
    download::DownloadOptions,
    paths::{ENTITY_ID, Location, StorageSession, check_access, locations, resolve_path},
    storage::{
        AmplifyStorage, CancelToken, DownloadResult, GetUrlOptions, ListOptions, ListOutput,
        SendFuture, SessionFuture, TransferProgress, UploadIdCallback, UploadOptions, UploadResult,
        UrlResult,
    },
    wire::{
        CANCELED, COPY_PART_SIZE, CREDENTIALS_EXPIRED, DEFAULT_CHUNK_SIZE, DEFAULT_URL_EXPIRES,
        FILE_ERROR, INVALID_PATH, ListItem, MAX_COPY_SIZE, MAX_PARTS, MAX_URL_EXPIRES,
        MIN_PART_SIZE, NO_BUCKET, NO_CREDENTIALS, NO_IDENTITY_ID, NOT_FOUND, ObjectProperties,
        PAUSED, REQUEST_EXPIRES, S3Request, S3Signer, UNAUTHORIZED, UNKNOWN, URL_EXPIRED,
        redact_url, redact_urls,
    },
};

use nsh_core::prelude::*;

#[native_module("nsh-amplify-storage/native")]
fn native_module(registry: &mut Registry) {
    registry.class::<NativeFiles>();
}
