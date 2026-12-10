use std::collections::BTreeMap;

use nsh_amplify_core::{
    config::{AmplifyOutputs, StorageBucketOutputs, StorageOutputs},
    error::AmplifyError,
};

use crate::wire::NO_BUCKET;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Permission {
    Get,
    List,
    Write,
    Delete,
}

impl Permission {
    pub fn parse(text: &str) -> Option<Permission> {
        match text {
            "get" => Some(Permission::Get),
            "list" => Some(Permission::List),
            "write" => Some(Permission::Write),
            "delete" => Some(Permission::Delete),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Permission::Get => "get",
            Permission::List => "list",
            Permission::Write => "write",
            Permission::Delete => "delete",
        }
    }
}

/// Role (`guest`, `authenticated`, `groups<Name>`, `entityidentity`) to what it may do.
pub type AccessRules = BTreeMap<String, Vec<Permission>>;

/// One bucket with its Gen 2 path rules typed.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BucketConfig {
    pub name: String,
    pub bucket_name: String,
    pub aws_region: String,
    pub paths: BTreeMap<String, AccessRules>,
}

impl BucketConfig {
    // Unknown actions are skipped so a newer backend cannot break older clients.
    pub fn from_outputs(bucket: &StorageBucketOutputs) -> BucketConfig {
        let paths = bucket
            .paths
            .iter()
            .map(|(pattern, roles)| {
                let rules = roles
                    .iter()
                    .map(|(role, actions)| {
                        let mut list: Vec<Permission> = actions
                            .iter()
                            .filter_map(|a| Permission::parse(a))
                            .collect();
                        list.sort();
                        list.dedup();
                        (role.clone(), list)
                    })
                    .collect();
                (pattern.clone(), rules)
            })
            .collect();
        BucketConfig {
            name: bucket.name.clone(),
            bucket_name: bucket.bucket_name.clone(),
            aws_region: bucket.aws_region.clone(),
            paths,
        }
    }
}

/// The default bucket for `None`, else the one with that friendly or S3 name.
pub fn bucket(storage: &StorageOutputs, name: Option<&str>) -> Result<BucketConfig, AmplifyError> {
    storage
        .bucket(name)
        .map(BucketConfig::from_outputs)
        .ok_or_else(|| {
            AmplifyError::new(
                NO_BUCKET,
                format!(
                    "storage has no bucket named {}",
                    name.unwrap_or("(default)")
                ),
            )
        })
}

pub fn storage_outputs(outputs: &AmplifyOutputs) -> Result<StorageOutputs, AmplifyError> {
    outputs
        .storage
        .clone()
        .ok_or_else(|| AmplifyError::new(NO_BUCKET, "amplify_outputs.json has no storage section"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nsh_amplify_core::config::from_config;

    const FIXTURE: &str = include_str!("../../../fixtures/amplify_outputs.json");

    fn storage() -> StorageOutputs {
        storage_outputs(&from_config(FIXTURE).unwrap()).unwrap()
    }

    #[test]
    fn the_fixture_has_a_default_bucket_with_typed_gen2_rules() {
        let media = bucket(&storage(), None).unwrap();
        assert_eq!(media.name, "media");
        assert_eq!(media.bucket_name, "amplify-demo-media-bucket-0001");
        assert_eq!(
            media.paths["private/{entity_id}/*"]["entityidentity"],
            vec![
                Permission::Get,
                Permission::List,
                Permission::Write,
                Permission::Delete
            ]
        );
        assert_eq!(
            bucket(&storage(), Some("archive")).unwrap().aws_region,
            "eu-west-1"
        );
    }

    #[test]
    fn an_unknown_bucket_is_a_coded_error() {
        assert_eq!(
            bucket(&storage(), Some("nope")).unwrap_err().code,
            NO_BUCKET
        );
    }

    #[test]
    fn outputs_without_storage_have_no_bucket() {
        let outputs = from_config(r#"{"version": "1.5"}"#).unwrap();
        assert_eq!(storage_outputs(&outputs).unwrap_err().code, NO_BUCKET);
    }

    #[test]
    fn rules_skip_unknown_actions_and_dedupe() {
        let mut roles = BTreeMap::new();
        roles.insert(
            "guest".to_owned(),
            vec!["list".into(), "get".into(), "get".into(), "teleport".into()],
        );
        let mut paths = BTreeMap::new();
        paths.insert("p/*".to_owned(), roles);
        let config = BucketConfig::from_outputs(&StorageBucketOutputs {
            name: "n".to_owned(),
            bucket_name: "b".to_owned(),
            aws_region: "us-east-1".to_owned(),
            paths,
        });
        assert_eq!(
            config.paths["p/*"]["guest"],
            vec![Permission::Get, Permission::List]
        );
    }
}
