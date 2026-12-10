use std::collections::BTreeSet;

use nsh_amplify_core::{error::AmplifyError, sigv4::AwsCredentials};

use crate::{
    config::{AccessRules, BucketConfig, Permission},
    wire::{INVALID_PATH, NO_IDENTITY_ID, UNAUTHORIZED},
};

pub const ENTITY_ID: &str = "{entity_id}";

/// Who is calling: Identity Pool credentials plus what Gen 2 path rules key on.
#[derive(Debug, Clone, PartialEq)]
pub struct StorageSession {
    pub credentials: AwsCredentials,
    pub identity_id: Option<String>,
    pub authenticated: bool,
    pub groups: Vec<String>,
}

/// A prefix the session may reach, as Amplify's `listLocations` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    pub bucket: String,
    pub prefix: String,
    pub permissions: Vec<Permission>,
}

/// Turns a caller path into an S3 key, substituting `{entity_id}` with the identity id.
pub fn resolve_path(path: &str, identity_id: Option<&str>) -> Result<String, AmplifyError> {
    if path.is_empty() {
        return Err(AmplifyError::new(INVALID_PATH, "the path is empty"));
    }
    if path.starts_with('/') {
        return Err(AmplifyError::new(
            INVALID_PATH,
            "the path must not start with /",
        ));
    }
    let key = if path.contains(ENTITY_ID) {
        let identity_id = identity_id.ok_or_else(|| {
            AmplifyError::new(
                NO_IDENTITY_ID,
                "the path has {entity_id} but the session has no identity id",
            )
        })?;
        path.replace(ENTITY_ID, identity_id)
    } else {
        path.to_owned()
    };
    // URL parsing collapses dot segments, which would sign a different key than the one checked.
    if key
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(AmplifyError::new(
            INVALID_PATH,
            "the path has a . or .. segment",
        ));
    }
    Ok(key)
}

/// Fails with `storage/unauthorized` unless the bucket's Gen 2 rules let the session do `action` on `key`.
/// A bucket without `paths` (Gen 1 outputs) is left to S3 to decide.
pub fn check_access(
    bucket: &BucketConfig,
    session: &StorageSession,
    key: &str,
    action: Permission,
) -> Result<(), AmplifyError> {
    if bucket.paths.is_empty() {
        return Ok(());
    }
    let mut shared: Option<(usize, &AccessRules)> = None;
    let mut granted = BTreeSet::new();
    let mut covered = false;
    for (pattern, rules) in &bucket.paths {
        match match_pattern(pattern, key) {
            None => continue,
            Some(None) => {
                let len = literal_len(pattern);
                if shared.is_none_or(|(longest, _)| len >= longest) {
                    shared = Some((len, rules));
                }
            }
            // The owner rule adds to its parent path's rules; Amplify never denies the parent under it.
            Some(Some(entity)) => {
                if session.authenticated && session.identity_id.as_deref() == Some(entity) {
                    granted.extend(rules.get("entityidentity").into_iter().flatten().copied());
                }
            }
        }
        covered = true;
    }
    if !covered {
        return Err(AmplifyError::new(
            UNAUTHORIZED,
            format!("no storage path in {} covers {key}", bucket.name),
        ));
    }
    if let Some((_, rules)) = shared {
        granted.extend(role_permissions(rules, session));
    }
    if granted.contains(&action) {
        Ok(())
    } else {
        Err(AmplifyError::new(
            UNAUTHORIZED,
            format!("this session may not {} {key}", action.as_str()),
        ))
    }
}

/// Every prefix of the bucket the session may reach, in path order.
pub fn locations(bucket: &BucketConfig, session: &StorageSession) -> Vec<Location> {
    let mut out = Vec::new();
    for (pattern, rules) in &bucket.paths {
        let prefix = pattern.strip_suffix('*').unwrap_or(pattern);
        if prefix.contains(ENTITY_ID) {
            if let (true, Some(identity_id), Some(owner)) = (
                session.authenticated,
                session.identity_id.as_deref(),
                rules.get("entityidentity"),
            ) {
                let own = owner.iter().copied().collect();
                push(
                    &mut out,
                    bucket,
                    prefix.replace(ENTITY_ID, identity_id),
                    own,
                );
            }
        } else {
            push(
                &mut out,
                bucket,
                prefix.to_owned(),
                role_permissions(rules, session),
            );
        }
    }
    out
}

fn push(
    out: &mut Vec<Location>,
    bucket: &BucketConfig,
    prefix: String,
    granted: BTreeSet<Permission>,
) {
    if !granted.is_empty() {
        out.push(Location {
            bucket: bucket.name.clone(),
            prefix,
            permissions: granted.into_iter().collect(),
        });
    }
}

fn role_permissions(rules: &AccessRules, session: &StorageSession) -> BTreeSet<Permission> {
    let mut granted = BTreeSet::new();
    let mut grant = |role: &str| granted.extend(rules.get(role).into_iter().flatten().copied());
    if session.authenticated {
        grant("authenticated");
        for group in &session.groups {
            grant(&format!("groups{group}"));
        }
    } else {
        grant("guest");
    }
    granted
}

fn literal_len(pattern: &str) -> usize {
    pattern.strip_suffix('*').unwrap_or(pattern).len()
}

/// `None` when `key` is outside `pattern`; else the segment `{entity_id}` stood for, if any.
fn match_pattern<'k>(pattern: &str, key: &'k str) -> Option<Option<&'k str>> {
    let prefix = pattern.strip_suffix('*').unwrap_or(pattern);
    let Some((before, after)) = prefix.split_once(ENTITY_ID) else {
        return key.starts_with(prefix).then_some(None);
    };
    let rest = key.strip_prefix(before)?;
    let end = rest.find('/').unwrap_or(rest.len());
    let (segment, tail) = rest.split_at(end);
    (!segment.is_empty() && tail.starts_with(after)).then_some(Some(segment))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bucket() -> BucketConfig {
        let outputs = nsh_amplify_core::config::from_config(include_str!(
            "../../../fixtures/amplify_outputs.json"
        ))
        .unwrap();
        crate::config::bucket(&outputs.storage.unwrap(), None).unwrap()
    }

    fn session(authenticated: bool, identity_id: Option<&str>, groups: &[&str]) -> StorageSession {
        StorageSession {
            credentials: AwsCredentials {
                access_key_id: "AKIDEXAMPLE".to_owned(),
                secret_access_key: "synthetic-secret".to_owned(),
                session_token: None,
                expiration_unix_ms: None,
            },
            identity_id: identity_id.map(str::to_owned),
            authenticated,
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        }
    }

    const ME: &str = "us-east-1:11111111-1111-4111-8111-111111111111";
    const OTHER: &str = "us-east-1:22222222-2222-4222-8222-222222222222";

    #[test]
    fn entity_id_is_substituted_everywhere() {
        assert_eq!(
            resolve_path("private/{entity_id}/a.png", Some(ME)).unwrap(),
            format!("private/{ME}/a.png")
        );
        assert_eq!(resolve_path("public/a.png", None).unwrap(), "public/a.png");
        assert_eq!(
            resolve_path("p/{entity_id}/{entity_id}", Some("x")).unwrap(),
            "p/x/x"
        );
    }

    #[test]
    fn bad_paths_are_coded_errors() {
        assert_eq!(resolve_path("", None).unwrap_err().code, INVALID_PATH);
        assert_eq!(
            resolve_path("/public/a", None).unwrap_err().code,
            INVALID_PATH
        );
        assert_eq!(
            resolve_path("public/../private/x", None).unwrap_err().code,
            INVALID_PATH
        );
        assert_eq!(
            resolve_path("public/./x", None).unwrap_err().code,
            INVALID_PATH
        );
        assert_eq!(
            resolve_path("private/{entity_id}/a", None)
                .unwrap_err()
                .code,
            NO_IDENTITY_ID
        );
    }

    #[test]
    fn guests_read_public_but_cannot_write_it() {
        let bucket = bucket();
        let guest = session(false, Some(ME), &[]);
        assert!(check_access(&bucket, &guest, "public/cat.jpg", Permission::Get).is_ok());
        assert!(check_access(&bucket, &guest, "public/", Permission::List).is_ok());
        let error = check_access(&bucket, &guest, "public/cat.jpg", Permission::Write).unwrap_err();
        assert_eq!(error.code, UNAUTHORIZED);
    }

    #[test]
    fn guests_never_get_entity_access_even_with_an_identity_id() {
        let bucket = bucket();
        let guest = session(false, Some(ME), &[]);
        let key = format!("private/{ME}/a.txt");
        assert_eq!(
            check_access(&bucket, &guest, &key, Permission::Get)
                .unwrap_err()
                .code,
            UNAUTHORIZED
        );
    }

    #[test]
    fn owners_reach_their_own_entity_prefix_only() {
        let bucket = bucket();
        let me = session(true, Some(ME), &[]);
        for action in [
            Permission::Get,
            Permission::List,
            Permission::Write,
            Permission::Delete,
        ] {
            assert!(check_access(&bucket, &me, &format!("private/{ME}/a.txt"), action).is_ok());
        }
        let theirs = format!("private/{OTHER}/a.txt");
        assert_eq!(
            check_access(&bucket, &me, &theirs, Permission::Get)
                .unwrap_err()
                .code,
            UNAUTHORIZED
        );
    }

    #[test]
    fn protected_is_readable_by_any_signed_in_user_and_writable_by_its_owner() {
        let bucket = bucket();
        let me = session(true, Some(ME), &[]);
        let theirs = format!("protected/{OTHER}/a.txt");
        assert!(check_access(&bucket, &me, &theirs, Permission::Get).is_ok());
        assert!(check_access(&bucket, &me, &theirs, Permission::Write).is_err());
        assert!(
            check_access(
                &bucket,
                &me,
                &format!("protected/{ME}/a.txt"),
                Permission::Write
            )
            .is_ok()
        );
    }

    #[test]
    fn an_empty_entity_segment_matches_nothing() {
        let bucket = bucket();
        let me = session(true, Some(""), &[]);
        assert!(check_access(&bucket, &me, "private//a.txt", Permission::Get).is_err());
    }

    #[test]
    fn groups_add_their_rules_and_the_most_specific_path_wins() {
        let bucket = bucket();
        let admin = session(true, Some(ME), &["admin"]);
        let user = session(true, Some(ME), &[]);
        assert!(check_access(&bucket, &admin, "admin/users.csv", Permission::Write).is_ok());
        assert!(check_access(&bucket, &user, "admin/users.csv", Permission::Get).is_ok());
        assert!(check_access(&bucket, &user, "admin/users.csv", Permission::Write).is_err());
        // admin/reports/* grants admins read only and nothing to other users.
        assert!(check_access(&bucket, &admin, "admin/reports/q1.pdf", Permission::Get).is_ok());
        assert!(check_access(&bucket, &admin, "admin/reports/q1.pdf", Permission::Delete).is_err());
        assert!(check_access(&bucket, &user, "admin/reports/q1.pdf", Permission::Get).is_err());
    }

    #[test]
    fn paths_outside_every_rule_are_denied() {
        let bucket = bucket();
        let admin = session(true, Some(ME), &["admin"]);
        let error = check_access(&bucket, &admin, "secret/x", Permission::Get).unwrap_err();
        assert_eq!(error.code, UNAUTHORIZED);
    }

    #[test]
    fn buckets_without_paths_leave_the_decision_to_s3() {
        let mut bucket = bucket();
        bucket.paths.clear();
        let guest = session(false, None, &[]);
        assert!(check_access(&bucket, &guest, "anything/at/all", Permission::Delete).is_ok());
    }

    #[test]
    fn locations_follow_the_session() {
        let bucket = bucket();
        let guest = locations(&bucket, &session(false, None, &[]));
        assert_eq!(
            guest,
            vec![Location {
                bucket: "media".to_owned(),
                prefix: "public/".to_owned(),
                permissions: vec![Permission::Get, Permission::List],
            }]
        );

        let admin = locations(&bucket, &session(true, Some(ME), &["admin"]));
        let prefixes: Vec<&str> = admin
            .iter()
            .map(|location| location.prefix.as_str())
            .collect();
        assert_eq!(
            prefixes,
            vec![
                "admin/",
                "admin/reports/",
                &format!("private/{ME}/"),
                "protected/",
                &format!("protected/{ME}/"),
                "public/",
            ]
        );
        assert_eq!(
            admin[0].permissions,
            vec![
                Permission::Get,
                Permission::List,
                Permission::Write,
                Permission::Delete
            ]
        );
        assert_eq!(
            admin[3].permissions,
            vec![Permission::Get, Permission::List]
        );
    }

    #[test]
    fn locations_skip_entity_prefixes_without_an_identity_id() {
        let bucket = bucket();
        let prefixes: Vec<String> = locations(&bucket, &session(true, None, &[]))
            .into_iter()
            .map(|location| location.prefix)
            .collect();
        assert_eq!(prefixes, vec!["admin/", "protected/", "public/"]);
    }

    fn bucket_with_paths(paths: &str) -> BucketConfig {
        let json = format!(
            r#"{{"version": "1.5", "storage": {{"aws_region": "us-east-1", "bucket_name": "b", "buckets": [{{"name": "media", "bucket_name": "b", "aws_region": "us-east-1", "paths": {paths}}}]}}}}"#
        );
        let outputs = nsh_amplify_core::config::from_config(&json).unwrap();
        crate::config::bucket(&outputs.storage.unwrap(), None).unwrap()
    }

    #[test]
    fn a_signed_in_owner_writes_their_protected_prefix_and_others_only_read_it() {
        let bucket = bucket();
        let me = session(true, Some(ME), &[]);
        let guest = session(false, Some(ME), &[]);
        let mine = format!("protected/{ME}/a.txt");
        let theirs = format!("protected/{OTHER}/a.txt");
        for action in [
            Permission::Get,
            Permission::List,
            Permission::Write,
            Permission::Delete,
        ] {
            assert!(check_access(&bucket, &me, &mine, action).is_ok());
        }
        assert!(check_access(&bucket, &me, &theirs, Permission::Get).is_ok());
        assert_eq!(
            check_access(&bucket, &me, &theirs, Permission::Write)
                .unwrap_err()
                .code,
            UNAUTHORIZED
        );
        for action in [Permission::Get, Permission::Write] {
            assert_eq!(
                check_access(&bucket, &guest, &mine, action)
                    .unwrap_err()
                    .code,
                UNAUTHORIZED
            );
        }
    }

    #[test]
    fn a_hand_written_owner_pattern_grants_what_the_backend_shape_does() {
        let hand = bucket_with_paths(
            r#"{"protected/{entity_id}/*": {"authenticated": ["get", "list"], "entityidentity": ["get", "list", "write", "delete"]}}"#,
        );
        let real = bucket_with_paths(
            r#"{"protected/*": {"authenticated": ["get", "list"]}, "protected/${cognito-identity.amazonaws.com:sub}/*": {"entityidentity": ["get", "list", "write", "delete"]}}"#,
        );
        assert_eq!(hand.paths, real.paths);
        let keys = [
            format!("protected/{ME}/a.txt"),
            format!("protected/{OTHER}/a.txt"),
            "protected/x".to_owned(),
        ];
        let who = [
            session(true, Some(ME), &[]),
            session(false, Some(ME), &[]),
            session(true, None, &[]),
            session(true, Some(ME), &["admin"]),
        ];
        for session in &who {
            for key in &keys {
                for action in [
                    Permission::Get,
                    Permission::List,
                    Permission::Write,
                    Permission::Delete,
                ] {
                    assert_eq!(
                        check_access(&hand, session, key, action).is_ok(),
                        check_access(&real, session, key, action).is_ok(),
                        "{key} {action:?}"
                    );
                }
            }
        }
    }
}
