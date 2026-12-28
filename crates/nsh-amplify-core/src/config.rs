use std::collections::BTreeMap;

use serde_json::{Map, Value as JsonValue};

use crate::error::{AmplifyError, INVALID_ARGUMENT, PARSE_ERROR};

#[derive(Clone, PartialEq, Eq)]
pub struct AmplifyOutputs {
    pub version: String,
    pub auth: Option<AuthOutputs>,
    pub data: Option<DataOutputs>,
    pub storage: Option<StorageOutputs>,
    pub events: Option<EventsOutputs>,
    pub custom: Option<JsonValue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthOutputs {
    pub aws_region: String,
    pub user_pool_id: String,
    pub user_pool_client_id: String,
    pub identity_pool_id: Option<String>,
    pub unauthenticated_identities_enabled: bool,
    pub username_attributes: Vec<String>,
    pub standard_required_attributes: Vec<String>,
    pub user_verification_types: Vec<String>,
    pub mfa_configuration: Option<String>,
    pub mfa_methods: Vec<String>,
    pub password_policy: Option<PasswordPolicy>,
    pub oauth: Option<OAuthOutputs>,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PasswordPolicy {
    pub min_length: Option<u64>,
    pub require_lowercase: bool,
    pub require_uppercase: bool,
    pub require_numbers: bool,
    pub require_symbols: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthOutputs {
    pub domain: String,
    pub identity_providers: Vec<String>,
    pub scopes: Vec<String>,
    pub redirect_sign_in_uri: Vec<String>,
    pub redirect_sign_out_uri: Vec<String>,
    pub response_type: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct DataOutputs {
    pub aws_region: String,
    pub url: String,
    pub api_key: Option<String>,
    pub default_authorization_type: String,
    pub authorization_types: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageOutputs {
    pub aws_region: String,
    pub bucket_name: String,
    pub buckets: Vec<StorageBucketOutputs>,
}

/// `paths` maps a Gen 2 pattern (`media/{entity_id}/*`) to access groups
/// (`guest`, `authenticated`, `groups<name>`, `entityidentity`) and their actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageBucketOutputs {
    pub name: String,
    pub bucket_name: String,
    pub aws_region: String,
    pub paths: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct EventsOutputs {
    pub url: String,
    pub aws_region: String,
    pub default_authorization_type: String,
    pub api_key: Option<String>,
}

// API keys stay out of Debug output, and so out of logs; `custom` may hold them too.
impl std::fmt::Debug for AmplifyOutputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AmplifyOutputs")
            .field("version", &self.version)
            .field("auth", &self.auth)
            .field("data", &self.data)
            .field("storage", &self.storage)
            .field("events", &self.events)
            .field("custom", &self.custom.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl std::fmt::Debug for DataOutputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataOutputs")
            .field("aws_region", &self.aws_region)
            .field("url", &self.url)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field(
                "default_authorization_type",
                &self.default_authorization_type,
            )
            .field("authorization_types", &self.authorization_types)
            .finish()
    }
}

impl std::fmt::Debug for EventsOutputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventsOutputs")
            .field("url", &self.url)
            .field("aws_region", &self.aws_region)
            .field(
                "default_authorization_type",
                &self.default_authorization_type,
            )
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl StorageOutputs {
    /// The bucket named `name` (its friendly name or its S3 name), else the default one.
    pub fn bucket(&self, name: Option<&str>) -> Option<&StorageBucketOutputs> {
        match name {
            Some(name) => self
                .buckets
                .iter()
                .find(|bucket| bucket.name == name || bucket.bucket_name == name),
            None => self
                .buckets
                .iter()
                .find(|bucket| bucket.bucket_name == self.bucket_name)
                .or_else(|| self.buckets.first()),
        }
    }
}

pub fn from_config(text: &str) -> Result<AmplifyOutputs, AmplifyError> {
    let value: JsonValue = serde_json::from_str(text)
        .map_err(|_| AmplifyError::new(PARSE_ERROR, "amplify_outputs is not valid JSON"))?;
    from_value(&value)
}

pub fn from_value(value: &JsonValue) -> Result<AmplifyOutputs, AmplifyError> {
    let root = Section::of(value, "amplify_outputs")?;
    let version = root
        .string("version")?
        .ok_or_else(|| shape("version is missing"))?;
    // Every 1.x schema only adds keys, so unknown keys are ignored rather than refused.
    if !version.starts_with('1') {
        return Err(shape(format!(
            "version `{version}` is not a supported 1.x schema"
        )));
    }
    let custom = root.0.get("custom").filter(|v| !v.is_null()).cloned();
    let events = match custom.as_ref().and_then(|custom| custom.get("events")) {
        None | Some(JsonValue::Null) => None,
        Some(value) => Some(events(&Section::of(value, "custom.events")?)?),
    };
    Ok(AmplifyOutputs {
        version,
        auth: root.section("auth")?.map(|s| auth(&s)).transpose()?,
        data: root.section("data")?.map(|s| data(&s)).transpose()?,
        storage: root.section("storage")?.map(|s| storage(&s)).transpose()?,
        events,
        custom,
    })
}

fn auth(section: &Section<'_>) -> Result<AuthOutputs, AmplifyError> {
    Ok(AuthOutputs {
        aws_region: section.required("aws_region")?,
        user_pool_id: section.required("user_pool_id")?,
        user_pool_client_id: section.required("user_pool_client_id")?,
        identity_pool_id: section
            .string("identity_pool_id")?
            .filter(|id| !id.is_empty()),
        unauthenticated_identities_enabled: section
            .boolean("unauthenticated_identities_enabled")?
            .unwrap_or(false),
        username_attributes: section.strings("username_attributes")?,
        standard_required_attributes: section.strings("standard_required_attributes")?,
        user_verification_types: section.strings("user_verification_types")?,
        mfa_configuration: section.string("mfa_configuration")?,
        mfa_methods: section.strings("mfa_methods")?,
        password_policy: section
            .section("password_policy")?
            .map(|s| password_policy(&s))
            .transpose()?,
        oauth: section.section("oauth")?.map(|s| oauth(&s)).transpose()?,
        groups: group_names(section)?,
    })
}

fn password_policy(section: &Section<'_>) -> Result<PasswordPolicy, AmplifyError> {
    let flag = |key| section.boolean(key).map(|flag| flag.unwrap_or(false));
    Ok(PasswordPolicy {
        min_length: section.present("min_length").and_then(JsonValue::as_u64),
        require_lowercase: flag("require_lowercase")?,
        require_uppercase: flag("require_uppercase")?,
        require_numbers: flag("require_numbers")?,
        require_symbols: flag("require_symbols")?,
    })
}

fn oauth(section: &Section<'_>) -> Result<OAuthOutputs, AmplifyError> {
    Ok(OAuthOutputs {
        domain: section.required("domain")?,
        identity_providers: section.strings("identity_providers")?,
        scopes: section.strings("scopes")?,
        redirect_sign_in_uri: section.strings("redirect_sign_in_uri")?,
        redirect_sign_out_uri: section.strings("redirect_sign_out_uri")?,
        response_type: section
            .string("response_type")?
            .unwrap_or_else(|| "code".to_owned()),
    })
}

fn group_names(section: &Section<'_>) -> Result<Vec<String>, AmplifyError> {
    let shaped = || {
        shape(format!(
            "{} is not an array of objects",
            section.name("groups")
        ))
    };
    match section.present("groups") {
        None => Ok(Vec::new()),
        Some(JsonValue::Array(items)) => items
            .iter()
            .map(|item| item.as_object().ok_or_else(shaped))
            .collect::<Result<Vec<_>, _>>()
            .map(|objects| {
                objects
                    .into_iter()
                    .flat_map(|object| object.keys().cloned())
                    .collect()
            }),
        Some(_) => Err(shaped()),
    }
}

fn data(section: &Section<'_>) -> Result<DataOutputs, AmplifyError> {
    Ok(DataOutputs {
        aws_region: section.required("aws_region")?,
        url: section.required("url")?,
        api_key: section.string("api_key")?,
        default_authorization_type: section.required("default_authorization_type")?,
        authorization_types: section.strings("authorization_types")?,
    })
}

fn storage(section: &Section<'_>) -> Result<StorageOutputs, AmplifyError> {
    let aws_region = section.required("aws_region")?;
    let bucket_name = section.required("bucket_name")?;
    let mut buckets = Vec::new();
    match section.0.get("buckets") {
        None | Some(JsonValue::Null) => {}
        Some(JsonValue::Array(items)) => {
            for (at, item) in items.iter().enumerate() {
                let bucket = Section::of(item, &format!("{}.buckets[{at}]", section.1))?;
                buckets.push(StorageBucketOutputs {
                    name: bucket.required("name")?,
                    bucket_name: bucket.required("bucket_name")?,
                    aws_region: bucket.required("aws_region")?,
                    paths: paths(&bucket)?,
                });
            }
        }
        Some(_) => return Err(shape(format!("{}.buckets is not an array", section.1))),
    }
    // Outputs before 1.2 list no buckets; the top-level bucket is then the only one.
    if buckets.is_empty() {
        buckets.push(StorageBucketOutputs {
            name: bucket_name.clone(),
            bucket_name: bucket_name.clone(),
            aws_region: aws_region.clone(),
            paths: BTreeMap::new(),
        });
    }
    Ok(StorageOutputs {
        aws_region,
        bucket_name,
        buckets,
    })
}

fn paths(
    bucket: &Section<'_>,
) -> Result<BTreeMap<String, BTreeMap<String, Vec<String>>>, AmplifyError> {
    let Some(rules) = bucket.section("paths")? else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    for (pattern, groups) in rules.0 {
        let groups = Section::of(groups, &format!("{}.paths[{pattern}]", bucket.1))?;
        let mut access = BTreeMap::new();
        for group in groups.0.keys() {
            access.insert(group.clone(), groups.strings(group)?);
        }
        out.insert(pattern.clone(), access);
    }
    Ok(out)
}

fn events(section: &Section<'_>) -> Result<EventsOutputs, AmplifyError> {
    Ok(EventsOutputs {
        url: section.required("url")?,
        aws_region: section.required("aws_region")?,
        default_authorization_type: section.required("default_authorization_type")?,
        api_key: section.string("api_key")?,
    })
}

struct Section<'a>(&'a Map<String, JsonValue>, String);

impl<'a> Section<'a> {
    fn of(value: &'a JsonValue, path: &str) -> Result<Self, AmplifyError> {
        value
            .as_object()
            .map(|object| Section(object, path.to_owned()))
            .ok_or_else(|| shape(format!("{path} is not an object")))
    }

    fn present(&self, key: &str) -> Option<&'a JsonValue> {
        self.0.get(key).filter(|value| !value.is_null())
    }

    fn section(&self, key: &str) -> Result<Option<Section<'a>>, AmplifyError> {
        self.present(key)
            .map(|value| Section::of(value, &self.name(key)))
            .transpose()
    }

    fn string(&self, key: &str) -> Result<Option<String>, AmplifyError> {
        match self.present(key) {
            None => Ok(None),
            Some(JsonValue::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(shape(format!("{} is not a string", self.name(key)))),
        }
    }

    fn required(&self, key: &str) -> Result<String, AmplifyError> {
        self.string(key)?
            .filter(|text| !text.is_empty())
            .ok_or_else(|| shape(format!("{} is missing", self.name(key))))
    }

    fn boolean(&self, key: &str) -> Result<Option<bool>, AmplifyError> {
        match self.present(key) {
            None => Ok(None),
            Some(JsonValue::Bool(flag)) => Ok(Some(*flag)),
            Some(_) => Err(shape(format!("{} is not a boolean", self.name(key)))),
        }
    }

    fn strings(&self, key: &str) -> Result<Vec<String>, AmplifyError> {
        match self.present(key) {
            None => Ok(Vec::new()),
            Some(JsonValue::Array(items)) => items
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| shape(format!("{} holds a non-string", self.name(key))))
                })
                .collect(),
            Some(_) => Err(shape(format!("{} is not an array", self.name(key)))),
        }
    }

    fn name(&self, key: &str) -> String {
        if self.1 == "amplify_outputs" {
            key.to_owned()
        } else {
            format!("{}.{key}", self.1)
        }
    }
}

fn shape(message: impl Into<String>) -> AmplifyError {
    AmplifyError::new(INVALID_ARGUMENT, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn oauth_password_policy_and_groups_are_read() {
        let outputs = from_value(&json!({ "version": "1.4", "auth": {
            "aws_region": "us-east-1",
            "user_pool_id": "us-east-1_A",
            "user_pool_client_id": "c",
            "password_policy": { "min_length": 8, "require_numbers": true },
            "oauth": {
                "domain": "example.auth.us-east-1.amazoncognito.com",
                "identity_providers": ["GOOGLE"],
                "scopes": ["openid"],
                "redirect_sign_in_uri": ["myapp://signin"],
                "redirect_sign_out_uri": ["myapp://signout"],
                "response_type": "code"
            },
            "groups": [{ "ADMINS": { "precedence": 0 } }, { "USERS": { "precedence": 1 } }]
        }}))
        .unwrap();
        let auth = outputs.auth.unwrap();
        let policy = auth.password_policy.unwrap();
        assert_eq!(policy.min_length, Some(8));
        assert!(policy.require_numbers && !policy.require_symbols);
        let oauth = auth.oauth.unwrap();
        assert_eq!(oauth.domain, "example.auth.us-east-1.amazoncognito.com");
        assert_eq!(oauth.identity_providers, ["GOOGLE"]);
        assert_eq!(oauth.redirect_sign_in_uri, ["myapp://signin"]);
        assert_eq!(auth.groups, ["ADMINS", "USERS"]);
    }

    const FIXTURE: &str = r#"{
        "$schema": "https://example.test/amplify-outputs.schema.json",
        "version": "1.5",
        "auth": {
            "aws_region": "us-east-1",
            "user_pool_id": "us-east-1_EXAMPLE01",
            "user_pool_client_id": "exampleclientid0000000000",
            "identity_pool_id": "us-east-1:00000000-0000-4000-8000-000000000000",
            "unauthenticated_identities_enabled": true,
            "username_attributes": ["email"],
            "standard_required_attributes": ["email"],
            "user_verification_types": ["email"],
            "mfa_configuration": "OFF",
            "password_policy": { "min_length": 8 },
            "groups": []
        },
        "data": {
            "aws_region": "us-east-1",
            "url": "https://example0000000000000000.appsync-api.us-east-1.amazonaws.com/graphql",
            "api_key": "da2-exampleexampleexample00",
            "default_authorization_type": "AMAZON_COGNITO_USER_POOLS",
            "authorization_types": ["API_KEY", "AWS_IAM"],
            "model_introspection": { "version": 1 }
        },
        "storage": {
            "aws_region": "us-east-1",
            "bucket_name": "example-bucket-0000",
            "buckets": [
                {
                    "name": "media",
                    "bucket_name": "example-bucket-0000",
                    "aws_region": "us-east-1",
                    "paths": {
                        "public/*": { "guest": ["get", "list"], "authenticated": ["get", "list", "write"] },
                        "private/{entity_id}/*": { "entityidentity": ["get", "list", "write", "delete"] }
                    }
                },
                {
                    "name": "archive",
                    "bucket_name": "example-archive-0000",
                    "aws_region": "us-west-2"
                }
            ]
        },
        "custom": {
            "events": {
                "url": "https://example0000000000000000.appsync-api.us-east-1.amazonaws.com/event",
                "aws_region": "us-east-1",
                "default_authorization_type": "API_KEY",
                "api_key": "da2-exampleexampleexample00"
            },
            "anything": 1
        },
        "unknown_future_key": { "x": 1 }
    }"#;

    #[test]
    fn a_full_1_5_document_parses() {
        let outputs = from_config(FIXTURE).unwrap();
        assert_eq!(outputs.version, "1.5");
        let auth = outputs.auth.unwrap();
        assert_eq!(auth.user_pool_id, "us-east-1_EXAMPLE01");
        assert_eq!(
            auth.identity_pool_id.as_deref(),
            Some("us-east-1:00000000-0000-4000-8000-000000000000")
        );
        assert!(auth.unauthenticated_identities_enabled);
        assert_eq!(auth.username_attributes, vec!["email"]);
        assert_eq!(auth.mfa_configuration.as_deref(), Some("OFF"));
        let data = outputs.data.unwrap();
        assert_eq!(data.default_authorization_type, "AMAZON_COGNITO_USER_POOLS");
        assert_eq!(data.authorization_types, vec!["API_KEY", "AWS_IAM"]);
        let events = outputs.events.unwrap();
        assert!(events.url.ends_with("/event"));
        assert_eq!(events.default_authorization_type, "API_KEY");
        assert_eq!(outputs.custom.unwrap()["anything"], json!(1));
    }

    #[test]
    fn storage_buckets_keep_their_gen_2_paths() {
        let storage = from_config(FIXTURE).unwrap().storage.unwrap();
        assert_eq!(storage.buckets.len(), 2);
        let media = storage.bucket(None).unwrap();
        assert_eq!(media.name, "media");
        assert_eq!(media.paths["public/*"]["guest"], vec!["get", "list"]);
        assert_eq!(
            media.paths["private/{entity_id}/*"]["entityidentity"],
            vec!["get", "list", "write", "delete"]
        );
        let archive = storage.bucket(Some("archive")).unwrap();
        assert_eq!(archive.aws_region, "us-west-2");
        assert!(archive.paths.is_empty());
        assert_eq!(
            storage.bucket(Some("example-archive-0000")).unwrap().name,
            "archive"
        );
        assert!(storage.bucket(Some("nope")).is_none());
    }

    #[test]
    fn a_storage_block_without_buckets_has_one_default_bucket() {
        let outputs = from_value(&json!({
            "version": "1",
            "storage": { "aws_region": "eu-west-1", "bucket_name": "b-0" }
        }))
        .unwrap();
        let storage = outputs.storage.unwrap();
        let bucket = storage.bucket(None).unwrap();
        assert_eq!(bucket.bucket_name, "b-0");
        assert_eq!(bucket.aws_region, "eu-west-1");
    }

    #[test]
    fn every_1_x_version_is_accepted_and_others_are_refused() {
        for version in ["1", "1.1", "1.3", "1.4", "1.5", "1.10"] {
            let outputs = from_value(&json!({ "version": version })).unwrap();
            assert_eq!(outputs.version, version);
            assert!(outputs.auth.is_none() && outputs.events.is_none());
        }
        let error = from_value(&json!({ "version": "2" })).unwrap_err();
        assert_eq!(error.code, INVALID_ARGUMENT);
        assert!(error.message.contains("`2`"));
        let missing = from_value(&json!({})).unwrap_err();
        assert_eq!(missing.message, "version is missing");
    }

    #[test]
    fn broken_input_names_the_field_and_never_its_value() {
        assert_eq!(from_config("{not json").unwrap_err().code, PARSE_ERROR);
        assert_eq!(from_config("[]").unwrap_err().code, INVALID_ARGUMENT);
        let cases = [
            (
                json!({ "version": "1", "auth": "x" }),
                "auth is not an object",
            ),
            (
                json!({ "version": "1", "auth": { "aws_region": "r", "user_pool_id": "p" } }),
                "auth.user_pool_client_id is missing",
            ),
            (
                json!({ "version": "1", "data": { "aws_region": "r", "url": 7, "default_authorization_type": "API_KEY" } }),
                "data.url is not a string",
            ),
            (
                json!({ "version": "1", "storage": { "aws_region": "r", "bucket_name": "b", "buckets": {} } }),
                "storage.buckets is not an array",
            ),
            (
                json!({ "version": "1", "storage": { "aws_region": "r", "bucket_name": "b", "buckets": [
                    { "name": "n", "bucket_name": "b", "aws_region": "r", "paths": { "p/*": { "guest": "get" } } }
                ] } }),
                "storage.buckets[0].paths[p/*].guest is not an array",
            ),
            (
                json!({ "version": "1", "custom": { "events": { "url": "u", "aws_region": "r" } } }),
                "custom.events.default_authorization_type is missing",
            ),
            (
                json!({ "version": "1", "auth": { "aws_region": "r", "user_pool_id": "p", "user_pool_client_id": "c", "unauthenticated_identities_enabled": "yes" } }),
                "auth.unauthenticated_identities_enabled is not a boolean",
            ),
        ];
        for (input, message) in cases {
            let error = from_value(&input).unwrap_err();
            assert_eq!(error.code, INVALID_ARGUMENT);
            assert_eq!(error.message, message);
        }
    }

    #[test]
    fn debug_output_hides_api_keys() {
        let text = format!("{:?}", from_config(FIXTURE).unwrap());
        assert!(!text.contains("da2-"));
        assert!(text.contains("<redacted>"));
    }

    #[test]
    fn an_empty_identity_pool_id_is_no_identity_pool() {
        let outputs = from_value(&json!({
            "version": "1",
            "auth": {
                "aws_region": "us-east-1",
                "user_pool_id": "us-east-1_EXAMPLE01",
                "user_pool_client_id": "exampleclientid0000000000",
                "identity_pool_id": "",
            },
        }))
        .unwrap();
        assert_eq!(outputs.auth.unwrap().identity_pool_id, None);
    }

    #[test]
    fn null_sections_are_absent() {
        let outputs = from_value(&json!({
            "version": "1.5", "auth": null, "data": null, "storage": null, "custom": null
        }))
        .unwrap();
        assert!(outputs.auth.is_none() && outputs.data.is_none());
        assert!(outputs.storage.is_none() && outputs.custom.is_none());
    }
}
