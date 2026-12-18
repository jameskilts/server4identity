use crate::{
    crypto::{Jwk, SigningAlgorithm, constant_time_eq, sha256_base64, sha512_base64},
    error::Error,
    util::{is_safe_redirect_uri, now_unix},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GrantType {
    AuthorizationCode,
    Implicit,
    Hybrid,
    ClientCredentials,
    ResourceOwnerPassword,
    DeviceCode,
    Ciba,
    Custom(String),
}

impl GrantType {
    pub fn as_str(&self) -> &str {
        match self {
            Self::AuthorizationCode => "authorization_code",
            Self::Implicit => "implicit",
            Self::Hybrid => "hybrid",
            Self::ClientCredentials => "client_credentials",
            Self::ResourceOwnerPassword => "password",
            Self::DeviceCode => "urn:ietf:params:oauth:grant-type:device_code",
            Self::Ciba => "urn:openid:params:grant-type:ciba",
            Self::Custom(s) => s.as_str(),
        }
    }

    pub fn from_wire(s: &str) -> Self {
        match s {
            "authorization_code" => Self::AuthorizationCode,
            "implicit" => Self::Implicit,
            "hybrid" => Self::Hybrid,
            "client_credentials" => Self::ClientCredentials,
            "password" => Self::ResourceOwnerPassword,
            "urn:ietf:params:oauth:grant-type:device_code" => Self::DeviceCode,
            "urn:openid:params:grant-type:ciba" => Self::Ciba,
            other => Self::Custom(other.to_owned()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AccessTokenType {
    #[default]
    Jwt,
    Reference,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TokenUsage {
    ReUse,
    #[default]
    OneTimeOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TokenExpiration {
    #[default]
    Absolute,
    Sliding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DPoPValidationMode {
    #[default]
    Iat,
    Nonce,
    IatAndNonce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ResponseMode {
    #[default]
    Query,
    Fragment,
    FormPost,
    Jwt,
    QueryJwt,
    FragmentJwt,
    FormPostJwt,
}

impl ResponseMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Fragment => "fragment",
            Self::FormPost => "form_post",
            Self::Jwt => "jwt",
            Self::QueryJwt => "query.jwt",
            Self::FragmentJwt => "fragment.jwt",
            Self::FormPostJwt => "form_post.jwt",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "query" => Some(Self::Query),
            "fragment" => Some(Self::Fragment),
            "form_post" => Some(Self::FormPost),
            "jwt" => Some(Self::Jwt),
            "query.jwt" => Some(Self::QueryJwt),
            "fragment.jwt" => Some(Self::FragmentJwt),
            "form_post.jwt" => Some(Self::FormPostJwt),
            _ => None,
        }
    }

    pub fn is_jarm(&self) -> bool {
        matches!(
            self,
            Self::Jwt | Self::QueryJwt | Self::FragmentJwt | Self::FormPostJwt
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SecretKind {
    Sha256(String),
    Sha512(String),
    PlainText(String),
    Jwk(Jwk),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secret {
    pub kind: SecretKind,
    pub description: Option<String>,
    pub expires_at: Option<i64>,
}

impl Secret {
    pub fn sha256(plaintext: &str) -> Self {
        Self {
            kind: SecretKind::Sha256(sha256_base64(plaintext)),
            description: None,
            expires_at: None,
        }
    }

    pub fn sha512(plaintext: &str) -> Self {
        Self {
            kind: SecretKind::Sha512(sha512_base64(plaintext)),
            description: None,
            expires_at: None,
        }
    }

    pub fn plain(plaintext: impl Into<String>) -> Self {
        Self {
            kind: SecretKind::PlainText(plaintext.into()),
            description: None,
            expires_at: None,
        }
    }

    pub fn jwk(jwk: Jwk) -> Self {
        Self {
            kind: SecretKind::Jwk(jwk),
            description: None,
            expires_at: None,
        }
    }

    pub fn expires_at(mut self, unix_seconds: i64) -> Self {
        self.expires_at = Some(unix_seconds);
        self
    }

    pub fn is_expired(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|exp| exp <= now)
    }

    pub fn verify_shared_secret(&self, candidate: &str, now: i64) -> bool {
        if self.is_expired(now) {
            return false;
        }
        match &self.kind {
            SecretKind::Sha256(expected) => {
                constant_time_eq(sha256_base64(candidate).as_bytes(), expected.as_bytes())
            }
            SecretKind::Sha512(expected) => {
                constant_time_eq(sha512_base64(candidate).as_bytes(), expected.as_bytes())
            }
            SecretKind::PlainText(expected) => {
                constant_time_eq(candidate.as_bytes(), expected.as_bytes())
            }
            SecretKind::Jwk(_) => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Client {
    pub enabled: bool,
    pub client_id: String,
    pub client_name: Option<String>,
    pub client_uri: Option<String>,
    pub logo_uri: Option<String>,
    pub require_client_secret: bool,
    pub client_secrets: Vec<Secret>,
    pub allowed_grant_types: Vec<GrantType>,
    pub require_pkce: bool,
    pub allow_plain_text_pkce: bool,
    pub require_pushed_authorization_requests: bool,
    pub require_request_object: bool,
    pub require_dpop: bool,
    pub dpop_validation_mode: DPoPValidationMode,
    pub allow_access_tokens_via_browser: bool,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub front_channel_logout_uri: Option<String>,
    pub front_channel_logout_session_required: bool,
    pub back_channel_logout_uri: Option<String>,
    pub back_channel_logout_session_required: bool,
    pub require_consent: bool,
    pub allow_remember_consent: bool,
    pub allow_offline_access: bool,
    pub allowed_scopes: Vec<String>,
    pub always_include_user_claims_in_id_token: bool,
    pub identity_token_lifetime: i64,
    pub allowed_signing_algorithms: Vec<SigningAlgorithm>,
    pub access_token_lifetime: i64,
    pub authorization_code_lifetime: i64,
    pub absolute_refresh_token_lifetime: i64,
    pub sliding_refresh_token_lifetime: i64,
    pub consent_lifetime: Option<i64>,
    pub refresh_token_usage: TokenUsage,
    pub refresh_token_expiration: TokenExpiration,
    pub update_access_token_claims_on_refresh: bool,
    pub access_token_type: AccessTokenType,
    pub include_jwt_id: bool,
    pub claims: Vec<(String, serde_json::Value)>,
    pub always_send_client_claims: bool,
    pub client_claims_prefix: Option<String>,
    pub pairwise_subject_salt: Option<String>,
    pub user_sso_lifetime: Option<i64>,
    pub device_code_lifetime: i64,
    pub ciba_lifetime: i64,
    pub allowed_cors_origins: Vec<String>,
    pub properties: BTreeMap<String, String>,
}

impl Default for Client {
    fn default() -> Self {
        Self {
            enabled: true,
            client_id: String::new(),
            client_name: None,
            client_uri: None,
            logo_uri: None,
            require_client_secret: true,
            client_secrets: Vec::new(),
            allowed_grant_types: Vec::new(),
            require_pkce: true,
            allow_plain_text_pkce: false,
            require_pushed_authorization_requests: false,
            require_request_object: false,
            require_dpop: false,
            dpop_validation_mode: DPoPValidationMode::Iat,
            allow_access_tokens_via_browser: false,
            redirect_uris: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            front_channel_logout_uri: None,
            front_channel_logout_session_required: true,
            back_channel_logout_uri: None,
            back_channel_logout_session_required: true,
            require_consent: false,
            allow_remember_consent: true,
            allow_offline_access: false,
            allowed_scopes: Vec::new(),
            always_include_user_claims_in_id_token: false,
            identity_token_lifetime: 300,
            allowed_signing_algorithms: Vec::new(),
            access_token_lifetime: 3600,
            authorization_code_lifetime: 300,
            absolute_refresh_token_lifetime: 2_592_000,
            sliding_refresh_token_lifetime: 1_296_000,
            consent_lifetime: None,
            refresh_token_usage: TokenUsage::OneTimeOnly,
            refresh_token_expiration: TokenExpiration::Absolute,
            update_access_token_claims_on_refresh: false,
            access_token_type: AccessTokenType::Jwt,
            include_jwt_id: true,
            claims: Vec::new(),
            always_send_client_claims: false,
            client_claims_prefix: Some("client_".into()),
            pairwise_subject_salt: None,
            user_sso_lifetime: None,
            device_code_lifetime: 300,
            ciba_lifetime: 300,
            allowed_cors_origins: Vec::new(),
            properties: BTreeMap::new(),
        }
    }
}

impl Client {
    pub fn confidential(client_id: impl Into<String>, secret: &str) -> Self {
        Self {
            client_id: client_id.into(),
            require_client_secret: true,
            client_secrets: vec![Secret::sha256(secret)],
            ..Default::default()
        }
    }

    pub fn public(client_id: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            require_client_secret: false,
            ..Default::default()
        }
    }

    /// FAPI 2.0 Security Profile preset (PAR + PKCE S256 + DPoP + `private_key_jwt`).
    pub fn fapi2(client_id: impl Into<String>, public_jwk: Jwk) -> Self {
        Self {
            client_id: client_id.into(),
            require_client_secret: true,
            client_secrets: vec![Secret::jwk(public_jwk)],
            allowed_grant_types: vec![GrantType::AuthorizationCode],
            require_pkce: true,
            allow_plain_text_pkce: false,
            require_pushed_authorization_requests: true,
            require_dpop: true,
            dpop_validation_mode: DPoPValidationMode::IatAndNonce,
            allow_access_tokens_via_browser: false,
            ..Default::default()
        }
    }

    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.client_name = Some(name.into());
        self
    }

    pub fn secret(mut self, secret: Secret) -> Self {
        self.client_secrets.push(secret);
        self
    }

    pub fn grant_types(mut self, types: impl IntoIterator<Item = GrantType>) -> Self {
        self.allowed_grant_types = types.into_iter().collect();
        self
    }

    pub fn redirect_uris(
        mut self,
        uris: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.redirect_uris = uris.into_iter().map(Into::into).collect();
        self
    }

    pub fn post_logout_redirect_uris(
        mut self,
        uris: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.post_logout_redirect_uris = uris.into_iter().map(Into::into).collect();
        self
    }

    pub fn scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.allowed_scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    pub fn require_consent(mut self, require: bool) -> Self {
        self.require_consent = require;
        self
    }

    pub fn require_pkce(mut self, require: bool) -> Self {
        self.require_pkce = require;
        self
    }

    pub fn require_par(mut self, require: bool) -> Self {
        self.require_pushed_authorization_requests = require;
        self
    }

    pub fn require_dpop(mut self, require: bool) -> Self {
        self.require_dpop = require;
        self
    }

    pub fn dpop_validation_mode(mut self, mode: DPoPValidationMode) -> Self {
        self.dpop_validation_mode = mode;
        self
    }

    pub fn require_request_object(mut self, require: bool) -> Self {
        self.require_request_object = require;
        self
    }

    pub fn allow_offline_access(mut self, allow: bool) -> Self {
        self.allow_offline_access = allow;
        self
    }

    pub fn allow_access_tokens_via_browser(mut self, allow: bool) -> Self {
        self.allow_access_tokens_via_browser = allow;
        self
    }

    pub fn access_token_type(mut self, kind: AccessTokenType) -> Self {
        self.access_token_type = kind;
        self
    }

    pub fn access_token_lifetime(mut self, seconds: i64) -> Self {
        self.access_token_lifetime = seconds;
        self
    }

    pub fn cors_origins(
        mut self,
        origins: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_cors_origins = origins.into_iter().map(Into::into).collect();
        self
    }

    pub fn claim(
        mut self,
        claim_type: impl Into<String>,
        value: impl Into<serde_json::Value>,
    ) -> Self {
        self.claims.push((claim_type.into(), value.into()));
        self
    }

    pub fn allowed_signing_algorithms(
        mut self,
        algs: impl IntoIterator<Item = SigningAlgorithm>,
    ) -> Self {
        self.allowed_signing_algorithms = algs.into_iter().collect();
        self
    }

    pub fn validate_grant_types(grant_types: &[GrantType]) -> Result<(), Error> {
        if grant_types.is_empty() {
            return Err(Error::InvalidGrantTypes(
                "grant types list cannot be empty".into(),
            ));
        }

        let mut seen = HashSet::new();
        for gt in grant_types {
            let s = gt.as_str();
            if s.contains(' ') {
                return Err(Error::InvalidGrantTypes(format!(
                    "grant type '{s}' cannot contain spaces"
                )));
            }
            if !seen.insert(s) {
                return Err(Error::InvalidGrantTypes(format!(
                    "grant types list contains duplicate '{s}'"
                )));
            }
        }

        let has = |target: GrantType| grant_types.contains(&target);
        if has(GrantType::Implicit) && has(GrantType::AuthorizationCode) {
            return Err(Error::InvalidGrantTypes(
                "grant types list cannot contain both implicit and authorization_code".into(),
            ));
        }
        if has(GrantType::Implicit) && has(GrantType::Hybrid) {
            return Err(Error::InvalidGrantTypes(
                "grant types list cannot contain both implicit and hybrid".into(),
            ));
        }
        if has(GrantType::AuthorizationCode) && has(GrantType::Hybrid) {
            return Err(Error::InvalidGrantTypes(
                "grant types list cannot contain both authorization_code and hybrid".into(),
            ));
        }

        Ok(())
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.client_id.trim().is_empty() {
            return Err(Error::Config("client_id cannot be empty".into()));
        }
        if !self.allowed_grant_types.is_empty() {
            Self::validate_grant_types(&self.allowed_grant_types)?;
        }
        for uri in self
            .redirect_uris
            .iter()
            .chain(self.post_logout_redirect_uris.iter())
            .chain(self.front_channel_logout_uri.iter())
            .chain(self.back_channel_logout_uri.iter())
        {
            if !is_safe_redirect_uri(uri) {
                return Err(Error::Config(format!(
                    "unsafe or invalid URI '{uri}' on client '{}'",
                    self.client_id
                )));
            }
        }
        Ok(())
    }

    /// Evaluates FAPI 2.0 Security Profile compliance for this client configuration.
    pub fn validate_fapi2(&self) -> Result<(), Error> {
        if !self.require_pushed_authorization_requests {
            return Err(Error::Config(format!(
                "FAPI 2.0 client '{}' must set require_pushed_authorization_requests = true",
                self.client_id
            )));
        }
        if !self.require_pkce || self.allow_plain_text_pkce {
            return Err(Error::Config(format!(
                "FAPI 2.0 client '{}' must enforce S256 PKCE",
                self.client_id
            )));
        }
        if !self.require_dpop {
            return Err(Error::Config(format!(
                "FAPI 2.0 client '{}' must enforce DPoP sender-constrained tokens",
                self.client_id
            )));
        }
        if self.allow_access_tokens_via_browser
            || self.allowed_grant_types.contains(&GrantType::Implicit)
            || self.allowed_grant_types.contains(&GrantType::ResourceOwnerPassword)
        {
            return Err(Error::Config(format!(
                "FAPI 2.0 client '{}' cannot use implicit, password, or browser access tokens",
                self.client_id
            )));
        }
        if !self
            .client_secrets
            .iter()
            .any(|s| matches!(s.kind, SecretKind::Jwk(_)))
        {
            return Err(Error::Config(format!(
                "FAPI 2.0 client '{}' requires asymmetric JWK authentication (private_key_jwt)",
                self.client_id
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityResource {
    pub enabled: bool,
    pub name: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub required: bool,
    pub emphasize: bool,
    pub show_in_discovery_document: bool,
    pub user_claims: Vec<String>,
}

impl IdentityResource {
    pub fn new(
        name: impl Into<String>,
        claims: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let name = name.into();
        Self {
            enabled: true,
            display_name: Some(name.clone()),
            name,
            description: None,
            required: false,
            emphasize: false,
            show_in_discovery_document: true,
            user_claims: claims.into_iter().map(Into::into).collect(),
        }
    }

    pub fn openid() -> Self {
        let mut r = Self::new("openid", ["sub"]);
        r.display_name = Some("Your user identifier".into());
        r.required = true;
        r
    }

    pub fn profile() -> Self {
        let mut r = Self::new(
            "profile",
            [
                "name",
                "family_name",
                "given_name",
                "middle_name",
                "nickname",
                "preferred_username",
                "profile",
                "picture",
                "website",
                "gender",
                "birthdate",
                "zoneinfo",
                "locale",
                "updated_at",
            ],
        );
        r.display_name = Some("User profile".into());
        r.emphasize = true;
        r
    }

    pub fn email() -> Self {
        let mut r = Self::new("email", ["email", "email_verified"]);
        r.display_name = Some("Your email address".into());
        r.emphasize = true;
        r
    }

    pub fn address() -> Self {
        let mut r = Self::new("address", ["address"]);
        r.display_name = Some("Your postal address".into());
        r.emphasize = true;
        r
    }

    pub fn phone() -> Self {
        let mut r = Self::new("phone", ["phone_number", "phone_number_verified"]);
        r.display_name = Some("Your phone number".into());
        r.emphasize = true;
        r
    }

    pub fn standard_all() -> Vec<Self> {
        vec![
            Self::openid(),
            Self::profile(),
            Self::email(),
            Self::address(),
            Self::phone(),
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiScope {
    pub enabled: bool,
    pub name: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub required: bool,
    pub emphasize: bool,
    pub show_in_discovery_document: bool,
    pub user_claims: Vec<String>,
}

impl ApiScope {
    pub fn new(name: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            enabled: true,
            display_name: Some(name.clone()),
            name,
            description: None,
            required: false,
            emphasize: false,
            show_in_discovery_document: true,
            user_claims: Vec::new(),
        }
    }

    pub fn display_name(mut self, display_name: impl Into<String>) -> Self {
        self.display_name = Some(display_name.into());
        self
    }

    pub fn user_claims(
        mut self,
        claims: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.user_claims = claims.into_iter().map(Into::into).collect();
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiResource {
    pub enabled: bool,
    pub name: String,
    pub resource_uri: Option<String>,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub show_in_discovery_document: bool,
    pub api_secrets: Vec<Secret>,
    pub scopes: Vec<String>,
    pub user_claims: Vec<String>,
    pub allowed_access_token_signing_algorithms: Vec<SigningAlgorithm>,
}

impl ApiResource {
    pub fn new(
        name: impl Into<String>,
        scopes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let name = name.into();
        Self {
            enabled: true,
            display_name: Some(name.clone()),
            resource_uri: None,
            name,
            description: None,
            show_in_discovery_document: true,
            api_secrets: Vec::new(),
            scopes: scopes.into_iter().map(Into::into).collect(),
            user_claims: Vec::new(),
            allowed_access_token_signing_algorithms: Vec::new(),
        }
    }

    pub fn resource_uri(mut self, uri: impl Into<String>) -> Self {
        self.resource_uri = Some(uri.into());
        self
    }

    pub fn secret(mut self, secret: Secret) -> Self {
        self.api_secrets.push(secret);
        self
    }

    pub fn user_claims(
        mut self,
        claims: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.user_claims = claims.into_iter().map(Into::into).collect();
        self
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Resources {
    pub identity_resources: Vec<IdentityResource>,
    pub api_resources: Vec<ApiResource>,
    pub api_scopes: Vec<ApiScope>,
    pub offline_access: bool,
}

impl Resources {
    pub fn scope_names(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for id in &self.identity_resources {
            set.insert(id.name.clone());
        }
        for scope in &self.api_scopes {
            set.insert(scope.name.clone());
        }
        if self.offline_access {
            set.insert("offline_access".into());
        }
        set.into_iter().collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subject {
    pub subject_id: String,
    pub auth_time: i64,
    pub idp: String,
    pub amr: Vec<String>,
    pub claims: BTreeMap<String, serde_json::Value>,
}

impl Subject {
    pub fn new(subject_id: impl Into<String>) -> Self {
        Self {
            subject_id: subject_id.into(),
            auth_time: now_unix(),
            idp: "local".into(),
            amr: vec!["pwd".into()],
            claims: BTreeMap::new(),
        }
    }

    pub fn claim(
        mut self,
        key: impl Into<String>,
        value: impl Into<serde_json::Value>,
    ) -> Self {
        self.claims.insert(key.into(), value.into());
        self
    }

    pub fn idp(mut self, idp: impl Into<String>) -> Self {
        self.idp = idp.into();
        self
    }

    pub fn amr(mut self, amr: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.amr = amr.into_iter().map(Into::into).collect();
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestUser {
    pub subject_id: String,
    pub username: String,
    pub password: String,
    pub is_active: bool,
    pub claims: BTreeMap<String, serde_json::Value>,
}

impl TestUser {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        let username = username.into();
        Self {
            subject_id: username.clone(),
            username,
            password: password.into(),
            is_active: true,
            claims: BTreeMap::new(),
        }
    }

    pub fn subject_id(mut self, subject_id: impl Into<String>) -> Self {
        self.subject_id = subject_id.into();
        self
    }

    pub fn claim(
        mut self,
        key: impl Into<String>,
        value: impl Into<serde_json::Value>,
    ) -> Self {
        self.claims.insert(key.into(), value.into());
        self
    }

    pub fn active(mut self, active: bool) -> Self {
        self.is_active = active;
        self
    }

    pub fn to_subject(&self) -> Subject {
        let mut claims = self.claims.clone();
        claims
            .entry("preferred_username".into())
            .or_insert_with(|| serde_json::Value::String(self.username.clone()));
        Subject {
            subject_id: self.subject_id.clone(),
            auth_time: now_unix(),
            idp: "local".into(),
            amr: vec!["pwd".into()],
            claims,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedGrant {
    pub key: String,
    pub grant_type: String,
    pub subject_id: Option<String>,
    pub session_id: Option<String>,
    pub client_id: String,
    pub description: Option<String>,
    pub creation_time: i64,
    pub expiration: Option<i64>,
    pub consumed_time: Option<i64>,
    pub data: String,
}

#[derive(Debug, Clone, Default)]
pub struct GrantFilter {
    pub subject_id: Option<String>,
    pub session_id: Option<String>,
    pub client_id: Option<String>,
    pub grant_type: Option<String>,
}

pub mod grant_types_store {
    pub const AUTHORIZATION_CODE: &str = "authorization_code";
    pub const REFRESH_TOKEN: &str = "refresh_token";
    pub const REFERENCE_TOKEN: &str = "reference_token";
    pub const USER_CONSENT: &str = "user_consent";
    pub const DEVICE_CODE: &str = "device_code";
    pub const PENDING_AUTHORIZE: &str = "pending_authorize";
    pub const PAR_REQUEST: &str = "par_request";
    pub const CIBA_REQUEST: &str = "ciba_request";
    pub const ERROR_MESSAGE: &str = "error_message";
    pub const LOGOUT_MESSAGE: &str = "logout_message";
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationCodeData {
    pub creation_time: i64,
    pub lifetime: i64,
    pub client_id: String,
    pub subject: Subject,
    pub session_id: Option<String>,
    pub requested_scopes: Vec<String>,
    pub redirect_uri: String,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub dpop_jkt: Option<String>,
    pub resources: Vec<String>,
    pub is_openid: bool,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshTokenData {
    pub creation_time: i64,
    pub lifetime: i64,
    pub absolute_expiration: i64,
    pub client_id: String,
    pub subject: Subject,
    pub session_id: Option<String>,
    pub scopes: Vec<String>,
    pub resources: Vec<String>,
    pub dpop_jkt: Option<String>,
    pub access_token_claims: BTreeMap<String, serde_json::Value>,
    pub version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReferenceTokenData {
    pub creation_time: i64,
    pub lifetime: i64,
    pub issuer: String,
    pub client_id: String,
    pub audiences: Vec<String>,
    pub scopes: Vec<String>,
    pub dpop_jkt: Option<String>,
    pub subject: Option<Subject>,
    pub session_id: Option<String>,
    pub claims: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserConsentData {
    pub subject_id: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub creation_time: i64,
    pub expiration: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceCodeData {
    pub creation_time: i64,
    pub lifetime: i64,
    pub device_code: String,
    pub user_code: String,
    pub client_id: String,
    pub requested_scopes: Vec<String>,
    pub authorized_scopes: Vec<String>,
    pub subject: Option<Subject>,
    pub is_authorized: bool,
    pub is_denied: bool,
    pub last_polled_at: Option<i64>,
    pub interval: i64,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushedAuthorizationData {
    pub client_id: String,
    pub params: HashMap<String, String>,
    pub resources: Vec<String>,
    pub dpop_jkt: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackchannelAuthRequestData {
    pub auth_req_id: String,
    pub client_id: String,
    pub requested_scopes: Vec<String>,
    pub authorized_scopes: Vec<String>,
    pub resources: Vec<String>,
    pub binding_message: Option<String>,
    pub login_hint: Option<String>,
    pub subject: Option<Subject>,
    pub is_completed: bool,
    pub is_denied: bool,
    pub creation_time: i64,
    pub expires_at: i64,
    pub interval: i64,
    pub last_polled_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingAuthorizeRequest {
    pub id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub response_type: String,
    pub response_mode: ResponseMode,
    pub scopes: Vec<String>,
    pub resources: Vec<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub dpop_jkt: Option<String>,
    pub prompt: Vec<String>,
    pub max_age: Option<i64>,
    pub ui_locales: Option<String>,
    pub display: Option<String>,
    pub acr_values: Vec<String>,
    pub login_hint: Option<String>,
    pub consent_granted: Option<Vec<String>>,
    pub consent_denied: bool,
    #[serde(default)]
    pub prior_session_id: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorMessage {
    pub error: String,
    pub error_description: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub response_mode: Option<ResponseMode>,
    pub ui_locales: Option<String>,
    pub display_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogoutMessage {
    pub client_id: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
    pub subject_id: Option<String>,
    pub session_id: Option<String>,
    pub client_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSession {
    pub session_id: String,
    pub subject: Subject,
    pub client_ids: HashSet<String>,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Default)]
pub struct SessionFilter {
    pub subject_id: Option<String>,
    pub session_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DPoPProofInfo {
    pub jkt: String,
    pub jti: String,
    pub htm: String,
    pub htu: String,
    pub nonce: Option<String>,
}

// -----------------------------------------------------------------------------
// SCIM 2.0 & SAML 2.0 Models
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimEmail {
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimName {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatted: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimUser {
    pub schemas: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub user_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<ScimName>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<ScimEmail>,
    #[serde(default = "default_true")]
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScimPatchOperation {
    pub op: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub value: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimPatchRequest {
    pub schemas: Vec<String>,
    #[serde(rename = "Operations")]
    pub operations: Vec<ScimPatchOperation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlServiceProvider {
    pub entity_id: String,
    pub assertion_consumer_service_url: String,
    pub name_id_format: String,
    pub assertion_lifetime_seconds: i64,
}

impl SamlServiceProvider {
    pub fn new(entity_id: impl Into<String>, acs_url: impl Into<String>) -> Self {
        Self {
            entity_id: entity_id.into(),
            assertion_consumer_service_url: acs_url.into(),
            name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified".into(),
            assertion_lifetime_seconds: 300,
        }
    }
}
