use crate::{
    crypto::SigningKey,
    endpoints::build_router,
    error::{Error, ProtocolError},
    interaction::InteractionService,
    models::{ApiResource, ApiScope, Client, IdentityResource, TestUser},
    stores::{
        ClientStore, CorsPolicyService, DefaultProfileService, ExtensionGrantValidator,
        InMemoryClientStore, InMemoryCorsPolicyService, InMemoryPersistedGrantStore,
        InMemoryResourceStore, InMemorySigningKeyStore, NotSupportedPasswordValidator,
        PersistedGrantStore, ProfileService, ResourceOwnerPasswordValidator, ResourceStore,
        SessionStore, SigningKeyStore, TestUserStore,
    },
    tokens::{TokenValidationResult, create_logout_token, validate_access_token},
};
use axum::{
    Router,
    http::{HeaderMap, header},
};
use std::{collections::HashMap, sync::Arc};

#[derive(Debug, Clone)]
pub struct EndpointOptions {
    pub enable_discovery: bool,
    pub enable_authorize: bool,
    pub enable_token: bool,
    pub enable_userinfo: bool,
    pub enable_introspection: bool,
    pub enable_revocation: bool,
    pub enable_device_authorization: bool,
    pub enable_end_session: bool,
    pub enable_check_session: bool,
}

impl Default for EndpointOptions {
    fn default() -> Self {
        Self {
            enable_discovery: true,
            enable_authorize: true,
            enable_token: true,
            enable_userinfo: true,
            enable_introspection: true,
            enable_revocation: true,
            enable_device_authorization: true,
            enable_end_session: true,
            enable_check_session: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct UserInteractionOptions {
    pub login_url: String,
    pub login_return_url_parameter: String,
    pub logout_url: String,
    pub logout_id_parameter: String,
    pub consent_url: String,
    pub consent_return_url_parameter: String,
    pub error_url: String,
    pub error_id_parameter: String,
    pub device_verification_url: String,
    pub device_verification_user_code_parameter: String,
}

impl Default for UserInteractionOptions {
    fn default() -> Self {
        Self {
            login_url: "/account/login".into(),
            login_return_url_parameter: "returnUrl".into(),
            logout_url: "/account/logout".into(),
            logout_id_parameter: "logoutId".into(),
            consent_url: "/consent".into(),
            consent_return_url_parameter: "returnUrl".into(),
            error_url: "/home/error".into(),
            error_id_parameter: "errorId".into(),
            device_verification_url: "/device".into(),
            device_verification_user_code_parameter: "userCode".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DeviceFlowOptions {
    pub interval_seconds: i64,
}

impl Default for DeviceFlowOptions {
    fn default() -> Self {
        Self {
            interval_seconds: 5,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub issuer_uri: Option<String>,
    pub public_origin: Option<String>,
    pub emit_static_audience_claim: bool,
    pub access_token_jwt_type: String,
    pub session_lifetime_seconds: i64,
    pub require_https_cookies: bool,
    pub auto_sign_out_on_end_session: bool,
    pub endpoints: EndpointOptions,
    pub user_interaction: UserInteractionOptions,
    pub device_flow: DeviceFlowOptions,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            issuer_uri: None,
            public_origin: None,
            emit_static_audience_claim: false,
            access_token_jwt_type: "at+jwt".into(),
            session_lifetime_seconds: 36_000,
            require_https_cookies: false,
            auto_sign_out_on_end_session: false,
            endpoints: EndpointOptions::default(),
            user_interaction: UserInteractionOptions::default(),
            device_flow: DeviceFlowOptions::default(),
        }
    }
}

pub(crate) struct ServerState {
    pub options: ServerOptions,
    pub clients: Arc<dyn ClientStore>,
    pub resources: Arc<dyn ResourceStore>,
    pub grants: Arc<dyn PersistedGrantStore>,
    pub signing_keys: Arc<dyn SigningKeyStore>,
    pub profile: Arc<dyn ProfileService>,
    pub password_validator: Arc<dyn ResourceOwnerPasswordValidator>,
    pub has_password_validator: bool,
    pub extension_grants: HashMap<String, Arc<dyn ExtensionGrantValidator>>,
    pub cors: Arc<dyn CorsPolicyService>,
    pub sessions: Arc<SessionStore>,
}

impl ServerState {
    pub fn resolve_base_url(&self, headers: &HeaderMap) -> String {
        if let Some(origin) = &self.options.public_origin {
            return origin.trim_end_matches('/').to_owned();
        }
        if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
            let scheme = headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("http");
            return format!("{scheme}://{host}");
        }
        self.options
            .issuer_uri
            .as_deref()
            .unwrap_or("http://localhost")
            .trim_end_matches('/')
            .to_owned()
    }

    pub fn resolve_issuer(&self, base_url: &str) -> String {
        self.options
            .issuer_uri
            .as_deref()
            .unwrap_or(base_url)
            .trim_end_matches('/')
            .to_owned()
    }
}

#[derive(Clone)]
pub struct IdentityServer {
    pub(crate) state: Arc<ServerState>,
}

impl IdentityServer {
    pub fn builder() -> IdentityServerBuilder {
        IdentityServerBuilder::new()
    }

    pub fn router(&self) -> Router {
        build_router(Arc::clone(&self.state))
    }

    pub fn interaction(&self) -> InteractionService {
        InteractionService {
            state: Arc::clone(&self.state),
        }
    }

    pub async fn validate_access_token(
        &self,
        token: &str,
        issuer: &str,
    ) -> Result<TokenValidationResult, ProtocolError> {
        validate_access_token(
            token,
            issuer.trim_end_matches('/'),
            self.state.signing_keys.as_ref(),
            self.state.grants.as_ref(),
            self.state.clients.as_ref(),
        )
        .await
    }

    pub async fn create_backchannel_logout_token(
        &self,
        issuer: &str,
        client_id: &str,
        subject_id: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<String, Error> {
        let client = self
            .state
            .clients
            .find_client_by_id(client_id)
            .await?
            .ok_or_else(|| Error::Config(format!("client '{client_id}' not found")))?;
        create_logout_token(
            issuer.trim_end_matches('/'),
            &client,
            subject_id,
            session_id,
            self.state.signing_keys.as_ref(),
        )
        .await
    }
}

#[derive(Default)]
pub struct IdentityServerBuilder {
    options: ServerOptions,
    clients: Vec<Client>,
    identity_resources: Vec<IdentityResource>,
    api_scopes: Vec<ApiScope>,
    api_resources: Vec<ApiResource>,
    test_users: Vec<TestUser>,
    signing_keys: Vec<SigningKey>,
    developer_signing_key: bool,
    client_store: Option<Arc<dyn ClientStore>>,
    resource_store: Option<Arc<dyn ResourceStore>>,
    grant_store: Option<Arc<dyn PersistedGrantStore>>,
    signing_key_store: Option<Arc<dyn SigningKeyStore>>,
    profile_service: Option<Arc<dyn ProfileService>>,
    password_validator: Option<Arc<dyn ResourceOwnerPasswordValidator>>,
    extension_grants: HashMap<String, Arc<dyn ExtensionGrantValidator>>,
    cors_service: Option<Arc<dyn CorsPolicyService>>,
    extra_cors_origins: Vec<String>,
    allow_all_cors: bool,
}

impl IdentityServerBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure_options(mut self, f: impl FnOnce(&mut ServerOptions)) -> Self {
        f(&mut self.options);
        self
    }

    pub fn with_issuer_uri(mut self, issuer: impl Into<String>) -> Self {
        self.options.issuer_uri = Some(issuer.into());
        self
    }

    pub fn with_developer_signing_key(mut self) -> Self {
        self.developer_signing_key = true;
        self
    }

    pub fn with_signing_key(mut self, key: SigningKey) -> Self {
        self.signing_keys.push(key);
        self
    }

    pub fn with_clients(mut self, clients: impl IntoIterator<Item = Client>) -> Self {
        self.clients.extend(clients);
        self
    }

    pub fn with_identity_resources(
        mut self,
        resources: impl IntoIterator<Item = IdentityResource>,
    ) -> Self {
        self.identity_resources.extend(resources);
        self
    }

    pub fn with_api_scopes(mut self, scopes: impl IntoIterator<Item = ApiScope>) -> Self {
        self.api_scopes.extend(scopes);
        self
    }

    pub fn with_api_resources(
        mut self,
        resources: impl IntoIterator<Item = ApiResource>,
    ) -> Self {
        self.api_resources.extend(resources);
        self
    }

    pub fn with_test_users(mut self, users: impl IntoIterator<Item = TestUser>) -> Self {
        self.test_users.extend(users);
        self
    }

    pub fn with_client_store(mut self, store: Arc<dyn ClientStore>) -> Self {
        self.client_store = Some(store);
        self
    }

    pub fn with_resource_store(mut self, store: Arc<dyn ResourceStore>) -> Self {
        self.resource_store = Some(store);
        self
    }

    pub fn with_persisted_grant_store(mut self, store: Arc<dyn PersistedGrantStore>) -> Self {
        self.grant_store = Some(store);
        self
    }

    pub fn with_signing_key_store(mut self, store: Arc<dyn SigningKeyStore>) -> Self {
        self.signing_key_store = Some(store);
        self
    }

    pub fn with_profile_service(mut self, service: Arc<dyn ProfileService>) -> Self {
        self.profile_service = Some(service);
        self
    }

    pub fn with_password_validator(
        mut self,
        validator: Arc<dyn ResourceOwnerPasswordValidator>,
    ) -> Self {
        self.password_validator = Some(validator);
        self
    }

    pub fn with_extension_grant(mut self, validator: Arc<dyn ExtensionGrantValidator>) -> Self {
        self.extension_grants
            .insert(validator.grant_type().to_owned(), validator);
        self
    }

    pub fn with_cors_origins(
        mut self,
        origins: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.extra_cors_origins
            .extend(origins.into_iter().map(Into::into));
        self
    }

    pub fn allow_all_cors_origins(mut self) -> Self {
        self.allow_all_cors = true;
        self
    }

    pub fn with_cors_service(mut self, cors: Arc<dyn CorsPolicyService>) -> Self {
        self.cors_service = Some(cors);
        self
    }

    pub fn build(self) -> Result<IdentityServer, Error> {
        let clients: Arc<dyn ClientStore> = match self.client_store {
            Some(s) => s,
            None => Arc::new(InMemoryClientStore::new(self.clients.clone())?),
        };

        let resources: Arc<dyn ResourceStore> = match self.resource_store {
            Some(s) => s,
            None => Arc::new(InMemoryResourceStore::new(
                self.identity_resources,
                self.api_scopes,
                self.api_resources,
            )),
        };

        let grants: Arc<dyn PersistedGrantStore> = self
            .grant_store
            .unwrap_or_else(|| Arc::new(InMemoryPersistedGrantStore::new()));

        let signing_keys: Arc<dyn SigningKeyStore> = match self.signing_key_store {
            Some(s) => s,
            None => {
                let mut keys = self.signing_keys;
                if keys.is_empty() && self.developer_signing_key {
                    keys.push(SigningKey::generate_rsa(2048)?);
                }
                if keys.is_empty() {
                    return Err(Error::Config(
                        "at least one signing key is required (call with_developer_signing_key or with_signing_key)".into(),
                    ));
                }
                Arc::new(InMemorySigningKeyStore::new(keys))
            }
        };

        let has_test_users = !self.test_users.is_empty();
        let test_user_store = if has_test_users {
            Some(Arc::new(TestUserStore::new(self.test_users)))
        } else {
            None
        };

        let profile: Arc<dyn ProfileService> = match (self.profile_service, &test_user_store) {
            (Some(p), _) => p,
            (None, Some(u)) => u.clone(),
            (None, None) => Arc::new(DefaultProfileService),
        };

        let (password_validator, has_password_validator): (
            Arc<dyn ResourceOwnerPasswordValidator>,
            bool,
        ) = match (self.password_validator, &test_user_store) {
            (Some(v), _) => (v, true),
            (None, Some(u)) => (u.clone(), true),
            (None, None) => (Arc::new(NotSupportedPasswordValidator), false),
        };

        let cors: Arc<dyn CorsPolicyService> = match self.cors_service {
            Some(c) => c,
            None => Arc::new(InMemoryCorsPolicyService::new(
                self.clients,
                self.extra_cors_origins,
                self.allow_all_cors,
            )),
        };

        Ok(IdentityServer {
            state: Arc::new(ServerState {
                options: self.options,
                clients,
                resources,
                grants,
                signing_keys,
                profile,
                password_validator,
                has_password_validator,
                extension_grants: self.extension_grants,
                cors,
                sessions: Arc::new(SessionStore::new()),
            }),
        })
    }
}
