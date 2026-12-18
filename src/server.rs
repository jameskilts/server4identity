use crate::{
    crypto::{SigningAlgorithm, SigningKey},
    endpoints::dispatch,
    error::{Error, ProtocolError},
    http::{BuiltInServer, HttpApp, HttpHeaders, HttpRequest, HttpResponse},
    interaction::{
        DEFAULT_SESSION_COOKIE_NAME, DEFAULT_SESSION_STATE_COOKIE_NAME, InteractionService,
        SessionManagementService,
    },
    models::{ApiResource, ApiScope, Client, IdentityResource, SamlServiceProvider, TestUser},
    stores::{
        AutomaticKeyManager, ClientStore, CorsPolicyService, DefaultProfileService,
        DpopReplayCache, ExtensionGrantValidator, InMemoryClientStore, InMemoryCorsPolicyService,
        InMemoryPersistedGrantStore, InMemoryResourceStore, InMemorySessionStore,
        InMemorySigningKeyStore, InMemoryUserStore, NotSupportedPasswordValidator,
        PersistedGrantStore, ProfileService, ResourceOwnerPasswordValidator, ResourceStore,
        ServerSideSessionStore, SigningKeyStore, UserStore,
    },
    tokens::{TokenValidationResult, create_logout_token, validate_access_token_with_typ},
    util::{BoxFuture, block_on, is_valid_host_header},
};
use std::{collections::HashMap, io, sync::Arc};

#[derive(Debug, Clone)]
pub struct EndpointOptions {
    pub enable_discovery: bool,
    pub enable_authorize: bool,
    pub enable_par: bool,
    pub enable_token: bool,
    pub enable_userinfo: bool,
    pub enable_introspection: bool,
    pub enable_revocation: bool,
    pub enable_device_authorization: bool,
    pub enable_ciba: bool,
    pub enable_end_session: bool,
    pub enable_check_session: bool,
    pub enable_scim: bool,
    pub enable_saml: bool,
}

impl Default for EndpointOptions {
    fn default() -> Self {
        Self {
            enable_discovery: true,
            enable_authorize: true,
            enable_par: true,
            enable_token: true,
            enable_userinfo: true,
            enable_introspection: true,
            enable_revocation: true,
            enable_device_authorization: true,
            enable_ciba: true,
            enable_end_session: true,
            enable_check_session: true,
            enable_scim: true,
            enable_saml: true,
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
    pub emit_issuer_identification_response_parameter: bool,
    pub require_pushed_authorization_requests: bool,
    pub strict_jar_validation: bool,
    pub access_token_jwt_type: String,
    pub session_lifetime_seconds: i64,
    pub session_cookie_name: String,
    pub session_state_cookie_name: String,
    pub require_https_cookies: bool,
    pub trust_forwarded_headers: bool,
    pub auto_sign_out_on_end_session: bool,
    pub par_request_lifetime_seconds: i64,
    pub dpop_clock_skew_seconds: i64,
    pub ciba_interval_seconds: i64,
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
            emit_issuer_identification_response_parameter: true,
            require_pushed_authorization_requests: false,
            strict_jar_validation: false,
            access_token_jwt_type: "at+jwt".into(),
            session_lifetime_seconds: 36_000,
            session_cookie_name: DEFAULT_SESSION_COOKIE_NAME.into(),
            session_state_cookie_name: DEFAULT_SESSION_STATE_COOKIE_NAME.into(),
            require_https_cookies: false,
            trust_forwarded_headers: false,
            auto_sign_out_on_end_session: false,
            par_request_lifetime_seconds: 300,
            dpop_clock_skew_seconds: 300,
            ciba_interval_seconds: 5,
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
    pub sessions: Arc<dyn ServerSideSessionStore>,
    pub dpop_cache: Arc<DpopReplayCache>,
    pub user_store: Option<Arc<dyn UserStore>>,
    pub scim_required_scope: Option<String>,
    pub saml_service_providers: Vec<SamlServiceProvider>,
}

impl ServerState {
    pub fn resolve_base_url(&self, headers: &HttpHeaders) -> String {
        if let Some(origin) = &self.options.public_origin {
            return origin.trim_end_matches('/').to_owned();
        }
        if let Some(host) = headers.get("host")
            && is_valid_host_header(host)
        {
            let scheme = if self.options.trust_forwarded_headers {
                match headers.get("x-forwarded-proto") {
                    Some(p) if p.eq_ignore_ascii_case("https") => "https",
                    _ => "http",
                }
            } else {
                "http"
            };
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

    /// Dispatches a framework-agnostic `HttpRequest` asynchronously.
    pub fn handle(&self, req: HttpRequest) -> BoxFuture<'_, HttpResponse> {
        Box::pin(dispatch(Arc::clone(&self.state), req))
    }

    /// Dispatches a framework-agnostic `HttpRequest` synchronously using the built-in executor.
    pub fn handle_sync(&self, req: HttpRequest) -> HttpResponse {
        block_on(self.handle(req))
    }

    /// Creates a composable `HttpApp` backed by this `IdentityServer` without any web framework.
    pub fn app(&self) -> HttpApp {
        HttpApp::from_server(self.clone())
    }

    /// Binds the built-in HTTP/1.1 server directly to `addr` (e.g. `"127.0.0.1:5000"`).
    pub fn bind(&self, addr: &str) -> io::Result<BuiltInServer> {
        self.app().bind(addr)
    }

    /// Runs the built-in HTTP/1.1 server synchronously on `addr`.
    pub fn serve(&self, addr: &str) -> io::Result<()> {
        self.app().serve(addr)
    }

    pub fn interaction(&self) -> InteractionService {
        InteractionService {
            state: Arc::clone(&self.state),
        }
    }

    pub fn sessions(&self) -> SessionManagementService {
        SessionManagementService {
            state: Arc::clone(&self.state),
        }
    }

    pub async fn validate_access_token(
        &self,
        token: &str,
        issuer: &str,
    ) -> Result<TokenValidationResult, ProtocolError> {
        validate_access_token_with_typ(
            token,
            issuer.trim_end_matches('/'),
            &self.state.options.access_token_jwt_type,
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

/// Multi-Tenancy / Spaces container (Duende IdentityServer 8): hosts multiple isolated
/// `IdentityServer` instances under path prefixes (`/{space}/...`), each with its own issuer,
/// keys, stores, and session cookies.
#[derive(Clone, Default)]
pub struct IdentityServerSpaces {
    tenants: HashMap<String, IdentityServer>,
}

impl IdentityServerSpaces {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_space(mut self, name: impl Into<String>, server: IdentityServer) -> Self {
        let key = name.into().trim_matches('/').to_owned();
        self.tenants.insert(key, server);
        self
    }

    pub fn get(&self, name: &str) -> Option<&IdentityServer> {
        self.tenants.get(name.trim_matches('/'))
    }

    #[cfg(feature = "axum")]
    pub(crate) fn tenants(&self) -> &HashMap<String, IdentityServer> {
        &self.tenants
    }

    pub async fn handle(&self, mut req: HttpRequest) -> HttpResponse {
        let trimmed = req.path.trim_start_matches('/');
        let (space, rest) = match trimmed.split_once('/') {
            Some((sp, tail)) => (sp, format!("/{tail}")),
            None => (trimmed, "/".to_owned()),
        };
        if let Some(server) = self.tenants.get(space) {
            req.path = rest;
            server.handle(req).await
        } else {
            HttpResponse::not_found()
        }
    }

    pub fn handle_sync(&self, req: HttpRequest) -> HttpResponse {
        block_on(self.handle(req))
    }

    pub fn app(&self) -> HttpApp {
        HttpApp::from_spaces(self.clone())
    }

    pub fn bind(&self, addr: &str) -> io::Result<BuiltInServer> {
        self.app().bind(addr)
    }

    pub fn serve(&self, addr: &str) -> io::Result<()> {
        self.app().serve(addr)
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
    auto_key_rotation: Option<(SigningAlgorithm, i64, i64)>,
    client_store: Option<Arc<dyn ClientStore>>,
    resource_store: Option<Arc<dyn ResourceStore>>,
    grant_store: Option<Arc<dyn PersistedGrantStore>>,
    signing_key_store: Option<Arc<dyn SigningKeyStore>>,
    profile_service: Option<Arc<dyn ProfileService>>,
    password_validator: Option<Arc<dyn ResourceOwnerPasswordValidator>>,
    user_store: Option<Arc<dyn UserStore>>,
    scim_required_scope: Option<String>,
    saml_service_providers: Vec<SamlServiceProvider>,
    session_store: Option<Arc<dyn ServerSideSessionStore>>,
    extension_grants: HashMap<String, Arc<dyn ExtensionGrantValidator>>,
    cors_service: Option<Arc<dyn CorsPolicyService>>,
    extra_cors_origins: Vec<String>,
    allow_all_cors: bool,
    enforce_fapi2: bool,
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

    pub fn with_public_origin(mut self, origin: impl Into<String>) -> Self {
        self.options.public_origin = Some(origin.into());
        self
    }

    pub fn with_developer_signing_key(mut self) -> Self {
        self.developer_signing_key = true;
        self
    }

    pub fn with_automatic_key_management(
        mut self,
        alg: SigningAlgorithm,
        rotation_interval_seconds: i64,
        retention_seconds: i64,
    ) -> Self {
        self.auto_key_rotation = Some((alg, rotation_interval_seconds, retention_seconds));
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

    pub fn with_user_store(mut self, store: Arc<dyn UserStore>) -> Self {
        self.user_store = Some(store);
        self
    }

    pub fn with_scim_scope(mut self, required_scope: impl Into<String>) -> Self {
        self.scim_required_scope = Some(required_scope.into());
        self
    }

    pub fn with_saml_service_providers(
        mut self,
        sps: impl IntoIterator<Item = SamlServiceProvider>,
    ) -> Self {
        self.saml_service_providers.extend(sps);
        self
    }

    pub fn with_session_store(mut self, store: Arc<dyn ServerSideSessionStore>) -> Self {
        self.session_store = Some(store);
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

    /// Validates all configured clients against FAPI 2.0 Security Profile rules at build time.
    pub fn validate_fapi2(mut self) -> Self {
        self.enforce_fapi2 = true;
        self
    }

    pub fn build(self) -> Result<IdentityServer, Error> {
        if self.enforce_fapi2 {
            for c in &self.clients {
                c.validate_fapi2()?;
            }
        }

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
                if let Some((alg, rot, ret)) = self.auto_key_rotation {
                    Arc::new(AutomaticKeyManager::new(alg, rot, ret)?)
                } else {
                    let mut keys = self.signing_keys;
                    if keys.is_empty() && self.developer_signing_key {
                        keys.push(SigningKey::generate_es256()?);
                    }
                    if keys.is_empty() {
                        return Err(Error::Config(
                            "at least one signing key is required (call with_developer_signing_key, with_automatic_key_management, or with_signing_key)".into(),
                        ));
                    }
                    Arc::new(InMemorySigningKeyStore::new(keys))
                }
            }
        };

        let built_user_store: Option<Arc<dyn UserStore>> = match (self.user_store, !self.test_users.is_empty()) {
            (Some(u), _) => Some(u),
            (None, true) => Some(Arc::new(InMemoryUserStore::new(self.test_users))),
            (None, false) => None,
        };

        let profile: Arc<dyn ProfileService> = match (self.profile_service, &built_user_store) {
            (Some(p), _) => p,
            (None, Some(u)) => u.clone(),
            (None, None) => Arc::new(DefaultProfileService),
        };

        let (password_validator, has_password_validator): (
            Arc<dyn ResourceOwnerPasswordValidator>,
            bool,
        ) = match (self.password_validator, &built_user_store) {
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

        let sessions = self
            .session_store
            .unwrap_or_else(|| Arc::new(InMemorySessionStore::new()));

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
                sessions,
                dpop_cache: Arc::new(DpopReplayCache::new()),
                user_store: built_user_store,
                scim_required_scope: self.scim_required_scope,
                saml_service_providers: self.saml_service_providers,
            }),
        })
    }
}
