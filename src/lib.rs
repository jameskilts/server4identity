#[cfg(feature = "axum")]
pub mod axum_adapter;
pub mod crypto;
pub(crate) mod endpoints;
pub mod error;
pub mod http;
pub mod interaction;
pub mod models;
pub mod saml;
pub mod scim;
pub mod server;
pub mod stores;
pub mod tokens;
pub mod util;
pub mod validation;

pub use crypto::{
    Jwk, JwkSet, JwtHeader, SigningAlgorithm, SigningKey, compute_session_state,
    create_hash_claim, verify_pkce,
};
pub use error::{Error, ProtocolError};
pub use http::{
    BuiltInServer, HttpApp, HttpHeaders, HttpMethod, HttpRequest, HttpResponse, ServerHandle,
};
pub use interaction::{
    AuthorizationContext, BackchannelLoginRequest, ConsentResponse, DEFAULT_SESSION_COOKIE_NAME,
    DEFAULT_SESSION_STATE_COOKIE_NAME, DeviceAuthorizationContext, InteractionService,
    LogoutContext, SessionCookies, SessionManagementService,
};
pub use models::{
    AccessTokenType, ApiResource, ApiScope, Client, DPoPProofInfo, DPoPValidationMode,
    ErrorMessage, GrantFilter, GrantType, IdentityResource, PersistedGrant, Resources,
    ResponseMode, SamlServiceProvider, ScimEmail, ScimName, ScimPatchOperation, ScimPatchRequest,
    ScimUser, Secret, SecretKind, SessionFilter, Subject, TestUser, TokenExpiration, TokenUsage,
    UserSession,
};
pub use saml::verify_saml_response;
pub use server::{
    DeviceFlowOptions, EndpointOptions, IdentityServer, IdentityServerBuilder, IdentityServerSpaces,
    ServerOptions, UserInteractionOptions,
};
pub use stores::{
    AutomaticKeyManager, ClientStore, CorsPolicyService, DefaultProfileService, DpopReplayCache,
    ExtensionGrantContext, ExtensionGrantResult, ExtensionGrantValidator, InMemoryClientStore,
    InMemoryCorsPolicyService, InMemoryPersistedGrantStore, InMemoryResourceStore,
    InMemorySessionStore, InMemorySigningKeyStore, InMemoryUserStore, PersistedGrantStore,
    ProfileDataContext, ProfileService, ResourceOwnerPasswordValidator, ResourceStore,
    ServerSideSessionStore, SigningKeyStore, TestUserStore, UserStore,
};
pub use tokens::{TokenResponse, TokenValidationResult};
pub use util::{BoxFuture, block_on};
