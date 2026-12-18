use crate::{
    crypto::{SigningAlgorithm, SigningKey, constant_time_eq},
    error::{Error, ProtocolError},
    models::{
        ApiResource, ApiScope, Client, GrantFilter, IdentityResource, PersistedGrant, Resources,
        Subject, TestUser, UserSession,
    },
};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, RwLock},
};

#[async_trait]
pub trait ClientStore: Send + Sync {
    async fn find_client_by_id(&self, client_id: &str) -> Result<Option<Client>, Error>;
}

#[async_trait]
pub trait ResourceStore: Send + Sync {
    async fn find_identity_resources_by_scope(
        &self,
        scopes: &[String],
    ) -> Result<Vec<IdentityResource>, Error>;
    async fn find_api_scopes_by_name(&self, scopes: &[String]) -> Result<Vec<ApiScope>, Error>;
    async fn find_api_resources_by_scope(&self, scopes: &[String]) -> Result<Vec<ApiResource>, Error>;
    async fn find_api_resource_by_name(&self, name: &str) -> Result<Option<ApiResource>, Error>;
    async fn get_all_enabled_resources(&self) -> Result<Resources, Error>;
}

#[async_trait]
pub trait PersistedGrantStore: Send + Sync {
    async fn store(&self, grant: PersistedGrant) -> Result<(), Error>;
    async fn get(&self, key: &str) -> Result<Option<PersistedGrant>, Error>;
    /// Atomically retrieves and removes a grant by key (returns `None` if already consumed or missing).
    async fn consume(&self, key: &str) -> Result<Option<PersistedGrant>, Error>;
    async fn get_all(&self, filter: &GrantFilter) -> Result<Vec<PersistedGrant>, Error>;
    async fn remove(&self, key: &str) -> Result<(), Error>;
    async fn remove_all(&self, filter: &GrantFilter) -> Result<(), Error>;
}

#[async_trait]
pub trait SigningKeyStore: Send + Sync {
    async fn get_signing_keys(&self) -> Result<Vec<SigningKey>, Error>;
}

#[derive(Debug, Clone)]
pub struct ProfileDataContext {
    pub subject: Subject,
    pub client: Client,
    pub caller: String,
    pub requested_claim_types: Vec<String>,
    pub validated_scopes: Vec<String>,
}

#[async_trait]
pub trait ProfileService: Send + Sync {
    async fn get_profile_data(
        &self,
        context: &ProfileDataContext,
    ) -> Result<BTreeMap<String, serde_json::Value>, Error>;

    async fn is_active(&self, subject: &Subject, _client: &Client) -> Result<bool, Error> {
        let _ = subject;
        Ok(true)
    }
}

#[async_trait]
pub trait ResourceOwnerPasswordValidator: Send + Sync {
    async fn validate(&self, username: &str, password: &str) -> Result<Option<Subject>, Error>;
}

#[derive(Debug, Clone)]
pub struct ExtensionGrantContext {
    pub grant_type: String,
    pub client: Client,
    pub params: HashMap<String, String>,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ExtensionGrantResult {
    pub subject: Option<Subject>,
    pub custom_claims: BTreeMap<String, serde_json::Value>,
}

#[async_trait]
pub trait ExtensionGrantValidator: Send + Sync {
    fn grant_type(&self) -> &str;
    async fn validate(&self, context: &ExtensionGrantContext)
    -> Result<ExtensionGrantResult, ProtocolError>;
}

#[async_trait]
pub trait CorsPolicyService: Send + Sync {
    async fn is_origin_allowed(&self, origin: &str) -> Result<bool, Error>;
}

// -----------------------------------------------------------------------------
// In-Memory Implementations
// -----------------------------------------------------------------------------

#[derive(Default)]
pub struct InMemoryClientStore {
    clients: RwLock<HashMap<String, Client>>,
}

impl InMemoryClientStore {
    pub fn new(clients: impl IntoIterator<Item = Client>) -> Result<Self, Error> {
        let mut map = HashMap::new();
        for client in clients {
            client.validate()?;
            map.insert(client.client_id.clone(), client);
        }
        Ok(Self {
            clients: RwLock::new(map),
        })
    }

    pub fn upsert(&self, client: Client) -> Result<(), Error> {
        client.validate()?;
        self.clients
            .write()
            .map_err(|_| Error::Store("client store lock poisoned".into()))?
            .insert(client.client_id.clone(), client);
        Ok(())
    }
}

#[async_trait]
impl ClientStore for InMemoryClientStore {
    async fn find_client_by_id(&self, client_id: &str) -> Result<Option<Client>, Error> {
        let guard = self
            .clients
            .read()
            .map_err(|_| Error::Store("client store lock poisoned".into()))?;
        Ok(guard.get(client_id).cloned())
    }
}

#[derive(Default)]
pub struct InMemoryResourceStore {
    identity_resources: RwLock<Vec<IdentityResource>>,
    api_scopes: RwLock<Vec<ApiScope>>,
    api_resources: RwLock<Vec<ApiResource>>,
}

impl InMemoryResourceStore {
    pub fn new(
        identity_resources: impl IntoIterator<Item = IdentityResource>,
        api_scopes: impl IntoIterator<Item = ApiScope>,
        api_resources: impl IntoIterator<Item = ApiResource>,
    ) -> Self {
        Self {
            identity_resources: RwLock::new(identity_resources.into_iter().collect()),
            api_scopes: RwLock::new(api_scopes.into_iter().collect()),
            api_resources: RwLock::new(api_resources.into_iter().collect()),
        }
    }
}

#[async_trait]
impl ResourceStore for InMemoryResourceStore {
    async fn find_identity_resources_by_scope(
        &self,
        scopes: &[String],
    ) -> Result<Vec<IdentityResource>, Error> {
        let set: HashSet<&str> = scopes.iter().map(String::as_str).collect();
        let guard = self
            .identity_resources
            .read()
            .map_err(|_| Error::Store("resource store lock poisoned".into()))?;
        Ok(guard
            .iter()
            .filter(|r| r.enabled && set.contains(r.name.as_str()))
            .cloned()
            .collect())
    }

    async fn find_api_scopes_by_name(&self, scopes: &[String]) -> Result<Vec<ApiScope>, Error> {
        let set: HashSet<&str> = scopes.iter().map(String::as_str).collect();
        let guard = self
            .api_scopes
            .read()
            .map_err(|_| Error::Store("resource store lock poisoned".into()))?;
        Ok(guard
            .iter()
            .filter(|s| s.enabled && set.contains(s.name.as_str()))
            .cloned()
            .collect())
    }

    async fn find_api_resources_by_scope(&self, scopes: &[String]) -> Result<Vec<ApiResource>, Error> {
        let set: HashSet<&str> = scopes.iter().map(String::as_str).collect();
        let guard = self
            .api_resources
            .read()
            .map_err(|_| Error::Store("resource store lock poisoned".into()))?;
        Ok(guard
            .iter()
            .filter(|r| r.enabled && r.scopes.iter().any(|s| set.contains(s.as_str())))
            .cloned()
            .collect())
    }

    async fn find_api_resource_by_name(&self, name: &str) -> Result<Option<ApiResource>, Error> {
        let guard = self
            .api_resources
            .read()
            .map_err(|_| Error::Store("resource store lock poisoned".into()))?;
        Ok(guard.iter().find(|r| r.enabled && r.name == name).cloned())
    }

    async fn get_all_enabled_resources(&self) -> Result<Resources, Error> {
        let id = self
            .identity_resources
            .read()
            .map_err(|_| Error::Store("resource store lock poisoned".into()))?;
        let scopes = self
            .api_scopes
            .read()
            .map_err(|_| Error::Store("resource store lock poisoned".into()))?;
        let apis = self
            .api_resources
            .read()
            .map_err(|_| Error::Store("resource store lock poisoned".into()))?;
        Ok(Resources {
            identity_resources: id.iter().filter(|r| r.enabled).cloned().collect(),
            api_resources: apis.iter().filter(|r| r.enabled).cloned().collect(),
            api_scopes: scopes.iter().filter(|s| s.enabled).cloned().collect(),
            offline_access: false,
        })
    }
}

#[derive(Default)]
pub struct InMemoryPersistedGrantStore {
    grants: RwLock<HashMap<String, PersistedGrant>>,
}

impl InMemoryPersistedGrantStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn matches(grant: &PersistedGrant, filter: &GrantFilter) -> bool {
        if let Some(sub) = &filter.subject_id
            && grant.subject_id.as_deref() != Some(sub.as_str())
        {
            return false;
        }
        if let Some(sid) = &filter.session_id
            && grant.session_id.as_deref() != Some(sid.as_str())
        {
            return false;
        }
        if let Some(cid) = &filter.client_id
            && grant.client_id != *cid
        {
            return false;
        }
        if let Some(gt) = &filter.grant_type
            && grant.grant_type != *gt
        {
            return false;
        }
        true
    }
}

#[async_trait]
impl PersistedGrantStore for InMemoryPersistedGrantStore {
    async fn store(&self, grant: PersistedGrant) -> Result<(), Error> {
        self.grants
            .write()
            .map_err(|_| Error::Store("grant store lock poisoned".into()))?
            .insert(grant.key.clone(), grant);
        Ok(())
    }

    async fn get(&self, key: &str) -> Result<Option<PersistedGrant>, Error> {
        let guard = self
            .grants
            .read()
            .map_err(|_| Error::Store("grant store lock poisoned".into()))?;
        Ok(guard.get(key).cloned())
    }

    async fn consume(&self, key: &str) -> Result<Option<PersistedGrant>, Error> {
        let mut guard = self
            .grants
            .write()
            .map_err(|_| Error::Store("grant store lock poisoned".into()))?;
        Ok(guard.remove(key))
    }

    async fn get_all(&self, filter: &GrantFilter) -> Result<Vec<PersistedGrant>, Error> {
        let guard = self
            .grants
            .read()
            .map_err(|_| Error::Store("grant store lock poisoned".into()))?;
        Ok(guard
            .values()
            .filter(|g| Self::matches(g, filter))
            .cloned()
            .collect())
    }

    async fn remove(&self, key: &str) -> Result<(), Error> {
        self.grants
            .write()
            .map_err(|_| Error::Store("grant store lock poisoned".into()))?
            .remove(key);
        Ok(())
    }

    async fn remove_all(&self, filter: &GrantFilter) -> Result<(), Error> {
        let mut guard = self
            .grants
            .write()
            .map_err(|_| Error::Store("grant store lock poisoned".into()))?;
        guard.retain(|_, g| !Self::matches(g, filter));
        Ok(())
    }
}

#[derive(Default)]
pub struct InMemorySigningKeyStore {
    keys: RwLock<Vec<SigningKey>>,
}

impl InMemorySigningKeyStore {
    pub fn new(keys: impl IntoIterator<Item = SigningKey>) -> Self {
        Self {
            keys: RwLock::new(keys.into_iter().collect()),
        }
    }

    pub fn add_key(&self, key: SigningKey) -> Result<(), Error> {
        self.keys
            .write()
            .map_err(|_| Error::Store("signing key store lock poisoned".into()))?
            .push(key);
        Ok(())
    }

    pub fn set_keys(&self, keys: Vec<SigningKey>) -> Result<(), Error> {
        let mut guard = self
            .keys
            .write()
            .map_err(|_| Error::Store("signing key store lock poisoned".into()))?;
        *guard = keys;
        Ok(())
    }
}

#[async_trait]
impl SigningKeyStore for InMemorySigningKeyStore {
    async fn get_signing_keys(&self) -> Result<Vec<SigningKey>, Error> {
        let guard = self
            .keys
            .read()
            .map_err(|_| Error::Store("signing key store lock poisoned".into()))?;
        Ok(guard.clone())
    }
}

pub async fn select_signing_key(
    store: &dyn SigningKeyStore,
    allowed: &[SigningAlgorithm],
) -> Result<SigningKey, Error> {
    let keys = store.get_signing_keys().await?;
    if keys.is_empty() {
        return Err(Error::Config("no signing key configured".into()));
    }
    if allowed.is_empty() {
        return Ok(keys.into_iter().next().unwrap());
    }
    keys.into_iter()
        .find(|k| allowed.contains(&k.alg()))
        .ok_or_else(|| Error::Config("no signing key matches allowed algorithms".into()))
}

#[derive(Default)]
pub struct DefaultProfileService;

#[async_trait]
impl ProfileService for DefaultProfileService {
    async fn get_profile_data(
        &self,
        context: &ProfileDataContext,
    ) -> Result<BTreeMap<String, serde_json::Value>, Error> {
        let mut out = BTreeMap::new();
        for claim_type in &context.requested_claim_types {
            if let Some(val) = context.subject.claims.get(claim_type) {
                out.insert(claim_type.clone(), val.clone());
            }
        }
        Ok(out)
    }
}

#[derive(Default)]
pub struct TestUserStore {
    users: RwLock<Vec<TestUser>>,
}

impl TestUserStore {
    pub fn new(users: impl IntoIterator<Item = TestUser>) -> Self {
        Self {
            users: RwLock::new(users.into_iter().collect()),
        }
    }
}

#[async_trait]
impl ResourceOwnerPasswordValidator for TestUserStore {
    async fn validate(&self, username: &str, password: &str) -> Result<Option<Subject>, Error> {
        let guard = self
            .users
            .read()
            .map_err(|_| Error::Store("user store lock poisoned".into()))?;
        let found = guard.iter().find(|u| {
            u.is_active
                && u.username == username
                && constant_time_eq(u.password.as_bytes(), password.as_bytes())
        });
        Ok(found.map(TestUser::to_subject))
    }
}

#[async_trait]
impl ProfileService for TestUserStore {
    async fn get_profile_data(
        &self,
        context: &ProfileDataContext,
    ) -> Result<BTreeMap<String, serde_json::Value>, Error> {
        let guard = self
            .users
            .read()
            .map_err(|_| Error::Store("user store lock poisoned".into()))?;
        let source_claims = guard
            .iter()
            .find(|u| u.subject_id == context.subject.subject_id)
            .map(|u| &u.claims)
            .unwrap_or(&context.subject.claims);

        let mut out = BTreeMap::new();
        for claim_type in &context.requested_claim_types {
            if let Some(val) = source_claims
                .get(claim_type)
                .or_else(|| context.subject.claims.get(claim_type))
            {
                out.insert(claim_type.clone(), val.clone());
            }
        }
        Ok(out)
    }

    async fn is_active(&self, subject: &Subject, _client: &Client) -> Result<bool, Error> {
        let guard = self
            .users
            .read()
            .map_err(|_| Error::Store("user store lock poisoned".into()))?;
        match guard.iter().find(|u| u.subject_id == subject.subject_id) {
            Some(u) => Ok(u.is_active),
            None => Ok(true),
        }
    }
}

pub struct NotSupportedPasswordValidator;

#[async_trait]
impl ResourceOwnerPasswordValidator for NotSupportedPasswordValidator {
    async fn validate(&self, _username: &str, _password: &str) -> Result<Option<Subject>, Error> {
        Ok(None)
    }
}

pub struct DefaultCorsPolicyService {
    client_store: Arc<dyn ClientStore>,
    extra_origins: Vec<String>,
    allow_all: bool,
}

impl DefaultCorsPolicyService {
    pub fn new(client_store: Arc<dyn ClientStore>, extra_origins: Vec<String>, allow_all: bool) -> Self {
        Self {
            client_store,
            extra_origins,
            allow_all,
        }
    }
}

/// Also tracks a set of known origins populated from `InMemoryClientStore` or checked dynamically.
pub struct InMemoryCorsPolicyService {
    clients: Vec<Client>,
    extra_origins: Vec<String>,
    allow_all: bool,
}

impl InMemoryCorsPolicyService {
    pub fn new(clients: Vec<Client>, extra_origins: Vec<String>, allow_all: bool) -> Self {
        Self {
            clients,
            extra_origins,
            allow_all,
        }
    }
}

#[async_trait]
impl CorsPolicyService for InMemoryCorsPolicyService {
    async fn is_origin_allowed(&self, origin: &str) -> Result<bool, Error> {
        if self.allow_all {
            return Ok(true);
        }
        if self
            .extra_origins
            .iter()
            .any(|o| o.eq_ignore_ascii_case(origin))
        {
            return Ok(true);
        }
        Ok(self.clients.iter().any(|c| {
            c.enabled
                && c.allowed_cors_origins
                    .iter()
                    .any(|o| o.eq_ignore_ascii_case(origin))
        }))
    }
}

#[async_trait]
impl CorsPolicyService for DefaultCorsPolicyService {
    async fn is_origin_allowed(&self, origin: &str) -> Result<bool, Error> {
        let _ = &self.client_store;
        if self.allow_all {
            return Ok(true);
        }
        Ok(self
            .extra_origins
            .iter()
            .any(|o| o.eq_ignore_ascii_case(origin)))
    }
}

#[derive(Default)]
pub struct SessionStore {
    sessions: RwLock<HashMap<String, UserSession>>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create(&self, session_id: String, subject: Subject, lifetime_seconds: i64) -> UserSession {
        let now = Utc::now();
        let session = UserSession {
            session_id: session_id.clone(),
            subject,
            client_ids: HashSet::new(),
            created_at: now,
            expires_at: now + Duration::seconds(lifetime_seconds),
        };
        if let Ok(mut guard) = self.sessions.write() {
            guard.insert(session_id, session.clone());
        }
        session
    }

    pub fn get(&self, session_id: &str, now: DateTime<Utc>) -> Option<UserSession> {
        let guard = self.sessions.read().ok()?;
        guard
            .get(session_id)
            .filter(|s| s.expires_at > now)
            .cloned()
    }

    pub fn add_client(&self, session_id: &str, client_id: &str) {
        if let Ok(mut guard) = self.sessions.write()
            && let Some(session) = guard.get_mut(session_id)
        {
            session.client_ids.insert(client_id.to_owned());
        }
    }

    pub fn remove(&self, session_id: &str) -> Option<UserSession> {
        self.sessions.write().ok()?.remove(session_id)
    }
}
