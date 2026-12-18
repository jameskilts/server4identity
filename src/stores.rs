use crate::{
    crypto::{SigningAlgorithm, SigningKey, constant_time_eq, random_hex, sha256_base64url},
    error::{Error, ProtocolError},
    models::{
        ApiResource, ApiScope, Client, GrantFilter, IdentityResource, PersistedGrant, Resources,
        ScimEmail, ScimName, ScimPatchRequest, ScimUser, SessionFilter, Subject, TestUser,
        UserSession,
    },
    util::{BoxFuture, now_unix},
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, RwLock},
};

pub trait ClientStore: Send + Sync {
    fn find_client_by_id<'a>(&'a self, client_id: &'a str) -> BoxFuture<'a, Result<Option<Client>, Error>>;
}

pub trait ResourceStore: Send + Sync {
    fn find_identity_resources_by_scope<'a>(
        &'a self,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<IdentityResource>, Error>>;
    fn find_api_scopes_by_name<'a>(
        &'a self,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<ApiScope>, Error>>;
    fn find_api_resources_by_scope<'a>(
        &'a self,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<ApiResource>, Error>>;
    fn find_api_resource_by_name<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<ApiResource>, Error>>;
    fn get_all_enabled_resources(&self) -> BoxFuture<'_, Result<Resources, Error>>;
}

pub trait PersistedGrantStore: Send + Sync {
    fn store(&self, grant: PersistedGrant) -> BoxFuture<'_, Result<(), Error>>;
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<PersistedGrant>, Error>>;
    fn consume<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<PersistedGrant>, Error>>;
    fn get_all<'a>(&'a self, filter: &'a GrantFilter) -> BoxFuture<'a, Result<Vec<PersistedGrant>, Error>>;
    fn remove<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), Error>>;
    fn remove_all<'a>(&'a self, filter: &'a GrantFilter) -> BoxFuture<'a, Result<(), Error>>;
}

pub trait SigningKeyStore: Send + Sync {
    fn get_signing_keys(&self) -> BoxFuture<'_, Result<Vec<SigningKey>, Error>>;
}

#[derive(Debug, Clone)]
pub struct ProfileDataContext {
    pub subject: Subject,
    pub client: Client,
    pub caller: String,
    pub requested_claim_types: Vec<String>,
    pub validated_scopes: Vec<String>,
}

pub trait ProfileService: Send + Sync {
    fn get_profile_data<'a>(
        &'a self,
        context: &'a ProfileDataContext,
    ) -> BoxFuture<'a, Result<BTreeMap<String, serde_json::Value>, Error>>;

    fn is_active<'a>(&'a self, _subject: &'a Subject, _client: &'a Client) -> BoxFuture<'a, Result<bool, Error>> {
        Box::pin(async { Ok(true) })
    }
}

pub trait ResourceOwnerPasswordValidator: Send + Sync {
    fn validate<'a>(&'a self, username: &'a str, password: &'a str) -> BoxFuture<'a, Result<Option<Subject>, Error>>;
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

pub trait ExtensionGrantValidator: Send + Sync {
    fn grant_type(&self) -> &str;
    fn validate<'a>(
        &'a self,
        context: &'a ExtensionGrantContext,
    ) -> BoxFuture<'a, Result<ExtensionGrantResult, ProtocolError>>;
}

pub trait CorsPolicyService: Send + Sync {
    fn is_origin_allowed<'a>(&'a self, origin: &'a str) -> BoxFuture<'a, Result<bool, Error>>;
}

pub trait ServerSideSessionStore: Send + Sync {
    fn create(&self, session_id: String, subject: Subject, lifetime_seconds: i64) -> UserSession;
    fn get(&self, session_id: &str, now: i64) -> Option<UserSession>;
    fn add_client(&self, session_id: &str, client_id: &str);
    fn remove(&self, session_id: &str) -> Option<UserSession>;
    fn query(&self, filter: &SessionFilter, now: i64) -> Vec<UserSession>;
    fn remove_all(&self, filter: &SessionFilter) -> Vec<UserSession>;
}

pub trait UserStore: ProfileService + ResourceOwnerPasswordValidator + Send + Sync {
    fn list_users<'a>(&'a self, username_filter: Option<&'a str>) -> BoxFuture<'a, Result<Vec<ScimUser>, Error>>;
    fn get_user<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<ScimUser>, Error>>;
    fn create_user(&self, user: ScimUser) -> BoxFuture<'_, Result<ScimUser, Error>>;
    fn replace_user<'a>(&'a self, id: &'a str, user: ScimUser) -> BoxFuture<'a, Result<Option<ScimUser>, Error>>;
    fn patch_user<'a>(&'a self, id: &'a str, patch: ScimPatchRequest) -> BoxFuture<'a, Result<Option<ScimUser>, Error>>;
    fn delete_user<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool, Error>>;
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

impl ClientStore for InMemoryClientStore {
    fn find_client_by_id<'a>(&'a self, client_id: &'a str) -> BoxFuture<'a, Result<Option<Client>, Error>> {
        Box::pin(async move {
            let guard = self
                .clients
                .read()
                .map_err(|_| Error::Store("client store lock poisoned".into()))?;
            Ok(guard.get(client_id).cloned())
        })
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

impl ResourceStore for InMemoryResourceStore {
    fn find_identity_resources_by_scope<'a>(
        &'a self,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<IdentityResource>, Error>> {
        Box::pin(async move {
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
        })
    }

    fn find_api_scopes_by_name<'a>(
        &'a self,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<ApiScope>, Error>> {
        Box::pin(async move {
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
        })
    }

    fn find_api_resources_by_scope<'a>(
        &'a self,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<ApiResource>, Error>> {
        Box::pin(async move {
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
        })
    }

    fn find_api_resource_by_name<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<ApiResource>, Error>> {
        Box::pin(async move {
            let guard = self
                .api_resources
                .read()
                .map_err(|_| Error::Store("resource store lock poisoned".into()))?;
            Ok(guard.iter().find(|r| r.enabled && r.name == name).cloned())
        })
    }

    fn get_all_enabled_resources(&self) -> BoxFuture<'_, Result<Resources, Error>> {
        Box::pin(async move {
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

impl PersistedGrantStore for InMemoryPersistedGrantStore {
    fn store(&self, grant: PersistedGrant) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            self.grants
                .write()
                .map_err(|_| Error::Store("grant store lock poisoned".into()))?
                .insert(grant.key.clone(), grant);
            Ok(())
        })
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<PersistedGrant>, Error>> {
        Box::pin(async move {
            let guard = self
                .grants
                .read()
                .map_err(|_| Error::Store("grant store lock poisoned".into()))?;
            Ok(guard.get(key).cloned())
        })
    }

    fn consume<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<PersistedGrant>, Error>> {
        Box::pin(async move {
            let mut guard = self
                .grants
                .write()
                .map_err(|_| Error::Store("grant store lock poisoned".into()))?;
            Ok(guard.remove(key))
        })
    }

    fn get_all<'a>(&'a self, filter: &'a GrantFilter) -> BoxFuture<'a, Result<Vec<PersistedGrant>, Error>> {
        Box::pin(async move {
            let guard = self
                .grants
                .read()
                .map_err(|_| Error::Store("grant store lock poisoned".into()))?;
            Ok(guard
                .values()
                .filter(|g| Self::matches(g, filter))
                .cloned()
                .collect())
        })
    }

    fn remove<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            self.grants
                .write()
                .map_err(|_| Error::Store("grant store lock poisoned".into()))?
                .remove(key);
            Ok(())
        })
    }

    fn remove_all<'a>(&'a self, filter: &'a GrantFilter) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            let mut guard = self
                .grants
                .write()
                .map_err(|_| Error::Store("grant store lock poisoned".into()))?;
            guard.retain(|_, g| !Self::matches(g, filter));
            Ok(())
        })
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

impl SigningKeyStore for InMemorySigningKeyStore {
    fn get_signing_keys(&self) -> BoxFuture<'_, Result<Vec<SigningKey>, Error>> {
        Box::pin(async move {
            let guard = self
                .keys
                .read()
                .map_err(|_| Error::Store("signing key store lock poisoned".into()))?;
            Ok(guard.clone())
        })
    }
}

#[derive(Debug, Clone)]
struct ManagedKeyEntry {
    key: SigningKey,
    activated_at: i64,
    retire_at: i64,
}

/// Duende IdentityServer Automatic Key Management: rotates signing keys on schedule while
/// keeping retired keys in JWKS during the retention window.
pub struct AutomaticKeyManager {
    alg: SigningAlgorithm,
    rotation_interval_seconds: i64,
    retention_seconds: i64,
    state: RwLock<Vec<ManagedKeyEntry>>,
}

impl AutomaticKeyManager {
    pub fn new(alg: SigningAlgorithm, rotation_interval_seconds: i64, retention_seconds: i64) -> Result<Self, Error> {
        let key = Self::gen_key(alg)?;
        let now = now_unix();
        let entry = ManagedKeyEntry {
            key,
            activated_at: now,
            retire_at: now + rotation_interval_seconds,
        };
        Ok(Self {
            alg,
            rotation_interval_seconds,
            retention_seconds,
            state: RwLock::new(vec![entry]),
        })
    }

    fn gen_key(alg: SigningAlgorithm) -> Result<SigningKey, Error> {
        match alg {
            SigningAlgorithm::ES256 => SigningKey::generate_es256(),
            SigningAlgorithm::ES384 => SigningKey::generate_es384(),
            rsa_alg => SigningKey::generate_rsa(rsa_alg),
        }
    }

    pub fn rotate_now(&self) -> Result<SigningKey, Error> {
        let new_key = Self::gen_key(self.alg)?;
        let now = now_unix();
        let mut guard = self
            .state
            .write()
            .map_err(|_| Error::Store("key manager lock poisoned".into()))?;
        guard.insert(
            0,
            ManagedKeyEntry {
                key: new_key.clone(),
                activated_at: now,
                retire_at: now + self.rotation_interval_seconds,
            },
        );
        let cutoff = now - self.retention_seconds;
        guard.retain(|e| e.activated_at >= cutoff || e.key.kid() == new_key.kid());
        Ok(new_key)
    }
}

impl SigningKeyStore for AutomaticKeyManager {
    fn get_signing_keys(&self) -> BoxFuture<'_, Result<Vec<SigningKey>, Error>> {
        Box::pin(async move {
            let now = now_unix();
            let needs_rotate = {
                let guard = self
                    .state
                    .read()
                    .map_err(|_| Error::Store("key manager lock poisoned".into()))?;
                guard.first().is_none_or(|e| e.retire_at <= now)
            };
            if needs_rotate {
                self.rotate_now()?;
            }
            let guard = self
                .state
                .read()
                .map_err(|_| Error::Store("key manager lock poisoned".into()))?;
            Ok(guard.iter().map(|e| e.key.clone()).collect())
        })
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

impl ProfileService for DefaultProfileService {
    fn get_profile_data<'a>(
        &'a self,
        context: &'a ProfileDataContext,
    ) -> BoxFuture<'a, Result<BTreeMap<String, serde_json::Value>, Error>> {
        Box::pin(async move {
            let mut out = BTreeMap::new();
            for claim_type in &context.requested_claim_types {
                if let Some(val) = context.subject.claims.get(claim_type) {
                    out.insert(claim_type.clone(), val.clone());
                }
            }
            Ok(out)
        })
    }
}

/// Thread-safe in-memory user store supporting SCIM 2.0 CRUD/PATCH, ROPC, and ProfileService.
#[derive(Default)]
pub struct InMemoryUserStore {
    users: RwLock<Vec<TestUser>>,
}

impl InMemoryUserStore {
    pub fn new(users: impl IntoIterator<Item = TestUser>) -> Self {
        Self {
            users: RwLock::new(users.into_iter().collect()),
        }
    }

    fn to_scim(u: &TestUser) -> ScimUser {
        let mut emails = Vec::new();
        if let Some(email) = u.claims.get("email").and_then(|v| v.as_str()) {
            emails.push(ScimEmail {
                value: email.to_owned(),
                primary: Some(true),
            });
        }
        let display_name = u
            .claims
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let given_name = u
            .claims
            .get("given_name")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let family_name = u
            .claims
            .get("family_name")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let name = if display_name.is_some() || given_name.is_some() || family_name.is_some() {
            Some(ScimName {
                formatted: display_name.clone(),
                given_name,
                family_name,
            })
        } else {
            None
        };
        ScimUser {
            schemas: vec!["urn:ietf:params:scim:schemas:core:2.0:User".into()],
            id: Some(u.subject_id.clone()),
            user_name: u.username.clone(),
            display_name,
            name,
            emails,
            active: u.is_active,
            password: None,
        }
    }

    fn from_scim(scim: ScimUser, id_override: Option<String>, existing_pwd: Option<String>) -> TestUser {
        let id = id_override
            .or(scim.id)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| random_hex(12));
        let mut claims = BTreeMap::new();
        if let Some(dn) = scim.display_name {
            claims.insert("name".into(), serde_json::Value::String(dn));
        }
        if let Some(n) = scim.name {
            if let Some(f) = n.formatted {
                claims.entry("name".into()).or_insert_with(|| serde_json::Value::String(f));
            }
            if let Some(g) = n.given_name {
                claims.insert("given_name".into(), serde_json::Value::String(g));
            }
            if let Some(fam) = n.family_name {
                claims.insert("family_name".into(), serde_json::Value::String(fam));
            }
        }
        if let Some(email) = scim.emails.first() {
            claims.insert("email".into(), serde_json::Value::String(email.value.clone()));
        }
        TestUser {
            subject_id: id,
            username: scim.user_name,
            password: scim.password.or(existing_pwd).unwrap_or_default(),
            is_active: scim.active,
            claims,
        }
    }
}

pub type TestUserStore = InMemoryUserStore;

impl ResourceOwnerPasswordValidator for InMemoryUserStore {
    fn validate<'a>(&'a self, username: &'a str, password: &'a str) -> BoxFuture<'a, Result<Option<Subject>, Error>> {
        Box::pin(async move {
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
        })
    }
}

impl ProfileService for InMemoryUserStore {
    fn get_profile_data<'a>(
        &'a self,
        context: &'a ProfileDataContext,
    ) -> BoxFuture<'a, Result<BTreeMap<String, serde_json::Value>, Error>> {
        Box::pin(async move {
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
        })
    }

    fn is_active<'a>(&'a self, subject: &'a Subject, _client: &'a Client) -> BoxFuture<'a, Result<bool, Error>> {
        Box::pin(async move {
            let guard = self
                .users
                .read()
                .map_err(|_| Error::Store("user store lock poisoned".into()))?;
            match guard.iter().find(|u| u.subject_id == subject.subject_id) {
                Some(u) => Ok(u.is_active),
                None => Ok(true),
            }
        })
    }
}

impl UserStore for InMemoryUserStore {
    fn list_users<'a>(&'a self, username_filter: Option<&'a str>) -> BoxFuture<'a, Result<Vec<ScimUser>, Error>> {
        Box::pin(async move {
            let guard = self
                .users
                .read()
                .map_err(|_| Error::Store("user store lock poisoned".into()))?;
            let out = guard
                .iter()
                .filter(|u| username_filter.is_none_or(|f| u.username == f))
                .map(Self::to_scim)
                .collect();
            Ok(out)
        })
    }

    fn get_user<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<ScimUser>, Error>> {
        Box::pin(async move {
            let guard = self
                .users
                .read()
                .map_err(|_| Error::Store("user store lock poisoned".into()))?;
            Ok(guard.iter().find(|u| u.subject_id == id).map(Self::to_scim))
        })
    }

    fn create_user(&self, user: ScimUser) -> BoxFuture<'_, Result<ScimUser, Error>> {
        Box::pin(async move {
            let mut guard = self
                .users
                .write()
                .map_err(|_| Error::Store("user store lock poisoned".into()))?;
            if guard.iter().any(|u| u.username == user.user_name) {
                return Err(Error::Store(format!("user '{}' already exists", user.user_name)));
            }
            let tu = Self::from_scim(user, None, None);
            let created = Self::to_scim(&tu);
            guard.push(tu);
            Ok(created)
        })
    }

    fn replace_user<'a>(&'a self, id: &'a str, user: ScimUser) -> BoxFuture<'a, Result<Option<ScimUser>, Error>> {
        Box::pin(async move {
            let mut guard = self
                .users
                .write()
                .map_err(|_| Error::Store("user store lock poisoned".into()))?;
            let Some(existing) = guard.iter_mut().find(|u| u.subject_id == id) else {
                return Ok(None);
            };
            let updated = Self::from_scim(user, Some(id.to_owned()), Some(existing.password.clone()));
            *existing = updated;
            Ok(Some(Self::to_scim(existing)))
        })
    }

    fn patch_user<'a>(&'a self, id: &'a str, patch: ScimPatchRequest) -> BoxFuture<'a, Result<Option<ScimUser>, Error>> {
        Box::pin(async move {
            let mut guard = self
                .users
                .write()
                .map_err(|_| Error::Store("user store lock poisoned".into()))?;
            let Some(user) = guard.iter_mut().find(|u| u.subject_id == id) else {
                return Ok(None);
            };
            for op in patch.operations {
                let op_lower = op.op.to_ascii_lowercase();
                if op_lower == "replace" || op_lower == "add" {
                    match op.path.as_deref() {
                        Some("active") => {
                            if let Some(b) = op.value.as_bool() {
                                user.is_active = b;
                            }
                        }
                        Some("displayName") => {
                            if let Some(s) = op.value.as_str() {
                                user.claims.insert("name".into(), serde_json::Value::String(s.to_owned()));
                            }
                        }
                        Some("userName") => {
                            if let Some(s) = op.value.as_str() {
                                user.username = s.to_owned();
                            }
                        }
                        Some("password") => {
                            if let Some(s) = op.value.as_str() {
                                user.password = s.to_owned();
                            }
                        }
                        None => {
                            if let Some(obj) = op.value.as_object() {
                                if let Some(b) = obj.get("active").and_then(|v| v.as_bool()) {
                                    user.is_active = b;
                                }
                                if let Some(dn) = obj.get("displayName").and_then(|v| v.as_str()) {
                                    user.claims.insert("name".into(), serde_json::Value::String(dn.to_owned()));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Ok(Some(Self::to_scim(user)))
        })
    }

    fn delete_user<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool, Error>> {
        Box::pin(async move {
            let mut guard = self
                .users
                .write()
                .map_err(|_| Error::Store("user store lock poisoned".into()))?;
            let before = guard.len();
            guard.retain(|u| u.subject_id != id);
            Ok(guard.len() < before)
        })
    }
}

pub struct NotSupportedPasswordValidator;

impl ResourceOwnerPasswordValidator for NotSupportedPasswordValidator {
    fn validate<'a>(&'a self, _username: &'a str, _password: &'a str) -> BoxFuture<'a, Result<Option<Subject>, Error>> {
        Box::pin(async { Ok(None) })
    }
}

pub struct DefaultCorsPolicyService {
    extra_origins: Vec<String>,
    allow_all: bool,
}

impl DefaultCorsPolicyService {
    pub fn new(extra_origins: Vec<String>, allow_all: bool) -> Self {
        Self {
            extra_origins,
            allow_all,
        }
    }
}

impl CorsPolicyService for DefaultCorsPolicyService {
    fn is_origin_allowed<'a>(&'a self, origin: &'a str) -> BoxFuture<'a, Result<bool, Error>> {
        Box::pin(async move {
            if self.allow_all {
                return Ok(true);
            }
            Ok(self
                .extra_origins
                .iter()
                .any(|o| o.eq_ignore_ascii_case(origin)))
        })
    }
}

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

impl CorsPolicyService for InMemoryCorsPolicyService {
    fn is_origin_allowed<'a>(&'a self, origin: &'a str) -> BoxFuture<'a, Result<bool, Error>> {
        Box::pin(async move {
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
        })
    }
}

#[derive(Default)]
pub struct InMemorySessionStore {
    sessions: RwLock<HashMap<String, UserSession>>,
}

impl InMemorySessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn matches(session: &UserSession, filter: &SessionFilter) -> bool {
        if let Some(sub) = &filter.subject_id
            && session.subject.subject_id != *sub
        {
            return false;
        }
        if let Some(sid) = &filter.session_id
            && session.session_id != *sid
        {
            return false;
        }
        true
    }
}

impl ServerSideSessionStore for InMemorySessionStore {
    fn create(&self, session_id: String, subject: Subject, lifetime_seconds: i64) -> UserSession {
        let now = now_unix();
        let session = UserSession {
            session_id: session_id.clone(),
            subject,
            client_ids: HashSet::new(),
            created_at: now,
            expires_at: now + lifetime_seconds,
        };
        if let Ok(mut guard) = self.sessions.write() {
            guard.insert(session_id, session.clone());
        }
        session
    }

    fn get(&self, session_id: &str, now: i64) -> Option<UserSession> {
        let guard = self.sessions.read().ok()?;
        guard
            .get(session_id)
            .filter(|s| s.expires_at > now)
            .cloned()
    }

    fn add_client(&self, session_id: &str, client_id: &str) {
        if let Ok(mut guard) = self.sessions.write()
            && let Some(session) = guard.get_mut(session_id)
        {
            session.client_ids.insert(client_id.to_owned());
        }
    }

    fn remove(&self, session_id: &str) -> Option<UserSession> {
        self.sessions.write().ok()?.remove(session_id)
    }

    fn query(&self, filter: &SessionFilter, now: i64) -> Vec<UserSession> {
        let Ok(guard) = self.sessions.read() else {
            return Vec::new();
        };
        guard
            .values()
            .filter(|s| s.expires_at > now && Self::matches(s, filter))
            .cloned()
            .collect()
    }

    fn remove_all(&self, filter: &SessionFilter) -> Vec<UserSession> {
        let Ok(mut guard) = self.sessions.write() else {
            return Vec::new();
        };
        let removed: Vec<UserSession> = guard
            .values()
            .filter(|s| Self::matches(s, filter))
            .cloned()
            .collect();
        guard.retain(|_, s| !Self::matches(s, filter));
        removed
    }
}

/// Bounded replay cache for DPoP `jti`s, `private_key_jwt` `jti`s, and stateless DPoP nonces.
const MAX_REPLAY_ENTRIES: usize = 65_536;

pub struct DpopReplayCache {
    seen_jtis: RwLock<HashMap<String, i64>>,
    nonce_secret: String,
}

impl Default for DpopReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DpopReplayCache {
    pub fn new() -> Self {
        Self {
            seen_jtis: RwLock::new(HashMap::new()),
            nonce_secret: random_hex(32),
        }
    }

    /// Checks and records `jti` uniqueness for a DPoP key thumbprint (`jkt`). Returns `false` if replayed.
    pub fn check_and_record_jti(&self, jkt: &str, jti: &str, now: i64, ttl_seconds: i64) -> bool {
        self.record_unique_key(format!("dpop:{jkt}:{jti}"), now, ttl_seconds)
    }

    /// Checks and records `jti` uniqueness for a `private_key_jwt` client assertion. Returns `false` if replayed.
    pub fn check_and_record_assertion_jti(
        &self,
        client_id: &str,
        jti: &str,
        now: i64,
        ttl_seconds: i64,
    ) -> bool {
        self.record_unique_key(format!("assertion:{client_id}:{jti}"), now, ttl_seconds)
    }

    fn record_unique_key(&self, key: String, now: i64, ttl_seconds: i64) -> bool {
        let Ok(mut guard) = self.seen_jtis.write() else {
            return false;
        };
        if let Some(&exp) = guard.get(&key)
            && exp > now
        {
            return false;
        }
        if guard.len() >= 4096 {
            guard.retain(|_, exp| *exp > now);
        }
        if guard.len() >= MAX_REPLAY_ENTRIES {
            let evict_count = (guard.len() - MAX_REPLAY_ENTRIES) + (MAX_REPLAY_ENTRIES / 16).max(1);
            let mut entries: Vec<(String, i64)> = guard.iter().map(|(k, &v)| (k.clone(), v)).collect();
            entries.sort_by_key(|(_, exp)| *exp);
            for (k, _) in entries.into_iter().take(evict_count) {
                guard.remove(&k);
            }
        }
        guard.insert(key, now + ttl_seconds);
        true
    }

    pub fn issue_nonce(&self, now: i64) -> String {
        let bucket = now / 300;
        self.nonce_for_bucket(bucket)
    }

    pub fn validate_nonce(&self, nonce: &str, now: i64) -> bool {
        let bucket = now / 300;
        constant_time_eq(nonce.as_bytes(), self.nonce_for_bucket(bucket).as_bytes())
            || constant_time_eq(nonce.as_bytes(), self.nonce_for_bucket(bucket - 1).as_bytes())
    }

    fn nonce_for_bucket(&self, bucket: i64) -> String {
        sha256_base64url(&format!("{}:{bucket}", self.nonce_secret))
    }
}

#[allow(dead_code)]
fn _assert_arc_send_sync() {
    fn check<T: Send + Sync>() {}
    check::<Arc<InMemorySessionStore>>();
}
