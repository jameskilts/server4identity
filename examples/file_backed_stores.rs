mod common;

use common::{HttpClient, TempDir, basic_auth_header, mount_login_consent_ui, pkce_pair};
use identity_server::{
    ApiResource, ApiScope, BoxFuture, Client, ClientStore, Error, GrantFilter, GrantType,
    IdentityResource, IdentityServer, PersistedGrant, PersistedGrantStore, ProfileDataContext,
    ProfileService, ResourceOwnerPasswordValidator, ResourceStore, Resources, ScimPatchRequest,
    ScimUser, Subject, TestUser, UserStore,
    crypto::{constant_time_eq, random_hex},
    util::{encode_form_urlencoded, parse_form_urlencoded},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

/// Custom JSON-file-backed implementations of `ClientStore`, `ResourceStore`,
/// `PersistedGrantStore`, and `UserStore` (+ `ProfileService` + `ResourceOwnerPasswordValidator`):
/// - Provisions users via SCIM 2.0 (`POST /scim/v2/Users`) and persists them to disk
/// - Survives complete server restart: Server #2 reloads clients, resources, grants, and users
/// - Exercises SCIM `PATCH` updates and verifies deactivated users cannot authenticate
fn main() {
    let tmp = TempDir::new("idsrv_file_stores");
    let data_dir = tmp.path().to_path_buf();

    let seed_clients = vec![
        Client::confidential("scim-admin", "admin-secret")
            .grant_types([GrantType::ClientCredentials])
            .scopes(["scim.write"]),
        Client::confidential("webapp", "webapp-secret")
            .grant_types([GrantType::AuthorizationCode, GrantType::ResourceOwnerPassword])
            .redirect_uris(["http://localhost:5002/auth/callback"])
            .scopes(["openid", "profile", "email", "orders.read"])
            .allow_offline_access(true),
    ];
    let seed_resources = StoredResources {
        identity_resources: IdentityResource::standard_all(),
        api_scopes: vec![
            ApiScope::new("orders.read").display_name("Read Orders"),
            ApiScope::new("scim.write").display_name("Directory Provisioning"),
        ],
        api_resources: vec![
            ApiResource::new("orders-api", ["orders.read"]),
            ApiResource::new("scim-api", ["scim.write"]),
        ],
    };
    let seed_users = vec![
        TestUser::new("alice", "alice-pw")
            .subject_id("alice-1")
            .claim("name", "Alice Smith")
            .claim("email", "alice@example.com"),
    ];

    write_json(&data_dir.join("clients.json"), &seed_clients).unwrap();
    write_json(&data_dir.join("resources.json"), &seed_resources).unwrap();
    write_json(&data_dir.join("users.json"), &seed_users).unwrap();

    // -------------------------------------------------------------------------
    // Phase 1: Server #1 provisions `sam` via SCIM and persists a refresh token
    // -------------------------------------------------------------------------
    let (sam_id, persisted_refresh_token) = {
        let srv1 = build_server_from_disk(&data_dir);
        let app1 = mount_login_consent_ui(
            srv1.app(),
            srv1.interaction(),
            seed_users[0].to_subject(),
            false,
        );
        let handle1 = app1.bind("127.0.0.1:0").unwrap().spawn().unwrap();
        let base1 = handle1.base_url();

        let mut http = HttpClient::stateless();
        let admin_auth = basic_auth_header("scim-admin", "admin-secret");
        let admin_token = http
            .post_form(
                &format!("{base1}/connect/token"),
                &[("Authorization", &admin_auth)],
                &[("grant_type", "client_credentials"), ("scope", "scim.write")],
            )
            .json()["access_token"]
            .as_str()
            .unwrap()
            .to_owned();

        let scim_create = http.post_json(
            &format!("{base1}/scim/v2/Users"),
            &[("Authorization", &format!("Bearer {admin_token}"))],
            &json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "userName": "sam",
                "displayName": "Sam Rivera",
                "emails": [{ "value": "sam@example.com", "primary": true }],
                "active": true,
                "password": "sam-initial-password"
            }),
        );
        assert_eq!(scim_create.status, 201);
        let sam_id = scim_create.json()["id"].as_str().unwrap().to_owned();
        println!("[1] Server #1 provisioned SCIM user 'sam' (id={sam_id}) -> persisted to users.json");

        let webapp_auth = basic_auth_header("webapp", "webapp-secret");
        let sam_tok = http
            .post_form(
                &format!("{base1}/connect/token"),
                &[("Authorization", &webapp_auth)],
                &[
                    ("grant_type", "password"),
                    ("username", "sam"),
                    ("password", "sam-initial-password"),
                    ("scope", "openid profile email orders.read offline_access"),
                ],
            )
            .json();
        let refresh_token = sam_tok["refresh_token"].as_str().unwrap().to_owned();
        println!("[2] Server #1 issued refresh_token for 'sam' -> persisted to grants.json");

        (sam_id, refresh_token)
    };

    // -------------------------------------------------------------------------
    // Phase 2: Fresh Server #2 boots purely from disk files
    // -------------------------------------------------------------------------
    let srv2 = build_server_from_disk(&data_dir);
    let app2 = mount_login_consent_ui(
        srv2.app(),
        srv2.interaction(),
        seed_users[0].to_subject(),
        false,
    );
    let handle2 = app2.bind("127.0.0.1:0").unwrap().spawn().unwrap();
    let base2 = handle2.base_url();
    let mut http = HttpClient::stateless();

    let webapp_auth = basic_auth_header("webapp", "webapp-secret");
    let refresh_resp = http.post_form(
        &format!("{base2}/connect/token"),
        &[("Authorization", &webapp_auth)],
        &[("grant_type", "refresh_token"), ("refresh_token", &persisted_refresh_token)],
    );
    assert_eq!(refresh_resp.status, 200, "refresh after restart failed: {}", refresh_resp.text());
    println!("[3] Server #2 reloaded all stores from disk and refreshed 'sam' token");

    let admin_auth = basic_auth_header("scim-admin", "admin-secret");
    let admin_tok2 = http
        .post_form(
            &format!("{base2}/connect/token"),
            &[("Authorization", &admin_auth)],
            &[("grant_type", "client_credentials"), ("scope", "scim.write")],
        )
        .json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Update displayName via SCIM PATCH
    let patch_name = http.patch_json(
        &format!("{base2}/scim/v2/Users/{sam_id}"),
        &[("Authorization", &format!("Bearer {admin_tok2}"))],
        &json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "path": "displayName", "value": "Samuel Rivera" }]
        }),
    );
    assert_eq!(patch_name.status, 200);
    assert_eq!(patch_name.json()["displayName"], "Samuel Rivera");

    // Deactivate `sam` via SCIM PATCH and confirm password grant fails afterwards
    let patch_disable = http.patch_json(
        &format!("{base2}/scim/v2/Users/{sam_id}"),
        &[("Authorization", &format!("Bearer {admin_tok2}"))],
        &json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "path": "active", "value": false }]
        }),
    );
    assert_eq!(patch_disable.status, 200);
    assert_eq!(patch_disable.json()["active"], false);

    let disabled_login = http.post_form(
        &format!("{base2}/connect/token"),
        &[("Authorization", &webapp_auth)],
        &[
            ("grant_type", "password"),
            ("username", "sam"),
            ("password", "sam-initial-password"),
            ("scope", "orders.read"),
        ],
    );
    assert_eq!(disabled_login.status, 400);
    println!("[4] SCIM PATCH updated 'sam' and rejected login once deactivated");

    // Run Authorization Code + PKCE using persisted ClientStore on Server #2
    let mut browser = HttpClient::with_cookies();
    let (verifier, challenge) = pkce_pair("file-store-pkce-verifier-01234567890123456789");
    let auth_url = format!(
        "{base2}/connect/authorize?{}",
        encode_form_urlencoded([
            ("client_id", "webapp"),
            ("redirect_uri", "http://localhost:5002/auth/callback"),
            ("response_type", "code"),
            ("scope", "openid profile orders.read"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ])
    );
    let cb_resp = browser.follow_auth_redirects(&base2, &auth_url);
    let code = parse_form_urlencoded(cb_resp.header("location").unwrap().split_once('?').unwrap().1)
        .remove("code")
        .unwrap();
    let code_tok = http.post_form(
        &format!("{base2}/connect/token"),
        &[("Authorization", &webapp_auth)],
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", "http://localhost:5002/auth/callback"),
            ("code_verifier", &verifier),
        ],
    );
    assert_eq!(code_tok.status, 200);
    println!("[5] Authorization Code + PKCE flow succeeded using persisted stores");
}

fn build_server_from_disk(dir: &Path) -> IdentityServer {
    let client_store = Arc::new(FileClientStore::load(dir.join("clients.json")).unwrap());
    let resource_store = Arc::new(FileResourceStore::load(dir.join("resources.json")).unwrap());
    let grant_store = Arc::new(FileGrantStore::load(dir.join("grants.json")).unwrap());
    let user_store = Arc::new(FileUserStore::load(dir.join("users.json")).unwrap());

    IdentityServer::builder()
        .with_developer_signing_key()
        .with_client_store(client_store)
        .with_resource_store(resource_store)
        .with_persisted_grant_store(grant_store)
        .with_user_store(user_store)
        .with_scim_scope("scim.write")
        .build()
        .expect("build server from disk stores")
}

// -----------------------------------------------------------------------------
// JSON File-Backed Store Trait Implementations
// -----------------------------------------------------------------------------

fn read_json_or<T: DeserializeOwned>(path: &Path, default: impl FnOnce() -> T) -> Result<T, Error> {
    if !path.exists() {
        return Ok(default());
    }
    let bytes = fs::read(path).map_err(|e| Error::Store(e.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|e| Error::Store(e.to_string()))
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), Error> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| Error::Store(e.to_string()))?;
    fs::write(path, bytes).map_err(|e| Error::Store(e.to_string()))
}

struct FileClientStore {
    clients: HashMap<String, Client>,
}

impl FileClientStore {
    fn load(path: PathBuf) -> Result<Self, Error> {
        let list: Vec<Client> = read_json_or(&path, Vec::new)?;
        let mut clients = HashMap::new();
        for c in list {
            c.validate()?;
            clients.insert(c.client_id.clone(), c);
        }
        Ok(Self { clients })
    }
}

impl ClientStore for FileClientStore {
    fn find_client_by_id<'a>(&'a self, client_id: &'a str) -> BoxFuture<'a, Result<Option<Client>, Error>> {
        Box::pin(async move { Ok(self.clients.get(client_id).cloned()) })
    }
}

#[derive(Default, Serialize, Deserialize)]
struct StoredResources {
    identity_resources: Vec<IdentityResource>,
    api_scopes: Vec<ApiScope>,
    api_resources: Vec<ApiResource>,
}

struct FileResourceStore {
    data: StoredResources,
}

impl FileResourceStore {
    fn load(path: PathBuf) -> Result<Self, Error> {
        Ok(Self {
            data: read_json_or(&path, StoredResources::default)?,
        })
    }
}

impl ResourceStore for FileResourceStore {
    fn find_identity_resources_by_scope<'a>(
        &'a self,
        scopes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<IdentityResource>, Error>> {
        Box::pin(async move {
            let set: HashSet<&str> = scopes.iter().map(String::as_str).collect();
            Ok(self
                .data
                .identity_resources
                .iter()
                .filter(|r| r.enabled && set.contains(r.name.as_str()))
                .cloned()
                .collect())
        })
    }

    fn find_api_scopes_by_name<'a>(&'a self, scopes: &'a [String]) -> BoxFuture<'a, Result<Vec<ApiScope>, Error>> {
        Box::pin(async move {
            let set: HashSet<&str> = scopes.iter().map(String::as_str).collect();
            Ok(self
                .data
                .api_scopes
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
            Ok(self
                .data
                .api_resources
                .iter()
                .filter(|r| r.enabled && r.scopes.iter().any(|s| set.contains(s.as_str())))
                .cloned()
                .collect())
        })
    }

    fn find_api_resource_by_name<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Option<ApiResource>, Error>> {
        Box::pin(async move {
            Ok(self
                .data
                .api_resources
                .iter()
                .find(|r| r.enabled && r.name == name)
                .cloned())
        })
    }

    fn get_all_enabled_resources(&self) -> BoxFuture<'_, Result<Resources, Error>> {
        Box::pin(async move {
            Ok(Resources {
                identity_resources: self.data.identity_resources.iter().filter(|r| r.enabled).cloned().collect(),
                api_resources: self.data.api_resources.iter().filter(|r| r.enabled).cloned().collect(),
                api_scopes: self.data.api_scopes.iter().filter(|s| s.enabled).cloned().collect(),
                offline_access: false,
            })
        })
    }
}

struct FileGrantStore {
    path: PathBuf,
    grants: RwLock<HashMap<String, PersistedGrant>>,
}

impl FileGrantStore {
    fn load(path: PathBuf) -> Result<Self, Error> {
        let grants = read_json_or(&path, HashMap::new)?;
        Ok(Self {
            path,
            grants: RwLock::new(grants),
        })
    }

    fn matches(g: &PersistedGrant, f: &GrantFilter) -> bool {
        f.subject_id.as_ref().is_none_or(|s| g.subject_id.as_deref() == Some(s.as_str()))
            && f.session_id.as_ref().is_none_or(|s| g.session_id.as_deref() == Some(s.as_str()))
            && f.client_id.as_ref().is_none_or(|c| &g.client_id == c)
            && f.grant_type.as_ref().is_none_or(|t| &g.grant_type == t)
    }
}

impl PersistedGrantStore for FileGrantStore {
    fn store(&self, grant: PersistedGrant) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            let mut g = self.grants.write().unwrap();
            g.insert(grant.key.clone(), grant);
            write_json(&self.path, &*g)
        })
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<PersistedGrant>, Error>> {
        Box::pin(async move { Ok(self.grants.read().unwrap().get(key).cloned()) })
    }

    fn consume<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<PersistedGrant>, Error>> {
        Box::pin(async move {
            let mut g = self.grants.write().unwrap();
            let removed = g.remove(key);
            write_json(&self.path, &*g)?;
            Ok(removed)
        })
    }

    fn get_all<'a>(&'a self, filter: &'a GrantFilter) -> BoxFuture<'a, Result<Vec<PersistedGrant>, Error>> {
        Box::pin(async move {
            Ok(self
                .grants
                .read()
                .unwrap()
                .values()
                .filter(|g| Self::matches(g, filter))
                .cloned()
                .collect())
        })
    }

    fn remove<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            let mut g = self.grants.write().unwrap();
            g.remove(key);
            write_json(&self.path, &*g)
        })
    }

    fn remove_all<'a>(&'a self, filter: &'a GrantFilter) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            let mut g = self.grants.write().unwrap();
            g.retain(|_, v| !Self::matches(v, filter));
            write_json(&self.path, &*g)
        })
    }
}

struct FileUserStore {
    path: PathBuf,
    users: RwLock<Vec<TestUser>>,
}

impl FileUserStore {
    fn load(path: PathBuf) -> Result<Self, Error> {
        let users = read_json_or(&path, Vec::new)?;
        Ok(Self {
            path,
            users: RwLock::new(users),
        })
    }

    fn to_scim(u: &TestUser) -> ScimUser {
        let emails = u
            .claims
            .get("email")
            .and_then(|v| v.as_str())
            .map(|e| {
                vec![identity_server::ScimEmail {
                    value: e.to_owned(),
                    primary: Some(true),
                }]
            })
            .unwrap_or_default();
        ScimUser {
            schemas: vec!["urn:ietf:params:scim:schemas:core:2.0:User".into()],
            id: Some(u.subject_id.clone()),
            user_name: u.username.clone(),
            display_name: u.claims.get("name").and_then(|v| v.as_str()).map(str::to_owned),
            name: None,
            emails,
            active: u.is_active,
            password: None,
        }
    }
}

impl ResourceOwnerPasswordValidator for FileUserStore {
    fn validate<'a>(&'a self, username: &'a str, password: &'a str) -> BoxFuture<'a, Result<Option<Subject>, Error>> {
        Box::pin(async move {
            let users = self.users.read().unwrap();
            Ok(users
                .iter()
                .find(|u| {
                    u.is_active
                        && u.username == username
                        && constant_time_eq(u.password.as_bytes(), password.as_bytes())
                })
                .map(TestUser::to_subject))
        })
    }
}

impl ProfileService for FileUserStore {
    fn get_profile_data<'a>(
        &'a self,
        context: &'a ProfileDataContext,
    ) -> BoxFuture<'a, Result<BTreeMap<String, Value>, Error>> {
        Box::pin(async move {
            let users = self.users.read().unwrap();
            let src = users
                .iter()
                .find(|u| u.subject_id == context.subject.subject_id)
                .map(|u| &u.claims)
                .unwrap_or(&context.subject.claims);
            let mut out = BTreeMap::new();
            for k in &context.requested_claim_types {
                if let Some(v) = src.get(k) {
                    out.insert(k.clone(), v.clone());
                }
            }
            Ok(out)
        })
    }
}

impl UserStore for FileUserStore {
    fn list_users<'a>(&'a self, username_filter: Option<&'a str>) -> BoxFuture<'a, Result<Vec<ScimUser>, Error>> {
        Box::pin(async move {
            Ok(self
                .users
                .read()
                .unwrap()
                .iter()
                .filter(|u| username_filter.is_none_or(|f| u.username == f))
                .map(Self::to_scim)
                .collect())
        })
    }

    fn get_user<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<ScimUser>, Error>> {
        Box::pin(async move {
            Ok(self.users.read().unwrap().iter().find(|u| u.subject_id == id).map(Self::to_scim))
        })
    }

    fn create_user(&self, user: ScimUser) -> BoxFuture<'_, Result<ScimUser, Error>> {
        Box::pin(async move {
            let mut users = self.users.write().unwrap();
            let mut claims = BTreeMap::new();
            if let Some(dn) = user.display_name {
                claims.insert("name".into(), Value::String(dn));
            }
            if let Some(em) = user.emails.first() {
                claims.insert("email".into(), Value::String(em.value.clone()));
            }
            let tu = TestUser {
                subject_id: user.id.unwrap_or_else(|| random_hex(12)),
                username: user.user_name,
                password: user.password.unwrap_or_default(),
                is_active: user.active,
                claims,
            };
            let created = Self::to_scim(&tu);
            users.push(tu);
            write_json(&self.path, &*users)?;
            Ok(created)
        })
    }

    fn replace_user<'a>(&'a self, id: &'a str, user: ScimUser) -> BoxFuture<'a, Result<Option<ScimUser>, Error>> {
        Box::pin(async move {
            let mut users = self.users.write().unwrap();
            let Some(existing) = users.iter_mut().find(|u| u.subject_id == id) else {
                return Ok(None);
            };
            existing.username = user.user_name;
            existing.is_active = user.active;
            if let Some(dn) = user.display_name {
                existing.claims.insert("name".into(), Value::String(dn));
            }
            let res = Self::to_scim(existing);
            write_json(&self.path, &*users)?;
            Ok(Some(res))
        })
    }

    fn patch_user<'a>(&'a self, id: &'a str, patch: ScimPatchRequest) -> BoxFuture<'a, Result<Option<ScimUser>, Error>> {
        Box::pin(async move {
            let mut users = self.users.write().unwrap();
            let Some(user) = users.iter_mut().find(|u| u.subject_id == id) else {
                return Ok(None);
            };
            for op in patch.operations {
                match op.path.as_deref() {
                    Some("displayName") => {
                        if let Some(s) = op.value.as_str() {
                            user.claims.insert("name".into(), Value::String(s.to_owned()));
                        }
                    }
                    Some("active") => {
                        if let Some(b) = op.value.as_bool() {
                            user.is_active = b;
                        }
                    }
                    _ => {}
                }
            }
            let res = Self::to_scim(user);
            write_json(&self.path, &*users)?;
            Ok(Some(res))
        })
    }

    fn delete_user<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool, Error>> {
        Box::pin(async move {
            let mut users = self.users.write().unwrap();
            let before = users.len();
            users.retain(|u| u.subject_id != id);
            let changed = users.len() != before;
            if changed {
                write_json(&self.path, &*users)?;
            }
            Ok(changed)
        })
    }
}
