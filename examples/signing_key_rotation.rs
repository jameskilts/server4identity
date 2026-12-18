mod common;

use common::{HttpClient, TempDir, basic_auth_header, verify_jwt_with_jwks};
use identity_server::{
    ApiResource, ApiScope, AutomaticKeyManager, BoxFuture, Client, Error, GrantType,
    IdentityServer, JwkSet, SigningAlgorithm, SigningKey, SigningKeyStore,
    util::{b64_decode, b64_encode, now_unix},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{fs, path::PathBuf, sync::Arc};

/// Persistent signing key ring and zero-downtime key rotation:
/// - Custom `SigningKeyStore` storing PKCS#8 EC private keys on disk
/// - Restart continuity: Server #2 reloads the same `kid` and verifies tokens issued before restart
/// - Zero-downtime rotation: new primary key signs fresh tokens while retired keys remain in JWKS
/// - Rogue-key rejection & built-in `AutomaticKeyManager` rotation
fn main() {
    let tmp = TempDir::new("idsrv_key_ring");
    let key_file = tmp.path().join("signing_keys.json");

    // -------------------------------------------------------------------------
    // Part 1: Disk-Persisted Key Ring Across Server Restarts
    // -------------------------------------------------------------------------
    let key_store1 = Arc::new(FileSystemSigningKeyStore::open(key_file.clone()).unwrap());
    let server1 = IdentityServer::builder()
        .with_signing_key_store(key_store1)
        .with_api_scopes([ApiScope::new("orders.read")])
        .with_api_resources([ApiResource::new("orders-api", ["orders.read"])])
        .with_clients([
            Client::confidential("billing-worker", "worker-secret")
                .grant_types([GrantType::ClientCredentials])
                .scopes(["orders.read"]),
        ])
        .build()
        .unwrap();

    let h1 = server1.bind("127.0.0.1:0").unwrap().spawn().unwrap();
    let mut http = HttpClient::stateless();
    let auth = basic_auth_header("billing-worker", "worker-secret");

    let jwt1 = http
        .post_form(
            &format!("{}/connect/token", h1.base_url()),
            &[("Authorization", &auth)],
            &[("grant_type", "client_credentials"), ("scope", "orders.read")],
        )
        .json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let jwks1: JwkSet = serde_json::from_value(
        http.get(&format!("{}/.well-known/openid-configuration/jwks", h1.base_url()))
            .json(),
    )
    .unwrap();
    let (hdr1, _) = verify_jwt_with_jwks(&jwt1, &jwks1).unwrap();
    let kid1 = hdr1.kid.expect("kid1");
    println!("[1] Server #1 generated & persisted ES256 key to disk (kid={kid1})");
    drop(h1);
    drop(server1);

    // Server #2 loads the exact same key ring from disk
    let key_store2 = Arc::new(FileSystemSigningKeyStore::open(key_file).unwrap());
    let server2 = IdentityServer::builder()
        .with_signing_key_store(key_store2.clone())
        .with_api_scopes([ApiScope::new("orders.read")])
        .with_api_resources([ApiResource::new("orders-api", ["orders.read"])])
        .with_clients([
            Client::confidential("billing-worker", "worker-secret")
                .grant_types([GrantType::ClientCredentials])
                .scopes(["orders.read"]),
        ])
        .build()
        .unwrap();
    let h2 = server2.bind("127.0.0.1:0").unwrap().spawn().unwrap();
    let jwks2: JwkSet = serde_json::from_value(
        http.get(&format!("{}/.well-known/openid-configuration/jwks", h2.base_url()))
            .json(),
    )
    .unwrap();
    assert!(verify_jwt_with_jwks(&jwt1, &jwks2).is_ok());
    println!("[2] Server #2 reloaded key ring and verified pre-restart token");

    // Rotate key: `kid2` becomes active signing key while `kid1` stays published for grace window
    let kid2 = key_store2.rotate().unwrap();
    let jwt2 = http
        .post_form(
            &format!("{}/connect/token", h2.base_url()),
            &[("Authorization", &auth)],
            &[("grant_type", "client_credentials"), ("scope", "orders.read")],
        )
        .json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let jwks_rotated: JwkSet = serde_json::from_value(
        http.get(&format!("{}/.well-known/openid-configuration/jwks", h2.base_url()))
            .json(),
    )
    .unwrap();
    assert_eq!(jwks_rotated.keys.len(), 2);
    let (hdr2, _) = verify_jwt_with_jwks(&jwt2, &jwks_rotated).unwrap();
    assert_eq!(hdr2.kid.as_deref(), Some(kid2.as_str()));
    assert!(verify_jwt_with_jwks(&jwt1, &jwks_rotated).is_ok());

    // Rogue JWT signed by an untrusted key must be rejected against published JWKS
    let rogue_key = SigningKey::generate_es256().unwrap();
    let forged_jwt = rogue_key
        .sign_jwt("at+jwt", &json!({ "sub": "forged", "exp": now_unix() + 60 }))
        .unwrap();
    assert!(verify_jwt_with_jwks(&forged_jwt, &jwks_rotated).is_err());
    println!("[3] Key rotated (kid={kid2}); JWKS validates jwt1 & jwt2 and rejects untrusted key");

    // -------------------------------------------------------------------------
    // Part 2: Built-in `AutomaticKeyManager`
    // -------------------------------------------------------------------------
    let auto_mgr = Arc::new(AutomaticKeyManager::new(SigningAlgorithm::ES256, 3600, 7200).unwrap());
    let rotated_key = auto_mgr.rotate_now().unwrap();
    let auto_server = IdentityServer::builder()
        .with_signing_key_store(auto_mgr)
        .with_api_scopes([ApiScope::new("orders.read")])
        .with_clients([
            Client::confidential("billing-worker", "worker-secret")
                .grant_types([GrantType::ClientCredentials])
                .scopes(["orders.read"]),
        ])
        .build()
        .unwrap();
    let h3 = auto_server.bind("127.0.0.1:0").unwrap().spawn().unwrap();
    let auto_jwks: JwkSet = serde_json::from_value(
        http.get(&format!("{}/.well-known/openid-configuration/jwks", h3.base_url()))
            .json(),
    )
    .unwrap();
    assert_eq!(auto_jwks.keys.len(), 2);
    assert_eq!(auto_jwks.keys[0].kid.as_deref(), Some(rotated_key.kid()));
    println!("[4] Built-in AutomaticKeyManager rotated keys cleanly in JWKS");
}

#[derive(Serialize, Deserialize)]
struct PersistedKeyRecord {
    kid: String,
    alg: SigningAlgorithm,
    pkcs8_der_b64: String,
    created_at: i64,
}

struct FileSystemSigningKeyStore {
    path: PathBuf,
}

impl FileSystemSigningKeyStore {
    fn open(path: PathBuf) -> Result<Self, Error> {
        let store = Self { path };
        if !store.path.exists() {
            store.rotate()?;
        }
        Ok(store)
    }

    fn rotate(&self) -> Result<String, Error> {
        let mut records = self.read_records()?;
        let new_key = SigningKey::generate_es256()?;
        let kid = new_key.kid().to_owned();
        let der = new_key.to_pkcs8_der()?;
        records.insert(
            0,
            PersistedKeyRecord {
                kid: kid.clone(),
                alg: new_key.alg(),
                pkcs8_der_b64: b64_encode(&der),
                created_at: now_unix(),
            },
        );
        records.truncate(3);
        let json = serde_json::to_vec_pretty(&records).map_err(|e| Error::Store(e.to_string()))?;
        fs::write(&self.path, json).map_err(|e| Error::Store(e.to_string()))?;
        Ok(kid)
    }

    fn read_records(&self) -> Result<Vec<PersistedKeyRecord>, Error> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let bytes = fs::read(&self.path).map_err(|e| Error::Store(e.to_string()))?;
        serde_json::from_slice(&bytes).map_err(|e| Error::Store(e.to_string()))
    }
}

impl SigningKeyStore for FileSystemSigningKeyStore {
    fn get_signing_keys(&self) -> BoxFuture<'_, Result<Vec<SigningKey>, Error>> {
        Box::pin(async move {
            let records = self.read_records()?;
            let mut keys = Vec::with_capacity(records.len());
            for rec in records {
                let der = b64_decode(&rec.pkcs8_der_b64)?;
                keys.push(SigningKey::from_ec_pkcs8_der(&der, rec.alg, rec.kid)?);
            }
            Ok(keys)
        })
    }
}
