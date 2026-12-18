use axum::{
    Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use chrono::Utc;
use identity_server::{
    AccessTokenType, ApiResource, ApiScope, Client, ClientStore, ConsentResponse, Error,
    ExtensionGrantContext, ExtensionGrantResult, ExtensionGrantValidator, GrantType,
    IdentityResource, IdentityServer, InMemorySigningKeyStore, InteractionService, Jwk, JwkSet,
    ProtocolError, Secret, SigningAlgorithm, SigningKey, Subject, TestUser, create_hash_claim,
};
use reqwest::redirect::Policy;
use ring::digest;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};
use tokio::sync::Mutex;
use url::Url;

#[derive(Clone, Default)]
struct TestUiBehavior {
    deny_consent: bool,
    login_subject_id: String,
    remember_consent: bool,
}

#[derive(Clone)]
struct HarnessState {
    interaction: InteractionService,
    behavior: Arc<Mutex<TestUiBehavior>>,
}

#[derive(Deserialize)]
struct TestLoginQuery {
    #[serde(rename = "returnUrl")]
    return_url: String,
}

async fn test_login(
    State(st): State<HarnessState>,
    Query(q): Query<TestLoginQuery>,
) -> impl IntoResponse {
    let behavior = st.behavior.lock().await.clone();
    let sub = Subject::new(behavior.login_subject_id)
        .claim("name", "Alice Smith")
        .claim("email", "alice@example.com")
        .claim("role", "admin");
    let cookies = st.interaction.sign_in(sub).expect("sign_in");
    let mut headers = HeaderMap::new();
    cookies.apply(&mut headers);
    headers.insert(header::LOCATION, q.return_url.parse().unwrap());
    (StatusCode::FOUND, headers)
}

async fn test_consent(
    State(st): State<HarnessState>,
    Query(q): Query<TestLoginQuery>,
) -> impl IntoResponse {
    let behavior = st.behavior.lock().await.clone();
    let ctx = st
        .interaction
        .get_authorization_context(&q.return_url)
        .await
        .expect("get_authorization_context")
        .expect("context should exist");
    let resp = if behavior.deny_consent {
        ConsentResponse::deny()
    } else {
        ConsentResponse {
            scopes_consented: ctx.scopes,
            remember_consent: behavior.remember_consent,
        }
    };
    st.interaction
        .grant_consent(&q.return_url, Some(&behavior.login_subject_id), resp)
        .await
        .expect("grant_consent");
    Redirect::to(&q.return_url)
}

async fn test_logout(
    State(st): State<HarnessState>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let logout_id = q.get("logoutId").cloned().unwrap_or_default();
    let ctx = st
        .interaction
        .get_logout_context(&logout_id)
        .await
        .expect("get_logout_context")
        .expect("logout context should exist");

    let mut headers = HeaderMap::new();
    if let Some(sid) = &ctx.session_id {
        let cookies = st.interaction.sign_out(sid);
        cookies.apply(&mut headers);
    }
    let callback = format!("/connect/endsession/callback?endSessionId={logout_id}");
    headers.insert(header::LOCATION, callback.parse().unwrap());
    (StatusCode::FOUND, headers)
}

async fn test_error(
    State(st): State<HarnessState>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let error_id = q.get("errorId").cloned().unwrap_or_default();
    let msg = st
        .interaction
        .get_error_context(&error_id)
        .await
        .expect("get_error_context");
    match msg {
        Some(m) => (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({
                "error": m.error,
                "error_description": m.error_description,
                "client_id": m.client_id,
            })),
        ),
        None => (
            StatusCode::NOT_FOUND,
            axum::Json(json!({ "error": "missing_error" })),
        ),
    }
}

async fn test_device(Query(q): Query<HashMap<String, String>>) -> impl IntoResponse {
    let code = q.get("userCode").cloned().unwrap_or_default();
    Html(format!("Device verification for {code}"))
}

async fn spawn_server(
    server: IdentityServer,
    behavior: TestUiBehavior,
) -> (String, IdentityServer, Arc<Mutex<TestUiBehavior>>) {
    let behavior = Arc::new(Mutex::new(behavior));
    let hs = HarnessState {
        interaction: server.interaction(),
        behavior: Arc::clone(&behavior),
    };

    let app = Router::new()
        .route("/account/login", get(test_login))
        .route("/consent", get(test_consent))
        .route("/account/logout", get(test_logout))
        .route("/home/error", get(test_error))
        .route("/device", get(test_device))
        .with_state(hs)
        .merge(server.router());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://{addr}"), server, behavior)
}

struct TokenExchangeExtensionGrant;

#[async_trait::async_trait]
impl ExtensionGrantValidator for TokenExchangeExtensionGrant {
    fn grant_type(&self) -> &str {
        "urn:ietf:params:oauth:grant-type:token-exchange"
    }

    async fn validate(
        &self,
        context: &ExtensionGrantContext,
    ) -> Result<ExtensionGrantResult, ProtocolError> {
        let subject_token = context
            .params
            .get("subject_token")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProtocolError::invalid_request("missing subject_token"))?;
        if subject_token != "delegated-good-token" {
            return Err(ProtocolError::invalid_grant("invalid subject_token"));
        }
        let mut custom_claims = BTreeMap::new();
        custom_claims.insert("act".into(), json!({ "sub": "service-worker" }));
        Ok(ExtensionGrantResult {
            subject: Some(Subject::new("delegated-user-42")),
            custom_claims,
        })
    }
}

fn default_test_server(
    rsa_key: SigningKey,
    es256_key: SigningKey,
    client_jwk: Jwk,
) -> IdentityServer {
    IdentityServer::builder()
        .with_signing_key(rsa_key)
        .with_signing_key(es256_key)
        .configure_options(|o| {
            o.emit_static_audience_claim = true;
            o.device_flow.interval_seconds = 1;
        })
        .with_identity_resources(IdentityResource::standard_all())
        .with_api_scopes([
            ApiScope::new("api1").user_claims(["role"]),
            ApiScope::new("api2"),
        ])
        .with_api_resources([
            ApiResource::new("api1-res", ["api1"])
                .secret(Secret::sha256("api1-secret"))
                .user_claims(["role"]),
            ApiResource::new("api2-res", ["api2"]).secret(Secret::sha256("api2-secret")),
        ])
        .with_test_users([
            TestUser::new("alice", "Pass123$")
                .subject_id("alice-sub")
                .claim("name", "Alice Smith")
                .claim("email", "alice@example.com")
                .claim("email_verified", true)
                .claim("role", "admin"),
            TestUser::new("disabled_bob", "Pass123$")
                .subject_id("bob-sub")
                .active(false),
        ])
        .with_extension_grant(Arc::new(TokenExchangeExtensionGrant))
        .with_clients([
            Client::confidential("m2m-basic", "s3cr3t+with/special=chars")
                .grant_types([GrantType::ClientCredentials])
                .scopes(["api1"])
                .claim("tier", "gold")
                .cors_origins(["https://spa.example.com"]),
            Client::confidential("m2m-ref", "ref-secret")
                .grant_types([GrantType::ClientCredentials])
                .scopes(["api1", "api2"])
                .access_token_type(AccessTokenType::Reference),
            Client::public("pkce-spa")
                .grant_types([GrantType::AuthorizationCode])
                .redirect_uris(["http://localhost:9999/cb"])
                .post_logout_redirect_uris(["http://localhost:9999/logged-out"])
                .scopes(["openid", "profile", "email", "api1", "offline_access"])
                .require_pkce(true)
                .require_consent(true)
                .allow_offline_access(true)
                .cors_origins(["https://app.example.com"]),
            {
                let mut c = Client::confidential("hybrid-client", "hybrid-secret")
                    .grant_types([GrantType::Hybrid])
                    .redirect_uris(["http://localhost:9999/hybrid-cb"])
                    .post_logout_redirect_uris(["http://localhost:9999/post-logout"])
                    .scopes(["openid", "profile", "api1", "offline_access"])
                    .require_pkce(false)
                    .allow_offline_access(true);
                c.front_channel_logout_uri = Some("https://client.example.com/front-logout".into());
                c
            },
            Client::public("implicit-client")
                .grant_types([GrantType::Implicit])
                .redirect_uris(["http://localhost:9999/implicit-cb"])
                .scopes(["openid", "profile", "api1"])
                .allow_access_tokens_via_browser(true),
            Client::confidential("ropc-client", "ropc-secret")
                .grant_types([GrantType::ResourceOwnerPassword])
                .scopes(["openid", "profile", "api1", "offline_access"])
                .allow_offline_access(true),
            Client::confidential("device-client", "device-secret")
                .grant_types([GrantType::DeviceCode])
                .scopes(["openid", "api1", "offline_access"])
                .allow_offline_access(true),
            Client::confidential("token-exchange-client", "tx-secret")
                .grant_types([GrantType::Custom(
                    "urn:ietf:params:oauth:grant-type:token-exchange".into(),
                )])
                .scopes(["openid", "api1"]),
            Client {
                client_id: "jwt-assertion-client".into(),
                require_client_secret: true,
                client_secrets: vec![Secret::jwk(client_jwk)],
                allowed_grant_types: vec![GrantType::ClientCredentials],
                allowed_scopes: vec!["api1".into()],
                ..Default::default()
            },
            Client::confidential("ec-id-client", "ec-secret")
                .grant_types([GrantType::AuthorizationCode])
                .redirect_uris(["http://localhost:9999/ec-cb"])
                .scopes(["openid", "profile"])
                .require_pkce(false)
                .allowed_signing_algorithms([SigningAlgorithm::ES256]),
        ])
        .build()
        .expect("build server")
}

fn verify_with_jwks(jwks: &JwkSet, token: &str) -> Value {
    let hdr = identity_server::crypto::decode_jwt_header_unverified(token).expect("decode header");
    let key = jwks
        .keys
        .iter()
        .find(|k| k.kid == hdr.kid)
        .expect("matching kid in JWKS");
    let (_, claims) = key.verify_jwt(token).expect("JWT signature must verify");
    claims
}

fn pkce_s256(verifier: &str) -> String {
    let d = digest::digest(&digest::SHA256, verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(d.as_ref())
}

fn basic_header_url_encoded(id: &str, secret: &str) -> String {
    let enc_id: String = form_urlencoded::byte_serialize(id.as_bytes()).collect();
    let enc_sec: String = form_urlencoded::byte_serialize(secret.as_bytes()).collect();
    let raw = format!("{enc_id}:{enc_sec}");
    format!("Basic {}", STANDARD.encode(raw.as_bytes()))
}

fn http_no_redirect_with_cookies() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .cookie_store(true)
        .build()
        .unwrap()
}

/// Follow redirects within the IdentityServer host (login/consent), stopping once redirected to external `redirect_uri`.
async fn run_authorize_browser(
    http: &reqwest::Client,
    base_url: &str,
    authorize_url: &str,
) -> reqwest::Response {
    let mut current = authorize_url.to_owned();
    for _ in 0..10 {
        let resp = http.get(&current).send().await.expect("GET authorize step");
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            if loc.starts_with('/') {
                current = format!("{base_url}{loc}");
                continue;
            }
            if loc.starts_with(base_url) {
                current = loc;
                continue;
            }
            return resp;
        }
        return resp;
    }
    panic!("too many redirects in authorize test flow");
}

#[tokio::test]
async fn test_discovery_and_multi_key_jwks() {
    let rsa = SigningKey::generate_rsa(2048).unwrap().with_kid("rsa-1");
    let es = SigningKey::generate_es256().unwrap().with_kid("ec-1");
    let client_key = SigningKey::generate_es256().unwrap().with_kid("cli-1");
    let server = default_test_server(rsa, es, client_key.public_jwk().clone());
    let (base, _, _) = spawn_server(server, TestUiBehavior::default()).await;

    let http = reqwest::Client::new();
    let disco: Value = http
        .get(format!("{base}/.well-known/openid-configuration"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(disco["issuer"], base);
    assert_eq!(disco["token_endpoint"], format!("{base}/connect/token"));
    assert_eq!(
        disco["authorization_endpoint"],
        format!("{base}/connect/authorize")
    );
    assert_eq!(
        disco["userinfo_endpoint"],
        format!("{base}/connect/userinfo")
    );
    assert_eq!(
        disco["introspection_endpoint"],
        format!("{base}/connect/introspect")
    );
    assert_eq!(
        disco["revocation_endpoint"],
        format!("{base}/connect/revocation")
    );
    assert_eq!(
        disco["device_authorization_endpoint"],
        format!("{base}/connect/deviceauthorization")
    );
    assert_eq!(
        disco["end_session_endpoint"],
        format!("{base}/connect/endsession")
    );
    assert_eq!(
        disco["check_session_iframe"],
        format!("{base}/connect/checksession")
    );
    assert_eq!(disco["frontchannel_logout_supported"], true);
    assert_eq!(disco["backchannel_logout_supported"], true);

    let algs = disco["id_token_signing_alg_values_supported"]
        .as_array()
        .unwrap();
    assert!(algs.iter().any(|v| v == "RS256"));
    assert!(algs.iter().any(|v| v == "ES256"));

    let jwks: JwkSet = http
        .get(disco["jwks_uri"].as_str().unwrap())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(jwks.keys.len(), 2);
    assert!(jwks.keys.iter().any(|k| k.kty == "RSA" && k.kid.as_deref() == Some("rsa-1")));
    assert!(jwks.keys.iter().any(|k| k.kty == "EC" && k.kid.as_deref() == Some("ec-1")));
}

#[tokio::test]
async fn test_client_credentials_basic_post_and_private_key_jwt() {
    let rsa = SigningKey::generate_rsa(2048).unwrap();
    let es = SigningKey::generate_es256().unwrap();
    let client_key = SigningKey::generate_es256().unwrap().with_kid("cli-ec");
    let server = default_test_server(rsa, es, client_key.public_jwk().clone());
    let (base, server, _) = spawn_server(server, TestUiBehavior::default()).await;

    let http = reqwest::Client::new();
    let jwks: JwkSet = http
        .get(format!("{base}/.well-known/openid-configuration/jwks"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // 1. client_secret_basic with RFC 6749 URL-encoded special chars in secret
    let resp = http
        .post(format!("{base}/connect/token"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("m2m-basic", "s3cr3t+with/special=chars"),
        )
        .form(&[("grant_type", "client_credentials"), ("scope", "api1")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );
    let body: Value = resp.json().await.unwrap();
    let at = body["access_token"].as_str().unwrap();
    let hdr = identity_server::crypto::decode_jwt_header_unverified(at).unwrap();
    assert_eq!(hdr.typ.as_deref(), Some("at+jwt"));
    let claims = verify_with_jwks(&jwks, at);
    assert_eq!(claims["iss"], base);
    assert_eq!(claims["client_id"], "m2m-basic");
    assert_eq!(claims["scope"], "api1");
    assert_eq!(claims["client_tier"], "gold");
    let auds = claims["aud"].as_array().unwrap();
    assert!(auds.iter().any(|v| v == "api1-res"));
    assert!(auds.iter().any(|v| v.as_str() == Some(&format!("{base}/resources"))));

    // Server-side token validation helper
    let validated = server.validate_access_token(at, &base).await.unwrap();
    assert!(validated.is_active);
    assert_eq!(validated.client_id, "m2m-basic");

    // 2. client_secret_post
    let resp_post = http
        .post(format!("{base}/connect/token"))
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "m2m-basic"),
            ("client_secret", "s3cr3t+with/special=chars"),
            ("scope", "api1"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp_post.status(), StatusCode::OK);

    // 3. Reject multiple client auth methods simultaneously (RFC 6749 §2.3)
    let resp_both = http
        .post(format!("{base}/connect/token"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("m2m-basic", "s3cr3t+with/special=chars"),
        )
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "m2m-basic"),
            ("client_secret", "s3cr3t+with/special=chars"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp_both.status(), StatusCode::BAD_REQUEST);
    let err_both: Value = resp_both.json().await.unwrap();
    assert_eq!(err_both["error"], "invalid_client");

    // 4. Reject identity scope in client_credentials
    let resp_openid = http
        .post(format!("{base}/connect/token"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("m2m-basic", "s3cr3t+with/special=chars"),
        )
        .form(&[("grant_type", "client_credentials"), ("scope", "openid")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp_openid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        resp_openid.json::<Value>().await.unwrap()["error"],
        "invalid_scope"
    );

    // 5. private_key_jwt (RFC 7523)
    let now = Utc::now().timestamp();
    let assertion = client_key
        .sign_jwt(
            "JWT",
            &json!({
                "iss": "jwt-assertion-client",
                "sub": "jwt-assertion-client",
                "aud": format!("{base}/connect/token"),
                "jti": "unique-jti-1",
                "iat": now,
                "exp": now + 60,
            }),
        )
        .unwrap();
    let resp_jwt = http
        .post(format!("{base}/connect/token"))
        .form(&[
            ("grant_type", "client_credentials"),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", assertion.as_str()),
            ("scope", "api1"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp_jwt.status(), StatusCode::OK);
    let tok_jwt: Value = resp_jwt.json().await.unwrap();
    let claims_jwt = verify_with_jwks(&jwks, tok_jwt["access_token"].as_str().unwrap());
    assert_eq!(claims_jwt["client_id"], "jwt-assertion-client");
}

#[tokio::test]
async fn test_auth_code_pkce_consent_userinfo_and_refresh_rotation() {
    let rsa = SigningKey::generate_rsa(2048).unwrap();
    let es = SigningKey::generate_es256().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let server = default_test_server(rsa, es, ck.public_jwk().clone());
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: true,
    };
    let (base, _, _) = spawn_server(server, behavior).await;

    let browser = http_no_redirect_with_cookies();
    let api = reqwest::Client::new();
    let jwks: JwkSet = api
        .get(format!("{base}/.well-known/openid-configuration/jwks"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_extra_entropy";
    let challenge = pkce_s256(verifier);

    let auth_url = Url::parse_with_params(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "pkce-spa"),
            ("redirect_uri", "http://localhost:9999/cb"),
            ("response_type", "code"),
            ("scope", "openid profile email api1 offline_access"),
            ("state", "xyz-state"),
            ("nonce", "abc-nonce"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ],
    )
    .unwrap();

    let final_resp = run_authorize_browser(&browser, &base, auth_url.as_str()).await;
    assert_eq!(final_resp.status(), StatusCode::FOUND);
    let loc = Url::parse(
        final_resp
            .headers()
            .get(reqwest::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let params: HashMap<String, String> = loc.query_pairs().into_owned().collect();
    assert_eq!(params.get("state").map(String::as_str), Some("xyz-state"));
    assert!(params.contains_key("session_state"));
    let code = params.get("code").expect("code must be returned").clone();

    // Wrong PKCE verifier rejected
    let bad_pkce = api
        .post(format!("{base}/connect/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", "pkce-spa"),
            ("code", &code),
            ("redirect_uri", "http://localhost:9999/cb"),
            (
                "code_verifier",
                "wrong_verifier_of_sufficient_length_0123456789abcdef",
            ),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_pkce.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_pkce.json::<Value>().await.unwrap()["error"],
        "invalid_grant"
    );

    // Because code was already consumed on attempt (atomic single-use), get a fresh code via SSO + remembered consent
    let auth_url2 = Url::parse_with_params(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "pkce-spa"),
            ("redirect_uri", "http://localhost:9999/cb"),
            ("response_type", "code"),
            ("scope", "openid profile email api1 offline_access"),
            ("state", "xyz-state-2"),
            ("nonce", "abc-nonce-2"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ],
    )
    .unwrap();
    let resp2 = run_authorize_browser(&browser, &base, auth_url2.as_str()).await;
    assert_eq!(resp2.status(), StatusCode::FOUND);
    let loc2 = Url::parse(resp2.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    let code2 = loc2
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    // Exchange code2 with valid verifier
    let tok_resp = api
        .post(format!("{base}/connect/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", "pkce-spa"),
            ("code", &code2),
            ("redirect_uri", "http://localhost:9999/cb"),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tokens: Value = tok_resp.json().await.unwrap();
    let at = tokens["access_token"].as_str().unwrap();
    let idt = tokens["id_token"].as_str().unwrap();
    let rt1 = tokens["refresh_token"].as_str().unwrap();

    // Verify ID token claims & at_hash
    let id_claims = verify_with_jwks(&jwks, idt);
    assert_eq!(id_claims["sub"], "alice-sub");
    assert_eq!(id_claims["aud"], "pkce-spa");
    assert_eq!(id_claims["nonce"], "abc-nonce-2");
    assert_eq!(
        id_claims["at_hash"],
        create_hash_claim(at, SigningAlgorithm::RS256)
    );
    assert!(id_claims["sid"].is_string());

    // Replay code2 rejected
    let replay = api
        .post(format!("{base}/connect/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", "pkce-spa"),
            ("code", &code2),
            ("redirect_uri", "http://localhost:9999/cb"),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);

    // UserInfo GET & POST
    let ui_get = api
        .get(format!("{base}/connect/userinfo"))
        .bearer_auth(at)
        .send()
        .await
        .unwrap();
    assert_eq!(ui_get.status(), StatusCode::OK);
    let ui_json: Value = ui_get.json().await.unwrap();
    assert_eq!(ui_json["sub"], "alice-sub");
    assert_eq!(ui_json["name"], "Alice Smith");
    assert_eq!(ui_json["email"], "alice@example.com");

    let ui_post = api
        .post(format!("{base}/connect/userinfo"))
        .form(&[("access_token", at)])
        .send()
        .await
        .unwrap();
    assert_eq!(ui_post.status(), StatusCode::OK);

    // UserInfo without token -> 401 + WWW-Authenticate
    let ui_unauth = api
        .get(format!("{base}/connect/userinfo"))
        .send()
        .await
        .unwrap();
    assert_eq!(ui_unauth.status(), StatusCode::UNAUTHORIZED);
    assert!(ui_unauth.headers().contains_key(reqwest::header::WWW_AUTHENTICATE));

    // UserInfo with client_credentials token lacking openid -> 403 insufficient_scope
    let cc_tok: Value = api
        .post(format!("{base}/connect/token"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("m2m-basic", "s3cr3t+with/special=chars"),
        )
        .form(&[("grant_type", "client_credentials"), ("scope", "api1")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ui_403 = api
        .get(format!("{base}/connect/userinfo"))
        .bearer_auth(cc_tok["access_token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(ui_403.status(), StatusCode::FORBIDDEN);

    // Refresh token rotation (OneTimeOnly)
    let rt_resp = api
        .post(format!("{base}/connect/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", "pkce-spa"),
            ("refresh_token", rt1),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(rt_resp.status(), StatusCode::OK);
    let rt_tokens: Value = rt_resp.json().await.unwrap();
    let rt2 = rt_tokens["refresh_token"].as_str().unwrap();
    assert_ne!(rt1, rt2);

    // Reusing rotated rt1 must fail
    let rt1_replay = api
        .post(format!("{base}/connect/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", "pkce-spa"),
            ("refresh_token", rt1),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(rt1_replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        rt1_replay.json::<Value>().await.unwrap()["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn test_authorize_security_form_post_prompt_none_and_ec_signing() {
    let rsa = SigningKey::generate_rsa(2048).unwrap();
    let es = SigningKey::generate_es256().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let server = default_test_server(rsa, es, ck.public_jwk().clone());
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: false,
    };
    let (base, _, ui_state) = spawn_server(server, behavior).await;

    let browser = http_no_redirect_with_cookies();
    let api = reqwest::Client::new();
    let jwks: JwkSet = api
        .get(format!("{base}/.well-known/openid-configuration/jwks"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // 1. GrantType downgrade prevention on Client::validate_grant_types
    assert!(matches!(
        Client::validate_grant_types(&[GrantType::Implicit, GrantType::AuthorizationCode]),
        Err(Error::InvalidGrantTypes(_))
    ));
    assert!(matches!(
        Client::validate_grant_types(&[GrantType::AuthorizationCode, GrantType::Hybrid]),
        Err(Error::InvalidGrantTypes(_))
    ));

    // 2. Untrusted redirect_uri -> redirects to error page, never to attacker URI
    let bad_redir = browser
        .get(format!(
            "{base}/connect/authorize?client_id=pkce-spa&redirect_uri=https://evil.example.com/steal&response_type=code&scope=openid"
        ))
        .send()
        .await
        .unwrap();
    assert!(bad_redir.status().is_redirection());
    let err_loc = bad_redir.headers().get("location").unwrap().to_str().unwrap();
    assert!(err_loc.starts_with("/home/error?errorId="));
    let err_page = browser
        .get(format!("{base}{err_loc}"))
        .send()
        .await
        .unwrap();
    assert_eq!(err_page.json::<Value>().await.unwrap()["error"], "invalid_request");

    // 3. prompt=none without session -> login_required back to client redirect_uri
    let prompt_none = browser
        .get(Url::parse_with_params(
            &format!("{base}/connect/authorize"),
            &[
                ("client_id", "ec-id-client"),
                ("redirect_uri", "http://localhost:9999/ec-cb"),
                ("response_type", "code"),
                ("scope", "openid profile"),
                ("prompt", "none"),
                ("state", "pn-1"),
            ],
        ).unwrap().as_str())
        .send()
        .await
        .unwrap();
    assert_eq!(prompt_none.status(), StatusCode::FOUND);
    let pn_loc = prompt_none.headers().get("location").unwrap().to_str().unwrap();
    assert!(pn_loc.contains("error=login_required"));
    assert!(pn_loc.contains("state=pn-1"));

    // 4. response_mode=form_post + ES256 client ID token signing
    let form_post_url = Url::parse_with_params(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "ec-id-client"),
            ("redirect_uri", "http://localhost:9999/ec-cb"),
            ("response_type", "code"),
            ("response_mode", "form_post"),
            ("scope", "openid profile"),
            ("state", "fp-state"),
            ("nonce", "ec-nonce"),
        ],
    )
    .unwrap();
    let fp_resp = run_authorize_browser(&browser, &base, form_post_url.as_str()).await;
    assert_eq!(fp_resp.status(), StatusCode::OK);
    assert_eq!(
        fp_resp.headers().get("referrer-policy").unwrap().to_str().unwrap(),
        "no-referrer"
    );
    let html = fp_resp.text().await.unwrap();
    assert!(html.contains("action='http://localhost:9999/ec-cb'"));
    assert!(html.contains("name='code'"));
    assert!(html.contains("name='state' value='fp-state'"));

    // Extract code from form_post HTML and verify ES256 id_token
    let code_marker = "name='code' value='";
    let start = html.find(code_marker).unwrap() + code_marker.len();
    let end = html[start..].find('\'').unwrap() + start;
    let code = &html[start..end];

    let tok_resp: Value = api
        .post(format!("{base}/connect/token"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("ec-id-client", "ec-secret"),
        )
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", "http://localhost:9999/ec-cb"),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let idt = tok_resp["id_token"].as_str().unwrap();
    let hdr = identity_server::crypto::decode_jwt_header_unverified(idt).unwrap();
    assert_eq!(hdr.alg, "ES256");
    let claims = verify_with_jwks(&jwks, idt);
    assert_eq!(claims["nonce"], "ec-nonce");

    // 5. Consent denied -> access_denied
    ui_state.lock().await.deny_consent = true;
    let ch = pkce_s256("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
    let denied_url = Url::parse_with_params(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "pkce-spa"),
            ("redirect_uri", "http://localhost:9999/cb"),
            ("response_type", "code"),
            ("scope", "openid"),
            ("code_challenge", &ch),
            ("code_challenge_method", "S256"),
        ],
    )
    .unwrap();
    let denied = run_authorize_browser(&browser, &base, denied_url.as_str()).await;
    assert_eq!(denied.status(), StatusCode::FOUND);
    assert!(denied
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("error=access_denied"));
}

#[tokio::test]
async fn test_hybrid_and_implicit_flows_with_c_hash_and_nonce() {
    let rsa = SigningKey::generate_rsa(2048).unwrap();
    let es = SigningKey::generate_es256().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let server = default_test_server(rsa, es, ck.public_jwk().clone());
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: false,
    };
    let (base, _, _) = spawn_server(server, behavior).await;

    let browser = http_no_redirect_with_cookies();
    let api = reqwest::Client::new();
    let jwks: JwkSet = api
        .get(format!("{base}/.well-known/openid-configuration/jwks"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Hybrid: code id_token -> fragment with code, id_token (including c_hash), and token exchange
    let hybrid_url = Url::parse_with_params(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "hybrid-client"),
            ("redirect_uri", "http://localhost:9999/hybrid-cb"),
            ("response_type", "code id_token"),
            ("scope", "openid profile api1"),
            ("nonce", "hybrid-nonce"),
            ("state", "hy-1"),
        ],
    )
    .unwrap();
    let resp = run_authorize_browser(&browser, &base, hybrid_url.as_str()).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    let loc = Url::parse(resp.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    let frag: HashMap<String, String> = form_urlencoded::parse(loc.fragment().unwrap().as_bytes())
        .into_owned()
        .collect();
    let code = frag.get("code").unwrap();
    let id_token = frag.get("id_token").unwrap();
    let id_claims = verify_with_jwks(&jwks, id_token);
    assert_eq!(id_claims["nonce"], "hybrid-nonce");
    assert_eq!(
        id_claims["c_hash"],
        create_hash_claim(code, SigningAlgorithm::RS256)
    );

    // Implicit missing nonce -> redirects to error page (or returns error)
    let imp_no_nonce = browser
        .get(Url::parse_with_params(
            &format!("{base}/connect/authorize"),
            &[
                ("client_id", "implicit-client"),
                ("redirect_uri", "http://localhost:9999/implicit-cb"),
                ("response_type", "id_token token"),
                ("scope", "openid profile api1"),
            ],
        ).unwrap().as_str())
        .send()
        .await
        .unwrap();
    assert!(imp_no_nonce.status().is_redirection());
    let no_nonce_loc = imp_no_nonce.headers().get("location").unwrap().to_str().unwrap();
    assert!(no_nonce_loc.starts_with("/home/error?errorId="));
    let no_nonce_err: Value = browser
        .get(format!("{base}{no_nonce_loc}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(no_nonce_err["error"], "invalid_request");

    // Implicit with nonce -> returns id_token + access_token in fragment
    let imp_url = Url::parse_with_params(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "implicit-client"),
            ("redirect_uri", "http://localhost:9999/implicit-cb"),
            ("response_type", "token id_token"), // unsorted order!
            ("scope", "openid profile api1"),
            ("nonce", "imp-nonce"),
        ],
    )
    .unwrap();
    let imp_resp = run_authorize_browser(&browser, &base, imp_url.as_str()).await;
    let imp_loc = Url::parse(imp_resp.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    let imp_frag: HashMap<String, String> =
        form_urlencoded::parse(imp_loc.fragment().unwrap().as_bytes())
            .into_owned()
            .collect();
    let imp_at = imp_frag.get("access_token").unwrap();
    let imp_idt = imp_frag.get("id_token").unwrap();
    let imp_claims = verify_with_jwks(&jwks, imp_idt);
    assert_eq!(
        imp_claims["at_hash"],
        create_hash_claim(imp_at, SigningAlgorithm::RS256)
    );
}

#[tokio::test]
async fn test_reference_tokens_introspection_and_revocation() {
    let rsa = SigningKey::generate_rsa(2048).unwrap();
    let es = SigningKey::generate_es256().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let server = default_test_server(rsa, es, ck.public_jwk().clone());
    let (base, _, _) = spawn_server(server, TestUiBehavior::default()).await;

    let api = reqwest::Client::new();
    let tok_resp: Value = api
        .post(format!("{base}/connect/token"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("m2m-ref", "ref-secret"),
        )
        .form(&[("grant_type", "client_credentials"), ("scope", "api1 api2")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ref_token = tok_resp["access_token"].as_str().unwrap();
    assert!(!ref_token.contains('.')); // opaque handle, not JWT

    // api1-res introspects: sees active=true and only api1 scope
    let intro1: Value = api
        .post(format!("{base}/connect/introspect"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("api1-res", "api1-secret"),
        )
        .form(&[("token", ref_token)])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(intro1["active"], true);
    assert_eq!(intro1["scope"], "api1");

    // Cross-client revocation attempt must NOT revoke m2m-ref's token
    let rev_other = api
        .post(format!("{base}/connect/revocation"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("m2m-basic", "s3cr3t+with/special=chars"),
        )
        .form(&[("token", ref_token), ("token_type_hint", "access_token")])
        .send()
        .await
        .unwrap();
    assert_eq!(rev_other.status(), StatusCode::OK);

    // Unsupported token_type_hint -> unsupported_token_type
    let rev_bad_hint = api
        .post(format!("{base}/connect/revocation"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("m2m-ref", "ref-secret"),
        )
        .form(&[("token", ref_token), ("token_type_hint", "bogus_hint")])
        .send()
        .await
        .unwrap();
    assert_eq!(rev_bad_hint.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        rev_bad_hint.json::<Value>().await.unwrap()["error"],
        "unsupported_token_type"
    );

    // Owning client revokes reference token
    let rev_ok = api
        .post(format!("{base}/connect/revocation"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("m2m-ref", "ref-secret"),
        )
        .form(&[("token", ref_token), ("token_type_hint", "access_token")])
        .send()
        .await
        .unwrap();
    assert_eq!(rev_ok.status(), StatusCode::OK);

    // Introspect after revocation -> active=false
    let intro_after: Value = api
        .post(format!("{base}/connect/introspect"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("api1-res", "api1-secret"),
        )
        .form(&[("token", ref_token)])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(intro_after["active"], false);
}

#[tokio::test]
async fn test_ropc_and_extension_grant() {
    let rsa = SigningKey::generate_rsa(2048).unwrap();
    let es = SigningKey::generate_es256().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let server = default_test_server(rsa, es, ck.public_jwk().clone());
    let (base, _, _) = spawn_server(server, TestUiBehavior::default()).await;

    let api = reqwest::Client::new();
    let jwks: JwkSet = api
        .get(format!("{base}/.well-known/openid-configuration/jwks"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Valid ROPC
    let ropc_ok: Value = api
        .post(format!("{base}/connect/token"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("ropc-client", "ropc-secret"),
        )
        .form(&[
            ("grant_type", "password"),
            ("username", "alice"),
            ("password", "Pass123$"),
            ("scope", "openid profile api1 offline_access"),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ropc_ok["refresh_token"].is_string());
    let at_claims = verify_with_jwks(&jwks, ropc_ok["access_token"].as_str().unwrap());
    assert_eq!(at_claims["sub"], "alice-sub");
    assert_eq!(at_claims["role"], "admin");

    // Disabled user rejected
    let ropc_disabled = api
        .post(format!("{base}/connect/token"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("ropc-client", "ropc-secret"),
        )
        .form(&[
            ("grant_type", "password"),
            ("username", "disabled_bob"),
            ("password", "Pass123$"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(ropc_disabled.status(), StatusCode::BAD_REQUEST);

    // Extension grant (Token Exchange)
    let tx_ok: Value = api
        .post(format!("{base}/connect/token"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("token-exchange-client", "tx-secret"),
        )
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
            ("subject_token", "delegated-good-token"),
            ("scope", "openid api1"),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tx_claims = verify_with_jwks(&jwks, tx_ok["access_token"].as_str().unwrap());
    assert_eq!(tx_claims["sub"], "delegated-user-42");
    assert_eq!(tx_claims["act"]["sub"], "service-worker");
}

#[tokio::test]
async fn test_device_authorization_grant() {
    let rsa = SigningKey::generate_rsa(2048).unwrap();
    let es = SigningKey::generate_es256().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let server = default_test_server(rsa, es, ck.public_jwk().clone());
    let (base, server, _) = spawn_server(server, TestUiBehavior::default()).await;

    let api = reqwest::Client::new();
    let dev_resp: Value = api
        .post(format!("{base}/connect/deviceauthorization"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("device-client", "device-secret"),
        )
        .form(&[("scope", "openid api1 offline_access")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let device_code = dev_resp["device_code"].as_str().unwrap();
    let user_code = dev_resp["user_code"].as_str().unwrap();
    assert!(dev_resp["verification_uri_complete"]
        .as_str()
        .unwrap()
        .contains(user_code));

    // 1st poll -> authorization_pending
    let p1 = api
        .post(format!("{base}/connect/token"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("device-client", "device-secret"),
        )
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device_code),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(p1.json::<Value>().await.unwrap()["error"], "authorization_pending");

    // Immediate 2nd poll -> slow_down
    let p2 = api
        .post(format!("{base}/connect/token"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("device-client", "device-secret"),
        )
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device_code),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(p2.json::<Value>().await.unwrap()["error"], "slow_down");

    // Approve via InteractionService
    let interaction = server.interaction();
    let ctx = interaction
        .get_device_authorization_context(user_code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ctx.client.client_id, "device-client");
    interaction
        .handle_device_authorization(
            user_code,
            Subject::new("device-user-1"),
            Some(vec!["openid".into(), "api1".into(), "offline_access".into()]),
        )
        .await
        .unwrap();

    // Poll succeeds with tokens
    let p3 = api
        .post(format!("{base}/connect/token"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("device-client", "device-secret"),
        )
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device_code),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(p3.status(), StatusCode::OK);
    let tokens: Value = p3.json().await.unwrap();
    assert!(tokens["access_token"].is_string());
    assert!(tokens["id_token"].is_string());
    assert!(tokens["refresh_token"].is_string());
}

#[tokio::test]
async fn test_end_session_backchannel_logout_checksession_and_cors() {
    let rsa = SigningKey::generate_rsa(2048).unwrap();
    let es = SigningKey::generate_es256().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let server = default_test_server(rsa, es, ck.public_jwk().clone());
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: false,
    };
    let (base, server, _) = spawn_server(server, behavior).await;

    let browser = http_no_redirect_with_cookies();
    let api = reqwest::Client::new();
    let jwks: JwkSet = api
        .get(format!("{base}/.well-known/openid-configuration/jwks"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // CORS preflight allowed vs disallowed
    let cors_ok = api
        .request(reqwest::Method::OPTIONS, format!("{base}/connect/token"))
        .header("Origin", "https://app.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(
        cors_ok
            .headers()
            .get("access-control-allow-origin")
            .unwrap()
            .to_str()
            .unwrap(),
        "https://app.example.com"
    );
    let cors_denied = api
        .request(reqwest::Method::OPTIONS, format!("{base}/connect/token"))
        .header("Origin", "https://evil.example.com")
        .send()
        .await
        .unwrap();
    assert!(!cors_denied.headers().contains_key("access-control-allow-origin"));

    // Sign in via hybrid-client to get id_token & session
    let hybrid_url = Url::parse_with_params(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "hybrid-client"),
            ("redirect_uri", "http://localhost:9999/hybrid-cb"),
            ("response_type", "code id_token"),
            ("scope", "openid profile"),
            ("nonce", "logout-nonce"),
        ],
    )
    .unwrap();
    let auth_resp = run_authorize_browser(&browser, &base, hybrid_url.as_str()).await;
    let loc = Url::parse(auth_resp.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    let frag: HashMap<String, String> = form_urlencoded::parse(loc.fragment().unwrap().as_bytes())
        .into_owned()
        .collect();
    let id_token = frag.get("id_token").unwrap();

    // Back-channel logout token verification
    let logout_jwt = server
        .create_backchannel_logout_token(&base, "hybrid-client", Some("alice-sub"), Some("sid-1"))
        .await
        .unwrap();
    let hdr = identity_server::crypto::decode_jwt_header_unverified(&logout_jwt).unwrap();
    assert_eq!(hdr.typ.as_deref(), Some("logout+jwt"));
    let l_claims = verify_with_jwks(&jwks, &logout_jwt);
    assert!(l_claims["events"]["http://schemas.openid.net/event/backchannel-logout"].is_object());
    assert!(l_claims.get("nonce").is_none());

    // CheckSession iframe
    let cs = api
        .get(format!("{base}/connect/checksession"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(cs.contains("idsrv.session.state"));

    // EndSession -> logout page -> endsession callback with front-channel iframe & post_logout_redirect_uri
    let end_url = Url::parse_with_params(
        &format!("{base}/connect/endsession"),
        &[
            ("id_token_hint", id_token.as_str()),
            ("post_logout_redirect_uri", "http://localhost:9999/post-logout"),
            ("state", "bye-state"),
        ],
    )
    .unwrap();
    let end_resp = run_authorize_browser(&browser, &base, end_url.as_str()).await;
    assert_eq!(end_resp.status(), StatusCode::OK);
    let end_html = end_resp.text().await.unwrap();
    assert!(end_html.contains("https://client.example.com/front-logout?sid="));
    assert!(end_html.contains("http://localhost:9999/post-logout?state=bye-state"));
}

#[tokio::test]
async fn test_custom_client_store_and_key_rotation() {
    struct CustomClientStore;
    #[async_trait::async_trait]
    impl ClientStore for CustomClientStore {
        async fn find_client_by_id(&self, client_id: &str) -> Result<Option<Client>, Error> {
            if client_id == "dyn-client" {
                Ok(Some(
                    Client::confidential("dyn-client", "dyn-secret")
                        .grant_types([GrantType::ClientCredentials])
                        .scopes(["api1"]),
                ))
            } else {
                Ok(None)
            }
        }
    }

    let key1 = SigningKey::generate_rsa(2048).unwrap().with_kid("k1");
    let key2 = SigningKey::generate_rsa(2048).unwrap().with_kid("k2");
    let key_store = Arc::new(InMemorySigningKeyStore::new([key1]));

    let server = IdentityServer::builder()
        .with_signing_key_store(key_store.clone())
        .with_client_store(Arc::new(CustomClientStore))
        .with_api_scopes([ApiScope::new("api1")])
        .with_api_resources([ApiResource::new("api1-res", ["api1"])])
        .build()
        .unwrap();
    let (base, _, _) = spawn_server(server, TestUiBehavior::default()).await;

    let api = reqwest::Client::new();
    let t1: Value = api
        .post(format!("{base}/connect/token"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("dyn-client", "dyn-secret"),
        )
        .form(&[("grant_type", "client_credentials")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        identity_server::crypto::decode_jwt_header_unverified(t1["access_token"].as_str().unwrap())
            .unwrap()
            .kid
            .as_deref(),
        Some("k1")
    );

    // Rotate key2 to primary while keeping k1 in JWKS
    key_store.set_keys(vec![key2, SigningKey::generate_rsa(2048).unwrap().with_kid("k1")]).unwrap();
    let t2: Value = api
        .post(format!("{base}/connect/token"))
        .header(
            reqwest::header::AUTHORIZATION,
            basic_header_url_encoded("dyn-client", "dyn-secret"),
        )
        .form(&[("grant_type", "client_credentials")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        identity_server::crypto::decode_jwt_header_unverified(t2["access_token"].as_str().unwrap())
            .unwrap()
            .kid
            .as_deref(),
        Some("k2")
    );
}
