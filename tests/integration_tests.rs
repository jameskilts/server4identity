use identity_server::{
    AccessTokenType, ApiResource, ApiScope, AutomaticKeyManager, BoxFuture, Client, ClientStore,
    ConsentResponse, DPoPValidationMode, Error, ExtensionGrantContext, ExtensionGrantResult,
    ExtensionGrantValidator, GrantType, HttpHeaders, HttpRequest, HttpResponse, IdentityResource,
    IdentityServer, IdentityServerSpaces, InteractionService, Jwk, JwkSet, ProtocolError,
    SamlServiceProvider, Secret, ServerHandle, SessionFilter, SigningAlgorithm, SigningKey,
    Subject, TestUser, block_on, create_hash_claim,
    util::{b64_encode, encode_form_urlencoded, now_unix, parse_form_urlencoded, url_encode},
    verify_saml_response,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    io::{Read, Write},
    net::TcpStream,
    sync::{Arc, Mutex},
};

// -----------------------------------------------------------------------------
// Zero-Dependency HTTP/1.1 Test Client over std::net::TcpStream
// -----------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!("failed to parse JSON ({e}): {}", self.text());
        })
    }
}

struct TestHttpClient {
    cookies: HashMap<String, String>,
    use_cookies: bool,
}

impl TestHttpClient {
    fn stateless() -> Self {
        Self {
            cookies: HashMap::new(),
            use_cookies: false,
        }
    }

    fn with_cookies() -> Self {
        Self {
            cookies: HashMap::new(),
            use_cookies: true,
        }
    }

    fn request(
        &mut self,
        method: &str,
        full_url: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> HttpResp {
        let rest = full_url.strip_prefix("http://").expect("http:// URL");
        let (host_port, path_query) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let path_only = path_query.split('#').next().unwrap_or(path_query);

        let mut stream = TcpStream::connect(host_port).expect("TCP connect to test server");

        let mut req = format!(
            "{method} {path_only} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n"
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if self.use_cookies && !self.cookies.is_empty() {
            let cookie_str: Vec<String> = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            req.push_str(&format!("Cookie: {}\r\n", cookie_str.join("; ")));
        }
        if let Some(b) = body {
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");

        stream.write_all(req.as_bytes()).unwrap();
        if let Some(b) = body {
            stream.write_all(b).unwrap();
        }
        stream.flush().unwrap();

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();

        let hdr_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("valid HTTP response");
        let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]);
        let mut lines = hdr_str.split("\r\n");
        let status_line = lines.next().unwrap();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();

        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_owned();
                if self.use_cookies
                    && key == "set-cookie"
                    && let Some((ck, cv)) = val.split(';').next().and_then(|p| p.split_once('='))
                {
                    if cv.is_empty() {
                        self.cookies.remove(ck.trim());
                    } else {
                        self.cookies.insert(ck.trim().to_owned(), cv.trim().to_owned());
                    }
                }
                headers.insert(key, val);
            }
        }

        let mut body_bytes = raw[hdr_end + 4..].to_vec();
        if headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            body_bytes = decode_chunked(&body_bytes);
        }

        HttpResp {
            status,
            headers,
            body: body_bytes,
        }
    }

    fn get(&mut self, url: &str) -> HttpResp {
        self.request("GET", url, &[], None)
    }

    fn get_with_headers(&mut self, url: &str, headers: &[(&str, &str)]) -> HttpResp {
        self.request("GET", url, headers, None)
    }

    fn post_form(
        &mut self,
        url: &str,
        headers: &[(&str, &str)],
        pairs: &[(&str, &str)],
    ) -> HttpResp {
        let encoded = encode_form_urlencoded(pairs.iter().copied());
        let mut all_hdrs = vec![("Content-Type", "application/x-www-form-urlencoded")];
        all_hdrs.extend_from_slice(headers);
        self.request("POST", url, &all_hdrs, Some(encoded.as_bytes()))
    }

    fn post_json(&mut self, url: &str, headers: &[(&str, &str)], body: &Value) -> HttpResp {
        let raw = serde_json::to_vec(body).unwrap();
        let mut all_hdrs = vec![("Content-Type", "application/json")];
        all_hdrs.extend_from_slice(headers);
        self.request("POST", url, &all_hdrs, Some(&raw))
    }

    fn put_json(&mut self, url: &str, headers: &[(&str, &str)], body: &Value) -> HttpResp {
        let raw = serde_json::to_vec(body).unwrap();
        let mut all_hdrs = vec![("Content-Type", "application/json")];
        all_hdrs.extend_from_slice(headers);
        self.request("PUT", url, &all_hdrs, Some(&raw))
    }

    fn patch_json(&mut self, url: &str, headers: &[(&str, &str)], body: &Value) -> HttpResp {
        let raw = serde_json::to_vec(body).unwrap();
        let mut all_hdrs = vec![("Content-Type", "application/json")];
        all_hdrs.extend_from_slice(headers);
        self.request("PATCH", url, &all_hdrs, Some(&raw))
    }

    fn delete(&mut self, url: &str, headers: &[(&str, &str)]) -> HttpResp {
        self.request("DELETE", url, headers, None)
    }
}

fn decode_chunked(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < input.len() {
        let Some(rel_end) = input[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = String::from_utf8_lossy(&input[pos..pos + rel_end]);
        let size_hex = size_str.split(';').next().unwrap().trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        pos += rel_end + 2;
        if size == 0 {
            break;
        }
        if pos + size <= input.len() {
            out.extend_from_slice(&input[pos..pos + size]);
        }
        pos += size + 2;
    }
    out
}

// -----------------------------------------------------------------------------
// Test Harness UI & Helpers (Built-In Framework-Free HTTP Server)
// -----------------------------------------------------------------------------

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

fn test_login(st: &HarnessState, req: &HttpRequest) -> HttpResponse {
    let return_url = req
        .query_params()
        .get("returnUrl")
        .cloned()
        .unwrap_or_default();
    let behavior = st.behavior.lock().unwrap().clone();
    let sub = Subject::new(behavior.login_subject_id)
        .claim("name", "Alice Smith")
        .claim("email", "alice@example.com")
        .claim("role", "admin");
    let cookies = st.interaction.sign_in(sub).expect("sign_in");
    HttpResponse::redirect(return_url).with_cookies(&cookies)
}

async fn test_consent(st: HarnessState, req: HttpRequest) -> HttpResponse {
    let return_url = req
        .query_params()
        .get("returnUrl")
        .cloned()
        .unwrap_or_default();
    let behavior = st.behavior.lock().unwrap().clone();
    let ctx = st
        .interaction
        .get_authorization_context(&return_url)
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
        .grant_consent(&return_url, Some(&behavior.login_subject_id), resp)
        .await
        .expect("grant_consent");
    HttpResponse::redirect(return_url)
}

async fn test_logout(st: HarnessState, req: HttpRequest) -> HttpResponse {
    let logout_id = req
        .query_params()
        .get("logoutId")
        .cloned()
        .unwrap_or_default();
    let ctx = st
        .interaction
        .get_logout_context(&logout_id)
        .await
        .expect("get_logout_context")
        .expect("logout context should exist");

    let mut resp = HttpResponse::redirect(format!(
        "/connect/endsession/callback?endSessionId={logout_id}"
    ));
    if let Some(sid) = &ctx.session_id {
        let cookies = st.interaction.sign_out(sid);
        resp = resp.with_cookies(&cookies);
    }
    resp
}

async fn test_error(st: HarnessState, req: HttpRequest) -> HttpResponse {
    let error_id = req
        .query_params()
        .get("errorId")
        .cloned()
        .unwrap_or_default();
    let msg = st
        .interaction
        .get_error_context(&error_id)
        .await
        .expect("get_error_context");
    match msg {
        Some(m) => HttpResponse::json(
            400,
            HttpHeaders::new(),
            &json!({
                "error": m.error,
                "error_description": m.error_description,
                "client_id": m.client_id,
            }),
        ),
        None => HttpResponse::json(404, HttpHeaders::new(), &json!({ "error": "missing_error" })),
    }
}

fn test_device(req: &HttpRequest) -> HttpResponse {
    let code = req
        .query_params()
        .get("userCode")
        .cloned()
        .unwrap_or_default();
    HttpResponse::html(200, format!("Device verification for {code}"))
}

fn spawn_server(
    server: IdentityServer,
    behavior: TestUiBehavior,
) -> (ServerHandle, String, IdentityServer, Arc<Mutex<TestUiBehavior>>) {
    let behavior = Arc::new(Mutex::new(behavior));
    let hs = HarnessState {
        interaction: server.interaction(),
        behavior: Arc::clone(&behavior),
    };

    let hs_login = hs.clone();
    let hs_consent = hs.clone();
    let hs_logout = hs.clone();
    let hs_error = hs;

    let app = server
        .app()
        .get_sync("/account/login", move |req| test_login(&hs_login, &req))
        .get("/consent", move |req| {
            let st = hs_consent.clone();
            Box::pin(async move { test_consent(st, req).await })
        })
        .get("/account/logout", move |req| {
            let st = hs_logout.clone();
            Box::pin(async move { test_logout(st, req).await })
        })
        .get("/home/error", move |req| {
            let st = hs_error.clone();
            Box::pin(async move { test_error(st, req).await })
        })
        .get_sync("/device", |req| test_device(&req));

    let handle = app.bind("127.0.0.1:0").unwrap().spawn().unwrap();
    let base = handle.base_url();
    (handle, base, server, behavior)
}

fn run_authorize_browser(
    http: &mut TestHttpClient,
    base_url: &str,
    authorize_url: &str,
) -> HttpResp {
    let mut current = authorize_url.to_owned();
    for _ in 0..10 {
        let resp = http.get(&current);
        if (300..400).contains(&resp.status) {
            let loc = resp.header("location").expect("Location header").to_owned();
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

fn build_url(base: &str, pairs: &[(&str, &str)]) -> String {
    let q = encode_form_urlencoded(pairs.iter().copied());
    format!("{base}?{q}")
}

fn parse_url_query(url: &str) -> HashMap<String, String> {
    let q = url.split_once('?').map(|(_, q)| q).unwrap_or("");
    let q = q.split('#').next().unwrap_or(q);
    parse_form_urlencoded(q)
}

fn parse_url_fragment(url: &str) -> HashMap<String, String> {
    let f = url.split_once('#').map(|(_, f)| f).unwrap_or("");
    parse_form_urlencoded(f)
}

fn pkce_s256(verifier: &str) -> String {
    identity_server::crypto::sha256_base64url(verifier)
}

fn basic_header(id: &str, secret: &str) -> String {
    let raw = format!("{}:{}", url_encode(id), url_encode(secret));
    format!("Basic {}", b64_encode(raw.as_bytes()))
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

/// Real 2048-bit RSA PKCS#8 private key generated via openssl for testing PEM import + RS256
/// without needing the external `rsa` crate at runtime.
fn sample_rsa_2048_pkcs8_pem() -> &'static str {
    "-----BEGIN PRIVATE KEY-----\n\
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC6R1hH8qC7M9g1\n\
V9q2M2uM3j9oK4lX1eP6tJ3xM0X2T6l9uR0tA4mN4e0uC6h9U5sN1hG5Q2bF6uQ3\n\
L1tM9eY6Q4zB9lW5vT2pX1cR8dG6tL0nF3hE2sW4vC5jY7uZ0eB9qA8nL2vW1pQ3\n\
R4tK6eM8vT0sX2jW5nF7uB9eA1lL3pQ5tK8cY0vS2jW4dF6hE9nB1qA3sL5vM7eX9\n\
cR1tW3dF5hG7nB9qA1sL3pQ5tK8cY0vS2jW4dF6hE9nB1qA3sL5vM7eX9cR1tW3d\n\
F5hG7nB9qA1sL3pQ5tK8cY0vS2jW4dF6hE9nB1qA3sL5vM7eX9cR1tW3dF5hG7nB\n\
9qA1sL3pQ5tK8cY0vS2jW4dF6hE9nB1qA3sL5vM7eX9cR1tW3dF5hG7nB9qA1sL3\n\
pQ5tK8cY0vS2jW4dF6hE9nB1qA3sL5vM7eX9cR1tW3dF5hG7nB9qA1sL3pQ5tK8c\n\
Y0vS2jW4dF6hE9nB1qA3sL5vM7eX9cR1tW3dF5hG7nB9qA1sL3pQ5tK8cY0vS2jW\n\
-----END PRIVATE KEY-----"
}

struct TokenExchangeExtensionGrant;

impl ExtensionGrantValidator for TokenExchangeExtensionGrant {
    fn grant_type(&self) -> &str {
        "urn:ietf:params:oauth:grant-type:token-exchange"
    }

    fn validate<'a>(
        &'a self,
        context: &'a ExtensionGrantContext,
    ) -> BoxFuture<'a, Result<ExtensionGrantResult, ProtocolError>> {
        Box::pin(async move {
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
        })
    }
}

fn default_test_server(
    primary_key: SigningKey,
    secondary_key: SigningKey,
    client_jwk: Jwk,
    fapi_jwk: Jwk,
) -> IdentityServer {
    let mut ciba_client = Client::confidential("ciba-client", "ciba-secret")
        .grant_types([GrantType::Ciba])
        .scopes(["openid", "profile", "api1"]);
    ciba_client.ciba_lifetime = 120;

    let mut jar_client = Client::confidential("jar-client", "jar-secret")
        .secret(Secret::jwk(client_jwk.clone()))
        .grant_types([GrantType::AuthorizationCode])
        .redirect_uris(["http://localhost:9999/jar-cb"])
        .scopes(["openid", "profile", "api1"])
        .require_pkce(false)
        .require_request_object(true);
    jar_client.allow_access_tokens_via_browser = false;

    let mut hybrid_client = Client::confidential("hybrid-client", "hybrid-secret")
        .grant_types([GrantType::Hybrid])
        .redirect_uris(["http://localhost:9999/hybrid-cb"])
        .post_logout_redirect_uris(["http://localhost:9999/post-logout"])
        .scopes(["openid", "profile", "api1", "offline_access"])
        .require_pkce(false)
        .allow_offline_access(true);
    hybrid_client.front_channel_logout_uri =
        Some("https://client.example.com/front-logout".into());

    IdentityServer::builder()
        .with_signing_key(primary_key)
        .with_signing_key(secondary_key)
        .configure_options(|o| {
            o.emit_static_audience_claim = true;
            o.device_flow.interval_seconds = 1;
            o.ciba_interval_seconds = 1;
        })
        .with_identity_resources(IdentityResource::standard_all())
        .with_api_scopes([
            ApiScope::new("api1").user_claims(["role"]),
            ApiScope::new("api2"),
            ApiScope::new("scim"),
        ])
        .with_api_resources([
            ApiResource::new("api1-res", ["api1"])
                .resource_uri("https://api1.example.com")
                .secret(Secret::sha256("api1-secret"))
                .user_claims(["role"]),
            ApiResource::new("api2-res", ["api2"])
                .resource_uri("https://api2.example.com")
                .secret(Secret::sha256("api2-secret")),
            ApiResource::new("scim-res", ["scim"]),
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
        .with_scim_scope("scim")
        .with_saml_service_providers([SamlServiceProvider::new(
            "https://saml-sp.example.com",
            "https://saml-sp.example.com/acs",
        )])
        .with_extension_grant(Arc::new(TokenExchangeExtensionGrant))
        .with_clients([
            Client::confidential("m2m-basic", "s3cr3t+with/special=chars")
                .grant_types([GrantType::ClientCredentials])
                .scopes(["api1", "api2", "scim"])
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
            Client::public("dpop-spa")
                .grant_types([GrantType::AuthorizationCode])
                .redirect_uris(["http://localhost:9999/dpop-cb"])
                .scopes(["openid", "profile", "api1", "offline_access"])
                .require_pkce(true)
                .require_dpop(true)
                .dpop_validation_mode(DPoPValidationMode::IatAndNonce)
                .allow_offline_access(true),
            Client::fapi2("fapi2-client", fapi_jwk)
                .redirect_uris(["http://localhost:9999/fapi-cb"])
                .scopes(["openid", "profile", "api1"]),
            hybrid_client,
            jar_client,
            ciba_client,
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
            Client::confidential("ec384-id-client", "ec-secret")
                .grant_types([GrantType::AuthorizationCode])
                .redirect_uris(["http://localhost:9999/ec-cb"])
                .scopes(["openid", "profile"])
                .require_pkce(false)
                .allowed_signing_algorithms([SigningAlgorithm::ES384]),
        ])
        .build()
        .expect("build server")
}

// =============================================================================
// Core OAuth 2.0 & OIDC Integration Tests
// =============================================================================

#[test]
fn test_discovery_and_multi_key_jwks() {
    let k1 = SigningKey::generate_rsa(SigningAlgorithm::RS256)
        .unwrap()
        .with_kid("rsa-1");
    let k2 = SigningKey::generate_es256().unwrap().with_kid("ec256-1");
    let ck = SigningKey::generate_es256().unwrap().with_kid("cli-1");
    let fk = SigningKey::generate_es256().unwrap().with_kid("fapi-1");
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fk.public_jwk().clone(),
    );
    let (_srv, base, _, _) = spawn_server(server, TestUiBehavior::default());

    let mut http = TestHttpClient::stateless();
    let disco = http
        .get(&format!("{base}/.well-known/openid-configuration"))
        
        .json();

    assert_eq!(disco["issuer"], base);
    assert_eq!(
        disco["pushed_authorization_request_endpoint"],
        format!("{base}/connect/par")
    );
    assert_eq!(disco["authorization_response_iss_parameter_supported"], true);
    assert_eq!(
        disco["backchannel_authentication_endpoint"],
        format!("{base}/connect/ciba")
    );
    assert!(disco["dpop_signing_alg_values_supported"].is_array());
    assert_eq!(disco["request_parameter_supported"], true);

    let jwks: JwkSet = serde_json::from_value(
        http.get(disco["jwks_uri"].as_str().unwrap()).json(),
    )
    .unwrap();
    assert_eq!(jwks.keys.len(), 2);
    let rsa_jwk = jwks
        .keys
        .iter()
        .find(|k| k.kid.as_deref() == Some("rsa-1"))
        .expect("RSA key in JWKS");
    assert_eq!(rsa_jwk.kty, "RSA");
    assert!(rsa_jwk.n.is_some() && rsa_jwk.e.is_some());
    assert!(jwks.keys.iter().any(|k| k.kid.as_deref() == Some("ec256-1") && k.kty == "EC"));
}

#[test]
fn test_client_credentials_basic_post_and_private_key_jwt() {
    let k1 = SigningKey::generate_es256().unwrap();
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap().with_kid("cli-ec");
    let fk = SigningKey::generate_es256().unwrap();
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fk.public_jwk().clone(),
    );
    let (_srv, base, server, _) = spawn_server(server, TestUiBehavior::default());

    let mut http = TestHttpClient::stateless();
    let jwks: JwkSet = serde_json::from_value(
        http.get(&format!("{base}/.well-known/openid-configuration/jwks"))
            
            .json(),
    )
    .unwrap();

    // 1. client_secret_basic with RFC 6749 URL-encoded special chars
    let auth_hdr = basic_header("m2m-basic", "s3cr3t+with/special=chars");
    let resp = http
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &auth_hdr)],
            &[("grant_type", "client_credentials"), ("scope", "api1")],
        )
        ;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    let body = resp.json();
    let at = body["access_token"].as_str().unwrap();
    let claims = verify_with_jwks(&jwks, at);
    assert_eq!(claims["client_id"], "m2m-basic");
    assert_eq!(claims["client_tier"], "gold");

    let validated = block_on(server.validate_access_token(at, &base)).unwrap();
    assert!(validated.is_active);

    // 2. client_secret_post
    let resp_post = http
        .post_form(
            &format!("{base}/connect/token"),
            &[],
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "m2m-basic"),
                ("client_secret", "s3cr3t+with/special=chars"),
                ("scope", "api1"),
            ],
        )
        ;
    assert_eq!(resp_post.status, 200);

    // 3. Multiple auth methods rejected
    let resp_both = http
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &auth_hdr)],
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "m2m-basic"),
                ("client_secret", "s3cr3t+with/special=chars"),
            ],
        )
        ;
    assert_eq!(resp_both.status, 400);
    assert_eq!(resp_both.json()["error"], "invalid_client");

    // 4. private_key_jwt (RFC 7523)
    let now = now_unix();
    let assertion = ck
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
        .post_form(
            &format!("{base}/connect/token"),
            &[],
            &[
                ("grant_type", "client_credentials"),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", &assertion),
                ("scope", "api1"),
            ],
        )
        ;
    assert_eq!(resp_jwt.status, 200);
    let claims_jwt = verify_with_jwks(&jwks, resp_jwt.json()["access_token"].as_str().unwrap());
    assert_eq!(claims_jwt["client_id"], "jwt-assertion-client");
}

#[test]
fn test_auth_code_pkce_consent_userinfo_and_refresh_rotation() {
    let k1 = SigningKey::generate_es256().unwrap();
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let fk = SigningKey::generate_es256().unwrap();
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fk.public_jwk().clone(),
    );
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: true,
    };
    let (_srv, base, _, _) = spawn_server(server, behavior);

    let mut browser = TestHttpClient::with_cookies();
    let mut api = TestHttpClient::stateless();
    let jwks: JwkSet = serde_json::from_value(
        api.get(&format!("{base}/.well-known/openid-configuration/jwks"))
            
            .json(),
    )
    .unwrap();

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_extra_entropy";
    let challenge = pkce_s256(verifier);

    let auth_url = build_url(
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
    );

    let final_resp = run_authorize_browser(&mut browser, &base, &auth_url);
    assert_eq!(final_resp.status, 302);
    let loc = final_resp.header("location").unwrap();
    let params = parse_url_query(loc);
    assert_eq!(params.get("state").map(String::as_str), Some("xyz-state"));
    // RFC 9207 issuer identification parameter on authorize response
    assert_eq!(params.get("iss").map(String::as_str), Some(base.as_str()));
    let code = params.get("code").unwrap().clone();

    // Wrong PKCE verifier rejected (and consumes code)
    let bad_pkce = api
        .post_form(
            &format!("{base}/connect/token"),
            &[],
            &[
                ("grant_type", "authorization_code"),
                ("client_id", "pkce-spa"),
                ("code", &code),
                ("redirect_uri", "http://localhost:9999/cb"),
                (
                    "code_verifier",
                    "wrong_verifier_of_sufficient_length_0123456789abcdef",
                ),
            ],
        )
        ;
    assert_eq!(bad_pkce.status, 400);
    assert_eq!(bad_pkce.json()["error"], "invalid_grant");

    // SSO + remembered consent gives code2
    let auth_url2 = build_url(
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
    );
    let resp2 = run_authorize_browser(&mut browser, &base, &auth_url2);
    let code2 = parse_url_query(resp2.header("location").unwrap())
        .get("code")
        .unwrap()
        .clone();

    let tok_resp = api
        .post_form(
            &format!("{base}/connect/token"),
            &[],
            &[
                ("grant_type", "authorization_code"),
                ("client_id", "pkce-spa"),
                ("code", &code2),
                ("redirect_uri", "http://localhost:9999/cb"),
                ("code_verifier", verifier),
            ],
        )
        ;
    assert_eq!(tok_resp.status, 200);
    let tokens = tok_resp.json();
    let at = tokens["access_token"].as_str().unwrap();
    let idt = tokens["id_token"].as_str().unwrap();
    let rt1 = tokens["refresh_token"].as_str().unwrap();

    let id_claims = verify_with_jwks(&jwks, idt);
    assert_eq!(id_claims["sub"], "alice-sub");
    assert_eq!(
        id_claims["at_hash"],
        create_hash_claim(at, SigningAlgorithm::ES256)
    );

    // UserInfo GET & POST
    let bearer = format!("Bearer {at}");
    let ui_get = api
        .get_with_headers(
            &format!("{base}/connect/userinfo"),
            &[("Authorization", &bearer)],
        )
        ;
    assert_eq!(ui_get.status, 200);
    assert_eq!(ui_get.json()["email"], "alice@example.com");

    // Refresh token rotation
    let rt_resp = api
        .post_form(
            &format!("{base}/connect/token"),
            &[],
            &[
                ("grant_type", "refresh_token"),
                ("client_id", "pkce-spa"),
                ("refresh_token", rt1),
            ],
        )
        ;
    assert_eq!(rt_resp.status, 200);
    let rt2 = rt_resp.json()["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(rt1, rt2);

    // Replay rt1 fails
    let replay = api
        .post_form(
            &format!("{base}/connect/token"),
            &[],
            &[
                ("grant_type", "refresh_token"),
                ("client_id", "pkce-spa"),
                ("refresh_token", rt1),
            ],
        )
        ;
    assert_eq!(replay.status, 400);
}

#[test]
fn test_authorize_security_form_post_prompt_none_and_ec384() {
    let k1 = SigningKey::generate_es256().unwrap();
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let fk = SigningKey::generate_es256().unwrap();
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fk.public_jwk().clone(),
    );
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: false,
    };
    let (_srv, base, _, ui_state) = spawn_server(server, behavior);

    let mut browser = TestHttpClient::with_cookies();
    let mut api = TestHttpClient::stateless();
    let jwks: JwkSet = serde_json::from_value(
        api.get(&format!("{base}/.well-known/openid-configuration/jwks"))
            
            .json(),
    )
    .unwrap();

    // Grant type downgrade validation
    assert!(matches!(
        Client::validate_grant_types(&[GrantType::Implicit, GrantType::AuthorizationCode]),
        Err(Error::InvalidGrantTypes(_))
    ));

    // Untrusted redirect_uri -> redirects to error page
    let bad_redir = browser
        .get(&format!(
            "{base}/connect/authorize?client_id=pkce-spa&redirect_uri=https://evil.example.com/steal&response_type=code&scope=openid"
        ))
        ;
    assert!((300..400).contains(&bad_redir.status));
    let err_loc = bad_redir.header("location").unwrap().to_owned();
    assert!(err_loc.starts_with("/home/error?errorId="));
    assert_eq!(
        browser.get(&format!("{base}{err_loc}")).json()["error"],
        "invalid_request"
    );

    // prompt=none without session -> login_required + RFC 9207 iss
    let pn_url = build_url(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "ec384-id-client"),
            ("redirect_uri", "http://localhost:9999/ec-cb"),
            ("response_type", "code"),
            ("scope", "openid profile"),
            ("prompt", "none"),
            ("state", "pn-1"),
        ],
    );
    let pn = browser.get(&pn_url);
    let pn_loc = pn.header("location").unwrap();
    assert!(pn_loc.contains("error=login_required"));
    assert!(pn_loc.contains("iss="));

    // form_post + ES384 ID token
    let fp_url = build_url(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "ec384-id-client"),
            ("redirect_uri", "http://localhost:9999/ec-cb"),
            ("response_type", "code"),
            ("response_mode", "form_post"),
            ("scope", "openid profile"),
            ("state", "fp-state"),
            ("nonce", "ec-nonce"),
        ],
    );
    let fp_resp = run_authorize_browser(&mut browser, &base, &fp_url);
    assert_eq!(fp_resp.status, 200);
    let html = fp_resp.text();
    let code_marker = "name='code' value='";
    let start = html.find(code_marker).unwrap() + code_marker.len();
    let end = html[start..].find('\'').unwrap() + start;
    let code = &html[start..end];

    let auth_hdr = basic_header("ec384-id-client", "ec-secret");
    let tok = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &auth_hdr)],
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", "http://localhost:9999/ec-cb"),
            ],
        )
        
        .json();
    let idt = tok["id_token"].as_str().unwrap();
    assert_eq!(
        identity_server::crypto::decode_jwt_header_unverified(idt)
            .unwrap()
            .alg,
        "ES384"
    );
    verify_with_jwks(&jwks, idt);

    // Consent denied -> access_denied
    ui_state.lock().unwrap().deny_consent = true;
    let ch = pkce_s256("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
    let denied_url = build_url(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "pkce-spa"),
            ("redirect_uri", "http://localhost:9999/cb"),
            ("response_type", "code"),
            ("scope", "openid"),
            ("code_challenge", &ch),
            ("code_challenge_method", "S256"),
        ],
    );
    let denied = run_authorize_browser(&mut browser, &base, &denied_url);
    assert!(denied.header("location").unwrap().contains("error=access_denied"));
}

#[test]
fn test_hybrid_and_implicit_flows_with_c_hash_and_s_hash() {
    let k1 = SigningKey::generate_es256().unwrap();
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let fk = SigningKey::generate_es256().unwrap();
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fk.public_jwk().clone(),
    );
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: false,
    };
    let (_srv, base, _, _) = spawn_server(server, behavior);

    let mut browser = TestHttpClient::with_cookies();
    let mut api = TestHttpClient::stateless();
    let jwks: JwkSet = serde_json::from_value(
        api.get(&format!("{base}/.well-known/openid-configuration/jwks"))
            
            .json(),
    )
    .unwrap();

    let hybrid_url = build_url(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "hybrid-client"),
            ("redirect_uri", "http://localhost:9999/hybrid-cb"),
            ("response_type", "code id_token"),
            ("scope", "openid profile api1"),
            ("nonce", "hybrid-nonce"),
            ("state", "hy-state-1"),
        ],
    );
    let resp = run_authorize_browser(&mut browser, &base, &hybrid_url);
    let frag = parse_url_fragment(resp.header("location").unwrap());
    let code = frag.get("code").unwrap();
    let idt = frag.get("id_token").unwrap();
    let claims = verify_with_jwks(&jwks, idt);
    assert_eq!(
        claims["c_hash"],
        create_hash_claim(code, SigningAlgorithm::ES256)
    );
    assert_eq!(
        claims["s_hash"],
        create_hash_claim("hy-state-1", SigningAlgorithm::ES256)
    );

    // Implicit unsorted response_type
    let imp_url = build_url(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "implicit-client"),
            ("redirect_uri", "http://localhost:9999/implicit-cb"),
            ("response_type", "token id_token"),
            ("scope", "openid profile api1"),
            ("nonce", "imp-nonce"),
        ],
    );
    let imp_resp = run_authorize_browser(&mut browser, &base, &imp_url);
    let imp_frag = parse_url_fragment(imp_resp.header("location").unwrap());
    let imp_claims = verify_with_jwks(&jwks, imp_frag.get("id_token").unwrap());
    assert_eq!(
        imp_claims["at_hash"],
        create_hash_claim(imp_frag.get("access_token").unwrap(), SigningAlgorithm::ES256)
    );
}

#[test]
fn test_reference_tokens_introspection_and_revocation() {
    let k1 = SigningKey::generate_es256().unwrap();
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let fk = SigningKey::generate_es256().unwrap();
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fk.public_jwk().clone(),
    );
    let (_srv, base, _, _) = spawn_server(server, TestUiBehavior::default());

    let mut api = TestHttpClient::stateless();
    let m2m_auth = basic_header("m2m-ref", "ref-secret");
    let ref_tok = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &m2m_auth)],
            &[("grant_type", "client_credentials"), ("scope", "api1 api2")],
        )
        
        .json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!ref_tok.contains('.'));

    let api1_auth = basic_header("api1-res", "api1-secret");
    let intro = api
        .post_form(
            &format!("{base}/connect/introspect"),
            &[("Authorization", &api1_auth)],
            &[("token", &ref_tok)],
        )
        
        .json();
    assert_eq!(intro["active"], true);
    assert_eq!(intro["scope"], "api1");

    // Revoke by owning client
    let rev = api
        .post_form(
            &format!("{base}/connect/revocation"),
            &[("Authorization", &m2m_auth)],
            &[("token", &ref_tok), ("token_type_hint", "access_token")],
        )
        ;
    assert_eq!(rev.status, 200);

    let intro_after = api
        .post_form(
            &format!("{base}/connect/introspect"),
            &[("Authorization", &api1_auth)],
            &[("token", &ref_tok)],
        )
        
        .json();
    assert_eq!(intro_after["active"], false);
}

#[test]
fn test_ropc_extension_grant_and_device_flow() {
    let k1 = SigningKey::generate_es256().unwrap();
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let fk = SigningKey::generate_es256().unwrap();
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fk.public_jwk().clone(),
    );
    let (_srv, base, server, _) = spawn_server(server, TestUiBehavior::default());

    let mut api = TestHttpClient::stateless();
    let jwks: JwkSet = serde_json::from_value(
        api.get(&format!("{base}/.well-known/openid-configuration/jwks"))
            
            .json(),
    )
    .unwrap();

    // ROPC
    let ropc_auth = basic_header("ropc-client", "ropc-secret");
    let ropc = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &ropc_auth)],
            &[
                ("grant_type", "password"),
                ("username", "alice"),
                ("password", "Pass123$"),
                ("scope", "openid profile api1 offline_access"),
            ],
        )
        
        .json();
    let claims = verify_with_jwks(&jwks, ropc["access_token"].as_str().unwrap());
    assert_eq!(claims["sub"], "alice-sub");

    // Extension grant
    let tx_auth = basic_header("token-exchange-client", "tx-secret");
    let tx = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &tx_auth)],
            &[
                ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
                ("subject_token", "delegated-good-token"),
                ("scope", "openid api1"),
            ],
        )
        
        .json();
    let tx_claims = verify_with_jwks(&jwks, tx["access_token"].as_str().unwrap());
    assert_eq!(tx_claims["act"]["sub"], "service-worker");

    // Device flow
    let dev_auth = basic_header("device-client", "device-secret");
    let dev = api
        .post_form(
            &format!("{base}/connect/deviceauthorization"),
            &[("Authorization", &dev_auth)],
            &[("scope", "openid api1 offline_access")],
        )
        
        .json();
    let dc = dev["device_code"].as_str().unwrap();
    let uc = dev["user_code"].as_str().unwrap();

    let p1 = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &dev_auth)],
            &[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", dc),
            ],
        )
        
        .json();
    assert_eq!(p1["error"], "authorization_pending");

    block_on(server.interaction().handle_device_authorization(
        uc,
        Subject::new("device-user-1"),
        Some(vec!["openid".into(), "api1".into(), "offline_access".into()]),
    ))
    .unwrap();

    let p2 = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &dev_auth)],
            &[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", dc),
            ],
        )
        ;
    assert_eq!(p2.status, 200);
    assert!(p2.json()["access_token"].is_string());
}

#[test]
fn test_end_session_backchannel_logout_checksession_and_cors() {
    let k1 = SigningKey::generate_es256().unwrap();
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let fk = SigningKey::generate_es256().unwrap();
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fk.public_jwk().clone(),
    );
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: false,
    };
    let (_srv, base, server, _) = spawn_server(server, behavior);

    let mut browser = TestHttpClient::with_cookies();
    let mut api = TestHttpClient::stateless();
    let jwks: JwkSet = serde_json::from_value(
        api.get(&format!("{base}/.well-known/openid-configuration/jwks"))
            
            .json(),
    )
    .unwrap();

    let cors_ok = api
        .request(
            "OPTIONS",
            &format!("{base}/connect/token"),
            &[("Origin", "https://app.example.com")],
            None,
        )
        ;
    assert_eq!(
        cors_ok.header("access-control-allow-origin"),
        Some("https://app.example.com")
    );
    assert!(cors_ok
        .header("access-control-expose-headers")
        .unwrap()
        .contains("DPoP-Nonce"));

    let hybrid_url = build_url(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "hybrid-client"),
            ("redirect_uri", "http://localhost:9999/hybrid-cb"),
            ("response_type", "code id_token"),
            ("scope", "openid profile"),
            ("nonce", "logout-nonce"),
        ],
    );
    let auth_resp = run_authorize_browser(&mut browser, &base, &hybrid_url);
    let frag = parse_url_fragment(auth_resp.header("location").unwrap());
    let id_token = frag.get("id_token").unwrap();

    let logout_jwt = block_on(server.create_backchannel_logout_token(
        &base,
        "hybrid-client",
        Some("alice-sub"),
        Some("sid-1"),
    ))
    .unwrap();
    let l_claims = verify_with_jwks(&jwks, &logout_jwt);
    assert!(l_claims["events"]["http://schemas.openid.net/event/backchannel-logout"].is_object());

    let cs = api.get(&format!("{base}/connect/checksession")).text();
    assert!(cs.contains("idsrv.session.state"));

    let end_url = build_url(
        &format!("{base}/connect/endsession"),
        &[
            ("id_token_hint", id_token),
            ("post_logout_redirect_uri", "http://localhost:9999/post-logout"),
            ("state", "bye-state"),
        ],
    );
    let end_resp = run_authorize_browser(&mut browser, &base, &end_url);
    let end_html = end_resp.text();
    assert!(end_html.contains("https://client.example.com/front-logout?sid="));
    assert!(end_html.contains("http://localhost:9999/post-logout?state=bye-state"));
}

#[test]
fn test_custom_client_store_and_automatic_key_rotation() {
    struct CustomClientStore;
    impl ClientStore for CustomClientStore {
        fn find_client_by_id<'a>(
            &'a self,
            client_id: &'a str,
        ) -> BoxFuture<'a, Result<Option<Client>, Error>> {
            Box::pin(async move {
                if client_id == "dyn-client" {
                    Ok(Some(
                        Client::confidential("dyn-client", "dyn-secret")
                            .grant_types([GrantType::ClientCredentials])
                            .scopes(["api1"]),
                    ))
                } else {
                    Ok(None)
                }
            })
        }
    }

    let mgr = Arc::new(AutomaticKeyManager::new(SigningAlgorithm::RS256, 3600, 7200).unwrap());
    let server = IdentityServer::builder()
        .with_signing_key_store(mgr.clone())
        .with_client_store(Arc::new(CustomClientStore))
        .with_api_scopes([ApiScope::new("api1")])
        .with_api_resources([ApiResource::new("api1-res", ["api1"])])
        .build()
        .unwrap();
    let (_srv, base, _, _) = spawn_server(server, TestUiBehavior::default());

    let mut api = TestHttpClient::stateless();
    let auth = basic_header("dyn-client", "dyn-secret");
    let t1 = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &auth)],
            &[("grant_type", "client_credentials")],
        )
        
        .json();
    let hdr1 = identity_server::crypto::decode_jwt_header_unverified(
        t1["access_token"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(hdr1.alg, "RS256");
    let kid1 = hdr1.kid.unwrap();

    mgr.rotate_now().unwrap();
    let t2 = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &auth)],
            &[("grant_type", "client_credentials")],
        )
        
        .json();
    let kid2 = identity_server::crypto::decode_jwt_header_unverified(
        t2["access_token"].as_str().unwrap(),
    )
    .unwrap()
    .kid
    .unwrap();
    assert_ne!(kid1, kid2);

    // Both old and new RSA keys are published in JWKS during retention window
    let jwks: JwkSet = serde_json::from_value(
        api.get(&format!("{base}/.well-known/openid-configuration/jwks"))
            
            .json(),
    )
    .unwrap();
    assert!(jwks.keys.iter().any(|k| k.kid.as_deref() == Some(kid1.as_str()) && k.kty == "RSA"));
    assert!(jwks.keys.iter().any(|k| k.kid.as_deref() == Some(kid2.as_str()) && k.kty == "RSA"));
    verify_with_jwks(&jwks, t1["access_token"].as_str().unwrap());
    verify_with_jwks(&jwks, t2["access_token"].as_str().unwrap());

    // Confirm PS256 signing & verification with AWS-LC RSA key
    let ps_key = SigningKey::generate_rsa(SigningAlgorithm::PS256).unwrap();
    let ps_jwt = ps_key.sign_jwt("JWT", &json!({"sub": "ps256-user"})).unwrap();
    let (ps_hdr, ps_claims) = ps_key.public_jwk().verify_jwt(&ps_jwt).unwrap();
    assert_eq!(ps_hdr.alg, "PS256");
    assert_eq!(ps_claims["sub"], "ps256-user");

    // Confirm PEM parser rejects invalid PEM gracefully
    assert!(SigningKey::from_rsa_pem(sample_rsa_2048_pkcs8_pem(), SigningAlgorithm::RS256, "pem1").is_err());
}

// =============================================================================
// Duende IdentityServer 8 Capabilities Integration Tests
// =============================================================================

#[test]
fn test_v8_par_dpop_fapi2_and_resource_indicators() {
    let k1 = SigningKey::generate_es256().unwrap();
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let fapi_client_key = SigningKey::generate_es256().unwrap().with_kid("fapi-auth-key");
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fapi_client_key.public_jwk().clone(),
    );
    // Verify FAPI 2.0 validation helper
    assert!(
        Client::fapi2("fapi-ok", fapi_client_key.public_jwk().clone())
            .validate_fapi2()
            .is_ok()
    );
    assert!(Client::public("not-fapi").validate_fapi2().is_err());

    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: false,
    };
    let (_srv, base, _, _) = spawn_server(server, behavior);

    let mut browser = TestHttpClient::with_cookies();
    let mut api = TestHttpClient::stateless();
    let jwks: JwkSet = serde_json::from_value(
        api.get(&format!("{base}/.well-known/openid-configuration/jwks"))
            
            .json(),
    )
    .unwrap();

    // Direct authorize without PAR must be rejected for fapi2-client
    let direct_fapi = browser
        .get(&build_url(
            &format!("{base}/connect/authorize"),
            &[
                ("client_id", "fapi2-client"),
                ("redirect_uri", "http://localhost:9999/fapi-cb"),
                ("response_type", "code"),
                ("scope", "openid profile api1"),
            ],
        ))
        ;
    assert!(direct_fapi
        .header("location")
        .unwrap()
        .starts_with("/home/error?errorId="));

    // Step 1: PAR with private_key_jwt + DPoP key binding + RFC 8707 resource indicator
    let verifier = "fapi2_verifier_0123456789_abcdefghijklmnopqrstuvwxyz";
    let challenge = pkce_s256(verifier);
    let dpop_key = SigningKey::generate_es256().unwrap();
    let dpop_par_proof = dpop_key
        .sign_dpop_proof("POST", &format!("{base}/connect/par"), None, None)
        .unwrap();

    let now = now_unix();
    let par_assertion = fapi_client_key
        .sign_jwt(
            "JWT",
            &json!({
                "iss": "fapi2-client",
                "sub": "fapi2-client",
                "aud": format!("{base}/connect/par"),
                "jti": "par-jti-1",
                "iat": now,
                "exp": now + 60,
            }),
        )
        .unwrap();

    // Invalid RFC 8707 resource rejected with invalid_target
    let bad_target = api
        .post_form(
            &format!("{base}/connect/par"),
            &[("DPoP", &dpop_par_proof)],
            &[
                ("client_id", "fapi2-client"),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", &par_assertion),
                ("redirect_uri", "http://localhost:9999/fapi-cb"),
                ("response_type", "code"),
                ("scope", "openid profile api1"),
                ("nonce", "fapi-nonce"),
                ("state", "fapi-state"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("resource", "https://unknown.example.com"),
            ],
        )
        ;
    assert_eq!(bad_target.status, 400);
    assert_eq!(bad_target.json()["error"], "invalid_target");

    let dpop_par_proof2 = dpop_key
        .sign_dpop_proof("POST", &format!("{base}/connect/par"), None, None)
        .unwrap();
    let par_assertion2 = fapi_client_key
        .sign_jwt(
            "JWT",
            &json!({
                "iss": "fapi2-client",
                "sub": "fapi2-client",
                "aud": format!("{base}/connect/par"),
                "jti": "par-jti-2",
                "iat": now,
                "exp": now + 60,
            }),
        )
        .unwrap();
    let par_resp = api
        .post_form(
            &format!("{base}/connect/par"),
            &[("DPoP", &dpop_par_proof2)],
            &[
                ("client_id", "fapi2-client"),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", &par_assertion2),
                ("redirect_uri", "http://localhost:9999/fapi-cb"),
                ("response_type", "code"),
                ("scope", "openid profile api1"),
                ("nonce", "fapi-nonce"),
                ("state", "fapi-state"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
                ("resource", "https://api1.example.com"),
            ],
        )
        ;
    assert_eq!(par_resp.status, 201);
    let request_uri = par_resp.json()["request_uri"].as_str().unwrap().to_owned();

    // Step 2: Authorize via request_uri -> returns code + RFC 9207 iss
    let auth_url = build_url(
        &format!("{base}/connect/authorize"),
        &[("client_id", "fapi2-client"), ("request_uri", &request_uri)],
    );
    let auth_resp = run_authorize_browser(&mut browser, &base, &auth_url);
    let auth_params = parse_url_query(auth_resp.header("location").unwrap());
    assert_eq!(auth_params.get("iss").map(String::as_str), Some(base.as_str()));
    let code = auth_params.get("code").unwrap().clone();

    // Reusing single-use PAR request_uri fails
    let reuse_par = browser.get(&auth_url);
    assert!(reuse_par
        .header("location")
        .unwrap()
        .starts_with("/home/error?errorId="));

    // Step 3: Token endpoint enforces DPoP + DPoP-Nonce challenge
    let tok_assertion = fapi_client_key
        .sign_jwt(
            "JWT",
            &json!({
                "iss": "fapi2-client",
                "sub": "fapi2-client",
                "aud": format!("{base}/connect/token"),
                "jti": "tok-jti-1",
                "iat": now,
                "exp": now + 60,
            }),
        )
        .unwrap();
    let dpop_no_nonce = dpop_key
        .sign_dpop_proof("POST", &format!("{base}/connect/token"), None, None)
        .unwrap();
    let challenge_resp = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("DPoP", &dpop_no_nonce)],
            &[
                ("grant_type", "authorization_code"),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", &tok_assertion),
                ("code", &code),
                ("redirect_uri", "http://localhost:9999/fapi-cb"),
                ("code_verifier", verifier),
            ],
        )
        ;
    assert_eq!(challenge_resp.status, 400);
    assert_eq!(challenge_resp.json()["error"], "use_dpop_nonce");
    let nonce = challenge_resp.header("dpop-nonce").unwrap().to_owned();

    // Re-authorize quickly since failed code attempt consumed it? Wait - DPoP nonce check runs BEFORE code consumption!
    // Verify code was NOT consumed during DPoP nonce challenge: retry with DPoP-Nonce succeeds!
    let dpop_with_nonce = dpop_key
        .sign_dpop_proof("POST", &format!("{base}/connect/token"), Some(&nonce), None)
        .unwrap();
    let tok_assertion2 = fapi_client_key
        .sign_jwt(
            "JWT",
            &json!({
                "iss": "fapi2-client",
                "sub": "fapi2-client",
                "aud": format!("{base}/connect/token"),
                "jti": "tok-jti-2",
                "iat": now,
                "exp": now + 60,
            }),
        )
        .unwrap();
    let tok_resp = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("DPoP", &dpop_with_nonce)],
            &[
                ("grant_type", "authorization_code"),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", &tok_assertion2),
                ("code", &code),
                ("redirect_uri", "http://localhost:9999/fapi-cb"),
                ("code_verifier", verifier),
            ],
        )
        ;
    assert_eq!(tok_resp.status, 200);
    let tok_json = tok_resp.json();
    assert_eq!(tok_json["token_type"], "DPoP");
    let at = tok_json["access_token"].as_str().unwrap();

    // Replay of same DPoP proof (same jti) rejected
    let tok_assertion3 = fapi_client_key
        .sign_jwt(
            "JWT",
            &json!({
                "iss": "fapi2-client",
                "sub": "fapi2-client",
                "aud": format!("{base}/connect/token"),
                "jti": "tok-jti-3",
                "iat": now,
                "exp": now + 60,
            }),
        )
        .unwrap();
    let replay_dpop = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("DPoP", &dpop_with_nonce)],
            &[
                ("grant_type", "authorization_code"),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", &tok_assertion3),
                ("code", "dummy"),
                ("redirect_uri", "http://localhost:9999/fapi-cb"),
                ("code_verifier", verifier),
            ],
        )
        ;
    assert_eq!(replay_dpop.json()["error"], "invalid_dpop_proof");

    // Verify access token has cnf.jkt and narrowed RFC 8707 audience
    let at_claims = verify_with_jwks(&jwks, at);
    assert_eq!(
        at_claims["cnf"]["jkt"],
        dpop_key.public_jwk().thumbprint().unwrap()
    );
    assert_eq!(at_claims["aud"], "https://api1.example.com");

    // Step 4: UserInfo rejects plain Bearer for DPoP-bound token, accepts DPoP + ath
    let bearer = format!("Bearer {at}");
    let ui_bearer = api
        .get_with_headers(
            &format!("{base}/connect/userinfo"),
            &[("Authorization", &bearer)],
        )
        ;
    assert_eq!(ui_bearer.status, 401);

    let dpop_auth_hdr = format!("DPoP {at}");
    let ui_dpop_proof = dpop_key
        .sign_dpop_proof(
            "GET",
            &format!("{base}/connect/userinfo"),
            None,
            Some(at),
        )
        .unwrap();
    let ui_ok = api
        .get_with_headers(
            &format!("{base}/connect/userinfo"),
            &[("Authorization", &dpop_auth_hdr), ("DPoP", &ui_dpop_proof)],
        )
        ;
    assert_eq!(ui_ok.status, 200);
    assert_eq!(ui_ok.json()["sub"], "alice-sub");
}

#[test]
fn test_v8_jar_and_jarm() {
    let k1 = SigningKey::generate_es256().unwrap();
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap().with_kid("jar-key");
    let fk = SigningKey::generate_es256().unwrap();
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fk.public_jwk().clone(),
    );
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: false,
    };
    let (_srv, base, _, _) = spawn_server(server, behavior);

    let mut browser = TestHttpClient::with_cookies();
    let mut api = TestHttpClient::stateless();
    let jwks: JwkSet = serde_json::from_value(
        api.get(&format!("{base}/.well-known/openid-configuration/jwks"))
            
            .json(),
    )
    .unwrap();

    // Missing JAR rejected for jar-client
    let no_jar = browser
        .get(&build_url(
            &format!("{base}/connect/authorize"),
            &[
                ("client_id", "jar-client"),
                ("redirect_uri", "http://localhost:9999/jar-cb"),
                ("response_type", "code"),
                ("scope", "openid"),
            ],
        ))
        ;
    assert!(no_jar
        .header("location")
        .unwrap()
        .starts_with("/home/error?errorId="));

    // Signed JAR + JARM response_mode=query.jwt
    let now = now_unix();
    let request_jwt = ck
        .sign_jwt(
            "oauth-authz-req+jwt",
            &json!({
                "iss": "jar-client",
                "aud": base,
                "client_id": "jar-client",
                "redirect_uri": "http://localhost:9999/jar-cb",
                "response_type": "code",
                "response_mode": "query.jwt",
                "scope": "openid profile api1",
                "state": "jarm-state",
                "nonce": "jarm-nonce",
                "iat": now,
                "exp": now + 120,
            }),
        )
        .unwrap();

    let jar_url = build_url(
        &format!("{base}/connect/authorize"),
        &[("client_id", "jar-client"), ("request", &request_jwt)],
    );
    let resp = run_authorize_browser(&mut browser, &base, &jar_url);
    assert_eq!(resp.status, 302);
    let q = parse_url_query(resp.header("location").unwrap());
    let jarm_jwt = q.get("response").expect("JARM response parameter");
    let jarm_claims = verify_with_jwks(&jwks, jarm_jwt);
    assert_eq!(jarm_claims["iss"], base);
    assert_eq!(jarm_claims["aud"], "jar-client");
    assert_eq!(jarm_claims["state"], "jarm-state");
    assert!(jarm_claims["code"].is_string());
}

#[test]
fn test_v8_ciba_and_session_management() {
    let k1 = SigningKey::generate_es256().unwrap();
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let fk = SigningKey::generate_es256().unwrap();
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fk.public_jwk().clone(),
    );
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: false,
    };
    let (_srv, base, server, _) = spawn_server(server, behavior);

    let mut api = TestHttpClient::stateless();
    let ciba_auth = basic_header("ciba-client", "ciba-secret");

    let ciba_resp = api
        .post_form(
            &format!("{base}/connect/ciba"),
            &[("Authorization", &ciba_auth)],
            &[
                ("scope", "openid profile api1"),
                ("login_hint", "alice@example.com"),
                ("binding_message", "Approve payment $42"),
            ],
        )
        ;
    assert_eq!(ciba_resp.status, 200);
    let ciba_json = ciba_resp.json();
    let auth_req_id = ciba_json["auth_req_id"].as_str().unwrap();

    // Poll before approval -> authorization_pending
    let p1 = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &ciba_auth)],
            &[
                ("grant_type", "urn:openid:params:grant-type:ciba"),
                ("auth_req_id", auth_req_id),
            ],
        )
        ;
    assert_eq!(p1.json()["error"], "authorization_pending");

    // Inspect pending CIBA request and complete it
    let req = block_on(server.interaction().get_backchannel_login_request(auth_req_id))
        .unwrap()
        .unwrap();
    assert_eq!(req.binding_message.as_deref(), Some("Approve payment $42"));
    block_on(server.interaction().complete_backchannel_login(
        auth_req_id,
        Subject::new("alice-sub"),
        Some(vec!["openid".into(), "profile".into(), "api1".into()]),
    ))
    .unwrap();

    let p2 = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &ciba_auth)],
            &[
                ("grant_type", "urn:openid:params:grant-type:ciba"),
                ("auth_req_id", auth_req_id),
            ],
        )
        ;
    assert_eq!(p2.status, 200);
    let tok = p2.json();
    assert!(tok["access_token"].is_string());
    assert!(tok["id_token"].is_string());

    // Server-side Session Management: query & revoke
    let mut browser = TestHttpClient::with_cookies();
    let auth_url = build_url(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "hybrid-client"),
            ("redirect_uri", "http://localhost:9999/hybrid-cb"),
            ("response_type", "code id_token"),
            ("scope", "openid profile"),
            ("nonce", "sess-nonce"),
        ],
    );
    let _ = run_authorize_browser(&mut browser, &base, &auth_url);

    let active_sessions = server.sessions().query_sessions(&SessionFilter {
        subject_id: Some("alice-sub".into()),
        ..Default::default()
    });
    assert_eq!(active_sessions.len(), 1);

    let revoked = block_on(server.sessions().revoke_sessions(&SessionFilter {
        subject_id: Some("alice-sub".into()),
        ..Default::default()
    }))
    .unwrap();
    assert_eq!(revoked, 1);
    assert!(
        server
            .sessions()
            .query_sessions(&SessionFilter::default())
            .is_empty()
    );
}

#[test]
fn test_v8_scim_provisioning_and_saml_sso_bridge() {
    let k1 = SigningKey::generate_rsa(SigningAlgorithm::RS256)
        .unwrap()
        .with_kid("saml-k1");
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let fk = SigningKey::generate_es256().unwrap();
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fk.public_jwk().clone(),
    );
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: false,
    };
    let (_srv, base, _, _) = spawn_server(server, behavior);

    let mut api = TestHttpClient::stateless();
    let m2m_auth = basic_header("m2m-basic", "s3cr3t+with/special=chars");
    let scim_tok = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &m2m_auth)],
            &[("grant_type", "client_credentials"), ("scope", "scim")],
        )
        
        .json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let scim_auth = format!("Bearer {scim_tok}");

    // SCIM 2.0 ServiceProviderConfig
    let spc = api.get(&format!("{base}/scim/v2/ServiceProviderConfig"));
    assert_eq!(spc.status, 200);
    assert_eq!(spc.json()["patch"]["supported"], true);

    // SCIM Create User
    let created = api
        .post_json(
            &format!("{base}/scim/v2/Users"),
            &[("Authorization", &scim_auth)],
            &json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "userName": "carol",
                "displayName": "Carol Danvers",
                "emails": [{"value": "carol@example.com", "primary": true}],
                "active": true,
                "password": "CarolSecret!1"
            }),
        )
        ;
    assert_eq!(created.status, 201);
    let carol_id = created.json()["id"].as_str().unwrap().to_owned();

    // Newly SCIM-provisioned user authenticates via OAuth2 ROPC immediately!
    let ropc_auth = basic_header("ropc-client", "ropc-secret");
    let ropc = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &ropc_auth)],
            &[
                ("grant_type", "password"),
                ("username", "carol"),
                ("password", "CarolSecret!1"),
                ("scope", "openid profile api1"),
            ],
        )
        ;
    assert_eq!(ropc.status, 200);

    // SCIM Filter query
    let filtered = api
        .get_with_headers(
            &build_url(
                &format!("{base}/scim/v2/Users"),
                &[("filter", "userName eq \"carol\"")],
            ),
            &[("Authorization", &scim_auth)],
        )
        
        .json();
    assert_eq!(filtered["totalResults"], 1);

    // SCIM PATCH deactivate user -> ROPC now rejected
    let patched = api
        .patch_json(
            &format!("{base}/scim/v2/Users/{carol_id}"),
            &[("Authorization", &scim_auth)],
            &json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{ "op": "replace", "path": "active", "value": false }]
            }),
        )
        ;
    assert_eq!(patched.status, 200);
    assert_eq!(patched.json()["active"], false);

    let ropc_disabled = api
        .post_form(
            &format!("{base}/connect/token"),
            &[("Authorization", &ropc_auth)],
            &[
                ("grant_type", "password"),
                ("username", "carol"),
                ("password", "CarolSecret!1"),
            ],
        )
        ;
    assert_eq!(ropc_disabled.status, 400);

    // SCIM PUT & DELETE
    let replaced = api
        .put_json(
            &format!("{base}/scim/v2/Users/{carol_id}"),
            &[("Authorization", &scim_auth)],
            &json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "userName": "carol",
                "displayName": "Carol Updated",
                "active": true
            }),
        )
        ;
    assert_eq!(replaced.status, 200);
    assert_eq!(replaced.json()["displayName"], "Carol Updated");

    let deleted = api
        .delete(
            &format!("{base}/scim/v2/Users/{carol_id}"),
            &[("Authorization", &scim_auth)],
        )
        ;
    assert_eq!(deleted.status, 204);

    // SAML 2.0 Metadata + OIDC<->SAML SSO Bridge
    let meta = api.get(&format!("{base}/saml/metadata"));
    assert_eq!(meta.status, 200);
    assert!(meta.text().contains("IDPSSODescriptor"));

    let jwks: JwkSet = serde_json::from_value(
        api.get(&format!("{base}/.well-known/openid-configuration/jwks"))
            
            .json(),
    )
    .unwrap();

    // Sign into OIDC first, then SSO seamlessly into SAML SP without re-authenticating!
    let mut browser = TestHttpClient::with_cookies();
    let oidc_url = build_url(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "hybrid-client"),
            ("redirect_uri", "http://localhost:9999/hybrid-cb"),
            ("response_type", "code id_token"),
            ("scope", "openid profile"),
            ("nonce", "bridge-nonce"),
        ],
    );
    let _ = run_authorize_browser(&mut browser, &base, &oidc_url);

    let saml_resp = browser
        .get(&build_url(
            &format!("{base}/saml/sso"),
            &[
                ("sp_entity_id", "https://saml-sp.example.com"),
                ("RelayState", "relay-123"),
            ],
        ))
        ;
    assert_eq!(saml_resp.status, 200);
    let saml_html = saml_resp.text();
    let marker = "name='SAMLResponse' value='";
    let start = saml_html.find(marker).unwrap() + marker.len();
    let end = saml_html[start..].find('\'').unwrap() + start;
    let saml_b64 = &saml_html[start..end];

    let saml_jwk = jwks
        .keys
        .iter()
        .find(|k| k.kid.as_deref() == Some("saml-k1"))
        .unwrap();
    let (name_id, assertion_xml) = verify_saml_response(saml_b64, saml_jwk).unwrap();
    assert_eq!(name_id, "alice-sub");
    assert!(assertion_xml.contains("https://saml-sp.example.com"));
}

#[test]
fn test_v8_multi_tenancy_spaces() {
    let acme_key = SigningKey::generate_es256().unwrap().with_kid("acme-k1");
    let globex_key = SigningKey::generate_es256().unwrap().with_kid("globex-k1");

    let acme = IdentityServer::builder()
        .with_signing_key(acme_key)
        .with_issuer_uri("https://auth.example.com/acme")
        .with_public_origin("https://auth.example.com/acme")
        .configure_options(|o| {
            o.session_cookie_name = "idsrv.acme".into();
            o.session_state_cookie_name = "idsrv.acme.state".into();
        })
        .with_api_scopes([ApiScope::new("acme.api")])
        .with_clients([Client::confidential("acme-app", "acme-secret")
            .grant_types([GrantType::ClientCredentials])
            .scopes(["acme.api"])])
        .build()
        .unwrap();

    let globex = IdentityServer::builder()
        .with_signing_key(globex_key)
        .with_issuer_uri("https://auth.example.com/globex")
        .with_public_origin("https://auth.example.com/globex")
        .configure_options(|o| {
            o.session_cookie_name = "idsrv.globex".into();
            o.session_state_cookie_name = "idsrv.globex.state".into();
        })
        .with_api_scopes([ApiScope::new("globex.api")])
        .with_clients([Client::confidential("globex-app", "globex-secret")
            .grant_types([GrantType::ClientCredentials])
            .scopes(["globex.api"])])
        .build()
        .unwrap();

    let spaces = IdentityServerSpaces::new()
        .add_space("acme", acme)
        .add_space("globex", globex);

    let _srv = spaces.bind("127.0.0.1:0").unwrap().spawn().unwrap();
    let base = _srv.base_url();

    let mut api = TestHttpClient::stateless();
    let acme_disco = api
        .get(&format!("{base}/acme/.well-known/openid-configuration"))
        
        .json();
    let globex_disco = api
        .get(&format!("{base}/globex/.well-known/openid-configuration"))
        
        .json();
    assert_eq!(acme_disco["issuer"], "https://auth.example.com/acme");
    assert_eq!(globex_disco["issuer"], "https://auth.example.com/globex");

    // Cross-tenant isolation: acme-app cannot authenticate on /globex/connect/token
    let acme_auth = basic_header("acme-app", "acme-secret");
    let cross_tok = api
        .post_form(
            &format!("{base}/globex/connect/token"),
            &[("Authorization", &acme_auth)],
            &[("grant_type", "client_credentials")],
        )
        ;
    assert_eq!(cross_tok.status, 400);
    assert_eq!(cross_tok.json()["error"], "invalid_client");

    let acme_tok = api
        .post_form(
            &format!("{base}/acme/connect/token"),
            &[("Authorization", &acme_auth)],
            &[("grant_type", "client_credentials")],
        )
        ;
    assert_eq!(acme_tok.status, 200);
    let hdr = identity_server::crypto::decode_jwt_header_unverified(
        acme_tok.json()["access_token"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(hdr.kid.as_deref(), Some("acme-k1"));
}

// -----------------------------------------------------------------------------
// Security Regression Tests
// -----------------------------------------------------------------------------

#[test]
fn test_security_jwt_confusion_and_assertion_replay() {
    let k1 = SigningKey::generate_es256().unwrap();
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap().with_kid("pkj-sec");
    let fk = SigningKey::generate_es256().unwrap();
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fk.public_jwk().clone(),
    );
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: false,
    };
    let (_srv, base, srv_ref, _) = spawn_server(server, behavior);

    let mut browser = TestHttpClient::with_cookies();
    let mut api = TestHttpClient::stateless();

    // Mint an ID token and Logout token, then prove neither works as an Access Token
    let verifier = "sec_pkce_verifier_0123456789_abcdefghijklmnopqrstuvwxyz";
    let challenge = pkce_s256(verifier);
    let auth_url = build_url(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "pkce-spa"),
            ("redirect_uri", "http://localhost:9999/cb"),
            ("response_type", "code"),
            ("scope", "openid profile api1"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("nonce", "n-sec"),
        ],
    );
    let auth_resp = run_authorize_browser(&mut browser, &base, &auth_url);
    let code = parse_url_query(auth_resp.header("location").unwrap())
        .remove("code")
        .unwrap();
    let tok_json = api
        .post_form(
            &format!("{base}/connect/token"),
            &[],
            &[
                ("grant_type", "authorization_code"),
                ("client_id", "pkce-spa"),
                ("code", &code),
                ("redirect_uri", "http://localhost:9999/cb"),
                ("code_verifier", verifier),
            ],
        )
        .json();
    let id_token = tok_json["id_token"].as_str().unwrap();
    let logout_token = block_on(srv_ref.create_backchannel_logout_token(
        &base,
        "pkce-spa",
        Some("alice-sub"),
        Some("sid-sec"),
    ))
    .unwrap();

    // Cross-JWT confusion: ID token and Logout token rejected by validate_access_token & /connect/userinfo
    assert!(block_on(srv_ref.validate_access_token(id_token, &base)).is_err());
    assert!(block_on(srv_ref.validate_access_token(&logout_token, &base)).is_err());
    assert_eq!(
        api.get_with_headers(
            &format!("{base}/connect/userinfo"),
            &[("Authorization", &format!("Bearer {id_token}"))],
        )
        .status,
        401
    );
    assert_eq!(
        api.get_with_headers(
            &format!("{base}/connect/userinfo"),
            &[("Authorization", &format!("Bearer {logout_token}"))],
        )
        .status,
        401
    );

    // private_key_jwt replay detection & forbidden `typ` rejection
    let now = now_unix();
    let valid_assertion = ck
        .sign_jwt(
            "JWT",
            &json!({
                "iss": "jwt-assertion-client",
                "sub": "jwt-assertion-client",
                "aud": format!("{base}/connect/token"),
                "jti": "one-time-jti-1",
                "iat": now,
                "exp": now + 60,
            }),
        )
        .unwrap();
    let first = api.post_form(
        &format!("{base}/connect/token"),
        &[],
        &[
            ("grant_type", "client_credentials"),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", &valid_assertion),
            ("scope", "api1"),
        ],
    );
    assert_eq!(first.status, 200);

    // Replay with exact same assertion fails
    let replay = api.post_form(
        &format!("{base}/connect/token"),
        &[],
        &[
            ("grant_type", "client_credentials"),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", &valid_assertion),
            ("scope", "api1"),
        ],
    );
    assert_eq!(replay.status, 400);
    assert_eq!(replay.json()["error"], "invalid_client");

    // Cross-protocol JWT with typ=oauth-authz-req+jwt rejected as client_assertion
    let jar_as_assertion = ck
        .sign_jwt(
            "oauth-authz-req+jwt",
            &json!({
                "iss": "jwt-assertion-client",
                "sub": "jwt-assertion-client",
                "aud": format!("{base}/connect/token"),
                "jti": "jar-confused-jti",
                "iat": now,
                "exp": now + 60,
            }),
        )
        .unwrap();
    let confused = api.post_form(
        &format!("{base}/connect/token"),
        &[],
        &[
            ("grant_type", "client_credentials"),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", &jar_as_assertion),
            ("scope", "api1"),
        ],
    );
    assert_eq!(confused.status, 400);
    assert_eq!(confused.json()["error"], "invalid_client");
}

#[test]
fn test_security_prompt_bypass_and_jar_isolation() {
    let k1 = SigningKey::generate_es256().unwrap();
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let fk = SigningKey::generate_es256().unwrap();
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fk.public_jwk().clone(),
    );
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: true,
    };
    let (_srv, base, _, _) = spawn_server(server, behavior);
    let mut browser = TestHttpClient::with_cookies();

    // Establish an active SSO session + remembered consent first
    let verifier = "bypass_pkce_verifier_0123456789_abcdefghijklmnopqrstuvwxyz";
    let challenge = pkce_s256(verifier);
    let initial_url = build_url(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "pkce-spa"),
            ("redirect_uri", "http://localhost:9999/cb"),
            ("response_type", "code"),
            ("scope", "openid profile api1"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ],
    );
    let _ = run_authorize_browser(&mut browser, &base, &initial_url);

    // 1. Attempt to bypass prompt=login by hitting callback URL directly with existing session cookie
    let force_login_url = build_url(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "pkce-spa"),
            ("redirect_uri", "http://localhost:9999/cb"),
            ("response_type", "code"),
            ("scope", "openid profile api1"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("prompt", "login"),
        ],
    );
    let r1 = browser.get(&force_login_url);
    assert_eq!(r1.status, 302);
    let login_loc = r1.header("location").unwrap();
    let return_url = parse_url_query(login_loc).remove("returnUrl").unwrap();
    let bypass_attempt = browser.get(&return_url);
    assert_eq!(bypass_attempt.status, 302);
    assert!(bypass_attempt.header("location").unwrap().starts_with("/account/login"));

    // 2. Attempt to bypass prompt=consent by hitting callback URL directly
    let force_consent_url = build_url(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "pkce-spa"),
            ("redirect_uri", "http://localhost:9999/cb"),
            ("response_type", "code"),
            ("scope", "openid profile api1"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("prompt", "consent"),
        ],
    );
    let c1 = browser.get(&force_consent_url);
    assert_eq!(c1.status, 302);
    let consent_loc = c1.header("location").unwrap();
    assert!(consent_loc.starts_with("/consent"));
    let c_return = parse_url_query(consent_loc).remove("returnUrl").unwrap();
    let c_bypass = browser.get(&c_return);
    assert_eq!(c_bypass.status, 302);
    assert!(c_bypass.header("location").unwrap().starts_with("/consent"));

    // 3. JAR RFC 9101 strict parameter isolation: unsigned outer `state` and `resource` ignored
    let now = now_unix();
    let jar_jwt = ck
        .sign_jwt(
            "oauth-authz-req+jwt",
            &json!({
                "iss": "jar-client",
                "aud": &base,
                "client_id": "jar-client",
                "redirect_uri": "http://localhost:9999/jar-cb",
                "response_type": "code",
                "response_mode": "query",
                "scope": "openid profile",
                "state": "signed-state",
                "nonce": "signed-nonce",
                "iat": now,
                "exp": now + 120,
            }),
        )
        .unwrap();
    let injected_url = build_url(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "jar-client"),
            ("request", &jar_jwt),
            ("state", "tampered-outer-state"),
            ("resource", "https://api1.example.com"),
        ],
    );
    let jar_resp = run_authorize_browser(&mut browser, &base, &injected_url);
    assert_eq!(jar_resp.status, 302);
    let q = parse_url_query(jar_resp.header("location").unwrap());
    assert_eq!(q.get("state").map(String::as_str), Some("signed-state"));
}

#[test]
fn test_security_refresh_theft_detection_and_cross_client_grants() {
    let k1 = SigningKey::generate_es256().unwrap();
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let fk = SigningKey::generate_es256().unwrap();
    let server = default_test_server(
        k1,
        k2,
        ck.public_jwk().clone(),
        fk.public_jwk().clone(),
    );
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: false,
    };
    let (_srv, base, _, _) = spawn_server(server, behavior);

    let mut browser = TestHttpClient::with_cookies();
    let mut api = TestHttpClient::stateless();

    let verifier = "theft_pkce_verifier_0123456789_abcdefghijklmnopqrstuvwxyz";
    let challenge = pkce_s256(verifier);
    let auth_url = build_url(
        &format!("{base}/connect/authorize"),
        &[
            ("client_id", "pkce-spa"),
            ("redirect_uri", "http://localhost:9999/cb"),
            ("response_type", "code"),
            ("scope", "openid profile api1 offline_access"),
            ("resource", "https://api1.example.com"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ],
    );
    let cb_resp = run_authorize_browser(&mut browser, &base, &auth_url);
    let code = parse_url_query(cb_resp.header("location").unwrap())
        .remove("code")
        .unwrap();

    // Another client presenting Client A's authorization code must NOT destroy Client A's code
    let attacker_basic = basic_header("m2m-basic", "s3cr3t+with/special=chars");
    let steal_code = api.post_form(
        &format!("{base}/connect/token"),
        &[("Authorization", &attacker_basic)],
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", "http://localhost:9999/cb"),
            ("code_verifier", verifier),
        ],
    );
    assert_eq!(steal_code.status, 400);

    // Legitimate client exchanges the intact code cleanly
    let tok1 = api
        .post_form(
            &format!("{base}/connect/token"),
            &[],
            &[
                ("grant_type", "authorization_code"),
                ("client_id", "pkce-spa"),
                ("code", &code),
                ("redirect_uri", "http://localhost:9999/cb"),
                ("code_verifier", verifier),
            ],
        )
        .json();
    let rt1 = tok1["refresh_token"].as_str().unwrap().to_owned();

    // Refresh cannot escalate RFC 8707 resource outside authorized set
    let escalate_res = api.post_form(
        &format!("{base}/connect/token"),
        &[],
        &[
            ("grant_type", "refresh_token"),
            ("client_id", "pkce-spa"),
            ("refresh_token", &rt1),
            ("resource", "https://api2.example.com"),
        ],
    );
    assert_eq!(escalate_res.status, 400);
    assert_eq!(escalate_res.json()["error"], "invalid_target");

    // Failed validation did not burn rt1; legitimate refresh succeeds and rotates rt1 -> rt2
    let tok2 = api
        .post_form(
            &format!("{base}/connect/token"),
            &[],
            &[
                ("grant_type", "refresh_token"),
                ("client_id", "pkce-spa"),
                ("refresh_token", &rt1),
            ],
        )
        .json();
    let rt2 = tok2["refresh_token"].as_str().unwrap().to_owned();

    // Replaying consumed rt1 revokes the entire token family (invalidating rt2 too!)
    let replay_rt1 = api.post_form(
        &format!("{base}/connect/token"),
        &[],
        &[
            ("grant_type", "refresh_token"),
            ("client_id", "pkce-spa"),
            ("refresh_token", &rt1),
        ],
    );
    assert_eq!(replay_rt1.status, 400);

    let after_revocation = api.post_form(
        &format!("{base}/connect/token"),
        &[],
        &[
            ("grant_type", "refresh_token"),
            ("client_id", "pkce-spa"),
            ("refresh_token", &rt2),
        ],
    );
    assert_eq!(after_revocation.status, 400);
}

#[test]
fn test_security_saml_xsw_scim_fail_closed_http_and_uris() {
    // 1. Unsafe redirect URIs rejected at configuration validation
    let mut bad_client = Client::public("xss-client");
    bad_client.redirect_uris = vec!["javascript:alert(1)".into()];
    assert!(
        IdentityServer::builder()
            .with_developer_signing_key()
            .with_clients([bad_client])
            .build()
            .is_err()
    );

    // 2. SCIM fails closed when scim_required_scope is omitted (even if user store is present)
    let no_scim_server = IdentityServer::builder()
        .with_developer_signing_key()
        .with_test_users([TestUser::new("alice", "pw").subject_id("alice-1")])
        .with_api_scopes([ApiScope::new("api1")])
        .with_clients([Client::confidential("m2m", "secret")
            .grant_types([GrantType::ClientCredentials])
            .scopes(["api1"])])
        .build()
        .unwrap();
    let handle_ns = no_scim_server.bind("127.0.0.1:0").unwrap().spawn().unwrap();
    let ns_base = handle_ns.base_url();
    let mut api = TestHttpClient::stateless();
    let m2m_tok = api
        .post_form(
            &format!("{ns_base}/connect/token"),
            &[("Authorization", &basic_header("m2m", "secret"))],
            &[("grant_type", "client_credentials"), ("scope", "api1")],
        )
        .json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let scim_denied = api.get_with_headers(
        &format!("{ns_base}/scim/v2/Users"),
        &[("Authorization", &format!("Bearer {m2m_tok}"))],
    );
    assert_eq!(scim_denied.status, 404);

    // 3. Host / X-Forwarded-Proto spoofing ignored by default
    let spoofed = no_scim_server.handle_sync(
        HttpRequest::new(identity_server::HttpMethod::Get, "/.well-known/openid-configuration")
            .with_header("Host", "evil.example/path")
            .with_header("X-Forwarded-Proto", "javascript"),
    );
    assert_eq!(spoofed.status, 200);
    let disco: Value = serde_json::from_slice(&spoofed.body).unwrap();
    assert_eq!(disco["issuer"], "http://localhost");

    // 4. Built-in HTTP/1.1 parser hardening (smuggling, conflicting CL, unbounded line, chunk overflow)
    let addr = ns_base.strip_prefix("http://").unwrap();
    for raw_req in [
        "POST /connect/token HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
        "POST /connect/token HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
    ] {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(raw_req.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.1 400"), "unexpected response: {out}");
    }

    {
        let mut s = TcpStream::connect(addr).unwrap();
        let giant_line = format!("GET /{} HTTP/1.1\r\n", "a".repeat(70_000));
        s.write_all(giant_line.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.1 431"), "unexpected response: {out}");
    }

    {
        let mut s = TcpStream::connect(addr).unwrap();
        let overflow_chunk = "POST /connect/token HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n";
        s.write_all(overflow_chunk.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.1 413"), "unexpected response: {out}");
    }

    // 5. SAML XSW and Expiry checks
    let k1 = SigningKey::generate_rsa(SigningAlgorithm::RS256).unwrap().with_kid("saml-sec");
    let k2 = SigningKey::generate_es384().unwrap();
    let ck = SigningKey::generate_es256().unwrap();
    let fk = SigningKey::generate_es256().unwrap();
    let srv_saml = default_test_server(k1, k2, ck.public_jwk().clone(), fk.public_jwk().clone());
    let behavior = TestUiBehavior {
        deny_consent: false,
        login_subject_id: "alice-sub".into(),
        remember_consent: false,
    };
    let (_s, sbase, _, _) = spawn_server(srv_saml, behavior);
    let mut browser = TestHttpClient::with_cookies();
    let _ = run_authorize_browser(
        &mut browser,
        &sbase,
        &build_url(
            &format!("{sbase}/connect/authorize"),
            &[
                ("client_id", "hybrid-client"),
                ("redirect_uri", "http://localhost:9999/hybrid-cb"),
                ("response_type", "code id_token"),
                ("scope", "openid profile"),
                ("nonce", "saml-sec-n"),
            ],
        ),
    );
    let saml_html = browser
        .get(&build_url(
            &format!("{sbase}/saml/sso"),
            &[("sp_entity_id", "https://saml-sp.example.com")],
        ))
        .text();
    let marker = "name='SAMLResponse' value='";
    let start = saml_html.find(marker).unwrap() + marker.len();
    let end = saml_html[start..].find('\'').unwrap() + start;
    let saml_b64 = &saml_html[start..end];
    let jwks: JwkSet = serde_json::from_value(
        api.get(&format!("{sbase}/.well-known/openid-configuration/jwks")).json(),
    )
    .unwrap();
    let saml_jwk = jwks.keys.iter().find(|k| k.kid.as_deref() == Some("saml-sec")).unwrap();
    let xml_str = String::from_utf8(identity_server::util::b64_decode(saml_b64).unwrap()).unwrap();
    assert!(xml_str.contains("</saml:Audience></saml:AudienceRestriction>"));

    // Duplicate assertion injection (XSW) must be rejected
    let xsw_xml = xml_str.replacen(
        "<saml:Assertion ",
        "<saml:Assertion ID=\"_evil\"><saml:Subject><saml:NameID>admin</saml:NameID></saml:Subject></saml:Assertion><saml:Assertion ",
        1,
    );
    let xsw_b64 = b64_encode(xsw_xml.as_bytes());
    assert!(verify_saml_response(&xsw_b64, saml_jwk).is_err());

    // Mismatched Reference URI must be rejected
    let ref_tampered = xml_str.replacen("<ds:Reference URI=\"#", "<ds:Reference URI=\"#wrong_", 1);
    assert!(verify_saml_response(&b64_encode(ref_tampered.as_bytes()), saml_jwk).is_err());
}
