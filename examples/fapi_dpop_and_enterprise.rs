mod common;

use common::{
    HttpClient, basic_auth_header, decode_jwt_payload, mount_login_consent_ui, pkce_pair,
    verify_jwt_with_jwks,
};
use identity_server::{
    ApiResource, ApiScope, Client, DPoPValidationMode, GrantType, IdentityResource,
    IdentityServer, IdentityServerSpaces, JwkSet, SamlServiceProvider, Secret, SigningAlgorithm,
    SigningKey, TestUser, block_on, verify_saml_response,
    util::{encode_form_urlencoded, now_unix, parse_form_urlencoded},
};
use serde_json::json;

/// High-assurance OAuth 2.0 / OIDC, enterprise federation, and multi-tenant isolation:
/// - FAPI 2.0 Security Profile (`Client::fapi2` + `validate_fapi2`)
/// - Pushed Authorization Requests (PAR, RFC 9126) with single-use `request_uri`
/// - Sender-constrained DPoP tokens + nonce challenges + `ath` proof binding (RFC 9449)
/// - Resource Indicators (RFC 8707) + Issuer Identification (RFC 9207)
/// - Signed Request Objects (JAR, RFC 9101) & Signed Responses (JARM, `query.jwt`)
/// - OIDC CIBA backchannel authentication
/// - SAML 2.0 Identity Provider & OIDC -> SAML SSO bridge
/// - Isolated multi-tenant Spaces (`IdentityServerSpaces`)
fn main() {
    let idp_key = SigningKey::generate_rsa(SigningAlgorithm::RS256)
        .unwrap()
        .with_kid("idp-k1");
    let client_auth_key = SigningKey::generate_es256().unwrap().with_kid("fapi-client-key");
    let dpop_key = SigningKey::generate_es256().unwrap();

    let mut fapi_client = Client::fapi2("payments-client", client_auth_key.public_jwk().clone())
        .redirect_uris(["https://client.example.com/cb"])
        .scopes(["openid", "profile", "email", "payments.write"]);
    fapi_client.dpop_validation_mode = DPoPValidationMode::IatAndNonce;
    fapi_client.validate_fapi2().expect("valid FAPI 2.0 client");

    let mut jar_client = Client::public("jar-client")
        .secret(Secret::jwk(client_auth_key.public_jwk().clone()))
        .grant_types([GrantType::AuthorizationCode])
        .redirect_uris(["https://client.example.com/jar-cb"])
        .scopes(["openid", "profile"])
        .require_pkce(false)
        .require_request_object(true);
    jar_client.require_client_secret = false;

    let ciba_client = Client::confidential("ciba-client", "ciba-secret")
        .grant_types([GrantType::Ciba])
        .scopes(["openid", "profile", "payments.write"]);

    let alice_user = TestUser::new("alice", "alice-password")
        .subject_id("alice-1")
        .claim("name", "Alice Smith")
        .claim("email", "alice@example.com");
    let alice = alice_user.to_subject();

    let server = IdentityServer::builder()
        .with_signing_key(idp_key)
        .configure_options(|o| o.ciba_interval_seconds = 0)
        .with_identity_resources(IdentityResource::standard_all())
        .with_api_scopes([ApiScope::new("payments.write").display_name("Initiate Payments")])
        .with_api_resources([
            ApiResource::new("payments-api", ["payments.write"])
                .resource_uri("https://payments.example.com"),
        ])
        .with_test_users([alice_user])
        .with_saml_service_providers([SamlServiceProvider::new(
            "https://saml-sp.example.com",
            "https://saml-sp.example.com/acs",
        )])
        .with_clients([fapi_client, jar_client, ciba_client])
        .build()
        .expect("build identity server");

    let app = mount_login_consent_ui(
        server.app(),
        server.interaction(),
        alice.clone(),
        false,
    );
    let handle = app.bind("127.0.0.1:0").unwrap().spawn().unwrap();
    let authority = handle.base_url();

    let mut http = HttpClient::stateless();
    let mut browser = HttpClient::with_cookies();
    let jwks: JwkSet = serde_json::from_value(
        http.get(&format!("{authority}/.well-known/openid-configuration/jwks")).json(),
    )
    .unwrap();

    let par_endpoint = format!("{authority}/connect/par");
    let token_endpoint = format!("{authority}/connect/token");
    let userinfo_endpoint = format!("{authority}/connect/userinfo");
    let now = now_unix();

    // -------------------------------------------------------------------------
    // 1. FAPI 2.0: Reject direct authorize without PAR & unknown RFC 8707 targets
    // -------------------------------------------------------------------------
    let direct_no_par = browser.get(&format!(
        "{authority}/connect/authorize?{}",
        encode_form_urlencoded([
            ("client_id", "payments-client"),
            ("redirect_uri", "https://client.example.com/cb"),
            ("response_type", "code"),
            ("scope", "openid"),
        ])
    ));
    assert!(
        direct_no_par
            .header("location")
            .unwrap()
            .starts_with("/home/error?errorId=")
    );

    let (verifier, challenge) = pkce_pair("fapi2-verifier-0123456789abcdefghijklmnopqrstuvwxyz");
    let par_assertion = client_auth_key
        .sign_jwt(
            "JWT",
            &json!({
                "iss": "payments-client", "sub": "payments-client", "aud": &par_endpoint,
                "jti": "par-1", "iat": now, "exp": now + 60
            }),
        )
        .unwrap();

    let bad_target_dpop = dpop_key.sign_dpop_proof("POST", &par_endpoint, None, None).unwrap();
    let bad_target = http.post_form(
        &par_endpoint,
        &[("DPoP", &bad_target_dpop)],
        &[
            ("client_id", "payments-client"),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", &par_assertion),
            ("redirect_uri", "https://client.example.com/cb"),
            ("response_type", "code"),
            ("scope", "openid profile email payments.write"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("resource", "https://unregistered.example.com"),
        ],
    );
    assert_eq!(bad_target.status, 400);
    assert_eq!(bad_target.json()["error"], "invalid_target");

    // Push valid PAR request -> authorize -> reject request_uri replay
    let dpop_par = dpop_key.sign_dpop_proof("POST", &par_endpoint, None, None).unwrap();
    let par_assertion2 = client_auth_key
        .sign_jwt(
            "JWT",
            &json!({
                "iss": "payments-client", "sub": "payments-client", "aud": &par_endpoint,
                "jti": "par-2", "iat": now, "exp": now + 60
            }),
        )
        .unwrap();
    let par_resp = http.post_form(
        &par_endpoint,
        &[("DPoP", &dpop_par)],
        &[
            ("client_id", "payments-client"),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", &par_assertion2),
            ("redirect_uri", "https://client.example.com/cb"),
            ("response_type", "code"),
            ("scope", "openid profile email payments.write"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("nonce", "fapi-nonce"),
            ("state", "fapi-state"),
            ("resource", "https://payments.example.com"),
        ],
    );
    assert_eq!(par_resp.status, 201);
    let request_uri = par_resp.json()["request_uri"].as_str().unwrap().to_owned();

    let par_auth_url = format!(
        "{authority}/connect/authorize?{}",
        encode_form_urlencoded([("client_id", "payments-client"), ("request_uri", &request_uri)])
    );
    let cb_resp = browser.follow_auth_redirects(&authority, &par_auth_url);
    let q = parse_form_urlencoded(cb_resp.header("location").unwrap().split_once('?').unwrap().1);
    let code = q.get("code").unwrap();
    assert_eq!(q.get("iss").map(String::as_str), Some(authority.as_str()));

    let replay_par = browser.get(&par_auth_url);
    assert!(replay_par.header("location").unwrap().starts_with("/home/error?errorId="));

    // DPoP nonce challenge at token endpoint (non-destructive) + token issuance with `cnf.jkt`
    let tok_assertion = client_auth_key
        .sign_jwt(
            "JWT",
            &json!({
                "iss": "payments-client", "sub": "payments-client", "aud": &token_endpoint,
                "jti": "tok-1", "iat": now, "exp": now + 60
            }),
        )
        .unwrap();
    let dpop_no_nonce = dpop_key.sign_dpop_proof("POST", &token_endpoint, None, None).unwrap();
    let challenge_resp = http.post_form(
        &token_endpoint,
        &[("DPoP", &dpop_no_nonce)],
        &[
            ("grant_type", "authorization_code"),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", &tok_assertion),
            ("code", code),
            ("redirect_uri", "https://client.example.com/cb"),
            ("code_verifier", &verifier),
        ],
    );
    assert_eq!(challenge_resp.status, 400);
    assert_eq!(challenge_resp.json()["error"], "use_dpop_nonce");
    let dpop_nonce = challenge_resp.header("dpop-nonce").unwrap();

    let dpop_tok_proof = dpop_key
        .sign_dpop_proof("POST", &token_endpoint, Some(dpop_nonce), None)
        .unwrap();
    let tok_assertion2 = client_auth_key
        .sign_jwt(
            "JWT",
            &json!({
                "iss": "payments-client", "sub": "payments-client", "aud": &token_endpoint,
                "jti": "tok-2", "iat": now, "exp": now + 60
            }),
        )
        .unwrap();
    let tok_json = http
        .post_form(
            &token_endpoint,
            &[("DPoP", &dpop_tok_proof)],
            &[
                ("grant_type", "authorization_code"),
                ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
                ("client_assertion", &tok_assertion2),
                ("code", code),
                ("redirect_uri", "https://client.example.com/cb"),
                ("code_verifier", &verifier),
            ],
        )
        .json();
    assert_eq!(tok_json["token_type"], "DPoP");
    let access_token = tok_json["access_token"].as_str().unwrap();
    let claims = decode_jwt_payload(access_token);
    assert_eq!(claims["cnf"]["jkt"], dpop_key.public_jwk().thumbprint().unwrap());
    assert_eq!(claims["aud"], "https://payments.example.com");

    // Sender-constrained access verified at UserInfo; wrong key rejected with 401
    let dpop_ui = dpop_key
        .sign_dpop_proof("GET", &userinfo_endpoint, Some(dpop_nonce), Some(access_token))
        .unwrap();
    let ui_ok = http.get_with_headers(
        &userinfo_endpoint,
        &[("Authorization", &format!("DPoP {access_token}")), ("DPoP", &dpop_ui)],
    );
    assert_eq!(ui_ok.status, 200);
    assert_eq!(ui_ok.json()["email"], "alice@example.com");

    let attacker_key = SigningKey::generate_es256().unwrap();
    let bad_dpop = attacker_key
        .sign_dpop_proof("GET", &userinfo_endpoint, Some(dpop_nonce), Some(access_token))
        .unwrap();
    let ui_bad = http.get_with_headers(
        &userinfo_endpoint,
        &[("Authorization", &format!("DPoP {access_token}")), ("DPoP", &bad_dpop)],
    );
    assert_eq!(ui_bad.status, 401);
    println!("[1] FAPI 2.0 (PAR + DPoP + RFC 8707/9207) verified including negative checks");

    // -------------------------------------------------------------------------
    // 2. JAR + JARM (`response_mode=query.jwt`)
    // -------------------------------------------------------------------------
    let unsigned_jar = browser.get(&format!(
        "{authority}/connect/authorize?{}",
        encode_form_urlencoded([
            ("client_id", "jar-client"),
            ("redirect_uri", "https://client.example.com/jar-cb"),
            ("response_type", "code"),
            ("scope", "openid"),
        ])
    ));
    assert!(unsigned_jar.header("location").unwrap().starts_with("/home/error?errorId="));

    let jar_jwt = client_auth_key
        .sign_jwt(
            "oauth-authz-req+jwt",
            &json!({
                "iss": "jar-client",
                "aud": &authority,
                "client_id": "jar-client",
                "redirect_uri": "https://client.example.com/jar-cb",
                "response_type": "code",
                "response_mode": "query.jwt",
                "scope": "openid profile",
                "state": "jarm-state",
                "nonce": "jarm-nonce",
                "iat": now,
                "exp": now + 120,
            }),
        )
        .unwrap();
    let jarm_resp = browser.get(&format!(
        "{authority}/connect/authorize?{}",
        encode_form_urlencoded([("client_id", "jar-client"), ("request", &jar_jwt)])
    ));
    let jarm_jwt = parse_form_urlencoded(jarm_resp.header("location").unwrap().split_once('?').unwrap().1)
        .remove("response")
        .unwrap();
    let (_, jarm_claims) = verify_jwt_with_jwks(&jarm_jwt, &jwks).unwrap();
    assert_eq!(jarm_claims["aud"], "jar-client");
    assert!(jarm_claims["code"].is_string());
    println!("[2] JAR signed request enforcement and JARM JWT response verified");

    // -------------------------------------------------------------------------
    // 3. OIDC CIBA Backchannel Authentication
    // -------------------------------------------------------------------------
    let ciba_basic = basic_auth_header("ciba-client", "ciba-secret");
    let ciba_init = http
        .post_form(
            &format!("{authority}/connect/ciba"),
            &[("Authorization", &ciba_basic)],
            &[
                ("scope", "openid profile payments.write"),
                ("login_hint", "alice@example.com"),
                ("binding_message", "Authorize $99 payment"),
            ],
        )
        .json();
    let auth_req_id = ciba_init["auth_req_id"].as_str().unwrap();

    let ciba_pending = http.post_form(
        &token_endpoint,
        &[("Authorization", &ciba_basic)],
        &[
            ("grant_type", "urn:openid:params:grant-type:ciba"),
            ("auth_req_id", auth_req_id),
        ],
    );
    assert_eq!(ciba_pending.status, 400);
    assert_eq!(ciba_pending.json()["error"], "authorization_pending");

    block_on(server.interaction().complete_backchannel_login(
        auth_req_id,
        alice,
        Some(vec!["openid".into(), "profile".into(), "payments.write".into()]),
    ))
    .unwrap();

    let ciba_tok = http
        .post_form(
            &token_endpoint,
            &[("Authorization", &ciba_basic)],
            &[
                ("grant_type", "urn:openid:params:grant-type:ciba"),
                ("auth_req_id", auth_req_id),
            ],
        )
        .json();
    assert!(ciba_tok["access_token"].is_string());
    println!("[3] OIDC CIBA pending check -> backchannel approval -> token issuance verified");

    // -------------------------------------------------------------------------
    // 4. SAML 2.0 IdP & OIDC -> SAML SSO Bridge
    // -------------------------------------------------------------------------
    let saml_resp = browser.get(&format!(
        "{authority}/saml/sso?{}",
        encode_form_urlencoded([("sp_entity_id", "https://saml-sp.example.com")])
    ));
    assert_eq!(saml_resp.status, 200);
    let html = saml_resp.text();
    let marker = "name='SAMLResponse' value='";
    let start = html.find(marker).unwrap() + marker.len();
    let end = html[start..].find('\'').unwrap() + start;
    let saml_b64 = &html[start..end];
    let saml_jwk = jwks.keys.iter().find(|k| k.kid.as_deref() == Some("idp-k1")).unwrap();
    let (name_id, assertion_xml) = verify_saml_response(saml_b64, saml_jwk).unwrap();
    assert_eq!(name_id, "alice-1");
    assert!(assertion_xml.contains("https://saml-sp.example.com"));
    println!("[4] OIDC -> SAML 2.0 SSO bridge signed SAMLResponse verified (NameID={name_id})");

    // -------------------------------------------------------------------------
    // 5. Multi-Tenancy Spaces (`IdentityServerSpaces`)
    // -------------------------------------------------------------------------
    let tenant_alpha = IdentityServer::builder()
        .with_developer_signing_key()
        .with_api_scopes([ApiScope::new("alpha.read")])
        .with_clients([
            Client::confidential("alpha-worker", "alpha-secret")
                .grant_types([GrantType::ClientCredentials])
                .scopes(["alpha.read"]),
        ])
        .build()
        .unwrap();
    let tenant_beta = IdentityServer::builder()
        .with_developer_signing_key()
        .with_api_scopes([ApiScope::new("beta.read")])
        .with_clients([
            Client::confidential("beta-worker", "beta-secret")
                .grant_types([GrantType::ClientCredentials])
                .scopes(["beta.read"]),
        ])
        .build()
        .unwrap();

    let spaces_srv = IdentityServerSpaces::new()
        .add_space("tenant-alpha", tenant_alpha)
        .add_space("tenant-beta", tenant_beta)
        .bind("127.0.0.1:0")
        .unwrap()
        .spawn()
        .unwrap();
    let sbase = spaces_srv.base_url();

    let alpha_auth = basic_auth_header("alpha-worker", "alpha-secret");
    assert_eq!(
        http.post_form(
            &format!("{sbase}/tenant-alpha/connect/token"),
            &[("Authorization", &alpha_auth)],
            &[("grant_type", "client_credentials")],
        )
        .status,
        200
    );
    let cross_tenant = http.post_form(
        &format!("{sbase}/tenant-beta/connect/token"),
        &[("Authorization", &alpha_auth)],
        &[("grant_type", "client_credentials")],
    );
    assert_eq!(cross_tenant.status, 400);
    assert_eq!(cross_tenant.json()["error"], "invalid_client");
    println!("[5] Multi-Tenancy Spaces verified (/tenant-alpha vs /tenant-beta isolation)");
}
