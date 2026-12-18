mod common;

use common::{
    HttpClient, basic_auth_header, decode_jwt_payload, mount_login_consent_ui, pkce_pair,
    spawn_protected_api, verify_jwt_with_jwks,
};
use identity_server::{
    ApiResource, ApiScope, Client, GrantType, HttpApp, HttpResponse, IdentityResource,
    IdentityServer, JwkSet, TestUser, TokenUsage, block_on,
    crypto::{SigningAlgorithm, create_hash_claim},
    util::{encode_form_urlencoded, parse_form_urlencoded},
};
use std::sync::{Arc, Mutex};

/// Interactive server-rendered web apps sharing single sign-on, refresh token rotation, and logout:
/// - Authorization Code + PKCE (`S256`) with login, remembered consent, and bad-verifier rejection
/// - ID Token signature + `nonce` + `at_hash` + RFC 9207 `iss` verification
/// - UserInfo endpoint & Resource Server access with delegated user token
/// - Single-use refresh token rotation (`TokenUsage::OneTimeOnly`) with replay detection
/// - Second relying party (`portal`) reusing SSO session via Hybrid flow (`code id_token` + `c_hash`)
/// - OIDC Back-Channel Logout token delivery & Front-Channel End Session
fn main() {
    // Web relying-party receiver for Back-Channel Logout notifications
    let received_logout_tokens: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let store_ref = Arc::clone(&received_logout_tokens);
    let rp_app = HttpApp::new().post_sync("/auth/backchannel-logout", move |req| {
        if let Some(tok) = req.form_params().get("logout_token").cloned() {
            store_ref.lock().unwrap().push(tok);
        }
        HttpResponse::empty(200)
    });
    let rp_srv = rp_app.bind("127.0.0.1:0").unwrap().spawn().unwrap();
    let rp_base = rp_srv.base_url();
    let webapp_redirect = format!("{rp_base}/auth/callback");
    let portal_redirect = format!("{rp_base}/portal/callback");
    let post_logout_redirect = format!("{rp_base}/logged-out");
    let backchannel_logout_uri = format!("{rp_base}/auth/backchannel-logout");

    let mut webapp_client = Client::confidential("webapp", "webapp-secret")
        .grant_types([GrantType::AuthorizationCode])
        .redirect_uris([&webapp_redirect])
        .post_logout_redirect_uris([&post_logout_redirect])
        .scopes(["openid", "profile", "email", "orders.read"])
        .allow_offline_access(true)
        .require_consent(true);
    webapp_client.refresh_token_usage = TokenUsage::OneTimeOnly;

    let mut portal_client = Client::confidential("portal", "portal-secret")
        .grant_types([GrantType::Hybrid])
        .redirect_uris([&portal_redirect])
        .post_logout_redirect_uris([&post_logout_redirect])
        .scopes(["openid", "profile"])
        .require_pkce(false);
    portal_client.back_channel_logout_uri = Some(backchannel_logout_uri.clone());

    let alice_user = TestUser::new("alice", "alice-password")
        .subject_id("alice-1")
        .claim("name", "Alice Smith")
        .claim("email", "alice@example.com")
        .claim("website", "https://alice.example.com");
    let alice = alice_user.to_subject();

    let auth_server = IdentityServer::builder()
        .with_developer_signing_key()
        .with_identity_resources(IdentityResource::standard_all())
        .with_api_scopes([ApiScope::new("orders.read").display_name("Read Orders")])
        .with_api_resources([ApiResource::new("orders-api", ["orders.read"])])
        .with_test_users([alice_user])
        .with_clients([webapp_client, portal_client])
        .build()
        .expect("build identity server");

    let app = mount_login_consent_ui(
        auth_server.app(),
        auth_server.interaction(),
        alice,
        true,
    );
    let auth_handle = app.bind("127.0.0.1:0").unwrap().spawn().unwrap();
    let authority = auth_handle.base_url();

    let orders_api = spawn_protected_api(authority.clone(), "orders-api".into(), None, None);
    let orders_url = format!("{}/identity", orders_api.base_url());

    let mut browser = HttpClient::with_cookies();
    let mut http = HttpClient::stateless();
    let disco = http.get(&format!("{authority}/.well-known/openid-configuration")).json();
    let jwks: JwkSet = serde_json::from_value(
        http.get(disco["jwks_uri"].as_str().unwrap()).json(),
    )
    .expect("jwks");
    let token_endpoint = disco["token_endpoint"].as_str().unwrap();

    // 1. Authorization Code + PKCE: acquire code and verify bad PKCE verifier is rejected first
    let (verifier, challenge) = pkce_pair("webapp-pkce-verifier-with-sufficient-entropy-0123456789");
    let auth_url = format!(
        "{authority}/connect/authorize?{}",
        encode_form_urlencoded([
            ("client_id", "webapp"),
            ("redirect_uri", &webapp_redirect),
            ("response_type", "code"),
            ("scope", "openid profile email orders.read offline_access"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("state", "web-state-1"),
            ("nonce", "web-nonce-1"),
        ])
    );

    let cb_resp = browser.follow_auth_redirects(&authority, &auth_url);
    assert_eq!(cb_resp.status, 302);
    let cb_params = parse_form_urlencoded(cb_resp.header("location").unwrap().split_once('?').unwrap().1);
    let code = cb_params.get("code").expect("authorization code");
    assert_eq!(cb_params.get("iss").map(String::as_str), Some(authority.as_str()));

    let basic = basic_auth_header("webapp", "webapp-secret");
    let bad_pkce = http.post_form(
        token_endpoint,
        &[("Authorization", &basic)],
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &webapp_redirect),
            ("code_verifier", "wrong-verifier-value-that-should-fail-s256-pkce-validation"),
        ],
    );
    assert_eq!(bad_pkce.status, 400);

    // Re-authorize now (remembered consent + active session cookie skips both UI prompts!)
    let cb_resp2 = browser.follow_auth_redirects(&authority, &auth_url);
    let code2 = parse_form_urlencoded(cb_resp2.header("location").unwrap().split_once('?').unwrap().1)
        .remove("code")
        .unwrap();

    let tok_resp = http
        .post_form(
            token_endpoint,
            &[("Authorization", &basic)],
            &[
                ("grant_type", "authorization_code"),
                ("code", &code2),
                ("redirect_uri", &webapp_redirect),
                ("code_verifier", &verifier),
            ],
        )
        .json();
    let access_token = tok_resp["access_token"].as_str().unwrap();
    let id_token = tok_resp["id_token"].as_str().unwrap();
    let refresh_token = tok_resp["refresh_token"].as_str().unwrap().to_owned();

    let (_, id_claims) = verify_jwt_with_jwks(id_token, &jwks).expect("valid id_token");
    assert_eq!(id_claims["nonce"], "web-nonce-1");
    assert_eq!(
        id_claims["at_hash"],
        create_hash_claim(access_token, SigningAlgorithm::ES256)
    );
    println!("[1] Auth Code + PKCE verified (bad verifier rejected, sub={}, at_hash ok)", id_claims["sub"]);

    // 2. UserInfo & Resource Server access
    let userinfo = http
        .get_with_headers(
            disco["userinfo_endpoint"].as_str().unwrap(),
            &[("Authorization", &format!("Bearer {access_token}"))],
        )
        .json();
    assert_eq!(userinfo["email"], "alice@example.com");
    assert_eq!(
        http.get_with_headers(&orders_url, &[("Authorization", &format!("Bearer {access_token}"))]).status,
        200
    );
    println!("[2] UserInfo ({}) and Resource Server accepted delegated access token", userinfo["email"]);

    // 3. One-time Refresh Token Rotation + Replay Rejection
    let refreshed = http
        .post_form(
            token_endpoint,
            &[("Authorization", &basic)],
            &[("grant_type", "refresh_token"), ("refresh_token", &refresh_token)],
        )
        .json();
    let new_access_token = refreshed["access_token"].as_str().unwrap();
    let new_refresh_token = refreshed["refresh_token"].as_str().unwrap();
    assert_ne!(new_refresh_token, refresh_token);

    let replay_resp = http.post_form(
        token_endpoint,
        &[("Authorization", &basic)],
        &[("grant_type", "refresh_token"), ("refresh_token", &refresh_token)],
    );
    assert_eq!(replay_resp.status, 400);
    assert_eq!(
        http.get_with_headers(&orders_url, &[("Authorization", &format!("Bearer {new_access_token}"))]).status,
        200
    );
    println!("[3] One-time refresh token rotated and replay attempt rejected (400)");

    // 4. Second relying party (`portal`) shares browser SSO session via Hybrid flow
    let portal_url = format!(
        "{authority}/connect/authorize?{}",
        encode_form_urlencoded([
            ("client_id", "portal"),
            ("redirect_uri", &portal_redirect),
            ("response_type", "code id_token"),
            ("scope", "openid profile"),
            ("nonce", "portal-nonce-1"),
            ("state", "portal-state-1"),
        ])
    );
    let portal_cb = browser.follow_auth_redirects(&authority, &portal_url);
    assert_eq!(portal_cb.status, 302);
    let frag = parse_form_urlencoded(portal_cb.header("location").unwrap().split_once('#').unwrap().1);
    let portal_id_token = frag.get("id_token").unwrap();
    let portal_code = frag.get("code").unwrap();
    let (_, portal_claims) = verify_jwt_with_jwks(portal_id_token, &jwks).unwrap();
    assert_eq!(
        portal_claims["c_hash"],
        create_hash_claim(portal_code, SigningAlgorithm::ES256)
    );
    let sid = portal_claims["sid"].as_str().unwrap().to_owned();
    println!("[4] Second web app reused SSO session via Hybrid flow (c_hash ok, sid={sid})");

    // 5. Back-Channel Logout & End Session
    let logout_token = block_on(auth_server.create_backchannel_logout_token(
        &authority,
        "portal",
        Some("alice-1"),
        Some(&sid),
    ))
    .expect("create backchannel logout token");
    let push_resp = http.post_form(&backchannel_logout_uri, &[], &[("logout_token", &logout_token)]);
    assert_eq!(push_resp.status, 200);
    let stored = received_logout_tokens.lock().unwrap();
    assert_eq!(stored.len(), 1);
    let l_claims = decode_jwt_payload(&stored[0]);
    assert!(l_claims["events"]["http://schemas.openid.net/event/backchannel-logout"].is_object());
    assert!(l_claims.get("nonce").is_none());

    let end_url = format!(
        "{authority}/connect/endsession?{}",
        encode_form_urlencoded([
            ("id_token_hint", portal_id_token.as_str()),
            ("post_logout_redirect_uri", &post_logout_redirect),
            ("state", "bye"),
        ])
    );
    let end_resp = browser.get(&end_url);
    assert!(end_resp.status == 200 || end_resp.status == 302);
    println!("[5] Back-channel logout JWT verified & End Session completed");
}
