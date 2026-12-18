mod common;

use common::{HttpClient, basic_auth_header, mount_login_consent_ui, pkce_pair, spawn_protected_api};
use identity_server::{
    AccessTokenType, ApiResource, ApiScope, BoxFuture, Client, DeviceFlowOptions,
    ExtensionGrantContext, ExtensionGrantResult, ExtensionGrantValidator, GrantType,
    IdentityResource, IdentityServer, ProtocolError, Secret, Subject, TestUser, block_on,
    util::{encode_form_urlencoded, parse_form_urlencoded},
};
use serde_json::json;
use std::{collections::BTreeMap, sync::Arc};

/// CLI, headless device, and custom-grant OAuth 2.0 flows:
/// - Confidential & public Resource Owner Password Grants, UserInfo, and refresh tokens
/// - Opaque Reference Tokens validated via RFC 7662 introspection and invalidated via RFC 7009 revocation
/// - Parameterized scopes (`transfer:42` allowed under `transfer`; unauthorized prefix `audit:99` rejected)
/// - Custom `ExtensionGrantValidator` implementations (delegated user & service-only assertions)
/// - RFC 8628 Device Authorization Grant (`authorization_pending` -> user approval -> token issuance)
/// - Native CLI loopback Authorization Code + PKCE flow
fn main() {
    let delegation_grant = Arc::new(AssertionGrant {
        grant_type: "urn:example:grant-type:delegation".into(),
        with_subject: true,
    });
    let exchange_grant = Arc::new(AssertionGrant {
        grant_type: "urn:example:grant-type:service-exchange".into(),
        with_subject: false,
    });

    let alice_user = TestUser::new("alice", "alice-password")
        .subject_id("alice-1")
        .claim("name", "Alice Smith")
        .claim("email", "alice@example.com");
    let alice_subject = alice_user.to_subject();

    let server = IdentityServer::builder()
        .with_developer_signing_key()
        .configure_options(|o| {
            o.device_flow = DeviceFlowOptions { interval_seconds: 0 };
        })
        .with_identity_resources(IdentityResource::standard_all())
        .with_api_scopes([
            ApiScope::new("orders.read").display_name("Read Orders"),
            ApiScope::new("transfer").display_name("Parameterized Account Transfer"),
            ApiScope::new("audit").display_name("Restricted Audit Log"),
        ])
        .with_api_resources([
            ApiResource::new("orders-api", ["orders.read", "transfer", "audit"])
                .secret(Secret::sha256("api-secret")),
        ])
        .with_test_users([alice_user])
        .with_extension_grant(delegation_grant)
        .with_extension_grant(exchange_grant)
        .with_clients([
            Client::confidential("legacy-cli", "cli-secret")
                .grant_types([GrantType::ResourceOwnerPassword])
                .scopes(["openid", "profile", "email", "orders.read"])
                .allow_offline_access(true),
            Client::public("public-cli")
                .grant_types([GrantType::ResourceOwnerPassword])
                .scopes(["orders.read"]),
            Client::confidential("opaque-cli", "opaque-secret")
                .grant_types([GrantType::ResourceOwnerPassword])
                .scopes(["orders.read"])
                .access_token_type(AccessTokenType::Reference),
            Client::confidential("transfers-svc", "transfers-secret")
                .grant_types([GrantType::ClientCredentials])
                .scopes(["transfer"]),
            Client::confidential("delegation-svc", "delegation-secret")
                .grant_types([
                    GrantType::Custom("urn:example:grant-type:delegation".into()),
                    GrantType::Custom("urn:example:grant-type:service-exchange".into()),
                ])
                .scopes(["orders.read"]),
            Client::public("smart-tv")
                .grant_types([GrantType::DeviceCode])
                .scopes(["openid", "profile", "orders.read"])
                .allow_offline_access(true),
            Client::public("cli-tool")
                .grant_types([GrantType::AuthorizationCode])
                .redirect_uris(["http://127.0.0.1:49152/callback"])
                .scopes(["openid", "profile", "orders.read"]),
        ])
        .build()
        .expect("build identity server");

    let app = mount_login_consent_ui(
        server.app(),
        server.interaction(),
        alice_subject.clone(),
        false,
    );
    let srv_handle = app.bind("127.0.0.1:0").unwrap().spawn().unwrap();
    let authority = srv_handle.base_url();

    let api_handle = spawn_protected_api(
        authority.clone(),
        "orders-api".into(),
        Some("api-secret".into()),
        None,
    );
    let api_url = format!("{}/identity", api_handle.base_url());
    let token_endpoint = format!("{authority}/connect/token");
    let mut http = HttpClient::stateless();

    // 1. Confidential password grant + UserInfo + Refresh Token
    let legacy_auth = basic_auth_header("legacy-cli", "cli-secret");
    let pwd_tok = http
        .post_form(
            &token_endpoint,
            &[("Authorization", &legacy_auth)],
            &[
                ("grant_type", "password"),
                ("username", "alice"),
                ("password", "alice-password"),
                ("scope", "openid profile email orders.read offline_access"),
            ],
        )
        .json();
    let pwd_at = pwd_tok["access_token"].as_str().unwrap();
    assert_eq!(
        http.get_with_headers(&api_url, &[("Authorization", &format!("Bearer {pwd_at}"))]).status,
        200
    );
    let ui = http
        .get_with_headers(
            &format!("{authority}/connect/userinfo"),
            &[("Authorization", &format!("Bearer {pwd_at}"))],
        )
        .json();
    assert_eq!(ui["email"], "alice@example.com");

    let rt = pwd_tok["refresh_token"].as_str().unwrap();
    let refreshed = http
        .post_form(
            &token_endpoint,
            &[("Authorization", &legacy_auth)],
            &[("grant_type", "refresh_token"), ("refresh_token", rt)],
        )
        .json();
    assert!(refreshed["access_token"].is_string());
    println!("[1] Confidential password grant, UserInfo, and refresh succeeded");

    // 2. Public password grant (no client_secret)
    let pub_tok = http
        .post_form(
            &token_endpoint,
            &[],
            &[
                ("grant_type", "password"),
                ("client_id", "public-cli"),
                ("username", "alice"),
                ("password", "alice-password"),
                ("scope", "orders.read"),
            ],
        )
        .json();
    let pub_at = pub_tok["access_token"].as_str().unwrap();
    assert_eq!(
        http.get_with_headers(&api_url, &[("Authorization", &format!("Bearer {pub_at}"))]).status,
        200
    );
    println!("[2] Public password grant succeeded");

    // 3. Opaque Reference Tokens: Introspection (active) -> Revocation -> Rejected (401)
    let opaque_auth = basic_auth_header("opaque-cli", "opaque-secret");
    let ref_tok = http
        .post_form(
            &token_endpoint,
            &[("Authorization", &opaque_auth)],
            &[
                ("grant_type", "password"),
                ("username", "alice"),
                ("password", "alice-password"),
                ("scope", "orders.read"),
            ],
        )
        .json();
    let ref_handle = ref_tok["access_token"].as_str().unwrap();
    assert_ne!(ref_handle.split('.').count(), 3, "expected opaque reference handle");

    let api_introspect = http.get_with_headers(&api_url, &[("Authorization", &format!("Bearer {ref_handle}"))]);
    assert_eq!(api_introspect.status, 200);
    assert_eq!(api_introspect.json()["validation_mode"], "introspection");

    let revoke_resp = http.post_form(
        &format!("{authority}/connect/revocation"),
        &[("Authorization", &opaque_auth)],
        &[("token", ref_handle), ("token_type_hint", "access_token")],
    );
    assert_eq!(revoke_resp.status, 200);
    let api_revoked = http.get_with_headers(&api_url, &[("Authorization", &format!("Bearer {ref_handle}"))]);
    assert_eq!(api_revoked.status, 401);
    println!("[3] Reference token validated via /connect/introspect, revoked, and rejected (401)");

    // 4. Parameterized scopes (`transfer:42` allowed; `audit:99` rejected)
    let transfer_auth = basic_auth_header("transfers-svc", "transfers-secret");
    let bad_param = http.post_form(
        &token_endpoint,
        &[("Authorization", &transfer_auth)],
        &[("grant_type", "client_credentials"), ("scope", "audit:99")],
    );
    assert_eq!(bad_param.status, 400);
    assert_eq!(bad_param.json()["error"], "invalid_scope");

    let param_tok = http
        .post_form(
            &token_endpoint,
            &[("Authorization", &transfer_auth)],
            &[("grant_type", "client_credentials"), ("scope", "transfer:42")],
        )
        .json();
    let param_at = param_tok["access_token"].as_str().unwrap();
    let param_api = http.get_with_headers(&api_url, &[("Authorization", &format!("Bearer {param_at}"))]);
    assert_eq!(param_api.status, 200);
    assert_eq!(param_api.json()["claims"]["scope"], json!("transfer:42"));
    println!("[4] Parameterized scope `transfer:42` issued & verified; `audit:99` rejected");

    // 5. Custom `ExtensionGrantValidator` flows (delegated subject & service exchange)
    let ext_auth = basic_auth_header("delegation-svc", "delegation-secret");
    let bad_ext = http.post_form(
        &token_endpoint,
        &[("Authorization", &ext_auth)],
        &[
            ("grant_type", "urn:example:grant-type:delegation"),
            ("scope", "orders.read"),
            ("assertion_token", "invalid"),
        ],
    );
    assert_eq!(bad_ext.status, 400);
    assert_eq!(bad_ext.json()["error"], "invalid_grant");

    for gt in [
        "urn:example:grant-type:delegation",
        "urn:example:grant-type:service-exchange",
    ] {
        let ext_tok = http
            .post_form(
                &token_endpoint,
                &[("Authorization", &ext_auth)],
                &[
                    ("grant_type", gt),
                    ("scope", "orders.read"),
                    ("assertion_token", "trusted-assertion"),
                ],
            )
            .json();
        let ext_at = ext_tok["access_token"].as_str().unwrap();
        assert_eq!(
            http.get_with_headers(&api_url, &[("Authorization", &format!("Bearer {ext_at}"))]).status,
            200
        );
    }
    println!("[5] Custom ExtensionGrantValidator flows succeeded & bad assertions rejected");

    // 6. RFC 8628 Device Authorization Grant
    let dev_auth = http
        .post_form(
            &format!("{authority}/connect/deviceauthorization"),
            &[],
            &[("client_id", "smart-tv"), ("scope", "openid profile orders.read")],
        )
        .json();
    let device_code = dev_auth["device_code"].as_str().unwrap();
    let user_code = dev_auth["user_code"].as_str().unwrap();

    let pending = http.post_form(
        &token_endpoint,
        &[],
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("client_id", "smart-tv"),
            ("device_code", device_code),
        ],
    );
    assert_eq!(pending.status, 400);
    assert_eq!(pending.json()["error"], "authorization_pending");

    block_on(server.interaction().handle_device_authorization(
        user_code,
        alice_subject,
        Some(vec!["openid".into(), "profile".into(), "orders.read".into()]),
    ))
    .unwrap();

    let dev_tok = http
        .post_form(
            &token_endpoint,
            &[],
            &[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("client_id", "smart-tv"),
                ("device_code", device_code),
            ],
        )
        .json();
    let dev_at = dev_tok["access_token"].as_str().unwrap();
    assert_eq!(
        http.get_with_headers(&api_url, &[("Authorization", &format!("Bearer {dev_at}"))]).status,
        200
    );
    println!("[6] Device flow (user_code={user_code}) verified pending -> approved -> API call");

    // 7. Native CLI loopback Authorization Code + PKCE
    let mut browser = HttpClient::with_cookies();
    let (verifier, challenge) = pkce_pair("native-cli-loopback-pkce-verifier-0123456789abcdef");
    let auth_url = format!(
        "{authority}/connect/authorize?{}",
        encode_form_urlencoded([
            ("client_id", "cli-tool"),
            ("redirect_uri", "http://127.0.0.1:49152/callback"),
            ("response_type", "code"),
            ("scope", "openid profile orders.read"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ])
    );
    let cb_resp = browser.follow_auth_redirects(&authority, &auth_url);
    let code = parse_form_urlencoded(cb_resp.header("location").unwrap().split_once('?').unwrap().1)
        .remove("code")
        .unwrap();
    let cli_tok = http
        .post_form(
            &token_endpoint,
            &[],
            &[
                ("grant_type", "authorization_code"),
                ("client_id", "cli-tool"),
                ("code", &code),
                ("redirect_uri", "http://127.0.0.1:49152/callback"),
                ("code_verifier", &verifier),
            ],
        )
        .json();
    let cli_at = cli_tok["access_token"].as_str().unwrap();
    assert_eq!(
        http.get_with_headers(&api_url, &[("Authorization", &format!("Bearer {cli_at}"))]).status,
        200
    );
    println!("[7] Native CLI public Authorization Code + PKCE flow succeeded");
}

struct AssertionGrant {
    grant_type: String,
    with_subject: bool,
}

impl ExtensionGrantValidator for AssertionGrant {
    fn grant_type(&self) -> &str {
        &self.grant_type
    }

    fn validate<'a>(
        &'a self,
        context: &'a ExtensionGrantContext,
    ) -> BoxFuture<'a, Result<ExtensionGrantResult, ProtocolError>> {
        Box::pin(async move {
            if context.params.get("assertion_token").map(String::as_str) != Some("trusted-assertion")
            {
                return Err(ProtocolError::invalid_grant("invalid assertion_token"));
            }
            let mut custom_claims = BTreeMap::new();
            custom_claims.insert("delegation".into(), json!("verified"));
            Ok(ExtensionGrantResult {
                subject: self.with_subject.then(|| Subject::new("alice-1")),
                custom_claims,
            })
        })
    }
}
