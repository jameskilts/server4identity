mod common;

use common::{HttpClient, basic_auth_header, decode_jwt_payload, spawn_protected_api};
use identity_server::{
    ApiResource, ApiScope, Client, GrantType, HttpHeaders, HttpResponse, IdentityServer, Secret,
    SigningKey, util::now_unix,
};
use serde_json::json;

/// Machine-to-machine OAuth 2.0 flows and resource-server token enforcement:
/// - OpenID discovery metadata lookup
/// - Client credentials via HTTP Basic and form body (`client_secret_post`)
/// - Rejection of bad client secrets (`invalid_client`) and unauthorized API requests (`401`)
/// - Co-hosted protected endpoint verified with `IdentityServer::validate_access_token`
/// - Asymmetric `private_key_jwt` client authentication (RFC 7523) with audience checks
fn main() {
    let ledger_key = SigningKey::generate_es256().expect("generate ledger client key");

    let auth_server = IdentityServer::builder()
        .with_developer_signing_key()
        .with_api_scopes([
            ApiScope::new("orders.read").display_name("Read Orders"),
            ApiScope::new("metrics.read").display_name("Read Internal Metrics"),
        ])
        .with_api_resources([
            ApiResource::new("orders-api", ["orders.read"]),
            ApiResource::new("metrics-api", ["metrics.read"]),
        ])
        .with_clients([
            Client::confidential("billing-worker", "worker-secret")
                .grant_types([GrantType::ClientCredentials])
                .scopes(["orders.read", "metrics.read"]),
            Client {
                client_id: "ledger-service".into(),
                require_client_secret: true,
                client_secrets: vec![Secret::jwk(ledger_key.public_jwk().clone())],
                allowed_grant_types: vec![GrantType::ClientCredentials],
                allowed_scopes: vec!["orders.read".into()],
                ..Default::default()
            },
        ])
        .build()
        .expect("build identity server");

    // Mount a co-hosted internal endpoint on the same HTTP server that checks scopes directly.
    let token_verifier = auth_server.clone();
    let app = auth_server.app().get("/internal/metrics", move |req| {
        let srv = token_verifier.clone();
        Box::pin(async move {
            let Some(token) = req
                .header("authorization")
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::trim)
            else {
                return HttpResponse::json(401, HttpHeaders::new(), &json!({ "error": "missing_token" }));
            };
            let host = req.header("host").unwrap_or("127.0.0.1");
            let expected_issuer = format!("http://{host}");
            match srv.validate_access_token(token, &expected_issuer).await {
                Ok(validated) if validated.scopes.iter().any(|s| s == "metrics.read") => {
                    HttpResponse::json(
                        200,
                        HttpHeaders::new(),
                        &json!({
                            "service": "internal-metrics",
                            "client_id": validated.client_id,
                            "scopes": validated.scopes,
                        }),
                    )
                }
                Ok(_) => HttpResponse::json(
                    403,
                    HttpHeaders::new(),
                    &json!({ "error": "insufficient_scope" }),
                ),
                Err(_) => HttpResponse::json(
                    401,
                    HttpHeaders::new(),
                    &json!({ "error": "invalid_token" }),
                ),
            }
        })
    });

    let auth_handle = app.bind("127.0.0.1:0").expect("bind").spawn().expect("spawn");
    let authority = auth_handle.base_url();
    let orders_api = spawn_protected_api(authority.clone(), "orders-api".into(), None, None);
    let orders_url = format!("{}/identity", orders_api.base_url());

    let mut http = HttpClient::stateless();

    // 1. Discovery metadata
    let disco = http.get(&format!("{authority}/.well-known/openid-configuration")).json();
    let token_endpoint = disco["token_endpoint"].as_str().expect("token_endpoint");
    println!("[1] Discovery verified (issuer={})", disco["issuer"]);

    // 2. Reject invalid client secret and unauthenticated resource call
    let bad_basic = basic_auth_header("billing-worker", "wrong-secret");
    let bad_tok = http.post_form(
        token_endpoint,
        &[("Authorization", &bad_basic)],
        &[("grant_type", "client_credentials"), ("scope", "orders.read")],
    );
    assert_eq!(bad_tok.status, 400);
    assert_eq!(bad_tok.json()["error"], "invalid_client");
    assert_eq!(http.get(&orders_url).status, 401);
    println!("[2] Bad client secret (400 invalid_client) and missing bearer token (401) rejected");

    // 3. Client credentials via HTTP Basic -> verified by standalone Resource Server via JWKS
    let basic_hdr = basic_auth_header("billing-worker", "worker-secret");
    let basic_tok = http
        .post_form(
            token_endpoint,
            &[("Authorization", &basic_hdr)],
            &[("grant_type", "client_credentials"), ("scope", "orders.read")],
        )
        .json();
    let orders_token = basic_tok["access_token"].as_str().expect("access_token");
    assert_eq!(decode_jwt_payload(orders_token)["client_id"], "billing-worker");
    let api_ok = http.get_with_headers(&orders_url, &[("Authorization", &format!("Bearer {orders_token}"))]);
    assert_eq!(api_ok.status, 200);
    assert_eq!(api_ok.json()["validation_mode"], "jwt_jwks");
    println!("[3] Basic auth client credentials token verified via JWKS at Resource Server");

    // 4. Client credentials via POST body (`client_secret_post`)
    let post_tok = http
        .post_form(
            token_endpoint,
            &[],
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "billing-worker"),
                ("client_secret", "worker-secret"),
                ("scope", "orders.read"),
            ],
        )
        .json();
    let post_at = post_tok["access_token"].as_str().expect("post access_token");
    assert_eq!(
        http.get_with_headers(&orders_url, &[("Authorization", &format!("Bearer {post_at}"))]).status,
        200
    );
    println!("[4] Form-post client credentials token verified at Resource Server");

    // 5. Co-hosted protected endpoint scope enforcement (`orders.read` -> 403, `metrics.read` -> 200)
    let forbidden = http.get_with_headers(
        &format!("{authority}/internal/metrics"),
        &[("Authorization", &format!("Bearer {orders_token}"))],
    );
    assert_eq!(forbidden.status, 403);

    let metrics_tok = http
        .post_form(
            token_endpoint,
            &[("Authorization", &basic_hdr)],
            &[("grant_type", "client_credentials"), ("scope", "metrics.read")],
        )
        .json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let metrics_ok = http.get_with_headers(
        &format!("{authority}/internal/metrics"),
        &[("Authorization", &format!("Bearer {metrics_tok}"))],
    );
    assert_eq!(metrics_ok.status, 200);
    println!("[5] Co-hosted /internal/metrics rejected wrong scope (403) and accepted metrics.read (200)");

    // 6. RFC 7523 `private_key_jwt`: wrong audience fails, valid assertion succeeds
    let now = now_unix();
    let bad_aud_assertion = ledger_key
        .sign_jwt(
            "JWT",
            &json!({
                "iss": "ledger-service",
                "sub": "ledger-service",
                "aud": "https://wrong-audience.example",
                "jti": "ledger-bad-aud",
                "iat": now,
                "exp": now + 60,
            }),
        )
        .unwrap();
    let bad_pkj = http.post_form(
        token_endpoint,
        &[],
        &[
            ("grant_type", "client_credentials"),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", &bad_aud_assertion),
            ("scope", "orders.read"),
        ],
    );
    assert_eq!(bad_pkj.status, 400);

    let good_assertion = ledger_key
        .sign_jwt(
            "JWT",
            &json!({
                "iss": "ledger-service",
                "sub": "ledger-service",
                "aud": token_endpoint,
                "jti": "ledger-good-1",
                "iat": now,
                "exp": now + 60,
            }),
        )
        .unwrap();
    let pkj_tok = http
        .post_form(
            token_endpoint,
            &[],
            &[
                ("grant_type", "client_credentials"),
                ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
                ("client_assertion", &good_assertion),
                ("scope", "orders.read"),
            ],
        )
        .json();
    let ledger_at = pkj_tok["access_token"].as_str().expect("ledger access_token");
    assert_eq!(
        http.get_with_headers(&orders_url, &[("Authorization", &format!("Bearer {ledger_at}"))]).status,
        200
    );
    println!("[6] private_key_jwt enforced audience check and granted Resource Server access");
}
