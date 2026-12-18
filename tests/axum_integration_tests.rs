#![cfg(feature = "axum")]

use axum::{
    Router,
    extract::{RawQuery, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect},
    routing::get,
};
use identity_server::{
    ApiResource, ApiScope, Client, ConsentResponse, GrantType, IdentityResource, IdentityServer,
    IdentityServerSpaces, InteractionService, SigningKey, Subject,
    util::{b64_encode, encode_form_urlencoded, parse_form_urlencoded, url_encode},
};
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::TcpStream,
};

async fn axum_login(
    State(interaction): State<InteractionService>,
    RawQuery(raw_query): RawQuery,
) -> impl IntoResponse {
    let q = parse_form_urlencoded(raw_query.as_deref().unwrap_or(""));
    let return_url = q.get("returnUrl").cloned().unwrap_or_default();
    let sub = Subject::new("alice-axum")
        .claim("name", "Alice Axum")
        .claim("email", "alice@axum.test");
    let cookies = interaction.sign_in(sub).unwrap();
    let mut headers = HeaderMap::new();
    cookies.apply_axum(&mut headers);
    headers.insert(header::LOCATION, return_url.parse().unwrap());
    (StatusCode::FOUND, headers)
}

async fn axum_consent(
    State(interaction): State<InteractionService>,
    RawQuery(raw_query): RawQuery,
) -> impl IntoResponse {
    let q = parse_form_urlencoded(raw_query.as_deref().unwrap_or(""));
    let return_url = q.get("returnUrl").cloned().unwrap_or_default();
    let ctx = interaction
        .get_authorization_context(&return_url)
        .await
        .unwrap()
        .unwrap();
    interaction
        .grant_consent(&return_url, Some("alice-axum"), ConsentResponse::allow(ctx.scopes))
        .await
        .unwrap();
    Redirect::to(&return_url)
}

fn http_req(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    cookies: &mut HashMap<String, String>,
) -> (u16, HashMap<String, String>, Vec<u8>) {
    let rest = url.strip_prefix("http://").unwrap();
    let (host, path) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, "/".into()));
    let mut stream = TcpStream::connect(host).unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !cookies.is_empty() {
        let cs: Vec<String> = cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
        req.push_str(&format!("Cookie: {}\r\n", cs.join("; ")));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if let Some(b) = body {
        stream.write_all(b).unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let hdr_str = String::from_utf8_lossy(&raw[..end]);
    let mut lines = hdr_str.split("\r\n");
    let status: u16 = lines.next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
    let mut hdrs = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vs = v.trim().to_owned();
            if kl == "set-cookie"
                && let Some((ck, cv)) = vs.split(';').next().and_then(|p| p.split_once('='))
                && !cv.is_empty()
            {
                cookies.insert(ck.trim().to_owned(), cv.trim().to_owned());
            }
            hdrs.insert(kl, vs);
        }
    }
    (status, hdrs, raw[end + 4..].to_vec())
}

#[tokio::test]
async fn test_axum_router_and_spaces_integration() {
    let server = IdentityServer::builder()
        .with_developer_signing_key()
        .with_identity_resources(IdentityResource::standard_all())
        .with_api_scopes([ApiScope::new("api1")])
        .with_api_resources([ApiResource::new("api1-res", ["api1"])])
        .with_clients([
            Client::confidential("axum-m2m", "axum-secret")
                .grant_types([GrantType::ClientCredentials])
                .scopes(["api1"])
                .cors_origins(["https://axum.example.com"]),
            Client::public("axum-spa")
                .grant_types([GrantType::AuthorizationCode])
                .redirect_uris(["http://localhost:9999/cb"])
                .scopes(["openid", "profile", "api1"])
                .require_consent(true),
        ])
        .build()
        .unwrap();

    let app = Router::new()
        .route("/account/login", get(axum_login))
        .route("/consent", get(axum_consent))
        .with_state(server.interaction())
        .merge(server.router());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let base = format!("http://{addr}");

    // Run blocking TCP client inside spawn_blocking so Tokio worker isn't blocked
    let base_clone = base.clone();
    tokio::task::spawn_blocking(move || {
        let mut cookies = HashMap::new();

        // 1. Discovery
        let (st, _, body) = http_req(
            "GET",
            &format!("{base_clone}/.well-known/openid-configuration"),
            &[],
            None,
            &mut cookies,
        );
        assert_eq!(st, 200);
        let disco: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(disco["issuer"], base_clone);

        // 2. Client credentials + CORS preflight & POST
        let (st_opt, hdrs_opt, _) = http_req(
            "OPTIONS",
            &format!("{base_clone}/connect/token"),
            &[("Origin", "https://axum.example.com")],
            None,
            &mut cookies,
        );
        assert_eq!(st_opt, 204);
        assert_eq!(
            hdrs_opt.get("access-control-allow-origin").map(String::as_str),
            Some("https://axum.example.com")
        );

        let basic = format!(
            "Basic {}",
            b64_encode(format!("{}:{}", url_encode("axum-m2m"), url_encode("axum-secret")).as_bytes())
        );
        let form = encode_form_urlencoded([("grant_type", "client_credentials"), ("scope", "api1")]);
        let (st_tok, hdrs_tok, body_tok) = http_req(
            "POST",
            &format!("{base_clone}/connect/token"),
            &[
                ("Authorization", &basic),
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Origin", "https://axum.example.com"),
            ],
            Some(form.as_bytes()),
            &mut cookies,
        );
        assert_eq!(st_tok, 200);
        assert_eq!(
            hdrs_tok.get("access-control-allow-origin").map(String::as_str),
            Some("https://axum.example.com")
        );
        let tok: serde_json::Value = serde_json::from_slice(&body_tok).unwrap();
        assert!(tok["access_token"].is_string());

        // 3. Auth Code + PKCE + Axum login/consent + UserInfo
        let verifier = "axum_pkce_verifier_0123456789_abcdefghijklmnopqrstuvwxyz";
        let challenge = identity_server::crypto::sha256_base64url(verifier);
        let q = encode_form_urlencoded([
            ("client_id", "axum-spa"),
            ("redirect_uri", "http://localhost:9999/cb"),
            ("response_type", "code"),
            ("scope", "openid profile api1"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        let mut cur = format!("{base_clone}/connect/authorize?{q}");
        let mut final_loc = String::new();
        for _ in 0..8 {
            let (s, h, _) = http_req("GET", &cur, &[], None, &mut cookies);
            assert!((300..400).contains(&s));
            let loc = h.get("location").unwrap().clone();
            if loc.starts_with('/') {
                cur = format!("{base_clone}{loc}");
            } else if loc.starts_with(&base_clone) {
                cur = loc;
            } else {
                final_loc = loc;
                break;
            }
        }
        let params = parse_form_urlencoded(final_loc.split_once('?').unwrap().1.split('#').next().unwrap());
        let code = params.get("code").unwrap();

        let ex_form = encode_form_urlencoded([
            ("grant_type", "authorization_code"),
            ("client_id", "axum-spa"),
            ("code", code.as_str()),
            ("redirect_uri", "http://localhost:9999/cb"),
            ("code_verifier", verifier),
        ]);
        let (st_ex, _, body_ex) = http_req(
            "POST",
            &format!("{base_clone}/connect/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            Some(ex_form.as_bytes()),
            &mut cookies,
        );
        assert_eq!(st_ex, 200);
        let ex: serde_json::Value = serde_json::from_slice(&body_ex).unwrap();
        let at = ex["access_token"].as_str().unwrap();

        let bearer = format!("Bearer {at}");
        let (st_ui, _, body_ui) = http_req(
            "GET",
            &format!("{base_clone}/connect/userinfo"),
            &[("Authorization", &bearer)],
            None,
            &mut cookies,
        );
        assert_eq!(st_ui, 200);
        let ui: serde_json::Value = serde_json::from_slice(&body_ui).unwrap();
        assert_eq!(ui["sub"], "alice-axum");
    })
    .await
    .unwrap();

    // 4. Axum Spaces router
    let t1 = IdentityServer::builder()
        .with_signing_key(SigningKey::generate_es256().unwrap())
        .with_issuer_uri("https://auth.example.com/t1")
        .with_public_origin("https://auth.example.com/t1")
        .build()
        .unwrap();
    let spaces = IdentityServerSpaces::new().add_space("t1", t1);
    let sp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sp_addr = sp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(sp_listener, spaces.router()).await.unwrap();
    });

    tokio::task::spawn_blocking(move || {
        let mut c = HashMap::new();
        let (st, _, b) = http_req(
            "GET",
            &format!("http://{sp_addr}/t1/.well-known/openid-configuration"),
            &[],
            None,
            &mut c,
        );
        assert_eq!(st, 200);
        let d: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(d["issuer"], "https://auth.example.com/t1");
    })
    .await
    .unwrap();
}
