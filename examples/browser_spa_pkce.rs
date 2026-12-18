mod common;

use common::{
    HttpClient, build_protected_api_app, mount_login_consent_ui, pkce_pair, verify_jwt_with_jwks,
};
use identity_server::{
    ApiResource, ApiScope, Client, GrantType, HttpApp, HttpResponse, IdentityResource,
    IdentityServer, JwkSet, TestUser,
    util::{encode_form_urlencoded, parse_form_urlencoded},
};
use std::env;

/// Public browser SPA authenticating via Authorization Code + PKCE and enforcing CORS policy:
/// - Serves self-contained HTML + WebCrypto SHA-256 PKCE client (`/` and `/callback.html`)
/// - Positive & negative CORS validation across both IdentityServer and Resource Server
/// - Full public-client PKCE authorization code exchange with `Origin` header validation
///
/// Run `cargo run --example browser_spa_pkce` for automated verification, or pass
/// `-- --serve` to run live on `http://127.0.0.1:5003` (auth on `:5000`, API on `:5001`).
fn main() {
    let serve_mode = env::args().any(|a| a == "--serve");

    let (id_bind, api_bind, spa_bind, spa_origin) = if serve_mode {
        (
            "127.0.0.1:5000",
            "127.0.0.1:5001",
            "127.0.0.1:5003",
            "http://127.0.0.1:5003".to_owned(),
        )
    } else {
        ("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1:0", String::new())
    };

    // Reserve an ephemeral origin when running in automated mode so client CORS matches it.
    let pre_bound_spa = if serve_mode {
        None
    } else {
        Some(HttpApp::new().bind(spa_bind).unwrap().spawn().unwrap())
    };
    let effective_spa_origin = pre_bound_spa
        .as_ref()
        .map(|s| s.base_url())
        .unwrap_or(spa_origin);

    let spa_client = Client::public("web-spa")
        .name("Rust Browser SPA")
        .grant_types([GrantType::AuthorizationCode])
        .redirect_uris([format!("{effective_spa_origin}/callback.html")])
        .post_logout_redirect_uris([format!("{effective_spa_origin}/")])
        .cors_origins([&effective_spa_origin])
        .scopes(["openid", "profile", "orders.read"]);

    let alice_user = TestUser::new("alice", "alice-password")
        .subject_id("alice-1")
        .claim("name", "Alice Smith")
        .claim("email", "alice@example.com");
    let alice = alice_user.to_subject();

    let auth_server = IdentityServer::builder()
        .with_developer_signing_key()
        .with_identity_resources(IdentityResource::standard_all())
        .with_api_scopes([ApiScope::new("orders.read").display_name("Read Orders")])
        .with_api_resources([ApiResource::new("orders-api", ["orders.read"])])
        .with_test_users([alice_user])
        .with_clients([spa_client])
        .build()
        .expect("build identity server");

    let id_app = mount_login_consent_ui(
        auth_server.app(),
        auth_server.interaction(),
        alice,
        false,
    );

    if serve_mode {
        let _id = id_app.bind(id_bind).unwrap().spawn().unwrap();
        let _api = build_protected_api_app(
            "http://127.0.0.1:5000".into(),
            "orders-api".into(),
            None,
            Some(effective_spa_origin.clone()),
        )
        .bind(api_bind)
        .unwrap()
        .spawn()
        .unwrap();
        println!("SPA hosted at {effective_spa_origin}");
        println!("Authorization server at http://127.0.0.1:5000");
        println!("Resource API at http://127.0.0.1:5001/identity");
        spa_routes(
            HttpApp::new(),
            "http://127.0.0.1:5000".into(),
            "http://127.0.0.1:5001/identity".into(),
            effective_spa_origin,
        )
        .serve(spa_bind)
        .unwrap();
        return;
    }

    let id_srv = id_app.bind(id_bind).unwrap().spawn().unwrap();
    let authority = id_srv.base_url();
    let api_srv = build_protected_api_app(
        authority.clone(),
        "orders-api".into(),
        None,
        Some(effective_spa_origin.clone()),
    )
    .bind("127.0.0.1:0")
    .unwrap()
    .spawn()
    .unwrap();
    let api_url = format!("{}/identity", api_srv.base_url());

    drop(pre_bound_spa);
    let spa_srv = spa_routes(
        HttpApp::new(),
        authority.clone(),
        api_url.clone(),
        effective_spa_origin.clone(),
    )
    .bind("127.0.0.1:0")
    .unwrap()
    .spawn()
    .unwrap();

    let mut http = HttpClient::stateless();
    let mut browser = HttpClient::with_cookies();

    // 1. Verify SPA assets render cleanly
    let index = http.get(&format!("{}/", spa_srv.base_url()));
    assert_eq!(index.status, 200);
    assert!(index.text().contains("crypto.subtle.digest"));
    let cb = http.get(&format!("{}/callback.html", spa_srv.base_url()));
    assert_eq!(cb.status, 200);
    assert!(cb.text().contains("grant_type: 'authorization_code'"));
    println!("[1] Browser SPA HTML and WebCrypto PKCE callback pages verified");

    // 2. Positive & Negative CORS Policy checks
    let allowed_id_cors = http.options(
        &format!("{authority}/connect/token"),
        &[("Origin", &effective_spa_origin)],
    );
    assert_eq!(
        allowed_id_cors.header("access-control-allow-origin"),
        Some(effective_spa_origin.as_str())
    );
    let disallowed_id_cors = http.options(
        &format!("{authority}/connect/token"),
        &[("Origin", "https://evil.example")],
    );
    assert_eq!(disallowed_id_cors.header("access-control-allow-origin"), None);

    let allowed_api_cors = http.options(&api_url, &[("Origin", &effective_spa_origin)]);
    assert_eq!(allowed_api_cors.status, 204);
    assert_eq!(
        allowed_api_cors.header("access-control-allow-origin"),
        Some(effective_spa_origin.as_str())
    );
    let disallowed_api_cors = http.options(&api_url, &[("Origin", "https://evil.example")]);
    assert_eq!(disallowed_api_cors.header("access-control-allow-origin"), None);
    println!("[2] CORS headers emitted for allowed origin and omitted for disallowed origin");

    // 3. Public SPA Authorization Code + PKCE flow
    let (verifier, challenge) = pkce_pair("browser-webcrypto-pkce-code-verifier-abcdefghijklmnopqrstuvwxyz");
    let redirect_uri = format!("{effective_spa_origin}/callback.html");
    let auth_url = format!(
        "{authority}/connect/authorize?{}",
        encode_form_urlencoded([
            ("client_id", "web-spa"),
            ("redirect_uri", &redirect_uri),
            ("response_type", "code"),
            ("scope", "openid profile orders.read"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("state", "spa-state"),
            ("nonce", "spa-nonce"),
        ])
    );

    let cb_resp = browser.follow_auth_redirects(&authority, &auth_url);
    let code = parse_form_urlencoded(cb_resp.header("location").unwrap().split_once('?').unwrap().1)
        .remove("code")
        .expect("authorization code");

    let tok_resp = http.post_form(
        &format!("{authority}/connect/token"),
        &[("Origin", &effective_spa_origin)],
        &[
            ("grant_type", "authorization_code"),
            ("client_id", "web-spa"),
            ("code", &code),
            ("redirect_uri", &redirect_uri),
            ("code_verifier", &verifier),
        ],
    );
    assert_eq!(tok_resp.status, 200);
    assert_eq!(
        tok_resp.header("access-control-allow-origin"),
        Some(effective_spa_origin.as_str())
    );
    let tok_json = tok_resp.json();
    let access_token = tok_json["access_token"].as_str().unwrap();
    let id_token = tok_json["id_token"].as_str().unwrap();

    let jwks: JwkSet = serde_json::from_value(
        http.get(&format!("{authority}/.well-known/openid-configuration/jwks")).json(),
    )
    .unwrap();
    let (_, id_claims) = verify_jwt_with_jwks(id_token, &jwks).unwrap();
    assert_eq!(id_claims["nonce"], "spa-nonce");

    let api_resp = http.get_with_headers(
        &api_url,
        &[
            ("Authorization", &format!("Bearer {access_token}")),
            ("Origin", &effective_spa_origin),
        ],
    );
    assert_eq!(api_resp.status, 200);
    assert_eq!(
        api_resp.header("access-control-allow-origin"),
        Some(effective_spa_origin.as_str())
    );
    println!("[3] Public SPA PKCE exchange & CORS API access verified (sub={})", id_claims["sub"]);
}

fn spa_routes(app: HttpApp, authority: String, api_url: String, spa_origin: String) -> HttpApp {
    let index_auth = authority.clone();
    let index_api = api_url;
    let index_origin = spa_origin.clone();
    let cb_auth = authority;
    let cb_origin = spa_origin;

    app.get_sync("/", move |_req| {
        let html = format!(
            r#"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Rust OIDC SPA</title></head>
<body>
  <h1>Browser SPA (Authorization Code + PKCE)</h1>
  <button id="login">Login</button>
  <button id="api">Call API</button>
  <button id="logout">Logout</button>
  <pre id="out"></pre>
  <script>
    const authority = "{index_auth}";
    const apiUrl = "{index_api}";
    const redirectUri = "{index_origin}/callback.html";
    const out = document.getElementById('out');
    const log = (v) => out.textContent = typeof v === 'string' ? v : JSON.stringify(v, null, 2);

    function b64url(bytes) {{
      return btoa(String.fromCharCode(...new Uint8Array(bytes)))
        .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }}

    document.getElementById('login').onclick = async () => {{
      const verifierBytes = crypto.getRandomValues(new Uint8Array(32));
      const verifier = b64url(verifierBytes);
      const challenge = b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
      sessionStorage.setItem('pkce_verifier', verifier);
      const params = new URLSearchParams({{
        client_id: 'web-spa', redirect_uri: redirectUri, response_type: 'code',
        scope: 'openid profile orders.read', code_challenge: challenge, code_challenge_method: 'S256',
        state: 'spa-state', nonce: 'spa-nonce'
      }});
      location.href = `${{authority}}/connect/authorize?${{params}}`;
    }};

    document.getElementById('api').onclick = async () => {{
      const token = sessionStorage.getItem('access_token');
      if (!token) return log('Not logged in');
      const res = await fetch(apiUrl, {{ headers: {{ Authorization: `Bearer ${{token}}` }} }});
      log(await res.json());
    }};

    document.getElementById('logout').onclick = () => {{
      const idToken = sessionStorage.getItem('id_token') || '';
      sessionStorage.clear();
      location.href = `${{authority}}/connect/endsession?id_token_hint=${{encodeURIComponent(idToken)}}&post_logout_redirect_uri=${{encodeURIComponent('{index_origin}/')}}`;
    }};

    if (sessionStorage.getItem('id_token')) log({{ status: 'signed_in' }});
  </script>
</body>
</html>"#
        );
        HttpResponse::html(200, html)
    })
    .get_sync("/callback.html", move |_req| {
        let html = format!(
            r#"<!doctype html>
<html>
<body>
  <script>
    (async () => {{
      const params = new URLSearchParams(location.search);
      const body = new URLSearchParams({{
        grant_type: 'authorization_code',
        client_id: 'web-spa',
        code: params.get('code'),
        redirect_uri: '{cb_origin}/callback.html',
        code_verifier: sessionStorage.getItem('pkce_verifier')
      }});
      const res = await fetch('{cb_auth}/connect/token', {{ method: 'POST', body }});
      const tok = await res.json();
      sessionStorage.setItem('access_token', tok.access_token);
      sessionStorage.setItem('id_token', tok.id_token || '');
      location.replace('/');
    }})();
  </script>
</body>
</html>"#
        );
        HttpResponse::html(200, html)
    })
}
