#![allow(dead_code)]

use identity_server::{
    ConsentResponse, HttpApp, HttpHeaders, HttpMethod, HttpResponse, InteractionService, JwkSet,
    JwtHeader, ServerHandle, Subject,
    crypto::sha256_base64url,
    util::{b64_encode, b64url_decode, encode_form_urlencoded, now_unix, url_encode},
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

// -----------------------------------------------------------------------------
// Zero-Dependency HTTP/1.1 Client (std::net::TcpStream)
// -----------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct HttpResp {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpResp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!("failed to parse JSON ({e}): {}", self.text());
        })
    }
}

pub struct HttpClient {
    cookies: HashMap<String, String>,
    use_cookies: bool,
}

impl HttpClient {
    pub fn stateless() -> Self {
        Self {
            cookies: HashMap::new(),
            use_cookies: false,
        }
    }

    pub fn with_cookies() -> Self {
        Self {
            cookies: HashMap::new(),
            use_cookies: true,
        }
    }

    pub fn request(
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

        let mut stream = TcpStream::connect(host_port).expect("TCP connect to server");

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

    pub fn get(&mut self, url: &str) -> HttpResp {
        self.request("GET", url, &[], None)
    }

    /// Follows redirects within `base` (relative `/...` or `http://...` matching `base`)
    /// until the server redirects to an external client callback or returns a non-302 status.
    pub fn follow_auth_redirects(&mut self, base: &str, start_url: &str) -> HttpResp {
        let mut current = start_url.to_owned();
        for _ in 0..10 {
            let resp = self.get(&current);
            if resp.status != 302 {
                return resp;
            }
            let Some(loc) = resp.header("location") else {
                return resp;
            };
            if loc.starts_with('/') {
                current = format!("{base}{loc}");
            } else if loc.starts_with(base) {
                current = loc.to_owned();
            } else {
                return resp;
            }
        }
        panic!("too many auth redirects starting at {start_url}");
    }

    pub fn get_with_headers(&mut self, url: &str, headers: &[(&str, &str)]) -> HttpResp {
        self.request("GET", url, headers, None)
    }

    pub fn options(&mut self, url: &str, headers: &[(&str, &str)]) -> HttpResp {
        self.request("OPTIONS", url, headers, None)
    }

    pub fn post_form(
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

    pub fn post_json(&mut self, url: &str, headers: &[(&str, &str)], body: &Value) -> HttpResp {
        let raw = serde_json::to_vec(body).unwrap();
        let mut all_hdrs = vec![("Content-Type", "application/json")];
        all_hdrs.extend_from_slice(headers);
        self.request("POST", url, &all_hdrs, Some(&raw))
    }

    pub fn patch_json(&mut self, url: &str, headers: &[(&str, &str)], body: &Value) -> HttpResp {
        let raw = serde_json::to_vec(body).unwrap();
        let mut all_hdrs = vec![("Content-Type", "application/json")];
        all_hdrs.extend_from_slice(headers);
        self.request("PATCH", url, &all_hdrs, Some(&raw))
    }

    pub fn delete(&mut self, url: &str, headers: &[(&str, &str)]) -> HttpResp {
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

pub fn basic_auth_header(id: &str, secret: &str) -> String {
    let creds = format!("{}:{}", url_encode(id), url_encode(secret));
    format!("Basic {}", b64_encode(creds.as_bytes()))
}

pub fn pkce_pair(verifier: &str) -> (String, String) {
    (verifier.to_owned(), sha256_base64url(verifier))
}

// -----------------------------------------------------------------------------
// JWT & JWKS Helpers
// -----------------------------------------------------------------------------

pub fn decode_jwt_payload(jwt: &str) -> Value {
    let payload_b64 = jwt.split('.').nth(1).expect("JWT payload segment");
    let bytes = b64url_decode(payload_b64).expect("base64url decode");
    serde_json::from_slice(&bytes).expect("valid JSON JWT payload")
}

pub fn verify_jwt_with_jwks(jwt: &str, jwks: &JwkSet) -> Result<(JwtHeader, Value), String> {
    let header_b64 = jwt
        .split('.')
        .next()
        .ok_or_else(|| "malformed JWT".to_owned())?;
    let header_bytes = b64url_decode(header_b64).map_err(|e| e.to_string())?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes).map_err(|e| e.to_string())?;

    let mut last_err = "no matching JWK found".to_owned();
    for jwk in &jwks.keys {
        if let (Some(tok_kid), Some(key_kid)) = (&header.kid, &jwk.kid)
            && tok_kid != key_kid
        {
            continue;
        }
        match jwk.verify_jwt(jwt) {
            Ok((h, claims)) => return Ok((h, claims)),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(last_err)
}

// -----------------------------------------------------------------------------
// Standalone Protected API Server (JWT via JWKS + Reference Token Introspection)
// -----------------------------------------------------------------------------

pub fn build_protected_api_app(
    issuer_base_url: String,
    api_name: String,
    api_secret: Option<String>,
    cors_origin: Option<String>,
) -> HttpApp {
    let cors_opt = cors_origin.clone();
    let cors_get = cors_origin;

    let mut app = HttpApp::new();
    if let Some(origin) = cors_opt {
        app = app.route(HttpMethod::Options, "/identity", move |req| {
            let origin = origin.clone();
            Box::pin(async move {
                let mut resp = HttpResponse::empty(204);
                if req.header("origin") == Some(origin.as_str()) {
                    resp = resp
                        .with_header("Access-Control-Allow-Origin", origin)
                        .with_header("Access-Control-Allow-Methods", "GET, OPTIONS")
                        .with_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
                        .with_header("Vary", "Origin");
                }
                resp
            })
        });
    }

    app.get_sync("/identity", move |req| {
        let req_origin = req.header("origin").map(str::to_owned);
        let with_cors = |mut resp: HttpResponse| {
            if let (Some(allowed), Some(actual)) = (&cors_get, &req_origin)
                && actual == allowed
            {
                resp = resp
                    .with_header("Access-Control-Allow-Origin", allowed.clone())
                    .with_header("Vary", "Origin");
            }
            resp
        };

        let Some(auth) = req.header("authorization") else {
            return with_cors(HttpResponse::json(
                401,
                HttpHeaders::new(),
                &json!({ "error": "missing Authorization Bearer header" }),
            ));
        };
        let Some(token) = auth.strip_prefix("Bearer ").map(str::trim) else {
            return with_cors(HttpResponse::json(
                401,
                HttpHeaders::new(),
                &json!({ "error": "expected Bearer scheme" }),
            ));
        };

        let mut http = HttpClient::stateless();
        if token.split('.').count() == 3 {
            let jwks_resp = http.get(&format!("{issuer_base_url}/.well-known/openid-configuration/jwks"));
            if jwks_resp.status != 200 {
                return with_cors(HttpResponse::text(502, "failed to fetch JWKS"));
            }
            let jwks: JwkSet = serde_json::from_slice(&jwks_resp.body).expect("valid JWKS");
            match verify_jwt_with_jwks(token, &jwks) {
                Ok((_, claims)) => {
                    let iss_ok = claims
                        .get("iss")
                        .and_then(Value::as_str)
                        .is_some_and(|iss| iss == issuer_base_url.trim_end_matches('/'));
                    let not_expired = claims
                        .get("exp")
                        .and_then(Value::as_i64)
                        .is_some_and(|exp| exp > now_unix());
                    if !iss_ok || !not_expired {
                        return with_cors(HttpResponse::json(
                            401,
                            HttpHeaders::new(),
                            &json!({ "error": "token issuer or expiry invalid" }),
                        ));
                    }
                    with_cors(HttpResponse::json(
                        200,
                        HttpHeaders::new(),
                        &json!({
                            "validation_mode": "jwt_jwks",
                            "claims": claims,
                        }),
                    ))
                }
                Err(err) => with_cors(HttpResponse::json(
                    401,
                    HttpHeaders::new(),
                    &json!({ "error": err }),
                )),
            }
        } else {
            let Some(secret) = api_secret.as_deref() else {
                return with_cors(HttpResponse::json(
                    401,
                    HttpHeaders::new(),
                    &json!({ "error": "API secret required for reference token introspection" }),
                ));
            };
            let authz = basic_auth_header(&api_name, secret);
            let resp = http.post_form(
                &format!("{issuer_base_url}/connect/introspect"),
                &[("Authorization", &authz)],
                &[("token", token)],
            );
            if resp.status != 200 {
                return with_cors(HttpResponse::text(502, "introspection request failed"));
            }
            let body = resp.json();
            if body.get("active").and_then(Value::as_bool) != Some(true) {
                return with_cors(HttpResponse::json(
                    401,
                    HttpHeaders::new(),
                    &json!({ "error": "reference token is inactive" }),
                ));
            }
            with_cors(HttpResponse::json(
                200,
                HttpHeaders::new(),
                &json!({
                    "validation_mode": "introspection",
                    "claims": body,
                }),
            ))
        }
    })
}

pub fn spawn_protected_api(
    issuer_base_url: String,
    api_name: String,
    api_secret: Option<String>,
    cors_origin: Option<String>,
) -> ServerHandle {
    build_protected_api_app(issuer_base_url, api_name, api_secret, cors_origin)
        .bind("127.0.0.1:0")
        .expect("bind protected API")
        .spawn()
        .expect("spawn protected API")
}

// -----------------------------------------------------------------------------
// Standard Interactive Login + Consent UI Mounting Helper
// -----------------------------------------------------------------------------

pub fn mount_login_consent_ui(
    app: HttpApp,
    interaction: InteractionService,
    subject: Subject,
    remember_consent: bool,
) -> HttpApp {
    let login_int = interaction.clone();
    let consent_int = interaction;
    let sub_id = subject.subject_id.clone();
    let sub = subject;

    app.get_sync("/account/login", move |req| {
        let return_url = req
            .query_params()
            .get("returnUrl")
            .cloned()
            .unwrap_or_default();
        let cookies = login_int.sign_in(sub.clone()).expect("sign_in");
        HttpResponse::redirect(return_url).with_cookies(&cookies)
    })
    .get("/consent", move |req| {
        let interaction = consent_int.clone();
        let sub_id = sub_id.clone();
        Box::pin(async move {
            let return_url = req
                .query_params()
                .get("returnUrl")
                .cloned()
                .unwrap_or_default();
            if let Ok(Some(ctx)) = interaction.get_authorization_context(&return_url).await {
                let mut resp = ConsentResponse::allow(ctx.scopes);
                resp.remember_consent = remember_consent;
                let _ = interaction
                    .grant_consent(&return_url, Some(&sub_id), resp)
                    .await;
            }
            HttpResponse::redirect(return_url)
        })
    })
}

// -----------------------------------------------------------------------------
// RAII Temp Directory for Persistent Store & Key Management Examples
// -----------------------------------------------------------------------------

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("{prefix}_{pid}_{n}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
