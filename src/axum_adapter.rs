use crate::{
    http::{HttpHeaders, HttpMethod, HttpRequest, HttpResponse},
    interaction::SessionCookies,
    server::{IdentityServer, IdentityServerSpaces},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::Response,
    routing::{any, get, post},
};

const MAX_AXUM_BODY_BYTES: usize = 2 * 1024 * 1024;

impl SessionCookies {
    /// Applies `Set-Cookie` headers onto an `axum::http::HeaderMap` (available with `features = ["axum"]`).
    pub fn apply_axum(&self, headers: &mut HeaderMap) {
        for raw in &self.set_cookie_headers {
            if let Ok(val) = HeaderValue::from_str(raw) {
                headers.append(header::SET_COOKIE, val);
            }
        }
    }
}

impl IdentityServer {
    /// Builds an `axum::Router` for all enabled protocol endpoints (available with `features = ["axum"]`).
    pub fn router(&self) -> Router {
        let eps = &self.state.options.endpoints;
        let mut router = Router::new();

        if eps.enable_discovery {
            router = router
                .route(
                    "/.well-known/openid-configuration",
                    get(axum_dispatch).options(axum_dispatch),
                )
                .route(
                    "/.well-known/openid-configuration/jwks",
                    get(axum_dispatch).options(axum_dispatch),
                );
        }
        if eps.enable_authorize {
            router = router
                .route("/connect/authorize", get(axum_dispatch).post(axum_dispatch))
                .route("/connect/authorize/callback", get(axum_dispatch));
        }
        if eps.enable_par {
            router = router.route("/connect/par", post(axum_dispatch));
        }
        if eps.enable_token {
            router = router.route("/connect/token", post(axum_dispatch).options(axum_dispatch));
        }
        if eps.enable_userinfo {
            router = router.route(
                "/connect/userinfo",
                get(axum_dispatch)
                    .post(axum_dispatch)
                    .options(axum_dispatch),
            );
        }
        if eps.enable_introspection {
            router = router.route("/connect/introspect", post(axum_dispatch));
        }
        if eps.enable_revocation {
            router = router.route(
                "/connect/revocation",
                post(axum_dispatch).options(axum_dispatch),
            );
        }
        if eps.enable_device_authorization {
            router = router.route("/connect/deviceauthorization", post(axum_dispatch));
        }
        if eps.enable_ciba {
            router = router.route("/connect/ciba", post(axum_dispatch));
        }
        if eps.enable_end_session {
            router = router
                .route("/connect/endsession", get(axum_dispatch).post(axum_dispatch))
                .route("/connect/endsession/callback", get(axum_dispatch));
        }
        if eps.enable_check_session {
            router = router.route("/connect/checksession", get(axum_dispatch));
        }

        if self.state.user_store.is_some()
            && self.state.scim_required_scope.is_some()
            && eps.enable_scim
        {
            router = router
                .route("/scim/v2/ServiceProviderConfig", get(axum_dispatch))
                .route("/scim/v2/Schemas", get(axum_dispatch))
                .route("/scim/v2/Users", get(axum_dispatch).post(axum_dispatch))
                .route("/scim/v2/Users/{id}", any(axum_dispatch));
        }

        if !self.state.saml_service_providers.is_empty() && eps.enable_saml {
            router = router
                .route("/saml/metadata", get(axum_dispatch))
                .route("/saml/sso", get(axum_dispatch).post(axum_dispatch));
        }

        router.with_state(self.clone())
    }
}

impl IdentityServerSpaces {
    /// Builds a multi-tenant `axum::Router` nesting each space under `/{space}` (available with `features = ["axum"]`).
    pub fn router(&self) -> Router {
        let mut root = Router::new();
        for (name, server) in self.tenants() {
            let prefix = format!("/{name}");
            root = root.nest(&prefix, server.router());
        }
        root
    }
}

async fn axum_dispatch(State(server): State<IdentityServer>, req: Request) -> Response {
    let internal_req = match to_http_request(req).await {
        Ok(r) => r,
        Err(status) => return (status, "Bad Request").into_response(),
    };
    let internal_resp = server.handle(internal_req).await;
    to_axum_response(internal_resp)
}

async fn to_http_request(req: Request) -> Result<HttpRequest, StatusCode> {
    let (parts, body) = req.into_parts();
    let method = HttpMethod::parse(parts.method.as_str());
    let path = parts.uri.path().to_owned();
    let query = parts.uri.query().map(str::to_owned);

    let mut headers = HttpHeaders::new();
    for (name, val) in &parts.headers {
        if let Ok(v) = val.to_str() {
            headers.append(name.as_str(), v);
        }
    }

    let bytes = to_bytes(body, MAX_AXUM_BODY_BYTES)
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body: bytes.to_vec(),
    })
}

fn to_axum_response(resp: HttpResponse) -> Response {
    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK);
    let mut builder = Response::builder().status(status);
    for (k, v) in resp.headers.iter() {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(name, val);
        }
    }
    builder
        .body(Body::from(resp.body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

use axum::response::IntoResponse;
