pub mod authorize;
pub mod aux;
pub mod discovery;
pub mod token;

use crate::server::ServerState;
use axum::{
    Router,
    body::Body,
    extract::State,
    http::{HeaderValue, Method, Request, StatusCode, header},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use std::sync::Arc;

pub fn build_router(state: Arc<ServerState>) -> Router {
    let eps = &state.options.endpoints;
    let mut router = Router::new();

    if eps.enable_discovery {
        router = router
            .route(
                "/.well-known/openid-configuration",
                get(discovery::discovery_configuration),
            )
            .route(
                "/.well-known/openid-configuration/jwks",
                get(discovery::jwks),
            );
    }
    if eps.enable_authorize {
        router = router
            .route(
                "/connect/authorize",
                get(authorize::authorize_get).post(authorize::authorize_post),
            )
            .route(
                "/connect/authorize/callback",
                get(authorize::authorize_callback),
            );
    }
    if eps.enable_token {
        router = router.route("/connect/token", post(token::token));
    }
    if eps.enable_userinfo {
        router = router.route(
            "/connect/userinfo",
            get(aux::userinfo_get).post(aux::userinfo_post),
        );
    }
    if eps.enable_introspection {
        router = router.route("/connect/introspect", post(aux::introspect));
    }
    if eps.enable_revocation {
        router = router.route("/connect/revocation", post(aux::revocation));
    }
    if eps.enable_device_authorization {
        router = router.route(
            "/connect/deviceauthorization",
            post(aux::device_authorization),
        );
    }
    if eps.enable_end_session {
        router = router
            .route(
                "/connect/endsession",
                get(aux::end_session_get).post(aux::end_session_post),
            )
            .route(
                "/connect/endsession/callback",
                get(aux::end_session_callback),
            );
    }
    if eps.enable_check_session {
        router = router.route("/connect/checksession", get(aux::check_session));
    }

    router
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            cors_middleware,
        ))
        .with_state(state)
}

async fn cors_middleware(
    State(state): State<Arc<ServerState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let is_cors_path = matches!(
        path,
        "/.well-known/openid-configuration"
            | "/.well-known/openid-configuration/jwks"
            | "/connect/token"
            | "/connect/userinfo"
            | "/connect/revocation"
    );

    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let allowed = match (&origin, is_cors_path) {
        (Some(orig), true) => state
            .cors
            .is_origin_allowed(orig)
            .await
            .unwrap_or(false),
        _ => false,
    };

    if req.method() == Method::OPTIONS && is_cors_path {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::NO_CONTENT;
        if allowed && let Some(orig) = origin {
            apply_cors_headers(resp.headers_mut(), &orig);
        }
        return resp;
    }

    let mut resp = next.run(req).await;
    if allowed && let Some(orig) = origin {
        apply_cors_headers(resp.headers_mut(), &orig);
    }
    resp
}

fn apply_cors_headers(headers: &mut axum::http::HeaderMap, origin: &str) {
    if let Ok(val) = HeaderValue::from_str(origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type"),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
}
