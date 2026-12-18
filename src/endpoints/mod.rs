pub mod authorize;
pub mod aux;
pub mod discovery;
pub mod token;

use crate::{
    http::{HttpHeaders, HttpMethod, HttpRequest, HttpResponse},
    server::ServerState,
};
use std::sync::Arc;

pub(crate) async fn dispatch(state: Arc<ServerState>, req: HttpRequest) -> HttpResponse {
    let is_cors_path = matches!(
        req.path.as_str(),
        "/.well-known/openid-configuration"
            | "/.well-known/openid-configuration/jwks"
            | "/connect/token"
            | "/connect/userinfo"
            | "/connect/revocation"
    );

    let origin = req.header("origin").map(str::to_owned);
    let cors_allowed = match (&origin, is_cors_path) {
        (Some(orig), true) => state.cors.is_origin_allowed(orig).await.unwrap_or(false),
        _ => false,
    };

    if req.method == HttpMethod::Options && is_cors_path {
        let mut resp = HttpResponse::empty(204);
        if cors_allowed && let Some(orig) = origin {
            apply_cors_headers(&mut resp.headers, &orig);
        }
        return resp;
    }

    let mut resp = dispatch_route(state, &req).await;
    if cors_allowed && let Some(orig) = origin {
        apply_cors_headers(&mut resp.headers, &orig);
    }
    resp
}

async fn dispatch_route(state: Arc<ServerState>, req: &HttpRequest) -> HttpResponse {
    let eps = &state.options.endpoints;
    let path = req.path.as_str();
    let method = &req.method;

    match path {
        "/.well-known/openid-configuration" if eps.enable_discovery => match method {
            HttpMethod::Get => discovery::discovery_configuration(&state, req)
                .await
                .unwrap_or_else(|e| e.into_http_response()),
            _ => HttpResponse::method_not_allowed(),
        },
        "/.well-known/openid-configuration/jwks" if eps.enable_discovery => match method {
            HttpMethod::Get => discovery::jwks(&state)
                .await
                .unwrap_or_else(|e| e.into_http_response()),
            _ => HttpResponse::method_not_allowed(),
        },
        "/connect/authorize" if eps.enable_authorize => match method {
            HttpMethod::Get => authorize::authorize_get(&state, req).await,
            HttpMethod::Post => authorize::authorize_post(&state, req).await,
            _ => HttpResponse::method_not_allowed(),
        },
        "/connect/authorize/callback" if eps.enable_authorize => match method {
            HttpMethod::Get => authorize::authorize_callback(&state, req).await,
            _ => HttpResponse::method_not_allowed(),
        },
        "/connect/par" if eps.enable_par => match method {
            HttpMethod::Post => authorize::pushed_authorization(&state, req)
                .await
                .unwrap_or_else(|e| e.into_http_response()),
            _ => HttpResponse::method_not_allowed(),
        },
        "/connect/token" if eps.enable_token => match method {
            HttpMethod::Post => token::token(&state, req)
                .await
                .unwrap_or_else(|e| e.into_http_response()),
            _ => HttpResponse::method_not_allowed(),
        },
        "/connect/userinfo" if eps.enable_userinfo => match method {
            HttpMethod::Get => aux::userinfo_get(&state, req)
                .await
                .unwrap_or_else(|e| e.into_http_response()),
            HttpMethod::Post => aux::userinfo_post(&state, req)
                .await
                .unwrap_or_else(|e| e.into_http_response()),
            _ => HttpResponse::method_not_allowed(),
        },
        "/connect/introspect" if eps.enable_introspection => match method {
            HttpMethod::Post => aux::introspect(&state, req)
                .await
                .unwrap_or_else(|e| e.into_http_response()),
            _ => HttpResponse::method_not_allowed(),
        },
        "/connect/revocation" if eps.enable_revocation => match method {
            HttpMethod::Post => aux::revocation(&state, req)
                .await
                .unwrap_or_else(|e| e.into_http_response()),
            _ => HttpResponse::method_not_allowed(),
        },
        "/connect/deviceauthorization" if eps.enable_device_authorization => match method {
            HttpMethod::Post => aux::device_authorization(&state, req)
                .await
                .unwrap_or_else(|e| e.into_http_response()),
            _ => HttpResponse::method_not_allowed(),
        },
        "/connect/ciba" if eps.enable_ciba => match method {
            HttpMethod::Post => aux::ciba_backchannel_auth(&state, req)
                .await
                .unwrap_or_else(|e| e.into_http_response()),
            _ => HttpResponse::method_not_allowed(),
        },
        "/connect/endsession" if eps.enable_end_session => match method {
            HttpMethod::Get => aux::end_session_get(Arc::clone(&state), req).await,
            HttpMethod::Post => aux::end_session_post(Arc::clone(&state), req).await,
            _ => HttpResponse::method_not_allowed(),
        },
        "/connect/endsession/callback" if eps.enable_end_session => match method {
            HttpMethod::Get => aux::end_session_callback(&state, req).await,
            _ => HttpResponse::method_not_allowed(),
        },
        "/connect/checksession" if eps.enable_check_session => match method {
            HttpMethod::Get => aux::check_session(&state),
            _ => HttpResponse::method_not_allowed(),
        },
        "/scim/v2/ServiceProviderConfig"
            if state.user_store.is_some() && state.scim_required_scope.is_some() && eps.enable_scim =>
        {
            match method {
                HttpMethod::Get => crate::scim::service_provider_config(),
                _ => HttpResponse::method_not_allowed(),
            }
        }
        "/scim/v2/Schemas"
            if state.user_store.is_some() && state.scim_required_scope.is_some() && eps.enable_scim =>
        {
            match method {
                HttpMethod::Get => crate::scim::schemas(),
                _ => HttpResponse::method_not_allowed(),
            }
        }
        "/scim/v2/Users"
            if state.user_store.is_some() && state.scim_required_scope.is_some() && eps.enable_scim =>
        {
            match method {
                HttpMethod::Get => crate::scim::list_users(&state, req)
                    .await
                    .unwrap_or_else(|e| e.into_http_response()),
                HttpMethod::Post => crate::scim::create_user(&state, req)
                    .await
                    .unwrap_or_else(|e| e.into_http_response()),
                _ => HttpResponse::method_not_allowed(),
            }
        }
        _ if path.starts_with("/scim/v2/Users/")
            && state.user_store.is_some()
            && state.scim_required_scope.is_some()
            && eps.enable_scim =>
        {
            let id = &path["/scim/v2/Users/".len()..];
            if id.is_empty() || id.contains('/') {
                return HttpResponse::not_found();
            }
            match method {
                HttpMethod::Get => crate::scim::get_user(&state, req, id)
                    .await
                    .unwrap_or_else(|e| e.into_http_response()),
                HttpMethod::Put => crate::scim::replace_user(&state, req, id)
                    .await
                    .unwrap_or_else(|e| e.into_http_response()),
                HttpMethod::Patch => crate::scim::patch_user(&state, req, id)
                    .await
                    .unwrap_or_else(|e| e.into_http_response()),
                HttpMethod::Delete => crate::scim::delete_user(&state, req, id)
                    .await
                    .unwrap_or_else(|e| e.into_http_response()),
                _ => HttpResponse::method_not_allowed(),
            }
        }
        "/saml/metadata" if !state.saml_service_providers.is_empty() && eps.enable_saml => {
            match method {
                HttpMethod::Get => crate::saml::metadata(&state, req)
                    .await
                    .unwrap_or_else(|e| e.into_http_response()),
                _ => HttpResponse::method_not_allowed(),
            }
        }
        "/saml/sso" if !state.saml_service_providers.is_empty() && eps.enable_saml => match method {
            HttpMethod::Get => crate::saml::sso_get(&state, req).await,
            HttpMethod::Post => crate::saml::sso_post(&state, req).await,
            _ => HttpResponse::method_not_allowed(),
        },
        _ => HttpResponse::not_found(),
    }
}

fn apply_cors_headers(headers: &mut HttpHeaders, origin: &str) {
    headers.insert("Access-Control-Allow-Origin", origin);
    headers.insert("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    headers.insert(
        "Access-Control-Allow-Headers",
        "Authorization, Content-Type, DPoP",
    );
    headers.insert("Access-Control-Expose-Headers", "DPoP-Nonce");
    headers.insert("Vary", "Origin");
}
