use crate::{
    crypto::JwkSet,
    error::ProtocolError,
    server::ServerState,
    util::json_response,
};
use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::IntoResponse,
};
use serde_json::{Map, Value};
use std::{collections::BTreeSet, sync::Arc};

pub async fn discovery_configuration(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ProtocolError> {
    let base_url = state.resolve_base_url(&headers);
    let issuer = state.resolve_issuer(&base_url);
    let opts = &state.options;
    let eps = &opts.endpoints;

    let mut doc = Map::new();
    doc.insert("issuer".into(), Value::String(issuer.clone()));

    let keys = state
        .signing_keys
        .get_signing_keys()
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;
    if !keys.is_empty() {
        doc.insert(
            "jwks_uri".into(),
            Value::String(format!("{base_url}/.well-known/openid-configuration/jwks")),
        );
    }

    if eps.enable_authorize {
        doc.insert(
            "authorization_endpoint".into(),
            Value::String(format!("{base_url}/connect/authorize")),
        );
    }
    if eps.enable_par {
        doc.insert(
            "pushed_authorization_request_endpoint".into(),
            Value::String(format!("{base_url}/connect/par")),
        );
        doc.insert(
            "require_pushed_authorization_requests".into(),
            Value::Bool(opts.require_pushed_authorization_requests),
        );
    }
    if eps.enable_token {
        doc.insert(
            "token_endpoint".into(),
            Value::String(format!("{base_url}/connect/token")),
        );
    }
    if eps.enable_userinfo {
        doc.insert(
            "userinfo_endpoint".into(),
            Value::String(format!("{base_url}/connect/userinfo")),
        );
    }
    if eps.enable_end_session {
        doc.insert(
            "end_session_endpoint".into(),
            Value::String(format!("{base_url}/connect/endsession")),
        );
        doc.insert("frontchannel_logout_supported".into(), Value::Bool(true));
        doc.insert("frontchannel_logout_session_supported".into(), Value::Bool(true));
        doc.insert("backchannel_logout_supported".into(), Value::Bool(true));
        doc.insert("backchannel_logout_session_supported".into(), Value::Bool(true));
    }
    if eps.enable_check_session {
        doc.insert(
            "check_session_iframe".into(),
            Value::String(format!("{base_url}/connect/checksession")),
        );
    }
    if eps.enable_revocation {
        doc.insert(
            "revocation_endpoint".into(),
            Value::String(format!("{base_url}/connect/revocation")),
        );
    }
    if eps.enable_introspection {
        doc.insert(
            "introspection_endpoint".into(),
            Value::String(format!("{base_url}/connect/introspect")),
        );
    }
    if eps.enable_device_authorization {
        doc.insert(
            "device_authorization_endpoint".into(),
            Value::String(format!("{base_url}/connect/deviceauthorization")),
        );
    }
    if eps.enable_ciba {
        doc.insert(
            "backchannel_authentication_endpoint".into(),
            Value::String(format!("{base_url}/connect/ciba")),
        );
        doc.insert(
            "backchannel_token_delivery_modes_supported".into(),
            Value::Array(vec![Value::String("poll".into())]),
        );
        doc.insert(
            "backchannel_user_code_parameter_supported".into(),
            Value::Bool(false),
        );
    }

    doc.insert(
        "authorization_response_iss_parameter_supported".into(),
        Value::Bool(opts.emit_issuer_identification_response_parameter),
    );

    let resources = state
        .resources
        .get_all_enabled_resources()
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;

    let mut scopes: Vec<String> = resources
        .identity_resources
        .iter()
        .filter(|r| r.show_in_discovery_document)
        .map(|r| r.name.clone())
        .collect();
    scopes.extend(
        resources
            .api_scopes
            .iter()
            .filter(|s| s.show_in_discovery_document)
            .map(|s| s.name.clone()),
    );
    if !resources.api_scopes.is_empty() {
        scopes.push("offline_access".into());
    }
    if !scopes.is_empty() {
        doc.insert(
            "scopes_supported".into(),
            Value::Array(scopes.into_iter().map(Value::String).collect()),
        );
    }

    let mut claims = BTreeSet::new();
    for r in resources
        .identity_resources
        .iter()
        .filter(|r| r.show_in_discovery_document)
    {
        claims.extend(r.user_claims.iter().cloned());
    }
    for r in resources
        .api_resources
        .iter()
        .filter(|r| r.show_in_discovery_document)
    {
        claims.extend(r.user_claims.iter().cloned());
    }
    for s in resources
        .api_scopes
        .iter()
        .filter(|s| s.show_in_discovery_document)
    {
        claims.extend(s.user_claims.iter().cloned());
    }
    if !claims.is_empty() {
        doc.insert(
            "claims_supported".into(),
            Value::Array(claims.into_iter().map(Value::String).collect()),
        );
    }

    let mut grant_types = vec![
        "authorization_code".to_owned(),
        "client_credentials".to_owned(),
        "refresh_token".to_owned(),
        "implicit".to_owned(),
    ];
    if state.has_password_validator {
        grant_types.push("password".to_owned());
    }
    if eps.enable_device_authorization {
        grant_types.push("urn:ietf:params:oauth:grant-type:device_code".to_owned());
    }
    if eps.enable_ciba {
        grant_types.push("urn:openid:params:grant-type:ciba".to_owned());
    }
    for ext in state.extension_grants.keys() {
        grant_types.push(ext.clone());
    }
    doc.insert(
        "grant_types_supported".into(),
        Value::Array(grant_types.into_iter().map(Value::String).collect()),
    );

    let response_types = [
        "code",
        "token",
        "id_token",
        "id_token token",
        "code id_token",
        "code token",
        "code id_token token",
    ];
    doc.insert(
        "response_types_supported".into(),
        Value::Array(response_types.iter().map(|s| Value::String((*s).into())).collect()),
    );
    doc.insert(
        "response_modes_supported".into(),
        Value::Array(
            [
                "form_post",
                "query",
                "fragment",
                "jwt",
                "query.jwt",
                "fragment.jwt",
                "form_post.jwt",
            ]
            .iter()
            .map(|s| Value::String((*s).into()))
            .collect(),
        ),
    );
    doc.insert(
        "token_endpoint_auth_methods_supported".into(),
        Value::Array(
            ["client_secret_basic", "client_secret_post", "private_key_jwt"]
                .iter()
                .map(|s| Value::String((*s).into()))
                .collect(),
        ),
    );
    doc.insert(
        "subject_types_supported".into(),
        Value::Array(vec![Value::String("public".into()), Value::String("pairwise".into())]),
    );

    let mut signing_algs: BTreeSet<String> = keys.iter().map(|k| k.alg().as_str().into()).collect();
    if signing_algs.is_empty() {
        signing_algs.insert("ES256".into());
    }
    let signing_algs_vec: Vec<Value> = signing_algs.into_iter().map(Value::String).collect();
    doc.insert(
        "id_token_signing_alg_values_supported".into(),
        Value::Array(signing_algs_vec.clone()),
    );
    doc.insert(
        "authorization_signing_alg_values_supported".into(),
        Value::Array(signing_algs_vec),
    );

    let all_algs = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384"];
    let all_algs_val: Vec<Value> = all_algs.iter().map(|s| Value::String((*s).into())).collect();
    doc.insert(
        "dpop_signing_alg_values_supported".into(),
        Value::Array(all_algs_val.clone()),
    );
    doc.insert(
        "request_object_signing_alg_values_supported".into(),
        Value::Array(all_algs_val),
    );
    doc.insert(
        "code_challenge_methods_supported".into(),
        Value::Array(vec![Value::String("plain".into()), Value::String("S256".into())]),
    );
    doc.insert("request_parameter_supported".into(), Value::Bool(true));

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    Ok(json_response(StatusCode::OK, resp_headers, &Value::Object(doc)))
}

pub async fn jwks(
    State(state): State<Arc<ServerState>>,
) -> Result<impl IntoResponse, ProtocolError> {
    let keys = state
        .signing_keys
        .get_signing_keys()
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;
    let set = JwkSet {
        keys: keys.into_iter().map(|k| k.public_jwk().clone()).collect(),
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    Ok(json_response(StatusCode::OK, headers, &set))
}
