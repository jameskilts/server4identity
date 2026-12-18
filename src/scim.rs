use crate::{
    error::ProtocolError,
    models::{ScimPatchRequest, ScimUser},
    server::ServerState,
    tokens::validate_presented_access_token,
    util::{parse_form_urlencoded, scim_json_response},
    validation::extract_access_token_and_scheme,
};
use axum::{
    extract::{Path, RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde_json::json;
use std::sync::Arc;

async fn authorize_scim(
    state: &ServerState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
) -> Result<(), ProtocolError> {
    let base_url = state.resolve_base_url(headers);
    let issuer = state.resolve_issuer(&base_url);
    let htu = format!("{base_url}{path}");
    let (scheme, token) = extract_access_token_and_scheme(headers, None)?;
    let validation = validate_presented_access_token(
        scheme,
        &token,
        headers,
        method,
        &htu,
        &issuer,
        state.signing_keys.as_ref(),
        state.grants.as_ref(),
        state.clients.as_ref(),
        &state.dpop_cache,
        state.options.dpop_clock_skew_seconds,
    )
    .await?;

    if let Some(required) = &state.scim_required_scope
        && !validation.scopes.iter().any(|s| s == required)
    {
        return Err(ProtocolError::insufficient_scope(required));
    }
    Ok(())
}

pub(crate) async fn service_provider_config() -> Response {
    scim_json_response(
        StatusCode::OK,
        &json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": { "supported": true },
            "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
            "filter": { "supported": true, "maxResults": 100 },
            "changePassword": { "supported": true },
            "sort": { "supported": false },
            "etag": { "supported": false },
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "OAuth Bearer Token",
                "description": "Authentication scheme using the OAuth Bearer or DPoP Token Standard"
            }]
        }),
    )
}

pub(crate) async fn schemas() -> Response {
    scim_json_response(
        StatusCode::OK,
        &json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": 1,
            "Resources": [{
                "id": "urn:ietf:params:scim:schemas:core:2.0:User",
                "name": "User",
                "description": "User Account"
            }]
        }),
    )
}

pub(crate) async fn list_users(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Result<Response, ProtocolError> {
    authorize_scim(&state, &headers, "GET", "/scim/v2/Users").await?;
    let store = state
        .user_store
        .as_ref()
        .ok_or_else(|| ProtocolError::server_error("SCIM user store is not configured"))?;

    let q = parse_form_urlencoded(raw_query.as_deref().unwrap_or(""));
    let filter_username = q.get("filter").and_then(|f| parse_scim_username_eq(f));
    let users = store
        .list_users(filter_username.as_deref())
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;

    Ok(scim_json_response(
        StatusCode::OK,
        &json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": users.len(),
            "startIndex": 1,
            "itemsPerPage": users.len(),
            "Resources": users
        }),
    ))
}

pub(crate) async fn create_user(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    body: String,
) -> Result<Response, ProtocolError> {
    authorize_scim(&state, &headers, "POST", "/scim/v2/Users").await?;
    let store = state
        .user_store
        .as_ref()
        .ok_or_else(|| ProtocolError::server_error("SCIM user store is not configured"))?;
    let user: ScimUser = serde_json::from_str(&body)
        .map_err(|e| ProtocolError::invalid_request(format!("invalid SCIM User JSON: {e}")))?;

    match store.create_user(user).await {
        Ok(created) => Ok(scim_json_response(StatusCode::CREATED, &created)),
        Err(e) => Ok(scim_json_response(
            StatusCode::CONFLICT,
            &json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
                "detail": e.to_string(),
                "status": "409"
            }),
        )),
    }
}

pub(crate) async fn get_user(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ProtocolError> {
    authorize_scim(&state, &headers, "GET", &format!("/scim/v2/Users/{id}")).await?;
    let store = state
        .user_store
        .as_ref()
        .ok_or_else(|| ProtocolError::server_error("SCIM user store is not configured"))?;
    match store
        .get_user(&id)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
    {
        Some(u) => Ok(scim_json_response(StatusCode::OK, &u)),
        None => Ok(scim_not_found(&id)),
    }
}

pub(crate) async fn replace_user(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: String,
) -> Result<Response, ProtocolError> {
    authorize_scim(&state, &headers, "PUT", &format!("/scim/v2/Users/{id}")).await?;
    let store = state
        .user_store
        .as_ref()
        .ok_or_else(|| ProtocolError::server_error("SCIM user store is not configured"))?;
    let user: ScimUser = serde_json::from_str(&body)
        .map_err(|e| ProtocolError::invalid_request(format!("invalid SCIM User JSON: {e}")))?;
    match store
        .replace_user(&id, user)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
    {
        Some(u) => Ok(scim_json_response(StatusCode::OK, &u)),
        None => Ok(scim_not_found(&id)),
    }
}

pub(crate) async fn patch_user(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: String,
) -> Result<Response, ProtocolError> {
    authorize_scim(&state, &headers, "PATCH", &format!("/scim/v2/Users/{id}")).await?;
    let store = state
        .user_store
        .as_ref()
        .ok_or_else(|| ProtocolError::server_error("SCIM user store is not configured"))?;
    let patch: ScimPatchRequest = serde_json::from_str(&body)
        .map_err(|e| ProtocolError::invalid_request(format!("invalid SCIM PatchOp JSON: {e}")))?;
    match store
        .patch_user(&id, patch)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
    {
        Some(u) => Ok(scim_json_response(StatusCode::OK, &u)),
        None => Ok(scim_not_found(&id)),
    }
}

pub(crate) async fn delete_user(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ProtocolError> {
    authorize_scim(&state, &headers, "DELETE", &format!("/scim/v2/Users/{id}")).await?;
    let store = state
        .user_store
        .as_ref()
        .ok_or_else(|| ProtocolError::server_error("SCIM user store is not configured"))?;
    let deleted = store
        .delete_user(&id)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;
    if deleted {
        Ok(Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(axum::body::Body::empty())
            .unwrap())
    } else {
        Ok(scim_not_found(&id))
    }
}

fn scim_not_found(id: &str) -> Response {
    scim_json_response(
        StatusCode::NOT_FOUND,
        &json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "detail": format!("User {id} not found"),
            "status": "404"
        }),
    )
}

fn parse_scim_username_eq(filter: &str) -> Option<String> {
    let trimmed = filter.trim();
    let rest = trimmed
        .strip_prefix("userName eq ")
        .or_else(|| trimmed.strip_prefix("username eq "))?;
    Some(rest.trim().trim_matches('"').trim_matches('\'').to_owned())
}
