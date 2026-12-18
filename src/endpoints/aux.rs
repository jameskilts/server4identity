use crate::{
    crypto::{random_handle, random_user_code},
    endpoints::authorize::{append_query_param, html_escape},
    error::ProtocolError,
    interaction::{
        InteractionService, device_code_key, device_user_key, extract_session_id_from_headers,
        logout_key,
    },
    models::{
        DeviceCodeData, GrantFilter, GrantType, LogoutMessage, PersistedGrant, Subject,
        grant_types_store,
    },
    server::ServerState,
    stores::ProfileDataContext,
    tokens::{effective_subject_id, revoke_tokens_for_session, validate_access_token, validate_jwt},
    validation::{
        authenticate_api_resource, authenticate_client, extract_bearer_token, validate_scopes,
    },
};
use axum::{
    Form, Json,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use chrono::{Duration, Utc};
use serde::Serialize;
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

// -----------------------------------------------------------------------------
// UserInfo Endpoint (OIDC Core 1.0 §5.3)
// -----------------------------------------------------------------------------

pub async fn userinfo_get(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ProtocolError> {
    process_userinfo(state, headers, None).await
}

pub async fn userinfo_post(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Result<impl IntoResponse, ProtocolError> {
    process_userinfo(state, headers, Some(form)).await
}

async fn process_userinfo(
    state: Arc<ServerState>,
    headers: HeaderMap,
    form: Option<HashMap<String, String>>,
) -> Result<impl IntoResponse, ProtocolError> {
    let base_url = state.resolve_base_url(&headers);
    let issuer = state.resolve_issuer(&base_url);
    let token = extract_bearer_token(&headers, form.as_ref())?;

    let validation = validate_access_token(
        &token,
        &issuer,
        state.signing_keys.as_ref(),
        state.grants.as_ref(),
        state.clients.as_ref(),
    )
    .await?;

    if !validation.scopes.iter().any(|s| s == "openid") {
        return Err(ProtocolError::insufficient_scope("openid"));
    }

    let subject_id = validation
        .subject_id
        .clone()
        .ok_or_else(|| ProtocolError::invalid_token("token has no subject"))?;

    let client = state
        .clients
        .find_client_by_id(&validation.client_id)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
        .ok_or_else(|| ProtocolError::invalid_token("unknown client"))?;

    let mut subject_claims = BTreeMap::new();
    for (k, v) in &validation.claims {
        subject_claims.insert(k.clone(), v.clone());
    }
    let subject = Subject {
        subject_id: subject_id.clone(),
        auth_time: Utc::now(),
        idp: validation
            .claims
            .get("idp")
            .and_then(Value::as_str)
            .unwrap_or("local")
            .to_owned(),
        amr: Vec::new(),
        claims: subject_claims,
    };

    let active = state
        .profile
        .is_active(&subject, &client)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;
    if !active {
        return Err(ProtocolError::invalid_token("user is inactive"));
    }

    let id_resources = state
        .resources
        .find_identity_resources_by_scope(&validation.scopes)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;
    let requested_claim_types: Vec<String> = id_resources
        .iter()
        .flat_map(|r| r.user_claims.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let ctx = ProfileDataContext {
        subject: subject.clone(),
        client: client.clone(),
        caller: "UserInfoEndpoint".into(),
        requested_claim_types,
        validated_scopes: validation.scopes,
    };
    let profile_claims = state
        .profile
        .get_profile_data(&ctx)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;

    let mut out = Map::new();
    out.insert(
        "sub".into(),
        Value::String(effective_subject_id(&subject, &client)),
    );
    for (k, v) in profile_claims {
        if k != "sub" {
            out.insert(k, v);
        }
    }

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((resp_headers, Json(Value::Object(out))))
}

// -----------------------------------------------------------------------------
// Token Introspection Endpoint (RFC 7662)
// -----------------------------------------------------------------------------

pub async fn introspect(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Result<impl IntoResponse, ProtocolError> {
    let api = authenticate_api_resource(&headers, &form, state.resources.as_ref()).await?;
    let token = form
        .get("token")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_request("missing token parameter"))?;

    let base_url = state.resolve_base_url(&headers);
    let issuer = state.resolve_issuer(&base_url);

    let mut body = Map::new();
    let Ok(validation) = validate_access_token(
        token,
        &issuer,
        state.signing_keys.as_ref(),
        state.grants.as_ref(),
        state.clients.as_ref(),
    )
    .await
    else {
        body.insert("active".into(), Value::Bool(false));
        return Ok(Json(Value::Object(body)));
    };

    // Scope isolation: API resource can only introspect tokens containing at least one of its scopes
    let api_scopes: HashSet<&str> = api.scopes.iter().map(String::as_str).collect();
    let visible_scopes: Vec<String> = validation
        .scopes
        .iter()
        .filter(|s| api_scopes.contains(s.as_str()))
        .cloned()
        .collect();

    if visible_scopes.is_empty() {
        body.insert("active".into(), Value::Bool(false));
        return Ok(Json(Value::Object(body)));
    }

    for (k, v) in validation.claims {
        if k != "scope" {
            body.insert(k, v);
        }
    }
    body.insert("active".into(), Value::Bool(true));
    body.insert("scope".into(), Value::String(visible_scopes.join(" ")));
    Ok(Json(Value::Object(body)))
}

// -----------------------------------------------------------------------------
// Token Revocation Endpoint (RFC 7009)
// -----------------------------------------------------------------------------

pub async fn revocation(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Result<impl IntoResponse, ProtocolError> {
    let base_url = state.resolve_base_url(&headers);
    let issuer = state.resolve_issuer(&base_url);
    let expected_audiences = vec![format!("{base_url}/connect/revocation"), issuer];

    let client =
        authenticate_client(&headers, &form, state.clients.as_ref(), &expected_audiences).await?;

    let token = form
        .get("token")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_request("missing token parameter"))?;

    let hint = form.get("token_type_hint").map(String::as_str);
    match hint {
        None => {
            if !revoke_reference_token(&state, token, &client.client_id).await? {
                let _ = revoke_refresh_token(&state, token, &client.client_id).await?;
            }
        }
        Some("access_token") => {
            let _ = revoke_reference_token(&state, token, &client.client_id).await?;
        }
        Some("refresh_token") => {
            let _ = revoke_refresh_token(&state, token, &client.client_id).await?;
        }
        Some(other) => {
            return Err(ProtocolError::unsupported_token_type(format!(
                "unsupported token_type_hint '{other}'"
            )));
        }
    }

    Ok(StatusCode::OK)
}

async fn revoke_reference_token(
    state: &ServerState,
    token: &str,
    client_id: &str,
) -> Result<bool, ProtocolError> {
    let Some(grant) = state
        .grants
        .get(token)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
    else {
        return Ok(false);
    };
    if grant.grant_type != grant_types_store::REFERENCE_TOKEN {
        return Ok(false);
    }
    if grant.client_id == client_id {
        state
            .grants
            .remove(token)
            .await
            .map_err(|e| ProtocolError::server_error(e.to_string()))?;
    }
    Ok(true)
}

async fn revoke_refresh_token(
    state: &ServerState,
    token: &str,
    client_id: &str,
) -> Result<bool, ProtocolError> {
    let Some(grant) = state
        .grants
        .get(token)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
    else {
        return Ok(false);
    };
    if grant.grant_type != grant_types_store::REFRESH_TOKEN {
        return Ok(false);
    }
    if grant.client_id == client_id {
        state
            .grants
            .remove(token)
            .await
            .map_err(|e| ProtocolError::server_error(e.to_string()))?;
        // Cascade revoke reference access tokens issued for the same subject + client
        if let Some(sub) = grant.subject_id {
            state
                .grants
                .remove_all(&GrantFilter {
                    subject_id: Some(sub),
                    client_id: Some(client_id.to_owned()),
                    grant_type: Some(grant_types_store::REFERENCE_TOKEN.into()),
                    ..Default::default()
                })
                .await
                .map_err(|e| ProtocolError::server_error(e.to_string()))?;
        }
    }
    Ok(true)
}

// -----------------------------------------------------------------------------
// Device Authorization Endpoint (RFC 8628)
// -----------------------------------------------------------------------------

#[derive(Serialize)]
struct DeviceAuthorizationResponse {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: String,
    expires_in: i64,
    interval: i64,
}

pub async fn device_authorization(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Result<impl IntoResponse, ProtocolError> {
    let base_url = state.resolve_base_url(&headers);
    let issuer = state.resolve_issuer(&base_url);
    let expected_audiences = vec![format!("{base_url}/connect/deviceauthorization"), issuer];

    let client =
        authenticate_client(&headers, &form, state.clients.as_ref(), &expected_audiences).await?;

    if !client.allowed_grant_types.contains(&GrantType::DeviceCode) {
        return Err(ProtocolError::unauthorized_client(
            "client is not authorized for device_code grant",
        ));
    }

    let raw_scope = form.get("scope").map(String::as_str);
    let (scopes, _) =
        validate_scopes(raw_scope, &client, state.resources.as_ref(), true).await?;

    let device_code = random_handle(32);
    let user_code = random_user_code();
    let now = Utc::now();
    let lifetime = client.device_code_lifetime;
    let interval = state.options.device_flow.interval_seconds;

    let data = DeviceCodeData {
        creation_time: now,
        lifetime,
        device_code: device_code.clone(),
        user_code: user_code.clone(),
        client_id: client.client_id.clone(),
        requested_scopes: scopes,
        authorized_scopes: Vec::new(),
        subject: None,
        is_authorized: false,
        is_denied: false,
        last_polled_at: None,
        interval,
        description: None,
    };

    let serialized =
        serde_json::to_string(&data).map_err(|e| ProtocolError::server_error(e.to_string()))?;
    let exp = Some(now + Duration::seconds(lifetime));

    state
        .grants
        .store(PersistedGrant {
            key: device_code_key(&device_code),
            grant_type: grant_types_store::DEVICE_CODE.into(),
            subject_id: None,
            session_id: None,
            client_id: client.client_id.clone(),
            description: None,
            creation_time: now,
            expiration: exp,
            consumed_time: None,
            data: serialized.clone(),
        })
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;

    state
        .grants
        .store(PersistedGrant {
            key: device_user_key(&user_code),
            grant_type: grant_types_store::DEVICE_CODE.into(),
            subject_id: None,
            session_id: None,
            client_id: client.client_id,
            description: None,
            creation_time: now,
            expiration: exp,
            consumed_time: None,
            data: serialized,
        })
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;

    let verification_uri = if state
        .options
        .user_interaction
        .device_verification_url
        .starts_with("http")
    {
        state.options.user_interaction.device_verification_url.clone()
    } else {
        format!(
            "{base_url}{}",
            state.options.user_interaction.device_verification_url
        )
    };
    let verification_uri_complete = append_query_param(
        &verification_uri,
        &state.options.user_interaction.device_verification_user_code_parameter,
        &user_code,
    );

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((
        resp_headers,
        Json(DeviceAuthorizationResponse {
            device_code,
            user_code,
            verification_uri,
            verification_uri_complete,
            expires_in: lifetime,
            interval,
        }),
    ))
}

// -----------------------------------------------------------------------------
// End Session & Check Session Endpoints (OIDC RP-Initiated Logout / Session Mgmt)
// -----------------------------------------------------------------------------

pub async fn end_session_get(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    process_end_session(state, headers, params).await
}

pub async fn end_session_post(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Form(params): Form<HashMap<String, String>>,
) -> Response {
    process_end_session(state, headers, params).await
}

async fn process_end_session(
    state: Arc<ServerState>,
    headers: HeaderMap,
    params: HashMap<String, String>,
) -> Response {
    let base_url = state.resolve_base_url(&headers);
    let issuer = state.resolve_issuer(&base_url);
    let now = Utc::now();

    let session_opt = extract_session_id_from_headers(&headers)
        .and_then(|sid| state.sessions.get(&sid, now));

    let mut validated_client_id: Option<String> = None;
    let mut validated_subject_id: Option<String> = session_opt.as_ref().map(|s| s.subject.subject_id.clone());
    let mut validated_post_logout_uri: Option<String> = None;

    if let Some(id_token_hint) = params.get("id_token_hint").filter(|s| !s.is_empty())
        && let Ok(res) = validate_jwt(
            id_token_hint,
            &issuer,
            false,
            state.signing_keys.as_ref(),
            state.clients.as_ref(),
        )
        .await
    {
        if !res.client_id.is_empty() {
            validated_client_id = Some(res.client_id.clone());
        }
        if validated_subject_id.is_none() {
            validated_subject_id = res.subject_id.clone();
        }
        if let Some(requested_uri) = params
            .get("post_logout_redirect_uri")
            .filter(|s| !s.is_empty())
            && !res.client_id.is_empty()
            && let Ok(Some(client)) = state.clients.find_client_by_id(&res.client_id).await
            && client
                .post_logout_redirect_uris
                .iter()
                .any(|u| u == requested_uri)
        {
            validated_post_logout_uri = Some(requested_uri.clone());
        }
    }

    let logout_id = random_handle(16);
    let client_ids: Vec<String> = session_opt
        .as_ref()
        .map(|s| s.client_ids.iter().cloned().collect())
        .unwrap_or_default();
    let msg = LogoutMessage {
        client_id: validated_client_id,
        post_logout_redirect_uri: validated_post_logout_uri.clone(),
        state: params
            .get("state")
            .filter(|_| validated_post_logout_uri.is_some())
            .cloned(),
        subject_id: validated_subject_id,
        session_id: session_opt.as_ref().map(|s| s.session_id.clone()),
        client_ids,
    };

    if let Ok(data) = serde_json::to_string(&msg) {
        let _ = state
            .grants
            .store(PersistedGrant {
                key: logout_key(&logout_id),
                grant_type: grant_types_store::LOGOUT_MESSAGE.into(),
                subject_id: msg.subject_id.clone(),
                session_id: msg.session_id.clone(),
                client_id: msg.client_id.clone().unwrap_or_default(),
                description: None,
                creation_time: now,
                expiration: Some(now + Duration::seconds(600)),
                consumed_time: None,
                data,
            })
            .await;
    }

    if state.options.auto_sign_out_on_end_session {
        let mut resp_headers = HeaderMap::new();
        if let Some(sess) = &session_opt {
            let interaction = InteractionService {
                state: Arc::clone(&state),
            };
            let cookies = interaction.sign_out(&sess.session_id);
            cookies.apply(&mut resp_headers);
            let _ = revoke_tokens_for_session(
                Some(&sess.subject.subject_id),
                Some(&sess.session_id),
                state.grants.as_ref(),
            )
            .await;
        }
        let callback_url = format!("{base_url}/connect/endsession/callback?endSessionId={logout_id}");
        if let Ok(val) = HeaderValue::from_str(&callback_url) {
            resp_headers.insert(header::LOCATION, val);
        }
        return (StatusCode::FOUND, resp_headers).into_response();
    }

    let logout_url = append_query_param(
        &state.options.user_interaction.logout_url,
        &state.options.user_interaction.logout_id_parameter,
        &logout_id,
    );
    Redirect::to(&logout_url).into_response()
}

pub async fn end_session_callback(
    State(state): State<Arc<ServerState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let Some(end_session_id) = params.get("endSessionId").filter(|s| !s.is_empty()) else {
        return Html("<html><body>Signed out.</body></html>".to_owned()).into_response();
    };

    let msg: Option<LogoutMessage> = state
        .grants
        .consume(&logout_key(end_session_id))
        .await
        .ok()
        .flatten()
        .and_then(|g| serde_json::from_str(&g.data).ok());

    let Some(msg) = msg else {
        return Html("<html><body>Signed out.</body></html>".to_owned()).into_response();
    };

    let mut iframe_urls = Vec::new();
    for cid in &msg.client_ids {
        if let Ok(Some(client)) = state.clients.find_client_by_id(cid).await
            && let Some(uri) = client.front_channel_logout_uri
        {
            let mut full = uri;
            if client.front_channel_logout_session_required
                && let Some(sid) = &msg.session_id
            {
                full = append_query_param(&full, "sid", sid);
            }
            iframe_urls.push(full);
        }
    }

    let mut iframes_html = String::new();
    for url in &iframe_urls {
        iframes_html.push_str(&format!(
            "<iframe src='{}' style='display:none'></iframe>",
            html_escape(url)
        ));
    }

    let redirect_meta = match (&msg.post_logout_redirect_uri, &msg.state) {
        (Some(uri), Some(st)) => {
            let target = append_query_param(uri, "state", st);
            format!(
                "<meta http-equiv='refresh' content='0;url={}' />",
                html_escape(&target)
            )
        }
        (Some(uri), None) => {
            format!(
                "<meta http-equiv='refresh' content='0;url={}' />",
                html_escape(uri)
            )
        }
        _ => String::new(),
    };

    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store, no-cache"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    let html = format!(
        "<!DOCTYPE html><html><head>{redirect_meta}</head><body>{iframes_html}<p>Signed out.</p></body></html>"
    );
    (headers, Html(html)).into_response()
}

pub async fn check_session() -> impl IntoResponse {
    let html = r#"<!DOCTYPE html>
<html>
<head><meta charset="utf-8" /><title>Check Session</title></head>
<body>
<script>
function getCookie(name) {
  var value = "; " + document.cookie;
  var parts = value.split("; " + name + "=");
  if (parts.length === 2) return parts.pop().split(";").shift();
  return "";
}
async function sha256Hex(str) {
  var buf = new TextEncoder().encode(str);
  var hash = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, "0")).join("");
}
window.addEventListener("message", async function(e) {
  if (typeof e.data !== "string") return;
  var parts = e.data.split(" ");
  if (parts.length !== 2) { e.source.postMessage("error", e.origin); return; }
  var clientId = parts[0];
  var sessionState = parts[1];
  var stateParts = sessionState.split(".");
  if (stateParts.length !== 2) { e.source.postMessage("error", e.origin); return; }
  var salt = stateParts[1];
  var sid = getCookie("idsrv.session.state");
  if (!sid) { e.source.postMessage("changed", e.origin); return; }
  var calculated = (await sha256Hex(clientId + " " + e.origin + " " + sid + " " + salt)) + "." + salt;
  e.source.postMessage(calculated === sessionState ? "unchanged" : "changed", e.origin);
}, false);
</script>
</body>
</html>"#;
    Html(html)
}
