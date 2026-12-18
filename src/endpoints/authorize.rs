use crate::{
    crypto::{compute_session_state, random_handle, random_hex},
    error::ProtocolError,
    interaction::{consent_key, error_key, extract_session_id_from_headers, pending_key},
    models::{
        AuthorizationCodeData, Client, ErrorMessage, GrantType, PendingAuthorizeRequest,
        PersistedGrant, ResponseMode, UserConsentData, grant_types_store,
    },
    server::ServerState,
    tokens::{AccessTokenRequest, IdentityTokenRequest, create_access_token, create_identity_token},
    validation::{ScopeRequirement, parse_response_type, validate_scopes},
};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use chrono::{Duration, Utc};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};
use url::Url;

pub async fn authorize_get(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    process_authorize(state, headers, params).await
}

pub async fn authorize_post(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    axum::Form(params): axum::Form<HashMap<String, String>>,
) -> Response {
    process_authorize(state, headers, params).await
}

pub async fn authorize_callback(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let base_url = state.resolve_base_url(&headers);
    let issuer = state.resolve_issuer(&base_url);

    let Some(req_id) = params.get("requestId").filter(|s| !s.is_empty()) else {
        return redirect_to_error_page(
            &state,
            &base_url,
            ErrorMessage {
                error: "invalid_request".into(),
                error_description: Some("missing requestId on authorize callback".into()),
                client_id: None,
                redirect_uri: None,
                response_mode: None,
                ui_locales: None,
                display_mode: None,
            },
        )
        .await;
    };

    let key = pending_key(req_id);
    let grant = match state.grants.get(&key).await {
        Ok(Some(g)) => g,
        _ => {
            return redirect_to_error_page(
                &state,
                &base_url,
                ErrorMessage {
                    error: "invalid_request".into(),
                    error_description: Some("authorization request not found or expired".into()),
                    client_id: None,
                    redirect_uri: None,
                    response_mode: None,
                    ui_locales: None,
                    display_mode: None,
                },
            )
            .await;
        }
    };

    if grant.expiration.is_some_and(|e| e <= Utc::now()) {
        let _ = state.grants.remove(&key).await;
        return redirect_to_error_page(
            &state,
            &base_url,
            ErrorMessage {
                error: "invalid_request".into(),
                error_description: Some("authorization request expired".into()),
                client_id: None,
                redirect_uri: None,
                response_mode: None,
                ui_locales: None,
                display_mode: None,
            },
        )
        .await;
    }

    let pending: PendingAuthorizeRequest = match serde_json::from_str(&grant.data) {
        Ok(p) => p,
        Err(_) => {
            return ProtocolError::server_error("corrupt pending authorization request").into_response();
        }
    };

    let Some(client) = state
        .clients
        .find_client_by_id(&pending.client_id)
        .await
        .ok()
        .flatten()
        .filter(|c| c.enabled)
    else {
        return redirect_to_error_page(
            &state,
            &base_url,
            ErrorMessage {
                error: "unauthorized_client".into(),
                error_description: Some("unknown or disabled client".into()),
                client_id: Some(pending.client_id),
                redirect_uri: None,
                response_mode: None,
                ui_locales: pending.ui_locales,
                display_mode: pending.display,
            },
        )
        .await;
    };

    let Some(parsed_rt) = parse_response_type(&pending.response_type) else {
        return ProtocolError::unsupported_response_type("invalid response_type").into_response();
    };

    complete_authorize_flow(state, headers, base_url, issuer, client, pending, parsed_rt).await
}

async fn process_authorize(
    state: Arc<ServerState>,
    headers: HeaderMap,
    params: HashMap<String, String>,
) -> Response {
    let base_url = state.resolve_base_url(&headers);
    let issuer = state.resolve_issuer(&base_url);

    let client_id = params.get("client_id").map(String::as_str).unwrap_or("");
    let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
    let state_param = params.get("state").cloned();
    let ui_locales = params.get("ui_locales").cloned();
    let display = params.get("display").cloned();

    if client_id.is_empty() {
        return redirect_to_error_page(
            &state,
            &base_url,
            ErrorMessage {
                error: "invalid_request".into(),
                error_description: Some("client_id is missing".into()),
                client_id: None,
                redirect_uri: None,
                response_mode: None,
                ui_locales,
                display_mode: display,
            },
        )
        .await;
    }

    let client = match state.clients.find_client_by_id(client_id).await {
        Ok(Some(c)) if c.enabled => c,
        Ok(_) => {
            return redirect_to_error_page(
                &state,
                &base_url,
                ErrorMessage {
                    error: "unauthorized_client".into(),
                    error_description: Some("unknown or disabled client".into()),
                    client_id: Some(client_id.to_owned()),
                    redirect_uri: None,
                    response_mode: None,
                    ui_locales,
                    display_mode: display,
                },
            )
            .await;
        }
        Err(e) => return ProtocolError::server_error(e.to_string()).into_response(),
    };

    // Open-redirector defense: validate redirect_uri BEFORE redirecting any error to it
    if redirect_uri.is_empty() || !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return redirect_to_error_page(
            &state,
            &base_url,
            ErrorMessage {
                error: "invalid_request".into(),
                error_description: Some("invalid redirect_uri".into()),
                client_id: Some(client.client_id),
                redirect_uri: None,
                response_mode: None,
                ui_locales,
                display_mode: display,
            },
        )
        .await;
    }

    let raw_rt = params.get("response_type").map(String::as_str).unwrap_or("");
    let Some(parsed_rt) = parse_response_type(raw_rt) else {
        return redirect_to_error_page(
            &state,
            &base_url,
            ErrorMessage {
                error: "unsupported_response_type".into(),
                error_description: Some("unsupported response_type".into()),
                client_id: Some(client.client_id),
                redirect_uri: Some(redirect_uri.to_owned()),
                response_mode: Some(ResponseMode::Query),
                ui_locales,
                display_mode: display,
            },
        )
        .await;
    };

    let response_mode = match params.get("response_mode").map(String::as_str) {
        Some(rm) => match ResponseMode::parse(rm) {
            Some(mode) if is_response_mode_allowed(&parsed_rt.grant_type, mode) => mode,
            _ => {
                return redirect_to_error_page(
                    &state,
                    &base_url,
                    ErrorMessage {
                        error: "invalid_request".into(),
                        error_description: Some("invalid response_mode for grant_type".into()),
                        client_id: Some(client.client_id),
                        redirect_uri: Some(redirect_uri.to_owned()),
                        response_mode: Some(default_response_mode(&parsed_rt.grant_type)),
                        ui_locales,
                        display_mode: display,
                    },
                )
                .await;
            }
        },
        None => default_response_mode(&parsed_rt.grant_type),
    };

    if !client.allowed_grant_types.contains(&parsed_rt.grant_type) {
        return authorize_error_response(
            &state,
            &base_url,
            &client.client_id,
            redirect_uri,
            response_mode,
            state_param.as_deref(),
            "unauthorized_client",
            Some("client is not authorized for this response_type"),
            false,
        )
        .await;
    }

    if parsed_rt.has_token && !client.allow_access_tokens_via_browser {
        return authorize_error_response(
            &state,
            &base_url,
            &client.client_id,
            redirect_uri,
            response_mode,
            state_param.as_deref(),
            "unauthorized_client",
            Some("client is not allowed to receive access tokens via browser"),
            false,
        )
        .await;
    }

    // Scope validation
    let raw_scope = params.get("scope").map(String::as_str);
    let (scopes, resources) = match validate_scopes(raw_scope, &client, state.resources.as_ref(), false).await {
        Ok(res) => res,
        Err(err) => {
            return authorize_error_response(
                &state,
                &base_url,
                &client.client_id,
                redirect_uri,
                response_mode,
                state_param.as_deref(),
                &err.error,
                err.description.as_deref(),
                false,
            )
            .await;
        }
    };

    let has_openid = scopes.iter().any(|s| s == "openid");
    let has_api = !resources.api_scopes.is_empty();

    match parsed_rt.scope_requirement {
        ScopeRequirement::None => {}
        ScopeRequirement::ResourceOnly => {
            if has_openid || !has_api {
                return authorize_error_response(
                    &state,
                    &base_url,
                    &client.client_id,
                    redirect_uri,
                    response_mode,
                    state_param.as_deref(),
                    "invalid_scope",
                    Some("response_type=token requires API scopes without openid"),
                    false,
                )
                .await;
            }
        }
        ScopeRequirement::IdentityOnly => {
            if !has_openid || has_api {
                return authorize_error_response(
                    &state,
                    &base_url,
                    &client.client_id,
                    redirect_uri,
                    response_mode,
                    state_param.as_deref(),
                    "invalid_scope",
                    Some("response_type=id_token requires openid without API scopes"),
                    false,
                )
                .await;
            }
        }
        ScopeRequirement::Identity => {
            if !has_openid {
                return authorize_error_response(
                    &state,
                    &base_url,
                    &client.client_id,
                    redirect_uri,
                    response_mode,
                    state_param.as_deref(),
                    "invalid_scope",
                    Some("openid scope is required"),
                    false,
                )
                .await;
            }
        }
    }

    if scopes.iter().any(|s| s == "offline_access") && !parsed_rt.has_code {
        return authorize_error_response(
            &state,
            &base_url,
            &client.client_id,
            redirect_uri,
            response_mode,
            state_param.as_deref(),
            "invalid_scope",
            Some("offline_access is only valid when requesting an authorization code"),
            false,
        )
        .await;
    }

    let nonce = params.get("nonce").filter(|s| !s.is_empty()).cloned();
    if parsed_rt.has_id_token && nonce.is_none() {
        return authorize_error_response(
            &state,
            &base_url,
            &client.client_id,
            redirect_uri,
            response_mode,
            state_param.as_deref(),
            "invalid_request",
            Some("nonce is required when requesting an id_token"),
            false,
        )
        .await;
    }

    // PKCE validation
    let code_challenge = params
        .get("code_challenge")
        .filter(|s| !s.is_empty())
        .cloned();
    let code_challenge_method = params
        .get("code_challenge_method")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| code_challenge.as_ref().map(|_| "plain".to_owned()));

    if parsed_rt.has_code {
        if client.require_pkce && code_challenge.is_none() {
            return authorize_error_response(
                &state,
                &base_url,
                &client.client_id,
                redirect_uri,
                response_mode,
                state_param.as_deref(),
                "invalid_request",
                Some("code_challenge is required"),
                false,
            )
            .await;
        }
        if let Some(ch) = &code_challenge {
            if !(43..=128).contains(&ch.len()) {
                return authorize_error_response(
                    &state,
                    &base_url,
                    &client.client_id,
                    redirect_uri,
                    response_mode,
                    state_param.as_deref(),
                    "invalid_request",
                    Some("invalid code_challenge length"),
                    false,
                )
                .await;
            }
            let method = code_challenge_method.as_deref().unwrap_or("plain");
            match method {
                "S256" => {}
                "plain" if client.allow_plain_text_pkce => {}
                "plain" => {
                    return authorize_error_response(
                        &state,
                        &base_url,
                        &client.client_id,
                        redirect_uri,
                        response_mode,
                        state_param.as_deref(),
                        "invalid_request",
                        Some("plain code_challenge_method is not allowed"),
                        false,
                    )
                    .await;
                }
                _ => {
                    return authorize_error_response(
                        &state,
                        &base_url,
                        &client.client_id,
                        redirect_uri,
                        response_mode,
                        state_param.as_deref(),
                        "invalid_request",
                        Some("unsupported code_challenge_method"),
                        false,
                    )
                    .await;
                }
            }
        }
    }

    let prompt: Vec<String> = params
        .get("prompt")
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    if prompt.iter().any(|p| p == "none") && prompt.len() > 1 {
        return authorize_error_response(
            &state,
            &base_url,
            &client.client_id,
            redirect_uri,
            response_mode,
            state_param.as_deref(),
            "invalid_request",
            Some("prompt=none cannot be combined with other prompt values"),
            false,
        )
        .await;
    }

    let max_age = match params.get("max_age").filter(|s| !s.is_empty()) {
        Some(raw) => match raw.parse::<i64>() {
            Ok(v) if v >= 0 => Some(v),
            _ => {
                return authorize_error_response(
                    &state,
                    &base_url,
                    &client.client_id,
                    redirect_uri,
                    response_mode,
                    state_param.as_deref(),
                    "invalid_request",
                    Some("invalid max_age"),
                    false,
                )
                .await;
            }
        },
        None => None,
    };

    let req_id = random_handle(16);
    let pending = PendingAuthorizeRequest {
        id: req_id,
        client_id: client.client_id.clone(),
        redirect_uri: redirect_uri.to_owned(),
        response_type: parsed_rt.normalized.clone(),
        response_mode,
        scopes,
        state: state_param,
        nonce,
        code_challenge,
        code_challenge_method,
        prompt,
        max_age,
        ui_locales,
        display,
        acr_values: params
            .get("acr_values")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default(),
        login_hint: params.get("login_hint").cloned(),
        consent_granted: None,
        consent_denied: false,
        created_at: Utc::now(),
    };

    complete_authorize_flow(state, headers, base_url, issuer, client, pending, parsed_rt).await
}

async fn complete_authorize_flow(
    state: Arc<ServerState>,
    headers: HeaderMap,
    base_url: String,
    issuer: String,
    client: Client,
    mut pending: PendingAuthorizeRequest,
    parsed_rt: crate::validation::ParsedResponseType,
) -> Response {
    let now = Utc::now();
    let session_opt = extract_session_id_from_headers(&headers)
        .and_then(|sid| state.sessions.get(&sid, now));

    let prompt_none = pending.prompt.iter().any(|p| p == "none");
    let prompt_login = pending
        .prompt
        .iter()
        .any(|p| p == "login" || p == "select_account");
    let prompt_consent = pending.prompt.iter().any(|p| p == "consent");

    // Check login requirement
    let mut need_login = session_opt.is_none() || prompt_login;
    if let Some(sess) = &session_opt {
        if let Some(max_age) = pending.max_age
            && (now - sess.subject.auth_time).num_seconds() > max_age
        {
            need_login = true;
        }
        if let Some(sso_lifetime) = client.user_sso_lifetime
            && (now - sess.subject.auth_time).num_seconds() > sso_lifetime
        {
            need_login = true;
        }
        if let Ok(active) = state.profile.is_active(&sess.subject, &client).await
            && !active
        {
            need_login = true;
        }
    }

    if need_login {
        if prompt_none {
            return authorize_error_response(
                &state,
                &base_url,
                &client.client_id,
                &pending.redirect_uri,
                pending.response_mode,
                pending.state.as_deref(),
                "login_required",
                Some("user authentication is required"),
                true,
            )
            .await;
        }
        // Clear prompt=login on saved request so callback won't loop once user logs in
        pending.prompt.retain(|p| p != "login" && p != "select_account");
        // If max_age was 0 and forced re-login, keep max_age so new login satisfies it
        if let Err(e) = persist_pending_request(&state, &pending).await {
            return e.into_response();
        }
        let callback_url = format!("{base_url}/connect/authorize/callback?requestId={}", pending.id);
        let login_url = append_query_param(
            &state.options.user_interaction.login_url,
            &state.options.user_interaction.login_return_url_parameter,
            &callback_url,
        );
        return Redirect::to(&login_url).into_response();
    }

    let session = session_opt.expect("session verified above");

    if pending.consent_denied {
        let _ = state.grants.remove(&pending_key(&pending.id)).await;
        return authorize_error_response(
            &state,
            &base_url,
            &client.client_id,
            &pending.redirect_uri,
            pending.response_mode,
            pending.state.as_deref(),
            "access_denied",
            Some("user denied consent"),
            true,
        )
        .await;
    }

    // Check consent requirement
    let effective_scopes: Vec<String> = if let Some(granted) = &pending.consent_granted {
        granted.clone()
    } else {
        let mut remembered_ok = false;
        if client.allow_remember_consent && !prompt_consent {
            let c_key = consent_key(&session.subject.subject_id, &client.client_id);
            if let Ok(Some(grant)) = state.grants.get(&c_key).await
                && grant.expiration.is_none_or(|e| e > now)
                && let Ok(consent_data) = serde_json::from_str::<UserConsentData>(&grant.data)
            {
                let set: HashSet<&str> = consent_data.scopes.iter().map(String::as_str).collect();
                if pending.scopes.iter().all(|s| set.contains(s.as_str())) {
                    remembered_ok = true;
                }
            }
        }

        if (client.require_consent || prompt_consent) && !remembered_ok {
            if prompt_none {
                return authorize_error_response(
                    &state,
                    &base_url,
                    &client.client_id,
                    &pending.redirect_uri,
                    pending.response_mode,
                    pending.state.as_deref(),
                    "consent_required",
                    Some("user consent is required"),
                    true,
                )
                .await;
            }
            pending.prompt.retain(|p| p != "consent");
            if let Err(e) = persist_pending_request(&state, &pending).await {
                return e.into_response();
            }
            let callback_url =
                format!("{base_url}/connect/authorize/callback?requestId={}", pending.id);
            let consent_url = append_query_param(
                &state.options.user_interaction.consent_url,
                &state.options.user_interaction.consent_return_url_parameter,
                &callback_url,
            );
            return Redirect::to(&consent_url).into_response();
        }
        pending.scopes.clone()
    };

    let _ = state.grants.remove(&pending_key(&pending.id)).await;

    // Validate consented scopes
    let scope_str = effective_scopes.join(" ");
    let (validated_scopes, resources) =
        match validate_scopes(Some(&scope_str), &client, state.resources.as_ref(), false).await {
            Ok(v) => v,
            Err(err) => {
                return authorize_error_response(
                    &state,
                    &base_url,
                    &client.client_id,
                    &pending.redirect_uri,
                    pending.response_mode,
                    pending.state.as_deref(),
                    &err.error,
                    err.description.as_deref(),
                    true,
                )
                .await;
            }
        };

    // Record client on user session for logout tracking
    state.sessions.add_client(&session.session_id, &client.client_id);

    let mut response_params: Vec<(String, String)> = Vec::new();
    let mut issued_code = None;
    let mut issued_access_token = None;

    if parsed_rt.has_code {
        let code = random_handle(32);
        let code_data = AuthorizationCodeData {
            creation_time: now,
            lifetime: client.authorization_code_lifetime,
            client_id: client.client_id.clone(),
            subject: session.subject.clone(),
            session_id: Some(session.session_id.clone()),
            requested_scopes: validated_scopes.clone(),
            redirect_uri: pending.redirect_uri.clone(),
            nonce: pending.nonce.clone(),
            code_challenge: pending.code_challenge.clone(),
            code_challenge_method: pending.code_challenge_method.clone(),
            is_openid: validated_scopes.iter().any(|s| s == "openid"),
            description: None,
        };
        let serialized = match serde_json::to_string(&code_data) {
            Ok(s) => s,
            Err(e) => return ProtocolError::server_error(e.to_string()).into_response(),
        };
        if let Err(e) = state
            .grants
            .store(PersistedGrant {
                key: code.clone(),
                grant_type: grant_types_store::AUTHORIZATION_CODE.into(),
                subject_id: Some(session.subject.subject_id.clone()),
                session_id: Some(session.session_id.clone()),
                client_id: client.client_id.clone(),
                description: None,
                creation_time: now,
                expiration: Some(now + Duration::seconds(client.authorization_code_lifetime)),
                consumed_time: None,
                data: serialized,
            })
            .await
        {
            return e.into_response();
        }
        issued_code = Some(code.clone());
        response_params.push(("code".into(), code));
    }

    if parsed_rt.has_token {
        let empty = BTreeMap::new();
        match create_access_token(
            AccessTokenRequest {
                issuer: &issuer,
                client: &client,
                subject: Some(&session.subject),
                session_id: Some(&session.session_id),
                resources: &resources,
                scopes: &validated_scopes,
                include_static_audience: state.options.emit_static_audience_claim,
                access_token_jwt_type: &state.options.access_token_jwt_type,
                extra_claims: &empty,
                caller: "AuthorizeEndpoint",
            },
            state.signing_keys.as_ref(),
            state.grants.as_ref(),
            state.profile.as_ref(),
        )
        .await
        {
            Ok((at, _)) => {
                issued_access_token = Some(at.clone());
                response_params.push(("access_token".into(), at));
                response_params.push(("token_type".into(), "Bearer".into()));
                response_params.push(("expires_in".into(), client.access_token_lifetime.to_string()));
            }
            Err(e) => return e.into_response(),
        }
    }

    if parsed_rt.has_id_token {
        match create_identity_token(
            IdentityTokenRequest {
                issuer: &issuer,
                client: &client,
                subject: &session.subject,
                session_id: Some(&session.session_id),
                resources: &resources,
                scopes: &validated_scopes,
                nonce: pending.nonce.as_deref(),
                access_token: issued_access_token.as_deref(),
                authorization_code: issued_code.as_deref(),
                include_all_claims: issued_access_token.is_none() && issued_code.is_none(),
            },
            state.signing_keys.as_ref(),
            state.profile.as_ref(),
        )
        .await
        {
            Ok(id_token) => {
                response_params.push(("id_token".into(), id_token));
            }
            Err(e) => return e.into_response(),
        }
    }

    if !validated_scopes.is_empty() {
        response_params.push(("scope".into(), validated_scopes.join(" ")));
    }
    if let Some(st) = &pending.state {
        response_params.push(("state".into(), st.clone()));
    }
    if let Ok(parsed_redirect) = Url::parse(&pending.redirect_uri) {
        let origin = parsed_redirect.origin().unicode_serialization();
        let salt = random_hex(8);
        let session_state = compute_session_state(&client.client_id, &origin, &session.session_id, &salt);
        response_params.push(("session_state".into(), session_state));
    }

    render_authorize_response(&pending.redirect_uri, pending.response_mode, &response_params, false)
}

async fn persist_pending_request(
    state: &ServerState,
    pending: &PendingAuthorizeRequest,
) -> Result<(), crate::error::Error> {
    let now = Utc::now();
    let data = serde_json::to_string(pending)
        .map_err(|e| crate::error::Error::Store(e.to_string()))?;
    state
        .grants
        .store(PersistedGrant {
            key: pending_key(&pending.id),
            grant_type: grant_types_store::PENDING_AUTHORIZE.into(),
            subject_id: None,
            session_id: None,
            client_id: pending.client_id.clone(),
            description: None,
            creation_time: now,
            expiration: Some(now + Duration::seconds(900)),
            consumed_time: None,
            data,
        })
        .await
}

#[allow(clippy::too_many_arguments)]
async fn authorize_error_response(
    state: &ServerState,
    base_url: &str,
    client_id: &str,
    redirect_uri: &str,
    response_mode: ResponseMode,
    state_param: Option<&str>,
    error: &str,
    description: Option<&str>,
    is_safe_to_redirect: bool,
) -> Response {
    let safe_error = is_safe_to_redirect
        || matches!(
            error,
            "access_denied"
                | "account_selection_required"
                | "login_required"
                | "consent_required"
                | "interaction_required"
        );

    if safe_error {
        let mut params = vec![("error".to_owned(), error.to_owned())];
        if let Some(desc) = description {
            params.push(("error_description".into(), desc.to_owned()));
        }
        if let Some(st) = state_param {
            params.push(("state".into(), st.to_owned()));
        }
        return render_authorize_response(redirect_uri, response_mode, &params, true);
    }

    redirect_to_error_page(
        state,
        base_url,
        ErrorMessage {
            error: error.to_owned(),
            error_description: description.map(str::to_owned),
            client_id: Some(client_id.to_owned()),
            redirect_uri: Some(redirect_uri.to_owned()),
            response_mode: Some(response_mode),
            ui_locales: None,
            display_mode: None,
        },
    )
    .await
}

async fn redirect_to_error_page(
    state: &ServerState,
    _base_url: &str,
    msg: ErrorMessage,
) -> Response {
    let id = random_hex(16);
    let now = Utc::now();
    if let Ok(data) = serde_json::to_string(&msg) {
        let _ = state
            .grants
            .store(PersistedGrant {
                key: error_key(&id),
                grant_type: grant_types_store::ERROR_MESSAGE.into(),
                subject_id: None,
                session_id: None,
                client_id: msg.client_id.unwrap_or_default(),
                description: None,
                creation_time: now,
                expiration: Some(now + Duration::seconds(300)),
                consumed_time: None,
                data,
            })
            .await;
    }

    let url = append_query_param(
        &state.options.user_interaction.error_url,
        &state.options.user_interaction.error_id_parameter,
        &id,
    );
    Redirect::to(&url).into_response()
}

pub(crate) fn render_authorize_response(
    redirect_uri: &str,
    mode: ResponseMode,
    params: &[(String, String)],
    is_error: bool,
) -> Response {
    let encoded: String = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .finish();

    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store, no-cache"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));

    match mode {
        ResponseMode::Query => {
            let sep = if redirect_uri.contains('?') { '&' } else { '?' };
            let mut target = if encoded.is_empty() {
                redirect_uri.to_owned()
            } else {
                format!("{redirect_uri}{sep}{encoded}")
            };
            if is_error && !target.contains('#') {
                target.push_str("#_=_");
            }
            if let Ok(val) = HeaderValue::from_str(&target) {
                headers.insert(header::LOCATION, val);
            }
            (StatusCode::FOUND, headers).into_response()
        }
        ResponseMode::Fragment => {
            let base = redirect_uri.split('#').next().unwrap_or(redirect_uri);
            let target = if encoded.is_empty() {
                base.to_owned()
            } else {
                format!("{base}#{encoded}")
            };
            if let Ok(val) = HeaderValue::from_str(&target) {
                headers.insert(header::LOCATION, val);
            }
            (StatusCode::FOUND, headers).into_response()
        }
        ResponseMode::FormPost => {
            let escaped_uri = html_escape(redirect_uri);
            let mut inputs = String::new();
            for (k, v) in params {
                inputs.push_str(&format!(
                    "<input type='hidden' name='{}' value='{}' />",
                    html_escape(k),
                    html_escape(v)
                ));
            }
            let html = format!(
                "<html><head><meta http-equiv='X-UA-Compatible' content='IE=edge' /><base target='_self'/></head>\
                 <body><form method='post' action='{escaped_uri}'>{inputs}<noscript><button>Click to continue</button></noscript></form>\
                 <script>window.addEventListener('load', function(){{document.forms[0].submit();}});</script></body></html>"
            );
            headers.insert(
                axum::http::header::HeaderName::from_static("referrer-policy"),
                HeaderValue::from_static("no-referrer"),
            );
            headers.insert(
                axum::http::header::HeaderName::from_static("content-security-policy"),
                HeaderValue::from_static(
                    "default-src 'none'; script-src 'sha256-orD0/VhH8hLqrLxKHD/HUEMdwqX6/0ve7c5hspX5VJ8='",
                ),
            );
            (headers, Html(html)).into_response()
        }
    }
}

fn default_response_mode(grant_type: &GrantType) -> ResponseMode {
    match grant_type {
        GrantType::AuthorizationCode => ResponseMode::Query,
        GrantType::Implicit | GrantType::Hybrid => ResponseMode::Fragment,
        _ => ResponseMode::Query,
    }
}

fn is_response_mode_allowed(grant_type: &GrantType, mode: ResponseMode) -> bool {
    match grant_type {
        GrantType::AuthorizationCode => true,
        GrantType::Implicit | GrantType::Hybrid => {
            matches!(mode, ResponseMode::Fragment | ResponseMode::FormPost)
        }
        _ => false,
    }
}

pub(crate) fn append_query_param(base: &str, key: &str, value: &str) -> String {
    let encoded_pair: String = form_urlencoded::Serializer::new(String::new())
        .append_pair(key, value)
        .finish();
    let sep = if base.contains('?') { '&' } else { '?' };
    format!("{base}{sep}{encoded_pair}")
}

pub(crate) fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}
