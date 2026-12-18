use crate::{
    crypto::{compute_session_state, random_handle, random_hex},
    error::ProtocolError,
    http::{HttpHeaders, HttpRequest, HttpResponse},
    interaction::{consent_key, error_key, extract_session_id_from_headers, par_key, pending_key},
    models::{
        AuthorizationCodeData, Client, ErrorMessage, GrantType, PendingAuthorizeRequest,
        PersistedGrant, PushedAuthorizationData, ResponseMode, UserConsentData, grant_types_store,
    },
    server::ServerState,
    tokens::{
        AccessTokenRequest, IdentityTokenRequest, create_access_token, create_identity_token,
        create_jarm_token,
    },
    util::{
        append_query_param, encode_form_urlencoded, extract_origin, html_escape, now_unix,
    },
    validation::{
        ScopeRequirement, authenticate_client, parse_response_type, validate_dpop_proof,
        validate_jar_request_object, validate_resource_indicators, validate_scopes,
    },
};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Serialize)]
struct ParResponse {
    request_uri: String,
    expires_in: i64,
}

/// RFC 9126 Pushed Authorization Request endpoint (`POST /connect/par`).
pub async fn pushed_authorization(
    state: &ServerState,
    req: &HttpRequest,
) -> Result<HttpResponse, ProtocolError> {
    let base_url = state.resolve_base_url(&req.headers);
    let issuer = state.resolve_issuer(&base_url);
    let par_url = format!("{base_url}/connect/par");
    let expected_audiences = vec![par_url.clone(), issuer.clone()];

    let pairs = req.form_params_multi();
    let mut form = HashMap::new();
    let mut requested_resources = Vec::new();
    for (k, v) in &pairs {
        if k == "resource" && !v.is_empty() {
            requested_resources.push(v.clone());
        }
        form.insert(k.clone(), v.clone());
    }

    let client = authenticate_client(
        &req.headers,
        &form,
        state.clients.as_ref(),
        &expected_audiences,
        &state.dpop_cache,
    )
    .await?;

    if form.contains_key("request_uri") {
        return Err(ProtocolError::invalid_request(
            "request_uri parameter is not allowed at the PAR endpoint",
        ));
    }

    let dpop_info = validate_dpop_proof(
        &req.headers,
        "POST",
        &par_url,
        None,
        false,
        false,
        &state.dpop_cache,
        state.options.dpop_clock_skew_seconds,
    )?;
    if let (Some(info), Some(dpop_jkt_param)) = (&dpop_info, form.get("dpop_jkt"))
        && info.jkt != *dpop_jkt_param
    {
        return Err(ProtocolError::invalid_dpop_proof(
            "dpop_jkt parameter does not match DPoP proof header",
        ));
    }
    let dpop_jkt = dpop_info
        .map(|i| i.jkt)
        .or_else(|| form.get("dpop_jkt").filter(|s| !s.is_empty()).cloned());

    let authorize_url = format!("{base_url}/connect/authorize");
    let (merged_params, merged_resources) = resolve_jar_and_params(
        state,
        &client,
        &issuer,
        &authorize_url,
        form,
        requested_resources,
    )?;

    let validated = validate_authorize_params(state, &client, &merged_params, &merged_resources).await?;

    let now = now_unix();
    let lifetime = state.options.par_request_lifetime_seconds;
    let request_uri = format!("urn:ietf:params:oauth:request_uri:{}", random_handle(24));
    let par_data = PushedAuthorizationData {
        client_id: client.client_id.clone(),
        params: merged_params,
        resources: validated.resources,
        dpop_jkt,
        created_at: now,
        expires_at: now + lifetime,
    };

    let serialized =
        serde_json::to_string(&par_data).map_err(|e| ProtocolError::server_error(e.to_string()))?;
    state
        .grants
        .store(PersistedGrant {
            key: par_key(&request_uri),
            grant_type: grant_types_store::PAR_REQUEST.into(),
            subject_id: None,
            session_id: None,
            client_id: client.client_id,
            description: None,
            creation_time: now,
            expiration: Some(now + lifetime),
            consumed_time: None,
            data: serialized,
        })
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;

    let mut resp_headers = HttpHeaders::new();
    resp_headers.insert("Cache-Control", "no-store");
    resp_headers.insert("Pragma", "no-cache");
    Ok(HttpResponse::json(
        201,
        resp_headers,
        &ParResponse {
            request_uri,
            expires_in: lifetime,
        },
    ))
}

pub async fn authorize_get(state: &ServerState, req: &HttpRequest) -> HttpResponse {
    process_authorize(state, &req.headers, req.query_params_multi()).await
}

pub async fn authorize_post(state: &ServerState, req: &HttpRequest) -> HttpResponse {
    process_authorize(state, &req.headers, req.form_params_multi()).await
}

pub async fn authorize_callback(state: &ServerState, req: &HttpRequest) -> HttpResponse {
    let base_url = state.resolve_base_url(&req.headers);
    let issuer = state.resolve_issuer(&base_url);
    let params = req.query_params();

    let Some(req_id) = params.get("requestId").filter(|s| !s.is_empty()) else {
        return redirect_to_error_page(
            state,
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
                state,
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

    if grant.expiration.is_some_and(|e| e <= now_unix()) {
        let _ = state.grants.remove(&key).await;
        return redirect_to_error_page(
            state,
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
            return ProtocolError::server_error("corrupt pending authorization request")
                .into_http_response();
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
            state,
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
        return ProtocolError::unsupported_response_type("invalid response_type")
            .into_http_response();
    };

    complete_authorize_flow(
        state,
        &req.headers,
        base_url,
        issuer,
        client,
        pending,
        parsed_rt,
        true,
    )
    .await
}

struct ValidatedAuthorize {
    redirect_uri: String,
    parsed_rt: crate::validation::ParsedResponseType,
    response_mode: ResponseMode,
    scopes: Vec<String>,
    resources: Vec<String>,
    state_param: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    prompt: Vec<String>,
    max_age: Option<i64>,
    ui_locales: Option<String>,
    display: Option<String>,
    acr_values: Vec<String>,
    login_hint: Option<String>,
    dpop_jkt: Option<String>,
}

fn resolve_jar_and_params(
    state: &ServerState,
    client: &Client,
    issuer: &str,
    authorize_url: &str,
    params: HashMap<String, String>,
    requested_resources: Vec<String>,
) -> Result<(HashMap<String, String>, Vec<String>), ProtocolError> {
    if let Some(request_jwt) = params.get("request").filter(|s| !s.is_empty()) {
        // RFC 9101 §6.3: When a request object is used, outer query/form parameters are ignored.
        return validate_jar_request_object(
            request_jwt,
            client,
            issuer,
            authorize_url,
            state.options.strict_jar_validation,
        );
    } else if client.require_request_object || state.options.strict_jar_validation {
        return Err(ProtocolError::invalid_request(
            "signed request object (JAR) is required",
        ));
    }

    let mut res = requested_resources;
    if res.is_empty()
        && let Some(r) = params.get("resource").filter(|s| !s.is_empty())
    {
        res.push(r.clone());
    }
    Ok((params, res))
}

async fn process_authorize(
    state: &ServerState,
    headers: &HttpHeaders,
    pairs: Vec<(String, String)>,
) -> HttpResponse {
    let base_url = state.resolve_base_url(headers);
    let issuer = state.resolve_issuer(&base_url);

    let mut params = HashMap::new();
    let mut requested_resources = Vec::new();
    for (k, v) in pairs {
        if k == "resource" && !v.is_empty() {
            requested_resources.push(v);
        } else {
            params.insert(k, v);
        }
    }

    let client_id = params.get("client_id").map(String::as_str).unwrap_or("");
    let ui_locales = params.get("ui_locales").cloned();
    let display = params.get("display").cloned();

    if client_id.is_empty() {
        return redirect_to_error_page(
            state,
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
                state,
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
        Err(e) => return ProtocolError::server_error(e.to_string()).into_http_response(),
    };

    let mut dpop_jkt_from_par = None;
    if let Some(request_uri) = params.get("request_uri").filter(|s| !s.is_empty()).cloned() {
        let p_key = par_key(&request_uri);
        let Some(grant) = state.grants.get(&p_key).await.ok().flatten() else {
            return redirect_to_error_page(
                state,
                ErrorMessage {
                    error: "invalid_request_uri".into(),
                    error_description: Some("unknown, expired, or already consumed request_uri".into()),
                    client_id: Some(client.client_id),
                    redirect_uri: None,
                    response_mode: None,
                    ui_locales,
                    display_mode: display,
                },
            )
            .await;
        };
        if grant.grant_type != grant_types_store::PAR_REQUEST
            || grant.client_id != client.client_id
            || grant.expiration.is_some_and(|e| e <= now_unix())
        {
            return redirect_to_error_page(
                state,
                ErrorMessage {
                    error: "invalid_request_uri".into(),
                    error_description: Some("request_uri expired or client mismatch".into()),
                    client_id: Some(client.client_id),
                    redirect_uri: None,
                    response_mode: None,
                    ui_locales,
                    display_mode: display,
                },
            )
            .await;
        }
        let Some(consumed_grant) = state.grants.consume(&p_key).await.ok().flatten() else {
            return redirect_to_error_page(
                state,
                ErrorMessage {
                    error: "invalid_request_uri".into(),
                    error_description: Some("request_uri already consumed".into()),
                    client_id: Some(client.client_id),
                    redirect_uri: None,
                    response_mode: None,
                    ui_locales,
                    display_mode: display,
                },
            )
            .await;
        };
        let Ok(par_data) = serde_json::from_str::<PushedAuthorizationData>(&consumed_grant.data) else {
            return ProtocolError::server_error("corrupt PAR request").into_http_response();
        };
        params = par_data.params;
        requested_resources = par_data.resources;
        dpop_jkt_from_par = par_data.dpop_jkt;
    } else {
        if client.require_pushed_authorization_requests
            || state.options.require_pushed_authorization_requests
        {
            return redirect_to_error_page(
                state,
                ErrorMessage {
                    error: "invalid_request".into(),
                    error_description: Some("Pushed Authorization Request (PAR) is required".into()),
                    client_id: Some(client.client_id),
                    redirect_uri: None,
                    response_mode: None,
                    ui_locales,
                    display_mode: display,
                },
            )
            .await;
        }
        let authorize_url = format!("{base_url}/connect/authorize");
        match resolve_jar_and_params(
            state,
            &client,
            &issuer,
            &authorize_url,
            params,
            requested_resources,
        ) {
            Ok((p, r)) => {
                params = p;
                requested_resources = r;
            }
            Err(err) => {
                return redirect_to_error_page(
                    state,
                    ErrorMessage {
                        error: err.error.into_owned(),
                        error_description: err.description,
                        client_id: Some(client.client_id),
                        redirect_uri: None,
                        response_mode: None,
                        ui_locales,
                        display_mode: display,
                    },
                )
                .await;
            }
        }
    }

    let validated = match validate_authorize_params(state, &client, &params, &requested_resources).await {
        Ok(v) => v,
        Err(err) => {
            let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
            if !redirect_uri.is_empty() && client.redirect_uris.iter().any(|u| u == redirect_uri) {
                let raw_rt = params.get("response_type").map(String::as_str).unwrap_or("");
                if let Some(prt) = parse_response_type(raw_rt) {
                    let rm = params
                        .get("response_mode")
                        .and_then(|s| ResponseMode::parse(s))
                        .unwrap_or_else(|| default_response_mode(&prt.grant_type));
                    return authorize_error_response(
                        state,
                        &issuer,
                        &client,
                        redirect_uri,
                        rm,
                        params.get("state").map(String::as_str),
                        &err.error,
                        err.description.as_deref(),
                        false,
                    )
                    .await;
                }
            }
            return redirect_to_error_page(
                state,
                ErrorMessage {
                    error: err.error.into_owned(),
                    error_description: err.description,
                    client_id: Some(client.client_id),
                    redirect_uri: None,
                    response_mode: None,
                    ui_locales,
                    display_mode: display,
                },
            )
            .await;
        }
    };

    let dpop_jkt = dpop_jkt_from_par.or(validated.dpop_jkt);
    let pending = PendingAuthorizeRequest {
        id: random_handle(16),
        client_id: client.client_id.clone(),
        redirect_uri: validated.redirect_uri,
        response_type: validated.parsed_rt.normalized.clone(),
        response_mode: validated.response_mode,
        scopes: validated.scopes,
        resources: validated.resources,
        state: validated.state_param,
        nonce: validated.nonce,
        code_challenge: validated.code_challenge,
        code_challenge_method: validated.code_challenge_method,
        dpop_jkt,
        prompt: validated.prompt,
        max_age: validated.max_age,
        ui_locales: validated.ui_locales,
        display: validated.display,
        acr_values: validated.acr_values,
        login_hint: validated.login_hint,
        consent_granted: None,
        consent_denied: false,
        prior_session_id: None,
        created_at: now_unix(),
    };

    complete_authorize_flow(
        state,
        headers,
        base_url,
        issuer,
        client,
        pending,
        validated.parsed_rt,
        false,
    )
    .await
}

async fn validate_authorize_params(
    state: &ServerState,
    client: &Client,
    params: &HashMap<String, String>,
    requested_resources: &[String],
) -> Result<ValidatedAuthorize, ProtocolError> {
    let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
    if redirect_uri.is_empty() || !client.redirect_uris.iter().any(|u| u == redirect_uri) {
        return Err(ProtocolError::invalid_request("invalid redirect_uri"));
    }

    let raw_rt = params.get("response_type").map(String::as_str).unwrap_or("");
    let parsed_rt = parse_response_type(raw_rt)
        .ok_or_else(|| ProtocolError::unsupported_response_type("unsupported response_type"))?;

    let response_mode = match params.get("response_mode").map(String::as_str) {
        Some(rm) => match ResponseMode::parse(rm) {
            Some(mode) if is_response_mode_allowed(&parsed_rt.grant_type, mode) => mode,
            _ => {
                return Err(ProtocolError::invalid_request(
                    "invalid response_mode for grant_type",
                ))
            }
        },
        None => default_response_mode(&parsed_rt.grant_type),
    };

    if !client.allowed_grant_types.contains(&parsed_rt.grant_type) {
        return Err(ProtocolError::unauthorized_client(
            "client is not authorized for this response_type",
        ));
    }

    if parsed_rt.has_token && !client.allow_access_tokens_via_browser {
        return Err(ProtocolError::unauthorized_client(
            "client is not allowed to receive access tokens via browser",
        ));
    }

    let raw_scope = params.get("scope").map(String::as_str);
    let (scopes, resources) =
        validate_scopes(raw_scope, client, state.resources.as_ref(), false).await?;

    let validated_resources =
        validate_resource_indicators(requested_resources, state.resources.as_ref(), &scopes).await?;

    let has_openid = scopes.iter().any(|s| s == "openid");
    let has_api = !resources.api_scopes.is_empty();

    match parsed_rt.scope_requirement {
        ScopeRequirement::None => {}
        ScopeRequirement::ResourceOnly => {
            if has_openid || !has_api {
                return Err(ProtocolError::invalid_scope(
                    "response_type=token requires API scopes without openid",
                ));
            }
        }
        ScopeRequirement::IdentityOnly => {
            if !has_openid || has_api {
                return Err(ProtocolError::invalid_scope(
                    "response_type=id_token requires openid without API scopes",
                ));
            }
        }
        ScopeRequirement::Identity => {
            if !has_openid {
                return Err(ProtocolError::invalid_scope("openid scope is required"));
            }
        }
    }

    if scopes.iter().any(|s| s == "offline_access") && !parsed_rt.has_code {
        return Err(ProtocolError::invalid_scope(
            "offline_access is only valid when requesting an authorization code",
        ));
    }

    let nonce = params.get("nonce").filter(|s| !s.is_empty()).cloned();
    if parsed_rt.has_id_token && nonce.is_none() {
        return Err(ProtocolError::invalid_request(
            "nonce is required when requesting an id_token",
        ));
    }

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
            return Err(ProtocolError::invalid_request("code_challenge is required"));
        }
        if let Some(ch) = &code_challenge {
            if !(43..=128).contains(&ch.len()) {
                return Err(ProtocolError::invalid_request("invalid code_challenge length"));
            }
            let method = code_challenge_method.as_deref().unwrap_or("plain");
            match method {
                "S256" => {}
                "plain" if client.allow_plain_text_pkce => {}
                "plain" => {
                    return Err(ProtocolError::invalid_request(
                        "plain code_challenge_method is not allowed",
                    ))
                }
                _ => {
                    return Err(ProtocolError::invalid_request(
                        "unsupported code_challenge_method",
                    ))
                }
            }
        }
    }

    let prompt: Vec<String> = params
        .get("prompt")
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    if prompt.iter().any(|p| p == "none") && prompt.len() > 1 {
        return Err(ProtocolError::invalid_request(
            "prompt=none cannot be combined with other prompt values",
        ));
    }

    let max_age = match params.get("max_age").filter(|s| !s.is_empty()) {
        Some(raw) => match raw.parse::<i64>() {
            Ok(v) if v >= 0 => Some(v),
            _ => return Err(ProtocolError::invalid_request("invalid max_age")),
        },
        None => None,
    };

    Ok(ValidatedAuthorize {
        redirect_uri: redirect_uri.to_owned(),
        parsed_rt,
        response_mode,
        scopes,
        resources: validated_resources,
        state_param: params.get("state").cloned(),
        nonce,
        code_challenge,
        code_challenge_method,
        prompt,
        max_age,
        ui_locales: params.get("ui_locales").cloned(),
        display: params.get("display").cloned(),
        acr_values: params
            .get("acr_values")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default(),
        login_hint: params.get("login_hint").cloned(),
        dpop_jkt: params.get("dpop_jkt").filter(|s| !s.is_empty()).cloned(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn complete_authorize_flow(
    state: &ServerState,
    headers: &HttpHeaders,
    base_url: String,
    issuer: String,
    client: Client,
    mut pending: PendingAuthorizeRequest,
    parsed_rt: crate::validation::ParsedResponseType,
    from_callback: bool,
) -> HttpResponse {
    let now = now_unix();
    let session_opt = extract_session_id_from_headers(headers, &state.options.session_cookie_name)
        .and_then(|sid| state.sessions.get(&sid, now));

    let prompt_none = pending.prompt.iter().any(|p| p == "none");
    let prompt_login = pending
        .prompt
        .iter()
        .any(|p| p == "login" || p == "select_account");
    let prompt_consent = pending.prompt.iter().any(|p| p == "consent");

    let same_session_as_prior = match (&pending.prior_session_id, &session_opt) {
        (Some(prior), Some(sess)) => !prior.is_empty() && prior == &sess.session_id,
        _ => false,
    };
    let mut need_login =
        session_opt.is_none() || same_session_as_prior || (prompt_login && pending.prior_session_id.is_none());
    if let Some(sess) = &session_opt {
        if let Some(max_age) = pending.max_age
            && (now - sess.subject.auth_time) > max_age
        {
            need_login = true;
        }
        if let Some(sso_lifetime) = client.user_sso_lifetime
            && (now - sess.subject.auth_time) > sso_lifetime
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
            if from_callback {
                let _ = state.grants.remove(&pending_key(&pending.id)).await;
            }
            return authorize_error_response(
                state,
                &issuer,
                &client,
                &pending.redirect_uri,
                pending.response_mode,
                pending.state.as_deref(),
                "login_required",
                Some("user authentication is required"),
                true,
            )
            .await;
        }
        if prompt_login {
            pending.prior_session_id = Some(
                session_opt
                    .as_ref()
                    .map(|s| s.session_id.clone())
                    .unwrap_or_default(),
            );
        }
        if let Err(e) = persist_pending_request(state, &pending).await {
            return e.into_http_response();
        }
        let callback_url = format!("{base_url}/connect/authorize/callback?requestId={}", pending.id);
        let login_url = append_query_param(
            &state.options.user_interaction.login_url,
            &state.options.user_interaction.login_return_url_parameter,
            &callback_url,
        );
        return HttpResponse::redirect(login_url);
    }

    let session = session_opt.expect("session verified above");

    if pending.consent_denied {
        let _ = state.grants.remove(&pending_key(&pending.id)).await;
        return authorize_error_response(
            state,
            &issuer,
            &client,
            &pending.redirect_uri,
            pending.response_mode,
            pending.state.as_deref(),
            "access_denied",
            Some("user denied consent"),
            true,
        )
        .await;
    }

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
                if from_callback {
                    let _ = state.grants.remove(&pending_key(&pending.id)).await;
                }
                return authorize_error_response(
                    state,
                    &issuer,
                    &client,
                    &pending.redirect_uri,
                    pending.response_mode,
                    pending.state.as_deref(),
                    "consent_required",
                    Some("user consent is required"),
                    true,
                )
                .await;
            }
            if let Err(e) = persist_pending_request(state, &pending).await {
                return e.into_http_response();
            }
            let callback_url =
                format!("{base_url}/connect/authorize/callback?requestId={}", pending.id);
            let consent_url = append_query_param(
                &state.options.user_interaction.consent_url,
                &state.options.user_interaction.consent_return_url_parameter,
                &callback_url,
            );
            return HttpResponse::redirect(consent_url);
        }
        pending.scopes.clone()
    };

    if from_callback
        && state
            .grants
            .consume(&pending_key(&pending.id))
            .await
            .ok()
            .flatten()
            .is_none()
    {
        return redirect_to_error_page(
            state,
            ErrorMessage {
                error: "invalid_request".into(),
                error_description: Some("authorization request already consumed".into()),
                client_id: Some(client.client_id),
                redirect_uri: None,
                response_mode: None,
                ui_locales: pending.ui_locales,
                display_mode: pending.display,
            },
        )
        .await;
    }

    let scope_str = effective_scopes.join(" ");
    let (validated_scopes, resources) =
        match validate_scopes(Some(&scope_str), &client, state.resources.as_ref(), false).await {
            Ok(v) => v,
            Err(err) => {
                return authorize_error_response(
                    state,
                    &issuer,
                    &client,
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
            dpop_jkt: pending.dpop_jkt.clone(),
            resources: pending.resources.clone(),
            is_openid: validated_scopes.iter().any(|s| s == "openid"),
            description: None,
        };
        let serialized = match serde_json::to_string(&code_data) {
            Ok(s) => s,
            Err(e) => return ProtocolError::server_error(e.to_string()).into_http_response(),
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
                expiration: Some(now + client.authorization_code_lifetime),
                consumed_time: None,
                data: serialized,
            })
            .await
        {
            return e.into_http_response();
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
                resource_indicators: &pending.resources,
                dpop_jkt: None,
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
            Err(e) => return e.into_http_response(),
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
                state: pending.state.as_deref(),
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
            Err(e) => return e.into_http_response(),
        }
    }

    if !validated_scopes.is_empty() {
        response_params.push(("scope".into(), validated_scopes.join(" ")));
    }
    if let Some(st) = &pending.state {
        response_params.push(("state".into(), st.clone()));
    }
    if state.options.emit_issuer_identification_response_parameter && !pending.response_mode.is_jarm() {
        response_params.push(("iss".into(), issuer.clone()));
    }
    if let Some(origin) = extract_origin(&pending.redirect_uri) {
        let salt = random_hex(8);
        let session_state =
            compute_session_state(&client.client_id, &origin, &session.session_id, &salt);
        response_params.push(("session_state".into(), session_state));
    }

    if pending.response_mode.is_jarm() {
        match create_jarm_token(&issuer, &client, &response_params, state.signing_keys.as_ref()).await {
            Ok(jwt) => {
                let jarm_params = vec![("response".to_owned(), jwt)];
                return render_authorize_response(
                    &pending.redirect_uri,
                    pending.response_mode,
                    &jarm_params,
                    false,
                );
            }
            Err(e) => return e.into_http_response(),
        }
    }

    render_authorize_response(&pending.redirect_uri, pending.response_mode, &response_params, false)
}

async fn persist_pending_request(
    state: &ServerState,
    pending: &PendingAuthorizeRequest,
) -> Result<(), crate::error::Error> {
    let now = now_unix();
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
            expiration: Some(now + 900),
            consumed_time: None,
            data,
        })
        .await
}

#[allow(clippy::too_many_arguments)]
async fn authorize_error_response(
    state: &ServerState,
    issuer: &str,
    client: &Client,
    redirect_uri: &str,
    response_mode: ResponseMode,
    state_param: Option<&str>,
    error: &str,
    description: Option<&str>,
    is_safe_to_redirect: bool,
) -> HttpResponse {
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
        if state.options.emit_issuer_identification_response_parameter && !response_mode.is_jarm() {
            params.push(("iss".into(), issuer.to_owned()));
        }
        if response_mode.is_jarm()
            && let Ok(jwt) = create_jarm_token(issuer, client, &params, state.signing_keys.as_ref()).await
        {
            return render_authorize_response(
                redirect_uri,
                response_mode,
                &[("response".into(), jwt)],
                true,
            );
        }
        return render_authorize_response(redirect_uri, response_mode, &params, true);
    }

    redirect_to_error_page(
        state,
        ErrorMessage {
            error: error.to_owned(),
            error_description: description.map(str::to_owned),
            client_id: Some(client.client_id.clone()),
            redirect_uri: Some(redirect_uri.to_owned()),
            response_mode: Some(response_mode),
            ui_locales: None,
            display_mode: None,
        },
    )
    .await
}

async fn redirect_to_error_page(state: &ServerState, msg: ErrorMessage) -> HttpResponse {
    let id = random_hex(16);
    let now = now_unix();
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
                expiration: Some(now + 300),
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
    HttpResponse::redirect(url)
}

pub(crate) fn render_authorize_response(
    redirect_uri: &str,
    mode: ResponseMode,
    params: &[(String, String)],
    is_error: bool,
) -> HttpResponse {
    let encoded = encode_form_urlencoded(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));

    let mut headers = HttpHeaders::new();
    headers.insert("Cache-Control", "no-store, no-cache");
    headers.insert("Pragma", "no-cache");

    match mode {
        ResponseMode::Query | ResponseMode::Jwt | ResponseMode::QueryJwt => {
            let sep = if redirect_uri.contains('?') { '&' } else { '?' };
            let mut target = if encoded.is_empty() {
                redirect_uri.to_owned()
            } else {
                format!("{redirect_uri}{sep}{encoded}")
            };
            if is_error && !target.contains('#') {
                target.push_str("#_=_");
            }
            headers.insert("Location", target);
            HttpResponse {
                status: 302,
                headers,
                body: Vec::new(),
            }
        }
        ResponseMode::Fragment | ResponseMode::FragmentJwt => {
            let base = redirect_uri.split('#').next().unwrap_or(redirect_uri);
            let target = if encoded.is_empty() {
                base.to_owned()
            } else {
                format!("{base}#{encoded}")
            };
            headers.insert("Location", target);
            HttpResponse {
                status: 302,
                headers,
                body: Vec::new(),
            }
        }
        ResponseMode::FormPost | ResponseMode::FormPostJwt => {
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
            headers.insert("Content-Type", "text/html; charset=utf-8");
            headers.insert("Referrer-Policy", "no-referrer");
            headers.insert(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'sha256-orD0/VhH8hLqrLxKHD/HUEMdwqX6/0ve7c5hspX5VJ8='",
            );
            HttpResponse {
                status: 200,
                headers,
                body: html.into_bytes(),
            }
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
        GrantType::Implicit | GrantType::Hybrid => !matches!(mode, ResponseMode::Query),
        _ => false,
    }
}
