use crate::{
    crypto::verify_pkce,
    error::ProtocolError,
    http::{HttpHeaders, HttpRequest, HttpResponse},
    interaction::{ciba_key, device_code_key},
    models::{
        AuthorizationCodeData, BackchannelAuthRequestData, Client, DPoPValidationMode,
        DeviceCodeData, GrantType, Resources, Subject, grant_types_store,
    },
    server::ServerState,
    stores::ExtensionGrantContext,
    tokens::{
        AccessTokenRequest, IdentityTokenRequest, TokenResponse, create_access_token,
        create_identity_token, create_refresh_token, load_refresh_token, rotate_refresh_token,
    },
    util::now_unix,
    validation::{
        authenticate_client, validate_dpop_proof, validate_resource_indicators, validate_scopes,
    },
};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

pub async fn token(state: &ServerState, req: &HttpRequest) -> Result<HttpResponse, ProtocolError> {
    let base_url = state.resolve_base_url(&req.headers);
    let issuer = state.resolve_issuer(&base_url);
    let token_url = format!("{base_url}/connect/token");
    let expected_audiences = vec![token_url.clone(), issuer.clone()];

    let pairs = req.form_params_multi();
    let mut form = HashMap::new();
    let mut requested_resources = Vec::new();
    for (k, v) in pairs {
        if k == "resource" && !v.is_empty() {
            requested_resources.push(v);
        } else {
            form.insert(k, v);
        }
    }

    let client = authenticate_client(
        &req.headers,
        &form,
        state.clients.as_ref(),
        &expected_audiences,
        &state.dpop_cache,
    )
    .await?;

    let require_dpop_nonce = client.require_dpop
        && matches!(
            client.dpop_validation_mode,
            DPoPValidationMode::Nonce | DPoPValidationMode::IatAndNonce
        );
    let dpop_info = validate_dpop_proof(
        &req.headers,
        "POST",
        &token_url,
        None,
        require_dpop_nonce,
        false,
        &state.dpop_cache,
        state.options.dpop_clock_skew_seconds,
    )?;

    if client.require_dpop && dpop_info.is_none() {
        return Err(ProtocolError::invalid_dpop_proof(
            "client requires a DPoP proof header",
        ));
    }
    let dpop_jkt = dpop_info.as_ref().map(|d| d.jkt.as_str());

    let grant_type_str = form
        .get("grant_type")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_request("missing grant_type"))?;

    let response = if grant_type_str == "refresh_token" {
        if !client.allow_offline_access {
            return Err(ProtocolError::unauthorized_client(
                "client is not authorized for refresh_token grant",
            ));
        }
        handle_refresh_token(
            state,
            &issuer,
            &client,
            &form,
            &requested_resources,
            dpop_jkt,
        )
        .await?
    } else {
        let grant_type = GrantType::from_wire(grant_type_str);
        if !client.allowed_grant_types.contains(&grant_type) {
            return Err(ProtocolError::unauthorized_client(format!(
                "client is not authorized for grant_type '{grant_type_str}'"
            )));
        }
        match grant_type {
            GrantType::AuthorizationCode => {
                handle_authorization_code(
                    state,
                    &issuer,
                    &client,
                    &form,
                    &requested_resources,
                    dpop_jkt,
                )
                .await?
            }
            GrantType::ClientCredentials => {
                handle_client_credentials(
                    state,
                    &issuer,
                    &client,
                    &form,
                    &requested_resources,
                    dpop_jkt,
                )
                .await?
            }
            GrantType::ResourceOwnerPassword => {
                handle_password(
                    state,
                    &issuer,
                    &client,
                    &form,
                    &requested_resources,
                    dpop_jkt,
                )
                .await?
            }
            GrantType::DeviceCode => {
                handle_device_code(
                    state,
                    &issuer,
                    &client,
                    &form,
                    &requested_resources,
                    dpop_jkt,
                )
                .await?
            }
            GrantType::Ciba => {
                handle_ciba(state, &issuer, &client, &form, &requested_resources, dpop_jkt).await?
            }
            GrantType::Custom(ref custom_gt) => {
                handle_extension_grant(
                    state,
                    &issuer,
                    &client,
                    custom_gt,
                    &form,
                    &requested_resources,
                    dpop_jkt,
                )
                .await?
            }
            _ => {
                return Err(ProtocolError::unsupported_grant_type(format!(
                    "unsupported grant_type '{grant_type_str}'"
                )));
            }
        }
    };

    let mut resp_headers = HttpHeaders::new();
    resp_headers.insert("Cache-Control", "no-store");
    resp_headers.insert("Pragma", "no-cache");
    Ok(HttpResponse::json(200, resp_headers, &response))
}

async fn handle_authorization_code(
    state: &ServerState,
    issuer: &str,
    client: &Client,
    form: &HashMap<String, String>,
    requested_resources: &[String],
    dpop_jkt: Option<&str>,
) -> Result<TokenResponse, ProtocolError> {
    let code = form
        .get("code")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_request("missing authorization code"))?;
    let redirect_uri = form
        .get("redirect_uri")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_request("missing redirect_uri"))?;

    let grant = state
        .grants
        .get(code)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
        .ok_or_else(|| ProtocolError::invalid_grant("invalid or already consumed authorization code"))?;

    if grant.grant_type != grant_types_store::AUTHORIZATION_CODE {
        return Err(ProtocolError::invalid_grant("invalid authorization code"));
    }
    if grant.client_id != client.client_id {
        return Err(ProtocolError::invalid_grant(
            "authorization code does not belong to client",
        ));
    }
    if grant.expiration.is_some_and(|e| e <= now_unix()) {
        let _ = state.grants.remove(code).await;
        return Err(ProtocolError::invalid_grant("authorization code expired"));
    }

    let grant = state
        .grants
        .consume(code)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
        .ok_or_else(|| ProtocolError::invalid_grant("invalid or already consumed authorization code"))?;

    let code_data: AuthorizationCodeData = serde_json::from_str(&grant.data)
        .map_err(|_| ProtocolError::invalid_grant("corrupt authorization code"))?;

    if code_data.redirect_uri != *redirect_uri {
        return Err(ProtocolError::invalid_grant("redirect_uri mismatch"));
    }

    if let Some(bound_jkt) = &code_data.dpop_jkt
        && dpop_jkt != Some(bound_jkt.as_str())
    {
        return Err(ProtocolError::invalid_dpop_proof(
            "DPoP key thumbprint does not match authorization request dpop_jkt",
        ));
    }

    if let Some(challenge) = &code_data.code_challenge {
        let verifier = form
            .get("code_verifier")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProtocolError::invalid_grant("missing code_verifier"))?;
        let method = code_data.code_challenge_method.as_deref().unwrap_or("plain");
        if method == "plain" && !client.allow_plain_text_pkce {
            return Err(ProtocolError::invalid_grant("plain PKCE is not allowed"));
        }
        if !verify_pkce(verifier, challenge, method) {
            return Err(ProtocolError::invalid_grant("invalid code_verifier"));
        }
    } else if client.require_pkce {
        return Err(ProtocolError::invalid_grant("PKCE is required for this client"));
    }

    let active = state
        .profile
        .is_active(&code_data.subject, client)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;
    if !active {
        return Err(ProtocolError::invalid_grant("user is no longer active"));
    }

    let scope_str = code_data.requested_scopes.join(" ");
    let (scopes, resources) =
        validate_scopes(Some(&scope_str), client, state.resources.as_ref(), false).await?;

    let effective_resources = if !requested_resources.is_empty() {
        let validated =
            validate_resource_indicators(requested_resources, state.resources.as_ref(), &scopes).await?;
        if !code_data.resources.is_empty()
            && !validated.iter().all(|r| code_data.resources.contains(r))
        {
            return Err(ProtocolError::invalid_target(
                "requested resource exceeds authorized resources",
            ));
        }
        validated
    } else {
        code_data.resources
    };

    issue_user_tokens(
        state,
        issuer,
        client,
        &code_data.subject,
        code_data.session_id.as_deref(),
        &resources,
        &scopes,
        &effective_resources,
        dpop_jkt,
        code_data.nonce.as_deref(),
        code_data.is_openid,
        &BTreeMap::new(),
        "TokenEndpoint",
    )
    .await
}

async fn handle_client_credentials(
    state: &ServerState,
    issuer: &str,
    client: &Client,
    form: &HashMap<String, String>,
    requested_resources: &[String],
    dpop_jkt: Option<&str>,
) -> Result<TokenResponse, ProtocolError> {
    let raw_scope = form.get("scope").map(String::as_str);
    let (scopes, resources) =
        validate_scopes(raw_scope, client, state.resources.as_ref(), true).await?;

    if !resources.identity_resources.is_empty() || resources.offline_access {
        return Err(ProtocolError::invalid_scope(
            "client_credentials cannot request identity or offline_access scopes",
        ));
    }

    let resource_indicators =
        validate_resource_indicators(requested_resources, state.resources.as_ref(), &scopes).await?;

    let empty = BTreeMap::new();
    let (access_token, _) = create_access_token(
        AccessTokenRequest {
            issuer,
            client,
            subject: None,
            session_id: None,
            resources: &resources,
            scopes: &scopes,
            resource_indicators: &resource_indicators,
            dpop_jkt,
            include_static_audience: state.options.emit_static_audience_claim,
            access_token_jwt_type: &state.options.access_token_jwt_type,
            extra_claims: &empty,
            caller: "TokenEndpoint",
        },
        state.signing_keys.as_ref(),
        state.grants.as_ref(),
        state.profile.as_ref(),
    )
    .await
    .map_err(|e| ProtocolError::server_error(e.to_string()))?;

    Ok(TokenResponse {
        access_token,
        token_type: if dpop_jkt.is_some() { "DPoP" } else { "Bearer" }.into(),
        expires_in: client.access_token_lifetime,
        refresh_token: None,
        id_token: None,
        scope: Some(scopes.join(" ")),
    })
}

async fn handle_refresh_token(
    state: &ServerState,
    issuer: &str,
    client: &Client,
    form: &HashMap<String, String>,
    requested_resources: &[String],
    dpop_jkt: Option<&str>,
) -> Result<TokenResponse, ProtocolError> {
    if !client.allow_offline_access {
        return Err(ProtocolError::unauthorized_client(
            "client is not allowed offline_access",
        ));
    }
    let handle = form
        .get("refresh_token")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_request("missing refresh_token"))?;

    let loaded = load_refresh_token(handle, client, state.grants.as_ref()).await?;
    let rt_data = &loaded.data;

    // RFC 9449 §5: public-client refresh tokens bound to a DPoP key must present the same key
    if !client.require_client_secret
        && let Some(bound_jkt) = &rt_data.dpop_jkt
        && dpop_jkt != Some(bound_jkt.as_str())
    {
        return Err(ProtocolError::invalid_dpop_proof(
            "public client refresh token requires matching DPoP proof key",
        ));
    }

    let active = state
        .profile
        .is_active(&rt_data.subject, client)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;
    if !active {
        return Err(ProtocolError::invalid_grant("user is no longer active"));
    }

    let scopes = if let Some(req_scope) = form.get("scope").filter(|s| !s.trim().is_empty()) {
        let orig_set: HashSet<&str> = rt_data.scopes.iter().map(String::as_str).collect();
        let downscoped: Vec<String> = req_scope.split_whitespace().map(str::to_owned).collect();
        if !downscoped.iter().all(|s| orig_set.contains(s.as_str())) {
            return Err(ProtocolError::invalid_scope(
                "requested scope exceeds originally granted scope",
            ));
        }
        downscoped
    } else {
        rt_data.scopes.clone()
    };

    let scope_str = scopes.join(" ");
    let (validated_scopes, resources) =
        validate_scopes(Some(&scope_str), client, state.resources.as_ref(), false).await?;

    let effective_resources = if !requested_resources.is_empty() {
        let validated = validate_resource_indicators(
            requested_resources,
            state.resources.as_ref(),
            &validated_scopes,
        )
        .await?;
        if !rt_data.resources.is_empty()
            && !validated.iter().all(|r| rt_data.resources.contains(r))
        {
            return Err(ProtocolError::invalid_target(
                "requested resource exceeds authorized resources",
            ));
        }
        validated
    } else {
        rt_data.resources.clone()
    };

    let rt_subject = rt_data.subject.clone();
    let rt_session_id = rt_data.session_id.clone();
    let new_rt_handle =
        rotate_refresh_token(handle, loaded.grant, loaded.data, client, state.grants.as_ref())
            .await?;

    let (access_token, _) = create_access_token(
        AccessTokenRequest {
            issuer,
            client,
            subject: Some(&rt_subject),
            session_id: rt_session_id.as_deref(),
            resources: &resources,
            scopes: &validated_scopes,
            resource_indicators: &effective_resources,
            dpop_jkt,
            include_static_audience: state.options.emit_static_audience_claim,
            access_token_jwt_type: &state.options.access_token_jwt_type,
            extra_claims: &BTreeMap::new(),
            caller: "RefreshToken",
        },
        state.signing_keys.as_ref(),
        state.grants.as_ref(),
        state.profile.as_ref(),
    )
    .await
    .map_err(|e| ProtocolError::server_error(e.to_string()))?;

    let id_token = if validated_scopes.iter().any(|s| s == "openid") {
        Some(
            create_identity_token(
                IdentityTokenRequest {
                    issuer,
                    client,
                    subject: &rt_subject,
                    session_id: rt_session_id.as_deref(),
                    resources: &resources,
                    scopes: &validated_scopes,
                    nonce: None,
                    state: None,
                    access_token: Some(&access_token),
                    authorization_code: None,
                    include_all_claims: false,
                },
                state.signing_keys.as_ref(),
                state.profile.as_ref(),
            )
            .await
            .map_err(|e| ProtocolError::server_error(e.to_string()))?,
        )
    } else {
        None
    };

    Ok(TokenResponse {
        access_token,
        token_type: if dpop_jkt.is_some() { "DPoP" } else { "Bearer" }.into(),
        expires_in: client.access_token_lifetime,
        refresh_token: Some(new_rt_handle),
        id_token,
        scope: Some(validated_scopes.join(" ")),
    })
}

async fn handle_password(
    state: &ServerState,
    issuer: &str,
    client: &Client,
    form: &HashMap<String, String>,
    requested_resources: &[String],
    dpop_jkt: Option<&str>,
) -> Result<TokenResponse, ProtocolError> {
    if !state.has_password_validator {
        return Err(ProtocolError::unsupported_grant_type(
            "resource owner password grant is not configured",
        ));
    }
    let username = form
        .get("username")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_request("missing username"))?;
    let password = form
        .get("password")
        .ok_or_else(|| ProtocolError::invalid_request("missing password"))?;

    let subject = state
        .password_validator
        .validate(username, password)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
        .ok_or_else(|| ProtocolError::invalid_grant("invalid username or password"))?;

    let raw_scope = form.get("scope").map(String::as_str);
    let (scopes, resources) =
        validate_scopes(raw_scope, client, state.resources.as_ref(), true).await?;
    let resource_indicators =
        validate_resource_indicators(requested_resources, state.resources.as_ref(), &scopes).await?;

    let is_openid = scopes.iter().any(|s| s == "openid");
    issue_user_tokens(
        state,
        issuer,
        client,
        &subject,
        None,
        &resources,
        &scopes,
        &resource_indicators,
        dpop_jkt,
        None,
        is_openid,
        &BTreeMap::new(),
        "ResourceOwnerPassword",
    )
    .await
}

async fn handle_device_code(
    state: &ServerState,
    issuer: &str,
    client: &Client,
    form: &HashMap<String, String>,
    requested_resources: &[String],
    dpop_jkt: Option<&str>,
) -> Result<TokenResponse, ProtocolError> {
    let device_code = form
        .get("device_code")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_request("missing device_code"))?;

    let d_key = device_code_key(device_code);
    let mut grant = state
        .grants
        .get(&d_key)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
        .ok_or_else(|| ProtocolError::invalid_grant("invalid device_code"))?;

    if grant.client_id != client.client_id {
        return Err(ProtocolError::invalid_grant(
            "device_code belongs to another client",
        ));
    }

    let now = now_unix();
    if grant.expiration.is_some_and(|e| e <= now) {
        state
        .grants
        .consume(&d_key)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
        .ok_or_else(|| ProtocolError::invalid_grant("device_code already consumed"))?;
        return Err(ProtocolError::expired_token("device_code has expired"));
    }

    let mut data: DeviceCodeData = serde_json::from_str(&grant.data)
        .map_err(|_| ProtocolError::invalid_grant("corrupt device_code"))?;

    if data.is_denied {
        state
        .grants
        .consume(&d_key)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
        .ok_or_else(|| ProtocolError::invalid_grant("device_code already consumed"))?;
        return Err(ProtocolError::access_denied("user denied device authorization"));
    }

    if !data.is_authorized {
        if let Some(last) = data.last_polled_at
            && (now - last) < data.interval
        {
            data.last_polled_at = Some(now);
            data.interval = (data.interval + 5).min(60);
            if let Ok(s) = serde_json::to_string(&data) {
                grant.data = s;
                let _ = state.grants.store(grant).await;
            }
            return Err(ProtocolError::slow_down());
        }
        data.last_polled_at = Some(now);
        if let Ok(s) = serde_json::to_string(&data) {
            grant.data = s;
            let _ = state.grants.store(grant).await;
        }
        return Err(ProtocolError::authorization_pending());
    }

    state
        .grants
        .consume(&d_key)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
        .ok_or_else(|| ProtocolError::invalid_grant("device_code already consumed"))?;

    let subject = data
        .subject
        .ok_or_else(|| ProtocolError::invalid_grant("device_code missing subject"))?;
    let scope_str = data.authorized_scopes.join(" ");
    let (scopes, resources) =
        validate_scopes(Some(&scope_str), client, state.resources.as_ref(), false).await?;
    let resource_indicators =
        validate_resource_indicators(requested_resources, state.resources.as_ref(), &scopes).await?;
    let is_openid = scopes.iter().any(|s| s == "openid");

    issue_user_tokens(
        state,
        issuer,
        client,
        &subject,
        None,
        &resources,
        &scopes,
        &resource_indicators,
        dpop_jkt,
        None,
        is_openid,
        &BTreeMap::new(),
        "DeviceFlow",
    )
    .await
}

async fn handle_ciba(
    state: &ServerState,
    issuer: &str,
    client: &Client,
    form: &HashMap<String, String>,
    requested_resources: &[String],
    dpop_jkt: Option<&str>,
) -> Result<TokenResponse, ProtocolError> {
    let auth_req_id = form
        .get("auth_req_id")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_request("missing auth_req_id"))?;

    let key = ciba_key(auth_req_id);
    let mut grant = state
        .grants
        .get(&key)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
        .ok_or_else(|| ProtocolError::invalid_grant("invalid auth_req_id"))?;

    if grant.client_id != client.client_id {
        return Err(ProtocolError::invalid_grant("auth_req_id belongs to another client"));
    }

    let now = now_unix();
    if grant.expiration.is_some_and(|e| e <= now) {
        let _ = state.grants.remove(&key).await;
        return Err(ProtocolError::expired_token("auth_req_id has expired"));
    }

    let mut data: BackchannelAuthRequestData = serde_json::from_str(&grant.data)
        .map_err(|_| ProtocolError::invalid_grant("corrupt CIBA request"))?;

    if data.is_denied {
        let _ = state.grants.remove(&key).await;
        return Err(ProtocolError::access_denied("user denied CIBA authentication"));
    }

    if !data.is_completed {
        if let Some(last) = data.last_polled_at
            && (now - last) < data.interval
        {
            data.last_polled_at = Some(now);
            data.interval = (data.interval + 5).min(60);
            if let Ok(s) = serde_json::to_string(&data) {
                grant.data = s;
                let _ = state.grants.store(grant).await;
            }
            return Err(ProtocolError::slow_down());
        }
        data.last_polled_at = Some(now);
        if let Ok(s) = serde_json::to_string(&data) {
            grant.data = s;
            let _ = state.grants.store(grant).await;
        }
        return Err(ProtocolError::authorization_pending());
    }

    state
        .grants
        .consume(&key)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
        .ok_or_else(|| ProtocolError::invalid_grant("auth_req_id already consumed"))?;
    let subject = data
        .subject
        .ok_or_else(|| ProtocolError::invalid_grant("CIBA request missing subject"))?;
    let scope_str = data.authorized_scopes.join(" ");
    let (scopes, resources) =
        validate_scopes(Some(&scope_str), client, state.resources.as_ref(), false).await?;
    let effective_resources = if !requested_resources.is_empty() {
        let validated =
            validate_resource_indicators(requested_resources, state.resources.as_ref(), &scopes)
                .await?;
        if !data.resources.is_empty() && !validated.iter().all(|r| data.resources.contains(r)) {
            return Err(ProtocolError::invalid_target(
                "requested resource exceeds authorized resources",
            ));
        }
        validated
    } else {
        data.resources
    };
    let is_openid = scopes.iter().any(|s| s == "openid");

    issue_user_tokens(
        state,
        issuer,
        client,
        &subject,
        None,
        &resources,
        &scopes,
        &effective_resources,
        dpop_jkt,
        None,
        is_openid,
        &BTreeMap::new(),
        "Ciba",
    )
    .await
}

async fn handle_extension_grant(
    state: &ServerState,
    issuer: &str,
    client: &Client,
    grant_type: &str,
    form: &HashMap<String, String>,
    requested_resources: &[String],
    dpop_jkt: Option<&str>,
) -> Result<TokenResponse, ProtocolError> {
    let Some(validator) = state.extension_grants.get(grant_type) else {
        return Err(ProtocolError::unsupported_grant_type(format!(
            "unsupported grant_type '{grant_type}'"
        )));
    };

    let raw_scope = form.get("scope").map(String::as_str);
    let (scopes, resources) =
        validate_scopes(raw_scope, client, state.resources.as_ref(), true).await?;
    let resource_indicators =
        validate_resource_indicators(requested_resources, state.resources.as_ref(), &scopes).await?;

    let ctx = ExtensionGrantContext {
        grant_type: grant_type.to_owned(),
        client: client.clone(),
        params: form.clone(),
        scopes: scopes.clone(),
    };
    let result = validator.validate(&ctx).await?;

    if let Some(sub) = result.subject {
        let is_openid = scopes.iter().any(|s| s == "openid");
        issue_user_tokens(
            state,
            issuer,
            client,
            &sub,
            None,
            &resources,
            &scopes,
            &resource_indicators,
            dpop_jkt,
            None,
            is_openid,
            &result.custom_claims,
            "ExtensionGrant",
        )
        .await
    } else {
        let (access_token, _) = create_access_token(
            AccessTokenRequest {
                issuer,
                client,
                subject: None,
                session_id: None,
                resources: &resources,
                scopes: &scopes,
                resource_indicators: &resource_indicators,
                dpop_jkt,
                include_static_audience: state.options.emit_static_audience_claim,
                access_token_jwt_type: &state.options.access_token_jwt_type,
                extra_claims: &result.custom_claims,
                caller: "ExtensionGrant",
            },
            state.signing_keys.as_ref(),
            state.grants.as_ref(),
            state.profile.as_ref(),
        )
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;

        Ok(TokenResponse {
            access_token,
            token_type: if dpop_jkt.is_some() { "DPoP" } else { "Bearer" }.into(),
            expires_in: client.access_token_lifetime,
            refresh_token: None,
            id_token: None,
            scope: Some(scopes.join(" ")),
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn issue_user_tokens(
    state: &ServerState,
    issuer: &str,
    client: &Client,
    subject: &Subject,
    session_id: Option<&str>,
    resources: &Resources,
    scopes: &[String],
    resource_indicators: &[String],
    dpop_jkt: Option<&str>,
    nonce: Option<&str>,
    include_id_token: bool,
    extra_claims: &BTreeMap<String, Value>,
    caller: &str,
) -> Result<TokenResponse, ProtocolError> {
    let (access_token, stored_claims) = create_access_token(
        AccessTokenRequest {
            issuer,
            client,
            subject: Some(subject),
            session_id,
            resources,
            scopes,
            resource_indicators,
            dpop_jkt,
            include_static_audience: state.options.emit_static_audience_claim,
            access_token_jwt_type: &state.options.access_token_jwt_type,
            extra_claims,
            caller,
        },
        state.signing_keys.as_ref(),
        state.grants.as_ref(),
        state.profile.as_ref(),
    )
    .await
    .map_err(|e| ProtocolError::server_error(e.to_string()))?;

    let id_token = if include_id_token {
        Some(
            create_identity_token(
                IdentityTokenRequest {
                    issuer,
                    client,
                    subject,
                    session_id,
                    resources,
                    scopes,
                    nonce,
                    state: None,
                    access_token: Some(&access_token),
                    authorization_code: None,
                    include_all_claims: false,
                },
                state.signing_keys.as_ref(),
                state.profile.as_ref(),
            )
            .await
            .map_err(|e| ProtocolError::server_error(e.to_string()))?,
        )
    } else {
        None
    };

    let refresh_token = if resources.offline_access && client.allow_offline_access {
        Some(
            create_refresh_token(
                client,
                subject,
                session_id,
                scopes,
                resource_indicators,
                if client.require_client_secret { None } else { dpop_jkt },
                &stored_claims,
                state.grants.as_ref(),
            )
            .await
            .map_err(|e| ProtocolError::server_error(e.to_string()))?,
        )
    } else {
        None
    };

    Ok(TokenResponse {
        access_token,
        token_type: if dpop_jkt.is_some() { "DPoP" } else { "Bearer" }.into(),
        expires_in: client.access_token_lifetime,
        refresh_token,
        id_token,
        scope: Some(scopes.join(" ")),
    })
}
