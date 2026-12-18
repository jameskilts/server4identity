use crate::{
    crypto::{
        SigningAlgorithm, constant_time_eq, create_hash_claim, decode_jwt_header_unverified,
        random_handle, random_hex,
    },
    error::{Error, ProtocolError},
    http::HttpHeaders,
    models::{
        AccessTokenType, Client, GrantFilter, PersistedGrant, ReferenceTokenData,
        RefreshTokenData, Resources, Subject, TokenExpiration, TokenUsage, grant_types_store,
    },
    stores::{DpopReplayCache, PersistedGrantStore, ProfileDataContext, ProfileService, select_signing_key},
    util::now_unix,
    validation::{TokenScheme, validate_dpop_proof},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct TokenValidationResult {
    pub is_active: bool,
    pub issuer: String,
    pub client_id: String,
    pub subject_id: Option<String>,
    pub session_id: Option<String>,
    pub scopes: Vec<String>,
    pub audiences: Vec<String>,
    pub cnf_jkt: Option<String>,
    pub claims: BTreeMap<String, Value>,
    pub expires_at: Option<i64>,
    pub issued_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

pub struct AccessTokenRequest<'a> {
    pub issuer: &'a str,
    pub client: &'a Client,
    pub subject: Option<&'a Subject>,
    pub session_id: Option<&'a str>,
    pub resources: &'a Resources,
    pub scopes: &'a [String],
    pub resource_indicators: &'a [String],
    pub dpop_jkt: Option<&'a str>,
    pub include_static_audience: bool,
    pub access_token_jwt_type: &'a str,
    pub extra_claims: &'a BTreeMap<String, Value>,
    pub caller: &'a str,
}

pub struct IdentityTokenRequest<'a> {
    pub issuer: &'a str,
    pub client: &'a Client,
    pub subject: &'a Subject,
    pub session_id: Option<&'a str>,
    pub resources: &'a Resources,
    pub scopes: &'a [String],
    pub nonce: Option<&'a str>,
    pub state: Option<&'a str>,
    pub access_token: Option<&'a str>,
    pub authorization_code: Option<&'a str>,
    pub include_all_claims: bool,
}

pub async fn create_access_token(
    req: AccessTokenRequest<'_>,
    state_keys: &dyn crate::stores::SigningKeyStore,
    grants: &dyn PersistedGrantStore,
    profile: &dyn ProfileService,
) -> Result<(String, BTreeMap<String, Value>), Error> {
    let now = now_unix();
    let exp = now + req.client.access_token_lifetime;

    let mut audiences: BTreeSet<String> = if !req.resource_indicators.is_empty() {
        req.resource_indicators.iter().cloned().collect()
    } else {
        req.resources
            .api_resources
            .iter()
            .map(|r| r.resource_uri.clone().unwrap_or_else(|| r.name.clone()))
            .collect()
    };
    if req.include_static_audience && req.resource_indicators.is_empty() {
        let base = req.issuer.trim_end_matches('/');
        audiences.insert(format!("{base}/resources"));
    }

    let mut claims = Map::new();
    claims.insert("iss".into(), Value::String(req.issuer.into()));
    claims.insert("nbf".into(), Value::Number(now.into()));
    claims.insert("iat".into(), Value::Number(now.into()));
    claims.insert("exp".into(), Value::Number(exp.into()));
    claims.insert("client_id".into(), Value::String(req.client.client_id.clone()));

    if !audiences.is_empty() {
        let aud_vec: Vec<Value> = audiences.iter().cloned().map(Value::String).collect();
        if aud_vec.len() == 1 {
            claims.insert("aud".into(), aud_vec.into_iter().next().unwrap());
        } else {
            claims.insert("aud".into(), Value::Array(aud_vec));
        }
    }

    if !req.scopes.is_empty() {
        claims.insert("scope".into(), Value::String(req.scopes.join(" ")));
    }

    if req.client.include_jwt_id {
        claims.insert("jti".into(), Value::String(random_hex(16)));
    }

    if let Some(sid) = req.session_id {
        claims.insert("sid".into(), Value::String(sid.into()));
    }

    if let Some(jkt) = req.dpop_jkt {
        claims.insert("cnf".into(), json!({ "jkt": jkt }));
    }

    let mut stored_claims = BTreeMap::new();

    if let Some(sub) = req.subject {
        let subject_id = effective_subject_id(sub, req.client);
        claims.insert("sub".into(), Value::String(subject_id.clone()));
        claims.insert("auth_time".into(), Value::Number(sub.auth_time.into()));
        claims.insert("idp".into(), Value::String(sub.idp.clone()));
        claims.insert(
            "amr".into(),
            Value::Array(sub.amr.iter().cloned().map(Value::String).collect()),
        );

        let mut requested_claim_types = BTreeSet::new();
        for r in &req.resources.api_resources {
            for c in &r.user_claims {
                requested_claim_types.insert(c.clone());
            }
        }
        for s in &req.resources.api_scopes {
            for c in &s.user_claims {
                requested_claim_types.insert(c.clone());
            }
        }

        let ctx = ProfileDataContext {
            subject: sub.clone(),
            client: req.client.clone(),
            caller: req.caller.into(),
            requested_claim_types: requested_claim_types.into_iter().collect(),
            validated_scopes: req.scopes.to_vec(),
        };
        let profile_claims = profile.get_profile_data(&ctx).await?;
        for (k, v) in profile_claims {
            if !is_protocol_reserved_claim(&k) {
                stored_claims.insert(k.clone(), v.clone());
                claims.insert(k, v);
            }
        }
    }

    if req.subject.is_none() || req.client.always_send_client_claims {
        let prefix = req.client.client_claims_prefix.as_deref().unwrap_or("");
        for (k, v) in &req.client.claims {
            let key = format!("{prefix}{k}");
            if !is_protocol_reserved_claim(&key) {
                stored_claims.insert(key.clone(), v.clone());
                claims.insert(key, v.clone());
            }
        }
    }

    for (k, v) in req.extra_claims {
        if !is_protocol_reserved_claim(k) {
            stored_claims.insert(k.clone(), v.clone());
            claims.insert(k.clone(), v.clone());
        }
    }

    let token_str = match req.client.access_token_type {
        AccessTokenType::Jwt => {
            let mut allowed_algs = Vec::new();
            let api_algs: Vec<BTreeSet<SigningAlgorithm>> = req
                .resources
                .api_resources
                .iter()
                .filter(|r| !r.allowed_access_token_signing_algorithms.is_empty())
                .map(|r| {
                    r.allowed_access_token_signing_algorithms
                        .iter()
                        .copied()
                        .collect()
                })
                .collect();
            if let Some((first, rest)) = api_algs.split_first() {
                for alg in first {
                    if rest.iter().all(|s| s.contains(alg)) {
                        allowed_algs.push(*alg);
                    }
                }
            }
            let key = select_signing_key(state_keys, &allowed_algs).await?;
            key.sign_jwt(req.access_token_jwt_type, &Value::Object(claims))?
        }
        AccessTokenType::Reference => {
            let handle = random_handle(32);
            let data = ReferenceTokenData {
                creation_time: now,
                lifetime: req.client.access_token_lifetime,
                issuer: req.issuer.into(),
                client_id: req.client.client_id.clone(),
                audiences: audiences.into_iter().collect(),
                scopes: req.scopes.to_vec(),
                dpop_jkt: req.dpop_jkt.map(str::to_owned),
                subject: req.subject.cloned(),
                session_id: req.session_id.map(str::to_owned),
                claims: stored_claims.clone(),
            };
            let serialized = serde_json::to_string(&data)
                .map_err(|e| Error::Store(format!("reference token serialization failed: {e}")))?;
            grants
                .store(PersistedGrant {
                    key: handle.clone(),
                    grant_type: grant_types_store::REFERENCE_TOKEN.into(),
                    subject_id: req.subject.map(|s| s.subject_id.clone()),
                    session_id: req.session_id.map(str::to_owned),
                    client_id: req.client.client_id.clone(),
                    description: None,
                    creation_time: now,
                    expiration: Some(exp),
                    consumed_time: None,
                    data: serialized,
                })
                .await?;
            handle
        }
    };

    Ok((token_str, stored_claims))
}

pub async fn create_identity_token(
    req: IdentityTokenRequest<'_>,
    state_keys: &dyn crate::stores::SigningKeyStore,
    profile: &dyn ProfileService,
) -> Result<String, Error> {
    let key = select_signing_key(state_keys, &req.client.allowed_signing_algorithms).await?;
    let now = now_unix();
    let exp = now + req.client.identity_token_lifetime;
    let sub_id = effective_subject_id(req.subject, req.client);

    let mut claims = Map::new();
    claims.insert("iss".into(), Value::String(req.issuer.into()));
    claims.insert("sub".into(), Value::String(sub_id));
    claims.insert("aud".into(), Value::String(req.client.client_id.clone()));
    claims.insert("nbf".into(), Value::Number(now.into()));
    claims.insert("iat".into(), Value::Number(now.into()));
    claims.insert("exp".into(), Value::Number(exp.into()));
    claims.insert("auth_time".into(), Value::Number(req.subject.auth_time.into()));
    claims.insert("idp".into(), Value::String(req.subject.idp.clone()));
    claims.insert(
        "amr".into(),
        Value::Array(req.subject.amr.iter().cloned().map(Value::String).collect()),
    );

    if let Some(nonce) = req.nonce {
        claims.insert("nonce".into(), Value::String(nonce.into()));
    }
    if let Some(sid) = req.session_id {
        claims.insert("sid".into(), Value::String(sid.into()));
    }
    if let Some(at) = req.access_token {
        claims.insert(
            "at_hash".into(),
            Value::String(create_hash_claim(at, key.alg())),
        );
    }
    if let Some(code) = req.authorization_code {
        claims.insert(
            "c_hash".into(),
            Value::String(create_hash_claim(code, key.alg())),
        );
    }
    if let Some(st) = req.state {
        claims.insert(
            "s_hash".into(),
            Value::String(create_hash_claim(st, key.alg())),
        );
    }

    if req.include_all_claims || req.client.always_include_user_claims_in_id_token {
        let mut requested = BTreeSet::new();
        for id_res in &req.resources.identity_resources {
            for c in &id_res.user_claims {
                requested.insert(c.clone());
            }
        }
        let ctx = ProfileDataContext {
            subject: req.subject.clone(),
            client: req.client.clone(),
            caller: "ClaimsProviderIdentityToken".into(),
            requested_claim_types: requested.into_iter().collect(),
            validated_scopes: req.scopes.to_vec(),
        };
        let profile_claims = profile.get_profile_data(&ctx).await?;
        for (k, v) in profile_claims {
            if !is_protocol_reserved_claim(&k) {
                claims.insert(k, v);
            }
        }
    }

    key.sign_jwt("JWT", &Value::Object(claims))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtKind {
    AccessToken,
    IdToken,
}

/// Creates a JARM (JWT Secured Authorization Response Mode) signed response JWT.
pub async fn create_jarm_token(
    issuer: &str,
    client: &Client,
    params: &[(String, String)],
    state_keys: &dyn crate::stores::SigningKeyStore,
) -> Result<String, Error> {
    let key = select_signing_key(state_keys, &client.allowed_signing_algorithms).await?;
    let now = now_unix();
    let mut claims = Map::new();
    for (k, v) in params {
        if k == "expires_in"
            && let Ok(n) = v.parse::<i64>()
        {
            claims.insert(k.clone(), Value::Number(n.into()));
            continue;
        }
        claims.insert(k.clone(), Value::String(v.clone()));
    }
    claims.insert("iss".into(), Value::String(issuer.into()));
    claims.insert("aud".into(), Value::String(client.client_id.clone()));
    claims.insert("iat".into(), Value::Number(now.into()));
    claims.insert("exp".into(), Value::Number((now + 300).into()));
    key.sign_jwt("JWT", &Value::Object(claims))
}

pub async fn create_logout_token(
    issuer: &str,
    client: &Client,
    subject_id: Option<&str>,
    session_id: Option<&str>,
    state_keys: &dyn crate::stores::SigningKeyStore,
) -> Result<String, Error> {
    if subject_id.is_none() && session_id.is_none() {
        return Err(Error::Config(
            "back-channel logout token requires subject_id or session_id".into(),
        ));
    }
    let key = select_signing_key(state_keys, &client.allowed_signing_algorithms).await?;
    let now = now_unix();
    let exp = now + client.identity_token_lifetime;

    let mut claims = Map::new();
    claims.insert("iss".into(), Value::String(issuer.into()));
    claims.insert("aud".into(), Value::String(client.client_id.clone()));
    claims.insert("iat".into(), Value::Number(now.into()));
    claims.insert("exp".into(), Value::Number(exp.into()));
    claims.insert("jti".into(), Value::String(random_hex(16)));
    if let Some(sub) = subject_id {
        claims.insert("sub".into(), Value::String(sub.into()));
    }
    if let Some(sid) = session_id {
        claims.insert("sid".into(), Value::String(sid.into()));
    }
    let mut events = Map::new();
    events.insert(
        "http://schemas.openid.net/event/backchannel-logout".into(),
        Value::Object(Map::new()),
    );
    claims.insert("events".into(), Value::Object(events));

    key.sign_jwt("logout+jwt", &Value::Object(claims))
}

#[allow(clippy::too_many_arguments)]
pub async fn create_refresh_token(
    client: &Client,
    subject: &Subject,
    session_id: Option<&str>,
    scopes: &[String],
    resources: &[String],
    dpop_jkt: Option<&str>,
    access_token_claims: &BTreeMap<String, Value>,
    grants: &dyn PersistedGrantStore,
) -> Result<String, Error> {
    let now = now_unix();
    let lifetime = match client.refresh_token_expiration {
        TokenExpiration::Absolute => client.absolute_refresh_token_lifetime,
        TokenExpiration::Sliding => client
            .sliding_refresh_token_lifetime
            .min(client.absolute_refresh_token_lifetime),
    };
    let absolute_exp = now + client.absolute_refresh_token_lifetime;
    let exp = (now + lifetime).min(absolute_exp);

    let handle = random_handle(32);
    let data = RefreshTokenData {
        creation_time: now,
        lifetime,
        absolute_expiration: absolute_exp,
        client_id: client.client_id.clone(),
        subject: subject.clone(),
        session_id: session_id.map(str::to_owned),
        scopes: scopes.to_vec(),
        resources: resources.to_vec(),
        dpop_jkt: dpop_jkt.map(str::to_owned),
        access_token_claims: access_token_claims.clone(),
        version: 1,
    };

    let serialized = serde_json::to_string(&data)
        .map_err(|e| Error::Store(format!("refresh token serialization failed: {e}")))?;

    grants
        .store(PersistedGrant {
            key: handle.clone(),
            grant_type: grant_types_store::REFRESH_TOKEN.into(),
            subject_id: Some(subject.subject_id.clone()),
            session_id: session_id.map(str::to_owned),
            client_id: client.client_id.clone(),
            description: None,
            creation_time: now,
            expiration: Some(exp),
            consumed_time: None,
            data: serialized,
        })
        .await?;

    Ok(handle)
}

pub struct LoadedRefreshToken {
    pub grant: PersistedGrant,
    pub data: RefreshTokenData,
}

pub async fn load_refresh_token(
    handle: &str,
    client: &Client,
    grants: &dyn PersistedGrantStore,
) -> Result<LoadedRefreshToken, ProtocolError> {
    let grant = grants
        .get(handle)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
        .ok_or_else(|| ProtocolError::invalid_grant("invalid refresh token"))?;

    if grant.grant_type != grant_types_store::REFRESH_TOKEN {
        return Err(ProtocolError::invalid_grant("invalid refresh token"));
    }
    if grant.client_id != client.client_id {
        return Err(ProtocolError::invalid_grant("refresh token belongs to another client"));
    }

    // RFC 9700 §4.14.2: Replay of an already-rotated OneTimeOnly token revokes the token family
    if grant.consumed_time.is_some() {
        let _ = grants
            .remove_all(&GrantFilter {
                subject_id: grant.subject_id.clone(),
                client_id: Some(client.client_id.clone()),
                ..Default::default()
            })
            .await;
        return Err(ProtocolError::invalid_grant("refresh token reuse detected"));
    }

    let now = now_unix();
    if grant.expiration.is_some_and(|exp| exp <= now) {
        let _ = grants.remove(handle).await;
        return Err(ProtocolError::invalid_grant("refresh token has expired"));
    }

    let data: RefreshTokenData = serde_json::from_str(&grant.data)
        .map_err(|_| ProtocolError::invalid_grant("corrupt refresh token"))?;
    if data.absolute_expiration <= now {
        let _ = grants.remove(handle).await;
        return Err(ProtocolError::invalid_grant("refresh token has expired"));
    }

    Ok(LoadedRefreshToken { grant, data })
}

pub async fn rotate_refresh_token(
    handle: &str,
    grant: PersistedGrant,
    mut data: RefreshTokenData,
    client: &Client,
    grants: &dyn PersistedGrantStore,
) -> Result<String, ProtocolError> {
    let now = now_unix();
    let new_handle = match client.refresh_token_usage {
        TokenUsage::OneTimeOnly => {
            let Some(mut consumed) = grants
                .consume(handle)
                .await
                .map_err(|e| ProtocolError::server_error(e.to_string()))?
            else {
                let _ = grants
                    .remove_all(&GrantFilter {
                        subject_id: grant.subject_id,
                        client_id: Some(client.client_id.clone()),
                        ..Default::default()
                    })
                    .await;
                return Err(ProtocolError::invalid_grant("refresh token reuse detected"));
            };
            consumed.consumed_time = Some(now);
            let _ = grants.store(consumed).await;
            random_handle(32)
        }
        TokenUsage::ReUse => handle.to_owned(),
    };

    let new_exp = match client.refresh_token_expiration {
        TokenExpiration::Absolute => data.absolute_expiration,
        TokenExpiration::Sliding => {
            (now + client.sliding_refresh_token_lifetime).min(data.absolute_expiration)
        }
    };

    data.version = data.version.saturating_add(1);
    let serialized = serde_json::to_string(&data)
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;

    let updated_grant = PersistedGrant {
        key: new_handle.clone(),
        grant_type: grant_types_store::REFRESH_TOKEN.into(),
        subject_id: Some(data.subject.subject_id.clone()),
        session_id: data.session_id.clone(),
        client_id: client.client_id.clone(),
        description: None,
        creation_time: grant.creation_time,
        expiration: Some(new_exp),
        consumed_time: None,
        data: serialized,
    };

    grants
        .store(updated_grant)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;

    Ok(new_handle)
}

pub async fn revoke_tokens_for_session(
    subject_id: Option<&str>,
    session_id: Option<&str>,
    grants: &dyn PersistedGrantStore,
) -> Result<(), Error> {
    if let Some(sid) = session_id {
        grants
            .remove_all(&GrantFilter {
                session_id: Some(sid.to_owned()),
                ..Default::default()
            })
            .await?;
    } else if let Some(sub) = subject_id {
        grants
            .remove_all(&GrantFilter {
                subject_id: Some(sub.to_owned()),
                ..Default::default()
            })
            .await?;
    }
    Ok(())
}

pub async fn validate_access_token(
    token: &str,
    expected_issuer: &str,
    keys: &dyn crate::stores::SigningKeyStore,
    grants: &dyn PersistedGrantStore,
    clients: &dyn crate::stores::ClientStore,
) -> Result<TokenValidationResult, ProtocolError> {
    validate_access_token_with_typ(token, expected_issuer, "at+jwt", keys, grants, clients).await
}

pub async fn validate_access_token_with_typ(
    token: &str,
    expected_issuer: &str,
    expected_at_typ: &str,
    keys: &dyn crate::stores::SigningKeyStore,
    grants: &dyn PersistedGrantStore,
    clients: &dyn crate::stores::ClientStore,
) -> Result<TokenValidationResult, ProtocolError> {
    if token.contains('.') {
        validate_jwt_with_kind(
            token,
            expected_issuer,
            true,
            JwtKind::AccessToken,
            Some(expected_at_typ),
            keys,
            clients,
        )
        .await
    } else {
        let grant = grants
            .get(token)
            .await
            .map_err(|e| ProtocolError::server_error(e.to_string()))?
            .ok_or_else(|| ProtocolError::invalid_token("invalid reference token"))?;
        if grant.grant_type != grant_types_store::REFERENCE_TOKEN {
            return Err(ProtocolError::invalid_token("invalid reference token"));
        }
        let now = now_unix();
        if grant.expiration.is_some_and(|exp| exp <= now) {
            return Err(ProtocolError::invalid_token("token expired"));
        }
        let data: ReferenceTokenData = serde_json::from_str(&grant.data)
            .map_err(|_| ProtocolError::invalid_token("corrupt reference token"))?;
        if data.issuer != expected_issuer {
            return Err(ProtocolError::invalid_token("invalid token issuer"));
        }
        let client = clients
            .find_client_by_id(&data.client_id)
            .await
            .map_err(|e| ProtocolError::server_error(e.to_string()))?;
        if !client.is_some_and(|c| c.enabled) {
            return Err(ProtocolError::invalid_token("client disabled or unknown"));
        }

        let mut claims = data.claims.clone();
        claims.insert("iss".into(), Value::String(data.issuer.clone()));
        claims.insert("client_id".into(), Value::String(data.client_id.clone()));
        if let Some(sub) = &data.subject {
            claims.insert("sub".into(), Value::String(sub.subject_id.clone()));
        }
        if let Some(sid) = &data.session_id {
            claims.insert("sid".into(), Value::String(sid.clone()));
        }
        if let Some(jkt) = &data.dpop_jkt {
            claims.insert("cnf".into(), json!({ "jkt": jkt }));
        }
        let iat = data.creation_time;
        let exp = iat + data.lifetime;
        claims.insert("iat".into(), Value::Number(iat.into()));
        claims.insert("exp".into(), Value::Number(exp.into()));
        if !data.audiences.is_empty() {
            claims.insert(
                "aud".into(),
                Value::Array(data.audiences.iter().cloned().map(Value::String).collect()),
            );
        }

        Ok(TokenValidationResult {
            is_active: true,
            issuer: data.issuer,
            client_id: data.client_id,
            subject_id: data.subject.map(|s| s.subject_id),
            session_id: data.session_id,
            scopes: data.scopes,
            audiences: data.audiences,
            cnf_jkt: data.dpop_jkt,
            claims,
            expires_at: Some(exp),
            issued_at: Some(iat),
        })
    }
}

/// Validates an incoming Bearer or DPoP-bound access token on a protected endpoint.
#[allow(clippy::too_many_arguments)]
pub async fn validate_presented_access_token(
    scheme: TokenScheme,
    token: &str,
    headers: &HttpHeaders,
    method: &str,
    htu: &str,
    expected_issuer: &str,
    keys: &dyn crate::stores::SigningKeyStore,
    grants: &dyn PersistedGrantStore,
    clients: &dyn crate::stores::ClientStore,
    replay_cache: &DpopReplayCache,
    clock_skew_seconds: i64,
) -> Result<TokenValidationResult, ProtocolError> {
    validate_presented_access_token_with_typ(
        scheme,
        token,
        headers,
        method,
        htu,
        expected_issuer,
        "at+jwt",
        keys,
        grants,
        clients,
        replay_cache,
        clock_skew_seconds,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn validate_presented_access_token_with_typ(
    scheme: TokenScheme,
    token: &str,
    headers: &HttpHeaders,
    method: &str,
    htu: &str,
    expected_issuer: &str,
    expected_at_typ: &str,
    keys: &dyn crate::stores::SigningKeyStore,
    grants: &dyn PersistedGrantStore,
    clients: &dyn crate::stores::ClientStore,
    replay_cache: &DpopReplayCache,
    clock_skew_seconds: i64,
) -> Result<TokenValidationResult, ProtocolError> {
    let validation = validate_access_token_with_typ(
        token,
        expected_issuer,
        expected_at_typ,
        keys,
        grants,
        clients,
    )
    .await?;
    if let Some(expected_jkt) = &validation.cnf_jkt {
        if scheme != TokenScheme::DPoP {
            return Err(ProtocolError::invalid_dpop_token(
                "DPoP-bound token requires Authorization: DPoP scheme",
            ));
        }
        let proof = validate_dpop_proof(
            headers,
            method,
            htu,
            Some(token),
            false,
            true,
            replay_cache,
            clock_skew_seconds,
        )?
        .ok_or_else(|| ProtocolError::invalid_dpop_token("missing DPoP proof header"))?;
        if !constant_time_eq(proof.jkt.as_bytes(), expected_jkt.as_bytes()) {
            return Err(ProtocolError::invalid_dpop_token(
                "DPoP proof key thumbprint does not match token cnf.jkt",
            ));
        }
    } else if scheme == TokenScheme::DPoP {
        return Err(ProtocolError::invalid_dpop_token(
            "token is not sender-constrained with cnf.jkt",
        ));
    }
    Ok(validation)
}

pub async fn validate_jwt(
    token: &str,
    expected_issuer: &str,
    validate_lifetime: bool,
    keys: &dyn crate::stores::SigningKeyStore,
    clients: &dyn crate::stores::ClientStore,
) -> Result<TokenValidationResult, ProtocolError> {
    validate_jwt_with_kind(
        token,
        expected_issuer,
        validate_lifetime,
        JwtKind::IdToken,
        None,
        keys,
        clients,
    )
    .await
}

pub async fn validate_jwt_with_kind(
    token: &str,
    expected_issuer: &str,
    validate_lifetime: bool,
    expected_kind: JwtKind,
    expected_at_typ: Option<&str>,
    keys: &dyn crate::stores::SigningKeyStore,
    clients: &dyn crate::stores::ClientStore,
) -> Result<TokenValidationResult, ProtocolError> {
    let header = decode_jwt_header_unverified(token)
        .map_err(|e| ProtocolError::invalid_token(e.to_string()))?;
    let typ_lower = header.typ.as_deref().unwrap_or("").to_ascii_lowercase();
    match expected_kind {
        JwtKind::AccessToken => {
            let expected = expected_at_typ.unwrap_or("at+jwt").to_ascii_lowercase();
            let app_expected = format!("application/{expected}");
            if typ_lower != expected && typ_lower != app_expected {
                return Err(ProtocolError::invalid_token(
                    "invalid access token typ header",
                ));
            }
        }
        JwtKind::IdToken => {
            if matches!(
                typ_lower.as_str(),
                "at+jwt" | "application/at+jwt" | "logout+jwt" | "dpop+jwt" | "oauth-authz-req+jwt"
            ) {
                return Err(ProtocolError::invalid_token("invalid id_token typ header"));
            }
        }
    }

    let all_keys = keys
        .get_signing_keys()
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;

    let mut verified_claims = None;
    for key in &all_keys {
        if let Some(kid) = &header.kid
            && key.kid() != kid
        {
            continue;
        }
        if let Ok((_hdr, claims)) = key.public_jwk().verify_jwt(token) {
            verified_claims = Some(claims);
            break;
        }
    }

    let claims_val = verified_claims
        .ok_or_else(|| ProtocolError::invalid_token("token signature verification failed"))?;
    let obj = claims_val
        .as_object()
        .ok_or_else(|| ProtocolError::invalid_token("invalid JWT payload"))?;

    if obj.contains_key("events") {
        return Err(ProtocolError::invalid_token(
            "logout token cannot be used as an access or identity token",
        ));
    }

    let iss = obj
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError::invalid_token("missing iss claim"))?;
    if iss != expected_issuer {
        return Err(ProtocolError::invalid_token("invalid issuer"));
    }

    let now = now_unix();
    let exp = obj.get("exp").and_then(Value::as_i64);
    let nbf = obj.get("nbf").and_then(Value::as_i64);
    let iat = obj.get("iat").and_then(Value::as_i64);

    if validate_lifetime {
        if exp.is_none_or(|e| e <= now) {
            return Err(ProtocolError::invalid_token("token expired"));
        }
        if nbf.is_some_and(|n| n > now + 60) {
            return Err(ProtocolError::invalid_token("token not yet valid"));
        }
    }

    let audiences = match obj.get("aud") {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };

    let client_id = match expected_kind {
        JwtKind::AccessToken => obj
            .get("client_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProtocolError::invalid_token("access token missing client_id"))?
            .to_owned(),
        JwtKind::IdToken => obj
            .get("client_id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| audiences.first().cloned())
            .unwrap_or_default(),
    };

    if !client_id.is_empty() {
        let client = clients
            .find_client_by_id(&client_id)
            .await
            .map_err(|e| ProtocolError::server_error(e.to_string()))?;
        if !client.is_some_and(|c| c.enabled) {
            return Err(ProtocolError::invalid_token("client disabled or unknown"));
        }
    }

    let scopes = match obj.get("scope") {
        Some(Value::String(s)) => s.split_whitespace().map(str::to_owned).collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };

    let cnf_jkt = obj
        .get("cnf")
        .and_then(Value::as_object)
        .and_then(|c| c.get("jkt"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    let subject_id = obj.get("sub").and_then(Value::as_str).map(str::to_owned);
    let session_id = obj.get("sid").and_then(Value::as_str).map(str::to_owned);
    let claims = obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect();

    Ok(TokenValidationResult {
        is_active: true,
        issuer: iss.to_owned(),
        client_id,
        subject_id,
        session_id,
        scopes,
        audiences,
        cnf_jkt,
        claims,
        expires_at: exp,
        issued_at: iat,
    })
}

pub fn effective_subject_id(subject: &Subject, client: &Client) -> String {
    if let Some(salt) = &client.pairwise_subject_salt {
        let combined = format!("{}{}", subject.subject_id, salt);
        crate::crypto::sha256_base64url(&combined)
    } else {
        subject.subject_id.clone()
    }
}

fn is_protocol_reserved_claim(claim: &str) -> bool {
    matches!(
        claim,
        "iss" | "sub" | "aud" | "exp" | "nbf" | "iat" | "jti" | "auth_time" | "nonce" | "at_hash" | "c_hash" | "s_hash" | "sid" | "idp" | "amr" | "client_id" | "scope" | "cnf"
    )
}
