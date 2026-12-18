use crate::{
    crypto::decode_jwt_header_unverified,
    error::ProtocolError,
    models::{Client, GrantType, Resources, SecretKind},
    stores::{ClientStore, ResourceStore},
};
use axum::http::{HeaderMap, header};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::Utc;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeRequirement {
    None,
    ResourceOnly,
    IdentityOnly,
    Identity,
}

#[derive(Debug, Clone)]
pub struct ParsedResponseType {
    pub normalized: String,
    pub grant_type: GrantType,
    pub scope_requirement: ScopeRequirement,
    pub has_code: bool,
    pub has_token: bool,
    pub has_id_token: bool,
}

/// Normalizes whitespace-separated `response_type` tokens (RFC 6749 / OIDC Core).
pub fn parse_response_type(raw: &str) -> Option<ParsedResponseType> {
    let mut parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }
    parts.sort_unstable();
    let normalized = parts.join(" ");
    match normalized.as_str() {
        "code" => Some(ParsedResponseType {
            normalized,
            grant_type: GrantType::AuthorizationCode,
            scope_requirement: ScopeRequirement::None,
            has_code: true,
            has_token: false,
            has_id_token: false,
        }),
        "token" => Some(ParsedResponseType {
            normalized,
            grant_type: GrantType::Implicit,
            scope_requirement: ScopeRequirement::ResourceOnly,
            has_code: false,
            has_token: true,
            has_id_token: false,
        }),
        "id_token" => Some(ParsedResponseType {
            normalized,
            grant_type: GrantType::Implicit,
            scope_requirement: ScopeRequirement::IdentityOnly,
            has_code: false,
            has_token: false,
            has_id_token: true,
        }),
        "id_token token" => Some(ParsedResponseType {
            normalized,
            grant_type: GrantType::Implicit,
            scope_requirement: ScopeRequirement::Identity,
            has_code: false,
            has_token: true,
            has_id_token: true,
        }),
        "code id_token" => Some(ParsedResponseType {
            normalized,
            grant_type: GrantType::Hybrid,
            scope_requirement: ScopeRequirement::Identity,
            has_code: true,
            has_token: false,
            has_id_token: true,
        }),
        "code token" => Some(ParsedResponseType {
            normalized,
            grant_type: GrantType::Hybrid,
            scope_requirement: ScopeRequirement::Identity,
            has_code: true,
            has_token: true,
            has_id_token: false,
        }),
        "code id_token token" => Some(ParsedResponseType {
            normalized,
            grant_type: GrantType::Hybrid,
            scope_requirement: ScopeRequirement::Identity,
            has_code: true,
            has_token: true,
            has_id_token: true,
        }),
        _ => None,
    }
}

/// Extracts and validates client credentials using Basic auth, POST form body, or `private_key_jwt` (RFC 7523).
pub async fn authenticate_client(
    headers: &HeaderMap,
    form: &HashMap<String, String>,
    clients: &dyn ClientStore,
    expected_audience_uris: &[String],
) -> Result<Client, ProtocolError> {
    let basic = parse_basic_auth(headers)?;
    let form_client_id = form.get("client_id").filter(|s| !s.is_empty()).cloned();
    let form_secret = form.get("client_secret").filter(|s| !s.is_empty()).cloned();
    let assertion_type = form.get("client_assertion_type").map(String::as_str);
    let assertion = form.get("client_assertion").filter(|s| !s.is_empty());

    let mut auth_methods = 0u8;
    if basic.is_some() {
        auth_methods += 1;
    }
    if form_secret.is_some() {
        auth_methods += 1;
    }
    if assertion.is_some() {
        auth_methods += 1;
    }
    if auth_methods > 1 {
        return Err(ProtocolError::invalid_client(
            "multiple client authentication methods provided",
        ));
    }

    let now = Utc::now();

    if let Some(jwt) = assertion {
        if assertion_type != Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer") {
            return Err(ProtocolError::invalid_client(
                "unsupported client_assertion_type",
            ));
        }
        let (_hdr, unverified_payload) = parse_jwt_unverified_payload(jwt)?;
        let sub = unverified_payload
            .get("sub")
            .and_then(Value::as_str)
            .ok_or_else(|| ProtocolError::invalid_client("client assertion missing sub"))?;
        let iss = unverified_payload
            .get("iss")
            .and_then(Value::as_str)
            .ok_or_else(|| ProtocolError::invalid_client("client assertion missing iss"))?;
        if sub != iss {
            return Err(ProtocolError::invalid_client(
                "client assertion iss and sub must match",
            ));
        }
        if let Some(cid) = &form_client_id
            && cid != sub
        {
            return Err(ProtocolError::invalid_client(
                "client_id does not match client assertion sub",
            ));
        }

        let client = clients
            .find_client_by_id(sub)
            .await
            .map_err(|e| ProtocolError::server_error(e.to_string()))?
            .filter(|c| c.enabled)
            .ok_or_else(|| ProtocolError::invalid_client("unknown or disabled client"))?;

        let mut verified = None;
        let hdr = decode_jwt_header_unverified(jwt)
            .map_err(|_| ProtocolError::invalid_client("invalid client assertion header"))?;
        for secret in &client.client_secrets {
            if secret.is_expired(now) {
                continue;
            }
            if let SecretKind::Jwk(jwk) = &secret.kind {
                if let (Some(tok_kid), Some(key_kid)) = (&hdr.kid, &jwk.kid)
                    && tok_kid != key_kid
                {
                    continue;
                }
                if let Ok((_, payload)) = jwk.verify_jwt(jwt) {
                    verified = Some(payload);
                    break;
                }
            }
        }

        let payload = verified.ok_or_else(|| {
            ProtocolError::invalid_client("client assertion signature verification failed")
        })?;
        let exp = payload
            .get("exp")
            .and_then(Value::as_i64)
            .ok_or_else(|| ProtocolError::invalid_client("client assertion missing exp"))?;
        if exp <= now.timestamp() {
            return Err(ProtocolError::invalid_client("client assertion expired"));
        }

        let aud_valid = match payload.get("aud") {
            Some(Value::String(s)) => expected_audience_uris.iter().any(|a| a == s),
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .any(|s| expected_audience_uris.iter().any(|a| a == s)),
            _ => false,
        };
        if !aud_valid {
            return Err(ProtocolError::invalid_client(
                "client assertion audience invalid",
            ));
        }
        return Ok(client);
    }

    let (client_id, secret_opt) = match (basic, form_client_id, form_secret) {
        (Some((id, _sec)), Some(fid), _) if id != fid => {
            return Err(ProtocolError::invalid_client(
                "mismatched client_id between Authorization header and body",
            ));
        }
        (Some((id, sec)), _, _) => (id, Some(sec)),
        (None, Some(id), sec) => (id, sec),
        (None, None, _) => {
            return Err(ProtocolError::invalid_client("missing client credentials"));
        }
    };

    let client = clients
        .find_client_by_id(&client_id)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
        .filter(|c| c.enabled)
        .ok_or_else(|| ProtocolError::invalid_client("unknown or disabled client"))?;

    if client.require_client_secret {
        let Some(candidate) = secret_opt else {
            return Err(ProtocolError::invalid_client("client_secret is required"));
        };
        let valid = client
            .client_secrets
            .iter()
            .any(|s| s.verify_shared_secret(&candidate, now));
        if !valid {
            return Err(ProtocolError::invalid_client("invalid client_secret"));
        }
    }

    Ok(client)
}

/// Authenticates an `ApiResource` for `/connect/introspect` using Basic or POST form credentials.
pub async fn authenticate_api_resource(
    headers: &HeaderMap,
    form: &HashMap<String, String>,
    resources: &dyn ResourceStore,
) -> Result<crate::models::ApiResource, ProtocolError> {
    let (name, secret) = if let Some((id, sec)) = parse_basic_auth(headers)? {
        (id, sec)
    } else if let (Some(id), Some(sec)) = (
        form.get("client_id").filter(|s| !s.is_empty()),
        form.get("client_secret").filter(|s| !s.is_empty()),
    ) {
        (id.clone(), sec.clone())
    } else {
        return Err(ProtocolError::invalid_client(
            "missing API resource credentials",
        ));
    };

    let api = resources
        .find_api_resource_by_name(&name)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?
        .ok_or_else(|| ProtocolError::invalid_client("unknown or disabled API resource"))?;

    let now = Utc::now();
    if !api
        .api_secrets
        .iter()
        .any(|s| s.verify_shared_secret(&secret, now))
    {
        return Err(ProtocolError::invalid_client("invalid API resource secret"));
    }

    Ok(api)
}

fn parse_basic_auth(headers: &HeaderMap) -> Result<Option<(String, String)>, ProtocolError> {
    let Some(raw_val) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let val = raw_val
        .to_str()
        .map_err(|_| ProtocolError::invalid_client("invalid Authorization header"))?;
    let Some(b64) = val
        .strip_prefix("Basic ")
        .or_else(|| val.strip_prefix("basic "))
    else {
        return Ok(None);
    };
    let decoded = STANDARD
        .decode(b64.trim())
        .map_err(|_| ProtocolError::invalid_client("invalid Basic auth base64"))?;
    let s = String::from_utf8(decoded)
        .map_err(|_| ProtocolError::invalid_client("invalid Basic auth UTF-8"))?;
    let (raw_id, raw_secret) = s
        .split_once(':')
        .ok_or_else(|| ProtocolError::invalid_client("malformed Basic auth credentials"))?;

    // RFC 6749 §2.3.1: client_id and client_secret in Basic auth are application/x-www-form-urlencoded
    let id = url_decode_form_component(raw_id);
    let secret = url_decode_form_component(raw_secret);
    if id.is_empty() {
        return Err(ProtocolError::invalid_client("empty client_id in Basic auth"));
    }
    Ok(Some((id, secret)))
}

fn url_decode_form_component(s: &str) -> String {
    form_urlencoded::parse(s.as_bytes())
        .map(|(k, v)| {
            if v.is_empty() {
                k.into_owned()
            } else {
                format!("{k}={v}")
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn parse_jwt_unverified_payload(token: &str) -> Result<(String, Value), ProtocolError> {
    let mut parts = token.split('.');
    let hdr = parts
        .next()
        .ok_or_else(|| ProtocolError::invalid_client("malformed client assertion"))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| ProtocolError::invalid_client("malformed client assertion"))?;
    let _sig = parts
        .next()
        .ok_or_else(|| ProtocolError::invalid_client("malformed client assertion"))?;
    if parts.next().is_some() {
        return Err(ProtocolError::invalid_client("malformed client assertion"));
    }
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| ProtocolError::invalid_client("invalid client assertion payload encoding"))?;
    let payload: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| ProtocolError::invalid_client("invalid client assertion payload JSON"))?;
    Ok((hdr.to_owned(), payload))
}

pub async fn validate_scopes(
    requested_raw: Option<&str>,
    client: &Client,
    resources: &dyn ResourceStore,
    allow_empty_as_all_allowed: bool,
) -> Result<(Vec<String>, Resources), ProtocolError> {
    let requested: Vec<String> = match requested_raw {
        Some(raw) if !raw.trim().is_empty() => {
            let mut seen = HashSet::new();
            raw.split_whitespace()
                .filter(|s| seen.insert(*s))
                .map(str::to_owned)
                .collect()
        }
        _ if allow_empty_as_all_allowed => {
            let mut scopes = client.allowed_scopes.clone();
            if !client.allow_offline_access {
                scopes.retain(|s| s != "offline_access");
            }
            scopes
        }
        _ => return Err(ProtocolError::invalid_scope("scope parameter is missing")),
    };

    if requested.is_empty() {
        return Err(ProtocolError::invalid_scope("no scopes requested"));
    }

    let mut offline_access = false;
    let mut non_offline = Vec::new();
    for scope in &requested {
        if scope == "offline_access" {
            if !client.allow_offline_access {
                return Err(ProtocolError::invalid_scope(
                    "client is not allowed to request offline_access",
                ));
            }
            offline_access = true;
            continue;
        }
        if !client.allowed_scopes.contains(scope) {
            return Err(ProtocolError::invalid_scope(format!(
                "scope '{scope}' is not allowed for client"
            )));
        }
        non_offline.push(scope.clone());
    }

    let id_resources = resources
        .find_identity_resources_by_scope(&non_offline)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;
    let api_scopes = resources
        .find_api_scopes_by_name(&non_offline)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;
    let api_resources = resources
        .find_api_resources_by_scope(&non_offline)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;

    let valid_names: HashSet<&str> = id_resources
        .iter()
        .map(|r| r.name.as_str())
        .chain(api_scopes.iter().map(|s| s.name.as_str()))
        .collect();

    for scope in &non_offline {
        if !valid_names.contains(scope.as_str()) {
            return Err(ProtocolError::invalid_scope(format!(
                "unknown or disabled scope '{scope}'"
            )));
        }
    }

    Ok((
        requested,
        Resources {
            identity_resources: id_resources,
            api_resources,
            api_scopes,
            offline_access,
        },
    ))
}

pub fn extract_bearer_token(
    headers: &HeaderMap,
    form: Option<&HashMap<String, String>>,
) -> Result<String, ProtocolError> {
    if let Some(auth) = headers.get(header::AUTHORIZATION) {
        let s = auth
            .to_str()
            .map_err(|_| ProtocolError::invalid_token("invalid Authorization header"))?;
        if let Some(tok) = s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")) {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_owned());
            }
        }
    }
    if let Some(f) = form
        && let Some(tok) = f.get("access_token")
        && !tok.trim().is_empty()
    {
        return Ok(tok.trim().to_owned());
    }
    Err(ProtocolError::invalid_token("missing bearer access token"))
}
