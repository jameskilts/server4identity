use crate::{
    crypto::{Jwk, SigningAlgorithm, constant_time_eq, decode_jwt_header_unverified, sha256_base64url},
    error::ProtocolError,
    http::HttpHeaders,
    models::{Client, DPoPProofInfo, GrantType, Resources, SecretKind},
    stores::{ClientStore, DpopReplayCache, ResourceStore},
    util::{
        b64_decode, b64url_decode, is_valid_absolute_uri_no_fragment, now_unix,
        strip_query_and_fragment, url_decode,
    },
};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    str::FromStr,
};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenScheme {
    Bearer,
    DPoP,
}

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

/// Extracts and validates client credentials via Basic auth, POST form, or `private_key_jwt` (RFC 7523).
pub async fn authenticate_client(
    headers: &HttpHeaders,
    form: &HashMap<String, String>,
    clients: &dyn ClientStore,
    expected_audience_uris: &[String],
    replay_cache: &DpopReplayCache,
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

    let now = now_unix();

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
        if let Some(typ) = &hdr.typ {
            let lower = typ.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "dpop+jwt" | "oauth-authz-req+jwt" | "logout+jwt" | "at+jwt" | "application/at+jwt"
            ) {
                return Err(ProtocolError::invalid_client(
                    "forbidden typ header on client assertion",
                ));
            }
        }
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
        if exp <= now {
            return Err(ProtocolError::invalid_client("client assertion expired"));
        }
        if exp - now > 600 {
            return Err(ProtocolError::invalid_client(
                "client assertion lifetime exceeds maximum 600 seconds",
            ));
        }
        if let Some(nbf) = payload.get("nbf").and_then(Value::as_i64)
            && nbf > now + 60
        {
            return Err(ProtocolError::invalid_client(
                "client assertion not yet valid",
            ));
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

        let jti = payload
            .get("jti")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProtocolError::invalid_client("client assertion missing jti"))?;
        if !replay_cache.check_and_record_assertion_jti(
            &client.client_id,
            jti,
            now,
            (exp - now).clamp(60, 600),
        ) {
            return Err(ProtocolError::invalid_client(
                "client assertion jti replay detected",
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

pub async fn authenticate_api_resource(
    headers: &HttpHeaders,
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

    let now = now_unix();
    if !api
        .api_secrets
        .iter()
        .any(|s| s.verify_shared_secret(&secret, now))
    {
        return Err(ProtocolError::invalid_client("invalid API resource secret"));
    }

    Ok(api)
}

fn parse_basic_auth(headers: &HttpHeaders) -> Result<Option<(String, String)>, ProtocolError> {
    let Some(val) = headers.get("authorization") else {
        return Ok(None);
    };
    let Some(b64) = val
        .strip_prefix("Basic ")
        .or_else(|| val.strip_prefix("basic "))
    else {
        return Ok(None);
    };
    let decoded = b64_decode(b64.trim())
        .map_err(|_| ProtocolError::invalid_client("invalid Basic auth base64"))?;
    let s = String::from_utf8(decoded)
        .map_err(|_| ProtocolError::invalid_client("invalid Basic auth UTF-8"))?;
    let (raw_id, raw_secret) = s
        .split_once(':')
        .ok_or_else(|| ProtocolError::invalid_client("malformed Basic auth credentials"))?;

    let id = url_decode(raw_id);
    let secret = url_decode(raw_secret);
    if id.is_empty() {
        return Err(ProtocolError::invalid_client("empty client_id in Basic auth"));
    }
    Ok(Some((id, secret)))
}

fn parse_jwt_unverified_payload(token: &str) -> Result<(String, Value), ProtocolError> {
    let mut parts = token.split('.');
    let hdr = parts
        .next()
        .ok_or_else(|| ProtocolError::invalid_client("malformed JWT"))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| ProtocolError::invalid_client("malformed JWT"))?;
    let _sig = parts
        .next()
        .ok_or_else(|| ProtocolError::invalid_client("malformed JWT"))?;
    if parts.next().is_some() {
        return Err(ProtocolError::invalid_client("malformed JWT"));
    }
    let payload_bytes = b64url_decode(payload_b64)
        .map_err(|_| ProtocolError::invalid_client("invalid JWT payload encoding"))?;
    let payload: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| ProtocolError::invalid_client("invalid JWT payload JSON"))?;
    Ok((hdr.to_owned(), payload))
}

fn scope_base(scope: &str) -> Option<&str> {
    let (prefix, param) = scope.split_once(':')?;
    (!prefix.is_empty() && !param.is_empty()).then_some(prefix)
}

pub(crate) fn is_scope_allowed_for_client(scope: &str, allowed_scopes: &[String]) -> bool {
    if allowed_scopes.iter().any(|s| s == scope) {
        return true;
    }
    let Some(prefix) = scope_base(scope) else {
        return false;
    };
    allowed_scopes.iter().any(|allowed| {
        allowed == prefix
            || allowed.strip_suffix(':') == Some(prefix)
            || allowed.strip_suffix(":*") == Some(prefix)
    })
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
        if !is_scope_allowed_for_client(scope, &client.allowed_scopes) {
            return Err(ProtocolError::invalid_scope(format!(
                "scope '{scope}' is not allowed for client"
            )));
        }
        non_offline.push(scope.clone());
    }

    let mut lookup_scopes = Vec::new();
    for scope in &non_offline {
        lookup_scopes.push(scope.clone());
        if let Some(prefix) = scope_base(scope) {
            lookup_scopes.push(prefix.to_owned());
            lookup_scopes.push(format!("{prefix}:"));
        }
    }

    let id_resources = resources
        .find_identity_resources_by_scope(&non_offline)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;
    let api_scopes = resources
        .find_api_scopes_by_name(&lookup_scopes)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;
    let api_resources = resources
        .find_api_resources_by_scope(&lookup_scopes)
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;

    let valid_names: HashSet<&str> = id_resources
        .iter()
        .map(|r| r.name.as_str())
        .chain(api_scopes.iter().map(|s| s.name.as_str()))
        .collect();

    for scope in &non_offline {
        let matched = valid_names.contains(scope.as_str())
            || scope_base(scope).is_some_and(|prefix| {
                valid_names.contains(prefix)
                    || valid_names
                        .iter()
                        .any(|name| name.strip_suffix(':') == Some(prefix))
            });
        if !matched {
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

/// Validates RFC 8707 `resource` indicators against enabled API resources.
pub async fn validate_resource_indicators(
    requested_resources: &[String],
    resources_store: &dyn ResourceStore,
    granted_scopes: &[String],
) -> Result<Vec<String>, ProtocolError> {
    if requested_resources.is_empty() {
        return Ok(Vec::new());
    }
    let all = resources_store
        .get_all_enabled_resources()
        .await
        .map_err(|e| ProtocolError::server_error(e.to_string()))?;
    let scope_set: HashSet<&str> = granted_scopes.iter().map(String::as_str).collect();

    let mut validated = Vec::new();
    for res_uri in requested_resources {
        if !is_valid_absolute_uri_no_fragment(res_uri) {
            return Err(ProtocolError::invalid_target(format!(
                "resource '{res_uri}' must be an absolute URI without a fragment"
            )));
        }
        let matched = all.api_resources.iter().find(|api| {
            let matches_uri = api.resource_uri.as_deref() == Some(res_uri.as_str())
                || api.name == *res_uri;
            let matches_scope = scope_set
                .iter()
                .any(|granted| is_scope_allowed_for_client(granted, &api.scopes));
            matches_uri && matches_scope
        });
        let Some(api) = matched else {
            return Err(ProtocolError::invalid_target(format!(
                "unknown or unauthorized resource indicator '{res_uri}'"
            )));
        };
        let canonical = api.resource_uri.clone().unwrap_or_else(|| api.name.clone());
        if !validated.contains(&canonical) {
            validated.push(canonical);
        }
    }
    Ok(validated)
}

/// Validates an RFC 9449 DPoP proof JWT from the `DPoP` HTTP header.
#[allow(clippy::too_many_arguments)]
pub fn validate_dpop_proof(
    headers: &HttpHeaders,
    expected_htm: &str,
    expected_htu: &str,
    access_token_for_ath: Option<&str>,
    require_nonce: bool,
    resource_error_on_nonce: bool,
    replay_cache: &DpopReplayCache,
    clock_skew_seconds: i64,
) -> Result<Option<DPoPProofInfo>, ProtocolError> {
    let values: Vec<&str> = headers.get_all("dpop").collect();
    if values.is_empty() {
        return Ok(None);
    }
    if values.len() > 1 {
        return Err(ProtocolError::invalid_dpop_proof(
            "multiple DPoP headers are not allowed",
        ));
    }
    let proof_jwt = values[0].trim();

    let hdr = decode_jwt_header_unverified(proof_jwt)
        .map_err(|e| ProtocolError::invalid_dpop_proof(e.to_string()))?;
    if hdr.typ.as_deref() != Some("dpop+jwt") {
        return Err(ProtocolError::invalid_dpop_proof(
            "DPoP header typ must be 'dpop+jwt'",
        ));
    }
    SigningAlgorithm::from_str(&hdr.alg)
        .map_err(|_| ProtocolError::invalid_dpop_proof("unsupported DPoP signing algorithm"))?;

    let jwk_val = hdr
        .jwk
        .as_ref()
        .ok_or_else(|| ProtocolError::invalid_dpop_proof("DPoP header missing embedded jwk"))?;
    let mut jwk = Jwk::from_public_json(jwk_val)
        .map_err(|e| ProtocolError::invalid_dpop_proof(e.to_string()))?;
    jwk.alg = Some(hdr.alg.clone());

    let (_verified_hdr, claims) = jwk
        .verify_jwt(proof_jwt)
        .map_err(|e| ProtocolError::invalid_dpop_proof(e.to_string()))?;
    let jkt = jwk
        .thumbprint()
        .map_err(|e| ProtocolError::invalid_dpop_proof(e.to_string()))?;

    let obj = claims
        .as_object()
        .ok_or_else(|| ProtocolError::invalid_dpop_proof("invalid DPoP payload"))?;
    let jti = obj
        .get("jti")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_dpop_proof("DPoP proof missing jti"))?;
    let htm = obj
        .get("htm")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError::invalid_dpop_proof("DPoP proof missing htm"))?;
    let htu = obj
        .get("htu")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError::invalid_dpop_proof("DPoP proof missing htu"))?;
    let iat = obj
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or_else(|| ProtocolError::invalid_dpop_proof("DPoP proof missing iat"))?;

    if !htm.eq_ignore_ascii_case(expected_htm) {
        return Err(ProtocolError::invalid_dpop_proof("DPoP htm mismatch"));
    }
    if strip_query_and_fragment(htu) != strip_query_and_fragment(expected_htu) {
        return Err(ProtocolError::invalid_dpop_proof("DPoP htu mismatch"));
    }

    let now = now_unix();
    if (now - iat).abs() > clock_skew_seconds {
        return Err(ProtocolError::invalid_dpop_proof("DPoP iat outside valid window"));
    }

    let nonce = obj.get("nonce").and_then(Value::as_str).map(str::to_owned);
    if require_nonce {
        let nonce_ok = nonce
            .as_deref()
            .is_some_and(|n| replay_cache.validate_nonce(n, now));
        if !nonce_ok {
            let fresh = replay_cache.issue_nonce(now);
            return Err(if resource_error_on_nonce {
                ProtocolError::use_dpop_nonce_resource(fresh)
            } else {
                ProtocolError::use_dpop_nonce(fresh)
            });
        }
    }

    if let Some(at) = access_token_for_ath {
        let ath = obj
            .get("ath")
            .and_then(Value::as_str)
            .ok_or_else(|| ProtocolError::invalid_dpop_proof("DPoP proof missing ath"))?;
        let expected_ath = sha256_base64url(at);
        if !constant_time_eq(ath.as_bytes(), expected_ath.as_bytes()) {
            return Err(ProtocolError::invalid_dpop_proof("DPoP ath mismatch"));
        }
    }

    if !replay_cache.check_and_record_jti(&jkt, jti, now, clock_skew_seconds.max(300)) {
        return Err(ProtocolError::invalid_dpop_proof("DPoP jti replay detected"));
    }

    Ok(Some(DPoPProofInfo {
        jkt,
        jti: jti.to_owned(),
        htm: htm.to_owned(),
        htu: htu.to_owned(),
        nonce,
    }))
}

/// Validates RFC 9101 JWT-Secured Authorization Request (`request` parameter),
/// returning `(scalar_params, resource_indicators)` solely from the verified JWT payload.
pub fn validate_jar_request_object(
    request_jwt: &str,
    client: &Client,
    expected_issuer: &str,
    expected_authorize_url: &str,
    strict_jar: bool,
) -> Result<(HashMap<String, String>, Vec<String>), ProtocolError> {
    let hdr = decode_jwt_header_unverified(request_jwt)
        .map_err(|_| ProtocolError::invalid_request_object("malformed JAR header"))?;
    if let Some(typ) = &hdr.typ {
        let lower = typ.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "dpop+jwt" | "logout+jwt" | "at+jwt" | "application/at+jwt"
        ) {
            return Err(ProtocolError::invalid_request_object("invalid JAR typ header"));
        }
        if strict_jar && lower != "oauth-authz-req+jwt" && lower != "jwt" {
            return Err(ProtocolError::invalid_request_object("invalid JAR typ header"));
        }
    }

    let now = now_unix();
    let mut verified = None;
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
            if let Ok((_, payload)) = jwk.verify_jwt(request_jwt) {
                verified = Some(payload);
                break;
            }
        }
    }
    let payload = verified
        .ok_or_else(|| ProtocolError::invalid_request_object("JAR signature verification failed"))?;
    let obj = payload
        .as_object()
        .ok_or_else(|| ProtocolError::invalid_request_object("JAR payload must be a JSON object"))?;

    let iss = obj
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError::invalid_request_object("JAR missing iss"))?;
    if iss != client.client_id {
        return Err(ProtocolError::invalid_request_object("JAR iss does not match client_id"));
    }

    let aud_ok = match obj.get("aud") {
        Some(Value::String(s)) => s == expected_issuer || s == expected_authorize_url,
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .any(|s| s == expected_issuer || s == expected_authorize_url),
        _ => !strict_jar,
    };
    if !aud_ok {
        return Err(ProtocolError::invalid_request_object("JAR invalid audience"));
    }

    if let Some(exp) = obj.get("exp").and_then(Value::as_i64) {
        if exp <= now {
            return Err(ProtocolError::invalid_request_object("JAR request object expired"));
        }
    } else if strict_jar {
        return Err(ProtocolError::invalid_request_object("JAR missing exp"));
    }

    if let Some(nbf) = obj.get("nbf").and_then(Value::as_i64)
        && nbf > now + 60
    {
        return Err(ProtocolError::invalid_request_object("JAR request object not yet valid"));
    }

    if let Some(cid) = obj.get("client_id").and_then(Value::as_str)
        && cid != client.client_id
    {
        return Err(ProtocolError::invalid_request_object("JAR client_id mismatch"));
    }

    let mut out = HashMap::new();
    let mut resources = Vec::new();
    for (k, v) in obj {
        if k == "resource" {
            match v {
                Value::String(s) if !s.is_empty() => resources.push(s.clone()),
                Value::Array(arr) => {
                    for item in arr {
                        if let Some(s) = item.as_str().filter(|s| !s.is_empty()) {
                            resources.push(s.to_owned());
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if let Some(s) = v.as_str() {
            out.insert(k.clone(), s.to_owned());
        } else if let Some(n) = v.as_i64() {
            out.insert(k.clone(), n.to_string());
        }
    }
    out.entry("client_id".into())
        .or_insert_with(|| client.client_id.clone());
    Ok((out, resources))
}

pub fn extract_access_token_and_scheme(
    headers: &HttpHeaders,
    form: Option<&HashMap<String, String>>,
) -> Result<(TokenScheme, String), ProtocolError> {
    if let Some(s) = headers.get("authorization") {
        if let Some(tok) = s.strip_prefix("DPoP ").or_else(|| s.strip_prefix("dpop ")) {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Ok((TokenScheme::DPoP, trimmed.to_owned()));
            }
        }
        if let Some(tok) = s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")) {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Ok((TokenScheme::Bearer, trimmed.to_owned()));
            }
        }
    }
    if let Some(f) = form
        && let Some(tok) = f.get("access_token")
        && !tok.trim().is_empty()
    {
        return Ok((TokenScheme::Bearer, tok.trim().to_owned()));
    }
    Err(ProtocolError::invalid_token("missing access token"))
}

pub fn extract_bearer_token(
    headers: &HttpHeaders,
    form: Option<&HashMap<String, String>>,
) -> Result<String, ProtocolError> {
    extract_access_token_and_scheme(headers, form).map(|(_, t)| t)
}
