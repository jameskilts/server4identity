use crate::{
    crypto::random_handle,
    error::Error,
    models::{
        ApiScope, Client, DeviceCodeData, ErrorMessage, IdentityResource, LogoutMessage,
        PendingAuthorizeRequest, PersistedGrant, Subject, UserConsentData, grant_types_store,
    },
    server::ServerState,
};
use axum::http::{HeaderMap, HeaderValue, header};
use chrono::{Duration, Utc};
use cookie::{Cookie, SameSite};
use std::sync::Arc;

pub const SESSION_COOKIE_NAME: &str = "idsrv.session";
pub const SESSION_STATE_COOKIE_NAME: &str = "idsrv.session.state";

#[derive(Clone)]
pub struct InteractionService {
    pub(crate) state: Arc<ServerState>,
}

#[derive(Debug, Clone)]
pub struct SessionCookies {
    pub session_id: String,
    pub set_cookie_headers: Vec<String>,
}

impl SessionCookies {
    pub fn apply(&self, headers: &mut HeaderMap) {
        for raw in &self.set_cookie_headers {
            if let Ok(val) = HeaderValue::from_str(raw) {
                headers.append(header::SET_COOKIE, val);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthorizationContext {
    pub request_id: String,
    pub client: Client,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub identity_resources: Vec<IdentityResource>,
    pub api_scopes: Vec<ApiScope>,
    pub offline_access: bool,
    pub login_hint: Option<String>,
    pub ui_locales: Option<String>,
    pub display: Option<String>,
    pub acr_values: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ConsentResponse {
    pub scopes_consented: Vec<String>,
    pub remember_consent: bool,
}

impl ConsentResponse {
    pub fn allow(scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            scopes_consented: scopes.into_iter().map(Into::into).collect(),
            remember_consent: true,
        }
    }

    pub fn deny() -> Self {
        Self {
            scopes_consented: Vec::new(),
            remember_consent: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogoutContext {
    pub logout_id: String,
    pub client_id: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
    pub subject_id: Option<String>,
    pub session_id: Option<String>,
    pub show_signout_prompt: bool,
}

#[derive(Debug, Clone)]
pub struct DeviceAuthorizationContext {
    pub user_code: String,
    pub client: Client,
    pub requested_scopes: Vec<String>,
}

impl InteractionService {
    pub fn sign_in(&self, subject: Subject) -> Result<SessionCookies, Error> {
        let session_id = random_handle(24);
        let lifetime = self.state.options.session_lifetime_seconds;
        self.state
            .sessions
            .create(session_id.clone(), subject, lifetime);

        let mut session_cookie = Cookie::build((SESSION_COOKIE_NAME, session_id.clone()))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Lax);
        let mut state_cookie = Cookie::build((SESSION_STATE_COOKIE_NAME, session_id.clone()))
            .path("/")
            .http_only(false)
            .same_site(SameSite::Lax);

        if self.state.options.require_https_cookies {
            session_cookie = session_cookie.secure(true);
            state_cookie = state_cookie.secure(true);
        }

        Ok(SessionCookies {
            session_id,
            set_cookie_headers: vec![
                session_cookie.build().to_string(),
                state_cookie.build().to_string(),
            ],
        })
    }

    pub fn sign_out(&self, session_id: &str) -> SessionCookies {
        self.state.sessions.remove(session_id);
        let expired_session = Cookie::build((SESSION_COOKIE_NAME, ""))
            .path("/")
            .http_only(true)
            .max_age(cookie::time::Duration::seconds(0))
            .build()
            .to_string();
        let expired_state = Cookie::build((SESSION_STATE_COOKIE_NAME, ""))
            .path("/")
            .http_only(false)
            .max_age(cookie::time::Duration::seconds(0))
            .build()
            .to_string();
        SessionCookies {
            session_id: session_id.to_owned(),
            set_cookie_headers: vec![expired_session, expired_state],
        }
    }

    pub async fn get_authorization_context(
        &self,
        return_url: &str,
    ) -> Result<Option<AuthorizationContext>, Error> {
        let Some(req_id) = extract_request_id(return_url) else {
            return Ok(None);
        };
        let Some(grant) = self.state.grants.get(&pending_key(&req_id)).await? else {
            return Ok(None);
        };
        if grant.expiration.is_some_and(|e| e <= Utc::now()) {
            return Ok(None);
        }
        let pending: PendingAuthorizeRequest = serde_json::from_str(&grant.data)
            .map_err(|e| Error::Store(format!("corrupt pending authorize request: {e}")))?;
        let Some(client) = self.state.clients.find_client_by_id(&pending.client_id).await? else {
            return Ok(None);
        };

        let non_offline: Vec<String> = pending
            .scopes
            .iter()
            .filter(|s| s.as_str() != "offline_access")
            .cloned()
            .collect();
        let identity_resources = self
            .state
            .resources
            .find_identity_resources_by_scope(&non_offline)
            .await?;
        let api_scopes = self
            .state
            .resources
            .find_api_scopes_by_name(&non_offline)
            .await?;
        let offline_access = pending.scopes.iter().any(|s| s == "offline_access");

        Ok(Some(AuthorizationContext {
            request_id: pending.id,
            client,
            redirect_uri: pending.redirect_uri,
            scopes: pending.scopes,
            identity_resources,
            api_scopes,
            offline_access,
            login_hint: pending.login_hint,
            ui_locales: pending.ui_locales,
            display: pending.display,
            acr_values: pending.acr_values,
        }))
    }

    pub async fn grant_consent(
        &self,
        return_url: &str,
        subject_id: Option<&str>,
        response: ConsentResponse,
    ) -> Result<(), Error> {
        let req_id = extract_request_id(return_url)
            .ok_or_else(|| Error::Config("invalid returnUrl: missing request id".into()))?;
        let key = pending_key(&req_id);
        let mut grant = self
            .state
            .grants
            .get(&key)
            .await?
            .ok_or_else(|| Error::Store("pending authorization request not found".into()))?;
        let mut pending: PendingAuthorizeRequest = serde_json::from_str(&grant.data)
            .map_err(|e| Error::Store(format!("corrupt pending authorize request: {e}")))?;

        if response.scopes_consented.is_empty() {
            pending.consent_denied = true;
            pending.consent_granted = None;
        } else {
            pending.consent_denied = false;
            pending.consent_granted = Some(response.scopes_consented.clone());

            if response.remember_consent
                && let Some(sub) = subject_id
            {
                let now = Utc::now();
                let client = self
                    .state
                    .clients
                    .find_client_by_id(&pending.client_id)
                    .await?;
                let expiration = client
                    .and_then(|c| c.consent_lifetime)
                    .map(|secs| now + Duration::seconds(secs));
                let consent_data = UserConsentData {
                    subject_id: sub.to_owned(),
                    client_id: pending.client_id.clone(),
                    scopes: response.scopes_consented,
                    creation_time: now,
                    expiration,
                };
                let c_key = consent_key(sub, &pending.client_id);
                let data = serde_json::to_string(&consent_data)
                    .map_err(|e| Error::Store(e.to_string()))?;
                self.state
                    .grants
                    .store(PersistedGrant {
                        key: c_key,
                        grant_type: grant_types_store::USER_CONSENT.into(),
                        subject_id: Some(sub.to_owned()),
                        session_id: None,
                        client_id: pending.client_id.clone(),
                        description: None,
                        creation_time: now,
                        expiration,
                        consumed_time: None,
                        data,
                    })
                    .await?;
            }
        }

        grant.data = serde_json::to_string(&pending).map_err(|e| Error::Store(e.to_string()))?;
        self.state.grants.store(grant).await
    }

    pub async fn get_error_context(&self, error_id: &str) -> Result<Option<ErrorMessage>, Error> {
        let Some(grant) = self.state.grants.get(&error_key(error_id)).await? else {
            return Ok(None);
        };
        if grant.expiration.is_some_and(|e| e <= Utc::now()) {
            return Ok(None);
        }
        let msg = serde_json::from_str(&grant.data)
            .map_err(|e| Error::Store(format!("corrupt error message: {e}")))?;
        Ok(Some(msg))
    }

    pub async fn get_logout_context(&self, logout_id: &str) -> Result<Option<LogoutContext>, Error> {
        let Some(grant) = self.state.grants.get(&logout_key(logout_id)).await? else {
            return Ok(None);
        };
        if grant.expiration.is_some_and(|e| e <= Utc::now()) {
            return Ok(None);
        }
        let msg: LogoutMessage = serde_json::from_str(&grant.data)
            .map_err(|e| Error::Store(format!("corrupt logout message: {e}")))?;
        Ok(Some(LogoutContext {
            logout_id: logout_id.to_owned(),
            client_id: msg.client_id.clone(),
            post_logout_redirect_uri: msg.post_logout_redirect_uri,
            state: msg.state,
            subject_id: msg.subject_id,
            session_id: msg.session_id,
            show_signout_prompt: msg.client_id.is_none(),
        }))
    }

    pub async fn get_device_authorization_context(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceAuthorizationContext>, Error> {
        let key = device_user_key(&normalize_user_code(user_code));
        let Some(grant) = self.state.grants.get(&key).await? else {
            return Ok(None);
        };
        if grant.expiration.is_some_and(|e| e <= Utc::now()) {
            return Ok(None);
        }
        let data: DeviceCodeData = serde_json::from_str(&grant.data)
            .map_err(|e| Error::Store(format!("corrupt device code: {e}")))?;
        let Some(client) = self.state.clients.find_client_by_id(&data.client_id).await? else {
            return Ok(None);
        };
        Ok(Some(DeviceAuthorizationContext {
            user_code: data.user_code,
            client,
            requested_scopes: data.requested_scopes,
        }))
    }

    pub async fn handle_device_authorization(
        &self,
        user_code: &str,
        subject: Subject,
        granted_scopes: Option<Vec<String>>,
    ) -> Result<(), Error> {
        let norm = normalize_user_code(user_code);
        let u_key = device_user_key(&norm);
        let mut user_grant = self
            .state
            .grants
            .get(&u_key)
            .await?
            .ok_or_else(|| Error::Store("unknown or expired user_code".into()))?;
        if user_grant.expiration.is_some_and(|e| e <= Utc::now()) {
            return Err(Error::Store("user_code expired".into()));
        }

        let mut data: DeviceCodeData = serde_json::from_str(&user_grant.data)
            .map_err(|e| Error::Store(format!("corrupt device code: {e}")))?;

        match granted_scopes {
            Some(scopes) if !scopes.is_empty() => {
                data.subject = Some(subject.clone());
                data.authorized_scopes = scopes;
                data.is_authorized = true;
                data.is_denied = false;
            }
            _ => {
                data.subject = Some(subject.clone());
                data.authorized_scopes.clear();
                data.is_authorized = false;
                data.is_denied = true;
            }
        }

        let serialized = serde_json::to_string(&data).map_err(|e| Error::Store(e.to_string()))?;
        user_grant.subject_id = Some(subject.subject_id.clone());
        user_grant.data = serialized.clone();
        self.state.grants.store(user_grant.clone()).await?;

        let d_key = device_code_key(&data.device_code);
        if let Some(mut dev_grant) = self.state.grants.get(&d_key).await? {
            dev_grant.subject_id = Some(subject.subject_id);
            dev_grant.data = serialized;
            self.state.grants.store(dev_grant).await?;
        }
        Ok(())
    }
}

pub(crate) fn extract_session_id_from_headers(headers: &HeaderMap) -> Option<String> {
    let cookie_hdr = headers.get(header::COOKIE)?.to_str().ok()?;
    for raw in cookie_hdr.split(';') {
        if let Ok(c) = Cookie::parse(raw.trim())
            && c.name() == SESSION_COOKIE_NAME
            && !c.value().is_empty()
        {
            return Some(c.value().to_owned());
        }
    }
    None
}

pub(crate) fn extract_request_id(return_url: &str) -> Option<String> {
    if let Ok(parsed) = url::Url::parse(return_url) {
        for (k, v) in parsed.query_pairs() {
            if k == "requestId" {
                return Some(v.into_owned());
            }
        }
    }
    let query = return_url.split_once('?')?.1;
    for (k, v) in form_urlencoded::parse(query.as_bytes()) {
        if k == "requestId" {
            return Some(v.into_owned());
        }
    }
    None
}

pub(crate) fn pending_key(id: &str) -> String {
    format!("pending_authorize:{id}")
}

pub(crate) fn consent_key(subject_id: &str, client_id: &str) -> String {
    format!("user_consent:{subject_id}:{client_id}")
}

pub(crate) fn error_key(id: &str) -> String {
    format!("error:{id}")
}

pub(crate) fn logout_key(id: &str) -> String {
    format!("logout:{id}")
}

pub(crate) fn device_code_key(code: &str) -> String {
    format!("device_code:{code}")
}

pub(crate) fn device_user_key(user_code: &str) -> String {
    format!("device_user:{user_code}")
}

pub(crate) fn normalize_user_code(code: &str) -> String {
    code.trim().to_ascii_uppercase()
}
