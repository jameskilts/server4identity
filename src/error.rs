use axum::{
    Json,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use std::borrow::Cow;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("store error: {0}")]
    Store(String),
    #[error("invalid grant types: {0}")]
    InvalidGrantTypes(String),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{error}{}", description.as_deref().map(|d| format!(": {d}")).unwrap_or_default())]
pub struct ProtocolError {
    pub status: StatusCode,
    pub error: Cow<'static, str>,
    pub description: Option<String>,
    pub www_authenticate: Option<String>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_description: Option<&'a str>,
}

impl ProtocolError {
    pub fn new(
        status: StatusCode,
        error: impl Into<Cow<'static, str>>,
        description: impl Into<Option<String>>,
    ) -> Self {
        Self {
            status,
            error: error.into(),
            description: description.into(),
            www_authenticate: None,
        }
    }

    pub fn invalid_request(desc: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", Some(desc.into()))
    }

    pub fn invalid_client(desc: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_client", Some(desc.into()))
    }

    pub fn invalid_grant(desc: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_grant", Some(desc.into()))
    }

    pub fn unauthorized_client(desc: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "unauthorized_client", Some(desc.into()))
    }

    pub fn unsupported_grant_type(desc: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "unsupported_grant_type", Some(desc.into()))
    }

    pub fn invalid_scope(desc: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_scope", Some(desc.into()))
    }

    pub fn unsupported_response_type(desc: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "unsupported_response_type", Some(desc.into()))
    }

    pub fn access_denied(desc: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "access_denied", Some(desc.into()))
    }

    pub fn login_required(desc: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "login_required", Some(desc.into()))
    }

    pub fn consent_required(desc: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "consent_required", Some(desc.into()))
    }

    pub fn interaction_required(desc: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "interaction_required", Some(desc.into()))
    }

    pub fn authorization_pending() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "authorization_pending",
            Some("Authorization is still pending.".into()),
        )
    }

    pub fn slow_down() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "slow_down",
            Some("Polling too frequently; slow down.".into()),
        )
    }

    pub fn expired_token(desc: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "expired_token", Some(desc.into()))
    }

    pub fn unsupported_token_type(desc: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "unsupported_token_type", Some(desc.into()))
    }

    pub fn invalid_token(desc: impl Into<String>) -> Self {
        let d = desc.into();
        let www = format!(r#"Bearer error="invalid_token", error_description="{}""#, d.replace('"', "'"));
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: Cow::Borrowed("invalid_token"),
            description: Some(d),
            www_authenticate: Some(www),
        }
    }

    pub fn insufficient_scope(scope: impl Into<String>) -> Self {
        let s = scope.into();
        let www = format!(r#"Bearer error="insufficient_scope", scope="{}""#, s.replace('"', "'"));
        Self {
            status: StatusCode::FORBIDDEN,
            error: Cow::Borrowed("insufficient_scope"),
            description: Some(format!("Insufficient scope: {s}")),
            www_authenticate: Some(www),
        }
    }

    pub fn server_error(desc: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "server_error", Some(desc.into()))
    }

    pub fn with_www_authenticate(mut self, header_val: impl Into<String>) -> Self {
        self.www_authenticate = Some(header_val.into());
        self
    }

    pub fn with_status(mut self, status: StatusCode) -> Self {
        self.status = status;
        self
    }
}

impl IntoResponse for ProtocolError {
    fn into_response(self) -> Response {
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
        if let Some(www) = &self.www_authenticate
            && let Ok(val) = HeaderValue::from_str(www)
        {
            headers.insert(header::WWW_AUTHENTICATE, val);
        }

        let body = ErrorBody {
            error: &self.error,
            error_description: self.description.as_deref(),
        };

        (self.status, headers, Json(body)).into_response()
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        match self {
            Error::Protocol(p) => p.into_response(),
            other => ProtocolError::server_error(other.to_string()).into_response(),
        }
    }
}
