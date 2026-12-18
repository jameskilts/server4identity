use crate::http::{HttpHeaders, HttpResponse};
use serde::Serialize;
use std::{borrow::Cow, fmt};

#[derive(Debug)]
pub enum Error {
    Config(String),
    Crypto(String),
    Store(String),
    InvalidGrantTypes(String),
    Protocol(ProtocolError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(s) => write!(f, "configuration error: {s}"),
            Self::Crypto(s) => write!(f, "crypto error: {s}"),
            Self::Store(s) => write!(f, "store error: {s}"),
            Self::InvalidGrantTypes(s) => write!(f, "invalid grant types: {s}"),
            Self::Protocol(p) => write!(f, "protocol error: {p}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(p) => Some(p),
            _ => None,
        }
    }
}

impl From<ProtocolError> for Error {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

#[derive(Debug, Clone)]
pub struct ProtocolError {
    pub status: u16,
    pub error: Cow<'static, str>,
    pub description: Option<String>,
    pub www_authenticate: Option<String>,
    pub dpop_nonce: Option<String>,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.error)?;
        if let Some(d) = &self.description {
            write!(f, ": {d}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ProtocolError {}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_description: Option<&'a str>,
}

impl ProtocolError {
    pub fn new(
        status: u16,
        error: impl Into<Cow<'static, str>>,
        description: impl Into<Option<String>>,
    ) -> Self {
        Self {
            status,
            error: error.into(),
            description: description.into(),
            www_authenticate: None,
            dpop_nonce: None,
        }
    }

    pub fn invalid_request(desc: impl Into<String>) -> Self {
        Self::new(400, "invalid_request", Some(desc.into()))
    }

    pub fn invalid_client(desc: impl Into<String>) -> Self {
        Self::new(400, "invalid_client", Some(desc.into()))
    }

    pub fn invalid_grant(desc: impl Into<String>) -> Self {
        Self::new(400, "invalid_grant", Some(desc.into()))
    }

    pub fn unauthorized_client(desc: impl Into<String>) -> Self {
        Self::new(400, "unauthorized_client", Some(desc.into()))
    }

    pub fn unsupported_grant_type(desc: impl Into<String>) -> Self {
        Self::new(400, "unsupported_grant_type", Some(desc.into()))
    }

    pub fn invalid_scope(desc: impl Into<String>) -> Self {
        Self::new(400, "invalid_scope", Some(desc.into()))
    }

    pub fn unsupported_response_type(desc: impl Into<String>) -> Self {
        Self::new(400, "unsupported_response_type", Some(desc.into()))
    }

    pub fn access_denied(desc: impl Into<String>) -> Self {
        Self::new(400, "access_denied", Some(desc.into()))
    }

    pub fn login_required(desc: impl Into<String>) -> Self {
        Self::new(400, "login_required", Some(desc.into()))
    }

    pub fn consent_required(desc: impl Into<String>) -> Self {
        Self::new(400, "consent_required", Some(desc.into()))
    }

    pub fn interaction_required(desc: impl Into<String>) -> Self {
        Self::new(400, "interaction_required", Some(desc.into()))
    }

    pub fn authorization_pending() -> Self {
        Self::new(
            400,
            "authorization_pending",
            Some("Authorization is still pending.".into()),
        )
    }

    pub fn slow_down() -> Self {
        Self::new(
            400,
            "slow_down",
            Some("Polling too frequently; slow down.".into()),
        )
    }

    pub fn expired_token(desc: impl Into<String>) -> Self {
        Self::new(400, "expired_token", Some(desc.into()))
    }

    pub fn unsupported_token_type(desc: impl Into<String>) -> Self {
        Self::new(400, "unsupported_token_type", Some(desc.into()))
    }

    pub fn invalid_target(desc: impl Into<String>) -> Self {
        Self::new(400, "invalid_target", Some(desc.into()))
    }

    pub fn invalid_dpop_proof(desc: impl Into<String>) -> Self {
        Self::new(400, "invalid_dpop_proof", Some(desc.into()))
    }

    pub fn use_dpop_nonce(nonce: impl Into<String>) -> Self {
        Self {
            status: 400,
            error: Cow::Borrowed("use_dpop_nonce"),
            description: Some("DPoP nonce required or expired.".into()),
            www_authenticate: None,
            dpop_nonce: Some(nonce.into()),
        }
    }

    pub fn use_dpop_nonce_resource(nonce: impl Into<String>) -> Self {
        Self {
            status: 401,
            error: Cow::Borrowed("use_dpop_nonce"),
            description: Some("DPoP nonce required or expired.".into()),
            www_authenticate: Some(r#"DPoP error="use_dpop_nonce""#.into()),
            dpop_nonce: Some(nonce.into()),
        }
    }

    pub fn invalid_request_object(desc: impl Into<String>) -> Self {
        Self::new(400, "invalid_request_object", Some(desc.into()))
    }

    pub fn invalid_request_uri(desc: impl Into<String>) -> Self {
        Self::new(400, "invalid_request_uri", Some(desc.into()))
    }

    pub fn invalid_token(desc: impl Into<String>) -> Self {
        let d = desc.into();
        let www = format!(
            r#"Bearer error="invalid_token", error_description="{}""#,
            d.replace('"', "'")
        );
        Self {
            status: 401,
            error: Cow::Borrowed("invalid_token"),
            description: Some(d),
            www_authenticate: Some(www),
            dpop_nonce: None,
        }
    }

    pub fn invalid_dpop_token(desc: impl Into<String>) -> Self {
        let d = desc.into();
        let www = format!(
            r#"DPoP error="invalid_token", error_description="{}""#,
            d.replace('"', "'")
        );
        Self {
            status: 401,
            error: Cow::Borrowed("invalid_token"),
            description: Some(d),
            www_authenticate: Some(www),
            dpop_nonce: None,
        }
    }

    pub fn insufficient_scope(scope: impl Into<String>) -> Self {
        let s = scope.into();
        let www = format!(r#"Bearer error="insufficient_scope", scope="{}""#, s.replace('"', "'"));
        Self {
            status: 403,
            error: Cow::Borrowed("insufficient_scope"),
            description: Some(format!("Insufficient scope: {s}")),
            www_authenticate: Some(www),
            dpop_nonce: None,
        }
    }

    pub fn server_error(desc: impl Into<String>) -> Self {
        Self::new(500, "server_error", Some(desc.into()))
    }

    pub fn with_www_authenticate(mut self, header_val: impl Into<String>) -> Self {
        self.www_authenticate = Some(header_val.into());
        self
    }

    pub fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    pub fn into_http_response(self) -> HttpResponse {
        let mut headers = HttpHeaders::new();
        headers.insert("Cache-Control", "no-store");
        headers.insert("Pragma", "no-cache");
        if let Some(www) = &self.www_authenticate {
            headers.insert("WWW-Authenticate", www.clone());
        }
        if let Some(nonce) = &self.dpop_nonce {
            headers.insert("DPoP-Nonce", nonce.clone());
        }
        let body = ErrorBody {
            error: &self.error,
            error_description: self.description.as_deref(),
        };
        HttpResponse::json(self.status, headers, &body)
    }
}

impl Error {
    pub fn into_http_response(self) -> HttpResponse {
        match self {
            Error::Protocol(p) => p.into_http_response(),
            other => ProtocolError::server_error(other.to_string()).into_http_response(),
        }
    }
}
