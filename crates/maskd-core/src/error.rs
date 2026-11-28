//! Non-plaintext error types and deterministic HTTP error mapping.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Machine-readable error envelope returned to clients (never contains raw PII or secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: ErrorDetail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
    pub stage: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_location: Option<String>,
}

#[derive(Debug, Error)]
pub enum MaskdError {
    #[error("invalid request: {message}")]
    BadRequest {
        code: &'static str,
        message: String,
        field_location: Option<String>,
    },

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("forbidden or unsupported route: {0}")]
    ForbiddenRoute(String),

    #[error("payload exceeds configured limit: {0}")]
    PayloadTooLarge(String),

    #[error("privacy rewrite or restoration conflict: {0}")]
    RewriteConflict(String),

    #[error("capacity or queue deadline exceeded: {message}")]
    Overloaded {
        code: &'static str,
        message: String,
        retry_after_secs: u64,
    },

    #[error("required detector or storage unavailable: {message}")]
    ServiceUnavailable { code: &'static str, message: String },

    #[error("upstream protocol error: {0}")]
    UpstreamError(String),

    #[error("upstream timeout: {0}")]
    UpstreamTimeout(String),

    #[error("internal error: {0}")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, MaskdError>;

impl MaskdError {
    pub fn http_status_u16(&self) -> u16 {
        match self {
            Self::BadRequest { .. } => 400,
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) | Self::ForbiddenRoute(_) => 403,
            Self::PayloadTooLarge(_) => 413,
            Self::RewriteConflict(_) => 422,
            Self::Overloaded { .. } => 429,
            Self::ServiceUnavailable { .. } => 503,
            Self::UpstreamError(_) => 502,
            Self::UpstreamTimeout(_) => 504,
            Self::Internal(_) => 500,
        }
    }

    pub fn machine_code(&self) -> &'static str {
        match self {
            Self::BadRequest { code, .. } => code,
            Self::Unauthorized(_) => "maskd_unauthorized",
            Self::Forbidden(_) => "maskd_forbidden",
            Self::ForbiddenRoute(_) => "maskd_unsupported_route",
            Self::PayloadTooLarge(_) => "maskd_payload_too_large",
            Self::RewriteConflict(_) => "maskd_rewrite_conflict",
            Self::Overloaded { code, .. } => code,
            Self::ServiceUnavailable { code, .. } => code,
            Self::UpstreamError(_) => "maskd_upstream_error",
            Self::UpstreamTimeout(_) => "maskd_upstream_timeout",
            Self::Internal(_) => "maskd_internal_error",
        }
    }

    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Self::Overloaded {
                retry_after_secs, ..
            } => Some(*retry_after_secs),
            _ => None,
        }
    }

    pub fn to_error_body(&self, stage: &str, request_id: Option<String>) -> ErrorBody {
        let field_location = match self {
            Self::BadRequest { field_location, .. } => field_location.clone(),
            _ => None,
        };
        ErrorBody {
            error: ErrorDetail {
                code: self.machine_code().to_string(),
                message: self.to_string(),
                stage: stage.to_string(),
                request_id,
                field_location,
            },
        }
    }
}
