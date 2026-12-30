//! Edge error mapping and HTTP response encoding.

use super::auth::AuthError;
use super::upload::UploadError;
use super::LOG_TARGET;
use crate::http_util::ApiError;
use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use pmev_contract::edge_v2::{EdgeCodecError, EdgeErrorBody, EdgeErrorCode, EdgeMessage};
use pmev_store::StoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct EdgeError {
    pub(super) status: StatusCode,
    code: EdgeErrorCode,
    retry_after_secs: Option<u64>,
}

impl EdgeError {
    pub(super) const fn new(status: StatusCode, code: EdgeErrorCode) -> Self {
        Self {
            status,
            code,
            retry_after_secs: None,
        }
    }
    pub(super) const INVALID: Self =
        Self::new(StatusCode::BAD_REQUEST, EdgeErrorCode::InvalidRequest);
    pub(super) const UNAUTHORIZED: Self =
        Self::new(StatusCode::UNAUTHORIZED, EdgeErrorCode::Unauthorized);
    pub(super) const QUARANTINED: Self =
        Self::new(StatusCode::FORBIDDEN, EdgeErrorCode::WorkerQuarantined);
    pub(super) const STALE: Self = Self::new(StatusCode::CONFLICT, EdgeErrorCode::StaleLease);
    pub(super) const TOO_LARGE: Self = Self::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        EdgeErrorCode::PayloadTooLarge,
    );
    pub(super) const INCOMPLETE: Self =
        Self::new(StatusCode::CONFLICT, EdgeErrorCode::IncompleteUpload);
    pub(super) const INTERNAL: Self = Self::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        EdgeErrorCode::InternalError,
    );

    pub(super) const fn busy(retry_after_secs: u64) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: EdgeErrorCode::ServerBusy,
            retry_after_secs: Some(retry_after_secs),
        }
    }
}

impl IntoResponse for EdgeError {
    fn into_response(self) -> Response {
        let body = serde_json::to_vec(&EdgeErrorBody { error: self.code }).unwrap_or_default();
        let mut response = answer(self.status, body);
        if let Some(secs) = self.retry_after_secs {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        response
    }
}

impl From<ApiError> for EdgeError {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::BUSY | ApiError::TIMEOUT => Self::busy(2),
            ApiError::TOO_LARGE => Self::TOO_LARGE,
            ApiError::INVALID => Self::INVALID,
            _ => Self::INTERNAL,
        }
    }
}

impl From<StoreError> for EdgeError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::StaleLease(_) => Self::STALE,
            StoreError::NotStarted => Self::new(StatusCode::CONFLICT, EdgeErrorCode::NotStarted),
            StoreError::AlreadyStarted => {
                Self::new(StatusCode::CONFLICT, EdgeErrorCode::AlreadyStarted)
            }
            StoreError::WorkerQuarantined => Self::QUARANTINED,
            StoreError::WorkerConflict => Self::UNAUTHORIZED,
            StoreError::Invalid(_) | StoreError::VerdictNotPermitted(_) => Self::INVALID,
            // Send a heartbeat with a profile first.
            StoreError::UnknownWorker => Self::busy(5),
            StoreError::Busy | StoreError::ReadTimeout | StoreError::Closed => Self::busy(2),
            // The operator is told once, elsewhere.
            StoreError::DatabaseCorrupt(_) => Self::busy(60),
            StoreError::Corrupt(_)
            | StoreError::BadRecord(_)
            | StoreError::Io(_)
            | StoreError::Sqlite(_) => {
                // Messages can contain paths or SQL.
                tracing::error!(target: LOG_TARGET, "store operation failed for the edge listener");
                Self::INTERNAL
            }
            _ => {
                tracing::error!(target: LOG_TARGET, "unexpected store error for the edge listener");
                Self::INTERNAL
            }
        }
    }
}

impl From<AuthError> for EdgeError {
    fn from(error: AuthError) -> Self {
        match error {
            AuthError::Denied => Self::UNAUTHORIZED,
            AuthError::Unavailable => Self::busy(5),
        }
    }
}

impl From<EdgeCodecError> for EdgeError {
    fn from(error: EdgeCodecError) -> Self {
        if error.is_kproof_too_large() {
            return Self::TOO_LARGE;
        }
        match error {
            EdgeCodecError::TooLarge { .. } => Self::TOO_LARGE,
            EdgeCodecError::UnsupportedVersion => Self::new(
                StatusCode::UPGRADE_REQUIRED,
                EdgeErrorCode::UnsupportedVersion,
            ),
            EdgeCodecError::Malformed { .. } | EdgeCodecError::Invalid(_) => Self::INVALID,
        }
    }
}

impl From<UploadError> for EdgeError {
    fn from(error: UploadError) -> Self {
        match error {
            UploadError::Invalid => Self::INVALID,
            UploadError::TooLarge => Self::TOO_LARGE,
            UploadError::Timeout => Self::busy(2),
            UploadError::Storage => Self::busy(30),
        }
    }
}

/// Assignments may exceed the limit of Host answers, so `http_util` does not fit.
pub(super) fn answer(status: StatusCode, body: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub(super) fn message<T: EdgeMessage>(message: &T) -> Result<Response, EdgeError> {
    match message.encode() {
        Ok(bytes) => Ok(answer(StatusCode::OK, bytes)),
        Err(_) => {
            tracing::error!(target: LOG_TARGET, "an edge answer violates the contract");
            Err(EdgeError::INTERNAL)
        }
    }
}

pub(super) fn no_content() -> Response {
    StatusCode::NO_CONTENT.into_response()
}
