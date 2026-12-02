//! The one error type every handler returns, and the JSON body it renders to:
//! `{ "error": { "code", "message", "fields"?, ... } }`.
//!
//! Messages are written for people and never contain credential values. Errors coming from the
//! database are logged and answered with a generic message, because a driver error can quote
//! the statement's parameters.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use probeward_store::Error as StoreError;
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

/// One invalid field of a request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct FieldError {
    /// Dotted path of the field, e.g. `settings.interval_secs` or `params.port`.
    pub field: String,
    pub message: String,
}

impl FieldError {
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        FieldError {
            field: field.into(),
            message: message.into(),
        }
    }
}

/// Where a credential or destination is still in use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct UsageRef {
    /// `probe`, `group`, `device`, `sensor`, `destination`, `discovery_job` or `smtp_settings`.
    pub object_type: String,
    pub object_id: Option<String>,
    pub name: String,
    /// The field that refers to it, e.g. `ssh_credential` or `notify`.
    pub field: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
pub struct ErrorDetail {
    /// Stable machine-readable code, e.g. `validation_failed`, `version_conflict`.
    #[schema(example = "version_conflict")]
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<FieldError>>,
    /// For `version_conflict`: the version the object has now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_version: Option<i64>,
    /// For `dependency_cycle`: the sensors on the cycle, first and last the same.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cycle: Option<Vec<Uuid>>,
    /// For `in_use`: what still refers to the object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Vec<UsageRef>>,
    /// For `too_many_attempts`: seconds until another attempt is accepted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

/// The error body of every API response with a 4xx or 5xx status.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
pub struct ErrorBody {
    pub error: ErrorDetail,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ApiError {
    pub status: StatusCode,
    /// Boxed so `Result<T, ApiError>` stays small on the happy path.
    pub detail: Box<ErrorDetail>,
}

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        ApiError {
            status,
            detail: Box::new(ErrorDetail {
                code: code.to_owned(),
                message: message.into(),
                fields: None,
                current_version: None,
                cycle: None,
                usage: None,
                retry_after_secs: None,
            }),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        ApiError::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }

    /// 400 with the invalid fields named.
    pub fn validation(fields: Vec<FieldError>) -> Self {
        let message = match fields.as_slice() {
            [one] => format!("{}: {}", one.field, one.message),
            _ => format!("{} fields are invalid", fields.len()),
        };
        let mut e = ApiError::new(StatusCode::BAD_REQUEST, "validation_failed", message);
        e.detail.fields = Some(fields);
        e
    }

    /// 422 with the invalid fields named, for settings that parse but make no sense.
    pub fn unprocessable_fields(fields: Vec<FieldError>) -> Self {
        let message = match fields.as_slice() {
            [one] => format!("{}: {}", one.field, one.message),
            _ => format!("{} fields are invalid", fields.len()),
        };
        let mut e = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
            message,
        );
        e.detail.fields = Some(fields);
        e
    }

    pub fn field(field: impl Into<String>, message: impl Into<String>) -> Self {
        ApiError::validation(vec![FieldError::new(field, message)])
    }

    pub fn unauthenticated(message: impl Into<String>) -> Self {
        ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated", message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        ApiError::new(StatusCode::FORBIDDEN, "forbidden", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        ApiError::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    pub fn conflict(code: &str, message: impl Into<String>) -> Self {
        ApiError::new(StatusCode::CONFLICT, code, message)
    }

    pub fn unprocessable(code: &str, message: impl Into<String>) -> Self {
        ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, code, message)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "runtime_unavailable",
            message,
        )
    }

    pub fn internal(message: impl Into<String>) -> Self {
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", message)
    }

    pub fn version_conflict(message: impl Into<String>, current: Option<i64>) -> Self {
        let mut e = ApiError::conflict("version_conflict", message);
        e.detail.current_version = current;
        e
    }

    pub fn with_usage(mut self, usage: Vec<UsageRef>) -> Self {
        self.detail.usage = Some(usage);
        self
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound { entity, id } => {
                ApiError::not_found(format!("{entity} {id} not found"))
            }
            StoreError::VersionConflict { .. } => {
                // Handlers that can look up the current version use `conflict_with_version`.
                ApiError::version_conflict(e.to_string(), None)
            }
            StoreError::Conflict(m) => ApiError::conflict("conflict", m),
            StoreError::Invalid(m) => ApiError::new(StatusCode::BAD_REQUEST, "invalid", m),
            StoreError::InUse { .. } => ApiError::conflict("in_use", e.to_string()),
            StoreError::Vault(v) => {
                tracing::error!(error = %v, "vault error");
                ApiError::internal("the credential vault could not complete the request")
            }
            StoreError::Decode { what, .. } => {
                tracing::error!(what, "stored data could not be decoded");
                ApiError::internal(format!("stored {what} could not be decoded"))
            }
            StoreError::Database(db) => {
                tracing::error!(error = %db, "database error");
                ApiError::internal("database error")
            }
            StoreError::Migrate(m) => {
                tracing::error!(error = %m, "migration error");
                ApiError::internal("database migration error")
            }
        }
    }
}

/// Lets handlers that run their own SQL use `?` on driver errors.
impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        ApiError::from(StoreError::Database(e))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let retry = self.detail.retry_after_secs;
        let mut resp = (
            self.status,
            axum::Json(ErrorBody {
                error: *self.detail,
            }),
        )
            .into_response();
        if let Some(secs) = retry
            && let Ok(v) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        resp
    }
}
