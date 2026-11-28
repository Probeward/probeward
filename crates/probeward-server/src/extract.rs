//! Request extractors that fail with the API's JSON error body.
//!
//! [`Json`] reports which field is wrong but never quotes the submitted value: a request body
//! can carry a credential, and the default serde messages echo input (`invalid type: string
//! "..."`).

use crate::error::{ApiError, FieldError};
use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::header;
use axum::http::request::Parts;
use serde::de::DeserializeOwned;

/// Largest accepted JSON body.
pub const MAX_BODY: usize = 1024 * 1024;

pub struct Json<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for Json<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let json_type = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| {
                let v = v.trim();
                v.eq_ignore_ascii_case("application/json")
            });
        if !json_type {
            return Err(ApiError::new(
                axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "send the body as application/json",
            ));
        }
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|_| ApiError::bad_request("the request body could not be read"))?;
        if bytes.len() > MAX_BODY {
            return Err(ApiError::new(
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "the request body is too large",
            ));
        }
        parse(&bytes).map(Json)
    }
}

/// Deserialise with a field path and a message that does not repeat the input.
pub fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    let de = &mut serde_json::Deserializer::from_slice(bytes);
    match serde_path_to_error::deserialize::<_, T>(de) {
        Ok(v) => Ok(v),
        Err(e) => {
            let path = e.path().to_string();
            let inner = e.into_inner();
            if inner.is_syntax() || inner.is_eof() {
                return Err(ApiError::bad_request("the request body is not valid JSON"));
            }
            let raw = inner.to_string();
            let (field, message) = describe(&path, &raw);
            Err(ApiError::validation(vec![FieldError::new(field, message)]))
        }
    }
}

fn backticked(s: &str) -> Option<&str> {
    let start = s.find('`')? + 1;
    let len = s[start..].find('`')?;
    Some(&s[start..start + len])
}

fn join(path: &str, field: &str) -> String {
    if path.is_empty() || path == "." {
        field.to_owned()
    } else {
        format!("{path}.{field}")
    }
}

fn describe(path: &str, raw: &str) -> (String, String) {
    let here = if path.is_empty() || path == "." {
        "body".to_owned()
    } else {
        path.to_owned()
    };
    if raw.starts_with("missing field") {
        if let Some(f) = backticked(raw) {
            return (join(path, f), "is required".into());
        }
    } else if raw.starts_with("unknown field") {
        if let Some(f) = backticked(raw) {
            // The path already ends in the unknown key itself.
            let known = path == f || path.ends_with(&format!(".{f}"));
            let field = if known {
                path.to_owned()
            } else {
                join(path, f)
            };
            return (field, "is not a recognised field".into());
        }
    } else if raw.starts_with("invalid type") {
        // "invalid type: string \"...\", expected u32": keep only what was expected.
        if let Some((_, expected)) = raw.rsplit_once(", expected ") {
            return (
                here,
                format!(
                    "must be {}",
                    expected.split(" at line").next().unwrap_or(expected)
                ),
            );
        }
        return (here, "has the wrong type".into());
    } else if raw.starts_with("unknown variant") {
        if let Some((_, expected)) = raw.split_once(", expected ") {
            return (
                here,
                format!(
                    "must be {}",
                    expected.split(" at line").next().unwrap_or(expected)
                ),
            );
        }
        return (here, "is not one of the allowed values".into());
    } else if raw.starts_with("invalid length") {
        return (here, "has the wrong number of items".into());
    }
    (here, "is invalid".into())
}

/// Query string extractor with a JSON error.
pub struct Query<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequestParts<S> for Query<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        axum::extract::Query::<T>::try_from_uri(&parts.uri)
            .map(|q| Query(q.0))
            .map_err(|e| {
                ApiError::new(
                    axum::http::StatusCode::BAD_REQUEST,
                    "invalid_query",
                    e.body_text(),
                )
            })
    }
}

/// Path parameter extractor with a JSON error.
pub struct Path<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned + Send> FromRequestParts<S> for Path<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        axum::extract::Path::<T>::from_request_parts(parts, state)
            .await
            .map(|p| Path(p.0))
            .map_err(|_| {
                ApiError::not_found("no such resource: the path has a malformed identifier")
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Inner {
        port: u16,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Outer {
        name: String,
        inner: Inner,
    }

    fn err(body: &str) -> FieldError {
        let e = parse::<Outer>(body.as_bytes()).unwrap_err();
        e.detail.fields.unwrap().remove(0)
    }

    #[test]
    fn errors_name_the_field_and_not_the_value() {
        let f = err(r#"{"name": "x", "inner": {"port": "secret-marker"}}"#);
        assert_eq!(f.field, "inner.port");
        assert!(!f.message.contains("secret-marker"), "{}", f.message);
        let f = err(r#"{"name": "x"}"#);
        assert_eq!(f.field, "inner");
        assert_eq!(f.message, "is required");
        let f = err(r#"{"name": "x", "inner": {"port": 1}, "secret-marker": 1}"#);
        assert!(!f.message.contains("secret-marker"));
        let f = err(r#"{"name": "x", "inner": {}}"#);
        assert_eq!(f.field, "inner.port");
        let f = err(r#"{"name": "x", "inner": {"port": 1}, "extra": 1}"#);
        assert_eq!(
            (f.field.as_str(), f.message.as_str()),
            ("extra", "is not a recognised field")
        );
        let f = err(r#"{"name": "x", "inner": {"port": 1, "extra": 1}}"#);
        assert_eq!(f.field, "inner.extra");
        let e = parse::<Outer>(b"{not json").unwrap_err();
        assert_eq!(e.detail.code, "bad_request");
    }
}
