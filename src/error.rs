use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};
use tracing::error;

/// What a client is told about a refused request.
///
/// `code` is stable and is what the web interface translates (`errors.<code>` in its locale
/// files); `text` is the English wording for API clients and logs; `params` are named values a
/// translation may use (`{{min}}`). A new message needs a new code and an entry in every locale
/// file, and nothing else.
#[derive(Debug)]
pub struct Msg {
    pub code: &'static str,
    pub text: String,
    pub params: Vec<(&'static str, Value)>,
}

#[derive(Debug)]
pub enum ApiError {
    BadRequest(Msg),
    Unauthorized,
    WrongPassword,
    Forbidden(Msg),
    NotFound,
    Conflict(Msg),
    TooManyRequests,
    /// Needs a fresh sign-in or the current passphrase.
    ReauthRequired,
    /// No free hashing slot in time.
    Busy,
    Internal(anyhow::Error),
}

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn bad(code: &'static str, text: impl Into<String>) -> Self {
        ApiError::BadRequest(Msg { code, text: text.into(), params: Vec::new() })
    }
    pub fn forbidden(code: &'static str, text: impl Into<String>) -> Self {
        ApiError::Forbidden(Msg { code, text: text.into(), params: Vec::new() })
    }
    pub fn conflict(code: &'static str, text: impl Into<String>) -> Self {
        ApiError::Conflict(Msg { code, text: text.into(), params: Vec::new() })
    }
    /// A named value for the translation; no effect on the variants without a message.
    pub fn param(mut self, name: &'static str, value: impl Into<Value>) -> Self {
        if let ApiError::BadRequest(m) | ApiError::Forbidden(m) | ApiError::Conflict(m) = &mut self {
            m.params.push((name, value.into()));
        }
        self
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let fixed = |code: &'static str, text: &str| Msg { code, text: text.into(), params: Vec::new() };
        let (status, msg) = match self {
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, fixed("not_logged_in", "not logged in")),
            ApiError::WrongPassword => (StatusCode::UNAUTHORIZED, fixed("wrong_passphrase", "wrong passphrase")),
            ApiError::Forbidden(m) => (StatusCode::FORBIDDEN, m),
            ApiError::NotFound => (StatusCode::NOT_FOUND, fixed("not_found", "not found")),
            ApiError::Conflict(m) => (StatusCode::CONFLICT, m),
            ApiError::TooManyRequests => {
                (StatusCode::TOO_MANY_REQUESTS, fixed("too_many_attempts", "too many attempts, wait a few minutes"))
            }
            ApiError::ReauthRequired => (StatusCode::FORBIDDEN, fixed("reauth_required", "confirm it is you")),
            ApiError::Busy => (StatusCode::SERVICE_UNAVAILABLE, fixed("busy", "busy, try again in a moment")),
            ApiError::Internal(e) => {
                error!("internal error: {e:#}");
                (StatusCode::INTERNAL_SERVER_ERROR, fixed("internal_error", "internal error"))
            }
        };
        let mut body = json!({ "error": msg.text, "code": msg.code });
        if !msg.params.is_empty() {
            body["params"] = Value::Object(msg.params.into_iter().map(|(k, v)| (k.to_string(), v)).collect::<Map<_, _>>());
        }
        (status, Json(body)).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        ApiError::Internal(e.into())
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError::Internal(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn body_carries_code_text_and_params() {
        let r = ApiError::bad("password_too_short", "passphrase needs at least 12 characters").param("min", 12).into_response();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v, json!({ "error": "passphrase needs at least 12 characters", "code": "password_too_short", "params": { "min": 12 } }));
    }
}
