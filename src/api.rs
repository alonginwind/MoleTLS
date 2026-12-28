// Shared helpers for admin API handlers.

use axum::{
    body::Body,
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};

/// Builds a JSON error response `{ "error": code }`.
pub fn api_error(status: StatusCode, code: &'static str) -> Response<Body> {
    (status, Json(serde_json::json!({ "error": code }))).into_response()
}
