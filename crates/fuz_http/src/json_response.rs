//! [`Json`] — a JSON response body, in place of `axum::Json`.
//!
//! axum's own is behind its `json` feature, which this workspace leaves off:
//! it turns on `serde_json`'s `raw_value` feature for the whole build, and
//! [`crate::compose_stack`] refuses to start a server built with that
//! (`json_scan`'s `refuse_special_json_keys`).

use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::rest_error::internal_error_response_with_source;

/// A response body: the value as compact JSON, sent as `application/json`.
///
/// Used like `axum::Json` — returned from a handler, or last in a
/// `(status, Json(..))` tuple. It only answers: a request body is read with
/// [`crate::parse_json_body`], which bounds it before the parse.
///
/// A value that fails to serialize (a map with non-string keys, say) is logged
/// and answers the generic 500 `{"error": "internal_error"}`, where axum's
/// sends the error's text; a status set beside it in a tuple still wins.
#[derive(Debug, Clone, Copy)]
#[must_use]
pub struct Json<T>(pub T);

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        match serde_json::to_vec(&self.0) {
            Ok(body) => (
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                )],
                body,
            )
                .into_response(),
            Err(error) => internal_error_response_with_source("response serialization", &error),
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use serde_json::json;

    use super::*;

    async fn read(response: Response) -> (StatusCode, Vec<(String, String)>, String) {
        let (parts, body) = response.into_parts();
        let headers = parts
            .headers
            .iter()
            .map(|(name, value)| {
                let value = value.to_str().expect("a text header");
                (name.to_string(), value.to_owned())
            })
            .collect();
        let body = axum::body::to_bytes(body, usize::MAX)
            .await
            .expect("the body collects");
        let body = String::from_utf8(body.to_vec()).expect("a UTF-8 body");
        (parts.status, headers, body)
    }

    fn json_header() -> Vec<(String, String)> {
        vec![("content-type".to_owned(), "application/json".to_owned())]
    }

    #[tokio::test]
    async fn answers_compact_json_under_one_header() {
        #[derive(Serialize)]
        struct Body {
            z: &'static str,
            a: Option<f64>,
            n: Vec<u8>,
        }
        let body = Body {
            z: "é \"q\"\n",
            a: None,
            n: vec![1, 2],
        };
        assert_eq!(
            read(Json(body).into_response()).await,
            (
                StatusCode::OK,
                json_header(),
                r#"{"z":"é \"q\"\n","a":null,"n":[1,2]}"#.to_owned()
            )
        );
    }

    #[tokio::test]
    async fn takes_the_status_and_headers_beside_it() {
        let response = (
            StatusCode::CONFLICT,
            [(header::RETRY_AFTER, "3")],
            Json(json!({"error": "taken"})),
        )
            .into_response();
        let (status, mut headers, body) = read(response).await;
        headers.sort();
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            headers,
            [
                json_header(),
                vec![("retry-after".to_owned(), "3".to_owned())]
            ]
            .concat()
        );
        assert_eq!(body, r#"{"error":"taken"}"#);
    }

    #[tokio::test]
    async fn a_value_that_fails_to_serialize_answers_the_generic_500() {
        let map = std::collections::BTreeMap::from([(vec![1u8], 1)]);
        assert_eq!(
            read(Json(map).into_response()).await,
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json_header(),
                r#"{"error":"internal_error"}"#.to_owned()
            )
        );
    }
}
