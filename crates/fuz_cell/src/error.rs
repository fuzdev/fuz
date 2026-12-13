//! Query-layer error.

/// Error from a `cell_*` query.
///
/// Either a driver error, or a row that didn't decode into the expected
/// shape (a JSON column that doesn't parse / an unrecognized enum literal —
/// a schema-drift signal that should never occur against the shipped DDL).
#[derive(Debug, thiserror::Error)]
pub enum CellError {
    /// Underlying `tokio_postgres` driver error.
    #[error(transparent)]
    Db(#[from] tokio_postgres::Error),
    /// A returned row could not be decoded, with no underlying error to
    /// carry (an enum literal off its set, a row the caller's invariant
    /// expected).
    #[error("cell row decode failed: {0}")]
    Decode(String),
    /// A returned row's JSON column did not parse.
    #[error("cell row decode failed: {column} is not valid JSON")]
    DecodeJson {
        /// The column whose text failed to parse.
        column: &'static str,
        #[source]
        source: serde_json::Error,
    },
}
