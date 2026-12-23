use mocksmith_core::{MocksmithError, Violation};
use napi::{Error, Status};

pub fn invalid_arg(msg: impl AsRef<str>) -> Error {
    Error::new(
        Status::InvalidArg,
        format!("[MOCKSMITH_INVALID_ARGUMENT] {}", msg.as_ref()),
    )
}

pub fn policy_err(msg: impl AsRef<str>) -> Error {
    Error::new(
        Status::GenericFailure,
        format!("[MOCKSMITH_POLICY_ERROR] {}", msg.as_ref()),
    )
}

/// Map `mocksmith-core` errors into NAPI errors with machine-readable prefixes
/// and strict privacy scrubbing (never exposing raw `serde_json` or `csv` parse text).
pub fn map_core_err(err: MocksmithError) -> Error {
    match err {
        MocksmithError::InvalidArgument(msg) => invalid_arg(msg),
        MocksmithError::SchemaParse { .. }
        | MocksmithError::UnsupportedKeyword { .. }
        | MocksmithError::UnresolvedRef { .. }
        | MocksmithError::CyclicRef { .. }
        | MocksmithError::InvalidRegex { .. } => Error::new(
            Status::GenericFailure,
            format!("[MOCKSMITH_SCHEMA_ERROR] {err}"),
        ),
        MocksmithError::Policy(msg) => policy_err(msg),
        MocksmithError::ValidationFailed { count } => Error::new(
            Status::GenericFailure,
            format!("[MOCKSMITH_VALIDATION_ERROR] validation failed with {count} violation(s)"),
        ),
        MocksmithError::Anonymize { .. } => Error::new(
            Status::GenericFailure,
            format!("[MOCKSMITH_ANONYMIZE_ERROR] {err}"),
        ),
        MocksmithError::Generation(msg) => Error::new(
            Status::GenericFailure,
            format!("[MOCKSMITH_GENERATION_ERROR] {msg}"),
        ),
        MocksmithError::DataParse { .. } => Error::new(
            Status::GenericFailure,
            format!("[MOCKSMITH_DATA_PARSE_ERROR] {err}"),
        ),
        MocksmithError::Json(_) => Error::new(
            Status::GenericFailure,
            "[MOCKSMITH_DATA_PARSE_ERROR] invalid JSON syntax".to_string(),
        ),
        MocksmithError::Csv(_) => Error::new(
            Status::GenericFailure,
            "[MOCKSMITH_DATA_PARSE_ERROR] invalid CSV syntax".to_string(),
        ),
        MocksmithError::Io(e) => Error::new(
            Status::GenericFailure,
            format!("[MOCKSMITH_IO_ERROR] I/O error: {e}"),
        ),
    }
}

pub fn validation_failed_err(count: usize, sample: &[Violation]) -> Error {
    let preview = sample
        .first()
        .map(|v| {
            format!(
                " (first: record {} [{}] {})",
                v.record_index, v.pointer, v.rule
            )
        })
        .unwrap_or_default();
    Error::new(
        Status::GenericFailure,
        format!(
            "[MOCKSMITH_VALIDATION_ERROR] validation failed with {count} violation(s){preview}"
        ),
    )
}
