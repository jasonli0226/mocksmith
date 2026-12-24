use mocksmith_core::{MocksmithError, Violation};
use napi::{Env, Error, Status};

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
        MocksmithError::ByteLimitExceeded { .. } => invalid_arg(err.to_string()),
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

pub fn validation_failed_err(env: &Env, count: usize, sample: &[Violation]) -> Error {
    let message =
        format!("[MOCKSMITH_VALIDATION_ERROR] validation failed with {count} violation(s)");
    let base = Error::new(Status::GenericFailure, message.clone());
    let Ok(mut js_err) = env.create_error(base) else {
        return Error::new(Status::GenericFailure, message);
    };
    let _ = js_err.set_named_property("code", "MOCKSMITH_VALIDATION_ERROR");
    if let Ok(mut arr) = env.create_array_with_length(sample.len()) {
        for (idx, v) in sample.iter().enumerate() {
            if let Ok(mut item) = env.create_object() {
                let _ = item.set_named_property(
                    "recordIndex",
                    i64::try_from(v.record_index).unwrap_or(i64::MAX),
                );
                let _ = item.set_named_property("pointer", v.pointer.as_str());
                let _ = item.set_named_property("rule", v.rule.as_str());
                let _ = item.set_named_property("message", v.message.as_str());
                let _ = arr.set_element(idx as u32, item);
            }
        }
        let _ = js_err.set_named_property("violations", arr);
    }
    Error::from(js_err.into_unknown())
}
