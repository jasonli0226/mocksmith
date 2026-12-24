use thiserror::Error;

/// Unified error type for `mocksmith-core`.
///
/// Privacy rule: error messages must report locations (row, column, JSON Pointer)
/// and violated rules, never raw cell or field values from user datasets.
#[derive(Debug, Error)]
pub enum MocksmithError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("output exceeded --max-bytes limit ({limit} bytes)")]
    ByteLimitExceeded { limit: u64 },

    #[error("schema parse error at '{pointer}': {message}")]
    SchemaParse { pointer: String, message: String },

    #[error("unsupported JSON Schema keyword '{keyword}' at '{pointer}'")]
    UnsupportedKeyword { pointer: String, keyword: String },

    #[error("unresolved $ref '{reference}' at '{pointer}'")]
    UnresolvedRef { pointer: String, reference: String },

    #[error("cyclic $ref '{reference}' exceeded max depth at '{pointer}'")]
    CyclicRef { pointer: String, reference: String },

    #[error("invalid regex pattern at '{pointer}': {message}")]
    InvalidRegex { pointer: String, message: String },

    #[error("policy error: {0}")]
    Policy(String),

    #[error("anonymization error at record {record_index}, column '{column}': {message}")]
    Anonymize {
        record_index: usize,
        column: String,
        message: String,
    },

    #[error("generation error: {0}")]
    Generation(String),

    #[error("data parse error at record {record_index}: {message}")]
    DataParse {
        record_index: usize,
        message: String,
    },

    #[error("CSV error: {0}")]
    Csv(#[from] csv::Error),

    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("validation failed with {count} violation(s)")]
    ValidationFailed { count: usize },
}

pub type Result<T> = std::result::Result<T, MocksmithError>;
