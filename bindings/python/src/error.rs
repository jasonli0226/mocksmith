use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::PyList;

use mocksmith_core::{MocksmithError as CoreError, Violation};

use crate::convert::violation_to_py;

create_exception!(_mocksmith, MocksmithError, PyException);
create_exception!(_mocksmith, InvalidArgumentError, MocksmithError);
create_exception!(_mocksmith, SchemaError, MocksmithError);
create_exception!(_mocksmith, PolicyError, MocksmithError);
create_exception!(_mocksmith, ValidationError, MocksmithError);
create_exception!(_mocksmith, AnonymizeError, MocksmithError);
create_exception!(_mocksmith, GenerationError, MocksmithError);
create_exception!(_mocksmith, DataParseError, MocksmithError);
create_exception!(_mocksmith, IoError, MocksmithError);

pub fn register_exceptions(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("MocksmithError", py.get_type::<MocksmithError>())?;
    m.add(
        "InvalidArgumentError",
        py.get_type::<InvalidArgumentError>(),
    )?;
    m.add("SchemaError", py.get_type::<SchemaError>())?;
    m.add("PolicyError", py.get_type::<PolicyError>())?;
    m.add("ValidationError", py.get_type::<ValidationError>())?;
    m.add("AnonymizeError", py.get_type::<AnonymizeError>())?;
    m.add("GenerationError", py.get_type::<GenerationError>())?;
    m.add("DataParseError", py.get_type::<DataParseError>())?;
    m.add("IoError", py.get_type::<IoError>())?;
    Ok(())
}

/// Map a `mocksmith-core` error into a typed Python exception while preserving
/// privacy hygiene (never forwarding raw `serde_json` or `csv` parse text).
pub fn map_core_err(err: CoreError) -> PyErr {
    match err {
        CoreError::InvalidArgument(msg) => InvalidArgumentError::new_err(msg),
        CoreError::ByteLimitExceeded { .. } => InvalidArgumentError::new_err(err.to_string()),
        CoreError::SchemaParse { .. }
        | CoreError::UnsupportedKeyword { .. }
        | CoreError::UnresolvedRef { .. }
        | CoreError::CyclicRef { .. }
        | CoreError::InvalidRegex { .. } => SchemaError::new_err(err.to_string()),
        CoreError::Policy(msg) => PolicyError::new_err(msg),
        CoreError::ValidationFailed { count } => {
            ValidationError::new_err(format!("validation failed with {count} violation(s)"))
        }
        CoreError::Anonymize { .. } => AnonymizeError::new_err(err.to_string()),
        CoreError::Generation(msg) => GenerationError::new_err(msg),
        CoreError::DataParse { .. } => DataParseError::new_err(err.to_string()),
        CoreError::Json(_) => DataParseError::new_err("invalid JSON syntax"),
        CoreError::Csv(_) => DataParseError::new_err("invalid CSV syntax"),
        CoreError::Io(e) => IoError::new_err(format!("I/O error: {e}")),
    }
}

/// Construct a `ValidationError` carrying a `.violations` list attribute
/// (privacy-safe violation dicts, never echoing raw field values).
pub fn validation_err_with_violations(
    py: Python<'_>,
    count: usize,
    violations: &[Violation],
) -> PyErr {
    let message = format!("validation failed with {count} violation(s)");
    let exc_type = py.get_type::<ValidationError>();
    match exc_type.call1((message.as_str(),)) {
        Ok(instance) => {
            let list = PyList::empty(py);
            let mut ok = true;
            for v in violations {
                match violation_to_py(py, v) {
                    Ok(item) => {
                        if list.append(item).is_err() {
                            ok = false;
                            break;
                        }
                    }
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                let _ = instance.setattr("violations", list);
            }
            PyErr::from_value(instance)
        }
        Err(_) => ValidationError::new_err(message),
    }
}
