use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

use crate::error::{MocksmithError, Result};
use crate::io::OutputFormat;
use crate::ir::{FieldSchema, FieldType, ModelSchema, SchemaGraph};
use crate::semantic::detect_value_semantic;

/// A single schema validation violation.
///
/// Privacy rule: `message` describes the violated structural rule and expected
/// type/bounds—NEVER the raw offending field value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Violation {
    pub record_index: usize,
    pub pointer: String,
    pub rule: String,
    pub message: String,
}

/// Validate a single record against a [`SchemaGraph`]'s root model.
pub fn validate_record(
    record: &Value,
    schema: &SchemaGraph,
    record_index: usize,
) -> Vec<Violation> {
    let Ok(root) = schema.root() else {
        return vec![Violation {
            record_index,
            pointer: "/".to_string(),
            rule: "schema".to_string(),
            message: "root model missing from schema".to_string(),
        }];
    };
    validate_model(record, root, record_index, "")
}

pub(crate) fn validate_model(
    value: &Value,
    model: &ModelSchema,
    record_index: usize,
    base_pointer: &str,
) -> Vec<Violation> {
    let mut violations = Vec::new();
    let Some(obj) = value.as_object() else {
        violations.push(Violation {
            record_index,
            pointer: normalize_ptr(base_pointer),
            rule: "type".to_string(),
            message: "expected JSON object".to_string(),
        });
        return violations;
    };

    for req in &model.required {
        if !obj.contains_key(req) {
            violations.push(Violation {
                record_index,
                pointer: join_ptr(base_pointer, req),
                rule: "required".to_string(),
                message: format!("missing required field '{req}'"),
            });
        }
    }

    if !model.additional_properties {
        for key in obj.keys() {
            if !model.fields.contains_key(key) {
                violations.push(Violation {
                    record_index,
                    pointer: join_ptr(base_pointer, key),
                    rule: "additionalProperties".to_string(),
                    message: format!("unexpected additional property '{key}'"),
                });
            }
        }
    }

    for (name, field_schema) in &model.fields {
        if let Some(val) = obj.get(name) {
            let ptr = join_ptr(base_pointer, name);
            let mut field_viols = validate_field(val, field_schema, &ptr);
            for v in &mut field_viols {
                v.record_index = record_index;
            }
            violations.extend(field_viols);
        }
    }

    violations
}

pub(crate) fn validate_field(value: &Value, field: &FieldSchema, pointer: &str) -> Vec<Violation> {
    let mut violations = Vec::new();
    let ptr = normalize_ptr(pointer);

    if value.is_null() {
        if field.nullable || matches!(field.ty, FieldType::Null) {
            return violations;
        }
        violations.push(Violation {
            record_index: 0,
            pointer: ptr,
            rule: "type".to_string(),
            message: format!("expected {}, got null", field.ty.display_name()),
        });
        return violations;
    }

    match &field.ty {
        FieldType::Null => {
            violations.push(Violation {
                record_index: 0,
                pointer: ptr,
                rule: "type".to_string(),
                message: "expected null".to_string(),
            });
        }
        FieldType::Bool => {
            if !value.is_boolean() {
                violations.push(type_err(ptr, "boolean"));
            }
        }
        FieldType::Integer => {
            let Some(i) = value.as_i64() else {
                violations.push(type_err(ptr, "integer"));
                return violations;
            };
            check_int_constraints(i, &field.constraints, &ptr, &mut violations);
        }
        FieldType::Float => {
            let Some(f) = value.as_f64() else {
                violations.push(type_err(ptr, "number"));
                return violations;
            };
            check_float_constraints(f, &field.constraints, &ptr, &mut violations);
        }
        FieldType::String => {
            let Some(s) = value.as_str() else {
                violations.push(type_err(ptr, "string"));
                return violations;
            };
            check_string_constraints(s, &field.constraints, &ptr, &mut violations);
        }
        FieldType::Uuid => {
            let Some(s) = value.as_str() else {
                violations.push(type_err(ptr, "string (uuid)"));
                return violations;
            };
            if uuid::Uuid::parse_str(s).is_err() {
                violations.push(Violation {
                    record_index: 0,
                    pointer: ptr.clone(),
                    rule: "format".to_string(),
                    message: "expected valid RFC 4122 uuid".to_string(),
                });
            }
            check_string_constraints(s, &field.constraints, &ptr, &mut violations);
        }
        FieldType::Date => {
            let Some(s) = value.as_str() else {
                violations.push(type_err(ptr, "string (date)"));
                return violations;
            };
            if s.parse::<jiff::civil::Date>().is_err() {
                violations.push(Violation {
                    record_index: 0,
                    pointer: ptr.clone(),
                    rule: "format".to_string(),
                    message: "expected valid ISO-8601 date (YYYY-MM-DD)".to_string(),
                });
            }
        }
        FieldType::DateTime => {
            let Some(s) = value.as_str() else {
                violations.push(type_err(ptr, "string (date-time)"));
                return violations;
            };
            if s.parse::<jiff::Timestamp>().is_err() {
                violations.push(Violation {
                    record_index: 0,
                    pointer: ptr.clone(),
                    rule: "format".to_string(),
                    message: "expected valid RFC 3339 date-time".to_string(),
                });
            }
        }
        FieldType::Enum(allowed) => {
            if !allowed.iter().any(|v| v == value) {
                violations.push(Violation {
                    record_index: 0,
                    pointer: ptr,
                    rule: "enum".to_string(),
                    message: format!(
                        "value not in allowed enum set ({} option(s))",
                        allowed.len()
                    ),
                });
            }
        }
        FieldType::Const(expected) => {
            if value != expected {
                violations.push(Violation {
                    record_index: 0,
                    pointer: ptr,
                    rule: "const".to_string(),
                    message: "value does not match required const".to_string(),
                });
            }
        }
        FieldType::Array(item_schema) => {
            let Some(arr) = value.as_array() else {
                violations.push(type_err(ptr, "array"));
                return violations;
            };
            if let Some(min) = field.constraints.min_items {
                if arr.len() < min {
                    violations.push(Violation {
                        record_index: 0,
                        pointer: ptr.clone(),
                        rule: "minItems".to_string(),
                        message: format!("array length {} is less than minItems {min}", arr.len()),
                    });
                }
            }
            if let Some(max) = field.constraints.max_items {
                if arr.len() > max {
                    violations.push(Violation {
                        record_index: 0,
                        pointer: ptr.clone(),
                        rule: "maxItems".to_string(),
                        message: format!("array length {} exceeds maxItems {max}", arr.len()),
                    });
                }
            }
            if field.constraints.unique_items {
                let mut seen = HashSet::with_capacity(arr.len());
                for item in arr {
                    let key = serde_json::to_string(item).unwrap_or_default();
                    if !seen.insert(key) {
                        violations.push(Violation {
                            record_index: 0,
                            pointer: ptr.clone(),
                            rule: "uniqueItems".to_string(),
                            message: "array contains duplicate items".to_string(),
                        });
                        break;
                    }
                }
            }
            for (idx, item) in arr.iter().enumerate() {
                let item_ptr = format!("{ptr}/{idx}");
                violations.extend(validate_field(item, item_schema, &item_ptr));
            }
        }
        FieldType::Object(sub_model) => {
            violations.extend(validate_model(value, sub_model, 0, &ptr));
        }
        FieldType::OneOf(variants) => {
            let matches = variants
                .iter()
                .filter(|v| validate_field(value, v, &ptr).is_empty())
                .count();
            if matches != 1 {
                violations.push(Violation {
                    record_index: 0,
                    pointer: ptr,
                    rule: "oneOf".to_string(),
                    message: format!(
                        "expected value to match exactly 1 oneOf branch, matched {matches}"
                    ),
                });
            }
        }
        FieldType::AnyOf(variants) => {
            let matches = variants
                .iter()
                .filter(|v| validate_field(value, v, &ptr).is_empty())
                .count();
            if matches == 0 {
                violations.push(Violation {
                    record_index: 0,
                    pointer: ptr,
                    rule: "anyOf".to_string(),
                    message: "value did not match any anyOf branch".to_string(),
                });
            }
        }
    }

    violations
}

fn check_int_constraints(
    val: i64,
    c: &crate::ir::Constraints,
    ptr: &str,
    out: &mut Vec<Violation>,
) {
    if let Some(min) = c.min_int {
        if val < min {
            out.push(Violation {
                record_index: 0,
                pointer: ptr.to_string(),
                rule: "minimum".to_string(),
                message: format!("integer is below minimum {min}"),
            });
        }
    }
    if let Some(max) = c.max_int {
        if val > max {
            out.push(Violation {
                record_index: 0,
                pointer: ptr.to_string(),
                rule: "maximum".to_string(),
                message: format!("integer exceeds maximum {max}"),
            });
        }
    }
    if let Some(emin) = c.exclusive_min_int {
        if val <= emin {
            out.push(Violation {
                record_index: 0,
                pointer: ptr.to_string(),
                rule: "exclusiveMinimum".to_string(),
                message: format!("integer must be > {emin}"),
            });
        }
    }
    if let Some(emax) = c.exclusive_max_int {
        if val >= emax {
            out.push(Violation {
                record_index: 0,
                pointer: ptr.to_string(),
                rule: "exclusiveMaximum".to_string(),
                message: format!("integer must be < {emax}"),
            });
        }
    }
    if let Some(mult) = c.multiple_of {
        let rem = (val as f64 / mult).fract().abs();
        if rem > 1e-9 && (1.0 - rem).abs() > 1e-9 {
            out.push(Violation {
                record_index: 0,
                pointer: ptr.to_string(),
                rule: "multipleOf".to_string(),
                message: format!("integer is not a multiple of {mult}"),
            });
        }
    }
}

fn check_float_constraints(
    val: f64,
    c: &crate::ir::Constraints,
    ptr: &str,
    out: &mut Vec<Violation>,
) {
    if let Some(min) = c.min_float {
        if val < min {
            out.push(Violation {
                record_index: 0,
                pointer: ptr.to_string(),
                rule: "minimum".to_string(),
                message: format!("number is below minimum {min}"),
            });
        }
    }
    if let Some(max) = c.max_float {
        if val > max {
            out.push(Violation {
                record_index: 0,
                pointer: ptr.to_string(),
                rule: "maximum".to_string(),
                message: format!("number exceeds maximum {max}"),
            });
        }
    }
    if let Some(emin) = c.exclusive_min_float {
        if val <= emin {
            out.push(Violation {
                record_index: 0,
                pointer: ptr.to_string(),
                rule: "exclusiveMinimum".to_string(),
                message: format!("number must be > {emin}"),
            });
        }
    }
    if let Some(emax) = c.exclusive_max_float {
        if val >= emax {
            out.push(Violation {
                record_index: 0,
                pointer: ptr.to_string(),
                rule: "exclusiveMaximum".to_string(),
                message: format!("number must be < {emax}"),
            });
        }
    }
}

fn check_string_constraints(
    s: &str,
    c: &crate::ir::Constraints,
    ptr: &str,
    out: &mut Vec<Violation>,
) {
    let char_len = s.chars().count();
    if let Some(min) = c.min_len {
        if char_len < min {
            out.push(Violation {
                record_index: 0,
                pointer: ptr.to_string(),
                rule: "minLength".to_string(),
                message: format!("string length {char_len} is less than minLength {min}"),
            });
        }
    }
    if let Some(max) = c.max_len {
        if char_len > max {
            out.push(Violation {
                record_index: 0,
                pointer: ptr.to_string(),
                rule: "maxLength".to_string(),
                message: format!("string length {char_len} exceeds maxLength {max}"),
            });
        }
    }
    if let Some(pat) = &c.pattern {
        if !pat.is_match(s) {
            out.push(Violation {
                record_index: 0,
                pointer: ptr.to_string(),
                rule: "pattern".to_string(),
                message: "string does not match required pattern".to_string(),
            });
        }
    }
    if let Some(fmt) = c.format.as_deref() {
        let ok = match fmt {
            "email" | "idn-email" => {
                detect_value_semantic(s) == Some(crate::ir::SemanticKind::Email)
            }
            "uuid" => uuid::Uuid::parse_str(s).is_ok(),
            "date" => s.parse::<jiff::civil::Date>().is_ok(),
            "date-time" => s.parse::<jiff::Timestamp>().is_ok(),
            "time" => is_valid_hms_time(s),
            "ipv4" => s.parse::<Ipv4Addr>().is_ok(),
            "ipv6" => s.parse::<Ipv6Addr>().is_ok(),
            "uri" | "url" | "iri" => is_valid_uri(s),
            "hostname" | "idn-hostname" => is_valid_hostname(s),
            _ => true,
        };
        if !ok {
            out.push(Violation {
                record_index: 0,
                pointer: ptr.to_string(),
                rule: "format".to_string(),
                message: format!("string does not match required format '{fmt}'"),
            });
        }
    }
}

fn is_valid_hms_time(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 8 || bytes[2] != b':' || bytes[5] != b':' {
        return false;
    }
    let Ok(hour) = s[0..2].parse::<u8>() else {
        return false;
    };
    let Ok(min) = s[3..5].parse::<u8>() else {
        return false;
    };
    let Ok(sec) = s[6..8].parse::<u8>() else {
        return false;
    };
    hour <= 23 && min <= 59 && sec <= 59
}

fn is_valid_uri(s: &str) -> bool {
    if s.is_empty() || s.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((scheme, rest)) = s.split_once(':') else {
        return false;
    };
    if scheme.is_empty() || rest.is_empty() {
        return false;
    }
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn is_valid_hostname(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let trimmed = s.strip_suffix('.').unwrap_or(s);
    if trimmed.is_empty() {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

fn type_err(pointer: String, expected: &str) -> Violation {
    Violation {
        record_index: 0,
        pointer,
        rule: "type".to_string(),
        message: format!("expected {expected}"),
    }
}

fn join_ptr(base: &str, segment: &str) -> String {
    let escaped = segment.replace('~', "~0").replace('/', "~1");
    if base.is_empty() || base == "/" {
        format!("/{escaped}")
    } else {
        format!("{base}/{escaped}")
    }
}

fn normalize_ptr(ptr: &str) -> String {
    if ptr.is_empty() {
        "/".to_string()
    } else {
        ptr.to_string()
    }
}

/// Parse CSV, JSON, or JSONL text into JSON object records for schema validation,
/// coercing CSV string cells according to the target [`ModelSchema`] field types.
pub fn parse_records_for_validation(
    content: &str,
    format: OutputFormat,
    model: &ModelSchema,
) -> Result<Vec<Value>> {
    match format {
        OutputFormat::Json => {
            let parsed: Value =
                serde_json::from_str(content).map_err(|_| MocksmithError::DataParse {
                    record_index: 0,
                    message: "invalid JSON syntax".to_string(),
                })?;
            match parsed {
                Value::Array(arr) => Ok(arr),
                Value::Object(_) => Ok(vec![parsed]),
                _ => Err(MocksmithError::DataParse {
                    record_index: 0,
                    message: "expected JSON object or array of objects".to_string(),
                }),
            }
        }
        OutputFormat::Jsonl => {
            let mut out = Vec::new();
            let mut record_index = 0usize;
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let val: Value =
                    serde_json::from_str(trimmed).map_err(|_| MocksmithError::DataParse {
                        record_index,
                        message: "invalid JSONL record syntax".to_string(),
                    })?;
                record_index += 1;
                out.push(val);
            }
            Ok(out)
        }
        OutputFormat::Csv => parse_csv_typed(content, model),
        OutputFormat::Sql => Err(MocksmithError::InvalidArgument(
            "SQL format is write-only and cannot be validated as input records".to_string(),
        )),
        OutputFormat::Parquet => Err(MocksmithError::InvalidArgument(
            "Parquet files are binary; stream records via ParquetRecordReader instead".to_string(),
        )),
    }
}

fn parse_csv_typed(content: &str, model: &ModelSchema) -> Result<Vec<Value>> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_reader(content.as_bytes());
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|_| MocksmithError::DataParse {
            record_index: 0,
            message: "failed to parse CSV headers".to_string(),
        })?
        .iter()
        .map(ToString::to_string)
        .collect();
    crate::io::reader::ensure_unique_csv_headers(&headers)?;
    let mut out = Vec::new();

    for (row_idx, rec) in rdr.records().enumerate() {
        let rec = rec.map_err(|_| MocksmithError::DataParse {
            record_index: row_idx,
            message: "malformed CSV row".to_string(),
        })?;
        let mut map = Map::with_capacity(headers.len());
        for (col_idx, header) in headers.iter().enumerate() {
            let cell = rec.get(col_idx).unwrap_or("");
            let val = coerce_csv_cell(cell, model.fields.get(header).map(|f| &f.ty));
            map.insert(header.clone(), val);
        }
        out.push(Value::Object(map));
    }
    Ok(out)
}

fn coerce_csv_cell(cell: &str, expected: Option<&FieldType>) -> Value {
    if cell.is_empty() {
        return Value::Null;
    }
    match expected {
        Some(FieldType::Integer) => cell
            .parse::<i64>()
            .map(|i| Value::Number(Number::from(i)))
            .unwrap_or_else(|_| Value::String(cell.to_string())),
        Some(FieldType::Float) => cell
            .parse::<f64>()
            .ok()
            .and_then(Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(cell.to_string())),
        Some(FieldType::Bool) => match cell {
            "true" | "TRUE" => Value::Bool(true),
            "false" | "FALSE" => Value::Bool(false),
            _ => Value::String(cell.to_string()),
        },
        Some(FieldType::Array(_) | FieldType::Object(_)) => {
            serde_json::from_str(cell).unwrap_or_else(|_| Value::String(cell.to_string()))
        }
        _ => Value::String(cell.to_string()),
    }
}
