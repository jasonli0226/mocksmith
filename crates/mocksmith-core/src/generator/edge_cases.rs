use serde_json::{Map, Number, Value};

use crate::generator::realistic::{fit_string_length, round_to_scale};
use crate::ir::{Constraints, FieldSchema, FieldType, ModelSchema, SemanticKind};
use crate::validate::validate_field;

/// Compute the deterministic finite boundary suite length for a model:
/// $K = \max(\text{variants per top-level field}, 1)$.
pub(crate) fn suite_len(model: &ModelSchema) -> usize {
    model
        .fields
        .values()
        .map(|f| edge_candidates(f).len())
        .max()
        .unwrap_or(1)
        .max(1)
}

/// Generate the `idx`-th deterministic edge-case record (cycling smoothly if `idx >= suite_len`).
pub(crate) fn generate_edge_record(model: &ModelSchema, idx: usize) -> Value {
    let mut map = Map::with_capacity(model.fields.len());
    for (name, field) in &model.fields {
        let candidates = edge_candidates(field);
        let chosen = &candidates[idx % candidates.len()];
        map.insert(name.clone(), chosen.clone());
    }
    Value::Object(map)
}

/// Produce the smallest valid value for a field (used by `Profile::Minimal`).
pub(crate) fn minimal_value(field: &FieldSchema) -> Value {
    if let Some(def) = &field.default_value {
        if validate_field(def, field, "/").is_empty() {
            return def.clone();
        }
    }
    edge_candidates(field)
        .into_iter()
        .find(|v| !v.is_null() || matches!(field.ty, FieldType::Null))
        .unwrap_or(Value::Null)
}

/// Generate constraint-validated deterministic boundary candidates for a field.
pub(crate) fn edge_candidates(field: &FieldSchema) -> Vec<Value> {
    let mut raw: Vec<Value> = match &field.ty {
        FieldType::Null => vec![Value::Null],
        FieldType::Bool => vec![Value::Bool(false), Value::Bool(true)],
        FieldType::Integer => int_edge_candidates(&field.constraints),
        FieldType::Float => float_edge_candidates(&field.constraints),
        FieldType::Uuid => vec![
            Value::String("00000000-0000-4000-8000-000000000000".to_string()),
            Value::String("ffffffff-ffff-4fff-bfff-ffffffffffff".to_string()),
        ],
        FieldType::Date => vec![
            Value::String("2024-02-29".to_string()), // Leap day
            Value::String("1970-01-01".to_string()), // Unix epoch
            Value::String("2099-12-31".to_string()), // Far future boundary
        ],
        FieldType::DateTime => vec![
            Value::String("2024-02-29T23:59:59Z".to_string()), // Leap day end
            Value::String("2026-03-08T02:30:00Z".to_string()), // US DST transition window
            Value::String("1970-01-01T00:00:00Z".to_string()), // Unix epoch
        ],
        FieldType::Enum(variants) => variants.clone(),
        FieldType::Const(v) => vec![v.clone()],
        FieldType::String => string_edge_candidates(field),
        FieldType::Array(item_schema) => array_edge_candidates(item_schema, &field.constraints),
        FieldType::Object(sub_model) => {
            let k = suite_len(sub_model).min(4);
            (0..k).map(|i| generate_edge_record(sub_model, i)).collect()
        }
        FieldType::OneOf(variants) | FieldType::AnyOf(variants) => {
            // Rotate across each branch so edge-cases cover every union member
            let mut out = Vec::new();
            for variant in variants {
                let cands = edge_candidates(variant);
                if let Some(first) = cands.into_iter().next() {
                    out.push(first);
                }
            }
            if out.is_empty() {
                out.push(Value::Null);
            }
            out
        }
    };

    if field.nullable && !raw.iter().any(Value::is_null) {
        raw.push(Value::Null);
    }

    // Filter out any candidate that violates the field's full constraints.
    let valid: Vec<Value> = raw
        .into_iter()
        .filter(|v| validate_field(v, field, "/").is_empty())
        .collect();

    if valid.is_empty() {
        // Fallback minimal safe value
        vec![fallback_valid_value(field)]
    } else {
        valid
    }
}

fn int_edge_candidates(c: &Constraints) -> Vec<Value> {
    let (low, high) = c.effective_int_bounds();
    let mut vals = vec![low, high];
    if low <= 0 && 0 <= high {
        vals.push(0);
    }
    if low <= -1 && -1 <= high {
        vals.push(-1);
    }
    if low <= 1 && 1 <= high {
        vals.push(1);
    }
    if let Some(mult) = c.multiple_of {
        if mult > 0.0 && mult.is_finite() {
            vals = vals
                .into_iter()
                .map(|v| crate::generator::realistic::align_int_to_multiple(v, low, high, mult))
                .collect();
        }
    }
    vals.sort();
    vals.dedup();
    vals.into_iter()
        .map(|v| Value::Number(Number::from(v)))
        .collect()
}

fn float_edge_candidates(c: &Constraints) -> Vec<Value> {
    let (low, high) = c.effective_float_bounds();
    let mid = match c.decimal_scale {
        Some(s) => round_to_scale((low + high) / 2.0, s),
        None => ((low + high) / 2.0 * 100.0).round() / 100.0,
    };
    let mut vals = vec![low, high, mid];
    if low <= 0.0 && 0.0 <= high {
        vals.push(0.0);
    }
    vals.into_iter()
        .filter_map(|v| {
            let v = if let Some(mult) = c.multiple_of {
                if mult > 0.0 {
                    ((v / mult).round() * mult).clamp(low, high)
                } else {
                    v
                }
            } else if let Some(scale) = c.decimal_scale {
                round_to_scale(v.clamp(low, high), scale).clamp(low, high)
            } else {
                v
            };
            let v = if v == 0.0 { 0.0 } else { v };
            Number::from_f64(v).map(Value::Number)
        })
        .collect()
}

fn string_edge_candidates(field: &FieldSchema) -> Vec<Value> {
    let c = &field.constraints;
    let min_len = c.min_len.unwrap_or(0);
    let max_len = c.max_len.unwrap_or(min_len.max(32)).min(256);

    // Format-specific valid boundary strings take priority
    match c.format.as_deref() {
        Some("email") => {
            return vec![
                Value::String("a@example.com".to_string()),
                Value::String("edge.case+tag@mail.example.org".to_string()),
            ];
        }
        Some("uri" | "url" | "iri") => {
            return vec![
                Value::String("https://example.com".to_string()),
                Value::String("https://example.org/path?a=1&b=2#frag".to_string()),
            ];
        }
        Some("ipv4") => {
            return vec![
                Value::String("0.0.0.0".to_string()),
                Value::String("203.0.113.1".to_string()),
                Value::String("255.255.255.255".to_string()),
            ];
        }
        Some("ipv6") => {
            return vec![
                Value::String("::1".to_string()),
                Value::String("2001:db8::1".to_string()),
            ];
        }
        Some("hostname") => {
            return vec![
                Value::String("example.com".to_string()),
                Value::String("a.b.example.org".to_string()),
            ];
        }
        Some("byte") => {
            return vec![
                Value::String("YWJj".to_string()),
                Value::String("bW9ja3NtaXRo".to_string()),
            ];
        }
        Some("time") => {
            return vec![
                Value::String("00:00:00".to_string()),
                Value::String("23:59:59".to_string()),
            ];
        }
        _ => {}
    }

    if let Some(SemanticKind::Email) = field.semantic {
        if c.pattern.is_none() {
            return vec![
                Value::String(fit_string_length("a@example.com".to_string(), c)),
                Value::String(fit_string_length(
                    "user+edge@mail.example.org".to_string(),
                    c,
                )),
            ];
        }
    }

    let mut out = Vec::new();
    // 1. Minimum length string (empty string if min_len == 0)
    out.push(Value::String("a".repeat(min_len)));
    // 2. Maximum length string (capped at 256 for practical fixtures)
    if max_len > min_len {
        out.push(Value::String("z".repeat(max_len)));
    }
    // 3. Multi-byte Unicode / emoji
    out.push(Value::String(fit_string_length(
        "日本語🚀_edge".to_string(),
        c,
    )));
    // 4. CSV/JSON quoting & escape characters
    out.push(Value::String(fit_string_length("a\"b,c\nd".to_string(), c)));

    out
}

fn array_edge_candidates(item_schema: &FieldSchema, c: &Constraints) -> Vec<Value> {
    let min_items = c.min_items.unwrap_or(0);
    let max_items = c
        .max_items
        .unwrap_or_else(|| min_items.saturating_add(2).max(2))
        .min(8);
    let item_cands = edge_candidates(item_schema);

    let mut out = Vec::new();
    // Min length array
    let mut min_arr = Vec::with_capacity(min_items);
    for i in 0..min_items {
        min_arr.push(item_cands[i % item_cands.len()].clone());
    }
    out.push(Value::Array(min_arr));

    // Max length array
    if max_items > min_items {
        let mut max_arr = Vec::with_capacity(max_items);
        let limit = if c.unique_items {
            max_items.min(item_cands.len())
        } else {
            max_items
        };
        for i in 0..limit {
            max_arr.push(item_cands[i % item_cands.len()].clone());
        }
        out.push(Value::Array(max_arr));
    }

    out
}

fn fallback_valid_value(field: &FieldSchema) -> Value {
    let mut rng = crate::generator::MockRng::from_source(crate::generator::SeedSource::Seeded(0));
    crate::generator::realistic::generate_field(&mut rng, field, true, Some(0.0))
        .unwrap_or(Value::Null)
}
