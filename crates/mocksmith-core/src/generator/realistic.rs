use std::collections::HashSet;

use serde_json::{Map, Number, Value};

use crate::error::Result;
use crate::generator::MockRng;
use crate::generator::data::{
    CITIES, COMPANIES, COUNTRIES, CURRENCIES, FIRST_NAMES, LAST_NAMES, SAFE_DOMAINS, STREETS, WORDS,
};
use crate::ir::{Constraints, FieldSchema, FieldType, ModelSchema, SemanticKind};
use crate::stats::{EmpiricalCdf, WeightedCategory};

#[derive(Debug, Default)]
pub(crate) struct FieldHint<'a> {
    pub(crate) null_ratio: Option<f64>,
    pub(crate) numeric_cdf: Option<&'a EmpiricalCdf>,
    pub(crate) categorical_weights: Option<&'a [WeightedCategory]>,
    pub(crate) bool_true_ratio: Option<f64>,
    pub(crate) string_len_cdf: Option<&'a EmpiricalCdf>,
}

pub(crate) fn generate_field(
    rng: &mut MockRng,
    field: &FieldSchema,
    is_required: bool,
    null_ratio_hint: Option<f64>,
) -> Result<Value> {
    let hint = null_ratio_hint.map(|r| FieldHint {
        null_ratio: Some(r),
        ..FieldHint::default()
    });
    generate_field_with_hint(rng, field, is_required, hint.as_ref())
}

pub(crate) fn generate_field_with_hint(
    rng: &mut MockRng,
    field: &FieldSchema,
    is_required: bool,
    hint: Option<&FieldHint<'_>>,
) -> Result<Value> {
    if field.nullable && !matches!(field.ty, FieldType::Null) {
        let null_ratio_hint = hint.and_then(|h| h.null_ratio);
        let prob = null_ratio_hint.unwrap_or(if is_required { 0.05 } else { 0.15 });
        if rng.chance(prob) {
            return Ok(Value::Null);
        }
    }

    match &field.ty {
        FieldType::Null => Ok(Value::Null),
        FieldType::Bool => {
            let p = hint.and_then(|h| h.bool_true_ratio).unwrap_or(0.5);
            Ok(Value::Bool(rng.chance(p)))
        }
        FieldType::Integer => Ok(generate_integer(
            rng,
            &field.constraints,
            hint.and_then(|h| h.numeric_cdf),
        )),
        FieldType::Float => Ok(generate_float(
            rng,
            &field.constraints,
            hint.and_then(|h| h.numeric_cdf),
        )),
        FieldType::Uuid => Ok(Value::String(generate_uuid(rng))),
        FieldType::Date => Ok(Value::String(generate_date(rng))),
        FieldType::DateTime => Ok(Value::String(generate_datetime(rng))),
        FieldType::Enum(variants) => Ok(sample_weighted_enum(
            rng,
            variants,
            hint.and_then(|h| h.categorical_weights),
        )),
        FieldType::Const(v) => Ok(v.clone()),
        FieldType::String => Ok(Value::String(generate_string(
            rng,
            field.semantic,
            &field.constraints,
            hint,
        ))),
        FieldType::Array(item_schema) => generate_array(rng, item_schema, &field.constraints),
        FieldType::Object(model) => generate_object(rng, model),
        FieldType::OneOf(variants) | FieldType::AnyOf(variants) => {
            if variants.is_empty() {
                return Ok(Value::Null);
            }
            let chosen = rng.choose(variants);
            generate_field_with_hint(rng, chosen, true, None)
        }
    }
}

fn generate_object(rng: &mut MockRng, model: &ModelSchema) -> Result<Value> {
    let mut map = Map::with_capacity(model.fields.len());
    for (name, field) in &model.fields {
        let is_req = model.is_required(name);
        let val = generate_field(rng, field, is_req, None)?;
        map.insert(name.clone(), val);
    }
    Ok(Value::Object(map))
}

fn generate_array(
    rng: &mut MockRng,
    item_schema: &FieldSchema,
    constraints: &Constraints,
) -> Result<Value> {
    let min_items = constraints.min_items.unwrap_or(1);
    let max_items = constraints
        .max_items
        .unwrap_or_else(|| min_items.saturating_add(3).min(5));
    let count = rng.range_usize(min_items, max_items.max(min_items));

    let mut items = Vec::with_capacity(count);
    let mut seen = HashSet::new();

    for _ in 0..count {
        let mut candidate = generate_field(rng, item_schema, true, None)?;
        if constraints.unique_items {
            for _ in 0..24 {
                let key = serde_json::to_string(&candidate).unwrap_or_default();
                if seen.insert(key) {
                    break;
                }
                candidate = generate_field(rng, item_schema, true, None)?;
            }
        }
        items.push(candidate);
    }

    Ok(Value::Array(items))
}

fn sample_weighted_enum(
    rng: &mut MockRng,
    variants: &[Value],
    weights: Option<&[WeightedCategory]>,
) -> Value {
    if let Some(entries) = weights {
        let filtered: Vec<(&Value, f64)> = entries
            .iter()
            .filter(|e| e.weight.is_finite() && e.weight > 0.0 && variants.contains(&e.value))
            .map(|e| (&e.value, e.weight))
            .collect();
        if let Some(chosen) = choose_weighted(rng, &filtered) {
            return chosen.clone();
        }
    }
    rng.choose(variants).clone()
}

fn choose_weighted<'a, T>(rng: &mut MockRng, items: &[(&'a T, f64)]) -> Option<&'a T> {
    if items.is_empty() {
        return None;
    }
    let total: f64 = items.iter().map(|(_, w)| *w).sum();
    if !total.is_finite() || total <= 0.0 {
        return None;
    }
    let target = rng.range_f64(0.0, total);
    let mut cum = 0.0;
    for &(item, w) in items {
        cum += w;
        if target <= cum {
            return Some(item);
        }
    }
    Some(items.last()?.0)
}

fn generate_integer(rng: &mut MockRng, c: &Constraints, cdf: Option<&EmpiricalCdf>) -> Value {
    let (low, high) = c.effective_int_bounds();
    let mut val = cdf
        .and_then(|d| d.sample_bounded(rng, low as f64, high as f64))
        .map(|x| (x.round() as i64).clamp(low, high))
        .unwrap_or_else(|| rng.range_i64(low, high));

    if let Some(mult) = c.multiple_of {
        if mult > 0.0 && mult.is_finite() {
            val = align_int_to_multiple(val, low, high, mult);
            // Post-alignment bound guarantee: if alignment escaped [low, high], pick nearest valid multiple in bounds.
            if val < low || val > high {
                val = align_int_to_multiple(rng.range_i64(low, high), low, high, mult)
                    .clamp(low, high);
            }
        }
    }
    Value::Number(Number::from(val))
}

/// Align an integer to an exact multiple of `mult` (including fractional multiples
/// such as `2.5`, whose integer multiples are multiples of `5`), staying strictly
/// within `[low, high]` whenever at least one valid multiple exists in that range.
pub(crate) fn align_int_to_multiple(val: i64, low: i64, high: i64, mult: f64) -> i64 {
    // Find smallest positive integer step that is an exact multiple of `mult`.
    let step: i64 = if (mult.fract()).abs() < 1e-9 {
        (mult.round() as i64).max(1)
    } else {
        (1..=10_000i64)
            .find(|&k| {
                let candidate = k as f64 * mult;
                (candidate - candidate.round()).abs() < 1e-9 && candidate.round() >= 1.0
            })
            .map(|k| (k as f64 * mult).round() as i64)
            .unwrap_or_else(|| (mult.round() as i64).max(1))
    };

    let aligned = val.div_euclid(step).saturating_mul(step);
    let cand_lo = if aligned < low {
        aligned.saturating_add(step)
    } else {
        aligned
    };
    let cand_hi = if aligned > high {
        aligned.saturating_sub(step)
    } else {
        aligned.saturating_add(step)
    };

    let lo_ok = cand_lo >= low && cand_lo <= high;
    let hi_ok = cand_hi >= low && cand_hi <= high;
    match (lo_ok, hi_ok) {
        (true, true) => {
            if val.abs_diff(cand_lo) <= val.abs_diff(cand_hi) {
                cand_lo
            } else {
                cand_hi
            }
        }
        (true, false) => cand_lo,
        (false, true) => cand_hi,
        (false, false) => {
            // Find smallest multiple >= low directly using Euclidean division.
            let rem = low.rem_euclid(step);
            let first = if rem == 0 {
                low
            } else {
                low.saturating_add(step - rem)
            };
            if first <= high {
                first
            } else {
                val.clamp(low, high)
            }
        }
    }
}

pub(crate) fn round_to_scale(val: f64, scale: u8) -> f64 {
    let rounded = if scale == 0 {
        val.round()
    } else {
        let factor = 10_f64.powi(i32::from(scale.min(12)));
        (val * factor).round() / factor
    };
    if rounded == 0.0 { 0.0 } else { rounded }
}

fn generate_float(rng: &mut MockRng, c: &Constraints, cdf: Option<&EmpiricalCdf>) -> Value {
    let (low, high) = c.effective_float_bounds();
    let mut val = cdf
        .and_then(|d| d.sample_bounded(rng, low, high))
        .unwrap_or_else(|| rng.range_f64(low, high));

    if let Some(mult) = c.multiple_of {
        if mult > 0.0 && mult.is_finite() {
            let mut aligned = (val / mult).round() * mult;
            if aligned < low {
                aligned = (low / mult).ceil() * mult;
            } else if aligned > high {
                aligned = (high / mult).floor() * mult;
            }
            val = aligned.clamp(low, high);
        }
    } else if let Some(scale) = c.decimal_scale {
        val = round_to_scale(val, scale).clamp(low, high);
        val = round_to_scale(val, scale);
    } else {
        val = (val * 100.0).round() / 100.0;
        val = val.clamp(low, high);
    }

    // Ensure rounding never lands on an exclusive boundary.
    let hits_ex_min = c.exclusive_min_float.is_some_and(|ex| val <= ex);
    let hits_ex_max = c.exclusive_max_float.is_some_and(|ex| val >= ex);
    if hits_ex_min || hits_ex_max {
        let mid = low + (high - low) * 0.5;
        if mid.is_finite()
            && c.exclusive_min_float.is_none_or(|ex| mid > ex)
            && c.exclusive_max_float.is_none_or(|ex| mid < ex)
        {
            val = mid;
        }
    }

    if val == 0.0 {
        val = 0.0;
    }
    let num = Number::from_f64(val).unwrap_or_else(|| Number::from(0));
    Value::Number(num)
}

pub(crate) fn generate_uuid(rng: &mut MockRng) -> String {
    let mut bytes = [0u8; 16];
    rng.fill_bytes(&mut bytes);
    uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .to_string()
}

pub(crate) fn generate_date(rng: &mut MockRng) -> String {
    let year = rng.range_i64(2015, 2026) as i16;
    let month = rng.range_i64(1, 12) as i8;
    let max_day = days_in_month(year, month);
    let day = rng.range_i64(1, max_day as i64) as i8;
    let date = jiff::civil::date(year, month, day);
    date.to_string()
}

pub(crate) fn generate_datetime(rng: &mut MockRng) -> String {
    let year = rng.range_i64(2020, 2026) as i16;
    let month = rng.range_i64(1, 12) as i8;
    let max_day = days_in_month(year, month);
    let day = rng.range_i64(1, max_day as i64) as i8;
    let hour = rng.range_i64(0, 23) as i8;
    let min = rng.range_i64(0, 59) as i8;
    let sec = rng.range_i64(0, 59) as i8;
    let dt = jiff::civil::date(year, month, day).at(hour, min, sec, 0);
    format!("{dt}Z")
}

fn days_in_month(year: i16, month: i8) -> i8 {
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        _ => 28,
    }
}

pub(crate) fn generate_semantic_string(rng: &mut MockRng, semantic: SemanticKind) -> String {
    match semantic {
        SemanticKind::Email => {
            let first = rng.choose(FIRST_NAMES).to_ascii_lowercase();
            let last = rng.choose(LAST_NAMES).to_ascii_lowercase();
            let num = rng.range_usize(1, 999);
            let domain = rng.choose(SAFE_DOMAINS);
            format!("{first}.{last}{num}@{domain}")
        }
        SemanticKind::FullName => {
            format!("{} {}", rng.choose(FIRST_NAMES), rng.choose(LAST_NAMES))
        }
        SemanticKind::FirstName => (*rng.choose(FIRST_NAMES)).to_string(),
        SemanticKind::LastName => (*rng.choose(LAST_NAMES)).to_string(),
        SemanticKind::Username => {
            let first = rng.choose(FIRST_NAMES).to_ascii_lowercase();
            let num = rng.range_usize(10, 9999);
            format!("{first}_{num}")
        }
        SemanticKind::Phone => {
            let area = rng.range_usize(200, 989);
            let mid = rng.range_usize(200, 999);
            let tail = rng.range_usize(1000, 9999);
            format!("+1-{area}-{mid}-{tail}")
        }
        SemanticKind::Uuid => generate_uuid(rng),
        SemanticKind::IpV4 => {
            // RFC 5737 TEST-NET-3 (203.0.113.0/24) safe documentation IPs
            let host = rng.range_usize(1, 254);
            format!("203.0.113.{host}")
        }
        SemanticKind::IpV6 => {
            let a = rng.range_usize(0, 0xffff);
            let b = rng.range_usize(1, 0xffff);
            format!("2001:db8::{a:x}:{b:x}")
        }
        SemanticKind::Url => {
            let domain = rng.choose(SAFE_DOMAINS);
            let slug = rng.choose(WORDS);
            let id = rng.range_usize(1, 9999);
            format!("https://{domain}/{slug}/{id}")
        }
        SemanticKind::Hostname => (*rng.choose(SAFE_DOMAINS)).to_string(),
        SemanticKind::Company => (*rng.choose(COMPANIES)).to_string(),
        SemanticKind::City => (*rng.choose(CITIES)).to_string(),
        SemanticKind::Country => (*rng.choose(COUNTRIES)).to_string(),
        SemanticKind::PostalCode => format!("{:05}", rng.range_usize(10000, 99950)),
        SemanticKind::StreetAddress => {
            let num = rng.range_usize(100, 9999);
            format!("{num} {}", rng.choose(STREETS))
        }
        SemanticKind::Date => generate_date(rng),
        SemanticKind::DateTime => generate_datetime(rng),
        SemanticKind::CreditCard => generate_luhn_test_card(rng),
        SemanticKind::Ssn => {
            let a = rng.range_usize(100, 665);
            let b = rng.range_usize(10, 99);
            let c = rng.range_usize(1000, 9999);
            format!("{a:03}-{b:02}-{c:04}")
        }
        SemanticKind::SecretToken => {
            let mut s = String::from("mock_tok_");
            for _ in 0..20 {
                let idx = rng.range_usize(0, 35);
                let ch = if idx < 10 {
                    (b'0' + idx as u8) as char
                } else {
                    (b'a' + (idx - 10) as u8) as char
                };
                s.push(ch);
            }
            s
        }
        SemanticKind::Currency => (*rng.choose(CURRENCIES)).to_string(),
        SemanticKind::Identifier => format!("id_{:06}", rng.range_usize(1, 999_999)),
    }
}

fn generate_string(
    rng: &mut MockRng,
    semantic: Option<SemanticKind>,
    constraints: &Constraints,
    hint: Option<&FieldHint<'_>>,
) -> String {
    // If a regex pattern is specified, attempt pattern-friendly synthesis first.
    if let Some(pat) = &constraints.pattern {
        if let Some(s) = try_generate_for_pattern(rng, pat.as_str(), pat.regex(), constraints) {
            return s;
        }
    }

    if constraints.format.as_deref() == Some("byte") {
        return generate_base64_string(rng, constraints);
    }

    if constraints.format.as_deref() == Some("time") {
        let hour = rng.range_usize(0, 23);
        let min = rng.range_usize(0, 59);
        let sec = rng.range_usize(0, 59);
        return fit_string_length(format!("{hour:02}:{min:02}:{sec:02}"), constraints);
    }

    // Weighted categorical synthesis for non-PII low-cardinality strings.
    if semantic.is_none() {
        if let Some(entries) = hint.and_then(|h| h.categorical_weights) {
            let min_len = constraints.min_len.unwrap_or(0);
            let max_len = constraints.max_len.unwrap_or(usize::MAX);
            let filtered: Vec<(&str, f64)> = entries
                .iter()
                .filter_map(|e| {
                    let s = e.value.as_str()?;
                    let len = s.chars().count();
                    if e.weight.is_finite() && e.weight > 0.0 && len >= min_len && len <= max_len {
                        Some((s, e.weight))
                    } else {
                        None
                    }
                })
                .collect();
            if let Some(chosen) = choose_weighted_str(rng, &filtered) {
                return chosen.to_string();
            }
        }
    }

    let raw = match semantic {
        Some(kind) => generate_semantic_string(rng, kind),
        None => {
            if let Some(len_cdf) = hint.and_then(|h| h.string_len_cdf) {
                let low = constraints.min_len.unwrap_or(1) as f64;
                let high = constraints
                    .max_len
                    .unwrap_or(256)
                    .max(constraints.min_len.unwrap_or(1)) as f64;
                if let Some(sampled) = len_cdf.sample_bounded(rng, low, high) {
                    let target = (sampled.round() as usize).clamp(low as usize, high as usize);
                    return synthesize_words_of_len(rng, target, constraints);
                }
            }
            let w1 = rng.choose(WORDS);
            let w2 = rng.choose(WORDS);
            format!("{w1}-{w2}")
        }
    };

    fit_string_length(raw, constraints)
}

fn choose_weighted_str<'a>(rng: &mut MockRng, items: &[(&'a str, f64)]) -> Option<&'a str> {
    if items.is_empty() {
        return None;
    }
    let total: f64 = items.iter().map(|(_, w)| *w).sum();
    if !total.is_finite() || total <= 0.0 {
        return None;
    }
    let target = rng.range_f64(0.0, total);
    let mut cum = 0.0;
    for &(s, w) in items {
        cum += w;
        if target <= cum {
            return Some(s);
        }
    }
    Some(items.last()?.0)
}

fn synthesize_words_of_len(
    rng: &mut MockRng,
    target_len: usize,
    constraints: &Constraints,
) -> String {
    if target_len == 0 {
        return fit_string_length(String::new(), constraints);
    }
    let mut out = String::with_capacity(target_len + 8);
    while out.chars().count() < target_len {
        if !out.is_empty() {
            out.push('-');
        }
        out.push_str(rng.choose(WORDS));
    }
    let fitted: String = out.chars().take(target_len).collect();
    fit_string_length(fitted, constraints)
}

fn generate_base64_string(rng: &mut MockRng, constraints: &Constraints) -> String {
    let min_len = constraints.min_len.unwrap_or(12);
    let target_chars = match constraints.max_len {
        Some(max_len) if max_len < 4 => return fit_string_length(String::new(), constraints),
        Some(max_len) => {
            let min_quads = min_len.div_ceil(4).max(1);
            let max_quads = (max_len / 4).max(1);
            min_quads.min(max_quads) * 4
        }
        None => min_len.div_ceil(4).max(3) * 4,
    };
    let byte_len = (target_chars / 4) * 3;
    let mut bytes = vec![0u8; byte_len];
    rng.fill_bytes(&mut bytes);
    let encoded = encode_base64(&bytes);
    fit_string_length(encoded, constraints)
}

pub(crate) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn generate_luhn_test_card(rng: &mut MockRng) -> String {
    let mut digits = Vec::with_capacity(16);
    digits.push(4u32); // Visa test prefix
    for _ in 0..14 {
        digits.push(rng.range_usize(0, 9) as u32);
    }
    let mut sum = 0u32;
    for (idx, &d) in digits.iter().rev().enumerate() {
        if idx % 2 == 0 {
            let doubled = d * 2;
            sum += if doubled > 9 { doubled - 9 } else { doubled };
        } else {
            sum += d;
        }
    }
    let check = (10 - (sum % 10)) % 10;
    digits.push(check);
    digits
        .iter()
        .map(|d| char::from_digit(*d, 10).unwrap_or('0'))
        .collect()
}

pub(crate) fn fit_string_length(mut s: String, constraints: &Constraints) -> String {
    let min_len = constraints.min_len.unwrap_or(0);
    let max_len = constraints.max_len;

    if let Some(max) = max_len {
        let char_count = s.chars().count();
        if char_count > max {
            s = s.chars().take(max).collect();
        }
    }
    while s.chars().count() < min_len {
        s.push('x');
    }
    s
}

/// Lightweight deterministic generator for common simple regex patterns
/// (e.g., `^[A-Z]{3}-\d{4}$`, `^[a-z0-9_]+$`, etc.).
fn try_generate_for_pattern(
    rng: &mut MockRng,
    source: &str,
    regex: &regex::Regex,
    constraints: &Constraints,
) -> Option<String> {
    let synthesized = synthesize_simple_regex(rng, source);
    let candidate = fit_string_length(synthesized, constraints);
    if regex.is_match(&candidate) {
        return Some(candidate);
    }
    // Fallback pool of common token shapes
    let fallbacks = [
        format!("ABC-{:04}", rng.range_usize(1000, 9999)),
        format!("abc_{:04}", rng.range_usize(1000, 9999)),
        format!("{:05}", rng.range_usize(10000, 99999)),
        format!("item{}", rng.range_usize(1, 999)),
    ];
    for fb in fallbacks {
        let c = fit_string_length(fb, constraints);
        if regex.is_match(&c) {
            return Some(c);
        }
    }
    None
}

fn synthesize_simple_regex(rng: &mut MockRng, pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    let mut out = String::new();

    while i < chars.len() {
        match chars[i] {
            '^' | '$' => i += 1,
            '\\' if i + 1 < chars.len() => {
                let kind = chars[i + 1];
                i += 2;
                let (rep_min, rep_max, consumed) = parse_quantifier(&chars[i..]);
                i += consumed;
                let count = rng.range_usize(rep_min, rep_max);
                for _ in 0..count {
                    match kind {
                        'd' => out.push((b'0' + rng.range_usize(0, 9) as u8) as char),
                        'w' => out.push((b'a' + rng.range_usize(0, 25) as u8) as char),
                        's' => out.push(' '),
                        other => out.push(other),
                    }
                }
            }
            '[' => {
                if let Some(end_rel) = chars[i + 1..].iter().position(|&c| c == ']') {
                    let class_slice = &chars[i + 1..i + 1 + end_rel];
                    let pool = expand_char_class(class_slice);
                    i = i + 2 + end_rel;
                    let (rep_min, rep_max, consumed) = parse_quantifier(&chars[i..]);
                    i += consumed;
                    let count = rng.range_usize(rep_min, rep_max);
                    if !pool.is_empty() {
                        for _ in 0..count {
                            out.push(*rng.choose(&pool));
                        }
                    }
                } else {
                    i += 1;
                }
            }
            '.' => {
                i += 1;
                let (rep_min, rep_max, consumed) = parse_quantifier(&chars[i..]);
                i += consumed;
                let count = rng.range_usize(rep_min, rep_max);
                for _ in 0..count {
                    out.push((b'a' + rng.range_usize(0, 25) as u8) as char);
                }
            }
            '(' | ')' | '|' => {
                i += 1;
            }
            lit => {
                i += 1;
                let (rep_min, rep_max, consumed) = parse_quantifier(&chars[i..]);
                i += consumed;
                let count = rng.range_usize(rep_min, rep_max);
                for _ in 0..count {
                    out.push(lit);
                }
            }
        }
    }

    out
}

fn parse_quantifier(slice: &[char]) -> (usize, usize, usize) {
    if slice.is_empty() {
        return (1, 1, 0);
    }
    match slice[0] {
        '+' => (1, 4, 1),
        '*' => (0, 3, 1),
        '?' => (0, 1, 1),
        '{' => {
            if let Some(end) = slice.iter().position(|&c| c == '}') {
                let inner: String = slice[1..end].iter().collect();
                let parts: Vec<&str> = inner.split(',').collect();
                if parts.len() == 1 {
                    if let Ok(n) = parts[0].trim().parse::<usize>() {
                        return (n, n, end + 1);
                    }
                } else if parts.len() == 2 {
                    let min = parts[0].trim().parse::<usize>().unwrap_or(1);
                    let max = parts[1]
                        .trim()
                        .parse::<usize>()
                        .unwrap_or(min.saturating_add(4));
                    return (min, max.max(min), end + 1);
                }
            }
            (1, 1, 0)
        }
        _ => (1, 1, 0),
    }
}

fn expand_char_class(slice: &[char]) -> Vec<char> {
    let mut pool = Vec::new();
    let mut i = 0;
    while i < slice.len() {
        if i + 2 < slice.len() && slice[i + 1] == '-' {
            let start = slice[i];
            let end = slice[i + 2];
            if start <= end {
                for ch in start..=end {
                    pool.push(ch);
                }
            }
            i += 3;
        } else if slice[i] == '^' && i == 0 {
            i += 1;
        } else {
            pool.push(slice[i]);
            i += 1;
        }
    }
    pool
}
