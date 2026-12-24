use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Number, Value};

use crate::anonymize::crypto::{Salt, derive_keyed_seed};
use crate::anonymize::ff1::{
    FF1_MAX_INT_DIGITS, FF1_MAX_STRING_DIGITS, FF1_MIN_DIGITS, encrypt_decimal_with_salt,
    is_allowed_fpe_separator,
};
use crate::anonymize::policy::{CanonicalType, GeneralizePrecision, ScrubDetector};
use crate::generator::data::{FIRST_NAMES, LAST_NAMES, SAFE_DOMAINS};
use crate::generator::realistic::{generate_semantic_string, generate_uuid};
use crate::generator::{MockRng, SeedSource};
use crate::ir::SemanticKind;
use crate::semantic;

/// Maximum safe IEEE-754 integer (`2^53 - 1`, ≈ 9 × 10^15) for cross-language JSON parity.
const MAX_SAFE_INT: i64 = (1i64 << 53) - 1;

static INLINE_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(sk_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35})\b")
        .expect("valid inline secret regex")
});

static INLINE_EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}\b")
        .expect("valid inline email regex")
});

static INLINE_CC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:[3-6]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{1,7}|[3-6]\d{12,18})\b")
        .expect("valid inline cc regex")
});

static INLINE_SSN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").expect("valid inline ssn regex"));

static INLINE_IPV4_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("valid inline ipv4 regex"));

static INLINE_IPV6_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}|::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4}",
    )
    .expect("valid inline ipv6 regex")
});

static INLINE_PHONE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\+?[1-9]\d{0,2}[\s.\-])?(?:\(\d{3}\)|\d{3})[\s.\-]\d{3}[\s.\-]\d{4}\b")
        .expect("valid inline phone regex")
});

/// Synthesize a format-preserving pseudonym from `(salt, namespace, canonical_type, canonical_str, counter)`.
pub fn synthesize_pseudonym(
    salt: &Salt,
    namespace: &str,
    canonical_type: CanonicalType,
    canonical_bytes: &[u8],
    semantic: Option<SemanticKind>,
    counter: u64,
) -> Value {
    let key = derive_keyed_seed(salt, namespace, canonical_type, counter, canonical_bytes);
    let mut rng = MockRng::from_source(SeedSource::Keyed(*key));

    match (semantic, canonical_type) {
        (Some(SemanticKind::Uuid), _) | (None, CanonicalType::Uuid) => {
            Value::String(generate_uuid(&mut rng))
        }
        (Some(SemanticKind::Email), _) => {
            let first = rng.choose(FIRST_NAMES).to_ascii_lowercase();
            let last = rng.choose(LAST_NAMES).to_ascii_lowercase();
            let domain = rng.choose(SAFE_DOMAINS);
            let mut hex_bytes = [0u8; 3];
            rng.fill_bytes(&mut hex_bytes);
            let suffix = format!(
                "{:02x}{:02x}{:02x}",
                hex_bytes[0], hex_bytes[1], hex_bytes[2]
            );
            Value::String(format!("{first}.{last}.{suffix}@{domain}"))
        }
        (None | Some(SemanticKind::Identifier), CanonicalType::Integer) => {
            let n = rng.range_i64(1, MAX_SAFE_INT);
            Value::Number(Number::from(n))
        }
        (Some(kind), _) => Value::String(generate_semantic_string(&mut rng, kind)),
        (None, CanonicalType::String) => {
            let mut token_bytes = [0u8; 8];
            rng.fill_bytes(&mut token_bytes);
            let mut out = String::with_capacity(21);
            out.push_str("anon_");
            for b in token_bytes {
                out.push_str(&format!("{b:02x}"));
            }
            Value::String(out)
        }
    }
}

/// Apply bijective NIST SP 800-38G FF1 format-preserving encryption to a fixed-width numeric ID.
pub fn apply_fpe(
    salt: &Salt,
    namespace: &str,
    canonical_type: CanonicalType,
    width: Option<usize>,
    preserve_format: bool,
    val: &Value,
) -> std::result::Result<Value, &'static str> {
    match canonical_type {
        CanonicalType::Uuid => Err("FPE does not support uuid canonical_type"),
        CanonicalType::Integer => {
            let w = width.ok_or("integer FPE requires explicit width (6..=18)")?;
            if !(FF1_MIN_DIGITS..=FF1_MAX_INT_DIGITS).contains(&w) {
                return Err("integer FPE width must be between 6 and 18 digits");
            }
            let n: u64 = match val {
                Value::Number(num) => {
                    if let Some(u) = num.as_u64() {
                        u
                    } else if let Some(i) = num.as_i64() {
                        if i < 0 {
                            return Err("integer FPE rejects negative integers");
                        }
                        i as u64
                    } else {
                        return Err(
                            "expected exact non-negative integer for integer FPE (floats rejected)",
                        );
                    }
                }
                Value::String(s) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                        return Err("expected non-negative base-10 integer string for integer FPE");
                    }
                    trimmed
                        .parse::<u64>()
                        .map_err(|_| "integer value out of u64 range for integer FPE")?
                }
                _ => return Err("expected non-negative integer for integer FPE"),
            };

            let limit = 10u64.pow(w as u32);
            if n >= limit {
                return Err("integer value exceeds 10^width domain bound for FPE");
            }

            let padded = format!("{n:0w$}");
            let ct = encrypt_decimal_with_salt(salt, namespace, CanonicalType::Integer, &padded)?;
            let parsed = ct
                .parse::<i64>()
                .map_err(|_| "failed to parse FF1 encrypted integer")?;
            Ok(Value::Number(Number::from(parsed)))
        }
        CanonicalType::String => {
            if preserve_format {
                let raw = match val {
                    Value::String(s) => s.as_str(),
                    _ => return Err("expected string value when FPE preserve_format = true"),
                };
                let mut digits = String::new();
                for ch in raw.chars() {
                    if ch.is_ascii_digit() {
                        digits.push(ch);
                    } else if !is_allowed_fpe_separator(ch) {
                        return Err(
                            "FPE preserve_format rejects non-separator characters (only digits and '-', ' ', '.', '/', '(', ')' are allowed)",
                        );
                    }
                }
                validate_fpe_string_digit_count(digits.len(), width)?;
                let ct =
                    encrypt_decimal_with_salt(salt, namespace, CanonicalType::String, &digits)?;
                let mut ct_chars = ct.chars();
                let rebuilt: String = raw
                    .chars()
                    .map(|ch| {
                        if ch.is_ascii_digit() {
                            ct_chars.next().unwrap_or(ch)
                        } else {
                            ch
                        }
                    })
                    .collect();
                Ok(Value::String(rebuilt))
            } else {
                let digits_owned: String;
                let digits = match val {
                    Value::String(s) => s.trim(),
                    Value::Number(num) => {
                        if let Some(u) = num.as_u64() {
                            digits_owned = u.to_string();
                            digits_owned.as_str()
                        } else if let Some(i) = num.as_i64() {
                            if i < 0 {
                                return Err("string FPE rejects negative numbers");
                            }
                            digits_owned = i.to_string();
                            digits_owned.as_str()
                        } else {
                            return Err("string FPE rejects floating-point numbers");
                        }
                    }
                    _ => return Err("expected digit string or non-negative integer for FPE"),
                };
                if !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("FPE input must contain only ASCII decimal digits");
                }
                validate_fpe_string_digit_count(digits.len(), width)?;
                let ct = encrypt_decimal_with_salt(salt, namespace, CanonicalType::String, digits)?;
                Ok(Value::String(ct))
            }
        }
    }
}

fn validate_fpe_string_digit_count(
    len: usize,
    width: Option<usize>,
) -> std::result::Result<(), &'static str> {
    if let Some(w) = width {
        if len != w {
            return Err("FPE input digit count does not match configured width");
        }
    }
    if !(FF1_MIN_DIGITS..=FF1_MAX_STRING_DIGITS).contains(&len) {
        return Err("FPE input must contain between 6 and 36 decimal digits");
    }
    Ok(())
}

/// Mask a string representation, enforcing the short-value full-mask safety rule.
pub fn apply_mask(
    val: &Value,
    keep_first: usize,
    keep_last: usize,
    mask_char: char,
    preserve_format: bool,
) -> Value {
    let text = value_to_string(val);
    let chars: Vec<char> = text.chars().collect();

    if preserve_format {
        let alnum_indices: Vec<usize> = chars
            .iter()
            .enumerate()
            .filter_map(|(i, c)| if c.is_alphanumeric() { Some(i) } else { None })
            .collect();
        let total = alnum_indices.len();
        let mask_all = total <= keep_first.saturating_add(keep_last);
        let mut out = chars;
        for (pos, &idx) in alnum_indices.iter().enumerate() {
            let keep = !mask_all && (pos < keep_first || pos >= total.saturating_sub(keep_last));
            if !keep {
                out[idx] = mask_char;
            }
        }
        Value::String(out.into_iter().collect())
    } else {
        let total = chars.len();
        let mask_all = total <= keep_first.saturating_add(keep_last);
        let out: String = chars
            .into_iter()
            .enumerate()
            .map(|(pos, ch)| {
                let keep =
                    !mask_all && (pos < keep_first || pos >= total.saturating_sub(keep_last));
                if keep { ch } else { mask_char }
            })
            .collect();
        Value::String(out)
    }
}

/// Generalize dates, timestamps, IP addresses, postal codes, or numeric buckets.
pub fn apply_generalize(
    val: &Value,
    precision: Option<GeneralizePrecision>,
    bucket_size: Option<f64>,
) -> std::result::Result<Value, &'static str> {
    if let Some(size) = bucket_size {
        return generalize_number(val, size);
    }

    let prec = precision.ok_or("generalize rule missing precision or bucket_size")?;
    let raw = match val {
        Value::String(s) => s.trim(),
        _ => return Err("expected string value for precision-based generalize"),
    };

    match prec {
        GeneralizePrecision::Decade | GeneralizePrecision::Year | GeneralizePrecision::Month => {
            generalize_temporal(raw, prec)
        }
        GeneralizePrecision::Ipv4_24 => {
            let ip: Ipv4Addr = raw.parse().map_err(|_| "invalid IPv4 address")?;
            let [a, b, c, _] = ip.octets();
            Ok(Value::String(Ipv4Addr::new(a, b, c, 0).to_string()))
        }
        GeneralizePrecision::Ipv4_16 => {
            let ip: Ipv4Addr = raw.parse().map_err(|_| "invalid IPv4 address")?;
            let [a, b, _, _] = ip.octets();
            Ok(Value::String(Ipv4Addr::new(a, b, 0, 0).to_string()))
        }
        GeneralizePrecision::Ipv6_48 => {
            let ip: Ipv6Addr = raw.parse().map_err(|_| "invalid IPv6 address")?;
            let segs = ip.segments();
            Ok(Value::String(
                Ipv6Addr::new(segs[0], segs[1], segs[2], 0, 0, 0, 0, 0).to_string(),
            ))
        }
        GeneralizePrecision::Prefix3 => Ok(Value::String(generalize_postal_prefix3(raw))),
    }
}

fn generalize_temporal(
    raw: &str,
    prec: GeneralizePrecision,
) -> std::result::Result<Value, &'static str> {
    if let Ok(date) = raw.parse::<jiff::civil::Date>() {
        let (y, m) = bucket_ym(date.year(), date.month(), prec);
        let out = jiff::civil::date(y, m, 1);
        return Ok(Value::String(out.to_string()));
    }
    if let Ok(ts) = raw.parse::<jiff::Timestamp>() {
        let dt = ts.to_zoned(jiff::tz::TimeZone::UTC).datetime();
        let (y, m) = bucket_ym(dt.year(), dt.month(), prec);
        let out = jiff::civil::date(y, m, 1).at(0, 0, 0, 0);
        return Ok(Value::String(format!("{out}Z")));
    }
    Err("expected ISO-8601 date (YYYY-MM-DD) or RFC 3339 timestamp")
}

fn bucket_ym(year: i16, month: i8, prec: GeneralizePrecision) -> (i16, i8) {
    match prec {
        GeneralizePrecision::Decade => {
            let floored = year.div_euclid(10) * 10;
            (floored, 1)
        }
        GeneralizePrecision::Year => (year, 1),
        GeneralizePrecision::Month => (year, month),
        _ => (year, month),
    }
}

fn generalize_postal_prefix3(raw: &str) -> String {
    let alnum_count = raw.chars().filter(|c| c.is_alphanumeric()).count();
    let keep = if alnum_count < 4 { 0 } else { 3 };
    let mut seen = 0usize;
    raw.chars()
        .map(|c| {
            if c.is_alphanumeric() {
                seen += 1;
                if seen <= keep { c } else { '0' }
            } else {
                c
            }
        })
        .collect()
}

fn generalize_number(val: &Value, bucket_size: f64) -> std::result::Result<Value, &'static str> {
    let (num, was_int) = match val {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                (i as f64, true)
            } else if let Some(u) = n.as_u64() {
                (u as f64, true)
            } else if let Some(f) = n.as_f64() {
                (f, false)
            } else {
                return Err("unrepresentable JSON number");
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if let Ok(i) = trimmed.parse::<i64>() {
                (i as f64, true)
            } else if let Ok(f) = trimmed.parse::<f64>() {
                if !f.is_finite() {
                    return Err("non-finite numeric value");
                }
                (f, false)
            } else {
                return Err("expected numeric value for bucket_size generalize");
            }
        }
        _ => return Err("expected numeric value for bucket_size generalize"),
    };

    let bucketed = (num / bucket_size).floor() * bucket_size;
    if !bucketed.is_finite() {
        return Err("bucketed numeric value overflowed f64");
    }

    if was_int
        && bucket_size.fract() == 0.0
        && bucketed >= i64::MIN as f64
        && bucketed <= i64::MAX as f64
    {
        Ok(Value::Number(Number::from(bucketed as i64)))
    } else {
        Number::from_f64(bucketed)
            .map(Value::Number)
            .ok_or("failed to represent bucketed float")
    }
}

#[derive(Debug, Clone)]
struct SpanMatch {
    start: usize,
    end: usize,
    priority: u8,
    tag: &'static str,
}

/// Scrub inline PII patterns in free text using single-pass overlap-resolved span replacement.
///
/// Only scans JSON string values; non-string scalars pass through unchanged (use `pseudonymize`,
/// `redact`, or `mask` for numeric PII fields).
pub fn apply_scrub_text(
    val: &Value,
    detectors: &[ScrubDetector],
    custom_replacement: Option<&str>,
) -> Value {
    let text = match val {
        Value::String(s) => s.as_str(),
        other => return other.clone(),
    };

    let mut spans = Vec::new();
    for &det in detectors {
        match det {
            ScrubDetector::SecretToken => {
                for m in INLINE_SECRET_RE.find_iter(text) {
                    spans.push(SpanMatch {
                        start: m.start(),
                        end: m.end(),
                        priority: 1,
                        tag: "[REDACTED_SECRET]",
                    });
                }
            }
            ScrubDetector::Email => {
                for m in INLINE_EMAIL_RE.find_iter(text) {
                    spans.push(SpanMatch {
                        start: m.start(),
                        end: m.end(),
                        priority: 2,
                        tag: "[REDACTED_EMAIL]",
                    });
                }
            }
            ScrubDetector::CreditCard => {
                for m in INLINE_CC_RE.find_iter(text) {
                    if semantic::is_valid_credit_card(m.as_str()) {
                        spans.push(SpanMatch {
                            start: m.start(),
                            end: m.end(),
                            priority: 3,
                            tag: "[REDACTED_CREDIT_CARD]",
                        });
                    }
                }
            }
            ScrubDetector::Ssn => {
                for m in INLINE_SSN_RE.find_iter(text) {
                    if semantic::is_valid_ssn(m.as_str()) {
                        spans.push(SpanMatch {
                            start: m.start(),
                            end: m.end(),
                            priority: 4,
                            tag: "[REDACTED_SSN]",
                        });
                    }
                }
            }
            ScrubDetector::Ipv6 => {
                for m in INLINE_IPV6_RE.find_iter(text) {
                    let s = m.as_str();
                    if s.contains(':') && s.len() >= 3 && s.parse::<Ipv6Addr>().is_ok() {
                        spans.push(SpanMatch {
                            start: m.start(),
                            end: m.end(),
                            priority: 5,
                            tag: "[REDACTED_IPV6]",
                        });
                    }
                }
            }
            ScrubDetector::Ipv4 => {
                for m in INLINE_IPV4_RE.find_iter(text) {
                    if m.as_str().parse::<Ipv4Addr>().is_ok() {
                        spans.push(SpanMatch {
                            start: m.start(),
                            end: m.end(),
                            priority: 6,
                            tag: "[REDACTED_IPV4]",
                        });
                    }
                }
            }
            ScrubDetector::Phone => {
                for m in INLINE_PHONE_RE.find_iter(text) {
                    spans.push(SpanMatch {
                        start: m.start(),
                        end: m.end(),
                        priority: 7,
                        tag: "[REDACTED_PHONE]",
                    });
                }
            }
        }
    }

    if spans.is_empty() {
        return Value::String(text.to_string());
    }

    // Resolve overlaps strictly by detector priority (lower wins), then longer span, then start offset.
    spans.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| a.start.cmp(&b.start))
    });

    let mut chosen: Vec<SpanMatch> = Vec::with_capacity(spans.len());
    for span in spans {
        let overlaps = chosen
            .iter()
            .any(|c| span.start < c.end && c.start < span.end);
        if !overlaps {
            chosen.push(span);
        }
    }
    chosen.sort_by_key(|s| s.start);

    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for span in chosen {
        out.push_str(&text[last..span.start]);
        out.push_str(custom_replacement.unwrap_or(span.tag));
        last = span.end;
    }
    out.push_str(&text[last..]);

    Value::String(out)
}

fn value_to_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => String::new(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_preserves_format_and_protects_short_values() {
        assert_eq!(
            apply_mask(&serde_json::json!("123-45-6789"), 0, 4, '*', true),
            serde_json::json!("***-**-6789")
        );
        // Short value <= keep_first + keep_last must mask ALL characters
        assert_eq!(
            apply_mask(&serde_json::json!("1234"), 0, 4, '*', false),
            serde_json::json!("****")
        );
        assert_eq!(
            apply_mask(&serde_json::json!("12-34"), 2, 2, '#', true),
            serde_json::json!("##-##")
        );
    }

    #[test]
    fn generalize_handles_dates_ips_postal_and_buckets() {
        assert_eq!(
            apply_generalize(
                &serde_json::json!("1987-04-12"),
                Some(GeneralizePrecision::Decade),
                None
            )
            .unwrap(),
            serde_json::json!("1980-01-01")
        );
        assert_eq!(
            apply_generalize(
                &serde_json::json!("1987-04-12T15:30:00Z"),
                Some(GeneralizePrecision::Year),
                None
            )
            .unwrap(),
            serde_json::json!("1987-01-01T00:00:00Z")
        );
        assert_eq!(
            apply_generalize(
                &serde_json::json!("192.168.1.42"),
                Some(GeneralizePrecision::Ipv4_24),
                None
            )
            .unwrap(),
            serde_json::json!("192.168.1.0")
        );
        assert_eq!(
            apply_generalize(
                &serde_json::json!("2001:db8:85a3::8a2e:370:7334"),
                Some(GeneralizePrecision::Ipv6_48),
                None
            )
            .unwrap(),
            serde_json::json!("2001:db8:85a3::")
        );
        assert_eq!(
            apply_generalize(
                &serde_json::json!("94107"),
                Some(GeneralizePrecision::Prefix3),
                None
            )
            .unwrap(),
            serde_json::json!("94100")
        );
        assert_eq!(
            apply_generalize(
                &serde_json::json!("941"),
                Some(GeneralizePrecision::Prefix3),
                None
            )
            .unwrap(),
            serde_json::json!("000")
        );
        assert_eq!(
            apply_generalize(&serde_json::json!(87500), None, Some(10_000.0)).unwrap(),
            serde_json::json!(80000)
        );
        assert!(
            apply_generalize(
                &serde_json::json!("not-a-date"),
                Some(GeneralizePrecision::Decade),
                None
            )
            .is_err()
        );
    }

    #[test]
    fn scrub_text_replaces_inline_pii_and_skips_invalid_luhn_and_ssn() {
        let input = serde_json::json!(
            "Contact alice@corp.io or +1-415-555-0199, card 4111-1111-1111-1111, fake 4111-1111-1111-1112, ssn 123-45-6789, fake 000-45-6789, ip 10.0.0.42, tok sk_live_AbCdEfGhIjKlMnOpQrSt"
        );
        let out = apply_scrub_text(&input, &ScrubDetector::all(), None);
        let s = out.as_str().unwrap();
        assert!(s.contains("[REDACTED_EMAIL]"));
        assert!(s.contains("[REDACTED_PHONE]"));
        assert!(s.contains("[REDACTED_CREDIT_CARD]"));
        assert!(s.contains("4111-1111-1111-1112"));
        assert!(s.contains("[REDACTED_SSN]"));
        assert!(s.contains("000-45-6789"));
        assert!(s.contains("[REDACTED_IPV4]"));
        assert!(s.contains("[REDACTED_SECRET]"));
        assert!(!s.contains("alice@corp.io"));
        assert!(!s.contains("123-45-6789"));
        assert!(!s.contains("4111-1111-1111-1111"));

        // Custom replacement overrides tags globally
        let custom = apply_scrub_text(
            &serde_json::json!("Email alice@corp.io from 10.0.0.1"),
            &[ScrubDetector::Email, ScrubDetector::Ipv4],
            Some("***"),
        );
        assert_eq!(custom, serde_json::json!("Email *** from ***"));

        // Higher-priority detector must win even when a lower-priority span starts earlier.
        // Phone regex matches `123-456-7890` starting at offset 0, while Email (`7890@corp.io`)
        // starts later with higher priority (2 vs 7).
        let overlap = apply_scrub_text(
            &serde_json::json!("123-456-7890@corp.io"),
            &[ScrubDetector::Email, ScrubDetector::Phone],
            None,
        );
        assert_eq!(overlap, serde_json::json!("[REDACTED_EMAIL]"));
    }
}
