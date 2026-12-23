use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use regex::Regex;

use crate::ir::{PiiClass, SemanticKind};
use crate::stats::RecommendedAction;

static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}$").expect("valid email regex")
});

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
        .expect("valid uuid regex")
});

static SSN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{3})-(\d{2})-(\d{4})$").expect("valid ssn regex"));

static PHONE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\+?[1-9]\d{0,2}[\s.\-]?)?(\(?\d{3}\)?[\s.\-])\d{3}[\s.\-]\d{4}$")
        .expect("valid phone regex")
});

static URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^https?://[A-Za-z0-9.\-]+(?::\d+)?(?:/[^\s]*)?$").expect("valid url regex")
});

static SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(sk_(live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35})$")
        .expect("valid secret regex")
});

/// Map standard JSON Schema `format` strings to [`SemanticKind`].
pub fn semantic_from_format(format: &str) -> Option<SemanticKind> {
    match format {
        "email" | "idn-email" => Some(SemanticKind::Email),
        "uuid" => Some(SemanticKind::Uuid),
        "date" => Some(SemanticKind::Date),
        "date-time" => Some(SemanticKind::DateTime),
        "uri" | "iri" | "url" => Some(SemanticKind::Url),
        "ipv4" => Some(SemanticKind::IpV4),
        "ipv6" => Some(SemanticKind::IpV6),
        "hostname" | "idn-hostname" => Some(SemanticKind::Hostname),
        _ => None,
    }
}

/// Infer likely semantic kind from a field/column name using token-aware heuristics.
pub fn infer_semantic_from_name(field_name: &str) -> Option<SemanticKind> {
    let norm = normalize_name(field_name);
    let tokens: Vec<&str> = norm.split('_').filter(|t| !t.is_empty()).collect();

    if tokens.is_empty() {
        return None;
    }

    if norm.contains("email") || norm == "e_mail" {
        return Some(SemanticKind::Email);
    }
    if norm == "ssn" || norm.contains("social_security") {
        return Some(SemanticKind::Ssn);
    }
    if norm.contains("credit_card") || norm.contains("card_number") || norm == "cc_number" {
        return Some(SemanticKind::CreditCard);
    }
    if norm.contains("api_key") || norm.contains("secret") || norm.contains("access_token") {
        return Some(SemanticKind::SecretToken);
    }
    if norm.contains("phone") || norm.contains("mobile") || norm == "tel" || norm == "telephone" {
        return Some(SemanticKind::Phone);
    }
    if norm == "uuid" || norm == "guid" || norm.ends_with("_uuid") || norm.ends_with("_guid") {
        return Some(SemanticKind::Uuid);
    }
    if norm == "ip" || norm == "ipv4" || norm.ends_with("_ip") || norm == "ip_address" {
        return Some(SemanticKind::IpV4);
    }
    if norm == "ipv6" || norm.ends_with("_ipv6") {
        return Some(SemanticKind::IpV6);
    }
    if norm == "url"
        || norm == "uri"
        || norm.ends_with("_url")
        || norm.ends_with("_uri")
        || norm == "website"
    {
        return Some(SemanticKind::Url);
    }
    if norm == "hostname" || norm == "host" || norm == "domain" {
        return Some(SemanticKind::Hostname);
    }
    if norm == "first_name" || norm == "given_name" || norm == "fname" {
        return Some(SemanticKind::FirstName);
    }
    if norm == "last_name" || norm == "family_name" || norm == "surname" || norm == "lname" {
        return Some(SemanticKind::LastName);
    }
    if norm == "username" || norm == "user_name" || norm == "handle" || norm == "login" {
        return Some(SemanticKind::Username);
    }
    if norm == "full_name" || norm == "name" || norm == "customer_name" || norm == "display_name" {
        return Some(SemanticKind::FullName);
    }
    if norm == "company" || norm == "company_name" || norm == "organization" || norm == "org_name" {
        return Some(SemanticKind::Company);
    }
    if norm == "city" || norm.ends_with("_city") {
        return Some(SemanticKind::City);
    }
    if norm == "country" || norm == "country_code" || norm.ends_with("_country") {
        return Some(SemanticKind::Country);
    }
    if norm == "zip" || norm == "zip_code" || norm == "postal_code" || norm == "postcode" {
        return Some(SemanticKind::PostalCode);
    }
    if norm == "address"
        || norm == "street"
        || norm == "street_address"
        || norm.ends_with("_address")
    {
        return Some(SemanticKind::StreetAddress);
    }
    if norm == "currency" || norm == "currency_code" {
        return Some(SemanticKind::Currency);
    }
    if norm.ends_with("_at") || norm.contains("timestamp") || norm == "datetime" {
        return Some(SemanticKind::DateTime);
    }
    if norm.ends_with("_date")
        || norm == "date"
        || norm == "dob"
        || norm == "birth_date"
        || norm == "birthday"
    {
        return Some(SemanticKind::Date);
    }
    if norm == "id" || norm.ends_with("_id") {
        return Some(SemanticKind::Identifier);
    }

    None
}

/// Detect semantic/PII type from a single raw string value.
pub fn detect_value_semantic(raw: &str) -> Option<SemanticKind> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return None;
    }

    if SECRET_RE.is_match(trimmed) {
        return Some(SemanticKind::SecretToken);
    }
    if UUID_RE.is_match(trimmed) {
        return Some(SemanticKind::Uuid);
    }
    if EMAIL_RE.is_match(trimmed) {
        return Some(SemanticKind::Email);
    }
    if is_valid_ssn(trimmed) {
        return Some(SemanticKind::Ssn);
    }
    if is_valid_credit_card(trimmed) {
        return Some(SemanticKind::CreditCard);
    }
    if trimmed.parse::<Ipv4Addr>().is_ok() {
        return Some(SemanticKind::IpV4);
    }
    if trimmed.contains(':') && trimmed.parse::<Ipv6Addr>().is_ok() {
        return Some(SemanticKind::IpV6);
    }
    if URL_RE.is_match(trimmed) {
        return Some(SemanticKind::Url);
    }
    if trimmed.len() == 10 && trimmed.parse::<jiff::civil::Date>().is_ok() {
        return Some(SemanticKind::Date);
    }
    if trimmed.contains('T') && trimmed.parse::<jiff::Timestamp>().is_ok() {
        return Some(SemanticKind::DateTime);
    }
    if PHONE_RE.is_match(trimmed) {
        return Some(SemanticKind::Phone);
    }

    None
}

/// Map a detected PII semantic kind to a recommended anonymization action.
///
/// Since v0.2.0, `City` maps to `Pseudonymize` (instead of `Generalize`) to align
/// with actionable Phase 2 policy strategies emitted by `inspect --emit-policy`.
pub fn recommended_action(pii: Option<SemanticKind>) -> RecommendedAction {
    match pii {
        None => RecommendedAction::Keep,
        Some(SemanticKind::SecretToken) => RecommendedAction::Redact,
        Some(SemanticKind::PostalCode) => RecommendedAction::Generalize,
        Some(_) => RecommendedAction::Pseudonymize,
    }
}

/// Returns true if a column name looks like a date-of-birth field.
pub fn is_birth_date_name(column_name: &str) -> bool {
    let norm = normalize_name(column_name);
    matches!(
        norm.as_str(),
        "dob" | "birth_date" | "birthdate" | "birthday" | "date_of_birth"
    ) || norm.ends_with("_birth_date")
        || norm.ends_with("_dob")
}

/// Combine column-name heuristics with value-level hit ratios into a PII decision.
pub fn classify_column_pii(
    column_name: &str,
    non_null_count: u64,
    value_hits: &[(SemanticKind, u64)],
) -> (Option<SemanticKind>, PiiClass, f64) {
    // Prefer strong value-level matches first.
    if non_null_count > 0 {
        if let Some((best_kind, best_count)) = value_hits
            .iter()
            .filter(|(k, _)| k.is_pii())
            .max_by_key(|(_, c)| *c)
        {
            let ratio = *best_count as f64 / non_null_count as f64;
            if ratio >= 0.6 {
                let name_hint = infer_semantic_from_name(column_name);
                let confidence = if name_hint == Some(*best_kind) {
                    (ratio * 0.99).min(0.99)
                } else {
                    (ratio * 0.95).min(0.95)
                };
                return (
                    Some(*best_kind),
                    best_kind.default_pii_class(),
                    round2(confidence),
                );
            }
        }
    }

    // Fall back to column-name heuristics for free-form PII columns like `full_name`, `address`.
    if let Some(name_kind) = infer_semantic_from_name(column_name) {
        if name_kind.is_pii() {
            let confidence = match name_kind {
                SemanticKind::Email
                | SemanticKind::Ssn
                | SemanticKind::CreditCard
                | SemanticKind::SecretToken => 0.85,
                SemanticKind::FullName
                | SemanticKind::FirstName
                | SemanticKind::LastName
                | SemanticKind::Phone
                | SemanticKind::StreetAddress => 0.80,
                SemanticKind::Identifier | SemanticKind::Uuid => 0.75,
                _ => 0.70,
            };
            return (Some(name_kind), name_kind.default_pii_class(), confidence);
        }
    }

    (None, PiiClass::None, 0.0)
}

fn normalize_name(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    let mut prev_lower = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && prev_lower {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else {
            if !out.ends_with('_') {
                out.push('_');
            }
            prev_lower = false;
        }
    }
    out.trim_matches('_').to_string()
}

/// Validates a US SSN (`AAA-GG-SSSS`) excluding invalid area/group/serial blocks.
pub fn is_valid_ssn(s: &str) -> bool {
    let Some(caps) = SSN_RE.captures(s) else {
        return false;
    };
    let area: u32 = caps[1].parse().unwrap_or(0);
    let group: u32 = caps[2].parse().unwrap_or(0);
    let serial: u32 = caps[3].parse().unwrap_or(0);
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

/// Validates a credit card string (13–19 digits, optional spaces/hyphens) using Luhn.
pub fn is_valid_credit_card(s: &str) -> bool {
    if !s
        .chars()
        .all(|c| c.is_ascii_digit() || c == ' ' || c == '-')
    {
        return false;
    }
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    // Common issuer leading digits: 3 (Amex/Diners), 4 (Visa), 5 (Mastercard), 6 (Discover)
    if !matches!(digits[0], 3..=6) {
        return false;
    }
    luhn_check(&digits)
}

fn luhn_check(digits: &[u32]) -> bool {
    let mut sum = 0u32;
    for (idx, &d) in digits.iter().rev().enumerate() {
        if idx % 2 == 1 {
            let doubled = d * 2;
            sum += if doubled > 9 { doubled - 9 } else { doubled };
        } else {
            sum += d;
        }
    }
    sum % 10 == 0
}

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_heuristics_handle_camel_and_snake_case() {
        assert_eq!(
            infer_semantic_from_name("userEmail"),
            Some(SemanticKind::Email)
        );
        assert_eq!(
            infer_semantic_from_name("customer_id"),
            Some(SemanticKind::Identifier)
        );
        assert_eq!(
            infer_semantic_from_name("firstName"),
            Some(SemanticKind::FirstName)
        );
        assert_eq!(
            infer_semantic_from_name("createdAt"),
            Some(SemanticKind::DateTime)
        );
        assert_eq!(
            infer_semantic_from_name("birth_date"),
            Some(SemanticKind::Date)
        );
        assert_eq!(infer_semantic_from_name("amount_cents"), None);
    }

    #[test]
    fn value_detectors_match_pii_and_reject_invalid() {
        assert_eq!(
            detect_value_semantic("alice@example.com"),
            Some(SemanticKind::Email)
        );
        assert_eq!(
            detect_value_semantic("550e8400-e29b-41d4-a716-446655440000"),
            Some(SemanticKind::Uuid)
        );
        assert_eq!(
            detect_value_semantic("123-45-6789"),
            Some(SemanticKind::Ssn)
        );
        assert_eq!(detect_value_semantic("000-45-6789"), None);
        assert_eq!(detect_value_semantic("666-45-6789"), None);
        assert_eq!(
            detect_value_semantic("4111-1111-1111-1111"),
            Some(SemanticKind::CreditCard)
        );
        assert_eq!(detect_value_semantic("4111-1111-1111-1112"), None);
        assert_eq!(
            detect_value_semantic("192.168.1.1"),
            Some(SemanticKind::IpV4)
        );
        assert_eq!(
            detect_value_semantic("2026-02-28"),
            Some(SemanticKind::Date)
        );
        assert_eq!(
            detect_value_semantic("2026-02-28T12:30:00Z"),
            Some(SemanticKind::DateTime)
        );
        assert_eq!(
            detect_value_semantic("+1-415-555-0199"),
            Some(SemanticKind::Phone)
        );
    }
}
