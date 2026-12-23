use std::collections::HashMap;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::error::{MocksmithError, Result};
use crate::ir::SemanticKind;
use crate::semantic;
use crate::stats::{DatasetStats, RecommendedAction};

/// Fail-closed TOML anonymization policy (`version = 1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    #[serde(default)]
    pub defaults: PolicyDefaults,
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub namespaces: IndexMap<String, NamespaceRule>,
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub columns: IndexMap<String, ColumnRule>,
}

/// Global policy defaults (`preserve_nulls` is global-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDefaults {
    #[serde(default)]
    pub on_unmatched_column: UnmatchedAction,
    #[serde(default = "default_true")]
    pub preserve_nulls: bool,
    #[serde(default)]
    pub on_parse_error: OnParseError,
}

impl Default for PolicyDefaults {
    fn default() -> Self {
        Self {
            on_unmatched_column: UnmatchedAction::Error,
            preserve_nulls: true,
            on_parse_error: OnParseError::Error,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnmatchedAction {
    #[default]
    Error,
    Redact,
    Drop,
    Keep,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnParseError {
    #[default]
    Error,
    Redact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    Keep,
    Drop,
    Redact,
    Mask,
    Generalize,
    ScrubText,
    Pseudonymize,
}

impl Strategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::Drop => "drop",
            Self::Redact => "redact",
            Self::Mask => "mask",
            Self::Generalize => "generalize",
            Self::ScrubText => "scrub_text",
            Self::Pseudonymize => "pseudonymize",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalType {
    String,
    Integer,
    Uuid,
}

impl CanonicalType {
    pub fn tag(self) -> &'static [u8] {
        match self {
            Self::String => b"string",
            Self::Integer => b"integer",
            Self::Uuid => b"uuid",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeneralizePrecision {
    Decade,
    Year,
    Month,
    #[serde(rename = "ipv4_24")]
    Ipv4_24,
    #[serde(rename = "ipv4_16")]
    Ipv4_16,
    #[serde(rename = "ipv6_48")]
    Ipv6_48,
    Prefix3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScrubDetector {
    Email,
    Phone,
    Ssn,
    CreditCard,
    Ipv4,
    Ipv6,
    SecretToken,
}

impl ScrubDetector {
    pub fn all() -> Vec<Self> {
        vec![
            Self::SecretToken,
            Self::Email,
            Self::CreditCard,
            Self::Ssn,
            Self::Ipv6,
            Self::Ipv4,
            Self::Phone,
        ]
    }
}

/// Cross-file pseudonymization namespace rule (`[namespaces.<name>]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceRule {
    pub columns: Vec<String>,
    #[serde(default = "default_pseudonymize")]
    pub strategy: Strategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_type: Option<CanonicalType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_fold: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic: Option<SemanticKind>,
    #[serde(default)]
    pub unique: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_parse_error: Option<OnParseError>,
}

fn default_pseudonymize() -> Strategy {
    Strategy::Pseudonymize
}

/// Per-column anonymization rule (`[columns."<alias>.<field>"]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnRule {
    pub strategy: Strategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic: Option<SemanticKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_type: Option<CanonicalType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_fold: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unique: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_first: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_last: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mask_char: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserve_format: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precision: Option<GeneralizePrecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket_size: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detectors: Option<Vec<ScrubDetector>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_parse_error: Option<OnParseError>,
}

impl ColumnRule {
    pub fn simple(strategy: Strategy) -> Self {
        Self {
            strategy,
            semantic: None,
            namespace: None,
            canonical_type: None,
            case_fold: None,
            unique: None,
            replacement: None,
            keep_first: None,
            keep_last: None,
            mask_char: None,
            preserve_format: None,
            precision: None,
            bucket_size: None,
            detectors: None,
            on_parse_error: None,
        }
    }
}

/// Normalized, validated execution rule for a single column/path.
#[derive(Debug, Clone, PartialEq)]
pub enum ResolvedRule {
    Keep,
    Drop,
    Redact {
        replacement: String,
    },
    Mask {
        keep_first: usize,
        keep_last: usize,
        mask_char: char,
        preserve_format: bool,
    },
    Generalize {
        precision: Option<GeneralizePrecision>,
        bucket_size: Option<f64>,
        on_parse_error: OnParseError,
    },
    ScrubText {
        detectors: Vec<ScrubDetector>,
        replacement: Option<String>,
    },
    Pseudonymize {
        namespace: String,
        canonical_type: CanonicalType,
        case_fold: bool,
        semantic: Option<SemanticKind>,
        unique: bool,
        on_parse_error: OnParseError,
    },
}

impl ResolvedRule {
    pub fn strategy(&self) -> Strategy {
        match self {
            Self::Keep => Strategy::Keep,
            Self::Drop => Strategy::Drop,
            Self::Redact { .. } => Strategy::Redact,
            Self::Mask { .. } => Strategy::Mask,
            Self::Generalize { .. } => Strategy::Generalize,
            Self::ScrubText { .. } => Strategy::ScrubText,
            Self::Pseudonymize { .. } => Strategy::Pseudonymize,
        }
    }

    pub fn is_pseudonymize(&self) -> bool {
        matches!(self, Self::Pseudonymize { .. })
    }

    pub fn namespace(&self) -> Option<&str> {
        match self {
            Self::Pseudonymize { namespace, .. } => Some(namespace.as_str()),
            _ => None,
        }
    }

    pub fn semantic(&self) -> Option<SemanticKind> {
        match self {
            Self::Pseudonymize { semantic, .. } => *semantic,
            _ => None,
        }
    }

    pub fn is_unique(&self) -> bool {
        matches!(self, Self::Pseudonymize { unique: true, .. })
    }
}

/// Validate that a dataset alias is non-empty and contains neither `.` nor `*`.
pub fn validate_alias(alias: &str) -> Result<()> {
    if alias.is_empty() {
        return Err(MocksmithError::Policy(
            "dataset alias cannot be empty".to_string(),
        ));
    }
    if alias.contains('.') || alias.contains('*') {
        return Err(MocksmithError::Policy(format!(
            "dataset alias '{alias}' cannot contain '.' or '*'; use --alias NAME=PATH to assign a clean alias"
        )));
    }
    Ok(())
}

/// Normalize a column selector into `(prefix, field_path)`.
///
/// Unqualified `"email"` becomes `("*", "email")`; `"users.profile.email"` becomes
/// `("users", "profile.email")`.
pub(crate) fn parse_selector(selector: &str) -> Result<(&str, &str)> {
    if selector.is_empty() {
        return Err(MocksmithError::Policy(
            "column selector cannot be empty".to_string(),
        ));
    }
    if let Some((prefix, path)) = selector.split_once('.') {
        if prefix.is_empty() || path.is_empty() {
            return Err(MocksmithError::Policy(format!(
                "invalid column selector '{selector}': both alias and field path must be non-empty"
            )));
        }
        if prefix != "*" {
            validate_alias(prefix)?;
        }
        Ok((prefix, path))
    } else {
        Ok(("*", selector))
    }
}

fn canonical_selector_key(selector: &str) -> Result<String> {
    let (prefix, path) = parse_selector(selector)?;
    Ok(format!("{prefix}.{path}"))
}

fn effective_canonical_type(
    explicit: Option<CanonicalType>,
    semantic: Option<SemanticKind>,
) -> CanonicalType {
    explicit.unwrap_or(match semantic {
        Some(SemanticKind::Uuid) => CanonicalType::Uuid,
        _ => CanonicalType::String,
    })
}

fn effective_case_fold(
    explicit: Option<bool>,
    canonical_type: CanonicalType,
    semantic: Option<SemanticKind>,
) -> bool {
    explicit.unwrap_or_else(|| {
        canonical_type == CanonicalType::Uuid || semantic == Some(SemanticKind::Email)
    })
}

impl Policy {
    /// Parse and strictly validate a TOML policy string.
    pub fn from_toml_str(input: &str) -> Result<Self> {
        let policy: Self = toml::from_str(input)
            .map_err(|err| MocksmithError::Policy(format!("failed to parse policy TOML: {err}")))?;
        policy.validate()?;
        Ok(policy)
    }

    /// Validate all structural, namespace, and per-strategy invariants.
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(MocksmithError::Policy(format!(
                "unsupported policy version {} (expected version = 1)",
                self.version
            )));
        }

        // Map canonical selector -> source description to reject duplicates.
        let mut ns_selectors: HashMap<String, String> = HashMap::new();
        // Map namespace name -> (canonical_type, case_fold) to enforce normalization agreement.
        let mut ns_norm: HashMap<String, (CanonicalType, bool)> = HashMap::new();

        for (ns_name, ns) in &self.namespaces {
            if ns_name.is_empty() {
                return Err(MocksmithError::Policy(
                    "namespace name cannot be empty".to_string(),
                ));
            }
            if ns.columns.is_empty() {
                return Err(MocksmithError::Policy(format!(
                    "namespace '{ns_name}' must declare at least one column"
                )));
            }
            if ns.strategy != Strategy::Pseudonymize {
                return Err(MocksmithError::Policy(format!(
                    "namespace '{ns_name}' only supports strategy = \"pseudonymize\""
                )));
            }
            let ctype = effective_canonical_type(ns.canonical_type, ns.semantic);
            let cfold = effective_case_fold(ns.case_fold, ctype, ns.semantic);
            ns_norm.insert(ns_name.clone(), (ctype, cfold));

            for col in &ns.columns {
                let key = canonical_selector_key(col)?;
                if let Some(prev_ns) = ns_selectors.insert(key.clone(), ns_name.clone()) {
                    return Err(MocksmithError::Policy(format!(
                        "column '{col}' is declared in multiple namespaces ('{prev_ns}' and '{ns_name}')"
                    )));
                }
            }
        }

        let mut col_selectors: HashMap<String, String> = HashMap::new();
        for (selector, rule) in &self.columns {
            let key = canonical_selector_key(selector)?;
            if let Some(prev) = col_selectors.insert(key.clone(), selector.clone()) {
                return Err(MocksmithError::Policy(format!(
                    "duplicate column selector '{selector}' conflicts with '{prev}'"
                )));
            }
            if let Some(ns_name) = ns_selectors.get(&key) {
                return Err(MocksmithError::Policy(format!(
                    "column '{selector}' cannot appear in both [namespaces.{ns_name}] and [columns]"
                )));
            }
            validate_column_rule(selector, rule)?;

            if rule.strategy == Strategy::Pseudonymize {
                if let Some(ns_name) = &rule.namespace {
                    if ns_name.is_empty() {
                        return Err(MocksmithError::Policy(format!(
                            "column '{selector}' has an empty namespace name"
                        )));
                    }
                    let base_ns = self.namespaces.get(ns_name);
                    let sem = rule.semantic.or_else(|| base_ns.and_then(|n| n.semantic));
                    let ctype = rule
                        .canonical_type
                        .or_else(|| base_ns.and_then(|n| n.canonical_type));
                    let cfold = rule.case_fold.or_else(|| base_ns.and_then(|n| n.case_fold));
                    let eff_ctype = effective_canonical_type(ctype, sem);
                    let eff_cfold = effective_case_fold(cfold, eff_ctype, sem);

                    if let Some(&(prev_ctype, prev_cfold)) = ns_norm.get(ns_name) {
                        if prev_ctype != eff_ctype || prev_cfold != eff_cfold {
                            return Err(MocksmithError::Policy(format!(
                                "column '{selector}' in namespace '{ns_name}' has conflicting normalization (canonical_type/case_fold must match all columns in the same namespace)"
                            )));
                        }
                    } else {
                        ns_norm.insert(ns_name.clone(), (eff_ctype, eff_cfold));
                    }
                }
            }
        }

        Ok(())
    }

    /// Returns true if any rule in this policy uses `pseudonymize`.
    pub fn uses_pseudonymize(&self) -> bool {
        !self.namespaces.is_empty()
            || self
                .columns
                .values()
                .any(|c| c.strategy == Strategy::Pseudonymize)
    }

    /// Returns true if an explicit rule exists for `(alias, field_path)` (qualified or wildcard).
    pub fn has_direct_rule(&self, alias: &str, field_path: &str) -> bool {
        self.lookup_explicit(alias, field_path).is_some()
    }

    /// Returns true if any rule targets a child path under `(alias, parent_path)`.
    pub fn has_nested_rules(&self, alias: &str, parent_path: &str) -> bool {
        let qualified_prefix = format!("{alias}.{parent_path}.");
        let wildcard_prefix = format!("*.{parent_path}.");

        for ns in self.namespaces.values() {
            for col in &ns.columns {
                if let Ok(key) = canonical_selector_key(col) {
                    if key.starts_with(&qualified_prefix) || key.starts_with(&wildcard_prefix) {
                        return true;
                    }
                }
            }
        }
        for sel in self.columns.keys() {
            if let Ok(key) = canonical_selector_key(sel) {
                if key.starts_with(&qualified_prefix) || key.starts_with(&wildcard_prefix) {
                    return true;
                }
            }
        }
        false
    }

    /// Resolve the effective [`ResolvedRule`] for `(alias, field_path)` using fail-closed defaults.
    pub fn resolve_field(&self, alias: &str, field_path: &str) -> Result<ResolvedRule> {
        if let Some(rule) = self.lookup_explicit(alias, field_path) {
            return Ok(rule);
        }
        match self.defaults.on_unmatched_column {
            UnmatchedAction::Error => Err(MocksmithError::Policy(format!(
                "unmatched column '{alias}.{field_path}' (defaults.on_unmatched_column = \"error\")"
            ))),
            UnmatchedAction::Redact => Ok(ResolvedRule::Redact {
                replacement: "[REDACTED]".to_string(),
            }),
            UnmatchedAction::Drop => Ok(ResolvedRule::Drop),
            UnmatchedAction::Keep => Ok(ResolvedRule::Keep),
        }
    }

    fn lookup_explicit(&self, alias: &str, field_path: &str) -> Option<ResolvedRule> {
        let qualified = format!("{alias}.{field_path}");
        let wildcard = format!("*.{field_path}");

        // 1. Qualified match (namespaces or columns; mutually exclusive per validate())
        if let Some(r) = self.find_by_canonical_key(&qualified, &qualified) {
            return Some(r);
        }
        // 2. Wildcard match
        self.find_by_canonical_key(&wildcard, &qualified)
    }

    fn find_by_canonical_key(&self, target_key: &str, default_ns: &str) -> Option<ResolvedRule> {
        for (ns_name, ns) in &self.namespaces {
            for col in &ns.columns {
                if canonical_selector_key(col).ok().as_deref() == Some(target_key) {
                    let ctype = effective_canonical_type(ns.canonical_type, ns.semantic);
                    let cfold = effective_case_fold(ns.case_fold, ctype, ns.semantic);
                    return Some(ResolvedRule::Pseudonymize {
                        namespace: ns_name.clone(),
                        canonical_type: ctype,
                        case_fold: cfold,
                        semantic: ns.semantic,
                        unique: ns.unique,
                        on_parse_error: ns.on_parse_error.unwrap_or(self.defaults.on_parse_error),
                    });
                }
            }
        }

        for (selector, rule) in &self.columns {
            if canonical_selector_key(selector).ok().as_deref() == Some(target_key) {
                return Some(self.compile_column_rule(rule, default_ns));
            }
        }
        None
    }

    fn compile_column_rule(&self, rule: &ColumnRule, default_ns: &str) -> ResolvedRule {
        match rule.strategy {
            Strategy::Keep => ResolvedRule::Keep,
            Strategy::Drop => ResolvedRule::Drop,
            Strategy::Redact => ResolvedRule::Redact {
                replacement: rule
                    .replacement
                    .clone()
                    .unwrap_or_else(|| "[REDACTED]".to_string()),
            },
            Strategy::Mask => ResolvedRule::Mask {
                keep_first: rule.keep_first.unwrap_or(0),
                keep_last: rule.keep_last.unwrap_or(0),
                mask_char: rule
                    .mask_char
                    .as_deref()
                    .and_then(|s| s.chars().next())
                    .unwrap_or('*'),
                preserve_format: rule.preserve_format.unwrap_or(false),
            },
            Strategy::Generalize => ResolvedRule::Generalize {
                precision: rule.precision,
                bucket_size: rule.bucket_size,
                on_parse_error: rule.on_parse_error.unwrap_or(self.defaults.on_parse_error),
            },
            Strategy::ScrubText => ResolvedRule::ScrubText {
                detectors: rule.detectors.clone().unwrap_or_else(ScrubDetector::all),
                replacement: rule.replacement.clone(),
            },
            Strategy::Pseudonymize => {
                let ns_name = rule
                    .namespace
                    .clone()
                    .unwrap_or_else(|| default_ns.to_string());
                let base_ns = self.namespaces.get(&ns_name);
                let semantic = rule.semantic.or_else(|| base_ns.and_then(|n| n.semantic));
                let ctype_opt = rule
                    .canonical_type
                    .or_else(|| base_ns.and_then(|n| n.canonical_type));
                let cfold_opt = rule.case_fold.or_else(|| base_ns.and_then(|n| n.case_fold));
                let canonical_type = effective_canonical_type(ctype_opt, semantic);
                let case_fold = effective_case_fold(cfold_opt, canonical_type, semantic);
                let unique = rule
                    .unique
                    .unwrap_or_else(|| base_ns.map(|n| n.unique).unwrap_or(false));
                ResolvedRule::Pseudonymize {
                    namespace: ns_name,
                    canonical_type,
                    case_fold,
                    semantic,
                    unique,
                    on_parse_error: rule
                        .on_parse_error
                        .or_else(|| base_ns.and_then(|n| n.on_parse_error))
                        .unwrap_or(self.defaults.on_parse_error),
                }
            }
        }
    }

    /// Synthesize a fail-closed [`Policy`] from inspected [`DatasetStats`] without
    /// incorporating any raw dataset values.
    pub fn from_dataset_stats(datasets: &[(String, &DatasetStats)]) -> Result<Self> {
        let mut columns = IndexMap::new();
        for (alias, stats) in datasets {
            validate_alias(alias)?;
            for col in &stats.columns {
                let key = format!("{alias}.{}", col.name);
                let rule = recommend_column_rule(col);
                columns.insert(key, rule);
            }
        }
        let policy = Self {
            version: 1,
            defaults: PolicyDefaults::default(),
            namespaces: IndexMap::new(),
            columns,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Render a commented, human-reviewable `policy.toml` document with zero raw values.
    pub fn to_toml_string_with_header(&self) -> Result<String> {
        let body = toml::to_string_pretty(self).map_err(|err| {
            MocksmithError::Policy(format!("failed to serialize policy TOML: {err}"))
        })?;
        let header = "\
# Generated by `mocksmith inspect --emit-policy` (zero raw dataset values included).
# Review every column before production use. To preserve cross-file joins (e.g. users.id
# and orders.user_id), move shared identifier columns into a `[namespaces.<name>]` block.\n\n";
        Ok(format!("{header}{body}"))
    }
}

fn recommend_column_rule(col: &crate::stats::ColumnStats) -> ColumnRule {
    if semantic::is_birth_date_name(&col.name) && col.inferred_type == "date" {
        let mut r = ColumnRule::simple(Strategy::Generalize);
        r.precision = Some(GeneralizePrecision::Decade);
        return r;
    }

    match col.recommended_action {
        RecommendedAction::Keep => ColumnRule::simple(Strategy::Keep),
        RecommendedAction::Redact => ColumnRule::simple(Strategy::Redact),
        RecommendedAction::Generalize => {
            let mut r = ColumnRule::simple(Strategy::Generalize);
            r.precision = match col.detected_pii {
                Some(SemanticKind::PostalCode) => Some(GeneralizePrecision::Prefix3),
                _ => Some(GeneralizePrecision::Decade),
            };
            r
        }
        RecommendedAction::Pseudonymize => {
            let mut r = ColumnRule::simple(Strategy::Pseudonymize);
            r.semantic = col.detected_pii;
            let ctype =
                if col.detected_pii == Some(SemanticKind::Uuid) || col.inferred_type == "uuid" {
                    CanonicalType::Uuid
                } else if col.inferred_type == "integer" {
                    CanonicalType::Integer
                } else {
                    CanonicalType::String
                };
            r.canonical_type = Some(ctype);
            if ctype == CanonicalType::Uuid || col.detected_pii == Some(SemanticKind::Email) {
                r.case_fold = Some(true);
            }
            r
        }
    }
}

fn validate_column_rule(selector: &str, r: &ColumnRule) -> Result<()> {
    let has_pseudo = r.semantic.is_some()
        || r.namespace.is_some()
        || r.canonical_type.is_some()
        || r.case_fold.is_some()
        || r.unique.is_some();
    let has_mask = r.keep_first.is_some()
        || r.keep_last.is_some()
        || r.mask_char.is_some()
        || r.preserve_format.is_some();
    let has_gen = r.precision.is_some() || r.bucket_size.is_some();
    let has_scrub = r.detectors.is_some();

    match r.strategy {
        Strategy::Keep | Strategy::Drop => {
            if has_pseudo
                || has_mask
                || has_gen
                || has_scrub
                || r.replacement.is_some()
                || r.on_parse_error.is_some()
            {
                return Err(MocksmithError::Policy(format!(
                    "column '{selector}' with strategy '{}' does not accept extra parameters",
                    r.strategy.as_str()
                )));
            }
        }
        Strategy::Redact => {
            if has_pseudo || has_mask || has_gen || has_scrub || r.on_parse_error.is_some() {
                return Err(MocksmithError::Policy(format!(
                    "column '{selector}' with strategy 'redact' only accepts optional 'replacement'"
                )));
            }
        }
        Strategy::Mask => {
            if has_pseudo
                || has_gen
                || has_scrub
                || r.replacement.is_some()
                || r.on_parse_error.is_some()
            {
                return Err(MocksmithError::Policy(format!(
                    "column '{selector}' with strategy 'mask' only accepts keep_first, keep_last, mask_char, preserve_format"
                )));
            }
            if let Some(mc) = &r.mask_char {
                if mc.chars().count() != 1 {
                    return Err(MocksmithError::Policy(format!(
                        "column '{selector}': mask_char must be a single character"
                    )));
                }
            }
        }
        Strategy::Generalize => {
            if has_pseudo || has_mask || has_scrub || r.replacement.is_some() {
                return Err(MocksmithError::Policy(format!(
                    "column '{selector}' with strategy 'generalize' only accepts precision or bucket_size (plus optional on_parse_error)"
                )));
            }
            match (r.precision, r.bucket_size) {
                (Some(_), None) => {}
                (None, Some(b)) if b.is_finite() && b > 0.0 => {}
                (None, Some(_)) => {
                    return Err(MocksmithError::Policy(format!(
                        "column '{selector}': bucket_size must be a finite positive number"
                    )));
                }
                _ => {
                    return Err(MocksmithError::Policy(format!(
                        "column '{selector}' with strategy 'generalize' requires exactly one of 'precision' or 'bucket_size'"
                    )));
                }
            }
        }
        Strategy::ScrubText => {
            if has_pseudo || has_mask || has_gen || r.on_parse_error.is_some() {
                return Err(MocksmithError::Policy(format!(
                    "column '{selector}' with strategy 'scrub_text' only accepts optional 'detectors' and 'replacement'"
                )));
            }
            if let Some(dets) = &r.detectors {
                if dets.is_empty() {
                    return Err(MocksmithError::Policy(format!(
                        "column '{selector}': scrub_text detectors list cannot be empty"
                    )));
                }
            }
        }
        Strategy::Pseudonymize => {
            if has_mask || has_gen || has_scrub || r.replacement.is_some() {
                return Err(MocksmithError::Policy(format!(
                    "column '{selector}' with strategy 'pseudonymize' only accepts namespace, canonical_type, case_fold, semantic, unique, on_parse_error"
                )));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_policy_and_resolves_precedence() {
        let toml = r#"
version = 1

[defaults]
on_unmatched_column = "error"
preserve_nulls = true

[namespaces.user_id]
columns = ["users.id", "orders.user_id"]
canonical_type = "uuid"
semantic = "uuid"
unique = true

[columns."users.email"]
strategy = "pseudonymize"
semantic = "email"

[columns."*.created_at"]
strategy = "keep"

[columns."notes"]
strategy = "scrub_text"
"#;
        let policy = Policy::from_toml_str(toml).unwrap();
        assert_eq!(
            policy.resolve_field("users", "id").unwrap().namespace(),
            Some("user_id")
        );
        assert_eq!(
            policy
                .resolve_field("orders", "user_id")
                .unwrap()
                .namespace(),
            Some("user_id")
        );
        assert_eq!(
            policy.resolve_field("users", "created_at").unwrap(),
            ResolvedRule::Keep
        );
        assert!(matches!(
            policy.resolve_field("orders", "notes").unwrap(),
            ResolvedRule::ScrubText { .. }
        ));
        assert!(matches!(
            policy.resolve_field("users", "unknown_col"),
            Err(MocksmithError::Policy(_))
        ));
    }

    #[test]
    fn rejects_unknown_fields_and_invalid_policy_constructs() {
        // Unknown field (typo)
        let typo = r#"
version = 1
[defaults]
on_unmatched_col = "keep"
"#;
        assert!(matches!(
            Policy::from_toml_str(typo),
            Err(MocksmithError::Policy(_))
        ));

        // preserve_nulls rejected on column rule
        let col_nulls = r#"
version = 1
[columns."users.id"]
strategy = "keep"
preserve_nulls = false
"#;
        assert!(matches!(
            Policy::from_toml_str(col_nulls),
            Err(MocksmithError::Policy(_))
        ));

        // Wrong version
        assert!(matches!(
            Policy::from_toml_str("version = 2\n"),
            Err(MocksmithError::Policy(_))
        ));

        // Dual namespace + columns declaration
        let dual = r#"
version = 1
[namespaces.ids]
columns = ["users.id"]
[columns."users.id"]
strategy = "pseudonymize"
"#;
        assert!(matches!(
            Policy::from_toml_str(dual),
            Err(MocksmithError::Policy(_))
        ));

        // Conflicting canonical_type in shared namespace
        let mismatch = r#"
version = 1
[columns."users.id"]
strategy = "pseudonymize"
namespace = "shared"
canonical_type = "integer"
[columns."orders.user_id"]
strategy = "pseudonymize"
namespace = "shared"
canonical_type = "string"
"#;
        assert!(matches!(
            Policy::from_toml_str(mismatch),
            Err(MocksmithError::Policy(_))
        ));

        // Extra params on keep
        let bad_keep = r#"
version = 1
[columns."users.id"]
strategy = "keep"
semantic = "email"
"#;
        assert!(matches!(
            Policy::from_toml_str(bad_keep),
            Err(MocksmithError::Policy(_))
        ));

        // Generalize missing precision and bucket_size
        let bad_gen = r#"
version = 1
[columns."users.dob"]
strategy = "generalize"
"#;
        assert!(matches!(
            Policy::from_toml_str(bad_gen),
            Err(MocksmithError::Policy(_))
        ));
    }

    #[test]
    fn emitted_policy_matches_phase2_spec_mapping() {
        use crate::ir::PiiClass;
        use crate::stats::ColumnStats;

        let mk_col = |name: &str, ty: &str, pii: Option<SemanticKind>| ColumnStats {
            name: name.to_string(),
            inferred_type: ty.to_string(),
            nullable: false,
            null_count: 0,
            null_ratio: 0.0,
            distinct_count: 10,
            distinct_ratio: 1.0,
            min: None,
            max: None,
            min_len: None,
            max_len: None,
            detected_pii: pii,
            pii_class: pii
                .map(SemanticKind::default_pii_class)
                .unwrap_or(PiiClass::None),
            confidence: if pii.is_some() { 0.95 } else { 0.0 },
            recommended_action: semantic::recommended_action(pii),
            top_values: None,
        };

        let stats = DatasetStats {
            path: "users.csv".to_string(),
            format: "csv".to_string(),
            rows_scanned: 10,
            columns: vec![
                mk_col("ip", "string", Some(SemanticKind::IpV4)),
                mk_col("ip6", "string", Some(SemanticKind::IpV6)),
                mk_col("city", "string", Some(SemanticKind::City)),
                mk_col("zip", "string", Some(SemanticKind::PostalCode)),
                mk_col("birth_date", "date", None),
                mk_col("api_key", "string", Some(SemanticKind::SecretToken)),
                mk_col("email", "string", Some(SemanticKind::Email)),
                mk_col("tier", "string", None),
            ],
        };

        let policy = Policy::from_dataset_stats(&[("users".to_string(), &stats)]).unwrap();
        assert_eq!(
            policy.resolve_field("users", "ip").unwrap().strategy(),
            Strategy::Pseudonymize
        );
        assert_eq!(
            policy.resolve_field("users", "ip6").unwrap().strategy(),
            Strategy::Pseudonymize
        );
        assert_eq!(
            policy.resolve_field("users", "city").unwrap().strategy(),
            Strategy::Pseudonymize
        );
        assert_eq!(
            policy.resolve_field("users", "zip").unwrap(),
            ResolvedRule::Generalize {
                precision: Some(GeneralizePrecision::Prefix3),
                bucket_size: None,
                on_parse_error: OnParseError::Error,
            }
        );
        assert_eq!(
            policy.resolve_field("users", "birth_date").unwrap(),
            ResolvedRule::Generalize {
                precision: Some(GeneralizePrecision::Decade),
                bucket_size: None,
                on_parse_error: OnParseError::Error,
            }
        );
        assert_eq!(
            policy.resolve_field("users", "api_key").unwrap().strategy(),
            Strategy::Redact
        );
        assert_eq!(
            policy.resolve_field("users", "email").unwrap().strategy(),
            Strategy::Pseudonymize
        );
        assert_eq!(
            policy.resolve_field("users", "tier").unwrap().strategy(),
            Strategy::Keep
        );
    }
}
