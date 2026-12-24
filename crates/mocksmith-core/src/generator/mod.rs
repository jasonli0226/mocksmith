pub mod data;
pub mod edge_cases;
pub mod realistic;
pub mod relational;

use std::collections::{HashMap, HashSet};

use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::{ChaCha8Rng, ChaCha20Rng};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::Result;
use crate::ir::{ModelSchema, SchemaGraph};
use crate::stats::GenerationHints;

/// Explicit separation between fast mock-fixture seeding and 256-bit cryptographic keying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedSource {
    /// Fast, non-cryptographic deterministic PRNG (`ChaCha8Rng::seed_from_u64`) for mock fixtures.
    Seeded(u64),
    /// 256-bit keyed seed (`ChaCha20Rng::from_seed`) reserved for Phase 2 HMAC pseudonymization.
    Keyed([u8; 32]),
}

impl Default for SeedSource {
    fn default() -> Self {
        Self::Seeded(42)
    }
}

/// Internal unified RNG wrapper preserving the `SeedSource` security boundary.
pub(crate) enum MockRng {
    Fast(ChaCha8Rng),
    Keyed(ChaCha20Rng),
}

impl MockRng {
    pub(crate) fn from_source(source: SeedSource) -> Self {
        match source {
            SeedSource::Seeded(s) => Self::Fast(ChaCha8Rng::seed_from_u64(s)),
            SeedSource::Keyed(key) => Self::Keyed(ChaCha20Rng::from_seed(key)),
        }
    }

    pub(crate) fn range_usize(&mut self, low: usize, high_inclusive: usize) -> usize {
        if low >= high_inclusive {
            return low;
        }
        match self {
            Self::Fast(r) => r.random_range(low..=high_inclusive),
            Self::Keyed(r) => r.random_range(low..=high_inclusive),
        }
    }

    pub(crate) fn range_i64(&mut self, low: i64, high_inclusive: i64) -> i64 {
        if low >= high_inclusive {
            return low;
        }
        match self {
            Self::Fast(r) => r.random_range(low..=high_inclusive),
            Self::Keyed(r) => r.random_range(low..=high_inclusive),
        }
    }

    pub(crate) fn range_f64(&mut self, low: f64, high: f64) -> f64 {
        if !low.is_finite() || !high.is_finite() || low >= high {
            return low;
        }
        match self {
            Self::Fast(r) => r.random_range(low..=high),
            Self::Keyed(r) => r.random_range(low..=high),
        }
    }

    pub(crate) fn chance(&mut self, probability: f64) -> bool {
        let p = probability.clamp(0.0, 1.0);
        if p <= 0.0 {
            return false;
        }
        if p >= 1.0 {
            return true;
        }
        match self {
            Self::Fast(r) => r.random_bool(p),
            Self::Keyed(r) => r.random_bool(p),
        }
    }

    pub(crate) fn fill_bytes(&mut self, dest: &mut [u8]) {
        match self {
            Self::Fast(r) => r.fill_bytes(dest),
            Self::Keyed(r) => r.fill_bytes(dest),
        }
    }

    pub(crate) fn choose<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        let idx = self.range_usize(0, slice.len().saturating_sub(1));
        &slice[idx]
    }
}

/// Generation profile controlling value distribution and boundary coverage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    #[default]
    Realistic,
    EdgeCases,
    Minimal,
}

/// Distribution mode controlling whether empirical [`GenerationHints`] are applied
/// under [`Profile::Realistic`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DistributionMode {
    /// Apply empirical hints when available; otherwise fall back to uniform sampling.
    #[default]
    Auto,
    /// Require empirical hints; callers validate that hints were supplied and matched.
    Empirical,
    /// Ignore empirical hints and sample uniformly within schema constraints.
    Uniform,
}

/// Configuration options for [`Generator`].
#[derive(Debug, Clone)]
pub struct GenerateOptions {
    pub seed_source: SeedSource,
    pub profile: Profile,
    pub hints: GenerationHints,
    pub distribution: DistributionMode,
}

impl Default for GenerateOptions {
    fn default() -> Self {
        Self {
            seed_source: SeedSource::default(),
            profile: Profile::Realistic,
            hints: GenerationHints::default(),
            distribution: DistributionMode::Auto,
        }
    }
}

impl GenerateOptions {
    pub fn seed_source(mut self, source: SeedSource) -> Self {
        self.seed_source = source;
        self
    }

    pub fn profile(mut self, profile: Profile) -> Self {
        self.profile = profile;
        self
    }

    pub fn hints(mut self, hints: GenerationHints) -> Self {
        self.hints = hints;
        self
    }

    pub fn distribution(mut self, distribution: DistributionMode) -> Self {
        self.distribution = distribution;
        self
    }
}

/// Deterministic sequential record generator.
///
/// Phase 1 enforces `unique` constraints sequentially so identical `(schema, seed, profile, rows)`
/// inputs produce byte-for-byte identical outputs.
pub struct Generator {
    model: ModelSchema,
    options: GenerateOptions,
    rng: MockRng,
    row_index: usize,
    unique_seen: HashMap<String, HashSet<String>>,
    edge_suite_len: usize,
}

impl Generator {
    pub fn new(schema: SchemaGraph, options: GenerateOptions) -> Result<Self> {
        let model = schema.root()?.clone();
        let edge_suite_len = edge_cases::suite_len(&model);
        let rng = MockRng::from_source(options.seed_source);
        Ok(Self {
            model,
            options,
            rng,
            row_index: 0,
            unique_seen: HashMap::new(),
            edge_suite_len,
        })
    }

    pub fn model(&self) -> &ModelSchema {
        &self.model
    }

    /// Finite boundary suite size when running under [`Profile::EdgeCases`].
    pub fn edge_case_suite_len(&self) -> usize {
        self.edge_suite_len
    }

    /// Generate the next record deterministically.
    pub fn next_record(&mut self) -> Result<Value> {
        let idx = self.row_index;
        self.row_index += 1;

        match self.options.profile {
            Profile::Realistic => self.generate_realistic_record(idx),
            Profile::EdgeCases => Ok(edge_cases::generate_edge_record(&self.model, idx)),
            Profile::Minimal => generate_minimal_record(&self.model, idx),
        }
    }

    /// Generate `count` records into a `Vec<Value>`.
    pub fn take_records(&mut self, count: usize) -> Result<Vec<Value>> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.next_record()?);
        }
        Ok(out)
    }

    fn generate_realistic_record(&mut self, row_index: usize) -> Result<Value> {
        let mut map = Map::with_capacity(self.model.fields.len());
        let fields = self.model.fields.clone();
        let required = self.model.required.clone();

        for (name, field) in &fields {
            let is_required = required.iter().any(|r| r == name);
            let field_hint = if self.options.distribution != DistributionMode::Uniform {
                Some(realistic::FieldHint {
                    null_ratio: self.options.hints.null_ratios.get(name).copied(),
                    numeric_cdf: self.options.hints.numeric_cdfs.get(name),
                    categorical_weights: self
                        .options
                        .hints
                        .categorical_weights
                        .get(name)
                        .map(Vec::as_slice),
                    bool_true_ratio: self.options.hints.bool_true_ratios.get(name).copied(),
                    string_len_cdf: self.options.hints.string_len_cdfs.get(name),
                })
            } else {
                None
            };

            let mut val = if field.constraints.auto_increment
                && matches!(field.ty, crate::ir::FieldType::Integer)
            {
                auto_increment_value(name, field, row_index)?
            } else {
                realistic::generate_field_with_hint(
                    &mut self.rng,
                    field,
                    is_required,
                    field_hint.as_ref(),
                )?
            };

            if field.constraints.unique {
                let seen = self.unique_seen.entry(name.clone()).or_default();
                let mut attempts = 0usize;
                loop {
                    let key = serde_json::to_string(&val).unwrap_or_default();
                    if seen.insert(key) {
                        break;
                    }
                    attempts += 1;
                    if attempts > 32 {
                        let mut resolved = false;
                        for offset in 0..1024usize {
                            let Some(candidate) =
                                disambiguate_unique(&val, field, seen.len() + offset)
                            else {
                                break;
                            };
                            let key2 = serde_json::to_string(&candidate).unwrap_or_default();
                            if seen.insert(key2) {
                                val = candidate;
                                resolved = true;
                                break;
                            }
                        }
                        if !resolved {
                            return Err(crate::error::MocksmithError::Generation(format!(
                                "could not satisfy unique constraint for field '{name}' after exhausting domain"
                            )));
                        }
                        break;
                    }
                    val = realistic::generate_field_with_hint(
                        &mut self.rng,
                        field,
                        is_required,
                        field_hint.as_ref(),
                    )?;
                }
            }

            map.insert(name.clone(), val);
        }

        Ok(Value::Object(map))
    }
}

pub(crate) fn auto_increment_value(
    field_name: &str,
    field: &crate::ir::FieldSchema,
    row_index: usize,
) -> Result<Value> {
    let start = match (
        field.constraints.min_int,
        field.constraints.exclusive_min_int,
    ) {
        (Some(a), Some(b)) => a.max(b.saturating_add(1)),
        (Some(a), None) => a,
        (None, Some(b)) => b.saturating_add(1),
        (None, None) => 1,
    };
    let offset = i64::try_from(row_index).map_err(|_| {
        crate::error::MocksmithError::Generation(format!(
            "auto_increment sequence overflow on field '{field_name}'"
        ))
    })?;
    let val = start.checked_add(offset).ok_or_else(|| {
        crate::error::MocksmithError::Generation(format!(
            "auto_increment sequence overflow on field '{field_name}'"
        ))
    })?;
    if let Some(max) = field.constraints.max_int {
        if val > max {
            return Err(crate::error::MocksmithError::Generation(format!(
                "auto_increment sequence for field '{field_name}' exceeded maximum bound {max}"
            )));
        }
    }
    if let Some(emax) = field.constraints.exclusive_max_int {
        if val >= emax {
            return Err(crate::error::MocksmithError::Generation(format!(
                "auto_increment sequence for field '{field_name}' exceeded exclusive maximum bound {emax}"
            )));
        }
    }
    Ok(Value::Number(serde_json::Number::from(val)))
}

pub(crate) fn disambiguate_unique(
    val: &Value,
    field: &crate::ir::FieldSchema,
    seq: usize,
) -> Option<Value> {
    match val {
        Value::String(s) => {
            let suffix = format!("_{seq}");
            let mut candidate = if let Some(max_len) = field.constraints.max_len {
                let suffix_len = suffix.chars().count();
                if suffix_len <= max_len {
                    let prefix_budget = max_len - suffix_len;
                    let prefix: String = s.chars().take(prefix_budget).collect();
                    format!("{prefix}{suffix}")
                } else {
                    let compact = format_base36(seq);
                    if compact.chars().count() > max_len {
                        return None;
                    }
                    compact
                }
            } else {
                format!("{s}{suffix}")
            };
            if let Some(min_len) = field.constraints.min_len {
                while candidate.chars().count() < min_len {
                    candidate.push('0');
                }
            }
            Some(Value::String(candidate))
        }
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                let (low, high) = field.constraints.effective_int_bounds();
                let next = i.checked_add(seq as i64)?;
                if next >= low && next <= high {
                    Some(Value::Number(serde_json::Number::from(next)))
                } else {
                    None
                }
            } else {
                Some(Value::Number(n.clone()))
            }
        }
        other => Some(other.clone()),
    }
}

fn format_base36(mut n: usize) -> String {
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if n == 0 {
        return "0".to_string();
    }
    let mut chars = Vec::new();
    while n > 0 {
        chars.push(DIGITS[n % 36] as char);
        n /= 36;
    }
    chars.reverse();
    chars.into_iter().collect()
}

fn generate_minimal_record(model: &ModelSchema, row_index: usize) -> Result<Value> {
    let mut map = Map::new();
    let emit_all = model.required.is_empty();
    for (name, field) in &model.fields {
        if emit_all || model.is_required(name) {
            let val = if field.constraints.auto_increment
                && matches!(field.ty, crate::ir::FieldType::Integer)
            {
                auto_increment_value(name, field, row_index)?
            } else {
                edge_cases::minimal_value(field)
            };
            map.insert(name.clone(), val);
        }
    }
    Ok(Value::Object(map))
}
