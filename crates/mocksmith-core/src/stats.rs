use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::generator::MockRng;
use crate::ir::{ModelSchema, PiiClass, SemanticKind};

/// Minimum non-null observations required before emitting quantile summaries or
/// empirical distributions (prevents exact single-record disclosure on tiny samples).
pub const MIN_DISTRIBUTION_SAMPLES: u64 = 10;
/// Maximum values retained per column in deterministic Algorithm R reservoir sampling.
pub const MAX_RESERVOIR_SAMPLES: usize = 10_000;
/// Maximum distinct values eligible for weighted categorical synthesis (non-PII only).
pub const MAX_CATEGORICAL_CARDINALITY: usize = 50;

const CDF_KNOT_COUNT: usize = 21;

/// Empirical statistics inferred from a real dataset, kept strictly separate
/// from the structural [`crate::ir::SchemaGraph`].
///
/// Privacy invariant: `hints` is skipped during serialization (`#[serde(skip)]`) so
/// `inspect --json` never emits raw categorical values or full CDF knot vectors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatasetStats {
    pub path: String,
    pub format: String,
    pub rows_scanned: u64,
    pub columns: Vec<ColumnStats>,
    #[serde(skip, default)]
    pub(crate) hints: GenerationHints,
}

impl DatasetStats {
    pub fn has_pii(&self) -> bool {
        self.columns.iter().any(|c| c.detected_pii.is_some())
    }

    pub fn to_generation_hints(&self) -> GenerationHints {
        if !self.hints.is_empty() {
            return self.hints.clone();
        }
        let mut null_ratios = IndexMap::new();
        for col in &self.columns {
            if col.null_ratio > 0.0 {
                null_ratios.insert(col.name.clone(), col.null_ratio);
            }
        }
        GenerationHints {
            null_ratios,
            ..GenerationHints::default()
        }
    }
}

/// Compact 5-point numeric quantile summary emitted in `inspect --json` (`report_version: "1"`).
///
/// Populated ONLY when `detected_pii.is_none() && non_null_count >= MIN_DISTRIBUTION_SAMPLES`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NumericQuantiles {
    pub p05: f64,
    pub p25: f64,
    pub p50: f64,
    pub p75: f64,
    pub p95: f64,
}

/// 21-knot piecewise-linear empirical CDF at evenly spaced probabilities `0.00, 0.05, ..., 1.00`.
///
/// Invariant: `knots.len() >= 2`, all finite, monotonically non-decreasing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmpiricalCdf {
    pub knots: Vec<f64>,
}

impl EmpiricalCdf {
    /// Build a 21-knot empirical CDF from a non-empty ascending slice of finite values
    /// using Type-7 linear interpolation.
    pub fn from_sorted_samples(sorted: &[f64]) -> Option<Self> {
        if sorted.is_empty() || !sorted.iter().all(|v| v.is_finite()) {
            return None;
        }
        let mut knots = Vec::with_capacity(CDF_KNOT_COUNT);
        let denom = (CDF_KNOT_COUNT - 1) as f64;
        for k in 0..CDF_KNOT_COUNT {
            let p = k as f64 / denom;
            knots.push(type7_quantile(sorted, p));
        }
        Some(Self { knots })
    }

    /// Extract the 5-point summary (`p05`, `p25`, `p50`, `p75`, `p95`) rounded to 4 decimals.
    pub fn to_quantiles(&self) -> Option<NumericQuantiles> {
        if self.knots.len() < 2 {
            return None;
        }
        Some(NumericQuantiles {
            p05: round4(self.quantile_at(0.05)),
            p25: round4(self.quantile_at(0.25)),
            p50: round4(self.quantile_at(0.50)),
            p75: round4(self.quantile_at(0.75)),
            p95: round4(self.quantile_at(0.95)),
        })
    }

    /// Evaluate the piecewise-linear inverse CDF `F^-1(u)` for `u in [0.0, 1.0]`.
    pub fn quantile_at(&self, u: f64) -> f64 {
        let m = self.knots.len();
        if m == 0 {
            return 0.0;
        }
        if m == 1 {
            return self.knots[0];
        }
        let clamped = u.clamp(0.0, 1.0);
        let scaled = clamped * (m - 1) as f64;
        let idx = (scaled.floor() as usize).min(m - 2);
        let frac = scaled - idx as f64;
        self.knots[idx] + frac * (self.knots[idx + 1] - self.knots[idx])
    }

    /// Lowest probability `u in [0.0, 1.0]` such that `F^-1(u) >= x` (left edge of any plateau at `x`).
    fn cdf_lower(&self, x: f64) -> f64 {
        let m = self.knots.len();
        let denom = (m - 1) as f64;
        if x <= self.knots[0] {
            return 0.0;
        }
        if x > self.knots[m - 1] {
            return 1.0;
        }
        for i in 0..(m - 1) {
            let a = self.knots[i];
            let b = self.knots[i + 1];
            if x <= b {
                if (b - a).abs() <= f64::EPSILON {
                    return i as f64 / denom;
                }
                let t = ((x - a) / (b - a)).clamp(0.0, 1.0);
                return (i as f64 + t) / denom;
            }
        }
        1.0
    }

    /// Highest probability `u in [0.0, 1.0]` such that `F^-1(u) <= x` (right edge of any plateau at `x`).
    fn cdf_upper(&self, x: f64) -> f64 {
        let m = self.knots.len();
        let denom = (m - 1) as f64;
        if x < self.knots[0] {
            return 0.0;
        }
        if x >= self.knots[m - 1] {
            return 1.0;
        }
        for i in (0..(m - 1)).rev() {
            let a = self.knots[i];
            let b = self.knots[i + 1];
            if x >= a {
                if (b - a).abs() <= f64::EPSILON {
                    return (i + 1) as f64 / denom;
                }
                let t = ((x - a) / (b - a)).clamp(0.0, 1.0);
                return (i as f64 + t) / denom;
            }
        }
        0.0
    }

    /// Sample a value from this empirical CDF conditioned on `[low, high]`.
    ///
    /// Returns `None` if the CDF is malformed or completely disjoint from `[low, high]`,
    /// signaling the caller to fall back to uniform sampling within `[low, high]`.
    pub(crate) fn sample_bounded(&self, rng: &mut MockRng, low: f64, high: f64) -> Option<f64> {
        if self.knots.len() < 2
            || !low.is_finite()
            || !high.is_finite()
            || low > high
            || !self.knots.iter().all(|k| k.is_finite())
        {
            return None;
        }
        let min_k = self.knots[0];
        let max_k = *self.knots.last()?;
        if max_k < low || min_k > high {
            return None;
        }
        let u_lo = self.cdf_lower(low);
        let u_hi = self.cdf_upper(high);
        if u_hi < u_lo {
            return None;
        }
        if u_hi - u_lo <= 1e-12 {
            return Some(low.max(min_k).min(high));
        }
        let u = rng.range_f64(u_lo, u_hi);
        Some(self.quantile_at(u).clamp(low, high))
    }
}

fn type7_quantile(sorted: &[f64], p: f64) -> f64 {
    let n = sorted.len();
    if n == 1 {
        return sorted[0];
    }
    let h = p.clamp(0.0, 1.0) * (n - 1) as f64;
    let lo = h.floor() as usize;
    let hi = h.ceil() as usize;
    let frac = h - lo as f64;
    sorted[lo] + frac * (sorted[hi] - sorted[lo])
}

fn round4(val: f64) -> f64 {
    (val * 10_000.0).round() / 10_000.0
}

/// Normalized categorical frequency entry (non-PII columns only).
///
/// Intentionally does NOT derive `Serialize` so raw categorical sample labels cannot be
/// accidentally serialized into `inspect --json` or `--report json` outputs.
#[derive(Debug, Clone, PartialEq)]
pub struct WeightedCategory {
    pub value: Value,
    pub weight: f64,
}

/// Per-column empirical statistics emitted by `inspect`.
///
/// Privacy rule: `top_values` is `None` by default and is only populated when
/// the caller explicitly opts in AND `detected_pii` is `None`. `quantiles` is
/// populated only for non-PII numeric columns with at least `MIN_DISTRIBUTION_SAMPLES`
/// non-null observations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColumnStats {
    pub name: String,
    pub inferred_type: String,
    pub nullable: bool,
    pub null_count: u64,
    pub null_ratio: f64,
    pub distinct_count: u64,
    pub distinct_ratio: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_len: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_len: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantiles: Option<NumericQuantiles>,
    pub detected_pii: Option<SemanticKind>,
    pub pii_class: PiiClass,
    pub confidence: f64,
    pub recommended_action: RecommendedAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_values: Option<Vec<ValueCount>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueCount {
    pub value: String,
    pub count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendedAction {
    Keep,
    Pseudonymize,
    Redact,
    Generalize,
}

/// Optional empirical hints passed to the generator without mutating the structural IR.
///
/// Intentionally omits `Serialize`/`Deserialize` so non-PII categorical labels in
/// `categorical_weights` cannot be accidentally serialized into diagnostic JSON outputs.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GenerationHints {
    pub null_ratios: IndexMap<String, f64>,
    pub numeric_cdfs: IndexMap<String, EmpiricalCdf>,
    pub categorical_weights: IndexMap<String, Vec<WeightedCategory>>,
    pub bool_true_ratios: IndexMap<String, f64>,
    pub string_len_cdfs: IndexMap<String, EmpiricalCdf>,
}

impl GenerationHints {
    pub fn is_empty(&self) -> bool {
        self.null_ratios.is_empty()
            && self.numeric_cdfs.is_empty()
            && self.categorical_weights.is_empty()
            && self.bool_true_ratios.is_empty()
            && self.string_len_cdfs.is_empty()
    }

    pub fn has_column_hint(&self, name: &str) -> bool {
        self.null_ratios.contains_key(name)
            || self.numeric_cdfs.contains_key(name)
            || self.categorical_weights.contains_key(name)
            || self.bool_true_ratios.contains_key(name)
            || self.string_len_cdfs.contains_key(name)
    }

    pub fn matched_columns_for(&self, model: &ModelSchema) -> usize {
        model
            .fields
            .keys()
            .filter(|name| self.has_column_hint(name))
            .count()
    }

    pub fn unmatched_columns_for(&self, model: &ModelSchema) -> Vec<String> {
        model
            .fields
            .keys()
            .filter(|name| !self.has_column_hint(name))
            .cloned()
            .collect()
    }
}
