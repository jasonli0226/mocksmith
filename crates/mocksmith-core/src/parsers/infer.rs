use std::collections::HashMap;

use indexmap::IndexMap;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::{MocksmithError, Result};
use crate::ir::{Constraints, FieldSchema, FieldType, ModelSchema, SchemaGraph, SemanticKind};
use crate::semantic::{classify_column_pii, detect_value_semantic, recommended_action};
use crate::stats::{
    ColumnStats, DatasetStats, EmpiricalCdf, GenerationHints, MAX_CATEGORICAL_CARDINALITY,
    MAX_RESERVOIR_SAMPLES, MIN_DISTRIBUTION_SAMPLES, ValueCount, WeightedCategory,
};

/// Options controlling sample inference and privacy output for `inspect`.
#[derive(Debug, Clone)]
pub struct InferOptions {
    /// Maximum number of rows scanned during inference.
    pub sample_rows: usize,
    /// Opt-in flag to include top frequent values for non-PII columns ONLY.
    /// Defaults to `false` so no raw values ever appear in inspection reports.
    pub show_top_values: bool,
}

impl Default for InferOptions {
    fn default() -> Self {
        Self {
            sample_rows: 10_000,
            show_top_values: false,
        }
    }
}

/// Infer structural [`SchemaGraph`] and empirical [`DatasetStats`] from CSV content.
pub fn infer_from_csv(
    content: &str,
    path_label: &str,
    options: &InferOptions,
) -> Result<(SchemaGraph, DatasetStats)> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_reader(content.as_bytes());

    let headers: Vec<String> = rdr.headers()?.iter().map(ToString::to_string).collect();
    if headers.is_empty() {
        return Err(MocksmithError::SchemaParse {
            pointer: "/".to_string(),
            message: "CSV input contains no header columns".to_string(),
        });
    }
    crate::io::reader::ensure_unique_csv_headers(&headers)?;

    let mut accs: IndexMap<String, ColumnAccumulator> = headers
        .iter()
        .map(|h| (h.clone(), ColumnAccumulator::new(h.clone())))
        .collect();

    let mut rows_scanned = 0u64;
    for (idx, record) in rdr.records().enumerate() {
        if idx >= options.sample_rows {
            break;
        }
        let rec = record.map_err(|_| MocksmithError::DataParse {
            record_index: idx,
            message: "malformed CSV row".to_string(),
        })?;
        rows_scanned += 1;
        for (col_idx, header) in headers.iter().enumerate() {
            let cell = rec.get(col_idx).unwrap_or("");
            if let Some(acc) = accs.get_mut(header) {
                acc.observe_csv_cell(cell);
            }
        }
    }

    finalize(accs, rows_scanned, path_label, "csv", options)
}

/// Infer structural [`SchemaGraph`] and empirical [`DatasetStats`] from JSON (array or single object).
pub fn infer_from_json(
    content: &str,
    path_label: &str,
    options: &InferOptions,
) -> Result<(SchemaGraph, DatasetStats)> {
    let parsed: Value = serde_json::from_str(content).map_err(|_| MocksmithError::DataParse {
        record_index: 0,
        message: "invalid JSON payload".to_string(),
    })?;

    let records: Vec<Value> = match parsed {
        Value::Array(arr) => arr,
        Value::Object(_) => vec![parsed],
        _ => {
            return Err(MocksmithError::SchemaParse {
                pointer: "/".to_string(),
                message: "JSON sample input must be an object or array of objects".to_string(),
            });
        }
    };

    infer_from_json_records(records.into_iter(), path_label, "json", options)
}

/// Infer structural [`SchemaGraph`] and empirical [`DatasetStats`] from JSONL.
pub fn infer_from_jsonl(
    content: &str,
    path_label: &str,
    options: &InferOptions,
) -> Result<(SchemaGraph, DatasetStats)> {
    let mut records = Vec::new();
    let mut record_index = 0usize;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if records.len() >= options.sample_rows {
            break;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|_| MocksmithError::DataParse {
            record_index,
            message: "invalid JSONL record syntax".to_string(),
        })?;
        record_index += 1;
        records.push(val);
    }

    infer_from_json_records(records.into_iter(), path_label, "jsonl", options)
}

/// Infer structural [`SchemaGraph`] and empirical [`DatasetStats`] directly from
/// in-memory JSON object records without re-serializing to text.
pub fn infer_from_records(
    records: &[Value],
    path_label: &str,
    options: &InferOptions,
) -> Result<(SchemaGraph, DatasetStats)> {
    infer_from_json_records(
        records.iter().take(options.sample_rows).cloned(),
        path_label,
        "records",
        options,
    )
}

/// Crate-internal helper shared by Parquet inference.
#[cfg(feature = "parquet")]
pub(crate) fn infer_from_json_records_iter<I>(
    iter: I,
    path_label: &str,
    format_label: &str,
    options: &InferOptions,
) -> Result<(SchemaGraph, DatasetStats)>
where
    I: Iterator<Item = Value>,
{
    infer_from_json_records(iter, path_label, format_label, options)
}

fn infer_from_json_records<I>(
    iter: I,
    path_label: &str,
    format_label: &str,
    options: &InferOptions,
) -> Result<(SchemaGraph, DatasetStats)>
where
    I: Iterator<Item = Value>,
{
    let mut accs: IndexMap<String, ColumnAccumulator> = IndexMap::new();
    let mut rows_scanned = 0u64;

    for (idx, val) in iter.take(options.sample_rows).enumerate() {
        let obj = val.as_object().ok_or_else(|| MocksmithError::DataParse {
            record_index: idx,
            message: "expected JSON object record".to_string(),
        })?;
        rows_scanned += 1;

        // Track absent fields on existing columns as null
        for (existing_name, acc) in &mut accs {
            if !obj.contains_key(existing_name) {
                acc.observe_null();
            }
        }
        for (k, v) in obj {
            let acc = accs.entry(k.clone()).or_insert_with(|| {
                let mut a = ColumnAccumulator::new(k.clone());
                // Backfill nulls for rows seen before this key appeared
                for _ in 0..(rows_scanned - 1) {
                    a.observe_null();
                }
                a
            });
            acc.observe_json_value(v);
        }
    }

    finalize(accs, rows_scanned, path_label, format_label, options)
}

fn finalize(
    accs: IndexMap<String, ColumnAccumulator>,
    rows_scanned: u64,
    path_label: &str,
    format_label: &str,
    options: &InferOptions,
) -> Result<(SchemaGraph, DatasetStats)> {
    let mut model = ModelSchema::new("InferredRecord");
    let mut columns = Vec::with_capacity(accs.len());
    let mut hints = GenerationHints::default();

    // Raw value frequency maps and reservoirs are owned by `accs` and dropped when this loop ends.
    for (name, acc) in accs {
        let (field_schema, col_stats) =
            acc.finish(rows_scanned, options.show_top_values, &mut hints);
        if !field_schema.nullable {
            model.required.push(name.clone());
        }
        model.fields.insert(name, field_schema);
        columns.push(col_stats);
    }

    let stats = DatasetStats {
        path: path_label.to_string(),
        format: format_label.to_string(),
        rows_scanned,
        columns,
        hints,
    };

    Ok((SchemaGraph::single_model(model), stats))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InferredKind {
    Unknown,
    Bool,
    Integer,
    Float,
    Uuid,
    Date,
    DateTime,
    String,
    Array,
    Object,
}

impl InferredKind {
    fn merge(self, other: Self) -> Self {
        if self == other {
            return self;
        }
        if self == Self::Unknown {
            return other;
        }
        if other == Self::Unknown {
            return self;
        }
        match (self, other) {
            (Self::Integer, Self::Float) | (Self::Float, Self::Integer) => Self::Float,
            (Self::Date, Self::DateTime) | (Self::DateTime, Self::Date) => Self::DateTime,
            _ => Self::String,
        }
    }
}

/// Deterministic Algorithm R reservoir seeded by column name hash so
/// reordering or adding columns never alters another column's sampled distribution.
struct Reservoir {
    samples: Vec<f64>,
    seen: u64,
    rng: ChaCha8Rng,
}

impl Reservoir {
    fn new(col_name: &str, domain: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"mocksmith-v1-reservoir");
        hasher.update([0x00]);
        hasher.update(domain.as_bytes());
        hasher.update([0x00]);
        hasher.update(col_name.as_bytes());
        let digest = hasher.finalize();
        let mut seed_bytes = [0u8; 8];
        seed_bytes.copy_from_slice(&digest[..8]);
        Self {
            samples: Vec::new(),
            seen: 0,
            rng: ChaCha8Rng::seed_from_u64(u64::from_be_bytes(seed_bytes)),
        }
    }

    fn observe(&mut self, val: f64) {
        if !val.is_finite() {
            return;
        }
        self.seen += 1;
        if self.samples.len() < MAX_RESERVOIR_SAMPLES {
            self.samples.push(val);
        } else {
            let j = self.rng.random_range(0..self.seen) as usize;
            if j < MAX_RESERVOIR_SAMPLES {
                self.samples[j] = val;
            }
        }
    }

    fn into_cdf(mut self) -> Option<EmpiricalCdf> {
        if self.samples.is_empty() {
            return None;
        }
        self.samples.sort_by(f64::total_cmp);
        EmpiricalCdf::from_sorted_samples(&self.samples)
    }
}

struct ColumnAccumulator {
    name: String,
    kind: InferredKind,
    null_count: u64,
    non_null_count: u64,
    bool_true_count: u64,
    min_num: Option<f64>,
    max_num: Option<f64>,
    min_len: Option<usize>,
    max_len: Option<usize>,
    num_reservoir: Reservoir,
    len_reservoir: Reservoir,
    semantic_hits: HashMap<SemanticKind, u64>,
    /// Bounded in-memory frequency table dropped immediately in `finish()`.
    value_counts: HashMap<String, u64>,
    cardinality_overflowed: bool,
}

const MAX_TRACKED_DISTINCT: usize = 10_000;

impl ColumnAccumulator {
    fn new(name: String) -> Self {
        let num_reservoir = Reservoir::new(&name, "num");
        let len_reservoir = Reservoir::new(&name, "len");
        Self {
            name,
            kind: InferredKind::Unknown,
            null_count: 0,
            non_null_count: 0,
            bool_true_count: 0,
            min_num: None,
            max_num: None,
            min_len: None,
            max_len: None,
            num_reservoir,
            len_reservoir,
            semantic_hits: HashMap::new(),
            value_counts: HashMap::new(),
            cardinality_overflowed: false,
        }
    }

    fn observe_null(&mut self) {
        self.null_count += 1;
    }

    fn record_distinct(&mut self, canonical: &str) {
        if let Some(cnt) = self.value_counts.get_mut(canonical) {
            *cnt += 1;
        } else if self.value_counts.len() < MAX_TRACKED_DISTINCT {
            self.value_counts.insert(canonical.to_string(), 1);
        } else {
            self.cardinality_overflowed = true;
        }
    }

    fn observe_csv_cell(&mut self, cell: &str) {
        let trimmed = cell.trim();
        if trimmed.is_empty() {
            self.observe_null();
            return;
        }
        self.non_null_count += 1;
        self.record_distinct(trimmed);

        if trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("false") {
            self.kind = self.kind.merge(InferredKind::Bool);
            if trimmed.eq_ignore_ascii_case("true") {
                self.bool_true_count += 1;
            }
            return;
        }
        if let Ok(i) = trimmed.parse::<i64>() {
            self.kind = self.kind.merge(InferredKind::Integer);
            self.update_num(i as f64);
            return;
        }
        if let Ok(f) = trimmed.parse::<f64>() {
            if f.is_finite() {
                self.kind = self.kind.merge(InferredKind::Float);
                self.update_num(f);
                return;
            }
        }
        self.observe_string_payload(trimmed);
    }

    fn observe_json_value(&mut self, val: &Value) {
        match val {
            Value::Null => self.observe_null(),
            Value::Bool(b) => {
                self.non_null_count += 1;
                self.kind = self.kind.merge(InferredKind::Bool);
                if *b {
                    self.bool_true_count += 1;
                }
                self.record_distinct(if *b { "true" } else { "false" });
            }
            Value::Number(n) => {
                self.non_null_count += 1;
                if let Some(i) = n.as_i64() {
                    self.kind = self.kind.merge(InferredKind::Integer);
                    self.update_num(i as f64);
                    self.record_distinct(&i.to_string());
                } else if let Some(f) = n.as_f64() {
                    self.kind = self.kind.merge(InferredKind::Float);
                    self.update_num(f);
                    self.record_distinct(&f.to_string());
                }
            }
            Value::String(s) => {
                self.non_null_count += 1;
                self.record_distinct(s);
                self.observe_string_payload(s);
            }
            Value::Array(_) => {
                self.non_null_count += 1;
                self.kind = self.kind.merge(InferredKind::Array);
            }
            Value::Object(_) => {
                self.non_null_count += 1;
                self.kind = self.kind.merge(InferredKind::Object);
            }
        }
    }

    fn observe_string_payload(&mut self, s: &str) {
        let len = s.chars().count();
        self.min_len = Some(self.min_len.map_or(len, |m| m.min(len)));
        self.max_len = Some(self.max_len.map_or(len, |m| m.max(len)));
        self.len_reservoir.observe(len as f64);

        if let Some(sem) = detect_value_semantic(s) {
            *self.semantic_hits.entry(sem).or_insert(0) += 1;
            match sem {
                SemanticKind::Uuid => self.kind = self.kind.merge(InferredKind::Uuid),
                SemanticKind::Date => self.kind = self.kind.merge(InferredKind::Date),
                SemanticKind::DateTime => self.kind = self.kind.merge(InferredKind::DateTime),
                _ => self.kind = self.kind.merge(InferredKind::String),
            }
        } else {
            self.kind = self.kind.merge(InferredKind::String);
        }
    }

    fn update_num(&mut self, v: f64) {
        self.min_num = Some(self.min_num.map_or(v, |m| m.min(v)));
        self.max_num = Some(self.max_num.map_or(v, |m| m.max(v)));
        self.num_reservoir.observe(v);
    }

    fn finish(
        self,
        rows_scanned: u64,
        show_top_values: bool,
        hints: &mut GenerationHints,
    ) -> (FieldSchema, ColumnStats) {
        let hits: Vec<(SemanticKind, u64)> = self.semantic_hits.into_iter().collect();
        let (detected_pii, pii_class, confidence) =
            classify_column_pii(&self.name, self.non_null_count, &hits);

        let null_ratio = if rows_scanned > 0 {
            round4(self.null_count as f64 / rows_scanned as f64)
        } else {
            0.0
        };
        if null_ratio > 0.0 {
            hints.null_ratios.insert(self.name.clone(), null_ratio);
        }

        let distinct_count = self.value_counts.len() as u64;
        let distinct_ratio = if self.non_null_count > 0 {
            round4(distinct_count as f64 / self.non_null_count as f64)
        } else {
            0.0
        };

        let is_low_card_enum = self.kind == InferredKind::String
            && detected_pii.is_none()
            && !self.cardinality_overflowed
            && self.non_null_count >= MIN_DISTRIBUTION_SAMPLES
            && (2..=10).contains(&self.value_counts.len())
            && distinct_ratio <= 0.25;

        let is_weighted_categorical = self.kind == InferredKind::String
            && detected_pii.is_none()
            && !self.cardinality_overflowed
            && self.non_null_count >= MIN_DISTRIBUTION_SAMPLES
            && (2..=MAX_CATEGORICAL_CARDINALITY).contains(&self.value_counts.len())
            && distinct_ratio <= 0.25;

        let mut constraints = Constraints::default();
        let ty = if is_low_card_enum {
            let mut vals: Vec<String> = self.value_counts.keys().cloned().collect();
            vals.sort();
            FieldType::Enum(vals.into_iter().map(Value::String).collect())
        } else {
            match self.kind {
                InferredKind::Unknown => FieldType::Null,
                InferredKind::Bool => FieldType::Bool,
                InferredKind::Integer => {
                    constraints.min_int = self.min_num.map(|v| v as i64);
                    constraints.max_int = self.max_num.map(|v| v as i64);
                    FieldType::Integer
                }
                InferredKind::Float => {
                    constraints.min_float = self.min_num;
                    constraints.max_float = self.max_num;
                    FieldType::Float
                }
                InferredKind::Uuid => FieldType::Uuid,
                InferredKind::Date => FieldType::Date,
                InferredKind::DateTime => FieldType::DateTime,
                InferredKind::String => {
                    constraints.min_len = self.min_len;
                    constraints.max_len = self.max_len;
                    FieldType::String
                }
                InferredKind::Array => {
                    FieldType::Array(Box::new(FieldSchema::new(FieldType::String)))
                }
                InferredKind::Object => FieldType::Object(ModelSchema::new(&self.name)),
            }
        };

        // Privacy gate: empirical distributions are ONLY attached to non-PII columns
        // (and quantile/CDF/categorical tables require >= MIN_DISTRIBUTION_SAMPLES).
        let mut quantiles = None;
        if detected_pii.is_none() {
            if self.kind == InferredKind::Bool && self.non_null_count > 0 {
                let ratio = round4(self.bool_true_count as f64 / self.non_null_count as f64);
                hints.bool_true_ratios.insert(self.name.clone(), ratio);
            }
            if self.non_null_count >= MIN_DISTRIBUTION_SAMPLES {
                match self.kind {
                    InferredKind::Integer | InferredKind::Float => {
                        if let Some(cdf) = self.num_reservoir.into_cdf() {
                            quantiles = cdf.to_quantiles();
                            hints.numeric_cdfs.insert(self.name.clone(), cdf);
                        }
                    }
                    InferredKind::String => {
                        if is_weighted_categorical {
                            let total = self.non_null_count as f64;
                            let mut entries: Vec<(String, u64)> = self
                                .value_counts
                                .iter()
                                .map(|(k, &v)| (k.clone(), v))
                                .collect();
                            entries.sort_by(|a, b| a.0.cmp(&b.0));
                            let weights = entries
                                .into_iter()
                                .map(|(val, cnt)| WeightedCategory {
                                    value: Value::String(val),
                                    weight: cnt as f64 / total,
                                })
                                .collect();
                            hints.categorical_weights.insert(self.name.clone(), weights);
                        } else if let Some(len_cdf) = self.len_reservoir.into_cdf() {
                            hints.string_len_cdfs.insert(self.name.clone(), len_cdf);
                        }
                    }
                    _ => {}
                }
            }
        }

        let inferred_type = if is_low_card_enum {
            "enum".to_string()
        } else {
            ty.display_name().to_string()
        };

        // Privacy rule: ONLY populate `top_values` when explicitly opted in AND non-PII.
        let top_values = if show_top_values && detected_pii.is_none() {
            let mut pairs: Vec<(String, u64)> = self.value_counts.into_iter().collect();
            pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            Some(
                pairs
                    .into_iter()
                    .take(5)
                    .map(|(value, count)| ValueCount { value, count })
                    .collect(),
            )
        } else {
            None
        };

        let nullable = self.null_count > 0;
        if !nullable
            && self.non_null_count >= 2
            && !self.cardinality_overflowed
            && distinct_count == self.non_null_count
            && matches!(
                detected_pii,
                Some(SemanticKind::Uuid | SemanticKind::Identifier | SemanticKind::Email)
            )
        {
            constraints.unique = true;
        }
        let field = FieldSchema {
            ty,
            nullable,
            semantic: detected_pii,
            pii_class,
            constraints,
            default_value: None,
        };

        let stats = ColumnStats {
            name: self.name,
            inferred_type,
            nullable,
            null_count: self.null_count,
            null_ratio,
            distinct_count,
            distinct_ratio,
            min: self.min_num,
            max: self.max_num,
            min_len: self.min_len,
            max_len: self.max_len,
            quantiles,
            detected_pii,
            pii_class,
            confidence,
            recommended_action: recommended_action(detected_pii),
            top_values,
        };

        (field, stats)
    }
}

fn round4(val: f64) -> f64 {
    (val * 10_000.0).round() / 10_000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_csv_schema_and_hides_raw_pii_in_stats() {
        let csv_data = "\
user_id,email,amount,tier
550e8400-e29b-41d4-a716-446655440000,alice.secret@acme.com,100,free
550e8400-e29b-41d4-a716-446655440001,bob.secret@acme.com,250,pro
550e8400-e29b-41d4-a716-446655440002,carol.secret@acme.com,,pro
";
        let (graph, stats) =
            infer_from_csv(csv_data, "users.csv", &InferOptions::default()).expect("infer csv");
        assert_eq!(stats.rows_scanned, 3);
        assert!(stats.has_pii());

        let stats_json = serde_json::to_string(&stats).unwrap();
        assert!(!stats_json.contains("alice.secret@acme.com"));
        assert!(!stats_json.contains("bob.secret@acme.com"));
        assert!(!stats_json.contains("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!stats_json.contains("\"free\""));

        let root = graph.root().unwrap();
        assert_eq!(root.fields["user_id"].ty, FieldType::Uuid);
        assert!(root.fields["amount"].nullable);
        assert_eq!(root.fields["amount"].ty, FieldType::Integer);
    }

    #[test]
    fn show_top_values_never_exposes_pii_columns() {
        let csv_data = "\
email,tier
alice@example.com,free
bob@example.com,pro
";
        let opts = InferOptions {
            sample_rows: 100,
            show_top_values: true,
        };
        let (_, stats) = infer_from_csv(csv_data, "test.csv", &opts).unwrap();
        let email_col = stats.columns.iter().find(|c| c.name == "email").unwrap();
        let tier_col = stats.columns.iter().find(|c| c.name == "tier").unwrap();
        assert!(email_col.top_values.is_none());
        assert!(tier_col.top_values.is_some());
    }

    #[test]
    fn infer_csv_preserves_literal_null_string_and_rejects_duplicate_headers() {
        let csv_data = "last_name,note\nNull,\nSmith,ok\n";
        let (_graph, stats) =
            infer_from_csv(csv_data, "names.csv", &InferOptions::default()).unwrap();
        let last_name = stats
            .columns
            .iter()
            .find(|c| c.name == "last_name")
            .unwrap();
        let note = stats.columns.iter().find(|c| c.name == "note").unwrap();
        assert_eq!(last_name.null_count, 0);
        assert_eq!(note.null_count, 1);

        let dup = infer_from_csv("id,id\n1,2\n", "dup.csv", &InferOptions::default()).unwrap_err();
        assert!(matches!(dup, MocksmithError::DataParse { .. }));
    }
}
