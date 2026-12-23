use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::ir::{PiiClass, SemanticKind};

/// Empirical statistics inferred from a real dataset, kept strictly separate
/// from the structural [`crate::ir::SchemaGraph`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatasetStats {
    pub path: String,
    pub format: String,
    pub rows_scanned: u64,
    pub columns: Vec<ColumnStats>,
}

impl DatasetStats {
    pub fn has_pii(&self) -> bool {
        self.columns.iter().any(|c| c.detected_pii.is_some())
    }

    pub fn to_generation_hints(&self) -> GenerationHints {
        let mut null_ratios = IndexMap::new();
        for col in &self.columns {
            if col.null_ratio > 0.0 {
                null_ratios.insert(col.name.clone(), col.null_ratio);
            }
        }
        GenerationHints { null_ratios }
    }
}

/// Per-column empirical statistics emitted by `inspect`.
///
/// Privacy rule: `top_values` is `None` by default and is only populated when
/// the caller explicitly opts in AND `detected_pii` is `None`.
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
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GenerationHints {
    pub null_ratios: IndexMap<String, f64>,
}
