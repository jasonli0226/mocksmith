pub mod infer;
pub mod json_schema;

use std::path::Path;

use crate::error::{MocksmithError, Result};
use crate::ir::SchemaGraph;
use crate::stats::DatasetStats;

/// Supported input formats for `generate --schema` and `inspect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaInputFormat {
    Auto,
    JsonSchema,
    Csv,
    Json,
    Jsonl,
}

impl SchemaInputFormat {
    /// Infer format from file extension when `Auto` is selected.
    pub fn resolve(self, path: Option<&Path>, content_hint: &str) -> Self {
        if self != Self::Auto {
            return self;
        }
        if let Some(p) = path {
            if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                match ext.to_ascii_lowercase().as_str() {
                    "csv" => return Self::Csv,
                    "jsonl" | "ndjson" => return Self::Jsonl,
                    "json" => {
                        let name = p
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or_default()
                            .to_ascii_lowercase();
                        if name.contains("schema") {
                            return Self::JsonSchema;
                        }
                        return sniff_json_kind(content_hint);
                    }
                    _ => {}
                }
            }
        }
        sniff_content(content_hint)
    }
}

fn sniff_content(content: &str) -> SchemaInputFormat {
    let trimmed = content.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        sniff_json_kind(trimmed)
    } else {
        SchemaInputFormat::Csv
    }
}

fn sniff_json_kind(trimmed: &str) -> SchemaInputFormat {
    let trimmed = trimmed.trim_start();
    if trimmed.starts_with('[') {
        return SchemaInputFormat::Json;
    }
    // Check if multiple newline-delimited JSON objects
    let non_empty_lines: Vec<&str> = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(3)
        .collect();
    if non_empty_lines.len() >= 2
        && non_empty_lines
            .iter()
            .all(|l| l.starts_with('{') && l.ends_with('}'))
    {
        return SchemaInputFormat::Jsonl;
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(obj) = val.as_object() {
            if obj.contains_key("$schema")
                || obj.contains_key("properties")
                || obj.contains_key("$defs")
                || obj.contains_key("definitions")
                || obj.contains_key("allOf")
                || obj.contains_key("oneOf")
                || obj.contains_key("anyOf")
            {
                return SchemaInputFormat::JsonSchema;
            }
        }
        return SchemaInputFormat::Json;
    }
    SchemaInputFormat::Jsonl
}

/// Parse a schema or infer one from sample data, returning the structural IR
/// plus optional empirical [`DatasetStats`].
pub fn load_schema(
    content: &str,
    format: SchemaInputFormat,
    path: Option<&Path>,
    infer_options: &infer::InferOptions,
) -> Result<(SchemaGraph, Option<DatasetStats>)> {
    let resolved = format.resolve(path, content);
    match resolved {
        SchemaInputFormat::JsonSchema => {
            let graph = json_schema::parse_json_schema_str(content)?;
            Ok((graph, None))
        }
        SchemaInputFormat::Csv => {
            let path_label = path
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "stdin".to_string());
            let (graph, stats) = infer::infer_from_csv(content, &path_label, infer_options)?;
            Ok((graph, Some(stats)))
        }
        SchemaInputFormat::Json => {
            let path_label = path
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "stdin".to_string());
            let (graph, stats) = infer::infer_from_json(content, &path_label, infer_options)?;
            Ok((graph, Some(stats)))
        }
        SchemaInputFormat::Jsonl => {
            let path_label = path
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "stdin".to_string());
            let (graph, stats) = infer::infer_from_jsonl(content, &path_label, infer_options)?;
            Ok((graph, Some(stats)))
        }
        SchemaInputFormat::Auto => Err(MocksmithError::InvalidArgument(
            "could not determine input schema format".to_string(),
        )),
    }
}
