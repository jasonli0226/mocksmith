pub mod infer;
pub mod json_schema;
pub mod openapi;
pub mod sql_ddl;

use std::path::Path;

use crate::error::{MocksmithError, Result};
use crate::ir::SchemaGraph;
use crate::parsers::sql_ddl::SqlDialect;
use crate::stats::DatasetStats;

/// Supported input formats for `generate --schema`, `validate --schema`, and `inspect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaInputFormat {
    Auto,
    JsonSchema,
    OpenApi,
    Sql,
    Csv,
    Json,
    Jsonl,
    Parquet,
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
                    "sql" | "ddl" => return Self::Sql,
                    "parquet" => return Self::Parquet,
                    "yaml" | "yml" => return sniff_yaml_kind(content_hint),
                    "json" => {
                        let sniffed = sniff_json_kind(content_hint);
                        if sniffed == Self::OpenApi {
                            return Self::OpenApi;
                        }
                        let name = p
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or_default()
                            .to_ascii_lowercase();
                        if name.contains("schema") {
                            return Self::JsonSchema;
                        }
                        return sniffed;
                    }
                    _ => {}
                }
            }
        }
        sniff_content(content_hint)
    }
}

fn sniff_yaml_kind(content: &str) -> SchemaInputFormat {
    if let Ok(val) = openapi::parse_yaml_or_json_value(content) {
        if let Some(obj) = val.as_object() {
            if obj.contains_key("openapi") || obj.contains_key("swagger") {
                return SchemaInputFormat::OpenApi;
            }
            if looks_like_json_schema_obj(obj) {
                return SchemaInputFormat::JsonSchema;
            }
        }
    }
    SchemaInputFormat::OpenApi
}

fn sniff_content(content: &str) -> SchemaInputFormat {
    let trimmed = content.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        sniff_json_kind(trimmed)
    } else if trimmed.starts_with("openapi:") || trimmed.starts_with("swagger:") {
        SchemaInputFormat::OpenApi
    } else if looks_like_sql_ddl(trimmed) {
        SchemaInputFormat::Sql
    } else {
        SchemaInputFormat::Csv
    }
}

fn looks_like_sql_ddl(content: &str) -> bool {
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("--") {
            continue;
        }
        let upper = t.to_ascii_uppercase();
        return upper.starts_with("CREATE ")
            || upper.starts_with("ALTER TABLE ")
            || upper.starts_with("DROP TABLE ")
            || upper.starts_with("BEGIN")
            || upper.starts_with("PRAGMA ");
    }
    false
}

fn looks_like_json_schema_obj(obj: &serde_json::Map<String, serde_json::Value>) -> bool {
    obj.contains_key("$schema")
        || obj.contains_key("properties")
        || obj.contains_key("$defs")
        || obj.contains_key("definitions")
        || obj.contains_key("allOf")
        || obj.contains_key("oneOf")
        || obj.contains_key("anyOf")
}

fn sniff_json_kind(trimmed: &str) -> SchemaInputFormat {
    let trimmed = trimmed.trim_start_matches('\u{feff}').trim_start();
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
            if obj.contains_key("openapi") || obj.contains_key("swagger") {
                return SchemaInputFormat::OpenApi;
            }
            if looks_like_json_schema_obj(obj) {
                return SchemaInputFormat::JsonSchema;
            }
        }
        return SchemaInputFormat::Json;
    }
    SchemaInputFormat::Jsonl
}

/// Extra parsing options when loading schemas (OpenAPI component, SQL dialect, etc.).
#[derive(Debug, Clone, Default)]
pub struct LoadSchemaOptions<'a> {
    pub infer: infer::InferOptions,
    pub component: Option<&'a str>,
    pub sql_dialect: SqlDialect,
}

/// Result of loading a schema or inferring from a sample file.
#[derive(Debug, Clone)]
pub struct LoadedSchema {
    pub graph: SchemaGraph,
    pub stats: Option<DatasetStats>,
    pub resolved_format: SchemaInputFormat,
    pub warnings: Vec<String>,
}

/// Parse a schema or infer one from sample data, returning the structural IR
/// plus optional empirical [`DatasetStats`].
pub fn load_schema(
    content: &str,
    format: SchemaInputFormat,
    path: Option<&Path>,
    infer_options: &infer::InferOptions,
) -> Result<(SchemaGraph, Option<DatasetStats>)> {
    let loaded = load_schema_with_options(
        content,
        format,
        path,
        &LoadSchemaOptions {
            infer: infer_options.clone(),
            component: None,
            sql_dialect: SqlDialect::Generic,
        },
    )?;
    Ok((loaded.graph, loaded.stats))
}

/// Parse a schema with full options (OpenAPI `--component`, etc.).
pub fn load_schema_with_options(
    content: &str,
    format: SchemaInputFormat,
    path: Option<&Path>,
    options: &LoadSchemaOptions<'_>,
) -> Result<LoadedSchema> {
    let resolved = format.resolve(path, content);
    if options.component.is_some() && resolved != SchemaInputFormat::OpenApi {
        return Err(MocksmithError::InvalidArgument(
            "--component is only supported for OpenAPI 3.0/3.1 schemas".to_string(),
        ));
    }
    match resolved {
        SchemaInputFormat::JsonSchema => {
            let graph = if is_yaml_path(path) {
                let val = openapi::parse_yaml_or_json_value(content)?;
                json_schema::parse_json_schema_value(&val)?
            } else {
                json_schema::parse_json_schema_str(content)?
            };
            Ok(LoadedSchema {
                graph,
                stats: None,
                resolved_format: resolved,
                warnings: Vec::new(),
            })
        }
        SchemaInputFormat::OpenApi => {
            let graph = openapi::parse_openapi_str(content, options.component)?;
            Ok(LoadedSchema {
                graph,
                stats: None,
                resolved_format: resolved,
                warnings: Vec::new(),
            })
        }
        SchemaInputFormat::Sql => {
            let parsed = sql_ddl::parse_sql_ddl_str(content, options.sql_dialect)?;
            Ok(LoadedSchema {
                graph: parsed.graph,
                stats: None,
                resolved_format: resolved,
                warnings: parsed.warnings,
            })
        }
        SchemaInputFormat::Csv => {
            let path_label = path
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "stdin".to_string());
            let (graph, stats) = infer::infer_from_csv(content, &path_label, &options.infer)?;
            Ok(LoadedSchema {
                graph,
                stats: Some(stats),
                resolved_format: resolved,
                warnings: Vec::new(),
            })
        }
        SchemaInputFormat::Json => {
            let path_label = path
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "stdin".to_string());
            let (graph, stats) = infer::infer_from_json(content, &path_label, &options.infer)?;
            Ok(LoadedSchema {
                graph,
                stats: Some(stats),
                resolved_format: resolved,
                warnings: Vec::new(),
            })
        }
        SchemaInputFormat::Jsonl => {
            let path_label = path
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "stdin".to_string());
            let (graph, stats) = infer::infer_from_jsonl(content, &path_label, &options.infer)?;
            Ok(LoadedSchema {
                graph,
                stats: Some(stats),
                resolved_format: resolved,
                warnings: Vec::new(),
            })
        }
        SchemaInputFormat::Parquet => Err(MocksmithError::InvalidArgument(
            "Parquet files are binary; use load_schema_from_parquet_file() or load_schema_from_parquet_bytes()".to_string(),
        )),
        SchemaInputFormat::Auto => Err(MocksmithError::InvalidArgument(
            "could not determine input schema format".to_string(),
        )),
    }
}

/// Infer a [`LoadedSchema`] directly from a local Parquet file without loading it as UTF-8.
pub fn load_schema_from_parquet_file(
    path: &Path,
    infer_options: &infer::InferOptions,
) -> Result<LoadedSchema> {
    #[cfg(feature = "parquet")]
    {
        let mut reader = crate::io::parquet::ParquetRecordReader::from_file(
            path,
            crate::anonymize::DEFAULT_BATCH_SIZE,
        )?;
        let label = path.display().to_string();
        let (graph, stats) =
            crate::io::parquet::infer_from_parquet(&mut reader, &label, infer_options)?;
        Ok(LoadedSchema {
            graph,
            stats: Some(stats),
            resolved_format: SchemaInputFormat::Parquet,
            warnings: Vec::new(),
        })
    }
    #[cfg(not(feature = "parquet"))]
    {
        let _ = (path, infer_options);
        Err(crate::io::parquet_disabled_error())
    }
}

/// Infer a [`LoadedSchema`] directly from an already-opened Parquet [`std::fs::File`] handle.
pub fn load_schema_from_parquet_std_file(
    file: std::fs::File,
    path_label: &str,
    infer_options: &infer::InferOptions,
) -> Result<LoadedSchema> {
    #[cfg(feature = "parquet")]
    {
        let mut reader = crate::io::parquet::ParquetRecordReader::from_std_file(
            file,
            crate::anonymize::DEFAULT_BATCH_SIZE,
        )?;
        let (graph, stats) =
            crate::io::parquet::infer_from_parquet(&mut reader, path_label, infer_options)?;
        Ok(LoadedSchema {
            graph,
            stats: Some(stats),
            resolved_format: SchemaInputFormat::Parquet,
            warnings: Vec::new(),
        })
    }
    #[cfg(not(feature = "parquet"))]
    {
        let _ = (file, path_label, infer_options);
        Err(crate::io::parquet_disabled_error())
    }
}

/// Infer a [`LoadedSchema`] directly from in-memory Parquet bytes (e.g. `stdin`).
pub fn load_schema_from_parquet_bytes(
    bytes: Vec<u8>,
    path_label: &str,
    infer_options: &infer::InferOptions,
) -> Result<LoadedSchema> {
    #[cfg(feature = "parquet")]
    {
        let mut reader = crate::io::parquet::ParquetRecordReader::from_bytes(
            bytes,
            crate::anonymize::DEFAULT_BATCH_SIZE,
        )?;
        let (graph, stats) =
            crate::io::parquet::infer_from_parquet(&mut reader, path_label, infer_options)?;
        Ok(LoadedSchema {
            graph,
            stats: Some(stats),
            resolved_format: SchemaInputFormat::Parquet,
            warnings: Vec::new(),
        })
    }
    #[cfg(not(feature = "parquet"))]
    {
        let _ = (bytes, path_label, infer_options);
        Err(crate::io::parquet_disabled_error())
    }
}

fn is_yaml_path(path: Option<&Path>) -> bool {
    path.and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_json_schema_falls_back_cleanly_under_auto() {
        let yaml_schema = r#"
title: Product
type: object
required: [sku]
properties:
  sku:
    type: string
    minLength: 3
"#;
        let opts = LoadSchemaOptions::default();
        let loaded = load_schema_with_options(
            yaml_schema,
            SchemaInputFormat::Auto,
            Some(Path::new("product.yaml")),
            &opts,
        )
        .expect("yaml json schema");
        assert_eq!(loaded.resolved_format, SchemaInputFormat::JsonSchema);
        assert_eq!(loaded.graph.root().unwrap().name, "Product");
    }

    #[test]
    fn component_flag_rejected_for_non_openapi_schema() {
        let schema = r#"{"type":"object","properties":{"id":{"type":"integer"}}}"#;
        let opts = LoadSchemaOptions {
            infer: infer::InferOptions::default(),
            component: Some("User"),
            sql_dialect: SqlDialect::Generic,
        };
        let err = load_schema_with_options(
            schema,
            SchemaInputFormat::JsonSchema,
            Some(Path::new("user.schema.json")),
            &opts,
        )
        .unwrap_err();
        assert!(matches!(err, MocksmithError::InvalidArgument(_)));
    }
}
