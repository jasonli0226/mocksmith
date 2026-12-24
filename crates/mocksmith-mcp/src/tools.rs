use std::cell::RefCell;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

struct SharedBuf(Rc<RefCell<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use mocksmith_core::{
    DEFAULT_PARQUET_ROW_GROUP_SIZE, DatasetStats, DistributionMode, GenerateOptions,
    GenerationHints, Generator, InferOptions, LoadSchemaOptions, MAX_PARQUET_ROW_GROUP_SIZE,
    MultiTableJsonWriter, MultiTableSqlWriter, OutputFormat, ParquetCompression,
    ParquetWriteOptions, Policy, Profile, RecordWriter, RelationalGenerateOptions, SchemaGraph,
    SchemaInputFormat, SeedSource, SqlDialect, SqlWriterOptions, Violation, create_writer_with_sql,
    parse_records_for_validation, parsers, resolve_table_name_in_schema, sniff_data_format,
    stream_relational, validate_alias, validate_record, validate_safe_output_stem,
};

use crate::sandbox::{OpenedInput, PathSandbox, StagedWrite};

pub const DEFAULT_MAX_ROWS: usize = 10_000;
pub const HARD_MAX_ROWS: usize = 100_000;
pub const DEFAULT_MAX_INLINE_BYTES: usize = 262_144; // 256 KiB
pub const HARD_MAX_INLINE_BYTES: usize = 4_194_304; // 4 MiB
pub const DEFAULT_MAX_INPUT_BYTES: usize = 33_554_432; // 32 MiB
pub const HARD_MAX_INPUT_BYTES: usize = 268_435_456; // 256 MiB

const DEFAULT_SAMPLE_ROWS: usize = 10_000;
const HARD_MAX_SAMPLE_ROWS: usize = 100_000;
const DEFAULT_MAX_ERRORS: usize = 100;
const HARD_MAX_ERRORS: usize = 500;

/// Runtime configuration and security boundaries for `mocksmith-mcp`.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub sandbox: PathSandbox,
    pub max_rows: usize,
    pub max_inline_bytes: usize,
}

pub enum ToolCallOutcome {
    Ok(String),
    ToolError(String),
    UnknownTool(String),
}

pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "inspect_dataset",
            "description": "Privacy-hygienic dataset profiler and PII detector for CSV, JSON, JSONL, or Parquet. Never returns raw cell values.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string", "description": "Allowlisted dataset file path (mutually exclusive with content)." },
                    "content": { "type": "string", "description": "Inline CSV/JSON/JSONL text content (mutually exclusive with path)." },
                    "format": { "type": "string", "enum": ["auto", "csv", "json", "jsonl", "parquet"] },
                    "sample_rows": { "type": "integer", "minimum": 1, "maximum": 100000 }
                }
            }
        }),
        json!({
            "name": "emit_policy",
            "description": "Infer a fail-closed starter anonymization policy.toml (zero raw dataset values) from an allowlisted file or inline CSV/JSON/JSONL.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string", "description": "Allowlisted dataset file path (mutually exclusive with content)." },
                    "content": { "type": "string", "description": "Inline CSV/JSON/JSONL text content (mutually exclusive with path)." },
                    "alias": { "type": "string", "description": "Dataset alias for policy column rules (defaults to filename stem or 'dataset')." },
                    "format": { "type": "string", "enum": ["auto", "csv", "json", "jsonl", "parquet"] },
                    "sample_rows": { "type": "integer", "minimum": 1, "maximum": 100000 }
                }
            }
        }),
        json!({
            "name": "generate_fixtures",
            "description": "Generate deterministic, schema-validated synthetic data from JSON Schema, OpenAPI, SQL DDL, or sample datasets. Supports inline text output or atomic writes to allowlisted directories.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "schema_path": { "type": "string", "description": "Allowlisted schema/sample file path (mutually exclusive with schema_content)." },
                    "schema_content": { "type": "string", "description": "Inline schema/sample text content (mutually exclusive with schema_path)." },
                    "schema_type": { "type": "string", "enum": ["auto", "json-schema", "openapi", "sql", "csv", "json", "jsonl", "parquet"] },
                    "component": { "type": "string", "description": "OpenAPI 3.0/3.1 component schema name." },
                    "table": { "type": "string", "description": "Target table for SQL schemas or SQL INSERT table override." },
                    "table_rows": { "type": "object", "additionalProperties": { "type": "integer", "minimum": 0 } },
                    "rows": { "type": "integer", "minimum": 0 },
                    "seed": { "type": "integer", "minimum": 0 },
                    "profile": { "type": "string", "enum": ["realistic", "edge-cases", "minimal"] },
                    "format": { "type": "string", "enum": ["json", "jsonl", "csv", "sql", "parquet"] },
                    "sql_dialect": { "type": "string", "enum": ["generic", "postgres", "mysql", "sqlite"] },
                    "sql_batch_size": { "type": "integer", "minimum": 1 },
                    "distribution": { "type": "string", "enum": ["auto", "empirical", "uniform"] },
                    "distribution_from_path": { "type": "string", "description": "Allowlisted sample dataset path (CSV/JSON/JSONL/Parquet) for empirical distribution hints." },
                    "validate": { "type": "boolean", "default": true },
                    "output_path": { "type": "string", "description": "Destination file path inside --allow-write-dir (mutually exclusive with out_dir)." },
                    "out_dir": { "type": "string", "description": "Destination directory for multi-table SQL output inside --allow-write-dir." },
                    "parquet_compression": { "type": "string", "enum": ["snappy", "zstd", "gzip", "none"] },
                    "parquet_row_group_size": { "type": "integer", "minimum": 1, "maximum": 1048576 }
                }
            }
        }),
        json!({
            "name": "validate_dataset",
            "description": "Validate a CSV, JSON, JSONL, or Parquet dataset against a JSON Schema or OpenAPI schema without leaking raw field values.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "schema_path": { "type": "string", "description": "Allowlisted schema file path (mutually exclusive with schema_content)." },
                    "schema_content": { "type": "string", "description": "Inline JSON Schema or OpenAPI text (mutually exclusive with schema_path)." },
                    "data_path": { "type": "string", "description": "Allowlisted dataset file path (mutually exclusive with data_content)." },
                    "data_content": { "type": "string", "description": "Inline CSV/JSON/JSONL text (mutually exclusive with data_path)." },
                    "schema_type": { "type": "string", "enum": ["auto", "json-schema", "openapi"] },
                    "component": { "type": "string" },
                    "data_format": { "type": "string", "enum": ["auto", "json", "jsonl", "csv", "parquet"] },
                    "max_errors": { "type": "integer", "minimum": 1, "maximum": 500 }
                }
            }
        }),
    ]
}

pub fn call_tool(config: &ServerConfig, name: &str, args: Value) -> ToolCallOutcome {
    let result = match name {
        "inspect_dataset" => run_inspect_dataset(config, args),
        "emit_policy" => run_emit_policy(config, args),
        "generate_fixtures" => run_generate_fixtures(config, args),
        "validate_dataset" => run_validate_dataset(config, args),
        other => return ToolCallOutcome::UnknownTool(other.to_string()),
    };
    match result {
        Ok(text) => ToolCallOutcome::Ok(text),
        Err(msg) => ToolCallOutcome::ToolError(msg),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectDatasetArgs {
    path: Option<String>,
    content: Option<String>,
    format: Option<String>,
    sample_rows: Option<usize>,
}

#[derive(Debug, Serialize)]
struct InspectToolOutput {
    report_version: &'static str,
    has_pii: bool,
    #[serde(flatten)]
    stats: DatasetStats,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmitPolicyArgs {
    path: Option<String>,
    content: Option<String>,
    alias: Option<String>,
    format: Option<String>,
    sample_rows: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerateFixturesArgs {
    schema_path: Option<String>,
    schema_content: Option<String>,
    schema_type: Option<String>,
    component: Option<String>,
    table: Option<String>,
    table_rows: Option<IndexMap<String, usize>>,
    rows: Option<usize>,
    seed: Option<u64>,
    profile: Option<String>,
    format: Option<String>,
    sql_dialect: Option<String>,
    sql_batch_size: Option<usize>,
    distribution: Option<String>,
    distribution_from_path: Option<String>,
    validate: Option<bool>,
    output_path: Option<String>,
    out_dir: Option<String>,
    parquet_compression: Option<String>,
    parquet_row_group_size: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateDatasetArgs {
    schema_path: Option<String>,
    schema_content: Option<String>,
    data_path: Option<String>,
    data_content: Option<String>,
    schema_type: Option<String>,
    component: Option<String>,
    data_format: Option<String>,
    max_errors: Option<usize>,
}

#[derive(Debug, Serialize)]
struct ValidateToolOutput {
    report_version: &'static str,
    valid: bool,
    records_checked: usize,
    violation_count: usize,
    truncated: bool,
    violations: Vec<Violation>,
}

fn run_inspect_dataset(config: &ServerConfig, raw_args: Value) -> Result<String, String> {
    let args: InspectDatasetArgs =
        serde_json::from_value(raw_args).map_err(|e| format!("invalid arguments: {e}"))?;
    let sample_rows = parse_bounded_usize(
        args.sample_rows,
        DEFAULT_SAMPLE_ROWS,
        1,
        HARD_MAX_SAMPLE_ROWS,
        "sample_rows",
    )?;
    let fmt = parse_inspect_format(args.format.as_deref().unwrap_or("auto"))?;

    // `show_top_values` is strictly hardcoded to `false` in MCP mode.
    let infer_opts = InferOptions {
        sample_rows,
        show_top_values: false,
    };

    let stats = inspect_from_args(
        config,
        args.path.as_deref(),
        args.content.as_deref(),
        fmt,
        &infer_opts,
    )?;

    let out = InspectToolOutput {
        report_version: "1",
        has_pii: stats.has_pii(),
        stats,
    };
    serde_json::to_string_pretty(&out).map_err(|e| format!("failed to serialize report: {e}"))
}

fn run_emit_policy(config: &ServerConfig, raw_args: Value) -> Result<String, String> {
    let args: EmitPolicyArgs =
        serde_json::from_value(raw_args).map_err(|e| format!("invalid arguments: {e}"))?;
    let sample_rows = parse_bounded_usize(
        args.sample_rows,
        DEFAULT_SAMPLE_ROWS,
        1,
        HARD_MAX_SAMPLE_ROWS,
        "sample_rows",
    )?;
    let fmt = parse_inspect_format(args.format.as_deref().unwrap_or("auto"))?;
    let infer_opts = InferOptions {
        sample_rows,
        show_top_values: false,
    };

    let stats = inspect_from_args(
        config,
        args.path.as_deref(),
        args.content.as_deref(),
        fmt,
        &infer_opts,
    )?;

    let alias = match args.alias {
        Some(a) => {
            validate_alias(&a).map_err(|e| e.to_string())?;
            a
        }
        None => match args.path.as_deref() {
            Some(p) => {
                let stem = Path::new(p)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| {
                        format!(
                            "could not derive dataset alias from path '{p}'; pass 'alias' explicitly"
                        )
                    })?;
                validate_alias(stem).map_err(|e| e.to_string())?;
                stem.to_string()
            }
            None => "dataset".to_string(),
        },
    };

    let policy = Policy::from_dataset_stats(&[(alias, &stats)]).map_err(|e| e.to_string())?;
    policy
        .to_toml_string_with_header()
        .map_err(|e| e.to_string())
}

fn inspect_from_args(
    config: &ServerConfig,
    path: Option<&str>,
    content: Option<&str>,
    fmt: SchemaInputFormat,
    infer_opts: &InferOptions,
) -> Result<DatasetStats, String> {
    match (path, content) {
        (Some(p), None) => {
            let opened = config
                .sandbox
                .open_allowed_input(Path::new(p), fmt == SchemaInputFormat::Parquet)?;
            match opened {
                OpenedInput::Parquet { file, path } => {
                    let loaded = parsers::load_schema_from_parquet_std_file(
                        file,
                        &path.display().to_string(),
                        infer_opts,
                    )
                    .map_err(|e| e.to_string())?;
                    loaded.stats.ok_or_else(|| {
                        "inspect requires a dataset (csv, json, jsonl, or parquet)".to_string()
                    })
                }
                OpenedInput::Text { content, path } => {
                    infer_text_stats(&content, fmt, Some(path.as_path()), infer_opts)
                }
            }
        }
        (None, Some(text)) => {
            if fmt == SchemaInputFormat::Parquet {
                return Err(
                    "Parquet input requires an allowlisted 'path' (binary data cannot be passed in 'content')"
                        .to_string(),
                );
            }
            infer_text_stats(text, fmt, None, infer_opts)
        }
        (Some(_), Some(_)) => Err("specify either 'path' or 'content', not both".to_string()),
        (None, None) => Err("specify one of 'path' or 'content'".to_string()),
    }
}

fn infer_text_stats(
    content: &str,
    requested_fmt: SchemaInputFormat,
    path: Option<&Path>,
    infer_opts: &InferOptions,
) -> Result<DatasetStats, String> {
    let resolved = requested_fmt.resolve(path, content);
    let fmt_for_inspect = match resolved {
        SchemaInputFormat::JsonSchema => SchemaInputFormat::Json,
        other => other,
    };
    let (_, stats_opt) = parsers::load_schema(content, fmt_for_inspect, path, infer_opts)
        .map_err(|e| e.to_string())?;
    stats_opt
        .ok_or_else(|| "inspect requires a data input (csv, json, jsonl, or parquet)".to_string())
}

fn run_generate_fixtures(config: &ServerConfig, raw_args: Value) -> Result<String, String> {
    let args: GenerateFixturesArgs =
        serde_json::from_value(raw_args).map_err(|e| format!("invalid arguments: {e}"))?;

    if args.output_path.is_some() && args.out_dir.is_some() {
        return Err("'output_path' and 'out_dir' are mutually exclusive".to_string());
    }
    if args.table.is_some() && args.out_dir.is_some() {
        return Err("'table' and 'out_dir' are mutually exclusive".to_string());
    }

    let schema_type = parse_schema_type(args.schema_type.as_deref().unwrap_or("auto"), true)?;
    let profile = parse_profile(args.profile.as_deref().unwrap_or("realistic"))?;
    let output_format = parse_output_format(args.format.as_deref().unwrap_or("jsonl"))?;
    let sql_dialect = parse_sql_dialect(args.sql_dialect.as_deref().unwrap_or("generic"))?;
    let sql_batch_size = args.sql_batch_size.unwrap_or(1);
    if sql_batch_size == 0 {
        return Err("'sql_batch_size' must be at least 1".to_string());
    }
    let distribution = parse_distribution(args.distribution.as_deref().unwrap_or("auto"))?;
    let validate = args.validate.unwrap_or(true);
    let seed = args.seed.unwrap_or(42);
    let parquet_options = build_parquet_options(
        args.parquet_compression.as_deref().unwrap_or("snappy"),
        args.parquet_row_group_size
            .unwrap_or(DEFAULT_PARQUET_ROW_GROUP_SIZE),
    )?;

    if output_format == OutputFormat::Parquet
        && args.output_path.is_none()
        && args.out_dir.is_none()
    {
        return Err(
            "format 'parquet' is binary and requires 'output_path' or 'out_dir' inside --allow-write-dir"
                .to_string(),
        );
    }

    let loaded = match (args.schema_path.as_deref(), args.schema_content.as_deref()) {
        (Some(p), None) => {
            let opened = config
                .sandbox
                .open_allowed_input(Path::new(p), schema_type == SchemaInputFormat::Parquet)?;
            match opened {
                OpenedInput::Parquet { file, path } => {
                    if args.component.is_some() {
                        return Err(
                            "'component' is only supported for OpenAPI 3.0/3.1 schemas".to_string()
                        );
                    }
                    parsers::load_schema_from_parquet_std_file(
                        file,
                        &path.display().to_string(),
                        &InferOptions::default(),
                    )
                    .map_err(|e| e.to_string())?
                }
                OpenedInput::Text { content, path } => parsers::load_schema_with_options(
                    &content,
                    schema_type,
                    Some(path.as_path()),
                    &LoadSchemaOptions {
                        infer: InferOptions::default(),
                        component: args.component.as_deref(),
                        sql_dialect,
                    },
                )
                .map_err(|e| e.to_string())?,
            }
        }
        (None, Some(text)) => {
            if schema_type == SchemaInputFormat::Parquet {
                return Err("Parquet schema requires an allowlisted 'schema_path'".to_string());
            }
            parsers::load_schema_with_options(
                text,
                schema_type,
                None,
                &LoadSchemaOptions {
                    infer: InferOptions::default(),
                    component: args.component.as_deref(),
                    sql_dialect,
                },
            )
            .map_err(|e| e.to_string())?
        }
        (Some(_), Some(_)) => {
            return Err("specify either 'schema_path' or 'schema_content', not both".to_string());
        }
        (None, None) => {
            return Err("specify one of 'schema_path' or 'schema_content'".to_string());
        }
    };

    if args.table_rows.as_ref().is_some_and(|m| !m.is_empty())
        && loaded.resolved_format != SchemaInputFormat::Sql
    {
        return Err("'table_rows' is only supported for SQL DDL schemas".to_string());
    }

    let external_hints = match args.distribution_from_path.as_deref() {
        Some(p) => Some(load_distribution_hints(config, Path::new(p))?),
        None => None,
    };

    if loaded.resolved_format == SchemaInputFormat::Sql || loaded.graph.is_multi_model() {
        if external_hints.is_some() && loaded.graph.is_multi_model() && args.table.is_none() {
            return Err(
                "'distribution_from_path' on a multi-table SQL schema requires 'table'".to_string(),
            );
        }
        run_generate_relational(
            config,
            &args,
            &loaded.graph,
            loaded.warnings,
            external_hints.as_ref(),
            seed,
            profile,
            distribution,
            output_format,
            sql_dialect,
            sql_batch_size,
            validate,
            &parquet_options,
        )
    } else {
        if args.out_dir.is_some() {
            return Err(
                "'out_dir' is only supported for SQL / multi-table schemas (use 'output_path' for single-model schemas)"
                    .to_string(),
            );
        }
        if args.table.is_some() && output_format != OutputFormat::Sql {
            return Err(
                "'table' on a single-model schema is only valid with format 'sql'".to_string(),
            );
        }
        let effective_hints =
            external_hints.or_else(|| loaded.stats.as_ref().map(|s| s.to_generation_hints()));
        run_generate_single(
            config,
            &args,
            &loaded.graph,
            loaded.warnings,
            effective_hints.as_ref(),
            seed,
            profile,
            distribution,
            output_format,
            sql_dialect,
            sql_batch_size,
            validate,
            &parquet_options,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn run_generate_single(
    config: &ServerConfig,
    args: &GenerateFixturesArgs,
    graph: &SchemaGraph,
    mut warnings: Vec<String>,
    hints: Option<&GenerationHints>,
    seed: u64,
    profile: Profile,
    distribution: DistributionMode,
    output_format: OutputFormat,
    sql_dialect: SqlDialect,
    sql_batch_size: usize,
    validate: bool,
    parquet_options: &ParquetWriteOptions,
) -> Result<String, String> {
    let root_model = graph.root().map_err(|e| e.to_string())?;
    let mut matched_columns = 0usize;
    let mut gen_opts = GenerateOptions::default()
        .seed_source(SeedSource::Seeded(seed))
        .profile(profile)
        .distribution(distribution);

    if let Some(h) = hints {
        matched_columns = h.matched_columns_for(root_model);
        if distribution == DistributionMode::Empirical && matched_columns == 0 {
            return Err(
                "distribution 'empirical' found zero matching non-PII columns between sample hints and target schema"
                    .to_string(),
            );
        }
        if matched_columns == 0 && args.distribution_from_path.is_some() {
            warnings.push(
                "distribution_from_path matched 0 columns in target schema; falling back to uniform sampling"
                    .to_string(),
            );
        }
        gen_opts = gen_opts.hints(h.clone());
    } else if distribution == DistributionMode::Empirical {
        return Err(
            "distribution 'empirical' requires a sample dataset schema or 'distribution_from_path'"
                .to_string(),
        );
    }

    let mut generator = Generator::new(graph.clone(), gen_opts).map_err(|e| e.to_string())?;
    let count = match args.rows {
        Some(n) => n,
        None if profile == Profile::EdgeCases => generator.edge_case_suite_len(),
        None => 10,
    };
    if count > config.max_rows {
        return Err(format!(
            "requested {count} rows exceeds server --max-rows limit ({})",
            config.max_rows
        ));
    }

    let sql_opts = SqlWriterOptions {
        table_name: Some(
            args.table
                .clone()
                .unwrap_or_else(|| root_model.name.clone()),
        ),
        dialect: sql_dialect,
        batch_size: sql_batch_size,
    };

    if let Some(out_path) = args.output_path.as_deref() {
        let staged = config.sandbox.stage_allowed_write(Path::new(out_path))?;
        let (bytes_written, violations) = write_single_to_file(
            staged,
            &mut generator,
            graph,
            root_model,
            count,
            profile,
            output_format,
            &sql_opts,
            parquet_options,
            validate,
        )?;
        let out = json!({
            "status": "ok",
            "format": format_name(output_format),
            "rows_emitted": count,
            "bytes_written": bytes_written.1,
            "output_path": bytes_written.0.display().to_string(),
            "validated": validate,
            "violation_count": violations,
            "distribution_columns_matched": matched_columns,
            "warnings": warnings,
        });
        return serde_json::to_string_pretty(&out).map_err(|e| e.to_string());
    }

    let buf = Rc::new(RefCell::new(Vec::<u8>::new()));
    let max_bytes = Some(config.max_inline_bytes as u64);
    let mut writer = create_writer_with_sql(
        SharedBuf(Rc::clone(&buf)),
        output_format,
        root_model,
        profile,
        max_bytes,
        &sql_opts,
    )
    .map_err(|e| map_inline_cap_error(e.to_string(), config.max_inline_bytes))?;

    let mut total_violations = 0usize;
    for idx in 0..count {
        let rec = generator.next_record().map_err(|e| e.to_string())?;
        if validate {
            total_violations += validate_record(&rec, graph, idx).len();
        }
        writer
            .write_record(&rec)
            .map_err(|e| map_inline_cap_error(e.to_string(), config.max_inline_bytes))?;
    }
    let bytes_written = writer
        .finish()
        .map_err(|e| map_inline_cap_error(e.to_string(), config.max_inline_bytes))?;

    if validate && total_violations > 0 {
        return Err(format!(
            "generated records failed validation with {total_violations} violation(s)"
        ));
    }

    let raw_bytes = Rc::try_unwrap(buf)
        .map_err(|_| "failed to collect inline output buffer".to_string())?
        .into_inner();
    let data = String::from_utf8(raw_bytes)
        .map_err(|_| "generated inline output was not valid UTF-8".to_string())?;
    let out = json!({
        "status": "ok",
        "format": format_name(output_format),
        "rows_emitted": count,
        "bytes_written": bytes_written,
        "validated": validate,
        "violation_count": total_violations,
        "distribution_columns_matched": matched_columns,
        "warnings": warnings,
        "data": data,
    });
    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
}

#[allow(clippy::too_many_arguments)]
fn write_single_to_file(
    staged: StagedWrite,
    generator: &mut Generator,
    graph: &SchemaGraph,
    root_model: &mocksmith_core::ModelSchema,
    count: usize,
    profile: Profile,
    output_format: OutputFormat,
    sql_opts: &SqlWriterOptions,
    parquet_options: &ParquetWriteOptions,
    validate: bool,
) -> Result<((PathBuf, u64), usize), String> {
    let mut total_violations = 0usize;
    let file_clone = staged
        .temp
        .reopen()
        .map_err(|e| format!("failed to reopen staged output temp file: {e}"))?;
    let bytes_written = if output_format == OutputFormat::Parquet {
        #[cfg(feature = "parquet")]
        {
            let mut writer = mocksmith_core::create_parquet_writer(
                BufWriter::new(file_clone),
                root_model,
                profile,
                parquet_options,
                None,
            )
            .map_err(|e| e.to_string())?;
            for idx in 0..count {
                let rec = generator.next_record().map_err(|e| e.to_string())?;
                if validate {
                    total_violations += validate_record(&rec, graph, idx).len();
                }
                writer.write_record(&rec).map_err(|e| e.to_string())?;
            }
            writer.finish().map_err(|e| e.to_string())?
        }
        #[cfg(not(feature = "parquet"))]
        {
            let _ = (parquet_options, file_clone);
            return Err(mocksmith_core::parquet_disabled_error().to_string());
        }
    } else {
        let mut writer = create_writer_with_sql(
            BufWriter::new(file_clone),
            output_format,
            root_model,
            profile,
            None,
            sql_opts,
        )
        .map_err(|e| e.to_string())?;
        for idx in 0..count {
            let rec = generator.next_record().map_err(|e| e.to_string())?;
            if validate {
                total_violations += validate_record(&rec, graph, idx).len();
            }
            writer.write_record(&rec).map_err(|e| e.to_string())?;
        }
        writer.finish().map_err(|e| e.to_string())?
    };

    if validate && total_violations > 0 {
        return Err(format!(
            "generated records failed validation with {total_violations} violation(s)"
        ));
    }

    let final_path = staged.persist()?;
    Ok(((final_path, bytes_written), total_violations))
}

#[allow(clippy::too_many_arguments)]
fn run_generate_relational(
    config: &ServerConfig,
    args: &GenerateFixturesArgs,
    graph: &SchemaGraph,
    mut warnings: Vec<String>,
    external_hints: Option<&GenerationHints>,
    seed: u64,
    profile: Profile,
    distribution: DistributionMode,
    output_format: OutputFormat,
    sql_dialect: SqlDialect,
    sql_batch_size: usize,
    validate: bool,
    parquet_options: &ParquetWriteOptions,
) -> Result<String, String> {
    if let Some(n) = args.rows {
        if n > config.max_rows {
            return Err(format!(
                "requested {n} rows exceeds server --max-rows limit ({})",
                config.max_rows
            ));
        }
    }
    let table_rows = args.table_rows.clone().unwrap_or_default();

    let mut matched_columns = 0usize;
    let mut table_hints = IndexMap::new();
    if let Some(h) = external_hints {
        let target = if let Some(t) = args.table.as_deref() {
            resolve_table_name_in_schema(graph, t)
                .map_err(|e| e.to_string())?
                .to_string()
        } else {
            graph.root().map_err(|e| e.to_string())?.name.clone()
        };
        if let Some(model) = graph.models.get(&target) {
            matched_columns = h.matched_columns_for(model);
        }
        if distribution == DistributionMode::Empirical && matched_columns == 0 {
            return Err(
                "distribution 'empirical' found zero matching non-PII columns in target table"
                    .to_string(),
            );
        }
        if matched_columns == 0 {
            warnings.push(format!(
                "distribution_from_path matched 0 columns in table '{target}'; falling back to uniform sampling"
            ));
        }
        table_hints.insert(target, h.clone());
    } else if distribution == DistributionMode::Empirical {
        return Err(
            "distribution 'empirical' on SQL DDL schemas requires 'distribution_from_path'"
                .to_string(),
        );
    }

    let rel_opts = RelationalGenerateOptions {
        seed_source: SeedSource::Seeded(seed),
        profile,
        default_rows: args.rows,
        table_rows,
        max_total_rows: config.max_rows,
        target_table: args.table.clone(),
        validate,
        distribution,
        table_hints,
    };

    if let Some(out_dir_raw) = args.out_dir.as_deref() {
        let out_dir = config
            .sandbox
            .prepare_allowed_out_dir(Path::new(out_dir_raw))?;
        let ext = format_extension(output_format);
        let mut staged_files: Vec<StagedWrite> = Vec::new();
        let mut active_writer: Option<Box<dyn RecordWriter>> = None;
        let mut active_table = String::new();
        let mut total_bytes = 0u64;

        let summary = stream_relational(graph, &rel_opts, |table_name, _row_idx, record| {
            if active_table != table_name {
                if let Some(prev) = active_writer.take() {
                    let table_bytes = prev.finish()?;
                    total_bytes = total_bytes.checked_add(table_bytes).ok_or_else(|| {
                        mocksmith_core::MocksmithError::InvalidArgument(
                            "total output bytes overflowed u64".to_string(),
                        )
                    })?;
                }
                validate_safe_output_stem(table_name)?;
                let dest = out_dir.join(format!("{table_name}.{ext}"));
                let staged = config
                    .sandbox
                    .stage_allowed_write(&dest)
                    .map_err(mocksmith_core::MocksmithError::InvalidArgument)?;
                let model = &graph.models[table_name];
                let writer: Box<dyn RecordWriter> = if output_format == OutputFormat::Parquet {
                    #[cfg(feature = "parquet")]
                    {
                        let file_clone = staged.temp.reopen()?;
                        mocksmith_core::create_parquet_writer(
                            BufWriter::new(file_clone),
                            model,
                            profile,
                            parquet_options,
                            None,
                        )?
                    }
                    #[cfg(not(feature = "parquet"))]
                    {
                        let _ = parquet_options;
                        return Err(mocksmith_core::parquet_disabled_error());
                    }
                } else {
                    let file_clone = staged.temp.reopen()?;
                    let sql_opts = SqlWriterOptions {
                        table_name: Some(table_name.to_string()),
                        dialect: sql_dialect,
                        batch_size: sql_batch_size,
                    };
                    create_writer_with_sql(
                        BufWriter::new(file_clone),
                        output_format,
                        model,
                        profile,
                        None,
                        &sql_opts,
                    )?
                };
                staged_files.push(staged);
                active_writer = Some(writer);
                active_table = table_name.to_string();
            }
            active_writer
                .as_mut()
                .expect("active writer initialized")
                .write_record(record)
        })
        .map_err(|e| e.to_string())?;

        if let Some(last) = active_writer.take() {
            let last_bytes = last.finish().map_err(|e| e.to_string())?;
            total_bytes = total_bytes
                .checked_add(last_bytes)
                .ok_or_else(|| "total output bytes overflowed u64".to_string())?;
        }

        if validate && summary.violation_count > 0 {
            return Err(format!(
                "generated relational dataset failed validation with {} violation(s)",
                summary.violation_count
            ));
        }

        let mut written_paths = Vec::with_capacity(staged_files.len());
        for staged in staged_files {
            written_paths.push(staged.persist()?.display().to_string());
        }

        let out = json!({
            "status": "ok",
            "format": format_name(output_format),
            "rows_emitted": summary.total_rows_emitted,
            "rows_per_table": summary.rows_per_table,
            "bytes_written": total_bytes,
            "files": written_paths,
            "validated": validate,
            "violation_count": summary.violation_count,
            "distribution_columns_matched": matched_columns,
            "warnings": warnings,
        });
        return serde_json::to_string_pretty(&out).map_err(|e| e.to_string());
    }

    // Single-target or multi-table single-file/inline output
    if graph.is_multi_model() && args.table.is_none() {
        if !matches!(output_format, OutputFormat::Sql | OutputFormat::Json) {
            return Err(
                "multi-table SQL schemas require format 'sql', format 'json', 'out_dir', or 'table'"
                    .to_string(),
            );
        }
        if let Some(out_path) = args.output_path.as_deref() {
            let mut staged = config.sandbox.stage_allowed_write(Path::new(out_path))?;
            let (bytes_written, summary) = write_multi_stream(
                BufWriter::new(staged.temp.as_file_mut()),
                graph,
                &rel_opts,
                output_format,
                sql_dialect,
                sql_batch_size,
                profile,
                None,
            )?;
            if validate && summary.violation_count > 0 {
                return Err(format!(
                    "generated relational dataset failed validation with {} violation(s)",
                    summary.violation_count
                ));
            }
            let final_path = staged.persist()?;
            let out = json!({
                "status": "ok",
                "format": format_name(output_format),
                "rows_emitted": summary.total_rows_emitted,
                "rows_per_table": summary.rows_per_table,
                "bytes_written": bytes_written,
                "output_path": final_path.display().to_string(),
                "validated": validate,
                "violation_count": summary.violation_count,
                "warnings": warnings,
            });
            return serde_json::to_string_pretty(&out).map_err(|e| e.to_string());
        }

        let mut buf = Vec::<u8>::new();
        let (bytes_written, summary) = write_multi_stream(
            &mut buf,
            graph,
            &rel_opts,
            output_format,
            sql_dialect,
            sql_batch_size,
            profile,
            Some(config.max_inline_bytes as u64),
        )
        .map_err(|e| map_inline_cap_error(e, config.max_inline_bytes))?;
        if validate && summary.violation_count > 0 {
            return Err(format!(
                "generated relational dataset failed validation with {} violation(s)",
                summary.violation_count
            ));
        }
        let data = String::from_utf8(buf)
            .map_err(|_| "generated inline output was not valid UTF-8".to_string())?;
        let out = json!({
            "status": "ok",
            "format": format_name(output_format),
            "rows_emitted": summary.total_rows_emitted,
            "rows_per_table": summary.rows_per_table,
            "bytes_written": bytes_written,
            "validated": validate,
            "violation_count": summary.violation_count,
            "warnings": warnings,
            "data": data,
        });
        return serde_json::to_string_pretty(&out).map_err(|e| e.to_string());
    }

    // Single table selected from SQL DDL (or single-table SQL DDL)
    let target_name = if let Some(t) = args.table.as_deref() {
        resolve_table_name_in_schema(graph, t)
            .map_err(|e| e.to_string())?
            .to_string()
    } else {
        graph.root().map_err(|e| e.to_string())?.name.clone()
    };
    let model = &graph.models[&target_name];
    let sql_opts = SqlWriterOptions {
        table_name: Some(target_name.clone()),
        dialect: sql_dialect,
        batch_size: sql_batch_size,
    };

    if let Some(out_path) = args.output_path.as_deref() {
        let staged = config.sandbox.stage_allowed_write(Path::new(out_path))?;
        let file_clone = staged
            .temp
            .reopen()
            .map_err(|e| format!("failed to reopen staged output temp file: {e}"))?;
        let mut writer: Box<dyn RecordWriter> = if output_format == OutputFormat::Parquet {
            #[cfg(feature = "parquet")]
            {
                mocksmith_core::create_parquet_writer(
                    BufWriter::new(file_clone),
                    model,
                    profile,
                    parquet_options,
                    None,
                )
                .map_err(|e| e.to_string())?
            }
            #[cfg(not(feature = "parquet"))]
            {
                let _ = (parquet_options, file_clone);
                return Err(mocksmith_core::parquet_disabled_error().to_string());
            }
        } else {
            create_writer_with_sql(
                BufWriter::new(file_clone),
                output_format,
                model,
                profile,
                None,
                &sql_opts,
            )
            .map_err(|e| e.to_string())?
        };
        let summary = stream_relational(graph, &rel_opts, |_table, _idx, rec| {
            writer.write_record(rec)
        })
        .map_err(|e| e.to_string())?;
        let bytes_written = writer.finish().map_err(|e| e.to_string())?;
        if validate && summary.violation_count > 0 {
            return Err(format!(
                "generated dataset failed validation with {} violation(s)",
                summary.violation_count
            ));
        }
        let final_path = staged.persist()?;
        let out = json!({
            "status": "ok",
            "format": format_name(output_format),
            "rows_emitted": summary.total_rows_emitted,
            "bytes_written": bytes_written,
            "output_path": final_path.display().to_string(),
            "validated": validate,
            "violation_count": summary.violation_count,
            "distribution_columns_matched": matched_columns,
            "warnings": warnings,
        });
        return serde_json::to_string_pretty(&out).map_err(|e| e.to_string());
    }

    let buf = Rc::new(RefCell::new(Vec::<u8>::new()));
    let mut writer = create_writer_with_sql(
        SharedBuf(Rc::clone(&buf)),
        output_format,
        model,
        profile,
        Some(config.max_inline_bytes as u64),
        &sql_opts,
    )
    .map_err(|e| map_inline_cap_error(e.to_string(), config.max_inline_bytes))?;
    let summary = stream_relational(graph, &rel_opts, |_table, _idx, rec| {
        writer.write_record(rec)
    })
    .map_err(|e| map_inline_cap_error(e.to_string(), config.max_inline_bytes))?;
    let bytes_written = writer
        .finish()
        .map_err(|e| map_inline_cap_error(e.to_string(), config.max_inline_bytes))?;
    if validate && summary.violation_count > 0 {
        return Err(format!(
            "generated dataset failed validation with {} violation(s)",
            summary.violation_count
        ));
    }
    let raw_bytes = Rc::try_unwrap(buf)
        .map_err(|_| "failed to collect inline output buffer".to_string())?
        .into_inner();
    let data = String::from_utf8(raw_bytes)
        .map_err(|_| "generated inline output was not valid UTF-8".to_string())?;
    let out = json!({
        "status": "ok",
        "format": format_name(output_format),
        "rows_emitted": summary.total_rows_emitted,
        "bytes_written": bytes_written,
        "validated": validate,
        "violation_count": summary.violation_count,
        "distribution_columns_matched": matched_columns,
        "warnings": warnings,
        "data": data,
    });
    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
}

#[allow(clippy::too_many_arguments)]
fn write_multi_stream<W: Write>(
    writer_out: W,
    graph: &SchemaGraph,
    rel_opts: &RelationalGenerateOptions,
    output_format: OutputFormat,
    sql_dialect: SqlDialect,
    sql_batch_size: usize,
    profile: Profile,
    max_bytes: Option<u64>,
) -> Result<(u64, mocksmith_core::RelationalRunSummary), String> {
    match output_format {
        OutputFormat::Sql => {
            let mut sql_writer =
                MultiTableSqlWriter::new(writer_out, sql_dialect, sql_batch_size, max_bytes)
                    .map_err(|e| e.to_string())?;
            let mut current = String::new();
            let summary = stream_relational(graph, rel_opts, |table_name, _idx, rec| {
                if current != table_name {
                    let model = &graph.models[table_name];
                    sql_writer.begin_table(table_name, model, profile)?;
                    current = table_name.to_string();
                }
                sql_writer.write_record(rec)
            })
            .map_err(|e| e.to_string())?;
            let bytes = sql_writer.finish().map_err(|e| e.to_string())?;
            Ok((bytes, summary))
        }
        OutputFormat::Json => {
            let mut json_writer =
                MultiTableJsonWriter::new(writer_out, max_bytes).map_err(|e| e.to_string())?;
            let mut current = String::new();
            let summary = stream_relational(graph, rel_opts, |table_name, _idx, rec| {
                if current != table_name {
                    json_writer.begin_table(table_name)?;
                    current = table_name.to_string();
                }
                json_writer.write_record(rec)
            })
            .map_err(|e| e.to_string())?;
            let bytes = json_writer.finish().map_err(|e| e.to_string())?;
            Ok((bytes, summary))
        }
        _ => Err("unsupported multi-table single-stream format".to_string()),
    }
}

fn load_distribution_hints(config: &ServerConfig, path: &Path) -> Result<GenerationHints, String> {
    let opened = config.sandbox.open_allowed_input(path, false)?;
    match opened {
        OpenedInput::Parquet { file, path } => {
            let loaded = parsers::load_schema_from_parquet_std_file(
                file,
                &path.display().to_string(),
                &InferOptions::default(),
            )
            .map_err(|e| e.to_string())?;
            loaded
                .stats
                .map(|s| s.to_generation_hints())
                .ok_or_else(|| "failed to infer distribution hints from Parquet sample".to_string())
        }
        OpenedInput::Text { content, path } => {
            let fmt = sniff_data_format(&content, Some(path.as_path()));
            let infer_opts = InferOptions::default();
            let (_graph, stats) = match fmt {
                OutputFormat::Csv => parsers::infer::infer_from_csv(
                    &content,
                    &path.display().to_string(),
                    &infer_opts,
                ),
                OutputFormat::Json => parsers::infer::infer_from_json(
                    &content,
                    &path.display().to_string(),
                    &infer_opts,
                ),
                OutputFormat::Jsonl => parsers::infer::infer_from_jsonl(
                    &content,
                    &path.display().to_string(),
                    &infer_opts,
                ),
                OutputFormat::Sql | OutputFormat::Parquet => {
                    return Err(
                        "distribution_from_path requires CSV, JSON, JSONL, or Parquet".to_string(),
                    );
                }
            }
            .map_err(|e| e.to_string())?;
            Ok(stats.to_generation_hints())
        }
    }
}

fn run_validate_dataset(config: &ServerConfig, raw_args: Value) -> Result<String, String> {
    let args: ValidateDatasetArgs =
        serde_json::from_value(raw_args).map_err(|e| format!("invalid arguments: {e}"))?;
    let max_errors = parse_bounded_usize(
        args.max_errors,
        DEFAULT_MAX_ERRORS,
        1,
        HARD_MAX_ERRORS,
        "max_errors",
    )?;
    let schema_type = parse_schema_type(args.schema_type.as_deref().unwrap_or("auto"), false)?;
    let data_format = args.data_format.as_deref().unwrap_or("auto");

    let (schema_text, schema_path_buf) =
        match (args.schema_path.as_deref(), args.schema_content.as_deref()) {
            (Some(p), None) => {
                let (text, canon) = config.sandbox.read_allowed_text(Path::new(p))?;
                (text, Some(canon))
            }
            (None, Some(text)) => (text.to_string(), None),
            (Some(_), Some(_)) => {
                return Err(
                    "specify either 'schema_path' or 'schema_content', not both".to_string()
                );
            }
            (None, None) => {
                return Err("specify one of 'schema_path' or 'schema_content'".to_string());
            }
        };

    let resolved_schema_fmt = schema_type.resolve(schema_path_buf.as_deref(), &schema_text);
    let schema = match resolved_schema_fmt {
        SchemaInputFormat::JsonSchema | SchemaInputFormat::OpenApi => {
            parsers::load_schema_with_options(
                &schema_text,
                resolved_schema_fmt,
                schema_path_buf.as_deref(),
                &LoadSchemaOptions {
                    infer: InferOptions::default(),
                    component: args.component.as_deref(),
                    sql_dialect: SqlDialect::Generic,
                },
            )
            .map_err(|e| e.to_string())?
            .graph
        }
        _ => {
            if args.component.is_some() {
                return Err("'component' is only supported for OpenAPI 3.0/3.1 schemas".to_string());
            }
            SchemaGraph::from_json_schema_str(&schema_text).map_err(|e| e.to_string())?
        }
    };
    let root_model = schema.root().map_err(|e| e.to_string())?;

    let explicit_parquet = data_format.eq_ignore_ascii_case("parquet");
    let mut violations = Vec::new();
    let mut total_violations = 0usize;
    let records_checked: usize;

    match (args.data_path.as_deref(), args.data_content.as_deref()) {
        (Some(p), None) => {
            let opened = config
                .sandbox
                .open_allowed_input(Path::new(p), explicit_parquet)?;
            match opened {
                OpenedInput::Parquet { file, .. } => {
                    #[cfg(feature = "parquet")]
                    {
                        use mocksmith_core::{ParquetRecordReader, RecordReader};
                        let mut reader = ParquetRecordReader::from_std_file(
                            file,
                            mocksmith_core::anonymize::DEFAULT_BATCH_SIZE,
                        )
                        .map_err(|e| e.to_string())?;
                        let mut idx = 0usize;
                        while let Some(rec) = reader.next_record().map_err(|e| e.to_string())? {
                            for v in validate_record(&rec, &schema, idx) {
                                total_violations += 1;
                                if violations.len() < max_errors {
                                    violations.push(v);
                                }
                            }
                            idx += 1;
                        }
                        records_checked = idx;
                    }
                    #[cfg(not(feature = "parquet"))]
                    {
                        let _ = file;
                        return Err(mocksmith_core::parquet_disabled_error().to_string());
                    }
                }
                OpenedInput::Text { content, path } => {
                    let fmt =
                        parse_validation_data_format(data_format, &content, Some(path.as_path()))?;
                    let records = parse_records_for_validation(&content, fmt, root_model)
                        .map_err(|e| e.to_string())?;
                    records_checked = records.len();
                    for (idx, rec) in records.iter().enumerate() {
                        for v in validate_record(rec, &schema, idx) {
                            total_violations += 1;
                            if violations.len() < max_errors {
                                violations.push(v);
                            }
                        }
                    }
                }
            }
        }
        (None, Some(text)) => {
            if explicit_parquet {
                return Err(
                    "Parquet data validation requires an allowlisted 'data_path'".to_string(),
                );
            }
            let fmt = parse_validation_data_format(data_format, text, None)?;
            let records =
                parse_records_for_validation(text, fmt, root_model).map_err(|e| e.to_string())?;
            records_checked = records.len();
            for (idx, rec) in records.iter().enumerate() {
                for v in validate_record(rec, &schema, idx) {
                    total_violations += 1;
                    if violations.len() < max_errors {
                        violations.push(v);
                    }
                }
            }
        }
        (Some(_), Some(_)) => {
            return Err("specify either 'data_path' or 'data_content', not both".to_string());
        }
        (None, None) => {
            return Err("specify one of 'data_path' or 'data_content'".to_string());
        }
    }

    let out = ValidateToolOutput {
        report_version: "1",
        valid: total_violations == 0,
        records_checked,
        violation_count: total_violations,
        truncated: total_violations > violations.len(),
        violations,
    };
    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
}

fn parse_bounded_usize(
    val: Option<usize>,
    default: usize,
    min: usize,
    max: usize,
    name: &str,
) -> Result<usize, String> {
    let n = val.unwrap_or(default);
    if n < min || n > max {
        return Err(format!(
            "'{name}' must be between {min} and {max} (got {n})"
        ));
    }
    Ok(n)
}

fn parse_inspect_format(s: &str) -> Result<SchemaInputFormat, String> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(SchemaInputFormat::Auto),
        "csv" => Ok(SchemaInputFormat::Csv),
        "json" => Ok(SchemaInputFormat::Json),
        "jsonl" | "ndjson" => Ok(SchemaInputFormat::Jsonl),
        "parquet" => Ok(SchemaInputFormat::Parquet),
        _ => Err(format!(
            "unsupported format '{s}'; expected auto, csv, json, jsonl, or parquet"
        )),
    }
}

fn parse_schema_type(s: &str, allow_data: bool) -> Result<SchemaInputFormat, String> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(SchemaInputFormat::Auto),
        "json-schema" | "json_schema" => Ok(SchemaInputFormat::JsonSchema),
        "openapi" => Ok(SchemaInputFormat::OpenApi),
        "sql" if allow_data => Ok(SchemaInputFormat::Sql),
        "csv" if allow_data => Ok(SchemaInputFormat::Csv),
        "json" if allow_data => Ok(SchemaInputFormat::Json),
        "jsonl" if allow_data => Ok(SchemaInputFormat::Jsonl),
        "parquet" if allow_data => Ok(SchemaInputFormat::Parquet),
        _ => Err(format!("unsupported schema_type '{s}'")),
    }
}

fn parse_profile(s: &str) -> Result<Profile, String> {
    match s.to_ascii_lowercase().as_str() {
        "realistic" => Ok(Profile::Realistic),
        "edge-cases" | "edge_cases" => Ok(Profile::EdgeCases),
        "minimal" => Ok(Profile::Minimal),
        _ => Err(format!(
            "unsupported profile '{s}'; expected realistic, edge-cases, or minimal"
        )),
    }
}

fn parse_output_format(s: &str) -> Result<OutputFormat, String> {
    match s.to_ascii_lowercase().as_str() {
        "json" => Ok(OutputFormat::Json),
        "jsonl" | "ndjson" => Ok(OutputFormat::Jsonl),
        "csv" => Ok(OutputFormat::Csv),
        "sql" => Ok(OutputFormat::Sql),
        "parquet" => Ok(OutputFormat::Parquet),
        _ => Err(format!(
            "unsupported format '{s}'; expected json, jsonl, csv, sql, or parquet"
        )),
    }
}

fn parse_sql_dialect(s: &str) -> Result<SqlDialect, String> {
    match s.to_ascii_lowercase().as_str() {
        "generic" => Ok(SqlDialect::Generic),
        "postgres" | "postgresql" => Ok(SqlDialect::Postgres),
        "mysql" => Ok(SqlDialect::Mysql),
        "sqlite" => Ok(SqlDialect::Sqlite),
        _ => Err(format!(
            "unsupported sql_dialect '{s}'; expected generic, postgres, mysql, or sqlite"
        )),
    }
}

fn parse_distribution(s: &str) -> Result<DistributionMode, String> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(DistributionMode::Auto),
        "empirical" => Ok(DistributionMode::Empirical),
        "uniform" => Ok(DistributionMode::Uniform),
        _ => Err(format!(
            "unsupported distribution '{s}'; expected auto, empirical, or uniform"
        )),
    }
}

fn parse_validation_data_format(
    s: &str,
    content: &str,
    path: Option<&Path>,
) -> Result<OutputFormat, String> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(sniff_data_format(content, path)),
        "json" => Ok(OutputFormat::Json),
        "jsonl" | "ndjson" => Ok(OutputFormat::Jsonl),
        "csv" => Ok(OutputFormat::Csv),
        "parquet" => Ok(OutputFormat::Parquet),
        _ => Err(format!(
            "unsupported data_format '{s}'; expected auto, json, jsonl, csv, or parquet"
        )),
    }
}

fn build_parquet_options(
    compression: &str,
    row_group_size: usize,
) -> Result<ParquetWriteOptions, String> {
    let comp = match compression.to_ascii_lowercase().as_str() {
        "snappy" => ParquetCompression::Snappy,
        "zstd" => ParquetCompression::Zstd,
        "gzip" => ParquetCompression::Gzip,
        "none" => ParquetCompression::None,
        _ => {
            return Err(format!(
                "unsupported parquet_compression '{compression}'; expected snappy, zstd, gzip, or none"
            ));
        }
    };
    if row_group_size == 0 || row_group_size > MAX_PARQUET_ROW_GROUP_SIZE {
        return Err(format!(
            "parquet_row_group_size must be between 1 and {MAX_PARQUET_ROW_GROUP_SIZE} (got {row_group_size})"
        ));
    }
    Ok(ParquetWriteOptions {
        compression: comp,
        row_group_size,
        ..ParquetWriteOptions::default()
    })
}

fn format_name(fmt: OutputFormat) -> &'static str {
    match fmt {
        OutputFormat::Json => "json",
        OutputFormat::Jsonl => "jsonl",
        OutputFormat::Csv => "csv",
        OutputFormat::Sql => "sql",
        OutputFormat::Parquet => "parquet",
    }
}

fn format_extension(fmt: OutputFormat) -> &'static str {
    format_name(fmt)
}

fn map_inline_cap_error(msg: String, cap: usize) -> String {
    if msg.contains("max-bytes") || msg.contains("exceeds") {
        format!(
            "inline output exceeds --max-inline-bytes limit ({cap} bytes); reduce 'rows' or pass 'output_path' inside an --allow-write-dir"
        )
    } else {
        msg
    }
}
