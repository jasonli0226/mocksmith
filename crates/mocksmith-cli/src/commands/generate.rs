use std::collections::HashSet;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use clap::{Args, ValueEnum};
use serde_json::json;
use tempfile::NamedTempFile;

use mocksmith_core::{
    DEFAULT_PARQUET_ROW_GROUP_SIZE, DistributionMode, GenerateOptions, GenerationHints, Generator,
    InferOptions, LoadSchemaOptions, MocksmithError, MultiTableJsonWriter, MultiTableSqlWriter,
    OutputFormat, ParquetWriteOptions, Profile, RecordWriter, RelationalGenerateOptions,
    SchemaGraph, SchemaInputFormat, SeedSource, SqlDialect, SqlWriterOptions, Violation,
    create_writer_with_sql, parsers, resolve_table_name_in_schema, sniff_data_format,
    stream_relational, validate_record, validate_safe_output_stem,
};

use crate::ExitStatus;
use crate::commands::{
    CliParquetCompression, CliSchemaType, CliSqlDialect, InputSource, build_parquet_write_options,
    create_sibling_temp, input_source_into_text, is_parquet_source, open_input_source,
};
use crate::report::{CommandReport, ReportFormat, ReportMetrics, ValidationSummary};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum CliProfile {
    #[default]
    Realistic,
    EdgeCases,
    Minimal,
}

impl From<CliProfile> for Profile {
    fn from(value: CliProfile) -> Self {
        match value {
            CliProfile::Realistic => Self::Realistic,
            CliProfile::EdgeCases => Self::EdgeCases,
            CliProfile::Minimal => Self::Minimal,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum CliDistributionMode {
    #[default]
    Auto,
    Empirical,
    Uniform,
}

impl From<CliDistributionMode> for DistributionMode {
    fn from(value: CliDistributionMode) -> Self {
        match value {
            CliDistributionMode::Auto => Self::Auto,
            CliDistributionMode::Empirical => Self::Empirical,
            CliDistributionMode::Uniform => Self::Uniform,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum CliOutputFormat {
    Json,
    #[default]
    Jsonl,
    Csv,
    Sql,
    Parquet,
}

impl From<CliOutputFormat> for OutputFormat {
    fn from(value: CliOutputFormat) -> Self {
        match value {
            CliOutputFormat::Json => Self::Json,
            CliOutputFormat::Jsonl => Self::Jsonl,
            CliOutputFormat::Csv => Self::Csv,
            CliOutputFormat::Sql => Self::Sql,
            CliOutputFormat::Parquet => Self::Parquet,
        }
    }
}

impl CliOutputFormat {
    fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Csv => "csv",
            Self::Sql => "sql",
            Self::Parquet => "parquet",
        }
    }
}

#[derive(Debug, Args)]
pub struct GenerateArgs {
    /// Path to schema or sample file, or '-' to read from stdin.
    #[arg(short, long)]
    pub schema: String,

    /// Explicit schema/sample input type (default: auto-detect).
    #[arg(long, value_enum, default_value_t = CliSchemaType::Auto)]
    pub schema_type: CliSchemaType,

    /// OpenAPI 3.0/3.1 component schema name under #/components/schemas/<NAME>.
    #[arg(long)]
    pub component: Option<String>,

    /// Select a single table from a multi-table SQL schema, or override SQL table name on single-model --format sql.
    #[arg(long)]
    pub table: Option<String>,

    /// Per-table row count overrides for SQL DDL schemas (repeatable: TABLE=N).
    #[arg(long = "table-rows")]
    pub table_rows: Vec<String>,

    /// Number of records to generate (defaults to 10, or full boundary suite for edge-cases).
    #[arg(short = 'n', long)]
    pub rows: Option<usize>,

    /// Safety cap on maximum total generated rows across all tables (0 disables cap).
    #[arg(long, default_value_t = 1_000_000)]
    pub max_rows: usize,

    /// Optional safety cap on maximum output bytes.
    #[arg(long)]
    pub max_bytes: Option<u64>,

    /// Deterministic PRNG seed (defaults to 42 when omitted).
    #[arg(long)]
    pub seed: Option<u64>,

    /// Generation profile: realistic, edge-cases, or minimal.
    #[arg(long, value_enum, default_value_t = CliProfile::Realistic)]
    pub profile: CliProfile,

    /// Distribution synthesis mode for realistic generation: auto, empirical, or uniform.
    #[arg(long, value_enum, default_value_t = CliDistributionMode::Auto)]
    pub distribution: CliDistributionMode,

    /// Optional sample dataset (CSV/JSON/JSONL or '-') from which to extract empirical distributions.
    #[arg(long = "distribution-from")]
    pub distribution_from: Option<String>,

    /// Output serialization format.
    #[arg(short, long, value_enum, default_value_t = CliOutputFormat::Jsonl)]
    pub format: CliOutputFormat,

    /// SQL dialect used for SQL DDL parsing and SQL INSERT quoting/escaping.
    #[arg(long, value_enum, default_value_t = CliSqlDialect::Generic)]
    pub sql_dialect: CliSqlDialect,

    /// Number of rows per SQL INSERT statement (default: 1).
    #[arg(long, default_value_t = 1)]
    pub sql_batch_size: usize,

    /// Parquet compression codec when --format parquet is used (default: snappy).
    #[arg(long, value_enum, default_value_t = CliParquetCompression::Snappy)]
    pub parquet_compression: CliParquetCompression,

    /// Maximum rows per Parquet row group (1..=1048576, default: 65536).
    #[arg(long, default_value_t = DEFAULT_PARQUET_ROW_GROUP_SIZE)]
    pub parquet_row_group_size: usize,

    /// Destination file path (defaults to stdout; mutually exclusive with --out-dir).
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Destination directory for multi-table per-table files (mutually exclusive with --output and --table).
    #[arg(long)]
    pub out_dir: Option<PathBuf>,

    /// Validate every generated record against the parsed schema IR (plus FK/PK integrity for SQL schemas).
    #[arg(long)]
    pub validate: bool,

    /// Diagnostic report format written to stderr (or --report-file).
    #[arg(long, value_enum, default_value_t = ReportFormat::None)]
    pub report: ReportFormat,

    /// Optional path to write the diagnostic report instead of stderr.
    #[arg(long)]
    pub report_file: Option<PathBuf>,
}

struct GenerationOutcome {
    rows_emitted: u64,
    bytes_written: u64,
    violation_count: usize,
    sample_violations: Vec<Violation>,
    resolved_options: serde_json::Value,
    extra_warnings: Vec<String>,
}

pub fn run(args: GenerateArgs) -> std::result::Result<ExitStatus, MocksmithError> {
    let start = Instant::now();

    if args.schema == "-" && args.distribution_from.as_deref() == Some("-") {
        return Err(MocksmithError::InvalidArgument(
            "cannot read both --schema and --distribution-from from stdin ('-')".to_string(),
        ));
    }
    if args.output.is_some() && args.out_dir.is_some() {
        return Err(MocksmithError::InvalidArgument(
            "--output and --out-dir are mutually exclusive".to_string(),
        ));
    }
    if args.table.is_some() && args.out_dir.is_some() {
        return Err(MocksmithError::InvalidArgument(
            "--table and --out-dir are mutually exclusive".to_string(),
        ));
    }
    if args.sql_batch_size == 0 {
        return Err(MocksmithError::InvalidArgument(
            "--sql-batch-size must be at least 1".to_string(),
        ));
    }
    let parquet_options =
        build_parquet_write_options(args.parquet_compression, args.parquet_row_group_size)?;

    let sql_dialect: SqlDialect = args.sql_dialect.into();
    let schema_source = open_input_source(&args.schema)?;
    let loaded = if is_parquet_source(&schema_source, args.schema_type == CliSchemaType::Parquet)? {
        if args.component.is_some() {
            return Err(MocksmithError::InvalidArgument(
                "--component is only supported for OpenAPI 3.0/3.1 schemas".to_string(),
            ));
        }
        match schema_source {
            InputSource::File(p) => {
                parsers::load_schema_from_parquet_file(&p, &InferOptions::default())?
            }
            InputSource::Stdin(bytes) => {
                parsers::load_schema_from_parquet_bytes(bytes, "stdin", &InferOptions::default())?
            }
        }
    } else {
        let (content, path_buf) = input_source_into_text(schema_source)?;
        parsers::load_schema_with_options(
            &content,
            args.schema_type.into(),
            path_buf.as_deref(),
            &LoadSchemaOptions {
                infer: InferOptions::default(),
                component: args.component.as_deref(),
                sql_dialect,
            },
        )?
    };

    if !args.table_rows.is_empty() && loaded.resolved_format != SchemaInputFormat::Sql {
        return Err(MocksmithError::InvalidArgument(
            "--table-rows is only supported for SQL DDL schemas".to_string(),
        ));
    }

    let seed_was_default = args.seed.is_none();
    let seed = args.seed.unwrap_or(42);
    let profile: Profile = args.profile.into();
    let distribution: DistributionMode = args.distribution.into();
    let output_format: OutputFormat = args.format.into();

    let external_hints = match &args.distribution_from {
        Some(path) => Some(load_distribution_hints(path)?),
        None => None,
    };

    let outcome = if loaded.resolved_format == SchemaInputFormat::Sql
        || loaded.graph.is_multi_model()
    {
        if external_hints.is_some() && loaded.graph.is_multi_model() && args.table.is_none() {
            return Err(MocksmithError::InvalidArgument(
                "--distribution-from on a multi-table SQL schema requires --table <NAME>"
                    .to_string(),
            ));
        }
        run_relational(
            &args,
            &loaded.graph,
            external_hints.as_ref(),
            seed,
            seed_was_default,
            profile,
            distribution,
            output_format,
            sql_dialect,
            &parquet_options,
        )?
    } else {
        if args.out_dir.is_some() {
            return Err(MocksmithError::InvalidArgument(
                "--out-dir is only supported for SQL / multi-table schemas (use --output for single-model schemas)".to_string(),
            ));
        }
        if args.table.is_some() && output_format != OutputFormat::Sql {
            return Err(MocksmithError::InvalidArgument(
                "--table on a single-model schema is only valid with --format sql".to_string(),
            ));
        }
        let effective_hints =
            external_hints.or_else(|| loaded.stats.as_ref().map(|s| s.to_generation_hints()));
        run_single_model(
            &args,
            &loaded.graph,
            effective_hints.as_ref(),
            seed,
            seed_was_default,
            profile,
            distribution,
            output_format,
            sql_dialect,
            &parquet_options,
        )?
    };

    let duration_ms = start.elapsed().as_millis() as u64;

    let mut warnings = loaded.warnings;
    warnings.extend(outcome.extra_warnings);
    if seed_was_default {
        warnings.push("using default --seed 42; pass --seed explicitly for clarity".to_string());
    }

    let status = if args.validate && outcome.violation_count > 0 {
        "validation_failed"
    } else {
        "ok"
    };

    if args.validate
        && outcome.violation_count > 0
        && args.report == ReportFormat::None
        && args.report_file.is_none()
    {
        eprintln!(
            "validation failed: {} violation(s) (showing first {}):",
            outcome.violation_count,
            outcome.sample_violations.len()
        );
        for v in &outcome.sample_violations {
            eprintln!(
                "  record {} [{}] ({}): {}",
                v.record_index, v.pointer, v.rule, v.message
            );
        }
    }

    let report = CommandReport {
        report_version: "1",
        command: "generate",
        status,
        resolved_options: Some(outcome.resolved_options),
        metrics: ReportMetrics {
            rows_emitted: outcome.rows_emitted,
            bytes_written: outcome.bytes_written,
            duration_ms,
        },
        validation: Some(ValidationSummary {
            enabled: args.validate,
            violations: outcome.violation_count,
            sample_violations: outcome.sample_violations,
        }),
        warnings,
    };
    report.write(args.report, args.report_file.as_deref())?;

    if args.validate && outcome.violation_count > 0 {
        Ok(ExitStatus::ValidationFailed)
    } else {
        Ok(ExitStatus::Ok)
    }
}

fn load_distribution_hints(path: &str) -> std::result::Result<GenerationHints, MocksmithError> {
    let source = open_input_source(path)?;
    if is_parquet_source(&source, false)? {
        let loaded = match source {
            InputSource::File(p) => {
                parsers::load_schema_from_parquet_file(&p, &InferOptions::default())?
            }
            InputSource::Stdin(bytes) => {
                parsers::load_schema_from_parquet_bytes(bytes, "stdin", &InferOptions::default())?
            }
        };
        let stats = loaded.stats.ok_or_else(|| {
            MocksmithError::InvalidArgument(
                "failed to infer distribution stats from Parquet sample".to_string(),
            )
        })?;
        return Ok(stats.to_generation_hints());
    }
    let (content, path_buf) = input_source_into_text(source)?;
    let path_opt = path_buf.as_deref();
    let fmt = sniff_data_format(&content, path_opt);
    let label = path_opt
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "stdin".to_string());
    let infer_opts = InferOptions::default();
    let (_graph, stats) = match fmt {
        OutputFormat::Csv => parsers::infer::infer_from_csv(&content, &label, &infer_opts)?,
        OutputFormat::Json => parsers::infer::infer_from_json(&content, &label, &infer_opts)?,
        OutputFormat::Jsonl => parsers::infer::infer_from_jsonl(&content, &label, &infer_opts)?,
        OutputFormat::Sql | OutputFormat::Parquet => {
            return Err(MocksmithError::InvalidArgument(
                "--distribution-from requires a sample dataset (csv, json, jsonl, or parquet)"
                    .to_string(),
            ));
        }
    };
    Ok(stats.to_generation_hints())
}

fn create_model_record_writer<W: Write + Send + 'static>(
    writer: W,
    format: OutputFormat,
    model: &mocksmith_core::ModelSchema,
    profile: Profile,
    max_bytes: Option<u64>,
    sql_options: &SqlWriterOptions,
    parquet_options: &ParquetWriteOptions,
) -> std::result::Result<Box<dyn RecordWriter>, MocksmithError> {
    if format == OutputFormat::Parquet {
        #[cfg(feature = "parquet")]
        {
            return mocksmith_core::create_parquet_writer(
                writer,
                model,
                profile,
                parquet_options,
                max_bytes,
            );
        }
        #[cfg(not(feature = "parquet"))]
        {
            let _ = (writer, model, profile, max_bytes, parquet_options);
            return Err(mocksmith_core::parquet_disabled_error());
        }
    }
    create_writer_with_sql(writer, format, model, profile, max_bytes, sql_options)
}

fn evaluate_distribution_hints(
    model: &mocksmith_core::ModelSchema,
    hints: Option<&GenerationHints>,
    distribution: DistributionMode,
    has_external_source: bool,
) -> std::result::Result<(usize, Vec<String>), MocksmithError> {
    let mut warnings = Vec::new();
    if distribution == DistributionMode::Uniform {
        return Ok((0, warnings));
    }
    let Some(h) = hints else {
        if distribution == DistributionMode::Empirical {
            return Err(MocksmithError::InvalidArgument(
                "--distribution empirical requires a sample --schema or --distribution-from <PATH>"
                    .to_string(),
            ));
        }
        return Ok((0, warnings));
    };

    let matched = h.matched_columns_for(model);
    if matched == 0 {
        if distribution == DistributionMode::Empirical {
            return Err(MocksmithError::InvalidArgument(
                "--distribution empirical found zero matching non-PII empirical hints for target schema columns"
                    .to_string(),
            ));
        }
        if has_external_source {
            warnings.push(
                "--distribution-from matched zero target schema columns; falling back to uniform sampling"
                    .to_string(),
            );
        }
    } else if distribution == DistributionMode::Empirical {
        let unmatched = h.unmatched_columns_for(model);
        if !unmatched.is_empty() {
            warnings.push(format!(
                "no empirical hints for column(s) [{}]; falling back to uniform sampling for those columns",
                unmatched.join(", ")
            ));
        }
    }
    Ok((matched, warnings))
}

#[allow(clippy::too_many_arguments)]
fn run_single_model(
    args: &GenerateArgs,
    schema: &SchemaGraph,
    hints_opt: Option<&GenerationHints>,
    seed: u64,
    seed_was_default: bool,
    profile: Profile,
    distribution: DistributionMode,
    output_format: OutputFormat,
    sql_dialect: SqlDialect,
    parquet_options: &ParquetWriteOptions,
) -> std::result::Result<GenerationOutcome, MocksmithError> {
    let root_model = schema.root()?;
    let (matched_cols, extra_warnings) = evaluate_distribution_hints(
        root_model,
        hints_opt,
        distribution,
        args.distribution_from.is_some(),
    )?;

    let mut options = GenerateOptions::default()
        .seed_source(SeedSource::Seeded(seed))
        .profile(profile)
        .distribution(distribution);
    if let Some(hints) = hints_opt {
        options = options.hints(hints.clone());
    }

    let mut generator = Generator::new(schema.clone(), options)?;

    let rows_to_emit = match args.rows {
        Some(n) => n,
        None if profile == Profile::EdgeCases => generator.edge_case_suite_len(),
        None => 10,
    };

    if args.max_rows > 0 && rows_to_emit > args.max_rows {
        return Err(MocksmithError::InvalidArgument(format!(
            "requested {rows_to_emit} rows exceeds --max-rows cap ({}); pass a higher --max-rows or --max-rows 0",
            args.max_rows
        )));
    }

    let model = generator.model().clone();
    let sql_options = SqlWriterOptions {
        table_name: args.table.clone(),
        dialect: sql_dialect,
        batch_size: args.sql_batch_size,
    };

    let (writer, temp_opt): (Box<dyn Write + Send>, Option<(NamedTempFile, PathBuf)>) =
        match &args.output {
            Some(path) => {
                let temp = create_sibling_temp(path)?;
                let cloned = temp.as_file().try_clone()?;
                (Box::new(BufWriter::new(cloned)), Some((temp, path.clone())))
            }
            None => (Box::new(BufWriter::new(std::io::stdout())), None),
        };

    let mut record_writer = create_model_record_writer(
        writer,
        output_format,
        &model,
        profile,
        args.max_bytes,
        &sql_options,
        parquet_options,
    )?;

    const MAX_SAMPLE_VIOLATIONS: usize = 20;
    let mut violation_count = 0usize;
    let mut sample_violations = Vec::new();
    for idx in 0..rows_to_emit {
        let record = generator.next_record()?;
        if args.validate {
            let viols = validate_record(&record, schema, idx);
            violation_count += viols.len();
            for v in viols {
                if sample_violations.len() < MAX_SAMPLE_VIOLATIONS {
                    sample_violations.push(v);
                }
            }
        }
        record_writer.write_record(&record)?;
    }

    let bytes_written = record_writer.finish()?;
    if let Some((temp, dest)) = temp_opt {
        temp.persist(&dest)
            .map_err(|e| MocksmithError::Io(e.error))?;
    }

    let mut resolved = json!({
        "seed": seed,
        "seed_was_default": seed_was_default,
        "profile": profile,
        "distribution": distribution,
        "rows_requested": rows_to_emit,
        "format": output_format,
    });
    if let Some(map) = resolved.as_object_mut() {
        if matched_cols > 0 || args.distribution_from.is_some() {
            map.insert(
                "distribution_columns_matched".to_string(),
                json!(matched_cols),
            );
        }
        if let Some(comp) = &args.component {
            map.insert("component".to_string(), json!(comp));
        }
        if output_format == OutputFormat::Sql {
            map.insert("sql_dialect".to_string(), json!(sql_dialect));
        }
    }

    Ok(GenerationOutcome {
        rows_emitted: rows_to_emit as u64,
        bytes_written,
        violation_count,
        sample_violations,
        resolved_options: resolved,
        extra_warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_relational(
    args: &GenerateArgs,
    schema: &SchemaGraph,
    external_hints: Option<&GenerationHints>,
    seed: u64,
    seed_was_default: bool,
    profile: Profile,
    distribution: DistributionMode,
    output_format: OutputFormat,
    sql_dialect: SqlDialect,
    parquet_options: &ParquetWriteOptions,
) -> std::result::Result<GenerationOutcome, MocksmithError> {
    let mut rel_opts = RelationalGenerateOptions {
        seed_source: SeedSource::Seeded(seed),
        profile,
        default_rows: args.rows,
        max_total_rows: args.max_rows,
        target_table: args.table.clone(),
        validate: args.validate,
        distribution,
        ..Default::default()
    };

    let (matched_cols, extra_warnings) =
        if external_hints.is_some() || distribution == DistributionMode::Empirical {
            let target_name = match &args.table {
                Some(t) => resolve_table_name_in_schema(schema, t)?,
                None => schema.root_model.clone(),
            };
            let model = &schema.models[&target_name];
            let (matched, warns) = evaluate_distribution_hints(
                model,
                external_hints,
                distribution,
                args.distribution_from.is_some(),
            )?;
            if let Some(h) = external_hints {
                rel_opts.set_table_hints(target_name, h.clone());
            }
            (matched, warns)
        } else {
            (0, Vec::new())
        };

    let mut seen_override_tables: HashSet<String> = HashSet::new();
    for spec in &args.table_rows {
        let Some((raw_table, raw_count)) = spec.split_once('=') else {
            return Err(MocksmithError::InvalidArgument(format!(
                "invalid --table-rows '{spec}': expected format TABLE=N"
            )));
        };
        let count = raw_count.parse::<usize>().map_err(|_| {
            MocksmithError::InvalidArgument(format!(
                "invalid --table-rows '{spec}': row count must be a non-negative integer"
            ))
        })?;
        let canonical = resolve_table_name_in_schema(schema, raw_table)?;
        if !seen_override_tables.insert(canonical.clone()) {
            return Err(MocksmithError::InvalidArgument(format!(
                "duplicate --table-rows entry for table '{canonical}'"
            )));
        }
        rel_opts.set_table_row(canonical, count);
    }

    let multi_table_emit = schema.is_multi_model() && args.table.is_none();
    if multi_table_emit
        && args.out_dir.is_none()
        && !matches!(output_format, OutputFormat::Sql | OutputFormat::Json)
    {
        return Err(MocksmithError::InvalidArgument(
            "multi-table SQL schema with --format csv, jsonl, or parquet requires --out-dir <DIR> or --table <NAME> (or use --format sql/json)".to_string(),
        ));
    }

    let sql_writer_opts = SqlWriterOptions {
        table_name: None,
        dialect: sql_dialect,
        batch_size: args.sql_batch_size,
    };

    let (summary, bytes_written) = if let Some(out_dir) = &args.out_dir {
        stream_to_out_dir(
            schema,
            &rel_opts,
            out_dir,
            args.format,
            output_format,
            profile,
            args.max_bytes,
            &sql_writer_opts,
            parquet_options,
        )?
    } else if multi_table_emit && output_format == OutputFormat::Sql {
        stream_multi_sql(
            schema,
            &rel_opts,
            args.output.as_deref(),
            profile,
            sql_dialect,
            args.sql_batch_size,
            args.max_bytes,
        )?
    } else if multi_table_emit && output_format == OutputFormat::Json {
        stream_multi_json(schema, &rel_opts, args.output.as_deref(), args.max_bytes)?
    } else {
        // Single emitted table (either single-table SQL DDL or `--table <NAME>` selected)
        let target_name = match &args.table {
            Some(t) => resolve_table_name_in_schema(schema, t)?,
            None => schema.root_model.clone(),
        };
        let model = &schema.models[&target_name];
        let single_sql_opts = SqlWriterOptions {
            table_name: Some(target_name),
            dialect: sql_dialect,
            batch_size: args.sql_batch_size,
        };
        let (writer, temp_opt): (Box<dyn Write + Send>, Option<(NamedTempFile, PathBuf)>) =
            match &args.output {
                Some(path) => {
                    let temp = create_sibling_temp(path)?;
                    let cloned = temp.as_file().try_clone()?;
                    (Box::new(BufWriter::new(cloned)), Some((temp, path.clone())))
                }
                None => (Box::new(BufWriter::new(std::io::stdout())), None),
            };
        let mut record_writer = create_model_record_writer(
            writer,
            output_format,
            model,
            profile,
            args.max_bytes,
            &single_sql_opts,
            parquet_options,
        )?;
        let summary = stream_relational(schema, &rel_opts, |_table, _idx, rec| {
            record_writer.write_record(rec)
        })?;
        let bytes = record_writer.finish()?;
        if let Some((temp, dest)) = temp_opt {
            temp.persist(&dest)
                .map_err(|e| MocksmithError::Io(e.error))?;
        }
        (summary, bytes)
    };

    let mut resolved = json!({
        "seed": seed,
        "seed_was_default": seed_was_default,
        "profile": profile,
        "distribution": distribution,
        "format": output_format,
        "tables": summary.emitted_order,
    });
    if let Some(map) = resolved.as_object_mut() {
        if matched_cols > 0 || args.distribution_from.is_some() {
            map.insert(
                "distribution_columns_matched".to_string(),
                json!(matched_cols),
            );
        }
        map.insert("sql_dialect".to_string(), json!(sql_dialect));
    }

    Ok(GenerationOutcome {
        rows_emitted: summary.total_rows_emitted as u64,
        bytes_written,
        violation_count: summary.violation_count,
        sample_violations: summary.sample_violations,
        resolved_options: resolved,
        extra_warnings,
    })
}

fn stream_multi_sql(
    schema: &SchemaGraph,
    rel_opts: &RelationalGenerateOptions,
    output: Option<&Path>,
    profile: Profile,
    dialect: SqlDialect,
    batch_size: usize,
    max_bytes: Option<u64>,
) -> std::result::Result<(mocksmith_core::RelationalRunSummary, u64), MocksmithError> {
    let (writer, temp_opt): (Box<dyn Write>, Option<(NamedTempFile, PathBuf)>) = match output {
        Some(path) => {
            let temp = create_sibling_temp(path)?;
            let cloned = temp.as_file().try_clone()?;
            (
                Box::new(BufWriter::new(cloned)),
                Some((temp, path.to_path_buf())),
            )
        }
        None => (Box::new(BufWriter::new(std::io::stdout())), None),
    };

    let mut sql_writer = MultiTableSqlWriter::new(writer, dialect, batch_size, max_bytes)?;
    let mut current_table: Option<String> = None;

    let summary = stream_relational(schema, rel_opts, |table, _idx, rec| {
        if current_table.as_deref() != Some(table) {
            sql_writer.begin_table(table, &schema.models[table], profile)?;
            current_table = Some(table.to_string());
        }
        sql_writer.write_record(rec)
    })?;

    let bytes = sql_writer.finish()?;
    if let Some((temp, dest)) = temp_opt {
        temp.persist(&dest)
            .map_err(|e| MocksmithError::Io(e.error))?;
    }
    Ok((summary, bytes))
}

fn stream_multi_json(
    schema: &SchemaGraph,
    rel_opts: &RelationalGenerateOptions,
    output: Option<&Path>,
    max_bytes: Option<u64>,
) -> std::result::Result<(mocksmith_core::RelationalRunSummary, u64), MocksmithError> {
    let (writer, temp_opt): (Box<dyn Write>, Option<(NamedTempFile, PathBuf)>) = match output {
        Some(path) => {
            let temp = create_sibling_temp(path)?;
            let cloned = temp.as_file().try_clone()?;
            (
                Box::new(BufWriter::new(cloned)),
                Some((temp, path.to_path_buf())),
            )
        }
        None => (Box::new(BufWriter::new(std::io::stdout())), None),
    };

    let mut json_writer = MultiTableJsonWriter::new(writer, max_bytes)?;
    let mut current_table: Option<String> = None;
    let mut opened_tables: HashSet<String> = HashSet::new();

    let summary = stream_relational(schema, rel_opts, |table, _idx, rec| {
        if current_table.as_deref() != Some(table) {
            json_writer.begin_table(table)?;
            current_table = Some(table.to_string());
            opened_tables.insert(table.to_string());
        }
        json_writer.write_record(rec)
    })?;

    // Include any 0-row tables as empty arrays
    for table in &summary.emitted_order {
        if !opened_tables.contains(table) {
            json_writer.begin_table(table)?;
        }
    }

    let bytes = json_writer.finish()?;
    if let Some((temp, dest)) = temp_opt {
        temp.persist(&dest)
            .map_err(|e| MocksmithError::Io(e.error))?;
    }
    Ok((summary, bytes))
}

#[allow(clippy::too_many_arguments)]
fn stream_to_out_dir(
    schema: &SchemaGraph,
    rel_opts: &RelationalGenerateOptions,
    out_dir: &Path,
    cli_format: CliOutputFormat,
    output_format: OutputFormat,
    profile: Profile,
    max_bytes: Option<u64>,
    sql_opts: &SqlWriterOptions,
    parquet_options: &ParquetWriteOptions,
) -> std::result::Result<(mocksmith_core::RelationalRunSummary, u64), MocksmithError> {
    let order = schema.topological_order()?;
    for table in &order {
        validate_safe_output_stem(table)?;
    }

    std::fs::create_dir_all(out_dir)?;

    let ext = cli_format.extension();
    let mut staged_temps: Vec<(NamedTempFile, PathBuf)> = Vec::with_capacity(order.len());
    let mut active_table: Option<String> = None;
    let mut active_writer: Option<Box<dyn RecordWriter>> = None;
    let mut total_bytes: u64 = 0;
    let mut written_tables: HashSet<String> = HashSet::new();

    let open_table_writer = |table: &str,
                             remaining_bytes: Option<u64>,
                             staged: &mut Vec<(NamedTempFile, PathBuf)>|
     -> std::result::Result<Box<dyn RecordWriter>, MocksmithError> {
        let dest = out_dir.join(format!("{table}.{ext}"));
        let temp = create_sibling_temp(&dest)?;
        let cloned = temp.as_file().try_clone()?;
        staged.push((temp, dest));
        let mut t_sql_opts = sql_opts.clone();
        t_sql_opts.table_name = Some(table.to_string());
        create_model_record_writer(
            BufWriter::new(cloned),
            output_format,
            &schema.models[table],
            profile,
            remaining_bytes,
            &t_sql_opts,
            parquet_options,
        )
    };

    let summary = stream_relational(schema, rel_opts, |table, _idx, rec| {
        if active_table.as_deref() != Some(table) {
            if let Some(prev) = active_writer.take() {
                total_bytes = total_bytes.saturating_add(prev.finish()?);
            }
            let remaining = max_bytes.map(|limit| limit.saturating_sub(total_bytes));
            let w = open_table_writer(table, remaining, &mut staged_temps)?;
            active_writer = Some(w);
            active_table = Some(table.to_string());
            written_tables.insert(table.to_string());
        }
        active_writer
            .as_mut()
            .expect("active writer initialized")
            .write_record(rec)
    })?;

    if let Some(prev) = active_writer.take() {
        total_bytes = total_bytes.saturating_add(prev.finish()?);
    }

    // Create valid empty files for any 0-row tables so every table in schema has a file
    for table in &summary.emitted_order {
        if !written_tables.contains(table) {
            let remaining = max_bytes.map(|limit| limit.saturating_sub(total_bytes));
            let w = open_table_writer(table, remaining, &mut staged_temps)?;
            total_bytes = total_bytes.saturating_add(w.finish()?);
        }
    }

    // Persist all staged temp files atomically only after every table succeeded
    for (temp, dest) in staged_temps {
        temp.persist(&dest)
            .map_err(|e| MocksmithError::Io(e.error))?;
    }

    Ok((summary, total_bytes))
}
