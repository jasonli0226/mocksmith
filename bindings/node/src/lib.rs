mod convert;
mod error;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use indexmap::IndexMap;
use napi::bindgen_prelude::{BigInt, Either, Uint8Array};
use napi::{Env, JsString, JsUnknown, Result, ValueType};
use napi_derive::napi;
use serde_json::Value;

use mocksmith_core::{
    AnonymizeOptions, Anonymizer as CoreAnonymizer, ColumnPlan as CoreColumnPlan,
    ColumnStats as CoreColumnStats, DatasetAnonymizeStats, DatasetStats, DistributionMode,
    GenerateOptions as CoreGenerateOptions, Generator, InferOptions, LoadSchemaOptions,
    MultiTableSqlWriter, NumericQuantiles as CoreNumericQuantiles, OutputFormat, Policy, Profile,
    RelationalGenerateOptions as CoreRelationalGenerateOptions, RelationalRunSummary, Salt,
    SchemaGraph, SchemaInputFormat, SeedSource, SqlDialect, Violation as CoreViolation,
    generate_relational as core_generate_relational, parse_records_for_validation, parsers,
    sniff_data_format, stream_relational, validate_alias, validate_record,
};

use crate::convert::{
    extract_salt_bytes, extract_seed, extract_usize, js_records_to_json, json_records_to_js_array,
};
use crate::error::{invalid_arg, map_core_err, policy_err, validation_failed_err};

const AUTO_MODE_PRIVACY_WARNING: &str = "auto mode uses best-effort PII heuristics and is NOT a privacy guarantee; review an emitted policy.toml before using on sensitive datasets";

#[napi]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[napi(object)]
pub struct Violation {
    pub record_index: i64,
    pub pointer: String,
    pub rule: String,
    pub message: String,
}

impl From<&CoreViolation> for Violation {
    fn from(v: &CoreViolation) -> Self {
        Self {
            record_index: i64::try_from(v.record_index).unwrap_or(i64::MAX),
            pointer: v.pointer.clone(),
            rule: v.rule.clone(),
            message: v.message.clone(),
        }
    }
}

#[napi(object)]
pub struct ValueCount {
    pub value: String,
    pub count: i64,
}

#[napi(object)]
pub struct NumericQuantiles {
    pub p05: f64,
    pub p25: f64,
    pub p50: f64,
    pub p75: f64,
    pub p95: f64,
}

impl From<&CoreNumericQuantiles> for NumericQuantiles {
    fn from(q: &CoreNumericQuantiles) -> Self {
        Self {
            p05: q.p05,
            p25: q.p25,
            p50: q.p50,
            p75: q.p75,
            p95: q.p95,
        }
    }
}

#[napi(object)]
pub struct ColumnStats {
    pub name: String,
    pub inferred_type: String,
    pub nullable: bool,
    pub null_count: i64,
    pub null_ratio: f64,
    pub distinct_count: i64,
    pub distinct_ratio: f64,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub min_len: Option<i64>,
    pub max_len: Option<i64>,
    pub quantiles: Option<NumericQuantiles>,
    pub detected_pii: Option<String>,
    pub pii_class: String,
    pub confidence: f64,
    pub recommended_action: String,
    pub top_values: Option<Vec<ValueCount>>,
}

impl From<&CoreColumnStats> for ColumnStats {
    fn from(c: &CoreColumnStats) -> Self {
        let pii_class = serde_json::to_value(c.pii_class)
            .ok()
            .and_then(|v| v.as_str().map(ToString::to_string))
            .unwrap_or_else(|| "none".to_string());
        let recommended_action = serde_json::to_value(c.recommended_action)
            .ok()
            .and_then(|v| v.as_str().map(ToString::to_string))
            .unwrap_or_else(|| "keep".to_string());
        Self {
            name: c.name.clone(),
            inferred_type: c.inferred_type.clone(),
            nullable: c.nullable,
            null_count: i64::try_from(c.null_count).unwrap_or(i64::MAX),
            null_ratio: c.null_ratio,
            distinct_count: i64::try_from(c.distinct_count).unwrap_or(i64::MAX),
            distinct_ratio: c.distinct_ratio,
            min: c.min,
            max: c.max,
            min_len: c.min_len.map(|n| i64::try_from(n).unwrap_or(i64::MAX)),
            max_len: c.max_len.map(|n| i64::try_from(n).unwrap_or(i64::MAX)),
            quantiles: c.quantiles.as_ref().map(NumericQuantiles::from),
            detected_pii: c.detected_pii.map(|s| s.as_str().to_string()),
            pii_class,
            confidence: c.confidence,
            recommended_action,
            top_values: c.top_values.as_ref().map(|tv| {
                tv.iter()
                    .map(|vc| ValueCount {
                        value: vc.value.clone(),
                        count: i64::try_from(vc.count).unwrap_or(i64::MAX),
                    })
                    .collect()
            }),
        }
    }
}

#[napi(object)]
pub struct InspectResult {
    pub path: String,
    pub format: String,
    pub rows_scanned: i64,
    pub has_pii: bool,
    pub columns: Vec<ColumnStats>,
}

impl From<&DatasetStats> for InspectResult {
    fn from(s: &DatasetStats) -> Self {
        Self {
            path: s.path.clone(),
            format: s.format.clone(),
            rows_scanned: i64::try_from(s.rows_scanned).unwrap_or(i64::MAX),
            has_pii: s.has_pii(),
            columns: s.columns.iter().map(ColumnStats::from).collect(),
        }
    }
}

#[napi(object)]
pub struct ValidationResult {
    pub valid: bool,
    pub records_checked: i64,
    pub violation_count: i64,
    pub truncated: bool,
    pub violations: Vec<Violation>,
}

#[napi(object)]
pub struct RelationalSummary {
    pub processed_order: Vec<String>,
    pub emitted_order: Vec<String>,
    pub rows_per_table: HashMap<String, i64>,
    pub total_rows_emitted: i64,
    pub violation_count: i64,
    pub sample_violations: Vec<Violation>,
}

impl From<&RelationalRunSummary> for RelationalSummary {
    fn from(s: &RelationalRunSummary) -> Self {
        let mut rows_per_table = HashMap::with_capacity(s.rows_per_table.len());
        for (k, v) in &s.rows_per_table {
            rows_per_table.insert(k.clone(), i64::try_from(*v).unwrap_or(i64::MAX));
        }
        Self {
            processed_order: s.processed_order.clone(),
            emitted_order: s.emitted_order.clone(),
            rows_per_table,
            total_rows_emitted: i64::try_from(s.total_rows_emitted).unwrap_or(i64::MAX),
            violation_count: i64::try_from(s.violation_count).unwrap_or(i64::MAX),
            sample_violations: s.sample_violations.iter().map(Violation::from).collect(),
        }
    }
}

#[napi(object)]
pub struct SqlGenerateResult {
    pub sql: String,
    pub warnings: Vec<String>,
    pub summary: RelationalSummary,
}

#[napi(object)]
pub struct AnonymizeStats {
    pub rows_processed: i64,
    pub bytes_written: i64,
    pub collisions_repaired: i64,
}

impl From<&DatasetAnonymizeStats> for AnonymizeStats {
    fn from(s: &DatasetAnonymizeStats) -> Self {
        Self {
            rows_processed: i64::try_from(s.rows_processed).unwrap_or(i64::MAX),
            bytes_written: i64::try_from(s.bytes_written).unwrap_or(i64::MAX),
            collisions_repaired: i64::try_from(s.collisions_repaired).unwrap_or(i64::MAX),
        }
    }
}

#[napi(object)]
pub struct ColumnPlan {
    pub column: String,
    pub strategy: String,
    pub namespace: Option<String>,
    pub semantic: Option<String>,
    pub unique: bool,
    pub bijective: bool,
}

impl From<&CoreColumnPlan> for ColumnPlan {
    fn from(p: &CoreColumnPlan) -> Self {
        Self {
            column: p.column.clone(),
            strategy: p.strategy.clone(),
            namespace: p.namespace.clone(),
            semantic: p.semantic.clone(),
            unique: p.unique,
            bijective: p.bijective,
        }
    }
}

#[napi(object)]
pub struct AnonymizerTextResult {
    pub output: String,
    pub stats: AnonymizeStats,
}

#[napi(object)]
pub struct AnonymizeTextResult {
    pub output: String,
    pub stats: AnonymizeStats,
    pub warnings: Vec<String>,
}

#[napi(object)]
pub struct GenerateOptions {
    pub schema_type: Option<String>,
    pub component: Option<String>,
    pub rows: Option<f64>,
    pub max_rows: Option<f64>,
    pub seed: Option<Either<f64, BigInt>>,
    pub profile: Option<String>,
    pub distribution: Option<String>,
    pub validate: Option<bool>,
}

#[napi(object)]
pub struct RelationalGenerateOptions {
    pub dialect: Option<String>,
    pub default_rows: Option<f64>,
    pub table_rows: Option<HashMap<String, f64>>,
    pub max_total_rows: Option<f64>,
    pub seed: Option<Either<f64, BigInt>>,
    pub profile: Option<String>,
    pub target_table: Option<String>,
    pub validate: Option<bool>,
}

#[napi(object)]
pub struct SqlGenerateOptions {
    pub dialect: Option<String>,
    pub batch_size: Option<f64>,
    pub default_rows: Option<f64>,
    pub table_rows: Option<HashMap<String, f64>>,
    pub max_total_rows: Option<f64>,
    pub seed: Option<Either<f64, BigInt>>,
    pub profile: Option<String>,
    pub target_table: Option<String>,
    pub validate: Option<bool>,
}

#[napi(object)]
pub struct InspectOptions {
    pub format: Option<String>,
    pub path_label: Option<String>,
    pub sample_rows: Option<f64>,
    pub show_top_values: Option<bool>,
}

#[napi(object)]
pub struct InspectFileOptions {
    pub format: Option<String>,
    pub sample_rows: Option<f64>,
    pub show_top_values: Option<bool>,
}

#[napi(object)]
pub struct EmitPolicyOptions {
    pub alias: Option<String>,
    pub format: Option<String>,
    pub sample_rows: Option<f64>,
}

#[napi(object)]
pub struct ValidateOptions {
    pub schema_type: Option<String>,
    pub component: Option<String>,
    pub data_format: Option<String>,
    pub max_errors: Option<f64>,
}

#[napi(object)]
pub struct AnonymizerOptions {
    pub salt: Option<Either<Uint8Array, String>>,
    pub allow_weak_salt: Option<bool>,
    pub verify_unique: Option<bool>,
    pub jobs: Option<f64>,
}

#[napi(object)]
pub struct AnonymizeTextOptions {
    pub input_format: Option<String>,
    pub output_format: Option<String>,
}

#[napi(object)]
pub struct OneShotAnonymizeRecordsOptions {
    pub alias: Option<String>,
    pub policy_toml: Option<String>,
    pub auto: Option<bool>,
    pub salt: Option<Either<Uint8Array, String>>,
    pub allow_weak_salt: Option<bool>,
    pub verify_unique: Option<bool>,
    pub jobs: Option<f64>,
}

#[napi(object)]
pub struct OneShotAnonymizeTextOptions {
    pub alias: Option<String>,
    pub input_format: Option<String>,
    pub output_format: Option<String>,
    pub policy_toml: Option<String>,
    pub auto: Option<bool>,
    pub salt: Option<Either<Uint8Array, String>>,
    pub allow_weak_salt: Option<bool>,
    pub verify_unique: Option<bool>,
    pub jobs: Option<f64>,
}

fn parse_schema_type(s: &str, allow_data: bool) -> Result<SchemaInputFormat> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(SchemaInputFormat::Auto),
        "json-schema" | "json_schema" => Ok(SchemaInputFormat::JsonSchema),
        "openapi" => Ok(SchemaInputFormat::OpenApi),
        "sql" if allow_data => Ok(SchemaInputFormat::Sql),
        "csv" if allow_data => Ok(SchemaInputFormat::Csv),
        "json" if allow_data => Ok(SchemaInputFormat::Json),
        "jsonl" if allow_data => Ok(SchemaInputFormat::Jsonl),
        _ => Err(invalid_arg(format!("unsupported schemaType '{s}'"))),
    }
}

fn parse_profile(s: &str) -> Result<Profile> {
    match s.to_ascii_lowercase().as_str() {
        "realistic" => Ok(Profile::Realistic),
        "edge-cases" | "edge_cases" => Ok(Profile::EdgeCases),
        "minimal" => Ok(Profile::Minimal),
        _ => Err(invalid_arg(format!(
            "unsupported profile '{s}'; expected 'realistic', 'edge-cases', or 'minimal'"
        ))),
    }
}

fn parse_distribution(s: &str) -> Result<DistributionMode> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(DistributionMode::Auto),
        "empirical" => Ok(DistributionMode::Empirical),
        "uniform" => Ok(DistributionMode::Uniform),
        _ => Err(invalid_arg(format!(
            "unsupported distribution '{s}'; expected 'auto', 'empirical', or 'uniform'"
        ))),
    }
}

fn parse_dialect(s: &str) -> Result<SqlDialect> {
    match s.to_ascii_lowercase().as_str() {
        "generic" => Ok(SqlDialect::Generic),
        "postgres" | "postgresql" => Ok(SqlDialect::Postgres),
        "mysql" => Ok(SqlDialect::Mysql),
        "sqlite" => Ok(SqlDialect::Sqlite),
        _ => Err(invalid_arg(format!(
            "unsupported SQL dialect '{s}'; expected 'generic', 'postgres', 'mysql', or 'sqlite'"
        ))),
    }
}

fn parse_data_format(s: &str, content: &str, path: Option<&Path>) -> Result<OutputFormat> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(sniff_data_format(content, path)),
        "csv" => Ok(OutputFormat::Csv),
        "json" => Ok(OutputFormat::Json),
        "jsonl" | "ndjson" => Ok(OutputFormat::Jsonl),
        _ => Err(invalid_arg(format!(
            "unsupported data format '{s}'; expected 'auto', 'csv', 'json', or 'jsonl'"
        ))),
    }
}

fn parse_table_rows(map: Option<HashMap<String, f64>>) -> Result<IndexMap<String, usize>> {
    let mut out = IndexMap::new();
    if let Some(m) = map {
        for (k, v) in m {
            out.insert(k, extract_usize(v, "tableRows value")?);
        }
    }
    Ok(out)
}

fn parse_jobs(jobs: Option<f64>) -> Result<Option<usize>> {
    match jobs {
        Some(n) => {
            let j = extract_usize(n, "jobs")?;
            if j == 0 {
                return Err(invalid_arg("jobs must be >= 1"));
            }
            Ok(Some(j))
        }
        None => Ok(None),
    }
}

fn inspect_text_core(
    content: &str,
    format: OutputFormat,
    path_label: &str,
    options: &InferOptions,
) -> mocksmith_core::Result<DatasetStats> {
    let (_graph, stats) = match format {
        OutputFormat::Csv => parsers::infer::infer_from_csv(content, path_label, options)?,
        OutputFormat::Json => parsers::infer::infer_from_json(content, path_label, options)?,
        OutputFormat::Jsonl => parsers::infer::infer_from_jsonl(content, path_label, options)?,
        OutputFormat::Sql | OutputFormat::Parquet => {
            return Err(mocksmith_core::MocksmithError::InvalidArgument(
                "SQL and Parquet formats are not supported for in-memory text inspect".to_string(),
            ));
        }
    };
    Ok(stats)
}

fn build_core_anonymizer(
    policy: Policy,
    salt_bytes: Option<Vec<u8>>,
    allow_weak_salt: bool,
    verify_unique: bool,
    jobs: Option<usize>,
) -> mocksmith_core::Result<(CoreAnonymizer, Vec<String>)> {
    let mut warnings = Vec::new();
    let salt = match salt_bytes {
        Some(bytes) => {
            let (s, warn) = Salt::from_bytes(bytes, allow_weak_salt)?;
            if let Some(w) = warn {
                warnings.push(w);
            }
            Some(s)
        }
        None => None,
    };
    if policy.requires_salt() && salt.is_none() {
        return Err(mocksmith_core::MocksmithError::Policy(
            "policy uses 'pseudonymize' or 'fpe', which requires a secret salt (>= 32 high-entropy bytes)"
                .to_string(),
        ));
    }
    let anon = CoreAnonymizer::new(
        policy,
        salt,
        AnonymizeOptions {
            verify_unique,
            jobs,
            ..AnonymizeOptions::default()
        },
    )?;
    Ok((anon, warnings))
}

#[napi(ts_return_type = "Array<Record<string, unknown>>")]
pub fn generate(env: Env, schema: String, options: Option<GenerateOptions>) -> Result<JsUnknown> {
    let opts = options.unwrap_or(GenerateOptions {
        schema_type: None,
        component: None,
        rows: None,
        max_rows: None,
        seed: None,
        profile: None,
        distribution: None,
        validate: None,
    });
    let fmt = parse_schema_type(opts.schema_type.as_deref().unwrap_or("auto"), true)?;
    let prof = parse_profile(opts.profile.as_deref().unwrap_or("realistic"))?;
    let dist_mode = parse_distribution(opts.distribution.as_deref().unwrap_or("auto"))?;
    let rows_opt = match opts.rows {
        Some(n) => Some(extract_usize(n, "rows")?),
        None => None,
    };
    let max_rows = match opts.max_rows {
        Some(n) => extract_usize(n, "maxRows")?,
        None => 1_000_000,
    };
    let seed = extract_seed(opts.seed)?;
    let do_validate = opts.validate.unwrap_or(false);

    let load_opts = LoadSchemaOptions {
        infer: InferOptions::default(),
        component: opts.component.as_deref(),
        sql_dialect: SqlDialect::Generic,
    };
    let loaded =
        parsers::load_schema_with_options(&schema, fmt, None, &load_opts).map_err(map_core_err)?;
    if loaded.graph.is_multi_model() {
        return Err(invalid_arg(
            "multi-table SQL DDL requires generateRelational() or generateSql()",
        ));
    }

    let mut gen_opts = CoreGenerateOptions::default()
        .seed_source(SeedSource::Seeded(seed))
        .profile(prof)
        .distribution(dist_mode);
    if let Some(stats) = &loaded.stats {
        let hints = stats.to_generation_hints();
        if dist_mode == DistributionMode::Empirical
            && loaded
                .graph
                .root()
                .map(|m| hints.matched_columns_for(m))
                .unwrap_or(0)
                == 0
        {
            return Err(invalid_arg(
                "distribution 'empirical' found zero matching non-PII empirical hints",
            ));
        }
        gen_opts = gen_opts.hints(hints);
    } else if dist_mode == DistributionMode::Empirical {
        return Err(invalid_arg(
            "distribution 'empirical' requires a sample dataset input (CSV, JSON, or JSONL)",
        ));
    }

    let mut generator = Generator::new(loaded.graph.clone(), gen_opts).map_err(map_core_err)?;
    let count = match rows_opt {
        Some(n) => n,
        None if prof == Profile::EdgeCases => generator.edge_case_suite_len(),
        None => 10,
    };
    if max_rows > 0 && count > max_rows {
        return Err(invalid_arg(format!(
            "requested {count} rows exceeds maxRows limit ({max_rows})"
        )));
    }

    let records = generator.take_records(count).map_err(map_core_err)?;
    if do_validate {
        let mut sample = Vec::new();
        let mut total = 0usize;
        for (idx, rec) in records.iter().enumerate() {
            let row_viols = validate_record(rec, &loaded.graph, idx);
            total += row_viols.len();
            for v in row_viols {
                if sample.len() < 20 {
                    sample.push(v);
                }
            }
        }
        if total > 0 {
            return Err(validation_failed_err(&env, total, &sample));
        }
    }

    json_records_to_js_array(&env, &records)
}

#[napi(
    ts_return_type = "{ tableOrder: string[]; tables: Record<string, Array<Record<string, unknown>>>; warnings: string[]; summary: RelationalSummary }"
)]
pub fn generate_relational(
    env: Env,
    ddl: String,
    options: Option<RelationalGenerateOptions>,
) -> Result<JsUnknown> {
    let opts = options.unwrap_or(RelationalGenerateOptions {
        dialect: None,
        default_rows: None,
        table_rows: None,
        max_total_rows: None,
        seed: None,
        profile: None,
        target_table: None,
        validate: None,
    });
    let sql_dialect = parse_dialect(opts.dialect.as_deref().unwrap_or("generic"))?;
    let prof = parse_profile(opts.profile.as_deref().unwrap_or("realistic"))?;
    let default_rows = match opts.default_rows {
        Some(n) => Some(extract_usize(n, "defaultRows")?),
        None => None,
    };
    let table_rows = parse_table_rows(opts.table_rows)?;
    let max_total_rows = match opts.max_total_rows {
        Some(n) => extract_usize(n, "maxTotalRows")?,
        None => 1_000_000,
    };
    let seed = extract_seed(opts.seed)?;
    let do_validate = opts.validate.unwrap_or(false);

    let parsed = SchemaGraph::from_sql_ddl_str(&ddl, sql_dialect).map_err(map_core_err)?;
    let rel_opts = CoreRelationalGenerateOptions {
        seed_source: SeedSource::Seeded(seed),
        profile: prof,
        default_rows,
        table_rows,
        max_total_rows,
        target_table: opts.target_table,
        validate: do_validate,
        ..Default::default()
    };
    let dataset = core_generate_relational(&parsed.graph, &rel_opts).map_err(map_core_err)?;
    if do_validate && dataset.summary.violation_count > 0 {
        return Err(validation_failed_err(
            &env,
            dataset.summary.violation_count,
            &dataset.summary.sample_violations,
        ));
    }

    let mut out = env.create_object()?;
    out.set_named_property("tableOrder", dataset.table_order)?;
    let mut tables_obj = env.create_object()?;
    for (name, rows) in &dataset.tables {
        tables_obj.set_named_property(name, json_records_to_js_array(&env, rows)?)?;
    }
    out.set_named_property("tables", tables_obj)?;
    out.set_named_property("warnings", parsed.warnings)?;
    out.set_named_property("summary", RelationalSummary::from(&dataset.summary))?;
    Ok(out.into_unknown())
}

#[napi]
pub fn generate_sql(
    env: Env,
    ddl: String,
    options: Option<SqlGenerateOptions>,
) -> Result<SqlGenerateResult> {
    let opts = options.unwrap_or(SqlGenerateOptions {
        dialect: None,
        batch_size: None,
        default_rows: None,
        table_rows: None,
        max_total_rows: None,
        seed: None,
        profile: None,
        target_table: None,
        validate: None,
    });
    let sql_dialect = parse_dialect(opts.dialect.as_deref().unwrap_or("generic"))?;
    let prof = parse_profile(opts.profile.as_deref().unwrap_or("realistic"))?;
    let batch_size = match opts.batch_size {
        Some(n) => extract_usize(n, "batchSize")?,
        None => 1,
    };
    if batch_size == 0 {
        return Err(invalid_arg("batchSize must be >= 1"));
    }
    let default_rows = match opts.default_rows {
        Some(n) => Some(extract_usize(n, "defaultRows")?),
        None => None,
    };
    let table_rows = parse_table_rows(opts.table_rows)?;
    let max_total_rows = match opts.max_total_rows {
        Some(n) => extract_usize(n, "maxTotalRows")?,
        None => 1_000_000,
    };
    let seed = extract_seed(opts.seed)?;
    let do_validate = opts.validate.unwrap_or(false);

    let parsed = SchemaGraph::from_sql_ddl_str(&ddl, sql_dialect).map_err(map_core_err)?;
    let rel_opts = CoreRelationalGenerateOptions {
        seed_source: SeedSource::Seeded(seed),
        profile: prof,
        default_rows,
        table_rows,
        max_total_rows,
        target_table: opts.target_table,
        validate: do_validate,
        ..Default::default()
    };

    let mut buf = Vec::<u8>::new();
    let mut writer =
        MultiTableSqlWriter::new(&mut buf, sql_dialect, batch_size, None).map_err(map_core_err)?;
    let mut current_table = String::new();
    let summary = stream_relational(&parsed.graph, &rel_opts, |table_name, _row_idx, record| {
        if current_table != table_name {
            let model = &parsed.graph.models[table_name];
            writer.begin_table(table_name, model, prof)?;
            current_table = table_name.to_string();
        }
        writer.write_record(record)
    })
    .map_err(map_core_err)?;
    writer.finish().map_err(map_core_err)?;

    if do_validate && summary.violation_count > 0 {
        return Err(validation_failed_err(
            &env,
            summary.violation_count,
            &summary.sample_violations,
        ));
    }

    let sql = String::from_utf8(buf).map_err(|_| {
        napi::Error::new(
            napi::Status::GenericFailure,
            "[MOCKSMITH_IO_ERROR] generated SQL was not valid UTF-8",
        )
    })?;

    Ok(SqlGenerateResult {
        sql,
        warnings: parsed.warnings,
        summary: RelationalSummary::from(&summary),
    })
}

#[napi]
pub fn inspect(content: String, options: Option<InspectOptions>) -> Result<InspectResult> {
    let opts = options.unwrap_or(InspectOptions {
        format: None,
        path_label: None,
        sample_rows: None,
        show_top_values: None,
    });
    let sample_rows = match opts.sample_rows {
        Some(n) => extract_usize(n, "sampleRows")?,
        None => 10_000,
    };
    if sample_rows == 0 {
        return Err(invalid_arg("sampleRows must be >= 1"));
    }
    let fmt = parse_data_format(opts.format.as_deref().unwrap_or("auto"), &content, None)?;
    let label = opts.path_label.as_deref().unwrap_or("input");
    let stats = inspect_text_core(
        &content,
        fmt,
        label,
        &InferOptions {
            sample_rows,
            show_top_values: opts.show_top_values.unwrap_or(false),
        },
    )
    .map_err(map_core_err)?;
    Ok(InspectResult::from(&stats))
}

#[napi]
pub fn inspect_file(path: String, options: Option<InspectFileOptions>) -> Result<InspectResult> {
    let opts = options.unwrap_or(InspectFileOptions {
        format: None,
        sample_rows: None,
        show_top_values: None,
    });
    let sample_rows = match opts.sample_rows {
        Some(n) => extract_usize(n, "sampleRows")?,
        None => 10_000,
    };
    if sample_rows == 0 {
        return Err(invalid_arg("sampleRows must be >= 1"));
    }
    let content = std::fs::read_to_string(&path)
        .map_err(mocksmith_core::MocksmithError::Io)
        .map_err(map_core_err)?;
    let fmt = parse_data_format(
        opts.format.as_deref().unwrap_or("auto"),
        &content,
        Some(Path::new(&path)),
    )?;
    let stats = inspect_text_core(
        &content,
        fmt,
        &path,
        &InferOptions {
            sample_rows,
            show_top_values: opts.show_top_values.unwrap_or(false),
        },
    )
    .map_err(map_core_err)?;
    Ok(InspectResult::from(&stats))
}

#[napi]
pub fn emit_policy(content: String, options: Option<EmitPolicyOptions>) -> Result<String> {
    let opts = options.unwrap_or(EmitPolicyOptions {
        alias: None,
        format: None,
        sample_rows: None,
    });
    let alias = opts.alias.unwrap_or_else(|| "dataset".to_string());
    validate_alias(&alias).map_err(map_core_err)?;
    let sample_rows = match opts.sample_rows {
        Some(n) => extract_usize(n, "sampleRows")?,
        None => 10_000,
    };
    if sample_rows == 0 {
        return Err(invalid_arg("sampleRows must be >= 1"));
    }
    let fmt = parse_data_format(opts.format.as_deref().unwrap_or("auto"), &content, None)?;
    let stats = inspect_text_core(
        &content,
        fmt,
        &alias,
        &InferOptions {
            sample_rows,
            show_top_values: false,
        },
    )
    .map_err(map_core_err)?;
    let policy = Policy::from_dataset_stats(&[(alias, &stats)]).map_err(map_core_err)?;
    policy.to_toml_string_with_header().map_err(map_core_err)
}

#[napi]
pub fn validate(
    schema: String,
    #[napi(ts_arg_type = "Array<Record<string, unknown>> | string")] records: JsUnknown,
    options: Option<ValidateOptions>,
) -> Result<ValidationResult> {
    let opts = options.unwrap_or(ValidateOptions {
        schema_type: None,
        component: None,
        data_format: None,
        max_errors: None,
    });
    let schema_fmt = parse_schema_type(opts.schema_type.as_deref().unwrap_or("auto"), false)?;
    let max_errors = match opts.max_errors {
        Some(n) => extract_usize(n, "maxErrors")?,
        None => 100,
    };

    let load_opts = LoadSchemaOptions {
        infer: InferOptions::default(),
        component: opts.component.as_deref(),
        sql_dialect: SqlDialect::Generic,
    };
    let loaded = parsers::load_schema_with_options(&schema, schema_fmt, None, &load_opts)
        .map_err(map_core_err)?;
    if !matches!(
        loaded.resolved_format,
        SchemaInputFormat::JsonSchema | SchemaInputFormat::OpenApi
    ) {
        return Err(invalid_arg(
            "validate only supports JSON Schema or OpenAPI 3.0/3.1 schemas",
        ));
    }
    let root = loaded.graph.root().map_err(map_core_err)?;

    let parsed_records: Vec<Value> = if records.get_type()? == ValueType::String {
        let s: JsString = unsafe { records.cast() };
        let text = s.into_utf8()?.as_str()?.to_string();
        let dfmt = parse_data_format(opts.data_format.as_deref().unwrap_or("auto"), &text, None)?;
        parse_records_for_validation(&text, dfmt, root).map_err(map_core_err)?
    } else {
        js_records_to_json(records, false)?
    };

    let mut violations = Vec::new();
    let mut total = 0usize;
    for (idx, rec) in parsed_records.iter().enumerate() {
        let row_viols = validate_record(rec, &loaded.graph, idx);
        total += row_viols.len();
        for v in row_viols {
            if violations.len() < max_errors {
                violations.push(Violation::from(&v));
            }
        }
    }

    Ok(ValidationResult {
        valid: total == 0,
        records_checked: i64::try_from(parsed_records.len()).unwrap_or(i64::MAX),
        violation_count: i64::try_from(total).unwrap_or(i64::MAX),
        truncated: total > violations.len(),
        violations,
    })
}

#[napi]
pub struct Anonymizer {
    inner: Mutex<CoreAnonymizer>,
    warnings: Vec<String>,
}

#[napi]
impl Anonymizer {
    #[napi(constructor)]
    pub fn new(policy_toml: String, options: Option<AnonymizerOptions>) -> Result<Self> {
        let opts = options.unwrap_or(AnonymizerOptions {
            salt: None,
            allow_weak_salt: None,
            verify_unique: None,
            jobs: None,
        });
        let salt_bytes = extract_salt_bytes(opts.salt);
        let jobs = parse_jobs(opts.jobs)?;
        let policy = Policy::from_toml_str(&policy_toml).map_err(map_core_err)?;
        let (anon, warnings) = build_core_anonymizer(
            policy,
            salt_bytes,
            opts.allow_weak_salt.unwrap_or(false),
            opts.verify_unique.unwrap_or(false),
            jobs,
        )
        .map_err(map_core_err)?;
        Ok(Self {
            inner: Mutex::new(anon),
            warnings,
        })
    }

    #[napi(getter)]
    pub fn warnings(&self) -> Vec<String> {
        self.warnings.clone()
    }

    #[napi(getter)]
    pub fn total_collisions_repaired(&self) -> Result<i64> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| policy_err("anonymizer lock poisoned"))?;
        Ok(i64::try_from(guard.total_collisions_repaired()).unwrap_or(i64::MAX))
    }

    #[napi]
    pub fn plan_columns(&self, alias: String, columns: Vec<String>) -> Result<Vec<ColumnPlan>> {
        validate_alias(&alias).map_err(map_core_err)?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| policy_err("anonymizer lock poisoned"))?;
        let plans = guard.plan_columns(&alias, &columns).map_err(map_core_err)?;
        Ok(plans.iter().map(ColumnPlan::from).collect())
    }

    #[napi(ts_return_type = "{ records: Array<Record<string, unknown>>; stats: AnonymizeStats }")]
    pub fn anonymize_records(
        &self,
        env: Env,
        alias: String,
        #[napi(ts_arg_type = "Array<Record<string, unknown>>")] records: JsUnknown,
    ) -> Result<JsUnknown> {
        validate_alias(&alias).map_err(map_core_err)?;
        let json_records = js_records_to_json(records, true)?;
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| policy_err("anonymizer lock poisoned"))?;
        let (out_records, stats) = guard
            .anonymize_records(&alias, json_records)
            .map_err(map_core_err)?;

        let mut out = env.create_object()?;
        out.set_named_property("records", json_records_to_js_array(&env, &out_records)?)?;
        out.set_named_property("stats", AnonymizeStats::from(&stats))?;
        Ok(out.into_unknown())
    }

    #[napi]
    pub fn anonymize_text(
        &self,
        alias: String,
        content: String,
        options: Option<AnonymizeTextOptions>,
    ) -> Result<AnonymizerTextResult> {
        validate_alias(&alias).map_err(map_core_err)?;
        let opts = options.unwrap_or(AnonymizeTextOptions {
            input_format: None,
            output_format: None,
        });
        let in_fmt = parse_data_format(
            opts.input_format.as_deref().unwrap_or("auto"),
            &content,
            None,
        )?;
        let out_fmt = match opts.output_format.as_deref() {
            None | Some("auto") => in_fmt,
            Some(other) => parse_data_format(other, &content, None)?,
        };
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| policy_err("anonymizer lock poisoned"))?;
        let (output, stats) = guard
            .anonymize_text(&alias, &content, in_fmt, out_fmt)
            .map_err(map_core_err)?;
        Ok(AnonymizerTextResult {
            output,
            stats: AnonymizeStats::from(&stats),
        })
    }
}

#[napi(
    ts_return_type = "{ records: Array<Record<string, unknown>>; stats: AnonymizeStats; warnings: string[] }"
)]
pub fn anonymize_records(
    env: Env,
    #[napi(ts_arg_type = "Array<Record<string, unknown>>")] records: JsUnknown,
    options: Option<OneShotAnonymizeRecordsOptions>,
) -> Result<JsUnknown> {
    let options = options.unwrap_or(OneShotAnonymizeRecordsOptions {
        alias: None,
        policy_toml: None,
        auto: None,
        salt: None,
        allow_weak_salt: None,
        verify_unique: None,
        jobs: None,
    });
    let alias = options.alias.unwrap_or_else(|| "dataset".to_string());
    validate_alias(&alias).map_err(map_core_err)?;
    let auto = options.auto.unwrap_or(false);
    if options.policy_toml.is_some() == auto {
        return Err(invalid_arg(
            "specify exactly one of policyToml or auto: true",
        ));
    }
    let salt_bytes = extract_salt_bytes(options.salt);
    let jobs = parse_jobs(options.jobs)?;
    let json_records = js_records_to_json(records, true)?;

    let mut extra_warnings = Vec::new();
    let policy = if let Some(toml_str) = options.policy_toml {
        Policy::from_toml_str(&toml_str).map_err(map_core_err)?
    } else {
        extra_warnings.push(AUTO_MODE_PRIVACY_WARNING.to_string());
        let (_graph, ds) =
            parsers::infer::infer_from_records(&json_records, &alias, &InferOptions::default())
                .map_err(map_core_err)?;
        Policy::from_dataset_stats(&[(alias.clone(), &ds)]).map_err(map_core_err)?
    };

    let (mut anon, mut warnings) = build_core_anonymizer(
        policy,
        salt_bytes,
        options.allow_weak_salt.unwrap_or(false),
        options.verify_unique.unwrap_or(false),
        jobs,
    )
    .map_err(map_core_err)?;
    warnings.extend(extra_warnings);

    let (out_records, stats) = anon
        .anonymize_records(&alias, json_records)
        .map_err(map_core_err)?;

    let mut out = env.create_object()?;
    out.set_named_property("records", json_records_to_js_array(&env, &out_records)?)?;
    out.set_named_property("stats", AnonymizeStats::from(&stats))?;
    out.set_named_property("warnings", warnings)?;
    Ok(out.into_unknown())
}

#[napi]
pub fn anonymize_text(
    content: String,
    options: Option<OneShotAnonymizeTextOptions>,
) -> Result<AnonymizeTextResult> {
    let options = options.unwrap_or(OneShotAnonymizeTextOptions {
        alias: None,
        input_format: None,
        output_format: None,
        policy_toml: None,
        auto: None,
        salt: None,
        allow_weak_salt: None,
        verify_unique: None,
        jobs: None,
    });
    let alias = options.alias.unwrap_or_else(|| "dataset".to_string());
    validate_alias(&alias).map_err(map_core_err)?;
    let auto = options.auto.unwrap_or(false);
    if options.policy_toml.is_some() == auto {
        return Err(invalid_arg(
            "specify exactly one of policyToml or auto: true",
        ));
    }
    let in_fmt = parse_data_format(
        options.input_format.as_deref().unwrap_or("auto"),
        &content,
        None,
    )?;
    let out_fmt = match options.output_format.as_deref() {
        None | Some("auto") => in_fmt,
        Some(other) => parse_data_format(other, &content, None)?,
    };
    let salt_bytes = extract_salt_bytes(options.salt);
    let jobs = parse_jobs(options.jobs)?;

    let mut extra_warnings = Vec::new();
    let policy = if let Some(toml_str) = options.policy_toml {
        Policy::from_toml_str(&toml_str).map_err(map_core_err)?
    } else {
        extra_warnings.push(AUTO_MODE_PRIVACY_WARNING.to_string());
        let ds = inspect_text_core(&content, in_fmt, &alias, &InferOptions::default())
            .map_err(map_core_err)?;
        Policy::from_dataset_stats(&[(alias.clone(), &ds)]).map_err(map_core_err)?
    };

    let (mut anon, mut warnings) = build_core_anonymizer(
        policy,
        salt_bytes,
        options.allow_weak_salt.unwrap_or(false),
        options.verify_unique.unwrap_or(false),
        jobs,
    )
    .map_err(map_core_err)?;
    warnings.extend(extra_warnings);

    let (output, stats) = anon
        .anonymize_text(&alias, &content, in_fmt, out_fmt)
        .map_err(map_core_err)?;

    Ok(AnonymizeTextResult {
        output,
        stats: AnonymizeStats::from(&stats),
        warnings,
    })
}
