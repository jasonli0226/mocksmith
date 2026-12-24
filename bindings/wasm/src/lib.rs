//! WebAssembly (`wasm-bindgen`) pure-compute bindings for `mocksmith-core`.
//!
//! Exposes strictly in-memory schema generation, inspection, policy emission,
//! validation, and referentially-consistent anonymization with zero filesystem access.

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_bindgen::prelude::*;

use mocksmith_core::{
    AnonymizeOptions, Anonymizer as CoreAnonymizer, ColumnPlan, DatasetAnonymizeStats,
    DatasetStats, DistributionMode, GenerateOptions as CoreGenerateOptions, Generator,
    InferOptions, LoadSchemaOptions, MocksmithError, MultiTableSqlWriter, OutputFormat, Policy,
    Profile, RelationalGenerateOptions as CoreRelationalGenerateOptions, RelationalRunSummary,
    Salt, SchemaGraph, SchemaInputFormat, SeedSource, SqlDialect, Violation,
    generate_relational as core_generate_relational, parse_records_for_validation, parsers,
    sniff_data_format, stream_relational, validate_record,
};

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WasmGenerateOptions {
    pub schema_type: Option<String>,
    pub component: Option<String>,
    pub rows: Option<usize>,
    pub max_rows: Option<usize>,
    pub seed: Option<u64>,
    pub profile: Option<String>,
    pub distribution: Option<String>,
    pub validate: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WasmRelationalGenerateOptions {
    pub dialect: Option<String>,
    pub default_rows: Option<usize>,
    pub table_rows: Option<IndexMap<String, usize>>,
    pub max_total_rows: Option<usize>,
    pub seed: Option<u64>,
    pub profile: Option<String>,
    pub target_table: Option<String>,
    pub validate: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WasmSqlGenerateOptions {
    pub dialect: Option<String>,
    pub batch_size: Option<usize>,
    pub default_rows: Option<usize>,
    pub table_rows: Option<IndexMap<String, usize>>,
    pub max_total_rows: Option<usize>,
    pub seed: Option<u64>,
    pub profile: Option<String>,
    pub target_table: Option<String>,
    pub validate: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WasmInspectOptions {
    pub format: Option<String>,
    pub path_label: Option<String>,
    pub sample_rows: Option<usize>,
    pub show_top_values: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WasmEmitPolicyOptions {
    pub alias: Option<String>,
    pub format: Option<String>,
    pub sample_rows: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WasmValidateOptions {
    pub schema_type: Option<String>,
    pub component: Option<String>,
    pub data_format: Option<String>,
    pub max_errors: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WasmAnonymizerOptions {
    pub salt: Option<Vec<u8>>,
    pub allow_weak_salt: Option<bool>,
    pub verify_unique: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WasmAnonymizeTextOptions {
    pub input_format: Option<String>,
    pub output_format: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmRelationalSummary {
    pub processed_order: Vec<String>,
    pub emitted_order: Vec<String>,
    pub rows_per_table: IndexMap<String, usize>,
    pub total_rows_emitted: usize,
    pub violation_count: usize,
    pub sample_violations: Vec<Violation>,
}

impl From<RelationalRunSummary> for WasmRelationalSummary {
    fn from(s: RelationalRunSummary) -> Self {
        Self {
            processed_order: s.processed_order,
            emitted_order: s.emitted_order,
            rows_per_table: s.rows_per_table,
            total_rows_emitted: s.total_rows_emitted,
            violation_count: s.violation_count,
            sample_violations: s.sample_violations,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelationalGenerateResult {
    pub table_order: Vec<String>,
    pub tables: IndexMap<String, Vec<Value>>,
    pub warnings: Vec<String>,
    pub summary: WasmRelationalSummary,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SqlGenerateResult {
    pub sql: String,
    pub warnings: Vec<String>,
    pub summary: WasmRelationalSummary,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidationResult {
    pub valid: bool,
    pub records_checked: usize,
    pub violation_count: usize,
    pub truncated: bool,
    pub violations: Vec<Violation>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnonymizeRecordsResult {
    pub records: Vec<Value>,
    pub stats: DatasetAnonymizeStats,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnonymizeTextResult {
    pub output: String,
    pub stats: DatasetAnonymizeStats,
}

fn to_js_value<T: Serialize>(value: &T) -> Result<JsValue, JsError> {
    let serializer = serde_wasm_bindgen::Serializer::json_compatible();
    value
        .serialize(&serializer)
        .map_err(|e| JsError::new(&format!("serialization failed: {e}")))
}

fn parse_optional<T: for<'de> Deserialize<'de> + Default>(raw: JsValue) -> Result<T, JsError> {
    if raw.is_undefined() || raw.is_null() {
        return Ok(T::default());
    }
    serde_wasm_bindgen::from_value(raw).map_err(|e| JsError::new(&format!("invalid options: {e}")))
}

fn format_core_err(err: MocksmithError) -> String {
    err.to_string()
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
        _ => Err(format!("unsupported schemaType '{s}'")),
    }
}

fn parse_profile(s: &str) -> Result<Profile, String> {
    match s.to_ascii_lowercase().as_str() {
        "realistic" => Ok(Profile::Realistic),
        "edge-cases" | "edge_cases" => Ok(Profile::EdgeCases),
        "minimal" => Ok(Profile::Minimal),
        _ => Err(format!(
            "unsupported profile '{s}'; expected 'realistic', 'edge-cases', or 'minimal'"
        )),
    }
}

fn parse_distribution(s: &str) -> Result<DistributionMode, String> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(DistributionMode::Auto),
        "empirical" => Ok(DistributionMode::Empirical),
        "uniform" => Ok(DistributionMode::Uniform),
        _ => Err(format!(
            "unsupported distribution '{s}'; expected 'auto', 'empirical', or 'uniform'"
        )),
    }
}

fn parse_dialect(s: &str) -> Result<SqlDialect, String> {
    match s.to_ascii_lowercase().as_str() {
        "generic" => Ok(SqlDialect::Generic),
        "postgres" | "postgresql" => Ok(SqlDialect::Postgres),
        "mysql" => Ok(SqlDialect::Mysql),
        "sqlite" => Ok(SqlDialect::Sqlite),
        _ => Err(format!(
            "unsupported SQL dialect '{s}'; expected 'generic', 'postgres', 'mysql', or 'sqlite'"
        )),
    }
}

fn parse_data_format(s: &str, content: &str) -> Result<OutputFormat, String> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(sniff_data_format(content, None)),
        "csv" => Ok(OutputFormat::Csv),
        "json" => Ok(OutputFormat::Json),
        "jsonl" | "ndjson" => Ok(OutputFormat::Jsonl),
        _ => Err(format!(
            "unsupported data format '{s}'; expected 'auto', 'csv', 'json', or 'jsonl'"
        )),
    }
}

fn inspect_text_core(
    content: &str,
    format: OutputFormat,
    path_label: &str,
    options: &InferOptions,
) -> Result<DatasetStats, String> {
    let (_graph, stats) = match format {
        OutputFormat::Csv => parsers::infer::infer_from_csv(content, path_label, options),
        OutputFormat::Json => parsers::infer::infer_from_json(content, path_label, options),
        OutputFormat::Jsonl => parsers::infer::infer_from_jsonl(content, path_label, options),
        OutputFormat::Sql | OutputFormat::Parquet => {
            return Err(format!(
                "{format:?} format is not supported in WASM bindings"
            ));
        }
    }
    .map_err(format_core_err)?;
    Ok(stats)
}

fn generate_impl(schema: &str, opts: WasmGenerateOptions) -> Result<Vec<Value>, String> {
    let fmt = parse_schema_type(opts.schema_type.as_deref().unwrap_or("auto"), true)?;
    let prof = parse_profile(opts.profile.as_deref().unwrap_or("realistic"))?;
    let dist_mode = parse_distribution(opts.distribution.as_deref().unwrap_or("auto"))?;
    let max_rows = opts.max_rows.unwrap_or(1_000_000);
    let seed = opts.seed.unwrap_or(42);
    let do_validate = opts.validate.unwrap_or(false);

    let load_opts = LoadSchemaOptions {
        infer: InferOptions::default(),
        component: opts.component.as_deref(),
        sql_dialect: SqlDialect::Generic,
    };
    let loaded = parsers::load_schema_with_options(schema, fmt, None, &load_opts)
        .map_err(format_core_err)?;
    if loaded.graph.is_multi_model() {
        return Err(
            "multi-table SQL DDL requires generateRelational() or generateSql()".to_string(),
        );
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
            return Err(
                "distribution 'empirical' found zero matching non-PII empirical hints".to_string(),
            );
        }
        gen_opts = gen_opts.hints(hints);
    } else if dist_mode == DistributionMode::Empirical {
        return Err(
            "distribution 'empirical' requires a sample dataset input (CSV, JSON, or JSONL)"
                .to_string(),
        );
    }

    let mut generator = Generator::new(loaded.graph.clone(), gen_opts).map_err(format_core_err)?;
    let count = match opts.rows {
        Some(n) => n,
        None if prof == Profile::EdgeCases => generator.edge_case_suite_len(),
        None => 10,
    };
    if max_rows > 0 && count > max_rows {
        return Err(format!(
            "requested {count} rows exceeds maxRows limit ({max_rows})"
        ));
    }

    let records = generator.take_records(count).map_err(format_core_err)?;
    if do_validate {
        let mut total = 0usize;
        for (idx, rec) in records.iter().enumerate() {
            total += validate_record(rec, &loaded.graph, idx).len();
        }
        if total > 0 {
            return Err(format!(
                "generated records failed validation with {total} violation(s)"
            ));
        }
    }
    Ok(records)
}

fn generate_relational_impl(
    ddl: &str,
    opts: WasmRelationalGenerateOptions,
) -> Result<RelationalGenerateResult, String> {
    let sql_dialect = parse_dialect(opts.dialect.as_deref().unwrap_or("generic"))?;
    let prof = parse_profile(opts.profile.as_deref().unwrap_or("realistic"))?;
    let max_total_rows = opts.max_total_rows.unwrap_or(1_000_000);
    let seed = opts.seed.unwrap_or(42);
    let do_validate = opts.validate.unwrap_or(false);

    let parsed = SchemaGraph::from_sql_ddl_str(ddl, sql_dialect).map_err(format_core_err)?;
    let rel_opts = CoreRelationalGenerateOptions {
        seed_source: SeedSource::Seeded(seed),
        profile: prof,
        default_rows: opts.default_rows,
        table_rows: opts.table_rows.unwrap_or_default(),
        max_total_rows,
        target_table: opts.target_table,
        validate: do_validate,
        ..Default::default()
    };
    let dataset = core_generate_relational(&parsed.graph, &rel_opts).map_err(format_core_err)?;
    if do_validate && dataset.summary.violation_count > 0 {
        return Err(format!(
            "generated relational dataset failed validation with {} violation(s)",
            dataset.summary.violation_count
        ));
    }
    Ok(RelationalGenerateResult {
        table_order: dataset.table_order,
        tables: dataset.tables,
        warnings: parsed.warnings,
        summary: WasmRelationalSummary::from(dataset.summary),
    })
}

fn generate_sql_impl(ddl: &str, opts: WasmSqlGenerateOptions) -> Result<SqlGenerateResult, String> {
    let sql_dialect = parse_dialect(opts.dialect.as_deref().unwrap_or("generic"))?;
    let prof = parse_profile(opts.profile.as_deref().unwrap_or("realistic"))?;
    let batch_size = opts.batch_size.unwrap_or(1);
    if batch_size == 0 {
        return Err("batchSize must be >= 1".to_string());
    }
    let max_total_rows = opts.max_total_rows.unwrap_or(1_000_000);
    let seed = opts.seed.unwrap_or(42);
    let do_validate = opts.validate.unwrap_or(false);

    let parsed = SchemaGraph::from_sql_ddl_str(ddl, sql_dialect).map_err(format_core_err)?;
    let rel_opts = CoreRelationalGenerateOptions {
        seed_source: SeedSource::Seeded(seed),
        profile: prof,
        default_rows: opts.default_rows,
        table_rows: opts.table_rows.unwrap_or_default(),
        max_total_rows,
        target_table: opts.target_table,
        validate: do_validate,
        ..Default::default()
    };

    let mut buf = Vec::<u8>::new();
    let mut writer = MultiTableSqlWriter::new(&mut buf, sql_dialect, batch_size, None)
        .map_err(format_core_err)?;
    let mut current_table = String::new();
    let summary = stream_relational(&parsed.graph, &rel_opts, |table_name, _row_idx, record| {
        if current_table != table_name {
            let model = &parsed.graph.models[table_name];
            writer.begin_table(table_name, model, prof)?;
            current_table = table_name.to_string();
        }
        writer.write_record(record)
    })
    .map_err(format_core_err)?;
    writer.finish().map_err(format_core_err)?;

    if do_validate && summary.violation_count > 0 {
        return Err(format!(
            "generated SQL dataset failed validation with {} violation(s)",
            summary.violation_count
        ));
    }

    let sql =
        String::from_utf8(buf).map_err(|_| "generated SQL was not valid UTF-8".to_string())?;
    Ok(SqlGenerateResult {
        sql,
        warnings: parsed.warnings,
        summary: WasmRelationalSummary::from(summary),
    })
}

fn inspect_impl(content: &str, opts: WasmInspectOptions) -> Result<DatasetStats, String> {
    let sample_rows = opts.sample_rows.unwrap_or(10_000);
    if sample_rows == 0 {
        return Err("sampleRows must be >= 1".to_string());
    }
    let fmt = parse_data_format(opts.format.as_deref().unwrap_or("auto"), content)?;
    let label = opts.path_label.as_deref().unwrap_or("input");
    inspect_text_core(
        content,
        fmt,
        label,
        &InferOptions {
            sample_rows,
            show_top_values: opts.show_top_values.unwrap_or(false),
        },
    )
}

fn emit_policy_impl(content: &str, opts: WasmEmitPolicyOptions) -> Result<String, String> {
    let sample_rows = opts.sample_rows.unwrap_or(10_000);
    if sample_rows == 0 {
        return Err("sampleRows must be >= 1".to_string());
    }
    let alias = opts.alias.unwrap_or_else(|| "dataset".to_string());
    let fmt = parse_data_format(opts.format.as_deref().unwrap_or("auto"), content)?;
    let stats = inspect_text_core(
        content,
        fmt,
        &alias,
        &InferOptions {
            sample_rows,
            show_top_values: false,
        },
    )?;
    let policy = Policy::from_dataset_stats(&[(alias, &stats)]).map_err(format_core_err)?;
    policy.to_toml_string_with_header().map_err(format_core_err)
}

fn validate_impl(
    schema: &str,
    data: &str,
    opts: WasmValidateOptions,
) -> Result<ValidationResult, String> {
    let schema_fmt = parse_schema_type(opts.schema_type.as_deref().unwrap_or("auto"), false)?;
    let data_fmt = parse_data_format(opts.data_format.as_deref().unwrap_or("auto"), data)?;
    let max_errors = opts.max_errors.unwrap_or(100);
    if max_errors == 0 {
        return Err("maxErrors must be >= 1".to_string());
    }
    let load_opts = LoadSchemaOptions {
        infer: InferOptions::default(),
        component: opts.component.as_deref(),
        sql_dialect: SqlDialect::Generic,
    };
    let loaded = parsers::load_schema_with_options(schema, schema_fmt, None, &load_opts)
        .map_err(format_core_err)?;
    let root = loaded.graph.root().map_err(format_core_err)?;
    let records = parse_records_for_validation(data, data_fmt, root).map_err(format_core_err)?;

    let mut violations = Vec::new();
    let mut total = 0usize;
    for (idx, rec) in records.iter().enumerate() {
        for v in validate_record(rec, &loaded.graph, idx) {
            total += 1;
            if violations.len() < max_errors {
                violations.push(v);
            }
        }
    }
    Ok(ValidationResult {
        valid: total == 0,
        records_checked: records.len(),
        violation_count: total,
        truncated: total > violations.len(),
        violations,
    })
}

#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[wasm_bindgen]
pub fn generate(schema: &str, options: JsValue) -> Result<JsValue, JsError> {
    let opts: WasmGenerateOptions = parse_optional(options)?;
    let records = generate_impl(schema, opts).map_err(|e| JsError::new(&e))?;
    to_js_value(&records)
}

#[wasm_bindgen(js_name = "generateRelational")]
pub fn generate_relational(ddl: &str, options: JsValue) -> Result<JsValue, JsError> {
    let opts: WasmRelationalGenerateOptions = parse_optional(options)?;
    let res = generate_relational_impl(ddl, opts).map_err(|e| JsError::new(&e))?;
    to_js_value(&res)
}

#[wasm_bindgen(js_name = "generateSql")]
pub fn generate_sql(ddl: &str, options: JsValue) -> Result<JsValue, JsError> {
    let opts: WasmSqlGenerateOptions = parse_optional(options)?;
    let res = generate_sql_impl(ddl, opts).map_err(|e| JsError::new(&e))?;
    to_js_value(&res)
}

#[wasm_bindgen]
pub fn inspect(content: &str, options: JsValue) -> Result<JsValue, JsError> {
    let opts: WasmInspectOptions = parse_optional(options)?;
    let stats = inspect_impl(content, opts).map_err(|e| JsError::new(&e))?;
    to_js_value(&stats)
}

#[wasm_bindgen(js_name = "emitPolicy")]
pub fn emit_policy(content: &str, options: JsValue) -> Result<String, JsError> {
    let opts: WasmEmitPolicyOptions = parse_optional(options)?;
    emit_policy_impl(content, opts).map_err(|e| JsError::new(&e))
}

#[wasm_bindgen]
pub fn validate(schema: &str, data: &str, options: JsValue) -> Result<JsValue, JsError> {
    let opts: WasmValidateOptions = parse_optional(options)?;
    let res = validate_impl(schema, data, opts).map_err(|e| JsError::new(&e))?;
    to_js_value(&res)
}

#[wasm_bindgen]
pub struct WasmAnonymizer {
    inner: CoreAnonymizer,
    warnings: Vec<String>,
}

impl WasmAnonymizer {
    fn from_parts(policy_toml: &str, opts: WasmAnonymizerOptions) -> Result<Self, String> {
        let policy = Policy::from_toml_str(policy_toml).map_err(format_core_err)?;
        let mut warnings = Vec::new();
        let salt = match opts.salt {
            Some(bytes) => {
                let (s, warn) = Salt::from_bytes(bytes, opts.allow_weak_salt.unwrap_or(false))
                    .map_err(format_core_err)?;
                if let Some(w) = warn {
                    warnings.push(w);
                }
                Some(s)
            }
            None => None,
        };
        if policy.requires_salt() && salt.is_none() {
            return Err(
                "policy uses 'pseudonymize' or 'fpe', which requires a secret salt (>= 32 high-entropy bytes)"
                    .to_string(),
            );
        }
        let inner = CoreAnonymizer::new(
            policy,
            salt,
            AnonymizeOptions {
                verify_unique: opts.verify_unique.unwrap_or(false),
                jobs: Some(1),
                ..AnonymizeOptions::default()
            },
        )
        .map_err(format_core_err)?;
        Ok(Self { inner, warnings })
    }

    fn plan_columns_impl(
        &self,
        alias: &str,
        columns: &[String],
    ) -> Result<Vec<ColumnPlan>, String> {
        self.inner
            .plan_columns(alias, columns)
            .map_err(format_core_err)
    }

    fn anonymize_records_impl(
        &mut self,
        alias: &str,
        records: Vec<Value>,
    ) -> Result<AnonymizeRecordsResult, String> {
        let (out, stats) = self
            .inner
            .anonymize_records(alias, records)
            .map_err(format_core_err)?;
        Ok(AnonymizeRecordsResult {
            records: out,
            stats,
        })
    }

    fn anonymize_text_impl(
        &mut self,
        alias: &str,
        content: &str,
        opts: WasmAnonymizeTextOptions,
    ) -> Result<AnonymizeTextResult, String> {
        let in_fmt = parse_data_format(opts.input_format.as_deref().unwrap_or("auto"), content)?;
        let out_fmt = match opts.output_format.as_deref() {
            Some(s) => parse_data_format(s, content)?,
            None => in_fmt,
        };
        let (output, stats) = self
            .inner
            .anonymize_text(alias, content, in_fmt, out_fmt)
            .map_err(format_core_err)?;
        Ok(AnonymizeTextResult { output, stats })
    }
}

#[wasm_bindgen]
impl WasmAnonymizer {
    #[wasm_bindgen(constructor)]
    pub fn new(policy_toml: &str, options: JsValue) -> Result<WasmAnonymizer, JsError> {
        let opts: WasmAnonymizerOptions = parse_optional(options)?;
        Self::from_parts(policy_toml, opts).map_err(|e| JsError::new(&e))
    }

    #[wasm_bindgen(getter)]
    pub fn warnings(&self) -> Result<JsValue, JsError> {
        to_js_value(&self.warnings)
    }

    #[wasm_bindgen(js_name = "totalCollisionsRepaired")]
    pub fn total_collisions_repaired(&self) -> u64 {
        self.inner.total_collisions_repaired()
    }

    #[wasm_bindgen(js_name = "planColumns")]
    pub fn plan_columns(&self, alias: &str, columns: JsValue) -> Result<JsValue, JsError> {
        let cols: Vec<String> = serde_wasm_bindgen::from_value(columns)
            .map_err(|e| JsError::new(&format!("columns must be a string array: {e}")))?;
        let plan = self
            .plan_columns_impl(alias, &cols)
            .map_err(|e| JsError::new(&e))?;
        to_js_value(&plan)
    }

    #[wasm_bindgen(js_name = "anonymizeRecords")]
    pub fn anonymize_records(&mut self, alias: &str, records: JsValue) -> Result<JsValue, JsError> {
        let recs: Vec<Value> = serde_wasm_bindgen::from_value(records)
            .map_err(|e| JsError::new(&format!("records must be an array of objects: {e}")))?;
        let res = self
            .anonymize_records_impl(alias, recs)
            .map_err(|e| JsError::new(&e))?;
        to_js_value(&res)
    }

    #[wasm_bindgen(js_name = "anonymizeText")]
    pub fn anonymize_text(
        &mut self,
        alias: &str,
        content: &str,
        options: JsValue,
    ) -> Result<JsValue, JsError> {
        let opts: WasmAnonymizeTextOptions = parse_optional(options)?;
        let res = self
            .anonymize_text_impl(alias, content, opts)
            .map_err(|e| JsError::new(&e))?;
        to_js_value(&res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SCHEMA: &str = r#"{
        "type": "object",
        "required": ["id", "email", "amount"],
        "properties": {
            "id": { "type": "string", "format": "uuid" },
            "email": { "type": "string", "format": "email" },
            "amount": { "type": "integer", "minimum": 1, "maximum": 500 }
        }
    }"#;

    const SAMPLE_DDL: &str = r#"
        CREATE TABLE orgs (
            id INT PRIMARY KEY,
            name VARCHAR(64) NOT NULL
        );
        CREATE TABLE users (
            id INT PRIMARY KEY,
            org_id INT NOT NULL REFERENCES orgs(id),
            email VARCHAR(120) NOT NULL
        );
    "#;

    #[test]
    fn wasm_wrappers_roundtrip_generate_inspect_policy_validate_and_anonymize() {
        assert_eq!(version(), env!("CARGO_PKG_VERSION"));

        // generate + validate
        let rows = generate_impl(
            SAMPLE_SCHEMA,
            WasmGenerateOptions {
                rows: Some(5),
                seed: Some(42),
                validate: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rows.len(), 5);

        let json_data = serde_json::to_string(&rows).unwrap();
        let val = validate_impl(SAMPLE_SCHEMA, &json_data, WasmValidateOptions::default()).unwrap();
        assert!(val.valid);
        assert_eq!(val.records_checked, 5);

        // inspect + emitPolicy
        let csv = "account_no,email,tier\n0001234567,alice@example.org,pro\n0009876543,bob@example.org,free\n";
        let stats = inspect_impl(csv, WasmInspectOptions::default()).unwrap();
        assert!(stats.has_pii());
        let emitted = emit_policy_impl(
            csv,
            WasmEmitPolicyOptions {
                alias: Some("users".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(emitted.contains("users.email"));

        // relational + sql
        let rel = generate_relational_impl(
            SAMPLE_DDL,
            WasmRelationalGenerateOptions {
                default_rows: Some(3),
                seed: Some(7),
                validate: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rel.table_order, vec!["orgs", "users"]);
        assert_eq!(rel.tables["users"].len(), 3);

        let sql = generate_sql_impl(
            SAMPLE_DDL,
            WasmSqlGenerateOptions {
                dialect: Some("postgres".to_string()),
                default_rows: Some(2),
                seed: Some(7),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(sql.sql.contains("INSERT INTO"));

        // WasmAnonymizer with FF1 FPE + pseudonymize
        let fpe_policy = r#"
version = 1

[columns."users.account_no"]
strategy = "fpe"
canonical_type = "string"
width = 10

[columns."users.email"]
strategy = "pseudonymize"
semantic = "email"

[columns."users.tier"]
strategy = "keep"
"#;
        let salt: Vec<u8> = (0u8..32u8).collect();
        let mut anon = WasmAnonymizer::from_parts(
            fpe_policy,
            WasmAnonymizerOptions {
                salt: Some(salt),
                ..Default::default()
            },
        )
        .unwrap();
        let plan = anon
            .plan_columns_impl(
                "users",
                &[
                    "account_no".to_string(),
                    "email".to_string(),
                    "tier".to_string(),
                ],
            )
            .unwrap();
        assert_eq!(plan[0].strategy, "fpe");

        let out = anon
            .anonymize_text_impl("users", csv, WasmAnonymizeTextOptions::default())
            .unwrap();
        assert_eq!(out.stats.rows_processed, 2);
        assert!(!out.output.contains("alice@example.org"));
        assert!(!out.output.contains("0001234567"));
        assert!(out.output.contains("pro"));
    }
}
