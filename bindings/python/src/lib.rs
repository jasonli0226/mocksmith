mod convert;
mod error;

use std::path::Path;
use std::sync::Mutex;

use indexmap::IndexMap;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyString};
use serde_json::Value;

use mocksmith_core::{
    AnonymizeOptions, Anonymizer as CoreAnonymizer, DistributionMode, GenerateOptions, Generator,
    InferOptions, LoadSchemaOptions, MultiTableSqlWriter, OutputFormat, Policy, Profile,
    RelationalGenerateOptions, Salt, SchemaGraph, SchemaInputFormat, SeedSource, SqlDialect,
    Violation, generate_relational as core_generate_relational, parse_records_for_validation,
    parsers, sniff_data_format, stream_relational, validate_alias, validate_record,
};

use crate::convert::{
    anonymize_stats_to_py, column_plan_to_py, dataset_stats_to_py, extract_salt_bytes,
    extract_u64_strict, extract_usize_strict, json_records_to_py_list, py_records_to_json,
    relational_summary_to_py, violation_to_py,
};
use crate::error::{
    InvalidArgumentError, PolicyError, map_core_err, register_exceptions,
    validation_err_with_violations,
};

const AUTO_MODE_PRIVACY_WARNING: &str = "auto mode uses best-effort PII heuristics and is NOT a privacy guarantee; review an emitted policy.toml before using on sensitive datasets";

fn parse_schema_type(s: &str, allow_data: bool) -> PyResult<SchemaInputFormat> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(SchemaInputFormat::Auto),
        "json-schema" | "json_schema" => Ok(SchemaInputFormat::JsonSchema),
        "openapi" => Ok(SchemaInputFormat::OpenApi),
        "sql" if allow_data => Ok(SchemaInputFormat::Sql),
        "csv" if allow_data => Ok(SchemaInputFormat::Csv),
        "json" if allow_data => Ok(SchemaInputFormat::Json),
        "jsonl" if allow_data => Ok(SchemaInputFormat::Jsonl),
        _ => Err(InvalidArgumentError::new_err(format!(
            "unsupported schema_type '{s}'"
        ))),
    }
}

fn parse_profile(s: &str) -> PyResult<Profile> {
    match s.to_ascii_lowercase().as_str() {
        "realistic" => Ok(Profile::Realistic),
        "edge-cases" | "edge_cases" => Ok(Profile::EdgeCases),
        "minimal" => Ok(Profile::Minimal),
        _ => Err(InvalidArgumentError::new_err(format!(
            "unsupported profile '{s}'; expected 'realistic', 'edge-cases', or 'minimal'"
        ))),
    }
}

fn parse_distribution(s: &str) -> PyResult<DistributionMode> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(DistributionMode::Auto),
        "empirical" => Ok(DistributionMode::Empirical),
        "uniform" => Ok(DistributionMode::Uniform),
        _ => Err(InvalidArgumentError::new_err(format!(
            "unsupported distribution '{s}'; expected 'auto', 'empirical', or 'uniform'"
        ))),
    }
}

fn parse_dialect(s: &str) -> PyResult<SqlDialect> {
    match s.to_ascii_lowercase().as_str() {
        "generic" => Ok(SqlDialect::Generic),
        "postgres" | "postgresql" => Ok(SqlDialect::Postgres),
        "mysql" => Ok(SqlDialect::Mysql),
        "sqlite" => Ok(SqlDialect::Sqlite),
        _ => Err(InvalidArgumentError::new_err(format!(
            "unsupported SQL dialect '{s}'; expected 'generic', 'postgres', 'mysql', or 'sqlite'"
        ))),
    }
}

fn parse_data_format_opt(s: &str, content: &str, path: Option<&Path>) -> PyResult<OutputFormat> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(sniff_data_format(content, path)),
        "csv" => Ok(OutputFormat::Csv),
        "json" => Ok(OutputFormat::Json),
        "jsonl" | "ndjson" => Ok(OutputFormat::Jsonl),
        _ => Err(InvalidArgumentError::new_err(format!(
            "unsupported data format '{s}'; expected 'auto', 'csv', 'json', or 'jsonl'"
        ))),
    }
}

fn parse_table_rows(obj: Option<&Bound<'_, PyDict>>) -> PyResult<IndexMap<String, usize>> {
    let mut out = IndexMap::new();
    if let Some(dict) = obj {
        for (k, v) in dict.iter() {
            let key = k
                .downcast::<PyString>()
                .map_err(|_| InvalidArgumentError::new_err("table_rows keys must be strings"))?
                .extract::<String>()?;
            let count = extract_usize_strict(&v, "table_rows value")?;
            out.insert(key, count);
        }
    }
    Ok(out)
}

fn inspect_text_core(
    content: &str,
    format: OutputFormat,
    path_label: &str,
    options: &InferOptions,
) -> mocksmith_core::Result<mocksmith_core::DatasetStats> {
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

/// Generate deterministic synthetic records from a JSON Schema, OpenAPI component, or sample dataset.
#[pyfunction]
#[pyo3(signature = (schema, *, schema_type="auto", component=None, rows=None, max_rows=None, seed=None, profile="realistic", distribution="auto", validate=false))]
#[allow(clippy::too_many_arguments)]
fn generate(
    py: Python<'_>,
    schema: &str,
    schema_type: &str,
    component: Option<&str>,
    rows: Option<&Bound<'_, PyAny>>,
    max_rows: Option<&Bound<'_, PyAny>>,
    seed: Option<&Bound<'_, PyAny>>,
    profile: &str,
    distribution: &str,
    validate: bool,
) -> PyResult<Py<PyAny>> {
    let fmt = parse_schema_type(schema_type, true)?;
    let prof = parse_profile(profile)?;
    let dist_mode = parse_distribution(distribution)?;
    let rows_opt = match rows {
        Some(obj) => Some(extract_usize_strict(obj, "rows")?),
        None => None,
    };
    let max_rows_val = match max_rows {
        Some(obj) => extract_usize_strict(obj, "max_rows")?,
        None => 1_000_000,
    };
    let seed_val = match seed {
        Some(obj) => extract_u64_strict(obj, "seed")?,
        None => 42,
    };

    let schema_owned = schema.to_string();
    let comp_owned = component.map(ToString::to_string);

    let outcome = py.allow_threads(move || -> Result<Vec<Value>, GenerateFailure> {
        let load_opts = LoadSchemaOptions {
            infer: InferOptions::default(),
            component: comp_owned.as_deref(),
            sql_dialect: SqlDialect::Generic,
        };
        let loaded = parsers::load_schema_with_options(&schema_owned, fmt, None, &load_opts)
            .map_err(GenerateFailure::Core)?;
        if loaded.graph.is_multi_model() {
            return Err(GenerateFailure::Core(
                mocksmith_core::MocksmithError::InvalidArgument(
                    "multi-table SQL DDL requires generate_relational() or generate_sql()"
                        .to_string(),
                ),
            ));
        }

        let mut gen_opts = GenerateOptions::default()
            .seed_source(SeedSource::Seeded(seed_val))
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
                return Err(GenerateFailure::Core(
                    mocksmith_core::MocksmithError::InvalidArgument(
                        "distribution='empirical' found zero matching non-PII empirical hints"
                            .to_string(),
                    ),
                ));
            }
            gen_opts = gen_opts.hints(hints);
        } else if dist_mode == DistributionMode::Empirical {
            return Err(GenerateFailure::Core(
                mocksmith_core::MocksmithError::InvalidArgument(
                    "distribution='empirical' requires a sample dataset input (CSV, JSON, or JSONL)"
                        .to_string(),
                ),
            ));
        }

        let mut generator =
            Generator::new(loaded.graph.clone(), gen_opts).map_err(GenerateFailure::Core)?;
        let count = match rows_opt {
            Some(n) => n,
            None if prof == Profile::EdgeCases => generator.edge_case_suite_len(),
            None => 10,
        };
        if max_rows_val > 0 && count > max_rows_val {
            return Err(GenerateFailure::Core(
                mocksmith_core::MocksmithError::InvalidArgument(format!(
                    "requested {count} rows exceeds max_rows limit ({max_rows_val})"
                )),
            ));
        }

        let records = generator
            .take_records(count)
            .map_err(GenerateFailure::Core)?;
        if validate {
            let mut viols = Vec::new();
            let mut total = 0usize;
            for (idx, rec) in records.iter().enumerate() {
                let row_viols = validate_record(rec, &loaded.graph, idx);
                total += row_viols.len();
                for v in row_viols {
                    if viols.len() < 20 {
                        viols.push(v);
                    }
                }
            }
            if total > 0 {
                return Err(GenerateFailure::Validation {
                    count: total,
                    violations: viols,
                });
            }
        }
        Ok(records)
    });

    match outcome {
        Ok(records) => json_records_to_py_list(py, &records),
        Err(GenerateFailure::Core(e)) => Err(map_core_err(e)),
        Err(GenerateFailure::Validation { count, violations }) => {
            Err(validation_err_with_violations(py, count, &violations))
        }
    }
}

enum GenerateFailure {
    Core(mocksmith_core::MocksmithError),
    Validation {
        count: usize,
        violations: Vec<Violation>,
    },
}

/// Generate a referentially-consistent multi-table dataset from SQL DDL.
#[pyfunction]
#[pyo3(signature = (ddl, *, dialect="generic", default_rows=None, table_rows=None, max_total_rows=None, seed=None, profile="realistic", target_table=None, validate=false))]
#[allow(clippy::too_many_arguments)]
fn generate_relational(
    py: Python<'_>,
    ddl: &str,
    dialect: &str,
    default_rows: Option<&Bound<'_, PyAny>>,
    table_rows: Option<&Bound<'_, PyDict>>,
    max_total_rows: Option<&Bound<'_, PyAny>>,
    seed: Option<&Bound<'_, PyAny>>,
    profile: &str,
    target_table: Option<&str>,
    validate: bool,
) -> PyResult<Py<PyAny>> {
    let sql_dialect = parse_dialect(dialect)?;
    let prof = parse_profile(profile)?;
    let default_rows_opt = match default_rows {
        Some(obj) => Some(extract_usize_strict(obj, "default_rows")?),
        None => None,
    };
    let table_rows_map = parse_table_rows(table_rows)?;
    let max_total = match max_total_rows {
        Some(obj) => extract_usize_strict(obj, "max_total_rows")?,
        None => 1_000_000,
    };
    let seed_val = match seed {
        Some(obj) => extract_u64_strict(obj, "seed")?,
        None => 42,
    };

    let ddl_owned = ddl.to_string();
    let target_owned = target_table.map(ToString::to_string);

    let outcome = py.allow_threads(move || {
        let parsed = SchemaGraph::from_sql_ddl_str(&ddl_owned, sql_dialect)?;
        let opts = RelationalGenerateOptions {
            seed_source: SeedSource::Seeded(seed_val),
            profile: prof,
            default_rows: default_rows_opt,
            table_rows: table_rows_map,
            max_total_rows: max_total,
            target_table: target_owned,
            validate,
            ..Default::default()
        };
        let dataset = core_generate_relational(&parsed.graph, &opts)?;
        Ok::<_, mocksmith_core::MocksmithError>((dataset, parsed.warnings))
    });

    let (dataset, warnings) = outcome.map_err(map_core_err)?;
    if validate && dataset.summary.violation_count > 0 {
        return Err(validation_err_with_violations(
            py,
            dataset.summary.violation_count,
            &dataset.summary.sample_violations,
        ));
    }

    let result = PyDict::new(py);
    result.set_item("table_order", &dataset.table_order)?;
    let tables_dict = PyDict::new(py);
    for (name, rows) in &dataset.tables {
        tables_dict.set_item(name, json_records_to_py_list(py, rows)?)?;
    }
    result.set_item("tables", tables_dict)?;
    result.set_item("warnings", warnings)?;
    result.set_item("summary", relational_summary_to_py(py, &dataset.summary)?)?;
    Ok(result.into_any().unbind())
}

/// Generate a topologically ordered SQL `INSERT` script from SQL DDL.
#[pyfunction]
#[pyo3(signature = (ddl, *, dialect="generic", batch_size=None, default_rows=None, table_rows=None, max_total_rows=None, seed=None, profile="realistic", target_table=None, validate=false))]
#[allow(clippy::too_many_arguments)]
fn generate_sql(
    py: Python<'_>,
    ddl: &str,
    dialect: &str,
    batch_size: Option<&Bound<'_, PyAny>>,
    default_rows: Option<&Bound<'_, PyAny>>,
    table_rows: Option<&Bound<'_, PyDict>>,
    max_total_rows: Option<&Bound<'_, PyAny>>,
    seed: Option<&Bound<'_, PyAny>>,
    profile: &str,
    target_table: Option<&str>,
    validate: bool,
) -> PyResult<Py<PyAny>> {
    let sql_dialect = parse_dialect(dialect)?;
    let prof = parse_profile(profile)?;
    let batch = match batch_size {
        Some(obj) => extract_usize_strict(obj, "batch_size")?,
        None => 1,
    };
    if batch == 0 {
        return Err(InvalidArgumentError::new_err("batch_size must be >= 1"));
    }
    let default_rows_opt = match default_rows {
        Some(obj) => Some(extract_usize_strict(obj, "default_rows")?),
        None => None,
    };
    let table_rows_map = parse_table_rows(table_rows)?;
    let max_total = match max_total_rows {
        Some(obj) => extract_usize_strict(obj, "max_total_rows")?,
        None => 1_000_000,
    };
    let seed_val = match seed {
        Some(obj) => extract_u64_strict(obj, "seed")?,
        None => 42,
    };

    let ddl_owned = ddl.to_string();
    let target_owned = target_table.map(ToString::to_string);

    let outcome = py.allow_threads(move || {
        let parsed = SchemaGraph::from_sql_ddl_str(&ddl_owned, sql_dialect)?;
        let opts = RelationalGenerateOptions {
            seed_source: SeedSource::Seeded(seed_val),
            profile: prof,
            default_rows: default_rows_opt,
            table_rows: table_rows_map,
            max_total_rows: max_total,
            target_table: target_owned,
            validate,
            ..Default::default()
        };
        let mut buf = Vec::<u8>::new();
        let mut writer = MultiTableSqlWriter::new(&mut buf, sql_dialect, batch, None)?;
        let mut current_table = String::new();
        let summary = stream_relational(&parsed.graph, &opts, |table_name, _row_idx, record| {
            if current_table != table_name {
                let model = &parsed.graph.models[table_name];
                writer.begin_table(table_name, model, prof)?;
                current_table = table_name.to_string();
            }
            writer.write_record(record)
        })?;
        writer.finish()?;
        let sql = String::from_utf8(buf).map_err(|_| {
            mocksmith_core::MocksmithError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "generated SQL was not valid UTF-8",
            ))
        })?;
        Ok::<_, mocksmith_core::MocksmithError>((sql, parsed.warnings, summary))
    });

    let (sql, warnings, summary) = outcome.map_err(map_core_err)?;
    if validate && summary.violation_count > 0 {
        return Err(validation_err_with_violations(
            py,
            summary.violation_count,
            &summary.sample_violations,
        ));
    }

    let result = PyDict::new(py);
    result.set_item("sql", sql)?;
    result.set_item("warnings", warnings)?;
    result.set_item("summary", relational_summary_to_py(py, &summary)?)?;
    Ok(result.into_any().unbind())
}

/// Inspect CSV, JSON, or JSONL text for inferred schema, statistics, and PII without exposing raw values.
#[pyfunction]
#[pyo3(signature = (content, *, format="auto", path_label="input", sample_rows=None, show_top_values=false))]
fn inspect(
    py: Python<'_>,
    content: &str,
    format: &str,
    path_label: &str,
    sample_rows: Option<&Bound<'_, PyAny>>,
    show_top_values: bool,
) -> PyResult<Py<PyAny>> {
    let sample = match sample_rows {
        Some(obj) => extract_usize_strict(obj, "sample_rows")?,
        None => 10_000,
    };
    if sample == 0 {
        return Err(InvalidArgumentError::new_err("sample_rows must be >= 1"));
    }
    let resolved_fmt = parse_data_format_opt(format, content, None)?;
    let content_owned = content.to_string();
    let label_owned = path_label.to_string();

    let stats = py
        .allow_threads(move || {
            inspect_text_core(
                &content_owned,
                resolved_fmt,
                &label_owned,
                &InferOptions {
                    sample_rows: sample,
                    show_top_values,
                },
            )
        })
        .map_err(map_core_err)?;

    dataset_stats_to_py(py, &stats)
}

/// Inspect a local CSV, JSON, or JSONL file for inferred schema, statistics, and PII without exposing raw values.
#[pyfunction]
#[pyo3(signature = (path, *, format="auto", sample_rows=None, show_top_values=false))]
fn inspect_file(
    py: Python<'_>,
    path: &str,
    format: &str,
    sample_rows: Option<&Bound<'_, PyAny>>,
    show_top_values: bool,
) -> PyResult<Py<PyAny>> {
    let sample = match sample_rows {
        Some(obj) => extract_usize_strict(obj, "sample_rows")?,
        None => 10_000,
    };
    if sample == 0 {
        return Err(InvalidArgumentError::new_err("sample_rows must be >= 1"));
    }
    let path_owned = path.to_string();
    let format_owned = format.to_string();

    let stats = py
        .allow_threads(move || {
            let content = std::fs::read_to_string(&path_owned)
                .map_err(mocksmith_core::MocksmithError::Io)?;
            let resolved_fmt = match format_owned.to_ascii_lowercase().as_str() {
                "auto" => sniff_data_format(&content, Some(Path::new(&path_owned))),
                "csv" => OutputFormat::Csv,
                "json" => OutputFormat::Json,
                "jsonl" | "ndjson" => OutputFormat::Jsonl,
                other => {
                    return Err(mocksmith_core::MocksmithError::InvalidArgument(format!(
                        "unsupported data format '{other}'; expected 'auto', 'csv', 'json', or 'jsonl'"
                    )));
                }
            };
            inspect_text_core(
                &content,
                resolved_fmt,
                &path_owned,
                &InferOptions {
                    sample_rows: sample,
                    show_top_values,
                },
            )
        })
        .map_err(map_core_err)?;

    dataset_stats_to_py(py, &stats)
}

/// Emit a fail-closed starter `policy.toml` string from CSV, JSON, or JSONL text (zero raw values).
#[pyfunction]
#[pyo3(signature = (content, *, alias="dataset", format="auto", sample_rows=None))]
fn emit_policy(
    py: Python<'_>,
    content: &str,
    alias: &str,
    format: &str,
    sample_rows: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    validate_alias(alias).map_err(map_core_err)?;
    let sample = match sample_rows {
        Some(obj) => extract_usize_strict(obj, "sample_rows")?,
        None => 10_000,
    };
    if sample == 0 {
        return Err(InvalidArgumentError::new_err("sample_rows must be >= 1"));
    }
    let resolved_fmt = parse_data_format_opt(format, content, None)?;
    let content_owned = content.to_string();
    let alias_owned = alias.to_string();

    py.allow_threads(move || {
        let stats = inspect_text_core(
            &content_owned,
            resolved_fmt,
            &alias_owned,
            &InferOptions {
                sample_rows: sample,
                show_top_values: false,
            },
        )?;
        let policy = Policy::from_dataset_stats(&[(alias_owned, &stats)])?;
        policy.to_toml_string_with_header()
    })
    .map_err(map_core_err)
}

/// Validate a list of record dicts or a CSV/JSON/JSONL string against a JSON Schema or OpenAPI 3.0/3.1 component.
#[pyfunction]
#[pyo3(signature = (schema, records, *, schema_type="auto", component=None, data_format="auto", max_errors=None))]
fn validate(
    py: Python<'_>,
    schema: &str,
    records: &Bound<'_, PyAny>,
    schema_type: &str,
    component: Option<&str>,
    data_format: &str,
    max_errors: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let schema_fmt = parse_schema_type(schema_type, false)?;
    let max_err = match max_errors {
        Some(obj) => extract_usize_strict(obj, "max_errors")?,
        None => 100,
    };

    enum RecordsInput {
        Text(String, OutputFormat),
        Parsed(Vec<Value>),
    }

    let input = if let Ok(s) = records.downcast::<PyString>() {
        let text = s.extract::<String>()?;
        let dfmt = parse_data_format_opt(data_format, &text, None)?;
        RecordsInput::Text(text, dfmt)
    } else {
        RecordsInput::Parsed(py_records_to_json(records, false)?)
    };

    let schema_owned = schema.to_string();
    let comp_owned = component.map(ToString::to_string);

    let (records_checked, total_violations, violations) = py
        .allow_threads(
            move || -> mocksmith_core::Result<(usize, usize, Vec<Violation>)> {
                let load_opts = LoadSchemaOptions {
                    infer: InferOptions::default(),
                    component: comp_owned.as_deref(),
                    sql_dialect: SqlDialect::Generic,
                };
                let loaded =
                    parsers::load_schema_with_options(&schema_owned, schema_fmt, None, &load_opts)?;
                if !matches!(
                    loaded.resolved_format,
                    SchemaInputFormat::JsonSchema | SchemaInputFormat::OpenApi
                ) {
                    return Err(mocksmith_core::MocksmithError::InvalidArgument(
                        "validate only supports JSON Schema or OpenAPI 3.0/3.1 schemas".to_string(),
                    ));
                }
                let root = loaded.graph.root()?;
                let parsed_records = match input {
                    RecordsInput::Text(text, dfmt) => {
                        parse_records_for_validation(&text, dfmt, root)?
                    }
                    RecordsInput::Parsed(recs) => recs,
                };

                let mut collected = Vec::new();
                let mut total = 0usize;
                for (idx, rec) in parsed_records.iter().enumerate() {
                    let row_viols = validate_record(rec, &loaded.graph, idx);
                    total += row_viols.len();
                    for v in row_viols {
                        if collected.len() < max_err {
                            collected.push(v);
                        }
                    }
                }
                Ok((parsed_records.len(), total, collected))
            },
        )
        .map_err(map_core_err)?;

    let out = PyDict::new(py);
    out.set_item("valid", total_violations == 0)?;
    out.set_item("records_checked", records_checked)?;
    out.set_item("violation_count", total_violations)?;
    out.set_item("truncated", total_violations > violations.len())?;
    let v_list = PyList::empty(py);
    for v in &violations {
        v_list.append(violation_to_py(py, v)?)?;
    }
    out.set_item("violations", v_list)?;
    Ok(out.into_any().unbind())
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

/// Stateful dataset anonymizer preserving cross-dataset join consistency and salted collision guards.
#[pyclass]
struct Anonymizer {
    inner: Mutex<CoreAnonymizer>,
    warnings: Vec<String>,
}

#[pymethods]
impl Anonymizer {
    #[new]
    #[pyo3(signature = (policy_toml, *, salt=None, allow_weak_salt=false, verify_unique=false, jobs=None))]
    fn new(
        py: Python<'_>,
        policy_toml: &str,
        salt: Option<&Bound<'_, PyAny>>,
        allow_weak_salt: bool,
        verify_unique: bool,
        jobs: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let salt_bytes = match salt {
            Some(obj) => Some(extract_salt_bytes(obj)?),
            None => None,
        };
        let jobs_opt = match jobs {
            Some(obj) => {
                let j = extract_usize_strict(obj, "jobs")?;
                if j == 0 {
                    return Err(InvalidArgumentError::new_err("jobs must be >= 1"));
                }
                Some(j)
            }
            None => None,
        };
        let policy_owned = policy_toml.to_string();

        let (anon, warnings) = py
            .allow_threads(move || {
                let policy = Policy::from_toml_str(&policy_owned)?;
                build_core_anonymizer(policy, salt_bytes, allow_weak_salt, verify_unique, jobs_opt)
            })
            .map_err(map_core_err)?;

        Ok(Self {
            inner: Mutex::new(anon),
            warnings,
        })
    }

    #[getter]
    fn warnings(&self) -> Vec<String> {
        self.warnings.clone()
    }

    #[getter]
    fn total_collisions_repaired(&self) -> PyResult<u64> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| PolicyError::new_err("anonymizer lock poisoned"))?;
        Ok(guard.total_collisions_repaired())
    }

    fn plan_columns(
        &self,
        py: Python<'_>,
        alias: &str,
        columns: Vec<String>,
    ) -> PyResult<Py<PyAny>> {
        validate_alias(alias).map_err(map_core_err)?;
        let guard = self
            .inner
            .lock()
            .map_err(|_| PolicyError::new_err("anonymizer lock poisoned"))?;
        let plans = guard.plan_columns(alias, &columns).map_err(map_core_err)?;
        let list = PyList::empty(py);
        for p in &plans {
            list.append(column_plan_to_py(py, p)?)?;
        }
        Ok(list.into_any().unbind())
    }

    fn anonymize_records(
        &self,
        py: Python<'_>,
        alias: &str,
        records: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        validate_alias(alias).map_err(map_core_err)?;
        let json_records = py_records_to_json(records, true)?;
        let alias_owned = alias.to_string();

        let (out_records, stats) = py
            .allow_threads(|| {
                let mut guard = self.inner.lock().map_err(|_| {
                    mocksmith_core::MocksmithError::Policy("anonymizer lock poisoned".to_string())
                })?;
                guard.anonymize_records(&alias_owned, json_records)
            })
            .map_err(map_core_err)?;

        let result = PyDict::new(py);
        result.set_item("records", json_records_to_py_list(py, &out_records)?)?;
        result.set_item("stats", anonymize_stats_to_py(py, &stats)?)?;
        Ok(result.into_any().unbind())
    }

    #[pyo3(signature = (alias, content, *, input_format="auto", output_format=None))]
    fn anonymize_text(
        &self,
        py: Python<'_>,
        alias: &str,
        content: &str,
        input_format: &str,
        output_format: Option<&str>,
    ) -> PyResult<Py<PyAny>> {
        validate_alias(alias).map_err(map_core_err)?;
        let in_fmt = parse_data_format_opt(input_format, content, None)?;
        let out_fmt = match output_format {
            None | Some("auto") => in_fmt,
            Some(other) => parse_data_format_opt(other, content, None)?,
        };
        let alias_owned = alias.to_string();
        let content_owned = content.to_string();

        let (output, stats) = py
            .allow_threads(|| {
                let mut guard = self.inner.lock().map_err(|_| {
                    mocksmith_core::MocksmithError::Policy("anonymizer lock poisoned".to_string())
                })?;
                guard.anonymize_text(&alias_owned, &content_owned, in_fmt, out_fmt)
            })
            .map_err(map_core_err)?;

        let result = PyDict::new(py);
        result.set_item("output", output)?;
        result.set_item("stats", anonymize_stats_to_py(py, &stats)?)?;
        Ok(result.into_any().unbind())
    }

    fn __repr__(&self) -> String {
        let repaired = self
            .inner
            .lock()
            .map(|g| g.total_collisions_repaired())
            .unwrap_or(0);
        format!("Anonymizer(collisions_repaired={repaired})")
    }
}

/// One-shot anonymization for in-memory record dicts using either `policy_toml` or `auto=True`.
#[pyfunction]
#[pyo3(signature = (records, *, alias="dataset", policy_toml=None, auto=false, salt=None, allow_weak_salt=false, verify_unique=false, jobs=None))]
#[allow(clippy::too_many_arguments)]
fn anonymize_records(
    py: Python<'_>,
    records: &Bound<'_, PyAny>,
    alias: &str,
    policy_toml: Option<&str>,
    auto: bool,
    salt: Option<&Bound<'_, PyAny>>,
    allow_weak_salt: bool,
    verify_unique: bool,
    jobs: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    validate_alias(alias).map_err(map_core_err)?;
    if policy_toml.is_some() == auto {
        return Err(InvalidArgumentError::new_err(
            "specify exactly one of policy_toml or auto=True",
        ));
    }
    let salt_bytes = match salt {
        Some(obj) => Some(extract_salt_bytes(obj)?),
        None => None,
    };
    let jobs_opt = match jobs {
        Some(obj) => {
            let j = extract_usize_strict(obj, "jobs")?;
            if j == 0 {
                return Err(InvalidArgumentError::new_err("jobs must be >= 1"));
            }
            Some(j)
        }
        None => None,
    };
    let json_records = py_records_to_json(records, true)?;
    let alias_owned = alias.to_string();
    let policy_owned = policy_toml.map(ToString::to_string);

    let (out_records, stats, warnings) = py
        .allow_threads(move || {
            let mut extra_warnings = Vec::new();
            let policy = if let Some(toml_str) = policy_owned {
                Policy::from_toml_str(&toml_str)?
            } else {
                extra_warnings.push(AUTO_MODE_PRIVACY_WARNING.to_string());
                let (_graph, ds) = parsers::infer::infer_from_records(
                    &json_records,
                    &alias_owned,
                    &InferOptions::default(),
                )?;
                Policy::from_dataset_stats(&[(alias_owned.clone(), &ds)])?
            };
            let (mut anon, mut warnings) = build_core_anonymizer(
                policy,
                salt_bytes,
                allow_weak_salt,
                verify_unique,
                jobs_opt,
            )?;
            warnings.extend(extra_warnings);
            let (out, stats) = anon.anonymize_records(&alias_owned, json_records)?;
            Ok::<_, mocksmith_core::MocksmithError>((out, stats, warnings))
        })
        .map_err(map_core_err)?;

    let result = PyDict::new(py);
    result.set_item("records", json_records_to_py_list(py, &out_records)?)?;
    result.set_item("stats", anonymize_stats_to_py(py, &stats)?)?;
    result.set_item("warnings", warnings)?;
    Ok(result.into_any().unbind())
}

/// One-shot anonymization for CSV, JSON, or JSONL text using either `policy_toml` or `auto=True`.
#[pyfunction]
#[pyo3(signature = (content, *, alias="dataset", input_format="auto", output_format=None, policy_toml=None, auto=false, salt=None, allow_weak_salt=false, verify_unique=false, jobs=None))]
#[allow(clippy::too_many_arguments)]
fn anonymize_text(
    py: Python<'_>,
    content: &str,
    alias: &str,
    input_format: &str,
    output_format: Option<&str>,
    policy_toml: Option<&str>,
    auto: bool,
    salt: Option<&Bound<'_, PyAny>>,
    allow_weak_salt: bool,
    verify_unique: bool,
    jobs: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    validate_alias(alias).map_err(map_core_err)?;
    if policy_toml.is_some() == auto {
        return Err(InvalidArgumentError::new_err(
            "specify exactly one of policy_toml or auto=True",
        ));
    }
    let in_fmt = parse_data_format_opt(input_format, content, None)?;
    let out_fmt = match output_format {
        None | Some("auto") => in_fmt,
        Some(other) => parse_data_format_opt(other, content, None)?,
    };
    let salt_bytes = match salt {
        Some(obj) => Some(extract_salt_bytes(obj)?),
        None => None,
    };
    let jobs_opt = match jobs {
        Some(obj) => {
            let j = extract_usize_strict(obj, "jobs")?;
            if j == 0 {
                return Err(InvalidArgumentError::new_err("jobs must be >= 1"));
            }
            Some(j)
        }
        None => None,
    };
    let content_owned = content.to_string();
    let alias_owned = alias.to_string();
    let policy_owned = policy_toml.map(ToString::to_string);

    let (output, stats, warnings) = py
        .allow_threads(move || {
            let mut extra_warnings = Vec::new();
            let policy = if let Some(toml_str) = policy_owned {
                Policy::from_toml_str(&toml_str)?
            } else {
                extra_warnings.push(AUTO_MODE_PRIVACY_WARNING.to_string());
                let ds = inspect_text_core(
                    &content_owned,
                    in_fmt,
                    &alias_owned,
                    &InferOptions::default(),
                )?;
                Policy::from_dataset_stats(&[(alias_owned.clone(), &ds)])?
            };
            let (mut anon, mut warnings) = build_core_anonymizer(
                policy,
                salt_bytes,
                allow_weak_salt,
                verify_unique,
                jobs_opt,
            )?;
            warnings.extend(extra_warnings);
            let (out, stats) =
                anon.anonymize_text(&alias_owned, &content_owned, in_fmt, out_fmt)?;
            Ok::<_, mocksmith_core::MocksmithError>((out, stats, warnings))
        })
        .map_err(map_core_err)?;

    let result = PyDict::new(py);
    result.set_item("output", output)?;
    result.set_item("stats", anonymize_stats_to_py(py, &stats)?)?;
    result.set_item("warnings", warnings)?;
    Ok(result.into_any().unbind())
}

#[pymodule]
fn _mocksmith(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    register_exceptions(py, m)?;
    m.add_class::<Anonymizer>()?;
    m.add_function(wrap_pyfunction!(generate, m)?)?;
    m.add_function(wrap_pyfunction!(generate_relational, m)?)?;
    m.add_function(wrap_pyfunction!(generate_sql, m)?)?;
    m.add_function(wrap_pyfunction!(inspect, m)?)?;
    m.add_function(wrap_pyfunction!(inspect_file, m)?)?;
    m.add_function(wrap_pyfunction!(emit_policy, m)?)?;
    m.add_function(wrap_pyfunction!(validate, m)?)?;
    m.add_function(wrap_pyfunction!(anonymize_records, m)?)?;
    m.add_function(wrap_pyfunction!(anonymize_text, m)?)?;
    Ok(())
}
