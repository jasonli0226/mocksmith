use std::io::Write;
use std::path::Path;

use clap::{Args, ValueEnum};
use serde::Serialize;
use serde_json::{Map, Number, Value};

use mocksmith_core::{
    FieldType, InferOptions, LoadSchemaOptions, MocksmithError, ModelSchema, SchemaInputFormat,
    SqlDialect, Violation, parsers, validate_record,
};

use crate::ExitStatus;
use crate::commands::read_text_input;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum ValidateSchemaType {
    #[default]
    Auto,
    JsonSchema,
    #[value(name = "openapi")]
    OpenApi,
}

impl From<ValidateSchemaType> for SchemaInputFormat {
    fn from(value: ValidateSchemaType) -> Self {
        match value {
            ValidateSchemaType::Auto => Self::Auto,
            ValidateSchemaType::JsonSchema => Self::JsonSchema,
            ValidateSchemaType::OpenApi => Self::OpenApi,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum DataFormat {
    #[default]
    Auto,
    Json,
    Jsonl,
    Csv,
}

#[derive(Debug, Args)]
pub struct ValidateArgs {
    /// Path to JSON Schema or OpenAPI 3.0/3.1 file, or '-' for stdin.
    #[arg(short, long)]
    pub schema: String,

    /// Explicit schema input type (default: auto-detect JSON Schema vs OpenAPI).
    #[arg(long, value_enum, default_value_t = ValidateSchemaType::Auto)]
    pub schema_type: ValidateSchemaType,

    /// OpenAPI 3.0/3.1 component schema name under #/components/schemas/<NAME>.
    #[arg(long)]
    pub component: Option<String>,

    /// Path to dataset file (JSON, JSONL, or CSV), or '-' for stdin.
    pub input: String,

    /// Explicit input data format.
    #[arg(short, long, value_enum, default_value_t = DataFormat::Auto)]
    pub format: DataFormat,

    /// Maximum violations to include in output.
    #[arg(long, default_value_t = 100)]
    pub max_errors: usize,

    /// Emit versioned JSON validation output (`report_version: "1"`) to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct ValidateOutput {
    report_version: &'static str,
    valid: bool,
    records_checked: usize,
    violation_count: usize,
    truncated: bool,
    violations: Vec<Violation>,
}

pub fn run(args: ValidateArgs) -> std::result::Result<ExitStatus, MocksmithError> {
    if args.schema == "-" && args.input == "-" {
        return Err(MocksmithError::InvalidArgument(
            "cannot read both --schema and input from stdin ('-')".to_string(),
        ));
    }

    let (schema_text, schema_path) = read_text_input(&args.schema)?;
    let requested_fmt: SchemaInputFormat = args.schema_type.into();
    let resolved_fmt = requested_fmt.resolve(schema_path, &schema_text);
    let schema = match resolved_fmt {
        SchemaInputFormat::JsonSchema | SchemaInputFormat::OpenApi => {
            parsers::load_schema_with_options(
                &schema_text,
                resolved_fmt,
                schema_path,
                &LoadSchemaOptions {
                    infer: InferOptions::default(),
                    component: args.component.as_deref(),
                    sql_dialect: SqlDialect::Generic,
                },
            )?
            .graph
        }
        _ => {
            if args.component.is_some() {
                return Err(MocksmithError::InvalidArgument(
                    "--component is only supported for OpenAPI 3.0/3.1 schemas".to_string(),
                ));
            }
            // Fall back to strict JSON Schema parse for unambiguous error reporting
            mocksmith_core::SchemaGraph::from_json_schema_str(&schema_text)?
        }
    };
    let root_model = schema.root()?;

    let (data_text, data_path) = read_text_input(&args.input)?;
    let format = resolve_data_format(args.format, data_path, &data_text);
    let records = parse_records(&data_text, format, root_model)?;

    let mut all_violations = Vec::new();
    let mut total_violations = 0usize;
    for (idx, rec) in records.iter().enumerate() {
        let viols = validate_record(rec, &schema, idx);
        total_violations += viols.len();
        for v in viols {
            if all_violations.len() < args.max_errors {
                all_violations.push(v);
            }
        }
    }

    let valid = total_violations == 0;
    let mut stdout = std::io::stdout();
    if args.json {
        let payload = ValidateOutput {
            report_version: "1",
            valid,
            records_checked: records.len(),
            violation_count: total_violations,
            truncated: total_violations > all_violations.len(),
            violations: all_violations,
        };
        let rendered = format!("{}\n", serde_json::to_string_pretty(&payload)?);
        stdout.write_all(rendered.as_bytes())?;
    } else if valid {
        writeln!(
            stdout,
            "OK: {} record(s) validated with 0 violations.",
            records.len()
        )?;
    } else {
        writeln!(
            stdout,
            "FAILED: {} violation(s) across {} record(s):",
            total_violations,
            records.len()
        )?;
        for v in &all_violations {
            writeln!(
                stdout,
                "  record {} [{}] ({}): {}",
                v.record_index, v.pointer, v.rule, v.message
            )?;
        }
    }

    if valid {
        Ok(ExitStatus::Ok)
    } else {
        Ok(ExitStatus::ValidationFailed)
    }
}

fn resolve_data_format(fmt: DataFormat, path: Option<&Path>, content: &str) -> DataFormat {
    if fmt != DataFormat::Auto {
        return fmt;
    }
    if let Some(p) = path {
        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            match ext.to_ascii_lowercase().as_str() {
                "csv" => return DataFormat::Csv,
                "jsonl" | "ndjson" => return DataFormat::Jsonl,
                "json" => return DataFormat::Json,
                _ => {}
            }
        }
    }
    let trimmed = content.trim_start();
    if trimmed.starts_with('[') {
        DataFormat::Json
    } else if trimmed.starts_with('{') {
        let lines: Vec<&str> = trimmed
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(2)
            .collect();
        if lines.len() >= 2 && lines.iter().all(|l| l.starts_with('{')) {
            DataFormat::Jsonl
        } else {
            DataFormat::Json
        }
    } else {
        DataFormat::Csv
    }
}

fn parse_records(
    content: &str,
    format: DataFormat,
    model: &ModelSchema,
) -> std::result::Result<Vec<Value>, MocksmithError> {
    match format {
        DataFormat::Json => {
            let parsed: Value =
                serde_json::from_str(content).map_err(|_| MocksmithError::DataParse {
                    record_index: 0,
                    message: "invalid JSON syntax".to_string(),
                })?;
            match parsed {
                Value::Array(arr) => Ok(arr),
                Value::Object(_) => Ok(vec![parsed]),
                _ => Err(MocksmithError::DataParse {
                    record_index: 0,
                    message: "expected JSON object or array of objects".to_string(),
                }),
            }
        }
        DataFormat::Jsonl => {
            let mut out = Vec::new();
            for (idx, line) in content.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let val: Value =
                    serde_json::from_str(trimmed).map_err(|_| MocksmithError::DataParse {
                        record_index: idx,
                        message: "invalid JSONL record syntax".to_string(),
                    })?;
                out.push(val);
            }
            Ok(out)
        }
        DataFormat::Csv => parse_csv_typed(content, model),
        DataFormat::Auto => unreachable!("format already resolved"),
    }
}

fn parse_csv_typed(
    content: &str,
    model: &ModelSchema,
) -> std::result::Result<Vec<Value>, MocksmithError> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_reader(content.as_bytes());
    let headers: Vec<String> = rdr.headers()?.iter().map(ToString::to_string).collect();
    let mut out = Vec::new();

    for (row_idx, rec) in rdr.records().enumerate() {
        let rec = rec.map_err(|_| MocksmithError::DataParse {
            record_index: row_idx,
            message: "malformed CSV row".to_string(),
        })?;
        let mut map = Map::with_capacity(headers.len());
        for (col_idx, header) in headers.iter().enumerate() {
            let cell = rec.get(col_idx).unwrap_or("");
            let val = coerce_csv_cell(cell, model.fields.get(header).map(|f| &f.ty));
            map.insert(header.clone(), val);
        }
        out.push(Value::Object(map));
    }
    Ok(out)
}

fn coerce_csv_cell(cell: &str, expected: Option<&FieldType>) -> Value {
    if cell.is_empty() {
        return Value::Null;
    }
    match expected {
        Some(FieldType::Integer) => cell
            .parse::<i64>()
            .map(|i| Value::Number(Number::from(i)))
            .unwrap_or_else(|_| Value::String(cell.to_string())),
        Some(FieldType::Float) => cell
            .parse::<f64>()
            .ok()
            .and_then(Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(cell.to_string())),
        Some(FieldType::Bool) => match cell {
            "true" | "TRUE" => Value::Bool(true),
            "false" | "FALSE" => Value::Bool(false),
            _ => Value::String(cell.to_string()),
        },
        Some(FieldType::Array(_) | FieldType::Object(_)) => {
            serde_json::from_str(cell).unwrap_or_else(|_| Value::String(cell.to_string()))
        }
        _ => Value::String(cell.to_string()),
    }
}
