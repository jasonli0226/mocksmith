use std::io::Write;
use std::path::Path;

use clap::{Args, ValueEnum};
use serde::Serialize;

use mocksmith_core::{
    InferOptions, LoadSchemaOptions, MocksmithError, OutputFormat, SchemaInputFormat, SqlDialect,
    Violation, parse_records_for_validation, parsers, sniff_data_format, validate_record,
};

use crate::ExitStatus;
use crate::commands::{
    input_source_into_text, is_parquet_source, open_input_source, read_text_input,
};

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
    Parquet,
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

    /// Path to dataset file (JSON, JSONL, CSV, or Parquet), or '-' for stdin.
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

    let data_source = open_input_source(&args.input)?;
    let mut all_violations = Vec::new();
    let mut total_violations = 0usize;
    let records_checked: usize;

    if is_parquet_source(&data_source, args.format == DataFormat::Parquet)? {
        #[cfg(feature = "parquet")]
        {
            use crate::commands::InputSource;
            use mocksmith_core::{ParquetRecordReader, RecordReader};
            let mut reader = match data_source {
                InputSource::File(p) => ParquetRecordReader::from_file(
                    &p,
                    mocksmith_core::anonymize::DEFAULT_BATCH_SIZE,
                )?,
                InputSource::Stdin(bytes) => ParquetRecordReader::from_bytes(
                    bytes,
                    mocksmith_core::anonymize::DEFAULT_BATCH_SIZE,
                )?,
            };
            let mut idx = 0usize;
            while let Some(rec) = reader.next_record()? {
                let viols = validate_record(&rec, &schema, idx);
                total_violations += viols.len();
                for v in viols {
                    if all_violations.len() < args.max_errors {
                        all_violations.push(v);
                    }
                }
                idx += 1;
            }
            records_checked = idx;
        }
        #[cfg(not(feature = "parquet"))]
        {
            return Err(mocksmith_core::parquet_disabled_error());
        }
    } else {
        let (data_text, data_path_buf) = input_source_into_text(data_source)?;
        let format = resolve_data_format(args.format, data_path_buf.as_deref(), &data_text);
        let records = parse_records_for_validation(&data_text, format, root_model)?;
        records_checked = records.len();
        for (idx, rec) in records.iter().enumerate() {
            let viols = validate_record(rec, &schema, idx);
            total_violations += viols.len();
            for v in viols {
                if all_violations.len() < args.max_errors {
                    all_violations.push(v);
                }
            }
        }
    }

    let valid = total_violations == 0;
    let mut stdout = std::io::stdout();
    if args.json {
        let payload = ValidateOutput {
            report_version: "1",
            valid,
            records_checked,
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
            records_checked
        )?;
    } else {
        writeln!(
            stdout,
            "FAILED: {} violation(s) across {} record(s):",
            total_violations, records_checked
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

fn resolve_data_format(fmt: DataFormat, path: Option<&Path>, content: &str) -> OutputFormat {
    match fmt {
        DataFormat::Auto => sniff_data_format(content, path),
        DataFormat::Json => OutputFormat::Json,
        DataFormat::Jsonl => OutputFormat::Jsonl,
        DataFormat::Csv => OutputFormat::Csv,
        DataFormat::Parquet => OutputFormat::Parquet,
    }
}
