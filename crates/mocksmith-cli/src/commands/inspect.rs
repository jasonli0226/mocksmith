use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

use clap::{Args, ValueEnum};
use serde::Serialize;

use mocksmith_core::{
    DatasetStats, InferOptions, MocksmithError, Policy, SchemaInputFormat, parsers,
};

use crate::ExitStatus;
use crate::commands::{
    InputSource, input_source_into_text, is_parquet_source, open_input_source,
    resolve_input_aliases,
};
use crate::report::{CommandReport, ReportFormat, ReportMetrics};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum InspectFormat {
    #[default]
    Auto,
    Csv,
    Json,
    Jsonl,
    Parquet,
}

impl From<InspectFormat> for SchemaInputFormat {
    fn from(value: InspectFormat) -> Self {
        match value {
            InspectFormat::Auto => Self::Auto,
            InspectFormat::Csv => Self::Csv,
            InspectFormat::Json => Self::Json,
            InspectFormat::Jsonl => Self::Jsonl,
            InspectFormat::Parquet => Self::Parquet,
        }
    }
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    /// One or more input files (or '-' for stdin).
    #[arg(required = true)]
    pub inputs: Vec<String>,

    /// Explicit input dataset format.
    #[arg(short, long, value_enum, default_value_t = InspectFormat::Auto)]
    pub format: InspectFormat,

    /// Override dataset alias for policy emission (format: NAME=PATH).
    #[arg(long = "alias", value_name = "NAME=PATH")]
    pub aliases: Vec<String>,

    /// Maximum rows sampled per file.
    #[arg(long, default_value_t = 10_000)]
    pub sample_rows: usize,

    /// Opt-in to display top frequent values for non-PII columns ONLY.
    #[arg(long)]
    pub show_top_values: bool,

    /// Emit a fail-closed starter `policy.toml` (zero raw dataset values) to PATH.
    #[arg(long)]
    pub emit_policy: Option<PathBuf>,

    /// Exit with code 4 if any column triggers a PII detector.
    #[arg(long)]
    pub fail_on_pii: bool,

    /// Emit versioned machine-readable JSON (`report_version: "1"`) to stdout.
    #[arg(long)]
    pub json: bool,

    /// Optional diagnostic summary written to stderr (or --report-file).
    #[arg(long, value_enum, default_value_t = ReportFormat::None)]
    pub report: ReportFormat,

    /// Optional path to write the diagnostic report instead of stderr.
    #[arg(long)]
    pub report_file: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct InspectOutput {
    report_version: &'static str,
    has_pii: bool,
    files: Vec<DatasetStats>,
}

pub fn run(args: InspectArgs) -> std::result::Result<ExitStatus, MocksmithError> {
    let start = Instant::now();

    let resolved_inputs = if args.emit_policy.is_some() || !args.aliases.is_empty() {
        Some(resolve_input_aliases(&args.inputs, &args.aliases)?)
    } else {
        let stdin_count = args.inputs.iter().filter(|i| i.as_str() == "-").count();
        if stdin_count > 1 {
            return Err(MocksmithError::InvalidArgument(
                "stdin ('-') may only be specified once".to_string(),
            ));
        }
        None
    };

    let infer_opts = InferOptions {
        sample_rows: args.sample_rows,
        show_top_values: args.show_top_values,
    };

    let mut files = Vec::with_capacity(args.inputs.len());
    let mut total_rows = 0u64;

    for input_path in &args.inputs {
        let source = open_input_source(input_path)?;
        let stats = if is_parquet_source(&source, args.format == InspectFormat::Parquet)? {
            let loaded = match source {
                InputSource::File(p) => parsers::load_schema_from_parquet_file(&p, &infer_opts)?,
                InputSource::Stdin(bytes) => {
                    parsers::load_schema_from_parquet_bytes(bytes, "stdin", &infer_opts)?
                }
            };
            loaded.stats.ok_or_else(|| {
                MocksmithError::InvalidArgument(
                    "inspect requires a data file (csv, json, jsonl, or parquet)".to_string(),
                )
            })?
        } else {
            let (content, path_buf) = input_source_into_text(source)?;
            let path_opt = path_buf.as_deref();
            let requested_fmt: SchemaInputFormat = args.format.into();
            let resolved = requested_fmt.resolve(path_opt, &content);
            let fmt_for_inspect = match resolved {
                SchemaInputFormat::JsonSchema => SchemaInputFormat::Json,
                other => other,
            };
            let (_, stats_opt) =
                parsers::load_schema(&content, fmt_for_inspect, path_opt, &infer_opts)?;
            stats_opt.ok_or_else(|| {
                MocksmithError::InvalidArgument(
                    "inspect requires a data file (csv, json, jsonl, or parquet)".to_string(),
                )
            })?
        };
        total_rows += stats.rows_scanned;
        files.push(stats);
    }

    if let Some(policy_path) = &args.emit_policy {
        let resolved_list = resolved_inputs.as_ref().expect("resolved aliases");
        let pairs: Vec<(String, &DatasetStats)> = resolved_list
            .iter()
            .zip(files.iter())
            .map(|(r, s)| (r.alias.clone(), s))
            .collect();
        let policy = Policy::from_dataset_stats(&pairs)?;
        let rendered_toml = policy.to_toml_string_with_header()?;
        if let Some(parent) = policy_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(policy_path, rendered_toml)?;
    }

    let has_pii = files.iter().any(DatasetStats::has_pii);
    let mut stdout = std::io::stdout();
    let bytes_written = if args.json {
        let payload = InspectOutput {
            report_version: "1",
            has_pii,
            files,
        };
        let rendered = format!("{}\n", serde_json::to_string_pretty(&payload)?);
        stdout.write_all(rendered.as_bytes())?;
        rendered.len() as u64
    } else {
        let mut buf = String::new();
        for f in &files {
            buf.push_str(&format!(
                "File: {} (format={}, rows_scanned={})\n",
                f.path, f.format, f.rows_scanned
            ));
            for col in &f.columns {
                let pii_str = match col.detected_pii {
                    Some(k) => format!("{} ({:.0}%)", k.as_str(), col.confidence * 100.0),
                    None => "none".to_string(),
                };
                buf.push_str(&format!(
                    "  - {:<24} type={:<10} null_ratio={:<6.3} distinct={:<6} pii={}\n",
                    col.name, col.inferred_type, col.null_ratio, col.distinct_count, pii_str
                ));
            }
        }
        stdout.write_all(buf.as_bytes())?;
        buf.len() as u64
    };

    let report = CommandReport {
        report_version: "1",
        command: "inspect",
        status: if args.fail_on_pii && has_pii {
            "pii_detected"
        } else {
            "ok"
        },
        resolved_options: args
            .emit_policy
            .as_ref()
            .map(|p| serde_json::json!({ "emit_policy": p.display().to_string() })),
        metrics: ReportMetrics {
            rows_emitted: total_rows,
            bytes_written,
            duration_ms: start.elapsed().as_millis() as u64,
        },
        validation: None,
        warnings: Vec::new(),
    };
    report.write(args.report, args.report_file.as_deref())?;

    if args.fail_on_pii && has_pii {
        Ok(ExitStatus::PiiDetected)
    } else {
        Ok(ExitStatus::Ok)
    }
}
