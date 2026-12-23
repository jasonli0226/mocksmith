use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::time::Instant;

use clap::{Args, ValueEnum};
use serde_json::json;

use mocksmith_core::{
    GenerateOptions, Generator, InferOptions, MocksmithError, OutputFormat, Profile, SeedSource,
    create_writer, parsers, validate_record,
};

use crate::ExitStatus;
use crate::commands::{CliSchemaType, read_text_input};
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
pub enum CliOutputFormat {
    Json,
    #[default]
    Jsonl,
    Csv,
}

impl From<CliOutputFormat> for OutputFormat {
    fn from(value: CliOutputFormat) -> Self {
        match value {
            CliOutputFormat::Json => Self::Json,
            CliOutputFormat::Jsonl => Self::Jsonl,
            CliOutputFormat::Csv => Self::Csv,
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

    /// Number of records to generate (defaults to 10, or full boundary suite for edge-cases).
    #[arg(short = 'n', long)]
    pub rows: Option<usize>,

    /// Safety cap on maximum generated rows (0 disables cap).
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

    /// Output serialization format.
    #[arg(short, long, value_enum, default_value_t = CliOutputFormat::Jsonl)]
    pub format: CliOutputFormat,

    /// Destination file path (defaults to stdout).
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Validate every generated record against the parsed schema IR.
    #[arg(long)]
    pub validate: bool,

    /// Diagnostic report format written to stderr (or --report-file).
    #[arg(long, value_enum, default_value_t = ReportFormat::None)]
    pub report: ReportFormat,

    /// Optional path to write the diagnostic report instead of stderr.
    #[arg(long)]
    pub report_file: Option<PathBuf>,
}

pub fn run(args: GenerateArgs) -> std::result::Result<ExitStatus, MocksmithError> {
    let start = Instant::now();
    let (content, path_opt) = read_text_input(&args.schema)?;
    let (schema, inferred_stats) = parsers::load_schema(
        &content,
        args.schema_type.into(),
        path_opt,
        &InferOptions::default(),
    )?;

    let seed_was_default = args.seed.is_none();
    let seed = args.seed.unwrap_or(42);
    let profile: Profile = args.profile.into();
    let output_format: OutputFormat = args.format.into();

    let mut options = GenerateOptions::default()
        .seed_source(SeedSource::Seeded(seed))
        .profile(profile);
    if let Some(stats) = &inferred_stats {
        options = options.hints(stats.to_generation_hints());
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
    let writer: Box<dyn Write> = match &args.output {
        Some(path) => Box::new(BufWriter::new(File::create(path)?)),
        None => Box::new(BufWriter::new(std::io::stdout())),
    };
    let mut record_writer = create_writer(writer, output_format, &model, profile, args.max_bytes)?;

    const MAX_SAMPLE_VIOLATIONS: usize = 20;
    let mut violation_count = 0usize;
    let mut sample_violations = Vec::new();
    for idx in 0..rows_to_emit {
        let record = generator.next_record()?;
        if args.validate {
            let viols = validate_record(&record, &schema, idx);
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
    let duration_ms = start.elapsed().as_millis() as u64;

    let mut warnings = Vec::new();
    if seed_was_default {
        warnings.push("using default --seed 42; pass --seed explicitly for clarity".to_string());
    }

    let status = if args.validate && violation_count > 0 {
        "validation_failed"
    } else {
        "ok"
    };

    if args.validate
        && violation_count > 0
        && args.report == ReportFormat::None
        && args.report_file.is_none()
    {
        eprintln!(
            "validation failed: {violation_count} violation(s) (showing first {}):",
            sample_violations.len()
        );
        for v in &sample_violations {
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
        resolved_options: Some(json!({
            "seed": seed,
            "seed_was_default": seed_was_default,
            "profile": profile,
            "rows_requested": rows_to_emit,
            "format": output_format,
        })),
        metrics: ReportMetrics {
            rows_emitted: rows_to_emit as u64,
            bytes_written,
            duration_ms,
        },
        validation: Some(ValidationSummary {
            enabled: args.validate,
            violations: violation_count,
            sample_violations,
        }),
        warnings,
    };
    report.write(args.report, args.report_file.as_deref())?;

    if args.validate && violation_count > 0 {
        Ok(ExitStatus::ValidationFailed)
    } else {
        Ok(ExitStatus::Ok)
    }
}
