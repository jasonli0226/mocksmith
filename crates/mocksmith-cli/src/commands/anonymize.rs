use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use clap::{Args, ValueEnum};
use serde::Serialize;
use serde_json::Value;
use tempfile::NamedTempFile;

use mocksmith_core::{
    AnonymizeOptions, Anonymizer, ColumnPlan, DEFAULT_PARQUET_ROW_GROUP_SIZE, DatasetStats,
    InferOptions, MAX_STDIN_PARQUET_BYTES, MocksmithError, OutputFormat, ParquetWriteOptions,
    Policy, RecordWriter, Result, Salt, SchemaInputFormat, create_dynamic_writer, create_reader,
    is_parquet_magic, parsers,
};

use crate::ExitStatus;
use crate::commands::{
    CliParquetCompression, ResolvedInput, build_parquet_write_options, resolve_input_aliases,
};
use crate::report::{CommandReport, ReportFormat, ReportMetrics};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum AnonymizeOutputFormat {
    #[default]
    Auto,
    Csv,
    Json,
    Jsonl,
    Parquet,
}

#[derive(Debug, Args)]
pub struct AnonymizeArgs {
    /// One or more input files (or '-' for stdin).
    #[arg(required = true)]
    pub inputs: Vec<String>,

    /// Path to a TOML anonymization policy (`policy.toml`).
    #[arg(long, conflicts_with = "auto")]
    pub policy: Option<PathBuf>,

    /// Best-effort automatic PII detection and anonymization (not recommended for production).
    #[arg(long, conflicts_with = "policy")]
    pub auto: bool,

    /// Bind explicit dataset alias (format: NAME=PATH).
    #[arg(long = "alias", value_name = "NAME=PATH")]
    pub aliases: Vec<String>,

    /// Environment variable containing the secret salt (UTF-8, >= 32 bytes unless --allow-weak-salt).
    #[arg(long, conflicts_with = "salt_file")]
    pub salt_env: Option<String>,

    /// File containing raw secret salt bytes (>= 32 bytes unless --allow-weak-salt).
    #[arg(long, conflicts_with = "salt_env")]
    pub salt_file: Option<PathBuf>,

    /// Allow salts shorter than 32 bytes or low-entropy salts (for local testing only).
    #[arg(long)]
    pub allow_weak_salt: bool,

    /// Enable salted in-memory collision detection & repair for all pseudonymized columns.
    #[arg(long)]
    pub verify_unique: bool,

    /// Single-file output destination (invalid with multiple inputs).
    #[arg(short, long, conflicts_with = "out_dir")]
    pub output: Option<PathBuf>,

    /// Output directory for one or more anonymized files.
    #[arg(long, conflicts_with = "output")]
    pub out_dir: Option<PathBuf>,

    /// Output serialization format (`auto` preserves each input's format).
    #[arg(short, long, value_enum, default_value_t = AnonymizeOutputFormat::Auto)]
    pub format: AnonymizeOutputFormat,

    /// Parquet compression codec when writing Parquet output (default: snappy).
    #[arg(long, value_enum, default_value_t = CliParquetCompression::Snappy)]
    pub parquet_compression: CliParquetCompression,

    /// Maximum rows per Parquet row group (1..=1048576, default: 65536).
    #[arg(long, default_value_t = DEFAULT_PARQUET_ROW_GROUP_SIZE)]
    pub parquet_row_group_size: usize,

    /// Optional hard cap on output bytes per file (exit 2 when exceeded).
    #[arg(long)]
    pub max_bytes: Option<u64>,

    /// Maximum rows sampled per file for `--auto` or `--dry-run` key discovery.
    #[arg(long, default_value_t = 10_000)]
    pub sample_rows: usize,

    /// Worker thread count for parallel stateless record transforms (default: all cores).
    #[arg(short = 'j', long)]
    pub jobs: Option<usize>,

    /// Validate policy, salt, and column coverage without writing output files.
    #[arg(long)]
    pub dry_run: bool,

    /// Diagnostic summary written to stderr (or --report-file).
    #[arg(long, value_enum, default_value_t = ReportFormat::None)]
    pub report: ReportFormat,

    /// Optional path to write the diagnostic report instead of stderr.
    #[arg(long)]
    pub report_file: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct FilePlanSummary {
    alias: String,
    input: String,
    output: String,
    format: String,
    columns: Vec<ColumnPlan>,
}

struct PreparedTarget {
    input: ResolvedInput,
    in_format: OutputFormat,
    out_format: OutputFormat,
    out_path: Option<PathBuf>,
}

pub fn run(args: AnonymizeArgs) -> Result<ExitStatus> {
    let start = Instant::now();
    let mut warnings: Vec<String> = Vec::new();

    if args.policy.is_none() && !args.auto {
        return Err(MocksmithError::InvalidArgument(
            "must specify either --policy <PATH> or --auto".to_string(),
        ));
    }
    if let Some(0) = args.jobs {
        return Err(MocksmithError::InvalidArgument(
            "--jobs must be at least 1".to_string(),
        ));
    }
    let parquet_options =
        build_parquet_write_options(args.parquet_compression, args.parquet_row_group_size)?;

    let resolved_inputs = resolve_input_aliases(&args.inputs, &args.aliases)?;

    if resolved_inputs.len() > 1 && args.output.is_some() {
        return Err(MocksmithError::InvalidArgument(
            "multiple input files cannot use --output <PATH>; use --out-dir <DIR>".to_string(),
        ));
    }
    if resolved_inputs.len() > 1 && args.out_dir.is_none() && !args.dry_run {
        return Err(MocksmithError::InvalidArgument(
            "multiple input files require --out-dir <DIR> (cannot use stdout or --output)"
                .to_string(),
        ));
    }

    // Load and validate optional salt upfront.
    let salt = load_salt(&args, &mut warnings)?;

    // Buffer stdin once if needed, enforcing MAX_STDIN_PARQUET_BYTES at allocation time for Parquet.
    #[cfg(feature = "parquet")]
    let stdin_shared: Option<bytes::Bytes> = if resolved_inputs.iter().any(|r| r.path == "-") {
        Some(bytes::Bytes::from(read_stdin_with_parquet_cap()?))
    } else {
        None
    };
    #[cfg(not(feature = "parquet"))]
    let stdin_shared: Option<Vec<u8>> = if resolved_inputs.iter().any(|r| r.path == "-") {
        Some(read_stdin_with_parquet_cap()?)
    } else {
        None
    };
    let stdin_slice: Option<&[u8]> = stdin_shared.as_deref();

    // Detect input/output formats and compute safe output paths.
    let targets = prepare_targets(&resolved_inputs, &args, stdin_slice)?;

    #[cfg(not(feature = "parquet"))]
    if targets
        .iter()
        .any(|t| t.in_format == OutputFormat::Parquet || t.out_format == OutputFormat::Parquet)
    {
        return Err(mocksmith_core::parquet_disabled_error());
    }

    // Load or infer policy.
    let policy = if let Some(policy_path) = &args.policy {
        let text = std::fs::read_to_string(policy_path).map_err(|e| {
            MocksmithError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to read policy '{}': {e}", policy_path.display()),
            ))
        })?;
        Policy::from_toml_str(&text)?
    } else {
        warnings.push(
            "--auto mode uses heuristic PII detection and is best-effort; use a human-reviewed policy.toml for production datasets. Note: keys appearing only beyond --sample-rows in heterogeneous JSON/JSONL inputs will fail closed during execution."
                .to_string(),
        );
        infer_auto_policy(&targets, args.sample_rows, stdin_shared.as_ref())?
    };

    // Enforce salt presence whenever pseudonymize or fpe is used (warn in dry-run, fail in execute).
    let needs_salt = policy.requires_salt();
    if needs_salt && salt.is_none() {
        if args.dry_run {
            warnings.push(
                "policy uses pseudonymize/fpe; provide --salt-env or --salt-file when executing without --dry-run"
                    .to_string(),
            );
        } else {
            return Err(MocksmithError::Policy(
                "policy uses pseudonymize/fpe, which requires a secret salt via --salt-env or --salt-file"
                    .to_string(),
            ));
        }
    }
    if args.verify_unique && policy.uses_fpe() && !policy.uses_pseudonymize() {
        warnings.push(
            "--verify-unique has no effect on strategy = \"fpe\" columns because FF1 is already strictly bijective"
                .to_string(),
        );
    }

    let mut anonymizer = Anonymizer::new(
        policy,
        salt,
        AnonymizeOptions {
            verify_unique: args.verify_unique,
            jobs: args.jobs,
            ..AnonymizeOptions::default()
        },
    )?;

    if args.dry_run {
        let (plan_summaries, bytes_written) = run_dry_run(
            &anonymizer,
            &targets,
            args.sample_rows,
            stdin_shared.as_ref(),
        )?;
        let report = CommandReport {
            report_version: "1",
            command: "anonymize",
            status: "ok",
            resolved_options: Some(serde_json::json!({
                "mode": if args.auto { "auto" } else { "policy" },
                "dry_run": true,
                "verify_unique": args.verify_unique,
                "jobs": args.jobs,
                "plan": plan_summaries,
            })),
            metrics: ReportMetrics {
                rows_emitted: 0,
                bytes_written,
                duration_ms: start.elapsed().as_millis() as u64,
            },
            validation: None,
            warnings,
        };
        report.write(args.report, args.report_file.as_deref())?;
        return Ok(ExitStatus::Ok);
    }

    // Execute sequentially in CLI `<INPUT...>` order so shared CollisionGuard is deterministic.
    // File targets write to sibling temp files and persist atomically only if ALL files succeed.
    let mut pending_persists: Vec<(NamedTempFile, PathBuf)> = Vec::new();
    let mut total_rows = 0u64;
    let mut total_bytes = 0u64;

    if let Some(dir) = &args.out_dir {
        std::fs::create_dir_all(dir)?;
    }

    for target in &targets {
        let (mut reader, in_arrow_schema) =
            open_record_reader_with_schema(target, stdin_shared.as_ref())?;

        // Prepare headers if output format is CSV (or CSV -> Parquet 0-row fallback).
        let mut buffered_first_batch: Option<Vec<Value>> = None;
        let csv_headers = if target.out_format == OutputFormat::Csv
            || (target.out_format == OutputFormat::Parquet && target.in_format == OutputFormat::Csv)
        {
            if let Some(in_headers) = reader.headers() {
                anonymizer.resolve_csv_output_headers(&target.input.alias, in_headers)?
            } else {
                let first = reader.read_batch(1)?;
                let discovered: Vec<String> = first
                    .first()
                    .and_then(|v| v.as_object())
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                buffered_first_batch = Some(first);
                anonymizer.resolve_csv_output_headers(&target.input.alias, &discovered)?
            }
        } else {
            Vec::new()
        };

        let mut chained_reader = PrefixedReader {
            prefix: buffered_first_batch.unwrap_or_default().into_iter(),
            inner: reader,
        };

        let stats = if let Some(dest) = &target.out_path {
            let parent = dest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            std::fs::create_dir_all(parent)?;
            let temp = NamedTempFile::new_in(parent)?;
            let handle = temp.as_file().try_clone()?;
            let writer = build_anonymize_writer(
                BufWriter::new(handle),
                target,
                &in_arrow_schema,
                anonymizer.policy(),
                csv_headers,
                args.max_bytes,
                &parquet_options,
                &mut warnings,
            )?;
            let stats =
                anonymizer.anonymize_stream(&target.input.alias, &mut chained_reader, writer)?;
            pending_persists.push((temp, dest.clone()));
            stats
        } else {
            let stdout = BufWriter::new(std::io::stdout());
            let writer = build_anonymize_writer(
                stdout,
                target,
                &in_arrow_schema,
                anonymizer.policy(),
                csv_headers,
                args.max_bytes,
                &parquet_options,
                &mut warnings,
            )?;
            anonymizer.anonymize_stream(&target.input.alias, &mut chained_reader, writer)?
        };

        total_rows += stats.rows_processed;
        total_bytes += stats.bytes_written;
    }

    // All inputs succeeded without error: atomically persist temp files to final paths.
    for (temp, dest) in pending_persists {
        temp.persist(&dest).map_err(|e| {
            MocksmithError::Io(std::io::Error::new(
                e.error.kind(),
                format!("failed to persist '{}': {}", dest.display(), e.error),
            ))
        })?;
    }

    let report = CommandReport {
        report_version: "1",
        command: "anonymize",
        status: "ok",
        resolved_options: Some(serde_json::json!({
            "mode": if args.auto { "auto" } else { "policy" },
            "dry_run": false,
            "verify_unique": args.verify_unique,
            "jobs": args.jobs,
            "files": targets.len(),
            "collisions_repaired": anonymizer.total_collisions_repaired(),
        })),
        metrics: ReportMetrics {
            rows_emitted: total_rows,
            bytes_written: total_bytes,
            duration_ms: start.elapsed().as_millis() as u64,
        },
        validation: None,
        warnings,
    };
    report.write(args.report, args.report_file.as_deref())?;

    Ok(ExitStatus::Ok)
}

fn load_salt(args: &AnonymizeArgs, warnings: &mut Vec<String>) -> Result<Option<Salt>> {
    if let Some(env_name) = &args.salt_env {
        let os_val = std::env::var_os(env_name).ok_or_else(|| {
            MocksmithError::Policy(format!("salt environment variable '{env_name}' is not set"))
        })?;
        let utf8 = os_val.to_str().ok_or_else(|| {
            MocksmithError::Policy(format!(
                "salt environment variable '{env_name}' is not valid UTF-8; use --salt-file for raw binary salts"
            ))
        })?;
        let (salt, warn) = Salt::from_bytes(utf8.as_bytes().to_vec(), args.allow_weak_salt)?;
        if let Some(w) = warn {
            warnings.push(w);
        }
        return Ok(Some(salt));
    }

    if let Some(path) = &args.salt_file {
        let bytes = std::fs::read(path).map_err(|e| {
            MocksmithError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to read salt file '{}': {e}", path.display()),
            ))
        })?;
        let (salt, warn) = Salt::from_bytes(bytes, args.allow_weak_salt)?;
        if let Some(w) = warn {
            warnings.push(w);
        }
        return Ok(Some(salt));
    }

    Ok(None)
}

fn prepare_targets(
    inputs: &[ResolvedInput],
    args: &AnonymizeArgs,
    stdin_buf: Option<&[u8]>,
) -> Result<Vec<PreparedTarget>> {
    let mut targets = Vec::with_capacity(inputs.len());
    let mut basename_counts: HashMap<String, usize> = HashMap::new();

    for r in inputs {
        if r.path != "-" {
            if let Some(name) = Path::new(&r.path).file_name().and_then(|n| n.to_str()) {
                *basename_counts.entry(name.to_string()).or_insert(0) += 1;
            }
        }
    }

    let mut resolved_out_paths: HashSet<PathBuf> = HashSet::new();
    let canonical_inputs: Vec<PathBuf> = inputs
        .iter()
        .filter(|r| r.path != "-")
        .filter_map(|r| normalize_path_for_compare(Path::new(&r.path)).ok())
        .collect();

    for r in inputs {
        let in_format = detect_input_format(r, stdin_buf)?;
        let out_format = match args.format {
            AnonymizeOutputFormat::Auto => in_format,
            AnonymizeOutputFormat::Csv => OutputFormat::Csv,
            AnonymizeOutputFormat::Json => OutputFormat::Json,
            AnonymizeOutputFormat::Jsonl => OutputFormat::Jsonl,
            AnonymizeOutputFormat::Parquet => OutputFormat::Parquet,
        };

        let out_path = if let Some(single) = &args.output {
            Some(single.clone())
        } else if let Some(dir) = &args.out_dir {
            let ext = format_extension(out_format);
            let filename = if r.path == "-" {
                format!("{}.{ext}", r.alias)
            } else {
                let base = Path::new(&r.path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&r.alias);
                let collides = basename_counts.get(base).copied().unwrap_or(0) > 1;
                if collides || out_format != in_format {
                    format!("{}.{ext}", r.alias)
                } else {
                    base.to_string()
                }
            };
            Some(dir.join(filename))
        } else {
            None
        };

        if let Some(dest) = &out_path {
            let norm_dest = normalize_path_for_compare(dest)?;
            if !resolved_out_paths.insert(norm_dest.clone()) {
                return Err(MocksmithError::InvalidArgument(format!(
                    "multiple inputs resolve to the same output path '{}'",
                    dest.display()
                )));
            }
            if canonical_inputs.iter().any(|inp| inp == &norm_dest) {
                return Err(MocksmithError::InvalidArgument(format!(
                    "refusing to overwrite input file in-place: '{}'",
                    dest.display()
                )));
            }
        }

        targets.push(PreparedTarget {
            input: r.clone(),
            in_format,
            out_format,
            out_path,
        });
    }

    Ok(targets)
}

fn detect_input_format(input: &ResolvedInput, stdin_buf: Option<&[u8]>) -> Result<OutputFormat> {
    if input.path != "-" {
        if let Some(ext) = Path::new(&input.path).extension().and_then(|e| e.to_str()) {
            match ext.to_ascii_lowercase().as_str() {
                "csv" => return Ok(OutputFormat::Csv),
                "jsonl" | "ndjson" => return Ok(OutputFormat::Jsonl),
                "json" => return Ok(OutputFormat::Json),
                "parquet" => return Ok(OutputFormat::Parquet),
                _ => {}
            }
        }
    }

    if input.path == "-" {
        if is_parquet_magic(stdin_buf.unwrap_or_default()) {
            return Ok(OutputFormat::Parquet);
        }
    } else {
        let mut f = File::open(&input.path).map_err(|e| {
            MocksmithError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to open '{}': {e}", input.path),
            ))
        })?;
        let mut magic = [0u8; 4];
        if f.read(&mut magic)? == 4 && is_parquet_magic(&magic) {
            return Ok(OutputFormat::Parquet);
        }
    }

    let first_non_ws = if input.path == "-" {
        stdin_buf
            .unwrap_or_default()
            .iter()
            .copied()
            .find(|b| !b.is_ascii_whitespace())
    } else {
        let mut f = File::open(&input.path).map_err(|e| {
            MocksmithError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to open '{}': {e}", input.path),
            ))
        })?;
        let mut buf = [0u8; 256];
        let mut found = None;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(b) = buf[..n].iter().copied().find(|b| !b.is_ascii_whitespace()) {
                found = Some(b);
                break;
            }
        }
        found
    };

    match first_non_ws {
        Some(b'[') => Ok(OutputFormat::Json),
        Some(b'{') => Ok(OutputFormat::Jsonl),
        _ => Ok(OutputFormat::Csv),
    }
}

#[cfg(feature = "parquet")]
type StdinShared = bytes::Bytes;
#[cfg(not(feature = "parquet"))]
type StdinShared = Vec<u8>;

#[cfg(feature = "parquet")]
type OptionalArrowSchema = Option<mocksmith_core::ArrowSchemaRef>;
#[cfg(not(feature = "parquet"))]
type OptionalArrowSchema = Option<()>;

fn read_stdin_with_parquet_cap() -> Result<Vec<u8>> {
    let mut stdin = std::io::stdin();
    let mut head = Vec::with_capacity(4);
    stdin.by_ref().take(4).read_to_end(&mut head)?;
    if is_parquet_magic(&head) {
        let mut buf = head;
        let remaining = (MAX_STDIN_PARQUET_BYTES as u64).saturating_sub(buf.len() as u64);
        stdin.by_ref().take(remaining + 1).read_to_end(&mut buf)?;
        if buf.len() > MAX_STDIN_PARQUET_BYTES {
            return Err(MocksmithError::InvalidArgument(format!(
                "stdin Parquet input exceeds {MAX_STDIN_PARQUET_BYTES} byte limit; pass a file path instead for O(batch) streaming"
            )));
        }
        Ok(buf)
    } else {
        let mut buf = head;
        stdin.read_to_end(&mut buf)?;
        Ok(buf)
    }
}

fn open_record_reader_with_schema(
    target: &PreparedTarget,
    stdin_buf: Option<&StdinShared>,
) -> Result<(Box<dyn mocksmith_core::RecordReader>, OptionalArrowSchema)> {
    if target.in_format == OutputFormat::Parquet {
        #[cfg(feature = "parquet")]
        {
            let reader = if target.input.path == "-" {
                mocksmith_core::ParquetRecordReader::from_shared_bytes(
                    stdin_buf.cloned().unwrap_or_default(),
                    mocksmith_core::anonymize::DEFAULT_BATCH_SIZE,
                )?
            } else {
                mocksmith_core::ParquetRecordReader::from_file(
                    Path::new(&target.input.path),
                    mocksmith_core::anonymize::DEFAULT_BATCH_SIZE,
                )?
            };
            let schema = reader.arrow_schema().clone();
            return Ok((Box::new(reader), Some(schema)));
        }
        #[cfg(not(feature = "parquet"))]
        {
            return Err(mocksmith_core::parquet_disabled_error());
        }
    }
    let reader = if target.input.path == "-" {
        let bytes = stdin_buf.map(|b| b[..].to_vec()).unwrap_or_default();
        create_reader(Cursor::new(bytes), target.in_format)?
    } else {
        let file = File::open(&target.input.path).map_err(|e| {
            MocksmithError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to open '{}': {e}", target.input.path),
            ))
        })?;
        create_reader(BufReader::new(file), target.in_format)?
    };
    Ok((reader, None))
}

fn infer_auto_policy(
    targets: &[PreparedTarget],
    sample_rows: usize,
    stdin_buf: Option<&StdinShared>,
) -> Result<Policy> {
    let opts = InferOptions {
        sample_rows,
        show_top_values: false,
    };
    let mut stats_list: Vec<(String, DatasetStats)> = Vec::with_capacity(targets.len());

    for target in targets {
        if target.in_format == OutputFormat::Parquet {
            #[cfg(feature = "parquet")]
            {
                let mut reader = if target.input.path == "-" {
                    mocksmith_core::ParquetRecordReader::from_shared_bytes(
                        stdin_buf.cloned().unwrap_or_default(),
                        mocksmith_core::anonymize::DEFAULT_BATCH_SIZE,
                    )?
                } else {
                    mocksmith_core::ParquetRecordReader::from_file(
                        Path::new(&target.input.path),
                        mocksmith_core::anonymize::DEFAULT_BATCH_SIZE,
                    )?
                };
                let stats =
                    mocksmith_core::infer_from_parquet(&mut reader, &target.input.path, &opts)?.1;
                stats_list.push((target.input.alias.clone(), stats));
                continue;
            }
            #[cfg(not(feature = "parquet"))]
            {
                return Err(mocksmith_core::parquet_disabled_error());
            }
        }
        let sample_text = read_sample_text(target, sample_rows, stdin_buf.map(|b| &b[..]))?;
        let fmt = match target.in_format {
            OutputFormat::Csv => SchemaInputFormat::Csv,
            OutputFormat::Json => SchemaInputFormat::Json,
            OutputFormat::Jsonl => SchemaInputFormat::Jsonl,
            OutputFormat::Sql | OutputFormat::Parquet => {
                return Err(MocksmithError::InvalidArgument(
                    "SQL format is not supported as an anonymize input".to_string(),
                ));
            }
        };
        let path_opt = if target.input.path == "-" {
            None
        } else {
            Some(Path::new(&target.input.path))
        };
        let (_, stats_opt) = parsers::load_schema(&sample_text, fmt, path_opt, &opts)?;
        let stats = stats_opt.ok_or_else(|| {
            MocksmithError::InvalidArgument(format!(
                "could not infer dataset columns for '{}'",
                target.input.path
            ))
        })?;
        stats_list.push((target.input.alias.clone(), stats));
    }

    let refs: Vec<(String, &DatasetStats)> =
        stats_list.iter().map(|(a, s)| (a.clone(), s)).collect();
    Policy::from_dataset_stats(&refs)
}

fn read_sample_text(
    target: &PreparedTarget,
    sample_rows: usize,
    stdin_buf: Option<&[u8]>,
) -> Result<String> {
    if target.input.path == "-" {
        let bytes = stdin_buf.unwrap_or_default();
        return String::from_utf8(bytes.to_vec()).map_err(|_| MocksmithError::DataParse {
            record_index: 0,
            message: "stdin input is not valid UTF-8".to_string(),
        });
    }

    // For CSV files, sample up to sample_rows logical CSV records (preserving multi-line quoted cells).
    if target.in_format == OutputFormat::Csv && sample_rows > 0 {
        let mut rdr = csv::ReaderBuilder::new()
            .has_headers(true)
            .from_path(&target.input.path)
            .map_err(|e| map_sample_csv_err(e, 0))?;
        let mut wtr = csv::Writer::from_writer(Vec::new());
        let headers = rdr.headers().map_err(|e| map_sample_csv_err(e, 0))?.clone();
        wtr.write_record(&headers)
            .map_err(|e| map_sample_csv_err(e, 0))?;
        for (idx, rec) in rdr.records().take(sample_rows).enumerate() {
            let row = rec.map_err(|e| map_sample_csv_err(e, idx))?;
            wtr.write_record(&row)
                .map_err(|e| map_sample_csv_err(e, idx))?;
        }
        let bytes = wtr
            .into_inner()
            .map_err(|e| MocksmithError::Io(e.into_error()))?;
        return String::from_utf8(bytes).map_err(|_| MocksmithError::DataParse {
            record_index: 0,
            message: "CSV sample is not valid UTF-8".to_string(),
        });
    }

    // For JSONL files, read only up to sample_rows non-empty lines rather than the entire file.
    if target.in_format == OutputFormat::Jsonl && sample_rows > 0 {
        let file = File::open(&target.input.path)?;
        let mut reader = BufReader::new(file);
        let mut out = String::new();
        let mut line = String::new();
        let mut count = 0usize;
        while count < sample_rows {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            if !line.trim().is_empty() {
                out.push_str(&line);
                count += 1;
            }
        }
        return Ok(out);
    }

    std::fs::read_to_string(&target.input.path).map_err(MocksmithError::Io)
}

fn run_dry_run(
    anonymizer: &Anonymizer,
    targets: &[PreparedTarget],
    sample_rows: usize,
    stdin_buf: Option<&StdinShared>,
) -> Result<(Vec<FilePlanSummary>, u64)> {
    let mut summaries = Vec::with_capacity(targets.len());
    let mut rendered = String::new();
    let mut saw_schemaless = false;

    for target in targets {
        let columns: Vec<String> = if target.in_format == OutputFormat::Parquet {
            #[cfg(feature = "parquet")]
            {
                let arrow_schema = if target.input.path == "-" {
                    mocksmith_core::read_parquet_arrow_schema_from_shared_bytes(
                        stdin_buf.cloned().unwrap_or_default(),
                    )?
                } else {
                    mocksmith_core::read_parquet_arrow_schema_from_file(Path::new(
                        &target.input.path,
                    ))?
                };
                if target.out_format == OutputFormat::Parquet {
                    // Also validate nested Struct/List derivation upfront in dry-run
                    let _ = mocksmith_core::derive_output_arrow_schema(
                        &arrow_schema,
                        &target.input.alias,
                        anonymizer.policy(),
                    )?;
                }
                arrow_schema
                    .fields()
                    .iter()
                    .map(|f| f.name().clone())
                    .collect()
            }
            #[cfg(not(feature = "parquet"))]
            {
                return Err(mocksmith_core::parquet_disabled_error());
            }
        } else {
            let (mut reader, _) = open_record_reader_with_schema(target, stdin_buf)?;
            if let Some(headers) = reader.headers() {
                headers.to_vec()
            } else {
                saw_schemaless = true;
                let mut seen = HashSet::new();
                let mut cols = Vec::new();
                let limit = sample_rows.max(1);
                for _ in 0..limit {
                    let Some(rec) = reader.next_record()? else {
                        break;
                    };
                    if let Some(obj) = rec.as_object() {
                        let mut path = Vec::new();
                        validate_sampled_object_keys(
                            anonymizer.policy(),
                            &target.input.alias,
                            obj,
                            &mut path,
                        )?;
                        for k in obj.keys() {
                            if seen.insert(k.clone()) {
                                cols.push(k.clone());
                            }
                        }
                    }
                }
                cols
            }
        };

        let col_plans = anonymizer.plan_columns(&target.input.alias, &columns)?;
        let out_desc = target
            .out_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| {
                if targets.len() > 1 {
                    "<dry-run: --out-dir required for execution>".to_string()
                } else {
                    "stdout".to_string()
                }
            });
        let fmt_name = format_extension(target.out_format).to_string();

        rendered.push_str(&format!(
            "Dry-run plan: alias={} input={} -> output={} (format={})\n",
            target.input.alias, target.input.path, out_desc, fmt_name
        ));
        for cp in &col_plans {
            let ns = cp
                .namespace
                .as_deref()
                .map(|n| format!(" namespace={n}"))
                .unwrap_or_default();
            let sem = cp
                .semantic
                .as_deref()
                .map(|s| format!(" semantic={s}"))
                .unwrap_or_default();
            let uniq = if cp.unique { " unique=true" } else { "" };
            let bij = if cp.bijective { " bijective=true" } else { "" };
            rendered.push_str(&format!(
                "  - {:<24} strategy={:<14}{}{}{}{}\n",
                cp.column, cp.strategy, ns, sem, uniq, bij
            ));
        }

        summaries.push(FilePlanSummary {
            alias: target.input.alias.clone(),
            input: target.input.path.clone(),
            output: out_desc,
            format: fmt_name,
            columns: col_plans,
        });
    }

    if saw_schemaless {
        rendered.push_str(
            "Note: for schema-less JSON/JSONL inputs, keys appearing beyond sampled records are verified fail-closed during execution.\n",
        );
    }

    let mut stdout = std::io::stdout();
    stdout.write_all(rendered.as_bytes())?;
    Ok((summaries, rendered.len() as u64))
}

fn validate_sampled_object_keys(
    policy: &Policy,
    alias: &str,
    map: &serde_json::Map<String, Value>,
    path_segments: &mut Vec<String>,
) -> Result<()> {
    for (key, val) in map {
        path_segments.push(key.clone());
        let field_path = path_segments.join(".");
        if !policy.has_direct_rule(alias, &field_path)
            && policy.has_nested_rules(alias, &field_path)
        {
            if let Value::Object(child) = val {
                validate_sampled_object_keys(policy, alias, child, path_segments)?;
            }
        } else {
            let _ = policy.resolve_field(alias, &field_path)?;
        }
        path_segments.pop();
    }
    Ok(())
}

fn map_sample_csv_err(err: csv::Error, record_index: usize) -> MocksmithError {
    let summary = match err.kind() {
        csv::ErrorKind::UnequalLengths { .. } => "unequal column count",
        csv::ErrorKind::Utf8 { .. } => "invalid UTF-8 sequence",
        csv::ErrorKind::Io(_) => return MocksmithError::Io(std::io::Error::other("CSV I/O error")),
        _ => "malformed CSV syntax",
    };
    MocksmithError::DataParse {
        record_index,
        message: format!("failed to sample CSV: {summary}"),
    }
}

fn format_extension(fmt: OutputFormat) -> &'static str {
    match fmt {
        OutputFormat::Csv => "csv",
        OutputFormat::Json => "json",
        OutputFormat::Jsonl => "jsonl",
        OutputFormat::Sql => "sql",
        OutputFormat::Parquet => "parquet",
    }
}

#[allow(clippy::too_many_arguments)]
fn build_anonymize_writer<W: Write + Send + 'static>(
    writer: W,
    target: &PreparedTarget,
    in_arrow_schema: &OptionalArrowSchema,
    policy: &Policy,
    csv_headers: Vec<String>,
    max_bytes: Option<u64>,
    parquet_options: &ParquetWriteOptions,
    warnings: &mut Vec<String>,
) -> Result<Box<dyn RecordWriter>> {
    if target.out_format != OutputFormat::Parquet {
        return create_dynamic_writer(writer, target.out_format, csv_headers, max_bytes);
    }

    #[cfg(feature = "parquet")]
    {
        if target.in_format == OutputFormat::Parquet {
            let in_schema = in_arrow_schema.as_ref().ok_or_else(|| {
                MocksmithError::Io(std::io::Error::other(
                    "missing Arrow schema for Parquet input",
                ))
            })?;
            let (out_schema, derive_warnings) =
                mocksmith_core::derive_output_arrow_schema(in_schema, &target.input.alias, policy)?;
            warnings.extend(derive_warnings);
            return mocksmith_core::create_parquet_writer_from_arrow_schema(
                writer,
                out_schema,
                parquet_options,
                max_bytes,
            );
        }

        let csv_fallback = if target.in_format == OutputFormat::Csv {
            Some(csv_headers)
        } else {
            None
        };
        Ok(Box::new(DeferredParquetWriter {
            sink: Some(writer),
            inner: None,
            buffer: Vec::with_capacity(parquet_options.batch_size.clamp(1, 1024)),
            csv_headers: csv_fallback,
            options: parquet_options.clone(),
            max_bytes,
        }))
    }
    #[cfg(not(feature = "parquet"))]
    {
        let _ = (
            writer,
            target,
            in_arrow_schema,
            policy,
            csv_headers,
            max_bytes,
            parquet_options,
            warnings,
        );
        Err(mocksmith_core::parquet_disabled_error())
    }
}

#[cfg(feature = "parquet")]
struct DeferredParquetWriter<W: Write + Send + 'static> {
    sink: Option<W>,
    inner: Option<Box<dyn RecordWriter>>,
    buffer: Vec<Value>,
    csv_headers: Option<Vec<String>>,
    options: ParquetWriteOptions,
    max_bytes: Option<u64>,
}

#[cfg(feature = "parquet")]
impl<W: Write + Send + 'static> DeferredParquetWriter<W> {
    fn initialize_writer(&mut self) -> Result<()> {
        if self.inner.is_some() {
            return Ok(());
        }
        let schema = mocksmith_core::infer_arrow_schema_from_records(
            &self.buffer,
            self.csv_headers.as_deref(),
        )?;
        let sink = self.sink.take().ok_or_else(|| {
            MocksmithError::Io(std::io::Error::other(
                "Parquet output sink already consumed",
            ))
        })?;
        let mut w = mocksmith_core::create_parquet_writer_from_arrow_schema(
            sink,
            schema,
            &self.options,
            self.max_bytes,
        )?;
        for rec in self.buffer.drain(..) {
            w.write_record(&rec)?;
        }
        self.inner = Some(w);
        Ok(())
    }
}

#[cfg(feature = "parquet")]
impl<W: Write + Send + 'static> RecordWriter for DeferredParquetWriter<W> {
    fn write_record(&mut self, record: &Value) -> Result<()> {
        if let Some(w) = &mut self.inner {
            return w.write_record(record);
        }
        self.buffer.push(record.clone());
        if self.buffer.len() >= self.options.batch_size.max(1) {
            self.initialize_writer()?;
        }
        Ok(())
    }

    fn finish(mut self: Box<Self>) -> Result<u64> {
        self.initialize_writer()?;
        self.inner
            .take()
            .expect("Parquet writer initialized")
            .finish()
    }
}

fn normalize_path_for_compare(path: &Path) -> Result<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Ok(canon);
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    if let (Some(parent), Some(name)) = (abs.parent(), abs.file_name()) {
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            return Ok(canon_parent.join(name));
        }
    }
    Ok(abs)
}

struct PrefixedReader {
    prefix: std::vec::IntoIter<Value>,
    inner: Box<dyn mocksmith_core::RecordReader>,
}

impl mocksmith_core::RecordReader for PrefixedReader {
    fn headers(&self) -> Option<&[String]> {
        self.inner.headers()
    }

    fn next_record(&mut self) -> Result<Option<Value>> {
        if let Some(v) = self.prefix.next() {
            return Ok(Some(v));
        }
        self.inner.next_record()
    }
}
