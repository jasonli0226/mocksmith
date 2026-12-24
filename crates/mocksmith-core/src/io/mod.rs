pub mod csv;
pub mod json;
pub mod parquet;
pub mod reader;
pub mod sql;

#[cfg(feature = "parquet")]
pub use parquet::{
    ArrowSchemaRef, ParquetRecordReader, ParquetRecordWriter, create_parquet_writer,
    create_parquet_writer_from_arrow_schema, derive_output_arrow_schema,
    infer_arrow_schema_from_records, infer_from_parquet, model_to_arrow_schema,
    read_parquet_arrow_schema_from_bytes, read_parquet_arrow_schema_from_file,
    read_parquet_arrow_schema_from_shared_bytes, validate_parquet_write_options,
};
pub use parquet::{
    DEFAULT_PARQUET_ROW_GROUP_SIZE, MAX_PARQUET_ROW_GROUP_SIZE, MAX_STDIN_PARQUET_BYTES,
    ParquetCompression, ParquetWriteOptions, parquet_disabled_error,
};
pub use reader::{
    RecordReader, create_reader, is_parquet_magic, sniff_data_format, sniff_data_format_bytes,
};
pub use sql::{MultiTableJsonWriter, MultiTableSqlWriter, SqlInsertWriter, SqlWriterOptions};

use std::fmt;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{MocksmithError, Result};
use crate::generator::Profile;
use crate::ir::ModelSchema;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    Json,
    #[default]
    Jsonl,
    Csv,
    Sql,
    Parquet,
}

/// Typed I/O payload error emitted by [`LimitedWriter`] when `--max-bytes` is exceeded.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ByteLimitIoError {
    pub(crate) limit: u64,
}

impl fmt::Display for ByteLimitIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "output exceeded --max-bytes limit ({} bytes)",
            self.limit
        )
    }
}

impl std::error::Error for ByteLimitIoError {}

/// Counting wrapper enforcing optional `--max-bytes` limits.
pub(crate) struct LimitedWriter<W: Write> {
    inner: W,
    written: u64,
    max_bytes: Option<u64>,
    limit_exceeded: Arc<AtomicBool>,
}

impl<W: Write> LimitedWriter<W> {
    pub(crate) fn new(inner: W, max_bytes: Option<u64>) -> Self {
        Self {
            inner,
            written: 0,
            max_bytes,
            limit_exceeded: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(crate) fn bytes_written(&self) -> u64 {
        self.written
    }

    #[cfg(feature = "parquet")]
    pub(crate) fn exceeded_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.limit_exceeded)
    }
}

impl<W: Write> Write for LimitedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.written.saturating_add(buf.len() as u64);
        if let Some(limit) = self.max_bytes {
            if next > limit {
                self.limit_exceeded.store(true, Ordering::Release);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::FileTooLarge,
                    ByteLimitIoError { limit },
                ));
            }
        }
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Streaming record writer abstraction.
pub trait RecordWriter {
    fn write_record(&mut self, record: &Value) -> Result<()>;
    fn finish(self: Box<Self>) -> Result<u64>;
}

/// Create a streaming [`RecordWriter`] for the requested format (uses default SQL options when `format == Sql`).
pub fn create_writer<W: Write + 'static>(
    writer: W,
    format: OutputFormat,
    model: &ModelSchema,
    profile: Profile,
    max_bytes: Option<u64>,
) -> Result<Box<dyn RecordWriter>> {
    create_writer_with_sql(
        writer,
        format,
        model,
        profile,
        max_bytes,
        &SqlWriterOptions::default(),
    )
}

/// Create a streaming [`RecordWriter`] with explicit SQL dialect/table/batch options.
pub fn create_writer_with_sql<W: Write + 'static>(
    writer: W,
    format: OutputFormat,
    model: &ModelSchema,
    profile: Profile,
    max_bytes: Option<u64>,
    sql_options: &SqlWriterOptions,
) -> Result<Box<dyn RecordWriter>> {
    let limited = LimitedWriter::new(writer, max_bytes);
    match format {
        OutputFormat::Json => Ok(Box::new(json::JsonArrayWriter::new(limited)?)),
        OutputFormat::Jsonl => Ok(Box::new(json::JsonlWriter::new(limited))),
        OutputFormat::Csv => Ok(Box::new(csv::CsvRecordWriter::new(
            limited, model, profile,
        )?)),
        OutputFormat::Sql => Ok(Box::new(sql::SqlInsertWriter::new(
            limited,
            model,
            profile,
            sql_options,
        )?)),
        OutputFormat::Parquet => Err(MocksmithError::InvalidArgument(
            "Parquet writers require create_parquet_writer() with a Send binary sink".to_string(),
        )),
    }
}

/// Create a streaming [`RecordWriter`] using explicit CSV headers (used by `anonymize`).
pub fn create_dynamic_writer<W: Write + 'static>(
    writer: W,
    format: OutputFormat,
    headers: Vec<String>,
    max_bytes: Option<u64>,
) -> Result<Box<dyn RecordWriter>> {
    let limited = LimitedWriter::new(writer, max_bytes);
    match format {
        OutputFormat::Json => Ok(Box::new(json::JsonArrayWriter::new(limited)?)),
        OutputFormat::Jsonl => Ok(Box::new(json::JsonlWriter::new(limited))),
        OutputFormat::Csv => Ok(Box::new(csv::CsvRecordWriter::with_headers(
            limited, headers,
        )?)),
        OutputFormat::Sql => Err(MocksmithError::InvalidArgument(
            "SQL output format is not supported by anonymize".to_string(),
        )),
        OutputFormat::Parquet => Err(MocksmithError::InvalidArgument(
            "Parquet writers require create_parquet_writer_from_arrow_schema() with a Send binary sink".to_string(),
        )),
    }
}

/// Validate that a table/dataset name produces a safe single-segment filename under `--out-dir`
/// across POSIX and Windows filesystems.
pub fn validate_safe_output_stem(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.chars().any(|c| c.is_control())
    {
        return Err(MocksmithError::InvalidArgument(format!(
            "unsafe output filename stem '{name}' for --out-dir"
        )));
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    const WINDOWS_RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if WINDOWS_RESERVED.contains(&stem.as_str()) {
        return Err(MocksmithError::InvalidArgument(format!(
            "table name '{name}' conflicts with a reserved OS device filename in --out-dir"
        )));
    }
    Ok(())
}

pub(crate) fn map_limit_err(err: std::io::Error) -> MocksmithError {
    if let Some(limit_err) = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ByteLimitIoError>())
    {
        return MocksmithError::ByteLimitExceeded {
            limit: limit_err.limit,
        };
    }
    MocksmithError::Io(err)
}
