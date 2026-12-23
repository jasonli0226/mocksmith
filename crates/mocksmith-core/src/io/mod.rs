pub mod csv;
pub mod json;
pub mod reader;

pub use reader::{RecordReader, create_reader};

use std::io::Write;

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
}

/// Counting wrapper enforcing optional `--max-bytes` limits.
pub(crate) struct LimitedWriter<W: Write> {
    inner: W,
    written: u64,
    max_bytes: Option<u64>,
}

impl<W: Write> LimitedWriter<W> {
    pub(crate) fn new(inner: W, max_bytes: Option<u64>) -> Self {
        Self {
            inner,
            written: 0,
            max_bytes,
        }
    }

    pub(crate) fn bytes_written(&self) -> u64 {
        self.written
    }
}

impl<W: Write> Write for LimitedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.written.saturating_add(buf.len() as u64);
        if let Some(limit) = self.max_bytes {
            if next > limit {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::FileTooLarge,
                    format!("output exceeded --max-bytes limit ({limit} bytes)"),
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

/// Create a streaming [`RecordWriter`] for the requested format.
pub fn create_writer<W: Write + 'static>(
    writer: W,
    format: OutputFormat,
    model: &ModelSchema,
    profile: Profile,
    max_bytes: Option<u64>,
) -> Result<Box<dyn RecordWriter>> {
    let limited = LimitedWriter::new(writer, max_bytes);
    match format {
        OutputFormat::Json => Ok(Box::new(json::JsonArrayWriter::new(limited)?)),
        OutputFormat::Jsonl => Ok(Box::new(json::JsonlWriter::new(limited))),
        OutputFormat::Csv => Ok(Box::new(csv::CsvRecordWriter::new(
            limited, model, profile,
        )?)),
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
    }
}

pub(crate) fn map_limit_err(err: std::io::Error) -> MocksmithError {
    if err.kind() == std::io::ErrorKind::FileTooLarge {
        MocksmithError::InvalidArgument(err.to_string())
    } else {
        MocksmithError::Io(err)
    }
}
