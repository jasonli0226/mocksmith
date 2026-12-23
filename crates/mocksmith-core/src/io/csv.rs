use std::collections::HashSet;
use std::io::Write;

use serde_json::Value;

use crate::error::{MocksmithError, Result};
use crate::generator::Profile;
use crate::io::{LimitedWriter, RecordWriter, map_limit_err};
use crate::ir::ModelSchema;

fn map_csv_err(err: csv::Error) -> MocksmithError {
    match err.into_kind() {
        csv::ErrorKind::Io(io_err) => map_limit_err(io_err),
        csv::ErrorKind::UnequalLengths { .. } => MocksmithError::Io(std::io::Error::other(
            "CSV write error: unequal column count",
        )),
        csv::ErrorKind::Utf8 { .. } => MocksmithError::Io(std::io::Error::other(
            "CSV write error: invalid UTF-8 sequence",
        )),
        _ => MocksmithError::Io(std::io::Error::other("CSV write error")),
    }
}

/// Streaming CSV writer with deterministic schema-ordered headers.
///
/// * Under [`Profile::Minimal`], the header contains only `required` fields
///   (falling back to all fields if `required` is empty) so every row has an
///   identical column set.
/// * Nested objects and arrays are serialized as compact JSON strings.
/// * When `strict_headers` is enabled (used by `anonymize`), any record key absent
///   from the resolved CSV header fails closed instead of being silently dropped.
pub struct CsvRecordWriter<W: Write> {
    writer: csv::Writer<LimitedWriter<W>>,
    headers: Vec<String>,
    header_set: HashSet<String>,
    strict_headers: bool,
    row_index: usize,
}

impl<W: Write> CsvRecordWriter<W> {
    pub(crate) fn new(
        out: LimitedWriter<W>,
        model: &ModelSchema,
        profile: Profile,
    ) -> Result<Self> {
        let headers: Vec<String> = if profile == Profile::Minimal && !model.required.is_empty() {
            model
                .fields
                .keys()
                .filter(|k| model.is_required(k))
                .cloned()
                .collect()
        } else {
            model.fields.keys().cloned().collect()
        };

        Self::with_headers_mode(out, headers, false)
    }

    pub(crate) fn with_headers(out: LimitedWriter<W>, headers: Vec<String>) -> Result<Self> {
        Self::with_headers_mode(out, headers, true)
    }

    fn with_headers_mode(
        out: LimitedWriter<W>,
        headers: Vec<String>,
        strict_headers: bool,
    ) -> Result<Self> {
        let mut writer = csv::Writer::from_writer(out);
        if !headers.is_empty() {
            writer.write_record(&headers).map_err(map_csv_err)?;
        }
        let header_set: HashSet<String> = headers.iter().cloned().collect();
        Ok(Self {
            writer,
            headers,
            header_set,
            strict_headers,
            row_index: 0,
        })
    }
}

impl<W: Write> RecordWriter for CsvRecordWriter<W> {
    fn write_record(&mut self, record: &Value) -> Result<()> {
        let obj = record.as_object();
        if self.strict_headers {
            if let Some(map) = obj {
                for key in map.keys() {
                    if !self.header_set.contains(key) {
                        return Err(MocksmithError::Anonymize {
                            record_index: self.row_index,
                            column: key.clone(),
                            message: "record contains key absent from CSV output header (use jsonl/json output for heterogeneous records)".to_string(),
                        });
                    }
                }
            }
        }
        let mut row = Vec::with_capacity(self.headers.len());
        for col in &self.headers {
            let cell = match obj.and_then(|m| m.get(col)) {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => s.clone(),
                Some(Value::Bool(b)) => b.to_string(),
                Some(Value::Number(n)) => n.to_string(),
                Some(nested @ (Value::Array(_) | Value::Object(_))) => {
                    serde_json::to_string(nested)?
                }
            };
            row.push(cell);
        }
        self.writer.write_record(&row).map_err(map_csv_err)?;
        self.row_index += 1;
        Ok(())
    }

    fn finish(mut self: Box<Self>) -> Result<u64> {
        self.writer.flush().map_err(map_limit_err)?;
        let limited = self
            .writer
            .into_inner()
            .map_err(|e| map_limit_err(e.into_error()))?;
        Ok(limited.bytes_written())
    }
}
