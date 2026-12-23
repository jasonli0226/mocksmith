use std::io::Write;

use serde_json::Value;

use crate::error::{MocksmithError, Result};
use crate::generator::Profile;
use crate::io::{LimitedWriter, RecordWriter, map_limit_err};
use crate::ir::ModelSchema;

fn map_csv_err(err: csv::Error) -> MocksmithError {
    match err.into_kind() {
        csv::ErrorKind::Io(io_err) => map_limit_err(io_err),
        other => MocksmithError::Io(std::io::Error::other(format!("CSV write error: {other:?}"))),
    }
}

/// Streaming CSV writer with deterministic schema-ordered headers.
///
/// * Under [`Profile::Minimal`], the header contains only `required` fields
///   (falling back to all fields if `required` is empty) so every row has an
///   identical column set.
/// * Nested objects and arrays are serialized as compact JSON strings.
pub struct CsvRecordWriter<W: Write> {
    writer: csv::Writer<LimitedWriter<W>>,
    headers: Vec<String>,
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

        Self::with_headers(out, headers)
    }

    pub(crate) fn with_headers(out: LimitedWriter<W>, headers: Vec<String>) -> Result<Self> {
        let mut writer = csv::Writer::from_writer(out);
        if !headers.is_empty() {
            writer.write_record(&headers).map_err(map_csv_err)?;
        }
        Ok(Self { writer, headers })
    }
}

impl<W: Write> RecordWriter for CsvRecordWriter<W> {
    fn write_record(&mut self, record: &Value) -> Result<()> {
        let obj = record.as_object();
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
