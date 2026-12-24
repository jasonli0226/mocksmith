use std::collections::HashSet;
use std::io::{BufRead, Read};
use std::path::Path;

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::error::{MocksmithError, Result};
use crate::io::OutputFormat;

/// Validate that CSV headers contain no duplicate column names so columns
/// never silently collapse during inspection, validation, or anonymization.
pub(crate) fn ensure_unique_csv_headers(headers: &[String]) -> Result<()> {
    let mut seen = HashSet::with_capacity(headers.len());
    for header in headers {
        if !seen.insert(header.as_str()) {
            return Err(MocksmithError::DataParse {
                record_index: 0,
                message: format!("duplicate CSV header column '{header}'"),
            });
        }
    }
    Ok(())
}

/// Returns `true` if `bytes` begins with the 4-byte Parquet magic header `PAR1`.
pub fn is_parquet_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PAR1")
}

/// Sniff a dataset's serialization format (`Csv`, `Json`, `Jsonl`, or `Parquet`)
/// directly from raw bytes and an optional path before attempting UTF-8 decoding.
pub fn sniff_data_format_bytes(bytes: &[u8], path: Option<&Path>) -> OutputFormat {
    if let Some(p) = path {
        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            if ext.eq_ignore_ascii_case("parquet") {
                return OutputFormat::Parquet;
            }
        }
    }
    if is_parquet_magic(bytes) {
        return OutputFormat::Parquet;
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => sniff_data_format(text, path),
        Err(_) => OutputFormat::Csv,
    }
}

/// Sniff a dataset's serialization format (`Csv`, `Json`, `Jsonl`, or `Parquet`) from an
/// optional file path extension and text content.
///
/// Unlike [`crate::parsers::SchemaInputFormat::resolve`], this never returns
/// `OutputFormat::Sql` and never misclassifies JSON data objects containing
/// schema-like keys (such as `"properties"`) as schema definitions.
pub fn sniff_data_format(content: &str, path: Option<&Path>) -> OutputFormat {
    if let Some(p) = path {
        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            match ext.to_ascii_lowercase().as_str() {
                "csv" => return OutputFormat::Csv,
                "jsonl" | "ndjson" => return OutputFormat::Jsonl,
                "json" => return OutputFormat::Json,
                "parquet" => return OutputFormat::Parquet,
                _ => {}
            }
        }
    }

    let trimmed = content.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('[') {
        OutputFormat::Json
    } else if trimmed.starts_with('{') {
        let lines: Vec<&str> = trimmed
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(3)
            .collect();
        let is_multi_line_jsonl =
            lines.len() >= 2 && lines.iter().all(|l| l.starts_with('{') && l.ends_with('}'));
        let is_single_line_jsonl = lines.len() == 1
            && lines[0].starts_with('{')
            && lines[0].ends_with('}')
            && content.contains('\n');
        if is_multi_line_jsonl || is_single_line_jsonl {
            OutputFormat::Jsonl
        } else {
            OutputFormat::Json
        }
    } else {
        OutputFormat::Csv
    }
}

/// Streaming record reader over CSV, JSONL, or JSON arrays of objects.
pub trait RecordReader {
    /// Returns CSV headers if the underlying stream is CSV.
    fn headers(&self) -> Option<&[String]> {
        None
    }

    /// Reads the next record as a JSON object (`Value::Object`), or `Ok(None)` at EOF.
    fn next_record(&mut self) -> Result<Option<Value>>;

    /// Reads up to `max_records` records into a batch buffer.
    fn read_batch(&mut self, max_records: usize) -> Result<Vec<Value>> {
        let mut batch = Vec::with_capacity(max_records.min(1024));
        for _ in 0..max_records {
            match self.next_record()? {
                Some(rec) => batch.push(rec),
                None => break,
            }
        }
        Ok(batch)
    }
}

/// Create a streaming [`RecordReader`] for CSV, JSONL, or JSON array input.
pub fn create_reader<R: BufRead + 'static>(
    reader: R,
    format: OutputFormat,
) -> Result<Box<dyn RecordReader>> {
    match format {
        OutputFormat::Csv => Ok(Box::new(CsvRecordReader::new(reader)?)),
        OutputFormat::Jsonl => Ok(Box::new(JsonlRecordReader::new(reader))),
        OutputFormat::Json => Ok(Box::new(JsonArrayRecordReader::new(reader))),
        OutputFormat::Sql => Err(MocksmithError::InvalidArgument(
            "SQL format is write-only and cannot be read as a record stream".to_string(),
        )),
        OutputFormat::Parquet => Err(MocksmithError::InvalidArgument(
            "Parquet streams require ParquetRecordReader::from_file() or from_bytes()".to_string(),
        )),
    }
}

/// Streaming CSV record reader preserving exact header order.
///
/// Empty CSV cells decode to `Value::Null` so `preserve_nulls = true` behaves
/// uniformly across CSV, JSON, and JSONL inputs.
pub struct CsvRecordReader<R: Read> {
    headers: Vec<String>,
    reader: csv::Reader<R>,
    row_buf: csv::StringRecord,
    record_index: usize,
}

impl<R: Read> CsvRecordReader<R> {
    pub fn new(reader: R) -> Result<Self> {
        let mut csv_reader = csv::ReaderBuilder::new()
            .has_headers(true)
            .from_reader(reader);
        let headers: Vec<String> = csv_reader
            .headers()
            .map_err(|e| MocksmithError::DataParse {
                record_index: 0,
                message: format!("failed to parse CSV headers: {}", csv_err_kind_summary(&e)),
            })?
            .iter()
            .map(ToString::to_string)
            .collect();
        ensure_unique_csv_headers(&headers)?;
        Ok(Self {
            headers,
            reader: csv_reader,
            row_buf: csv::StringRecord::new(),
            record_index: 0,
        })
    }
}

impl<R: Read> RecordReader for CsvRecordReader<R> {
    fn headers(&self) -> Option<&[String]> {
        Some(&self.headers)
    }

    fn next_record(&mut self) -> Result<Option<Value>> {
        let has_row =
            self.reader
                .read_record(&mut self.row_buf)
                .map_err(|e| MocksmithError::DataParse {
                    record_index: self.record_index,
                    message: format!("invalid CSV row: {}", csv_err_kind_summary(&e)),
                })?;
        if !has_row {
            return Ok(None);
        }

        let mut map = Map::with_capacity(self.headers.len());
        for (idx, header) in self.headers.iter().enumerate() {
            let cell = self.row_buf.get(idx).unwrap_or("");
            let val = if cell.is_empty() {
                Value::Null
            } else {
                Value::String(cell.to_string())
            };
            map.insert(header.clone(), val);
        }
        self.record_index += 1;
        Ok(Some(Value::Object(map)))
    }
}

/// Streaming JSONL reader emitting one JSON object per non-empty line.
pub struct JsonlRecordReader<R: BufRead> {
    reader: R,
    line_buf: String,
    record_index: usize,
}

impl<R: BufRead> JsonlRecordReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            line_buf: String::new(),
            record_index: 0,
        }
    }
}

impl<R: BufRead> RecordReader for JsonlRecordReader<R> {
    fn next_record(&mut self) -> Result<Option<Value>> {
        loop {
            self.line_buf.clear();
            let bytes = self.reader.read_line(&mut self.line_buf)?;
            if bytes == 0 {
                return Ok(None);
            }
            let trimmed = self.line_buf.trim();
            if trimmed.is_empty() {
                continue;
            }
            let idx = self.record_index;
            let val: Value =
                serde_json::from_str(trimmed).map_err(|err| MocksmithError::DataParse {
                    record_index: idx,
                    message: format!(
                        "invalid JSON object on JSONL record (line col {}): {}",
                        err.column(),
                        err.classify_summary()
                    ),
                })?;
            if !val.is_object() {
                return Err(MocksmithError::DataParse {
                    record_index: idx,
                    message: "expected JSON object per JSONL line".to_string(),
                });
            }
            self.record_index += 1;
            return Ok(Some(val));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArrayState {
    BeforeStart,
    ExpectFirstOrEnd,
    ExpectCommaOrEnd,
    Finished,
}

/// Strict streaming JSON array reader (`[ {...}, {...} ]`) using O(1) element memory.
///
/// Validates array framing strictly: missing commas, trailing commas, non-object
/// elements, and trailing bytes after `]` fail with [`MocksmithError::DataParse`]
/// without echoing raw input.
pub struct JsonArrayRecordReader<R: BufRead> {
    reader: R,
    state: ArrayState,
    record_index: usize,
}

impl<R: BufRead> JsonArrayRecordReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            state: ArrayState::BeforeStart,
            record_index: 0,
        }
    }

    fn peek_non_ws(&mut self) -> Result<Option<u8>> {
        loop {
            let buf = self.reader.fill_buf()?;
            if buf.is_empty() {
                return Ok(None);
            }
            if let Some(pos) = buf.iter().position(|b| !b.is_ascii_whitespace()) {
                let byte = buf[pos];
                self.reader.consume(pos);
                return Ok(Some(byte));
            }
            let len = buf.len();
            self.reader.consume(len);
        }
    }

    fn read_object_element(&mut self) -> Result<Value> {
        let idx = self.record_index;
        match self.peek_non_ws()? {
            Some(b'{') => {}
            Some(b']') => {
                return Err(MocksmithError::DataParse {
                    record_index: idx,
                    message: "unexpected trailing comma before ']' in JSON array".to_string(),
                });
            }
            Some(_) => {
                return Err(MocksmithError::DataParse {
                    record_index: idx,
                    message: "expected JSON object element in JSON array".to_string(),
                });
            }
            None => {
                return Err(MocksmithError::DataParse {
                    record_index: idx,
                    message: "unexpected EOF while reading JSON array element".to_string(),
                });
            }
        }

        let mut de = serde_json::Deserializer::from_reader(&mut self.reader);
        let val = Value::deserialize(&mut de).map_err(|err| MocksmithError::DataParse {
            record_index: idx,
            message: format!(
                "invalid JSON object in array (col {}): {}",
                err.column(),
                err.classify_summary()
            ),
        })?;
        if !val.is_object() {
            return Err(MocksmithError::DataParse {
                record_index: idx,
                message: "expected JSON object element in JSON array".to_string(),
            });
        }
        self.record_index += 1;
        Ok(val)
    }

    fn finish_and_check_eof(&mut self) -> Result<()> {
        self.state = ArrayState::Finished;
        if self.peek_non_ws()?.is_some() {
            return Err(MocksmithError::DataParse {
                record_index: self.record_index,
                message: "unexpected trailing data after closing ']' of JSON array".to_string(),
            });
        }
        Ok(())
    }
}

impl<R: BufRead> RecordReader for JsonArrayRecordReader<R> {
    fn next_record(&mut self) -> Result<Option<Value>> {
        if self.state == ArrayState::Finished {
            return Ok(None);
        }

        if self.state == ArrayState::BeforeStart {
            match self.peek_non_ws()? {
                Some(b'[') => {
                    self.reader.consume(1);
                    self.state = ArrayState::ExpectFirstOrEnd;
                }
                _ => {
                    return Err(MocksmithError::DataParse {
                        record_index: 0,
                        message: "expected top-level JSON array starting with '['".to_string(),
                    });
                }
            }
        }

        match self.state {
            ArrayState::ExpectFirstOrEnd => match self.peek_non_ws()? {
                Some(b']') => {
                    self.reader.consume(1);
                    self.finish_and_check_eof()?;
                    Ok(None)
                }
                Some(b',') => Err(MocksmithError::DataParse {
                    record_index: 0,
                    message: "unexpected ',' at start of JSON array".to_string(),
                }),
                Some(_) => {
                    let obj = self.read_object_element()?;
                    self.state = ArrayState::ExpectCommaOrEnd;
                    Ok(Some(obj))
                }
                None => Err(MocksmithError::DataParse {
                    record_index: 0,
                    message: "unexpected EOF inside JSON array".to_string(),
                }),
            },
            ArrayState::ExpectCommaOrEnd => match self.peek_non_ws()? {
                Some(b',') => {
                    self.reader.consume(1);
                    let obj = self.read_object_element()?;
                    Ok(Some(obj))
                }
                Some(b']') => {
                    self.reader.consume(1);
                    self.finish_and_check_eof()?;
                    Ok(None)
                }
                Some(_) => Err(MocksmithError::DataParse {
                    record_index: self.record_index,
                    message: "expected ',' or ']' after JSON array element".to_string(),
                }),
                None => Err(MocksmithError::DataParse {
                    record_index: self.record_index,
                    message: "unexpected EOF; missing closing ']' in JSON array".to_string(),
                }),
            },
            ArrayState::BeforeStart | ArrayState::Finished => Ok(None),
        }
    }
}

fn csv_err_kind_summary(err: &csv::Error) -> &'static str {
    match err.kind() {
        csv::ErrorKind::UnequalLengths { .. } => "unequal column count",
        csv::ErrorKind::Utf8 { .. } => "invalid UTF-8 sequence",
        csv::ErrorKind::Io(_) => "I/O error",
        _ => "malformed CSV syntax",
    }
}

trait JsonErrSummary {
    fn classify_summary(&self) -> &'static str;
}

impl JsonErrSummary for serde_json::Error {
    fn classify_summary(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "I/O error",
            serde_json::error::Category::Syntax => "JSON syntax error",
            serde_json::error::Category::Data => "unexpected JSON data type",
            serde_json::error::Category::Eof => "unexpected end of input",
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn json_array_reader_streams_valid_objects_and_handles_empty_array() {
        let mut empty = JsonArrayRecordReader::new(Cursor::new(b"  [ \n ]  "));
        assert_eq!(empty.next_record().unwrap(), None);

        let data = br#"[{"a": 1, "b": "x}y"}, {"a": 2, "nested": {"k": [1,2]}}]"#;
        let mut reader = JsonArrayRecordReader::new(Cursor::new(data.as_slice()));
        let batch = reader.read_batch(10).unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0]["b"], "x}y");
        assert_eq!(batch[1]["a"], 2);
        assert_eq!(reader.next_record().unwrap(), None);
    }

    #[test]
    fn json_array_reader_rejects_malformed_framing_without_leaking_values() {
        let cases: &[(&[u8], &str)] = &[
            (
                br#"[{"secret": "SENSITIVE_1"} {"secret": "SENSITIVE_2"}]"#,
                "missing comma",
            ),
            (br#"[{"secret": "SENSITIVE_1"},]"#, "trailing comma"),
            (
                br#"[{"secret": "SENSITIVE_1"}] trailing"#,
                "trailing garbage",
            ),
            (br#"["SENSITIVE_SCALAR"]"#, "non-object element"),
            (br#"{"not": "an array"}"#, "non-array root"),
        ];
        for (input, label) in cases {
            let mut reader = JsonArrayRecordReader::new(Cursor::new(*input));
            let err = loop {
                match reader.next_record() {
                    Ok(Some(_)) => continue,
                    Ok(None) => panic!("expected error for case '{label}'"),
                    Err(e) => break e,
                }
            };
            assert!(
                matches!(err, MocksmithError::DataParse { .. }),
                "expected DataParse for {label}, got {err:?}"
            );
            let msg = err.to_string();
            assert!(!msg.contains("SENSITIVE"), "leaked value in {label}: {msg}");
        }
    }

    #[test]
    fn sniff_data_format_distinguishes_csv_json_and_jsonl() {
        assert_eq!(
            sniff_data_format("id,email\n1,a@example.com\n", None),
            OutputFormat::Csv
        );
        assert_eq!(
            sniff_data_format(r#"[{"id": 1}]"#, None),
            OutputFormat::Json
        );
        assert_eq!(
            sniff_data_format(r#"{"properties": {"a": 1}}"#, None),
            OutputFormat::Json
        );
        assert_eq!(
            sniff_data_format("{\"id\":1}\n{\"id\":2}\n", None),
            OutputFormat::Jsonl
        );
        assert_eq!(sniff_data_format("{\"id\":1}\n", None), OutputFormat::Jsonl);
        assert_eq!(
            sniff_data_format("{\n  \"id\": 1\n}\n", None),
            OutputFormat::Json
        );
        assert_eq!(
            sniff_data_format("anything", Some(Path::new("records.ndjson"))),
            OutputFormat::Jsonl
        );
    }

    #[test]
    fn csv_reader_rejects_duplicate_headers() {
        let err = CsvRecordReader::new(Cursor::new(b"id,email,id\n1,a@example.com,2\n"))
            .err()
            .expect("duplicate header error");
        assert!(matches!(err, MocksmithError::DataParse { .. }));
        assert!(err.to_string().contains("duplicate CSV header"));
    }
}
