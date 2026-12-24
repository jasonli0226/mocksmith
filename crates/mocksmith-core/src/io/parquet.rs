//! Feature-gated Apache Arrow & Parquet batch streaming I/O.
//!
//! Configuration types and constants are always available regardless of the
//! `parquet` Cargo feature so downstream callers can parse CLI flags uniformly
//! and surface a clear exit-code-2 error when Parquet support is disabled.

use serde::{Deserialize, Serialize};

use crate::error::MocksmithError;

/// Default rows per Parquet row group (`65,536`).
pub const DEFAULT_PARQUET_ROW_GROUP_SIZE: usize = 65_536;
/// Maximum permitted rows per Parquet row group (`1,048,576`) to bound memory.
pub const MAX_PARQUET_ROW_GROUP_SIZE: usize = 1_048_576;
/// Maximum bytes buffered when reading binary Parquet from `stdin` (`256 MiB`).
pub const MAX_STDIN_PARQUET_BYTES: usize = 256 * 1024 * 1024;

/// Supported Parquet compression codecs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParquetCompression {
    #[default]
    Snappy,
    Zstd,
    Gzip,
    None,
}

/// Options controlling streaming Parquet output.
#[derive(Debug, Clone)]
pub struct ParquetWriteOptions {
    pub compression: ParquetCompression,
    pub row_group_size: usize,
    pub batch_size: usize,
}

impl Default for ParquetWriteOptions {
    fn default() -> Self {
        Self {
            compression: ParquetCompression::Snappy,
            row_group_size: DEFAULT_PARQUET_ROW_GROUP_SIZE,
            batch_size: crate::anonymize::DEFAULT_BATCH_SIZE,
        }
    }
}

/// Standard exit-code-2 error returned when Parquet is requested on a build
/// compiled without `--features parquet`.
pub fn parquet_disabled_error() -> MocksmithError {
    MocksmithError::InvalidArgument(
        "Parquet support is not enabled in this build (rebuild with --features parquet)"
            .to_string(),
    )
}

#[cfg(feature = "parquet")]
mod enabled {
    use std::fs::File;
    use std::io::Write;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use arrow_array::array::{
        Array, ArrayRef, BinaryArray, BooleanArray, Date32Array, Date64Array, Decimal128Array,
        Decimal256Array, FixedSizeBinaryArray, FixedSizeListArray, Float16Array, Float32Array,
        Float64Array, Int8Array, Int16Array, Int32Array, Int64Array, LargeBinaryArray,
        LargeListArray, LargeStringArray, ListArray, NullArray, StringArray, StringViewArray,
        StructArray, Time32MillisecondArray, Time32SecondArray, Time64MicrosecondArray,
        Time64NanosecondArray, TimestampMicrosecondArray, TimestampMillisecondArray,
        TimestampNanosecondArray, TimestampSecondArray, UInt8Array, UInt16Array, UInt32Array,
        UInt64Array,
    };
    use arrow_array::builder::{
        BooleanBuilder, Date32Builder, Float32Builder, Float64Builder, Int8Builder, Int16Builder,
        Int32Builder, Int64Builder, LargeStringBuilder, NullBuilder, StringBuilder,
        TimestampMicrosecondBuilder, TimestampMillisecondBuilder, TimestampNanosecondBuilder,
        TimestampSecondBuilder, UInt8Builder, UInt16Builder, UInt32Builder, UInt64Builder,
    };
    use arrow_array::{RecordBatch, downcast_dictionary_array};
    use arrow_schema::{DataType, Field, Fields, Schema, SchemaRef, TimeUnit};
    use bytes::Bytes;
    use indexmap::IndexMap;
    use parquet::arrow::ArrowWriter;
    use parquet::arrow::arrow_reader::{ParquetRecordBatchReader, ParquetRecordBatchReaderBuilder};
    use parquet::basic::{Compression, GzipLevel, ZstdLevel};
    use parquet::errors::ParquetError;
    use parquet::file::properties::WriterProperties;
    use serde_json::{Map, Number, Value};

    use super::{
        MAX_PARQUET_ROW_GROUP_SIZE, MAX_STDIN_PARQUET_BYTES, ParquetCompression,
        ParquetWriteOptions,
    };
    use crate::anonymize::policy::{
        CanonicalType, GeneralizePrecision, OnParseError, Policy, ResolvedRule,
    };
    use crate::error::{MocksmithError, Result};
    use crate::generator::Profile;
    use crate::io::{ByteLimitIoError, LimitedWriter, RecordReader, RecordWriter};
    use crate::ir::{FieldSchema, FieldType, ModelSchema, SchemaGraph, SemanticKind};
    use crate::parsers::infer::{InferOptions, infer_from_json_records_iter};
    use crate::stats::DatasetStats;

    /// Streaming Apache Arrow / Parquet record reader yielding `Value::Object` rows
    /// one Arrow `RecordBatch` at a time (`O(batch_size)` memory).
    pub struct ParquetRecordReader {
        schema: SchemaRef,
        headers: Vec<String>,
        reader: ParquetRecordBatchReader,
        current_batch: Option<RecordBatch>,
        row_in_batch: usize,
        record_index: usize,
    }

    impl ParquetRecordReader {
        /// Open a local Parquet file via `ChunkReader` without loading the file into memory.
        pub fn from_file(path: &Path, batch_size: usize) -> Result<Self> {
            let file = File::open(path).map_err(|e| {
                MocksmithError::Io(std::io::Error::new(
                    e.kind(),
                    format!("failed to open Parquet file '{}': {e}", path.display()),
                ))
            })?;
            Self::from_std_file(file, batch_size)
        }

        /// Open an already-opened [`std::fs::File`] handle as a streaming Parquet reader
        /// (enabling callers with `O_NOFOLLOW` / sandboxed handles to avoid path re-open TOCTOU).
        pub fn from_std_file(file: File, batch_size: usize) -> Result<Self> {
            let builder = ParquetRecordBatchReaderBuilder::try_new(file)
                .map_err(|e| map_parquet_read_err(&e, 0))?;
            Self::from_builder(builder, batch_size)
        }

        /// Open an in-memory Parquet byte buffer (used for `stdin` with 256 MiB cap).
        pub fn from_bytes(raw: Vec<u8>, batch_size: usize) -> Result<Self> {
            if raw.len() > MAX_STDIN_PARQUET_BYTES {
                return Err(MocksmithError::InvalidArgument(format!(
                    "stdin Parquet input exceeds {MAX_STDIN_PARQUET_BYTES} byte limit; pass a file path instead for O(batch) streaming"
                )));
            }
            Self::from_shared_bytes(Bytes::from(raw), batch_size)
        }

        /// Zero-copy constructor over a shared [`bytes::Bytes`] buffer (O(1) clone).
        pub fn from_shared_bytes(raw: Bytes, batch_size: usize) -> Result<Self> {
            if raw.len() > MAX_STDIN_PARQUET_BYTES {
                return Err(MocksmithError::InvalidArgument(format!(
                    "stdin Parquet input exceeds {MAX_STDIN_PARQUET_BYTES} byte limit; pass a file path instead for O(batch) streaming"
                )));
            }
            let builder = ParquetRecordBatchReaderBuilder::try_new(raw)
                .map_err(|e| map_parquet_read_err(&e, 0))?;
            Self::from_builder(builder, batch_size)
        }

        fn from_builder<T: parquet::file::reader::ChunkReader + 'static>(
            builder: ParquetRecordBatchReaderBuilder<T>,
            batch_size: usize,
        ) -> Result<Self> {
            let schema = builder.schema().clone();
            validate_supported_arrow_schema(&schema)?;
            let headers: Vec<String> = schema.fields().iter().map(|f| f.name().clone()).collect();
            let reader = builder
                .with_batch_size(batch_size.max(1))
                .build()
                .map_err(|e| map_parquet_read_err(&e, 0))?;
            Ok(Self {
                schema,
                headers,
                reader,
                current_batch: None,
                row_in_batch: 0,
                record_index: 0,
            })
        }

        pub fn arrow_schema(&self) -> &SchemaRef {
            &self.schema
        }
    }

    impl RecordReader for ParquetRecordReader {
        fn headers(&self) -> Option<&[String]> {
            Some(&self.headers)
        }

        fn next_record(&mut self) -> Result<Option<Value>> {
            loop {
                if let Some(batch) = &self.current_batch {
                    if self.row_in_batch < batch.num_rows() {
                        let row_idx = self.row_in_batch;
                        let rec_idx = self.record_index;
                        let mut map = Map::with_capacity(self.schema.fields().len());
                        for (col_idx, field) in self.schema.fields().iter().enumerate() {
                            let val = arrow_cell_to_json(
                                batch.column(col_idx).as_ref(),
                                row_idx,
                                field.name(),
                                rec_idx,
                            )?;
                            map.insert(field.name().clone(), val);
                        }
                        self.row_in_batch += 1;
                        self.record_index += 1;
                        return Ok(Some(Value::Object(map)));
                    }
                    self.current_batch = None;
                    self.row_in_batch = 0;
                }

                match self.reader.next() {
                    Some(Ok(batch)) => {
                        if batch.num_rows() > 0 {
                            self.current_batch = Some(batch);
                            self.row_in_batch = 0;
                        }
                    }
                    Some(Err(e)) => {
                        return Err(MocksmithError::DataParse {
                            record_index: self.record_index,
                            message: format!("failed to decode Parquet Arrow batch: {e}"),
                        });
                    }
                    None => return Ok(None),
                }
            }
        }
    }

    /// Read only the Parquet footer Arrow schema (0 row groups decoded, O(1) time).
    pub fn read_parquet_arrow_schema_from_file(path: &Path) -> Result<SchemaRef> {
        let file = File::open(path).map_err(|e| {
            MocksmithError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to open Parquet file '{}': {e}", path.display()),
            ))
        })?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)
            .map_err(|e| map_parquet_read_err(&e, 0))?;
        let schema = builder.schema().clone();
        validate_supported_arrow_schema(&schema)?;
        Ok(schema)
    }

    /// Read only the Parquet footer Arrow schema from buffered bytes.
    pub fn read_parquet_arrow_schema_from_bytes(raw: Vec<u8>) -> Result<SchemaRef> {
        if raw.len() > MAX_STDIN_PARQUET_BYTES {
            return Err(MocksmithError::InvalidArgument(format!(
                "stdin Parquet input exceeds {MAX_STDIN_PARQUET_BYTES} byte limit; pass a file path instead"
            )));
        }
        read_parquet_arrow_schema_from_shared_bytes(Bytes::from(raw))
    }

    /// Zero-copy footer Arrow schema reader over [`bytes::Bytes`].
    pub fn read_parquet_arrow_schema_from_shared_bytes(raw: Bytes) -> Result<SchemaRef> {
        if raw.len() > MAX_STDIN_PARQUET_BYTES {
            return Err(MocksmithError::InvalidArgument(format!(
                "stdin Parquet input exceeds {MAX_STDIN_PARQUET_BYTES} byte limit; pass a file path instead"
            )));
        }
        let builder = ParquetRecordBatchReaderBuilder::try_new(raw)
            .map_err(|e| map_parquet_read_err(&e, 0))?;
        let schema = builder.schema().clone();
        validate_supported_arrow_schema(&schema)?;
        Ok(schema)
    }

    /// Streaming Apache Arrow / Parquet record writer wrapping `ArrowWriter<LimitedWriter<W>>`.
    pub struct ParquetRecordWriter<W: Write + Send + 'static> {
        schema: SchemaRef,
        writer: ArrowWriter<LimitedWriter<W>>,
        batch_buf: Vec<Value>,
        batch_size: usize,
        rows_flushed: usize,
        max_bytes: Option<u64>,
        limit_exceeded: Arc<AtomicBool>,
    }

    impl<W: Write + Send + 'static> ParquetRecordWriter<W> {
        pub fn new(
            writer: W,
            schema: SchemaRef,
            options: &ParquetWriteOptions,
            max_bytes: Option<u64>,
        ) -> Result<Self> {
            validate_parquet_write_options(options)?;
            if schema.fields().is_empty() {
                return Err(MocksmithError::InvalidArgument(
                    "cannot write Parquet output with zero columns".to_string(),
                ));
            }
            let props = WriterProperties::builder()
                .set_compression(to_parquet_compression(options.compression))
                .set_max_row_group_size(options.row_group_size)
                .build();
            let limited = LimitedWriter::new(writer, max_bytes);
            let limit_exceeded = limited.exceeded_flag();
            let arrow_writer = ArrowWriter::try_new(limited, schema.clone(), Some(props))
                .map_err(|e| map_parquet_write_err(e, &limit_exceeded, max_bytes))?;
            Ok(Self {
                schema,
                writer: arrow_writer,
                batch_buf: Vec::with_capacity(options.batch_size.clamp(1, 1024)),
                batch_size: options.batch_size.max(1),
                rows_flushed: 0,
                max_bytes,
                limit_exceeded,
            })
        }

        fn flush_batch(&mut self) -> Result<()> {
            if self.batch_buf.is_empty() {
                return Ok(());
            }
            let batch = build_record_batch(&self.schema, &self.batch_buf, self.rows_flushed)?;
            self.writer
                .write(&batch)
                .map_err(|e| map_parquet_write_err(e, &self.limit_exceeded, self.max_bytes))?;
            self.rows_flushed += self.batch_buf.len();
            self.batch_buf.clear();
            Ok(())
        }
    }

    impl<W: Write + Send + 'static> RecordWriter for ParquetRecordWriter<W> {
        fn write_record(&mut self, record: &Value) -> Result<()> {
            self.batch_buf.push(record.clone());
            if self.batch_buf.len() >= self.batch_size {
                self.flush_batch()?;
            }
            Ok(())
        }

        fn finish(mut self: Box<Self>) -> Result<u64> {
            self.flush_batch()?;
            let limit_exceeded = self.limit_exceeded;
            let max_bytes = self.max_bytes;
            let limited = self
                .writer
                .into_inner()
                .map_err(|e| map_parquet_write_err(e, &limit_exceeded, max_bytes))?;
            Ok(limited.bytes_written())
        }
    }

    /// Create a streaming Parquet [`RecordWriter`] derived from a structural [`ModelSchema`].
    pub fn create_parquet_writer<W: Write + Send + 'static>(
        writer: W,
        model: &ModelSchema,
        profile: Profile,
        options: &ParquetWriteOptions,
        max_bytes: Option<u64>,
    ) -> Result<Box<dyn RecordWriter>> {
        let schema = model_to_arrow_schema(model, profile);
        Ok(Box::new(ParquetRecordWriter::new(
            writer, schema, options, max_bytes,
        )?))
    }

    /// Create a streaming Parquet [`RecordWriter`] from an explicit Arrow [`SchemaRef`].
    pub fn create_parquet_writer_from_arrow_schema<W: Write + Send + 'static>(
        writer: W,
        schema: SchemaRef,
        options: &ParquetWriteOptions,
        max_bytes: Option<u64>,
    ) -> Result<Box<dyn RecordWriter>> {
        Ok(Box::new(ParquetRecordWriter::new(
            writer, schema, options, max_bytes,
        )?))
    }

    /// Validate Parquet write options (exit code 2 on invalid row-group size).
    pub fn validate_parquet_write_options(options: &ParquetWriteOptions) -> Result<()> {
        if options.row_group_size == 0 || options.row_group_size > MAX_PARQUET_ROW_GROUP_SIZE {
            return Err(MocksmithError::InvalidArgument(format!(
                "--parquet-row-group-size must be between 1 and {MAX_PARQUET_ROW_GROUP_SIZE} (got {})",
                options.row_group_size
            )));
        }
        Ok(())
    }

    /// Compile a structural [`ModelSchema`] into an Arrow [`SchemaRef`].
    pub fn model_to_arrow_schema(model: &ModelSchema, profile: Profile) -> SchemaRef {
        let emit_required_only = profile == Profile::Minimal && !model.required.is_empty();
        let mut fields = Vec::with_capacity(model.fields.len());
        for (name, field_schema) in &model.fields {
            if emit_required_only && !model.is_required(name) {
                continue;
            }
            fields.push(field_schema_to_arrow(name, field_schema));
        }
        Arc::new(Schema::new(fields))
    }

    fn field_schema_to_arrow(name: &str, fs: &FieldSchema) -> Field {
        let nullable = fs.nullable || matches!(fs.ty, FieldType::Null);
        let dt = match &fs.ty {
            FieldType::Null => DataType::Null,
            FieldType::Bool => DataType::Boolean,
            FieldType::Integer => DataType::Int64,
            FieldType::Float => DataType::Float64,
            FieldType::String | FieldType::Uuid => DataType::Utf8,
            FieldType::Date => DataType::Date32,
            FieldType::DateTime => DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into())),
            FieldType::Enum(vals) => infer_homogeneous_arrow_type(vals),
            FieldType::Const(v) => infer_homogeneous_arrow_type(std::slice::from_ref(v)),
            FieldType::Array(inner) => {
                DataType::List(Arc::new(field_schema_to_arrow("item", inner)))
            }
            FieldType::Object(sub) => {
                if sub.fields.is_empty() {
                    DataType::Utf8
                } else {
                    let sub_fields: Vec<Field> = sub
                        .fields
                        .iter()
                        .map(|(k, v)| field_schema_to_arrow(k, v))
                        .collect();
                    DataType::Struct(Fields::from(sub_fields))
                }
            }
            FieldType::OneOf(_) | FieldType::AnyOf(_) => DataType::Utf8,
        };
        Field::new(name, dt, nullable)
    }

    fn infer_homogeneous_arrow_type(vals: &[Value]) -> DataType {
        let mut kind: Option<DataType> = None;
        for v in vals {
            let cur = match v {
                Value::Null => continue,
                Value::Bool(_) => DataType::Boolean,
                Value::Number(n) if n.is_i64() => DataType::Int64,
                Value::Number(_) => DataType::Float64,
                Value::String(_) => DataType::Utf8,
                _ => return DataType::Utf8,
            };
            match &kind {
                None => kind = Some(cur),
                Some(prev) if prev == &cur => {}
                Some(DataType::Int64) if cur == DataType::Float64 => kind = Some(DataType::Float64),
                Some(DataType::Float64) if cur == DataType::Int64 => {}
                _ => return DataType::Utf8,
            }
        }
        kind.unwrap_or(DataType::Utf8)
    }

    /// Derive the output Arrow schema for Parquet -> Parquet anonymization,
    /// returning `(output_schema, warnings)`.
    pub fn derive_output_arrow_schema(
        input_schema: &SchemaRef,
        alias: &str,
        policy: &Policy,
    ) -> Result<(SchemaRef, Vec<String>)> {
        let mut out_fields = Vec::with_capacity(input_schema.fields().len());
        let mut warnings = Vec::new();
        for field in input_schema.fields() {
            if let Some(derived) =
                derive_arrow_field(field, alias, field.name(), policy, &mut warnings)?
            {
                out_fields.push(derived);
            }
        }
        if out_fields.is_empty() {
            return Err(MocksmithError::InvalidArgument(
                "all columns were dropped by policy; cannot write 0-column Parquet output"
                    .to_string(),
            ));
        }
        Ok((Arc::new(Schema::new(out_fields)), warnings))
    }

    fn derive_arrow_field(
        field: &Field,
        alias: &str,
        field_path: &str,
        policy: &Policy,
        warnings: &mut Vec<String>,
    ) -> Result<Option<Field>> {
        let has_direct = policy.has_direct_rule(alias, field_path);
        let has_nested = !has_direct && policy.has_nested_rules(alias, field_path);
        let preserve_nulls = policy.defaults.preserve_nulls;

        if has_nested {
            return match field.data_type() {
                DataType::Struct(children) => {
                    let mut out_children = Vec::with_capacity(children.len());
                    for child in children {
                        let child_path = format!("{field_path}.{}", child.name());
                        if let Some(derived_child) =
                            derive_arrow_field(child, alias, &child_path, policy, warnings)?
                        {
                            out_children.push(derived_child);
                        }
                    }
                    if out_children.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(Field::new(
                            field.name(),
                            DataType::Struct(Fields::from(out_children)),
                            field.is_nullable() || preserve_nulls,
                        )))
                    }
                }
                DataType::List(_) | DataType::LargeList(_) | DataType::FixedSizeList(_, _) => {
                    Err(MocksmithError::Anonymize {
                        record_index: 0,
                        column: format!("{alias}.{field_path}"),
                        message: "nested dot-path rules cannot traverse through Arrow List columns"
                            .to_string(),
                    })
                }
                _ => Err(MocksmithError::Anonymize {
                    record_index: 0,
                    column: format!("{alias}.{field_path}"),
                    message: "expected Arrow Struct column for configured nested child path rules"
                        .to_string(),
                }),
            };
        }

        let rule = policy.resolve_field(alias, field_path)?;
        let out_nullable = field.is_nullable() || preserve_nulls;
        let (mut out_dt, on_parse_err) = match &rule {
            ResolvedRule::Drop => return Ok(None),
            ResolvedRule::Keep => (
                normalize_lossless_keep_arrow_type(
                    field.data_type(),
                    &format!("{alias}.{field_path}"),
                )?,
                None,
            ),
            ResolvedRule::Redact { .. }
            | ResolvedRule::Mask { .. }
            | ResolvedRule::ScrubText { .. } => (DataType::Utf8, None),
            ResolvedRule::Generalize {
                precision,
                bucket_size,
                on_parse_error,
            } => {
                let dt = if let Some(size) = bucket_size {
                    if is_integer_arrow_type(field.data_type()) && size.fract() == 0.0 {
                        DataType::Int64
                    } else {
                        DataType::Float64
                    }
                } else {
                    match precision {
                        Some(
                            GeneralizePrecision::Decade
                            | GeneralizePrecision::Year
                            | GeneralizePrecision::Month,
                        ) => match field.data_type() {
                            DataType::Date32 | DataType::Date64 => DataType::Date32,
                            DataType::Timestamp(_, _) => {
                                DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into()))
                            }
                            _ => DataType::Utf8,
                        },
                        _ => DataType::Utf8,
                    }
                };
                (dt, Some(*on_parse_error))
            }
            ResolvedRule::Pseudonymize {
                canonical_type,
                semantic,
                on_parse_error,
                ..
            } => {
                let dt = if *canonical_type == CanonicalType::Integer
                    && matches!(semantic, None | Some(SemanticKind::Identifier))
                {
                    DataType::Int64
                } else {
                    DataType::Utf8
                };
                (dt, Some(*on_parse_error))
            }
            ResolvedRule::Fpe {
                canonical_type,
                on_parse_error,
                ..
            } => {
                let dt = if *canonical_type == CanonicalType::Integer {
                    DataType::Int64
                } else {
                    DataType::Utf8
                };
                (dt, Some(*on_parse_error))
            }
        };

        if on_parse_err == Some(OnParseError::Redact) && out_dt != DataType::Utf8 {
            warnings.push(format!(
                "column '{alias}.{field_path}': widened Parquet output type from {out_dt:?} to Utf8 because on_parse_error = \"redact\""
            ));
            out_dt = DataType::Utf8;
        }

        let final_nullable = if matches!(rule, ResolvedRule::Keep) {
            field.is_nullable()
        } else {
            out_nullable
        };
        Ok(Some(Field::new(field.name(), out_dt, final_nullable)))
    }

    /// Validate that an Arrow column under `strategy = "keep"` can round-trip losslessly
    /// through JSON records. Binary, Decimal128/256, Float16, Date64, and Time32/64 fail closed
    /// rather than silently degrading or truncating precision.
    fn normalize_lossless_keep_arrow_type(dt: &DataType, full_col: &str) -> Result<DataType> {
        match dt {
            DataType::Dictionary(_, value_type) => {
                normalize_lossless_keep_arrow_type(value_type, full_col)
            }
            DataType::Utf8View => Ok(DataType::Utf8),
            DataType::Binary
            | DataType::LargeBinary
            | DataType::FixedSizeBinary(_)
            | DataType::Decimal128(_, _)
            | DataType::Decimal256(_, _)
            | DataType::Float16
            | DataType::Date64
            | DataType::Time32(_)
            | DataType::Time64(_) => Err(MocksmithError::Anonymize {
                record_index: 0,
                column: full_col.to_string(),
                message: format!(
                    "strategy 'keep' on Parquet column '{full_col}' cannot preserve Arrow type {dt:?} losslessly; use 'drop', 'redact', or a non-Parquet output format"
                ),
            }),
            DataType::List(f) | DataType::LargeList(f) | DataType::FixedSizeList(f, _) => {
                let inner = normalize_lossless_keep_arrow_type(f.data_type(), full_col)?;
                Ok(DataType::List(Arc::new(Field::new(
                    f.name(),
                    inner,
                    f.is_nullable(),
                ))))
            }
            DataType::Struct(fields) => {
                let mut mapped = Vec::with_capacity(fields.len());
                for f in fields {
                    let sub_col = format!("{full_col}.{}", f.name());
                    let sub_dt = normalize_lossless_keep_arrow_type(f.data_type(), &sub_col)?;
                    mapped.push(Field::new(f.name(), sub_dt, f.is_nullable()));
                }
                Ok(DataType::Struct(Fields::from(mapped)))
            }
            other => Ok(other.clone()),
        }
    }

    fn is_integer_arrow_type(dt: &DataType) -> bool {
        matches!(
            dt,
            DataType::Int8
                | DataType::Int16
                | DataType::Int32
                | DataType::Int64
                | DataType::UInt8
                | DataType::UInt16
                | DataType::UInt32
                | DataType::UInt64
        )
    }

    /// Infer an Arrow schema from a first transformed batch (used when anonymizing
    /// CSV/JSON/JSONL into Parquet).
    pub fn infer_arrow_schema_from_records(
        records: &[Value],
        csv_headers: Option<&[String]>,
    ) -> Result<SchemaRef> {
        if records.is_empty() {
            if let Some(headers) = csv_headers {
                if headers.is_empty() {
                    return Err(MocksmithError::InvalidArgument(
                        "cannot write 0-column Parquet output".to_string(),
                    ));
                }
                let fields: Vec<Field> = headers
                    .iter()
                    .map(|h| Field::new(h, DataType::Utf8, true))
                    .collect();
                return Ok(Arc::new(Schema::new(fields)));
            }
            return Err(MocksmithError::InvalidArgument(
                "cannot infer Parquet schema from 0-row JSON/JSONL dataset".to_string(),
            ));
        }

        let mut col_types: IndexMap<String, Option<DataType>> = IndexMap::new();
        if let Some(headers) = csv_headers {
            for h in headers {
                col_types.insert(h.clone(), None);
            }
        }
        for rec in records {
            if let Some(obj) = rec.as_object() {
                for (k, v) in obj {
                    let cur = infer_json_val_arrow_type(v);
                    let entry = col_types.entry(k.clone()).or_insert(None);
                    *entry = merge_inferred_arrow_types(entry.clone(), cur);
                }
            }
        }
        if col_types.is_empty() {
            return Err(MocksmithError::InvalidArgument(
                "cannot write 0-column Parquet output".to_string(),
            ));
        }
        let fields: Vec<Field> = col_types
            .into_iter()
            .map(|(name, dt)| Field::new(name, dt.unwrap_or(DataType::Utf8), true))
            .collect();
        Ok(Arc::new(Schema::new(fields)))
    }

    fn infer_json_val_arrow_type(v: &Value) -> Option<DataType> {
        match v {
            Value::Null => None,
            Value::Bool(_) => Some(DataType::Boolean),
            Value::Number(n) if n.is_i64() => Some(DataType::Int64),
            Value::Number(_) => Some(DataType::Float64),
            Value::String(_) | Value::Array(_) | Value::Object(_) => Some(DataType::Utf8),
        }
    }

    fn merge_inferred_arrow_types(a: Option<DataType>, b: Option<DataType>) -> Option<DataType> {
        match (a, b) {
            (None, x) | (x, None) => x,
            (Some(x), Some(y)) if x == y => Some(x),
            (Some(DataType::Int64), Some(DataType::Float64))
            | (Some(DataType::Float64), Some(DataType::Int64)) => Some(DataType::Float64),
            _ => Some(DataType::Utf8),
        }
    }

    /// Infer structural [`SchemaGraph`] and privacy-hygienic [`DatasetStats`] from a
    /// streaming [`ParquetRecordReader`], refining all-null/empty columns from the Arrow schema.
    pub fn infer_from_parquet(
        reader: &mut ParquetRecordReader,
        path_label: &str,
        options: &InferOptions,
    ) -> Result<(SchemaGraph, DatasetStats)> {
        let arrow_schema = reader.arrow_schema().clone();
        let mut records = Vec::new();
        while records.len() < options.sample_rows {
            match reader.next_record()? {
                Some(rec) => records.push(rec),
                None => break,
            }
        }

        let (mut graph, mut stats) =
            infer_from_json_records_iter(records.into_iter(), path_label, "parquet", options)?;

        // Ensure every Arrow column exists in the schema (even for 0-row or all-null columns)
        // with its exact Arrow-derived structural type.
        let root =
            graph
                .models
                .get_mut(&graph.root_model)
                .ok_or_else(|| MocksmithError::SchemaParse {
                    pointer: "/".to_string(),
                    message: "inferred Parquet schema missing root model".to_string(),
                })?;
        for arrow_field in arrow_schema.fields() {
            let name = arrow_field.name();
            let arrow_ft = arrow_type_to_field_type(arrow_field.data_type());
            if let Some(existing) = root.fields.get_mut(name) {
                if matches!(existing.ty, FieldType::Null) {
                    existing.ty = arrow_ft.clone();
                }
                if arrow_field.is_nullable() {
                    existing.nullable = true;
                }
            } else {
                let mut fs = FieldSchema::new(arrow_ft.clone());
                fs.nullable = arrow_field.is_nullable();
                if !fs.nullable {
                    root.required.push(name.clone());
                }
                root.fields.insert(name.clone(), fs);
            }
            if let Some(col_stat) = stats.columns.iter_mut().find(|c| c.name == *name) {
                if col_stat.inferred_type == "null" {
                    col_stat.inferred_type = arrow_ft.display_name().to_string();
                }
            } else {
                stats.columns.push(crate::stats::ColumnStats {
                    name: name.clone(),
                    inferred_type: arrow_ft.display_name().to_string(),
                    nullable: arrow_field.is_nullable(),
                    null_count: 0,
                    null_ratio: 0.0,
                    distinct_count: 0,
                    distinct_ratio: 0.0,
                    min: None,
                    max: None,
                    min_len: None,
                    max_len: None,
                    quantiles: None,
                    detected_pii: None,
                    pii_class: crate::ir::PiiClass::None,
                    confidence: 0.0,
                    recommended_action: crate::stats::RecommendedAction::Keep,
                    top_values: None,
                });
            }
        }

        Ok((graph, stats))
    }

    fn arrow_type_to_field_type(dt: &DataType) -> FieldType {
        match dt {
            DataType::Null => FieldType::Null,
            DataType::Boolean => FieldType::Bool,
            DataType::Int8
            | DataType::Int16
            | DataType::Int32
            | DataType::Int64
            | DataType::UInt8
            | DataType::UInt16
            | DataType::UInt32
            | DataType::UInt64 => FieldType::Integer,
            DataType::Float16
            | DataType::Float32
            | DataType::Float64
            | DataType::Decimal128(_, _)
            | DataType::Decimal256(_, _) => FieldType::Float,
            DataType::Date32 | DataType::Date64 => FieldType::Date,
            DataType::Timestamp(_, _) => FieldType::DateTime,
            DataType::Dictionary(_, val) => arrow_type_to_field_type(val),
            DataType::List(f) | DataType::LargeList(f) | DataType::FixedSizeList(f, _) => {
                let mut inner = FieldSchema::new(arrow_type_to_field_type(f.data_type()));
                inner.nullable = f.is_nullable();
                FieldType::Array(Box::new(inner))
            }
            DataType::Struct(fields) => {
                let mut model = ModelSchema::new("Struct");
                for f in fields {
                    let mut fs = FieldSchema::new(arrow_type_to_field_type(f.data_type()));
                    fs.nullable = f.is_nullable();
                    if !fs.nullable {
                        model.required.push(f.name().clone());
                    }
                    model.fields.insert(f.name().clone(), fs);
                }
                FieldType::Object(model)
            }
            _ => FieldType::String,
        }
    }

    fn validate_supported_arrow_schema(schema: &Schema) -> Result<()> {
        for field in schema.fields() {
            validate_supported_arrow_type(field.name(), field.data_type())?;
        }
        Ok(())
    }

    fn validate_supported_arrow_type(col: &str, dt: &DataType) -> Result<()> {
        match dt {
            DataType::Null
            | DataType::Boolean
            | DataType::Int8
            | DataType::Int16
            | DataType::Int32
            | DataType::Int64
            | DataType::UInt8
            | DataType::UInt16
            | DataType::UInt32
            | DataType::UInt64
            | DataType::Float16
            | DataType::Float32
            | DataType::Float64
            | DataType::Decimal128(_, _)
            | DataType::Decimal256(_, _)
            | DataType::Utf8
            | DataType::LargeUtf8
            | DataType::Utf8View
            | DataType::Binary
            | DataType::LargeBinary
            | DataType::FixedSizeBinary(_)
            | DataType::Date32
            | DataType::Date64
            | DataType::Timestamp(_, _)
            | DataType::Time32(_)
            | DataType::Time64(_) => Ok(()),
            DataType::Dictionary(_, val) => validate_supported_arrow_type(col, val),
            DataType::List(inner)
            | DataType::LargeList(inner)
            | DataType::FixedSizeList(inner, _) => {
                validate_supported_arrow_type(col, inner.data_type())
            }
            DataType::Struct(fields) => {
                for f in fields {
                    validate_supported_arrow_type(&format!("{col}.{}", f.name()), f.data_type())?;
                }
                Ok(())
            }
            unsupported => Err(MocksmithError::DataParse {
                record_index: 0,
                message: format!(
                    "unsupported Arrow data type {unsupported:?} in Parquet column '{col}'"
                ),
            }),
        }
    }

    fn downcast_arrow<'a, T: Array + 'static>(
        arr: &'a dyn Array,
        col: &str,
        record_index: usize,
    ) -> Result<&'a T> {
        arr.as_any()
            .downcast_ref::<T>()
            .ok_or_else(|| MocksmithError::DataParse {
                record_index,
                message: format!(
                    "unexpected Arrow array implementation for type {:?} in column '{col}'",
                    arr.data_type()
                ),
            })
    }

    fn arrow_cell_to_json(
        arr: &dyn Array,
        row: usize,
        col: &str,
        record_index: usize,
    ) -> Result<Value> {
        if arr.is_null(row) {
            return Ok(Value::Null);
        }
        match arr.data_type() {
            DataType::Null => Ok(Value::Null),
            DataType::Boolean => {
                let a = downcast_arrow::<BooleanArray>(arr, col, record_index)?;
                Ok(Value::Bool(a.value(row)))
            }
            DataType::Int8 => Ok(Value::Number(Number::from(
                downcast_arrow::<Int8Array>(arr, col, record_index)?.value(row),
            ))),
            DataType::Int16 => Ok(Value::Number(Number::from(
                downcast_arrow::<Int16Array>(arr, col, record_index)?.value(row),
            ))),
            DataType::Int32 => Ok(Value::Number(Number::from(
                downcast_arrow::<Int32Array>(arr, col, record_index)?.value(row),
            ))),
            DataType::Int64 => Ok(Value::Number(Number::from(
                downcast_arrow::<Int64Array>(arr, col, record_index)?.value(row),
            ))),
            DataType::UInt8 => Ok(Value::Number(Number::from(
                downcast_arrow::<UInt8Array>(arr, col, record_index)?.value(row),
            ))),
            DataType::UInt16 => Ok(Value::Number(Number::from(
                downcast_arrow::<UInt16Array>(arr, col, record_index)?.value(row),
            ))),
            DataType::UInt32 => Ok(Value::Number(Number::from(
                downcast_arrow::<UInt32Array>(arr, col, record_index)?.value(row),
            ))),
            DataType::UInt64 => Ok(Value::Number(Number::from(
                downcast_arrow::<UInt64Array>(arr, col, record_index)?.value(row),
            ))),
            DataType::Float16 => {
                let f = downcast_arrow::<Float16Array>(arr, col, record_index)?
                    .value(row)
                    .to_f64();
                finite_f64_to_json(f, col, record_index)
            }
            DataType::Float32 => {
                let f =
                    f64::from(downcast_arrow::<Float32Array>(arr, col, record_index)?.value(row));
                finite_f64_to_json(f, col, record_index)
            }
            DataType::Float64 => {
                let f = downcast_arrow::<Float64Array>(arr, col, record_index)?.value(row);
                finite_f64_to_json(f, col, record_index)
            }
            DataType::Decimal128(_, scale) => {
                let raw = downcast_arrow::<Decimal128Array>(arr, col, record_index)?.value(row);
                let f = (raw as f64) / 10_f64.powi(i32::from(*scale));
                finite_f64_to_json(f, col, record_index)
            }
            DataType::Decimal256(_, _) => {
                let s =
                    downcast_arrow::<Decimal256Array>(arr, col, record_index)?.value_as_string(row);
                let f: f64 = s.parse().map_err(|_| MocksmithError::DataParse {
                    record_index,
                    message: format!("non-representable Decimal256 value in column '{col}'"),
                })?;
                finite_f64_to_json(f, col, record_index)
            }
            DataType::Utf8 => Ok(Value::String(
                downcast_arrow::<StringArray>(arr, col, record_index)?
                    .value(row)
                    .to_string(),
            )),
            DataType::LargeUtf8 => Ok(Value::String(
                downcast_arrow::<LargeStringArray>(arr, col, record_index)?
                    .value(row)
                    .to_string(),
            )),
            DataType::Utf8View => Ok(Value::String(
                downcast_arrow::<StringViewArray>(arr, col, record_index)?
                    .value(row)
                    .to_string(),
            )),
            DataType::Binary => {
                let b = downcast_arrow::<BinaryArray>(arr, col, record_index)?.value(row);
                Ok(Value::String(crate::generator::realistic::encode_base64(b)))
            }
            DataType::LargeBinary => {
                let b = downcast_arrow::<LargeBinaryArray>(arr, col, record_index)?.value(row);
                Ok(Value::String(crate::generator::realistic::encode_base64(b)))
            }
            DataType::FixedSizeBinary(_) => {
                let b = downcast_arrow::<FixedSizeBinaryArray>(arr, col, record_index)?.value(row);
                Ok(Value::String(crate::generator::realistic::encode_base64(b)))
            }
            DataType::Date32 => {
                let days = downcast_arrow::<Date32Array>(arr, col, record_index)?.value(row);
                days_since_epoch_to_iso(days, col, record_index).map(Value::String)
            }
            DataType::Date64 => {
                let ms = downcast_arrow::<Date64Array>(arr, col, record_index)?.value(row);
                let days = ms.div_euclid(86_400_000) as i32;
                days_since_epoch_to_iso(days, col, record_index).map(Value::String)
            }
            DataType::Timestamp(unit, _) => {
                let ts = match unit {
                    TimeUnit::Second => {
                        let v = downcast_arrow::<TimestampSecondArray>(arr, col, record_index)?
                            .value(row);
                        jiff::Timestamp::from_second(v)
                    }
                    TimeUnit::Millisecond => {
                        let v =
                            downcast_arrow::<TimestampMillisecondArray>(arr, col, record_index)?
                                .value(row);
                        jiff::Timestamp::from_millisecond(v)
                    }
                    TimeUnit::Microsecond => {
                        let v =
                            downcast_arrow::<TimestampMicrosecondArray>(arr, col, record_index)?
                                .value(row);
                        jiff::Timestamp::from_microsecond(v)
                    }
                    TimeUnit::Nanosecond => {
                        let v = downcast_arrow::<TimestampNanosecondArray>(arr, col, record_index)?
                            .value(row);
                        jiff::Timestamp::from_nanosecond(i128::from(v))
                    }
                }
                .map_err(|_| MocksmithError::DataParse {
                    record_index,
                    message: format!("out-of-range Parquet timestamp in column '{col}'"),
                })?;
                Ok(Value::String(ts.to_string()))
            }
            DataType::Time32(TimeUnit::Second) => {
                let secs = downcast_arrow::<Time32SecondArray>(arr, col, record_index)?.value(row);
                Ok(Value::String(format_time_ns(
                    i64::from(secs) * 1_000_000_000,
                )))
            }
            DataType::Time32(TimeUnit::Millisecond) => {
                let ms =
                    downcast_arrow::<Time32MillisecondArray>(arr, col, record_index)?.value(row);
                Ok(Value::String(format_time_ns(i64::from(ms) * 1_000_000)))
            }
            DataType::Time64(TimeUnit::Microsecond) => {
                let us =
                    downcast_arrow::<Time64MicrosecondArray>(arr, col, record_index)?.value(row);
                let ns = us
                    .checked_mul(1_000)
                    .ok_or_else(|| MocksmithError::DataParse {
                        record_index,
                        message: format!("out-of-range Parquet Time64 value in column '{col}'"),
                    })?;
                Ok(Value::String(format_time_ns(ns)))
            }
            DataType::Time64(TimeUnit::Nanosecond) => {
                let ns =
                    downcast_arrow::<Time64NanosecondArray>(arr, col, record_index)?.value(row);
                Ok(Value::String(format_time_ns(ns)))
            }
            DataType::Dictionary(_, _) => {
                downcast_dictionary_array!(
                    arr => {
                        let key_idx = arr.keys().value(row);
                        #[allow(clippy::unnecessary_fallible_conversions)]
                        let idx = usize::try_from(key_idx).map_err(|_| MocksmithError::DataParse {
                            record_index,
                            message: format!("invalid dictionary key index in column '{col}'"),
                        })?;
                        arrow_cell_to_json(arr.values().as_ref(), idx, col, record_index)
                    }
                    _ => Err(MocksmithError::DataParse {
                        record_index,
                        message: format!("unsupported dictionary array in column '{col}'"),
                    })
                )
            }
            DataType::List(_) => {
                let a = downcast_arrow::<ListArray>(arr, col, record_index)?;
                let list_val = a.value(row);
                let mut out = Vec::with_capacity(list_val.len());
                for i in 0..list_val.len() {
                    out.push(arrow_cell_to_json(list_val.as_ref(), i, col, record_index)?);
                }
                Ok(Value::Array(out))
            }
            DataType::LargeList(_) => {
                let a = downcast_arrow::<LargeListArray>(arr, col, record_index)?;
                let list_val = a.value(row);
                let mut out = Vec::with_capacity(list_val.len());
                for i in 0..list_val.len() {
                    out.push(arrow_cell_to_json(list_val.as_ref(), i, col, record_index)?);
                }
                Ok(Value::Array(out))
            }
            DataType::FixedSizeList(_, _) => {
                let a = downcast_arrow::<FixedSizeListArray>(arr, col, record_index)?;
                let list_val = a.value(row);
                let mut out = Vec::with_capacity(list_val.len());
                for i in 0..list_val.len() {
                    out.push(arrow_cell_to_json(list_val.as_ref(), i, col, record_index)?);
                }
                Ok(Value::Array(out))
            }
            DataType::Struct(fields) => {
                let a = downcast_arrow::<StructArray>(arr, col, record_index)?;
                let mut map = Map::with_capacity(fields.len());
                for (idx, f) in fields.iter().enumerate() {
                    let sub_col = format!("{col}.{}", f.name());
                    let v =
                        arrow_cell_to_json(a.column(idx).as_ref(), row, &sub_col, record_index)?;
                    map.insert(f.name().clone(), v);
                }
                Ok(Value::Object(map))
            }
            other => Err(MocksmithError::DataParse {
                record_index,
                message: format!("unsupported Arrow data type {other:?} in column '{col}'"),
            }),
        }
    }

    fn finite_f64_to_json(f: f64, col: &str, record_index: usize) -> Result<Value> {
        if !f.is_finite() {
            return Err(MocksmithError::DataParse {
                record_index,
                message: format!("non-finite floating-point value in Parquet column '{col}'"),
            });
        }
        Number::from_f64(f)
            .map(Value::Number)
            .ok_or_else(|| MocksmithError::DataParse {
                record_index,
                message: format!("non-representable float in Parquet column '{col}'"),
            })
    }

    fn days_since_epoch_to_iso(days: i32, col: &str, record_index: usize) -> Result<String> {
        let epoch = jiff::civil::date(1970, 1, 1);
        let span = jiff::Span::new().days(i64::from(days));
        let date = epoch
            .checked_add(span)
            .map_err(|_| MocksmithError::DataParse {
                record_index,
                message: format!("out-of-range Parquet date in column '{col}'"),
            })?;
        Ok(date.to_string())
    }

    fn iso_to_days_since_epoch(s: &str, col: &str) -> Result<i32> {
        let date: jiff::civil::Date = s.trim().parse().map_err(|_| MocksmithError::DataParse {
            record_index: 0,
            message: format!("invalid ISO-8601 date for Parquet Date32 column '{col}'"),
        })?;
        let epoch = jiff::civil::date(1970, 1, 1);
        let days = epoch
            .until(date)
            .map_err(|_| MocksmithError::DataParse {
                record_index: 0,
                message: format!("date out of range for Parquet Date32 column '{col}'"),
            })?
            .get_days();
        Ok(days)
    }

    fn format_time_ns(total_ns: i64) -> String {
        let clamped = total_ns.max(0);
        let total_secs = clamped / 1_000_000_000;
        let sub_ns = clamped % 1_000_000_000;
        let h = (total_secs / 3600) % 24;
        let m = (total_secs % 3600) / 60;
        let s = total_secs % 60;
        if sub_ns == 0 {
            format!("{h:02}:{m:02}:{s:02}")
        } else if sub_ns % 1_000_000 == 0 {
            format!("{h:02}:{m:02}:{s:02}.{:03}", sub_ns / 1_000_000)
        } else if sub_ns % 1_000 == 0 {
            format!("{h:02}:{m:02}:{s:02}.{:06}", sub_ns / 1_000)
        } else {
            format!("{h:02}:{m:02}:{s:02}.{sub_ns:09}")
        }
    }

    fn build_record_batch(
        schema: &SchemaRef,
        rows: &[Value],
        batch_offset: usize,
    ) -> Result<RecordBatch> {
        let mut columns: Vec<ArrayRef> = Vec::with_capacity(schema.fields().len());
        for field in schema.fields() {
            let vals: Vec<Option<&Value>> = rows
                .iter()
                .map(|r| r.as_object().and_then(|m| m.get(field.name())))
                .collect();
            let col_arr = build_arrow_array(field, &vals, batch_offset)?;
            columns.push(col_arr);
        }
        RecordBatch::try_new(schema.clone(), columns).map_err(|e| {
            MocksmithError::Io(std::io::Error::other(format!(
                "failed to construct Arrow RecordBatch: {e}"
            )))
        })
    }

    fn build_arrow_array(
        field: &Field,
        values: &[Option<&Value>],
        batch_offset: usize,
    ) -> Result<ArrayRef> {
        let col = field.name();
        let len = values.len();
        if !field.is_nullable() && !matches!(field.data_type(), DataType::Null) {
            for (i, &v) in values.iter().enumerate() {
                if matches!(v, None | Some(Value::Null)) {
                    return Err(MocksmithError::DataParse {
                        record_index: batch_offset + i,
                        message: format!(
                            "null or missing value for non-nullable Parquet column '{col}'"
                        ),
                    });
                }
            }
        }
        match field.data_type() {
            DataType::Null => {
                let mut b = NullBuilder::new();
                b.append_nulls(len);
                Ok(Arc::new(b.finish()))
            }
            DataType::Boolean => {
                let mut b = BooleanBuilder::with_capacity(len);
                for &v in values {
                    match v {
                        None | Some(Value::Null) => b.append_null(),
                        Some(Value::Bool(val)) => b.append_value(*val),
                        Some(Value::String(s)) if s.eq_ignore_ascii_case("true") => {
                            b.append_value(true)
                        }
                        Some(Value::String(s)) if s.eq_ignore_ascii_case("false") => {
                            b.append_value(false)
                        }
                        _ => {
                            return Err(MocksmithError::DataParse {
                                record_index: 0,
                                message: format!(
                                    "expected boolean value for Parquet column '{col}'"
                                ),
                            });
                        }
                    }
                }
                Ok(Arc::new(b.finish()))
            }
            DataType::Int8 => {
                build_int_array::<Int8Builder, i8>(values, col, |i| i8::try_from(i).ok())
            }
            DataType::Int16 => {
                build_int_array::<Int16Builder, i16>(values, col, |i| i16::try_from(i).ok())
            }
            DataType::Int32 => {
                build_int_array::<Int32Builder, i32>(values, col, |i| i32::try_from(i).ok())
            }
            DataType::Int64 => {
                let mut b = Int64Builder::with_capacity(len);
                for &v in values {
                    match v {
                        None | Some(Value::Null) => b.append_null(),
                        Some(val) => b.append_value(json_to_i64(val, col)?),
                    }
                }
                Ok(Arc::new(b.finish()))
            }
            DataType::UInt8 => {
                build_uint_array::<UInt8Builder, u8>(values, col, |u| u8::try_from(u).ok())
            }
            DataType::UInt16 => {
                build_uint_array::<UInt16Builder, u16>(values, col, |u| u16::try_from(u).ok())
            }
            DataType::UInt32 => {
                build_uint_array::<UInt32Builder, u32>(values, col, |u| u32::try_from(u).ok())
            }
            DataType::UInt64 => {
                let mut b = UInt64Builder::with_capacity(len);
                for &v in values {
                    match v {
                        None | Some(Value::Null) => b.append_null(),
                        Some(val) => b.append_value(json_to_u64(val, col)?),
                    }
                }
                Ok(Arc::new(b.finish()))
            }
            DataType::Float32 => {
                let mut b = Float32Builder::with_capacity(len);
                for &v in values {
                    match v {
                        None | Some(Value::Null) => b.append_null(),
                        Some(val) => b.append_value(json_to_f64(val, col)? as f32),
                    }
                }
                Ok(Arc::new(b.finish()))
            }
            DataType::Float64 => {
                let mut b = Float64Builder::with_capacity(len);
                for &v in values {
                    match v {
                        None | Some(Value::Null) => b.append_null(),
                        Some(val) => b.append_value(json_to_f64(val, col)?),
                    }
                }
                Ok(Arc::new(b.finish()))
            }
            DataType::Utf8 => {
                let mut b = StringBuilder::with_capacity(len, len * 16);
                for &v in values {
                    match v {
                        None | Some(Value::Null) => b.append_null(),
                        Some(Value::String(s)) => b.append_value(s),
                        Some(other) => {
                            let encoded = serde_json::to_string(other)?;
                            b.append_value(&encoded);
                        }
                    }
                }
                Ok(Arc::new(b.finish()))
            }
            DataType::LargeUtf8 => {
                let mut b = LargeStringBuilder::with_capacity(len, len * 16);
                for &v in values {
                    match v {
                        None | Some(Value::Null) => b.append_null(),
                        Some(Value::String(s)) => b.append_value(s),
                        Some(other) => {
                            let encoded = serde_json::to_string(other)?;
                            b.append_value(&encoded);
                        }
                    }
                }
                Ok(Arc::new(b.finish()))
            }
            DataType::Date32 => {
                let mut b = Date32Builder::with_capacity(len);
                for &v in values {
                    match v {
                        None | Some(Value::Null) => b.append_null(),
                        Some(Value::String(s)) => b.append_value(iso_to_days_since_epoch(s, col)?),
                        _ => {
                            return Err(MocksmithError::DataParse {
                                record_index: 0,
                                message: format!(
                                    "expected ISO-8601 date string for Parquet Date32 column '{col}'"
                                ),
                            });
                        }
                    }
                }
                Ok(Arc::new(b.finish()))
            }
            DataType::Timestamp(unit, tz) => build_timestamp_array(values, *unit, tz.clone(), col),
            DataType::List(item_field) => build_list_array(item_field, values, col, batch_offset),
            DataType::Struct(sub_fields) => {
                build_struct_array(sub_fields, values, col, batch_offset)
            }
            other => Err(MocksmithError::DataParse {
                record_index: 0,
                message: format!(
                    "unsupported Arrow output data type {other:?} for Parquet column '{col}'"
                ),
            }),
        }
    }

    trait PrimitiveAppend<T> {
        fn with_cap(cap: usize) -> Self;
        fn push_null(&mut self);
        fn push_val(&mut self, val: T);
        fn finish_arr(self) -> ArrayRef;
    }

    macro_rules! impl_prim_append {
        ($builder:ty, $ty:ty) => {
            impl PrimitiveAppend<$ty> for $builder {
                fn with_cap(cap: usize) -> Self {
                    Self::with_capacity(cap)
                }
                fn push_null(&mut self) {
                    self.append_null();
                }
                fn push_val(&mut self, val: $ty) {
                    self.append_value(val);
                }
                fn finish_arr(mut self) -> ArrayRef {
                    Arc::new(self.finish())
                }
            }
        };
    }

    impl_prim_append!(Int8Builder, i8);
    impl_prim_append!(Int16Builder, i16);
    impl_prim_append!(Int32Builder, i32);
    impl_prim_append!(UInt8Builder, u8);
    impl_prim_append!(UInt16Builder, u16);
    impl_prim_append!(UInt32Builder, u32);

    fn build_int_array<B: PrimitiveAppend<T>, T>(
        values: &[Option<&Value>],
        col: &str,
        convert: impl Fn(i64) -> Option<T>,
    ) -> Result<ArrayRef> {
        let mut b = B::with_cap(values.len());
        for &v in values {
            match v {
                None | Some(Value::Null) => b.push_null(),
                Some(val) => {
                    let i = json_to_i64(val, col)?;
                    let narrowed = convert(i).ok_or_else(|| MocksmithError::DataParse {
                        record_index: 0,
                        message: format!("integer value out of range for Parquet column '{col}'"),
                    })?;
                    b.push_val(narrowed);
                }
            }
        }
        Ok(b.finish_arr())
    }

    fn build_uint_array<B: PrimitiveAppend<T>, T>(
        values: &[Option<&Value>],
        col: &str,
        convert: impl Fn(u64) -> Option<T>,
    ) -> Result<ArrayRef> {
        let mut b = B::with_cap(values.len());
        for &v in values {
            match v {
                None | Some(Value::Null) => b.push_null(),
                Some(val) => {
                    let u = json_to_u64(val, col)?;
                    let narrowed = convert(u).ok_or_else(|| MocksmithError::DataParse {
                        record_index: 0,
                        message: format!(
                            "unsigned integer value out of range for Parquet column '{col}'"
                        ),
                    })?;
                    b.push_val(narrowed);
                }
            }
        }
        Ok(b.finish_arr())
    }

    fn build_timestamp_array(
        values: &[Option<&Value>],
        unit: TimeUnit,
        tz: Option<Arc<str>>,
        col: &str,
    ) -> Result<ArrayRef> {
        let len = values.len();
        let parse_ts = |v: &Value| -> Result<jiff::Timestamp> {
            let s = v.as_str().ok_or_else(|| MocksmithError::DataParse {
                record_index: 0,
                message: format!("expected RFC 3339 timestamp string for Parquet column '{col}'"),
            })?;
            s.trim()
                .parse::<jiff::Timestamp>()
                .map_err(|_| MocksmithError::DataParse {
                    record_index: 0,
                    message: format!("invalid RFC 3339 timestamp for Parquet column '{col}'"),
                })
        };

        let arr: ArrayRef = match unit {
            TimeUnit::Second => {
                let mut b = TimestampSecondBuilder::with_capacity(len);
                for &v in values {
                    match v {
                        None | Some(Value::Null) => b.append_null(),
                        Some(val) => b.append_value(parse_ts(val)?.as_second()),
                    }
                }
                Arc::new(b.finish().with_timezone_opt(tz))
            }
            TimeUnit::Millisecond => {
                let mut b = TimestampMillisecondBuilder::with_capacity(len);
                for &v in values {
                    match v {
                        None | Some(Value::Null) => b.append_null(),
                        Some(val) => b.append_value(parse_ts(val)?.as_millisecond()),
                    }
                }
                Arc::new(b.finish().with_timezone_opt(tz))
            }
            TimeUnit::Microsecond => {
                let mut b = TimestampMicrosecondBuilder::with_capacity(len);
                for &v in values {
                    match v {
                        None | Some(Value::Null) => b.append_null(),
                        Some(val) => b.append_value(parse_ts(val)?.as_microsecond()),
                    }
                }
                Arc::new(b.finish().with_timezone_opt(tz))
            }
            TimeUnit::Nanosecond => {
                let mut b = TimestampNanosecondBuilder::with_capacity(len);
                for &v in values {
                    match v {
                        None | Some(Value::Null) => b.append_null(),
                        Some(val) => {
                            let ns = i64::try_from(parse_ts(val)?.as_nanosecond()).map_err(
                                |_| MocksmithError::DataParse {
                                    record_index: 0,
                                    message: format!(
                                        "timestamp out of nanosecond i64 range in column '{col}'"
                                    ),
                                },
                            )?;
                            b.append_value(ns);
                        }
                    }
                }
                Arc::new(b.finish().with_timezone_opt(tz))
            }
        };
        Ok(arr)
    }

    fn build_list_array(
        item_field: &Arc<Field>,
        values: &[Option<&Value>],
        col: &str,
        batch_offset: usize,
    ) -> Result<ArrayRef> {
        let mut flat_items: Vec<Option<&Value>> = Vec::new();
        let mut offsets: Vec<i32> = Vec::with_capacity(values.len() + 1);
        let mut nulls = arrow_array::builder::NullBufferBuilder::new(values.len());
        offsets.push(0);

        for &v in values {
            match v {
                None | Some(Value::Null) => {
                    nulls.append_null();
                    let last = offsets.last().copied().unwrap_or(0);
                    offsets.push(last);
                }
                Some(Value::Array(arr)) => {
                    nulls.append_non_null();
                    for item in arr {
                        flat_items.push(Some(item));
                    }
                    let next =
                        i32::try_from(flat_items.len()).map_err(|_| MocksmithError::DataParse {
                            record_index: batch_offset,
                            message: format!("list offset overflow in Parquet column '{col}'"),
                        })?;
                    offsets.push(next);
                }
                _ => {
                    return Err(MocksmithError::DataParse {
                        record_index: batch_offset,
                        message: format!("expected JSON array for Parquet List column '{col}'"),
                    });
                }
            }
        }

        let child_array = build_arrow_array(item_field, &flat_items, batch_offset)?;

        let offset_buf = arrow_buffer::OffsetBuffer::new(offsets.into());
        let list_arr =
            ListArray::try_new(item_field.clone(), offset_buf, child_array, nulls.finish())
                .map_err(|e| MocksmithError::DataParse {
                    record_index: batch_offset,
                    message: format!("failed to build Arrow List array for column '{col}': {e}"),
                })?;
        Ok(Arc::new(list_arr))
    }

    fn build_struct_array(
        sub_fields: &Fields,
        values: &[Option<&Value>],
        col: &str,
        batch_offset: usize,
    ) -> Result<ArrayRef> {
        let mut nulls = arrow_array::builder::NullBufferBuilder::new(values.len());
        let mut child_vals: Vec<Vec<Option<&Value>>> =
            vec![Vec::with_capacity(values.len()); sub_fields.len()];

        for &v in values {
            match v {
                None | Some(Value::Null) => {
                    nulls.append_null();
                    for cv in &mut child_vals {
                        cv.push(None);
                    }
                }
                Some(Value::Object(map)) => {
                    nulls.append_non_null();
                    for (idx, sf) in sub_fields.iter().enumerate() {
                        child_vals[idx].push(map.get(sf.name()));
                    }
                }
                _ => {
                    return Err(MocksmithError::DataParse {
                        record_index: batch_offset,
                        message: format!("expected JSON object for Parquet Struct column '{col}'"),
                    });
                }
            }
        }

        let mut child_arrays = Vec::with_capacity(sub_fields.len());
        for (idx, sf) in sub_fields.iter().enumerate() {
            child_arrays.push(build_arrow_array(sf, &child_vals[idx], batch_offset)?);
        }

        let struct_arr = StructArray::try_new(sub_fields.clone(), child_arrays, nulls.finish())
            .map_err(|e| MocksmithError::DataParse {
                record_index: batch_offset,
                message: format!("failed to build Arrow Struct array for column '{col}': {e}"),
            })?;
        Ok(Arc::new(struct_arr))
    }

    fn json_to_i64(val: &Value, col: &str) -> Result<i64> {
        match val {
            Value::Number(n) => n.as_i64().ok_or_else(|| MocksmithError::DataParse {
                record_index: 0,
                message: format!("expected exact i64 integer for Parquet column '{col}'"),
            }),
            Value::String(s) => s
                .trim()
                .parse::<i64>()
                .map_err(|_| MocksmithError::DataParse {
                    record_index: 0,
                    message: format!("expected integer string for Parquet column '{col}'"),
                }),
            _ => Err(MocksmithError::DataParse {
                record_index: 0,
                message: format!("expected integer value for Parquet column '{col}'"),
            }),
        }
    }

    fn json_to_u64(val: &Value, col: &str) -> Result<u64> {
        match val {
            Value::Number(n) => n.as_u64().ok_or_else(|| MocksmithError::DataParse {
                record_index: 0,
                message: format!("expected exact u64 integer for Parquet column '{col}'"),
            }),
            Value::String(s) => s
                .trim()
                .parse::<u64>()
                .map_err(|_| MocksmithError::DataParse {
                    record_index: 0,
                    message: format!("expected unsigned integer string for Parquet column '{col}'"),
                }),
            _ => Err(MocksmithError::DataParse {
                record_index: 0,
                message: format!("expected unsigned integer value for Parquet column '{col}'"),
            }),
        }
    }

    fn json_to_f64(val: &Value, col: &str) -> Result<f64> {
        let f = match val {
            Value::Number(n) => n.as_f64().ok_or_else(|| MocksmithError::DataParse {
                record_index: 0,
                message: format!("expected finite number for Parquet column '{col}'"),
            })?,
            Value::String(s) => s
                .trim()
                .parse::<f64>()
                .map_err(|_| MocksmithError::DataParse {
                    record_index: 0,
                    message: format!("expected numeric string for Parquet column '{col}'"),
                })?,
            _ => {
                return Err(MocksmithError::DataParse {
                    record_index: 0,
                    message: format!("expected numeric value for Parquet column '{col}'"),
                });
            }
        };
        if !f.is_finite() {
            return Err(MocksmithError::DataParse {
                record_index: 0,
                message: format!("non-finite float rejected for Parquet column '{col}'"),
            });
        }
        Ok(f)
    }

    fn to_parquet_compression(c: ParquetCompression) -> Compression {
        match c {
            ParquetCompression::Snappy => Compression::SNAPPY,
            ParquetCompression::Zstd => Compression::ZSTD(ZstdLevel::default()),
            ParquetCompression::Gzip => Compression::GZIP(GzipLevel::default()),
            ParquetCompression::None => Compression::UNCOMPRESSED,
        }
    }

    fn map_parquet_read_err(err: &ParquetError, record_index: usize) -> MocksmithError {
        match err {
            ParquetError::External(e) => {
                if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
                    return MocksmithError::Io(std::io::Error::new(
                        io_err.kind(),
                        io_err.to_string(),
                    ));
                }
                MocksmithError::DataParse {
                    record_index,
                    message: format!("invalid Parquet file: {err}"),
                }
            }
            _ => MocksmithError::DataParse {
                record_index,
                message: format!("invalid Parquet file: {err}"),
            },
        }
    }

    fn map_parquet_write_err(
        err: ParquetError,
        limit_exceeded: &AtomicBool,
        max_bytes: Option<u64>,
    ) -> MocksmithError {
        if limit_exceeded.load(Ordering::Acquire) {
            if let Some(limit) = max_bytes {
                return MocksmithError::ByteLimitExceeded { limit };
            }
        }
        match err {
            ParquetError::External(e) => {
                if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
                    if let Some(limit_err) = io_err
                        .get_ref()
                        .and_then(|inner| inner.downcast_ref::<ByteLimitIoError>())
                    {
                        return MocksmithError::ByteLimitExceeded {
                            limit: limit_err.limit,
                        };
                    }
                    return MocksmithError::Io(std::io::Error::new(
                        io_err.kind(),
                        io_err.to_string(),
                    ));
                }
                MocksmithError::Io(std::io::Error::other(format!("Parquet write error: {e}")))
            }
            other => MocksmithError::Io(std::io::Error::other(format!(
                "Parquet write error: {other}"
            ))),
        }
    }

    // Silence unused import warning when only checking types
    #[allow(dead_code)]
    fn _assert_null_array_type(_: &NullArray) {}
}

#[cfg(feature = "parquet")]
pub type ArrowSchemaRef = arrow_schema::SchemaRef;

#[cfg(feature = "parquet")]
pub use enabled::{
    ParquetRecordReader, ParquetRecordWriter, create_parquet_writer,
    create_parquet_writer_from_arrow_schema, derive_output_arrow_schema,
    infer_arrow_schema_from_records, infer_from_parquet, model_to_arrow_schema,
    read_parquet_arrow_schema_from_bytes, read_parquet_arrow_schema_from_file,
    read_parquet_arrow_schema_from_shared_bytes, validate_parquet_write_options,
};

#[cfg(all(test, not(feature = "parquet")))]
mod disabled_tests {
    use crate::error::MocksmithError;
    use crate::parsers::{self, infer::InferOptions};

    #[test]
    fn disabled_parquet_feature_returns_invalid_argument() {
        let err = parsers::load_schema_from_parquet_bytes(
            b"PAR1".to_vec(),
            "stdin",
            &InferOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(err, MocksmithError::InvalidArgument(_)));
        assert!(err.to_string().contains("--features parquet"));
    }
}

#[cfg(all(test, feature = "parquet"))]
mod tests {
    use std::sync::{Arc, Mutex};

    use arrow_array::RecordBatch;
    use arrow_array::array::Float64Array;
    use arrow_schema::{DataType, Field, Schema};
    use parquet::arrow::ArrowWriter;

    use super::*;
    use crate::anonymize::crypto::Salt;
    use crate::anonymize::policy::Policy;
    use crate::anonymize::{AnonymizeOptions, Anonymizer};
    use crate::error::MocksmithError;
    use crate::generator::{GenerateOptions, Generator, Profile, SeedSource};
    use crate::io::RecordReader;
    use crate::ir::SchemaGraph;
    use crate::parsers::infer::InferOptions;
    use crate::validate::validate_record;

    #[derive(Clone, Default)]
    struct SharedBytes(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for SharedBytes {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl SharedBytes {
        fn into_vec(self) -> Vec<u8> {
            self.0.lock().unwrap().clone()
        }
    }

    #[test]
    fn parquet_roundtrip_all_ir_types_and_all_codecs() {
        let schema_str = r#"{
            "type": "object",
            "required": ["id", "active", "count", "score", "created_at", "birth_date", "status", "tags", "meta"],
            "properties": {
                "id": { "type": "string", "format": "uuid" },
                "active": { "type": "boolean" },
                "count": { "type": "integer", "minimum": 1, "maximum": 500 },
                "score": { "type": "number", "minimum": 0.0, "maximum": 100.0 },
                "nullable_note": { "type": ["string", "null"], "minLength": 2, "maxLength": 12 },
                "created_at": { "type": "string", "format": "date-time" },
                "birth_date": { "type": "string", "format": "date" },
                "status": { "enum": ["open", "closed"] },
                "tags": { "type": "array", "minItems": 1, "maxItems": 3, "items": { "type": "string" } },
                "meta": {
                    "type": "object",
                    "required": ["tier"],
                    "properties": {
                        "tier": { "type": "string" },
                        "rank": { "type": "integer", "minimum": 1, "maximum": 10 }
                    }
                }
            }
        }"#;
        let schema = SchemaGraph::from_json_schema_str(schema_str).unwrap();
        let model = schema.root().unwrap().clone();

        for compression in [
            ParquetCompression::Snappy,
            ParquetCompression::Zstd,
            ParquetCompression::Gzip,
            ParquetCompression::None,
        ] {
            let mut generator = Generator::new(
                schema.clone(),
                GenerateOptions::default().seed_source(SeedSource::Seeded(42)),
            )
            .unwrap();
            let sink = SharedBytes::default();
            let opts = ParquetWriteOptions {
                compression,
                row_group_size: 10,
                batch_size: 7,
            };
            let mut writer =
                create_parquet_writer(sink.clone(), &model, Profile::Realistic, &opts, None)
                    .unwrap();
            for _ in 0..25 {
                let rec = generator.next_record().unwrap();
                writer.write_record(&rec).unwrap();
            }
            let bytes_written = writer.finish().unwrap();
            let raw = sink.into_vec();
            assert_eq!(bytes_written as usize, raw.len());
            assert!(raw.starts_with(b"PAR1"));

            let mut reader = ParquetRecordReader::from_bytes(raw, 8).unwrap();
            let mut read_count = 0usize;
            while let Some(rec) = reader.next_record().unwrap() {
                let viols = validate_record(&rec, &schema, read_count);
                assert!(
                    viols.is_empty(),
                    "codec {compression:?} row {read_count} failed validation: {viols:?}"
                );
                read_count += 1;
            }
            assert_eq!(read_count, 25);
        }
    }

    #[test]
    fn parquet_anonymize_preserves_schema_widens_redact_and_rejects_list_nested_rules() {
        let schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, false),
            Field::new("email", DataType::Utf8, false),
            Field::new("age", DataType::Int32, false),
            Field::new("secret", DataType::Utf8, true),
            Field::new(
                "tags",
                DataType::List(Arc::new(Field::new("item", DataType::Utf8, true))),
                true,
            ),
        ]));

        // Write source Parquet
        let src_sink = SharedBytes::default();
        let mut src_writer = create_parquet_writer_from_arrow_schema(
            src_sink.clone(),
            schema.clone(),
            &ParquetWriteOptions::default(),
            None,
        )
        .unwrap();
        for i in 1..=15 {
            src_writer
                .write_record(&serde_json::json!({
                    "id": 100_000 + i,
                    "email": format!("alice{i}@private.corp"),
                    "age": 20 + i,
                    "secret": "DROP_SECRET",
                    "tags": ["a", "b"],
                }))
                .unwrap();
        }
        src_writer.finish().unwrap();
        let src_bytes = src_sink.into_vec();

        // 1. Fail closed when nested dot-path traverses Arrow List column
        let bad_list_policy = Policy::from_toml_str(
            r#"
version = 1
[columns."users.id"]
strategy = "keep"
[columns."users.email"]
strategy = "redact"
[columns."users.age"]
strategy = "keep"
[columns."users.secret"]
strategy = "drop"
[columns."users.tags.inner"]
strategy = "redact"
"#,
        )
        .unwrap();
        let list_err = derive_output_arrow_schema(&schema, "users", &bad_list_policy).unwrap_err();
        assert!(matches!(list_err, MocksmithError::Anonymize { .. }));

        // 2. Valid Parquet -> Parquet anonymization with FPE integer + keep + drop + on_parse_error widen
        let policy = Policy::from_toml_str(
            r#"
version = 1
[columns."users.id"]
strategy = "fpe"
canonical_type = "integer"
width = 8
[columns."users.email"]
strategy = "pseudonymize"
semantic = "email"
[columns."users.age"]
strategy = "generalize"
bucket_size = 10
on_parse_error = "redact"
[columns."users.secret"]
strategy = "drop"
[columns."users.tags"]
strategy = "keep"
"#,
        )
        .unwrap();

        let (out_schema, warnings) = derive_output_arrow_schema(&schema, "users", &policy).unwrap();
        // secret dropped; id remains Int64; age widened to Utf8 because on_parse_error = "redact"
        assert_eq!(out_schema.fields().len(), 4);
        assert_eq!(
            out_schema.field_with_name("id").unwrap().data_type(),
            &DataType::Int64
        );
        assert_eq!(
            out_schema.field_with_name("age").unwrap().data_type(),
            &DataType::Utf8
        );
        assert!(warnings.iter().any(|w| w.contains("widened")));

        let salt = Salt::from_bytes((0u8..32).collect(), false).unwrap().0;
        let mut anon = Anonymizer::new(policy, Some(salt), AnonymizeOptions::default()).unwrap();
        let mut reader = ParquetRecordReader::from_bytes(src_bytes.clone(), 8).unwrap();
        let out_sink = SharedBytes::default();
        let out_writer = create_parquet_writer_from_arrow_schema(
            out_sink.clone(),
            out_schema,
            &ParquetWriteOptions::default(),
            None,
        )
        .unwrap();
        let stats = anon
            .anonymize_stream("users", &mut reader, out_writer)
            .unwrap();
        assert_eq!(stats.rows_processed, 15);
        let out_bytes = out_sink.into_vec();
        assert!(!String::from_utf8_lossy(&out_bytes).contains("private.corp"));
        assert!(!String::from_utf8_lossy(&out_bytes).contains("DROP_SECRET"));

        // 3. Infer schema & stats from Parquet (non-PII quantiles emitted, PII suppressed)
        let mut inf_reader = ParquetRecordReader::from_bytes(src_bytes, 8).unwrap();
        let (_g, ds_stats) =
            infer_from_parquet(&mut inf_reader, "users.parquet", &InferOptions::default()).unwrap();
        assert_eq!(ds_stats.format, "parquet");
        assert_eq!(ds_stats.rows_scanned, 15);
        assert!(ds_stats.has_pii());
        let age_col = ds_stats.columns.iter().find(|c| c.name == "age").unwrap();
        let email_col = ds_stats.columns.iter().find(|c| c.name == "email").unwrap();
        assert!(age_col.quantiles.is_some());
        assert!(email_col.quantiles.is_none());
    }

    #[test]
    fn parquet_rejects_non_finite_float_without_leaking_values() {
        let schema = Arc::new(Schema::new(vec![Field::new(
            "val",
            DataType::Float64,
            false,
        )]));
        let arr = Arc::new(Float64Array::from(vec![1.5, f64::NAN]));
        let batch = RecordBatch::try_new(schema.clone(), vec![arr]).unwrap();
        let mut buf = Vec::new();
        {
            let mut w = ArrowWriter::try_new(&mut buf, schema, None).unwrap();
            w.write(&batch).unwrap();
            w.close().unwrap();
        }
        let mut reader = ParquetRecordReader::from_bytes(buf, 8).unwrap();
        assert!(reader.next_record().unwrap().is_some());
        let err = reader.next_record().unwrap_err();
        assert!(matches!(
            err,
            MocksmithError::DataParse {
                record_index: 1,
                ..
            }
        ));
        assert!(err.to_string().contains("non-finite"));
    }

    #[test]
    fn parquet_keep_fails_closed_on_lossy_binary_and_decimal_columns() {
        let bin_schema = Arc::new(Schema::new(vec![
            Field::new("raw_bin", DataType::Binary, false),
            Field::new("price", DataType::Decimal128(38, 6), false),
        ]));
        let keep_bin = Policy::from_toml_str(
            r#"
version = 1
[columns."t.raw_bin"]
strategy = "keep"
[columns."t.price"]
strategy = "drop"
"#,
        )
        .unwrap();
        let err_bin = derive_output_arrow_schema(&bin_schema, "t", &keep_bin).unwrap_err();
        assert!(matches!(err_bin, MocksmithError::Anonymize { .. }));
        assert!(err_bin.to_string().contains("losslessly"));

        let keep_dec = Policy::from_toml_str(
            r#"
version = 1
[columns."t.raw_bin"]
strategy = "drop"
[columns."t.price"]
strategy = "keep"
"#,
        )
        .unwrap();
        let err_dec = derive_output_arrow_schema(&bin_schema, "t", &keep_dec).unwrap_err();
        assert!(matches!(err_dec, MocksmithError::Anonymize { .. }));

        // Redact/drop on binary & decimal still succeed cleanly
        let safe_pol = Policy::from_toml_str(
            r#"
version = 1
[columns."t.raw_bin"]
strategy = "redact"
[columns."t.price"]
strategy = "drop"
"#,
        )
        .unwrap();
        let (out_schema, _) = derive_output_arrow_schema(&bin_schema, "t", &safe_pol).unwrap();
        assert_eq!(out_schema.fields().len(), 1);
        assert_eq!(out_schema.field(0).data_type(), &DataType::Utf8);
    }

    #[test]
    fn parquet_writer_rejects_null_for_non_nullable_field() {
        let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int64, false)]));
        let sink = SharedBytes::default();
        let mut writer = create_parquet_writer_from_arrow_schema(
            sink,
            schema,
            &ParquetWriteOptions::default(),
            None,
        )
        .unwrap();
        writer.write_record(&serde_json::json!({"id": 1})).unwrap();
        writer
            .write_record(&serde_json::json!({"id": null}))
            .unwrap();
        let err = writer.finish().unwrap_err();
        assert!(matches!(
            err,
            MocksmithError::DataParse {
                record_index: 1,
                ..
            }
        ));
        assert!(err.to_string().contains("non-nullable"));
    }

    #[test]
    fn time64_preserves_submillisecond_precision_date64_keep_fails_closed_and_max_bytes_typed() {
        use arrow_array::RecordBatch;
        use arrow_array::array::{Time64MicrosecondArray, Time64NanosecondArray};
        use arrow_schema::TimeUnit;
        use parquet::arrow::ArrowWriter;

        // 1. Time64 microsecond and nanosecond precision preserved on read
        let schema = Arc::new(Schema::new(vec![
            Field::new("t_us", DataType::Time64(TimeUnit::Microsecond), false),
            Field::new("t_ns", DataType::Time64(TimeUnit::Nanosecond), false),
        ]));
        let us_val = (12 * 3600 + 34 * 60 + 56) * 1_000_000 + 123_456;
        let ns_val = (12 * 3600 + 34 * 60 + 56) * 1_000_000_000 + 123_456_789;
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                Arc::new(Time64MicrosecondArray::from(vec![us_val])),
                Arc::new(Time64NanosecondArray::from(vec![ns_val])),
            ],
        )
        .unwrap();
        let mut buf = Vec::new();
        {
            let mut w = ArrowWriter::try_new(&mut buf, schema, None).unwrap();
            w.write(&batch).unwrap();
            w.close().unwrap();
        }
        let mut reader = ParquetRecordReader::from_bytes(buf, 8).unwrap();
        let rec = reader.next_record().unwrap().unwrap();
        assert_eq!(rec["t_us"], "12:34:56.123456");
        assert_eq!(rec["t_ns"], "12:34:56.123456789");

        // 2. Date64 fails closed under strategy = "keep" (no silent ms truncation)
        let date64_schema = Arc::new(Schema::new(vec![Field::new("d", DataType::Date64, true)]));
        let keep_pol = Policy::from_toml_str(
            r#"
version = 1
[columns."t.d"]
strategy = "keep"
"#,
        )
        .unwrap();
        let err_date64 = derive_output_arrow_schema(&date64_schema, "t", &keep_pol).unwrap_err();
        assert!(matches!(err_date64, MocksmithError::Anonymize { .. }));

        // 3. ParquetRecordWriter returns typed ByteLimitExceeded when max_bytes is breached
        let small_schema = Arc::new(Schema::new(vec![Field::new("s", DataType::Utf8, false)]));
        let sink = SharedBytes::default();
        let mut writer = create_parquet_writer_from_arrow_schema(
            sink,
            small_schema,
            &ParquetWriteOptions::default(),
            Some(16),
        )
        .unwrap();
        writer
            .write_record(&serde_json::json!({"s": "exceed-sixteen-bytes-payload"}))
            .unwrap();
        let err_limit = writer.finish().unwrap_err();
        assert!(matches!(
            err_limit,
            MocksmithError::ByteLimitExceeded { limit: 16 }
        ));
    }
}
