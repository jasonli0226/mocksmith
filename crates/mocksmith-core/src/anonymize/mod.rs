pub mod crypto;
pub mod ff1;
pub mod policy;
pub mod transforms;

#[cfg(feature = "parallel")]
use rayon::prelude::*;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::anonymize::crypto::{CollisionGuard, CollisionQuery, Salt, normalize_value};
use crate::anonymize::policy::{OnParseError, Policy, ResolvedRule, Strategy};
use crate::error::{MocksmithError, Result};
use crate::io::{OutputFormat, RecordReader, RecordWriter, create_dynamic_writer, create_reader};

pub const DEFAULT_BATCH_SIZE: usize = 1024;

/// Runtime options for [`Anonymizer`].
#[derive(Debug, Clone)]
pub struct AnonymizeOptions {
    pub verify_unique: bool,
    pub jobs: Option<usize>,
    pub batch_size: usize,
}

impl Default for AnonymizeOptions {
    fn default() -> Self {
        Self {
            verify_unique: false,
            jobs: None,
            batch_size: DEFAULT_BATCH_SIZE,
        }
    }
}

/// Summary of how a single top-level column will be transformed (used by `--dry-run`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ColumnPlan {
    pub column: String,
    pub strategy: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic: Option<String>,
    /// True when an in-memory `CollisionGuard` is active (`pseudonymize` with `unique = true` or `--verify-unique`).
    pub unique: bool,
    /// True when the strategy is inherently bijective in O(1) memory (`fpe`).
    pub bijective: bool,
}

/// Per-dataset execution statistics returned after streaming anonymization.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DatasetAnonymizeStats {
    pub rows_processed: u64,
    pub bytes_written: u64,
    pub collisions_repaired: u64,
}

/// Streaming dataset anonymizer sharing a salted [`CollisionGuard`] across files in one run.
pub struct Anonymizer {
    policy: Policy,
    salt: Option<Salt>,
    options: AnonymizeOptions,
    collision_guard: CollisionGuard,
}

impl Anonymizer {
    pub fn new(policy: Policy, salt: Option<Salt>, options: AnonymizeOptions) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            policy,
            salt,
            options,
            collision_guard: CollisionGuard::new(),
        })
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn total_collisions_repaired(&self) -> u64 {
        self.collision_guard.collisions_repaired()
    }

    /// Resolve and validate a dry-run transformation plan for known column names.
    ///
    /// Fails closed with [`MocksmithError::Policy`] if any column is unmatched under
    /// `defaults.on_unmatched_column = "error"`.
    pub fn plan_columns(&self, alias: &str, columns: &[String]) -> Result<Vec<ColumnPlan>> {
        let mut plan = Vec::with_capacity(columns.len());
        for col in columns {
            if !self.policy.has_direct_rule(alias, col) && self.policy.has_nested_rules(alias, col)
            {
                plan.push(ColumnPlan {
                    column: col.clone(),
                    strategy: "nested".to_string(),
                    namespace: None,
                    semantic: None,
                    unique: false,
                    bijective: false,
                });
                continue;
            }
            let rule = self.policy.resolve_field(alias, col)?;
            plan.push(ColumnPlan {
                column: col.clone(),
                strategy: rule.strategy().as_str().to_string(),
                namespace: rule.namespace().map(ToString::to_string),
                semantic: rule.semantic().map(|s| s.as_str().to_string()),
                unique: rule.is_unique() || (self.options.verify_unique && rule.is_pseudonymize()),
                bijective: rule.is_bijective(),
            });
        }
        Ok(plan)
    }

    /// Compute the output CSV headers (excluding `drop`ped columns) while validating fail-closed coverage.
    pub fn resolve_csv_output_headers(
        &self,
        alias: &str,
        input_headers: &[String],
    ) -> Result<Vec<String>> {
        let mut out = Vec::with_capacity(input_headers.len());
        for col in input_headers {
            let rule = self.policy.resolve_field(alias, col)?;
            if rule.strategy() != Strategy::Drop {
                out.push(col.clone());
            }
        }
        Ok(out)
    }

    /// Stream, transform, and write all records for a single dataset in deterministic order.
    ///
    /// Stateless cells are transformed in parallel across each batch using Rayon; any column
    /// requiring `CollisionGuard` (`unique = true` or `--verify-unique`) resolves sequentially
    /// in exact input row order so output is byte-for-byte identical regardless of thread count.
    pub fn anonymize_stream(
        &mut self,
        alias: &str,
        reader: &mut dyn RecordReader,
        mut writer: Box<dyn RecordWriter>,
    ) -> Result<DatasetAnonymizeStats> {
        let batch_size = self.options.batch_size.max(1);
        let start_collisions = self.collision_guard.collisions_repaired();
        let mut rows_processed = 0u64;
        let mut record_offset = 0usize;

        #[cfg(feature = "parallel")]
        let thread_pool = match self.options.jobs {
            Some(j) if j > 1 => Some(
                rayon::ThreadPoolBuilder::new()
                    .num_threads(j)
                    .build()
                    .map_err(|e| {
                        MocksmithError::InvalidArgument(format!(
                            "failed to create thread pool: {e}"
                        ))
                    })?,
            ),
            _ => None,
        };

        loop {
            let batch = reader.read_batch(batch_size)?;
            if batch.is_empty() {
                break;
            }
            let batch_len = batch.len();

            // Phase A: parallel stateless pass over the batch (leaving unique-guarded cells as Deferred).
            let policy = &self.policy;
            let salt = self.salt.as_ref();
            let verify_unique = self.options.verify_unique;

            let transform_one = |(local_idx, rec): (usize, Value)| -> Result<BatchRow> {
                let record_index = record_offset + local_idx;
                transform_record_stateless(policy, salt, alias, record_index, rec, verify_unique)
            };

            #[cfg(feature = "parallel")]
            let batch_results: Vec<Result<BatchRow>> =
                if self.options.jobs == Some(1) || batch_len < 16 {
                    batch.into_iter().enumerate().map(transform_one).collect()
                } else if let Some(pool) = &thread_pool {
                    pool.install(|| {
                        batch
                            .into_par_iter()
                            .enumerate()
                            .map(transform_one)
                            .collect()
                    })
                } else {
                    batch
                        .into_par_iter()
                        .enumerate()
                        .map(transform_one)
                        .collect()
                };

            #[cfg(not(feature = "parallel"))]
            let batch_results: Vec<Result<BatchRow>> =
                batch.into_iter().enumerate().map(transform_one).collect();

            // Report the lowest failing record_index deterministically regardless of `--jobs`.
            let mut intermediate = Vec::with_capacity(batch_len);
            for res in batch_results {
                intermediate.push(res?);
            }

            // Phase B: deterministic sequential pass for unique-guarded cells, then stream write.
            for row in &mut intermediate {
                if !row.deferred.is_empty() {
                    let salt_ref = self.salt.as_ref().ok_or_else(|| {
                        MocksmithError::Policy(
                            "pseudonymize requires a secret salt via --salt-env or --salt-file"
                                .to_string(),
                        )
                    })?;
                    for deferred in &row.deferred {
                        let query = CollisionQuery {
                            namespace: &deferred.namespace,
                            canonical_type: deferred.canonical_type,
                            canonical_bytes: deferred.canonical.as_bytes(),
                            record_index: row.record_index,
                            column: &deferred.full_path,
                        };
                        let resolved =
                            self.collision_guard.resolve(salt_ref, &query, |counter| {
                                transforms::synthesize_pseudonym(
                                    salt_ref,
                                    &deferred.namespace,
                                    deferred.canonical_type,
                                    deferred.canonical.as_bytes(),
                                    deferred.semantic,
                                    counter,
                                )
                            })?;
                        set_nested_value(&mut row.record, &deferred.segments, resolved);
                    }
                }
                writer.write_record(&row.record)?;
            }

            rows_processed += batch_len as u64;
            record_offset += batch_len;
        }

        let bytes_written = writer.finish()?;
        let collisions_repaired = self
            .collision_guard
            .collisions_repaired()
            .saturating_sub(start_collisions);

        Ok(DatasetAnonymizeStats {
            rows_processed,
            bytes_written,
            collisions_repaired,
        })
    }

    /// Transform an in-memory batch of JSON object records through the exact same
    /// Rayon + `CollisionGuard` pipeline used by [`Self::anonymize_stream`].
    ///
    /// `stats.bytes_written` is always `0` for in-memory record collection.
    pub fn anonymize_records(
        &mut self,
        alias: &str,
        records: Vec<Value>,
    ) -> Result<(Vec<Value>, DatasetAnonymizeStats)> {
        policy::validate_alias(alias)?;
        let cap = records.len();
        let mut reader = VecRecordReader {
            iter: records.into_iter(),
            record_index: 0,
        };
        let out = std::rc::Rc::new(std::cell::RefCell::new(Vec::with_capacity(cap)));
        let writer = Box::new(VecRecordWriter {
            out: std::rc::Rc::clone(&out),
        });
        let stats = self.anonymize_stream(alias, &mut reader, writer)?;
        let collected = std::rc::Rc::try_unwrap(out)
            .map_err(|_| {
                MocksmithError::Io(std::io::Error::other(
                    "failed to unwrap in-memory anonymizer output buffer",
                ))
            })?
            .into_inner();
        Ok((collected, stats))
    }

    /// Transform CSV, JSON, or JSONL text in memory into the requested output format
    /// (preserving `CollisionGuard` state across calls and resolving dropped CSV columns).
    pub fn anonymize_text(
        &mut self,
        alias: &str,
        content: &str,
        input_format: OutputFormat,
        output_format: OutputFormat,
    ) -> Result<(String, DatasetAnonymizeStats)> {
        policy::validate_alias(alias)?;
        if matches!(input_format, OutputFormat::Sql | OutputFormat::Parquet)
            || matches!(output_format, OutputFormat::Sql | OutputFormat::Parquet)
        {
            return Err(MocksmithError::InvalidArgument(
                "SQL and Parquet formats are not supported for anonymize_text".to_string(),
            ));
        }

        let mut reader = create_reader(
            std::io::Cursor::new(content.as_bytes().to_vec()),
            input_format,
        )?;
        let mut buffered_first_batch: Option<Vec<Value>> = None;

        let csv_headers = if output_format == OutputFormat::Csv {
            if let Some(in_headers) = reader.headers() {
                self.resolve_csv_output_headers(alias, in_headers)?
            } else {
                let first = reader.read_batch(1)?;
                let discovered: Vec<String> = first
                    .first()
                    .and_then(|v| v.as_object())
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                buffered_first_batch = Some(first);
                self.resolve_csv_output_headers(alias, &discovered)?
            }
        } else {
            Vec::new()
        };

        let mut chained = PrefixedRecordReader {
            prefix: buffered_first_batch.unwrap_or_default().into_iter(),
            inner: reader,
        };
        let buf = std::rc::Rc::new(std::cell::RefCell::new(Vec::<u8>::new()));
        let writer = create_dynamic_writer(
            SharedByteWriter(std::rc::Rc::clone(&buf)),
            output_format,
            csv_headers,
            None,
        )?;
        let stats = self.anonymize_stream(alias, &mut chained, writer)?;
        let raw = std::rc::Rc::try_unwrap(buf)
            .map_err(|_| {
                MocksmithError::Io(std::io::Error::other(
                    "failed to unwrap in-memory anonymizer byte buffer",
                ))
            })?
            .into_inner();
        let output = String::from_utf8(raw).map_err(|_| {
            MocksmithError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "anonymized output was not valid UTF-8",
            ))
        })?;
        Ok((output, stats))
    }
}

struct PrefixedRecordReader {
    prefix: std::vec::IntoIter<Value>,
    inner: Box<dyn RecordReader>,
}

impl RecordReader for PrefixedRecordReader {
    fn headers(&self) -> Option<&[String]> {
        self.inner.headers()
    }

    fn next_record(&mut self) -> Result<Option<Value>> {
        if let Some(rec) = self.prefix.next() {
            return Ok(Some(rec));
        }
        self.inner.next_record()
    }
}

struct SharedByteWriter(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);

impl std::io::Write for SharedByteWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct VecRecordReader {
    iter: std::vec::IntoIter<Value>,
    record_index: usize,
}

impl RecordReader for VecRecordReader {
    fn next_record(&mut self) -> Result<Option<Value>> {
        match self.iter.next() {
            Some(val @ Value::Object(_)) => {
                self.record_index += 1;
                Ok(Some(val))
            }
            Some(_) => Err(MocksmithError::DataParse {
                record_index: self.record_index,
                message: "expected JSON object record".to_string(),
            }),
            None => Ok(None),
        }
    }
}

struct VecRecordWriter {
    out: std::rc::Rc<std::cell::RefCell<Vec<Value>>>,
}

impl RecordWriter for VecRecordWriter {
    fn write_record(&mut self, record: &Value) -> Result<()> {
        self.out.borrow_mut().push(record.clone());
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<u64> {
        Ok(0)
    }
}

struct DeferredUnique {
    segments: Vec<String>,
    full_path: String,
    namespace: String,
    canonical_type: policy::CanonicalType,
    canonical: String,
    semantic: Option<crate::ir::SemanticKind>,
}

struct BatchRow {
    record_index: usize,
    record: Value,
    deferred: Vec<DeferredUnique>,
}

fn transform_record_stateless(
    policy: &Policy,
    salt: Option<&Salt>,
    alias: &str,
    record_index: usize,
    record: Value,
    verify_unique: bool,
) -> Result<BatchRow> {
    let Value::Object(map) = record else {
        return Err(MocksmithError::DataParse {
            record_index,
            message: "expected JSON object record".to_string(),
        });
    };

    let mut deferred = Vec::new();
    let mut path_segments = Vec::new();
    let out_map = transform_object(
        policy,
        salt,
        alias,
        record_index,
        map,
        &mut path_segments,
        verify_unique,
        &mut deferred,
    )?;

    Ok(BatchRow {
        record_index,
        record: Value::Object(out_map),
        deferred,
    })
}

#[allow(clippy::too_many_arguments)]
fn transform_object(
    policy: &Policy,
    salt: Option<&Salt>,
    alias: &str,
    record_index: usize,
    map: Map<String, Value>,
    path_segments: &mut Vec<String>,
    verify_unique: bool,
    deferred: &mut Vec<DeferredUnique>,
) -> Result<Map<String, Value>> {
    let mut out = Map::with_capacity(map.len());
    let preserve_nulls = policy.defaults.preserve_nulls;

    for (key, val) in map {
        path_segments.push(key.clone());
        let field_path = path_segments.join(".");
        let has_direct = policy.has_direct_rule(alias, &field_path);
        let has_nested = !has_direct && policy.has_nested_rules(alias, &field_path);

        if has_nested {
            match val {
                Value::Object(child_map) => {
                    let transformed_child = transform_object(
                        policy,
                        salt,
                        alias,
                        record_index,
                        child_map,
                        path_segments,
                        verify_unique,
                        deferred,
                    )?;
                    out.insert(key, Value::Object(transformed_child));
                }
                Value::Null if preserve_nulls => {
                    out.insert(key, Value::Null);
                }
                Value::Array(_) => {
                    path_segments.pop();
                    return Err(MocksmithError::Anonymize {
                        record_index,
                        column: format!("{alias}.{field_path}"),
                        message:
                            "nested dot-path rules cannot traverse through JSON arrays in Phase 2"
                                .to_string(),
                    });
                }
                _ => {
                    path_segments.pop();
                    return Err(MocksmithError::Anonymize {
                        record_index,
                        column: format!("{alias}.{field_path}"),
                        message: "expected nested JSON object for configured child path rules"
                            .to_string(),
                    });
                }
            }
            path_segments.pop();
            continue;
        }

        let rule = policy.resolve_field(alias, &field_path)?;
        if matches!(rule, ResolvedRule::Drop) {
            path_segments.pop();
            continue;
        }

        if val.is_null() && preserve_nulls {
            out.insert(key, Value::Null);
            path_segments.pop();
            continue;
        }

        let transformed = apply_rule(
            &rule,
            salt,
            alias,
            &field_path,
            path_segments,
            record_index,
            val,
            verify_unique,
            deferred,
        )?;
        out.insert(key, transformed);
        path_segments.pop();
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn apply_rule(
    rule: &ResolvedRule,
    salt: Option<&Salt>,
    alias: &str,
    field_path: &str,
    path_segments: &[String],
    record_index: usize,
    val: Value,
    verify_unique: bool,
    deferred: &mut Vec<DeferredUnique>,
) -> Result<Value> {
    let full_col = format!("{alias}.{field_path}");
    match rule {
        ResolvedRule::Keep => Ok(val),
        ResolvedRule::Drop => Ok(Value::Null),
        ResolvedRule::Redact { replacement } => Ok(Value::String(replacement.clone())),
        ResolvedRule::Mask {
            keep_first,
            keep_last,
            mask_char,
            preserve_format,
        } => Ok(transforms::apply_mask(
            &val,
            *keep_first,
            *keep_last,
            *mask_char,
            *preserve_format,
        )),
        ResolvedRule::Generalize {
            precision,
            bucket_size,
            on_parse_error,
        } => match transforms::apply_generalize(&val, *precision, *bucket_size) {
            Ok(v) => Ok(v),
            Err(msg) => match on_parse_error {
                OnParseError::Redact => Ok(Value::String("[REDACTED]".to_string())),
                OnParseError::Error => Err(MocksmithError::Anonymize {
                    record_index,
                    column: full_col,
                    message: msg.to_string(),
                }),
            },
        },
        ResolvedRule::ScrubText {
            detectors,
            replacement,
        } => Ok(transforms::apply_scrub_text(
            &val,
            detectors,
            replacement.as_deref(),
        )),
        ResolvedRule::Pseudonymize {
            namespace,
            canonical_type,
            case_fold,
            semantic,
            unique,
            on_parse_error,
        } => {
            let salt_ref = salt.ok_or_else(|| {
                MocksmithError::Policy(
                    "pseudonymize requires a secret salt via --salt-env or --salt-file".to_string(),
                )
            })?;
            let canonical = match normalize_value(&val, *canonical_type, *case_fold) {
                Ok(c) => c,
                Err(msg) => match on_parse_error {
                    OnParseError::Redact => return Ok(Value::String("[REDACTED]".to_string())),
                    OnParseError::Error => {
                        return Err(MocksmithError::Anonymize {
                            record_index,
                            column: full_col,
                            message: msg.to_string(),
                        });
                    }
                },
            };

            if *unique || verify_unique {
                deferred.push(DeferredUnique {
                    segments: path_segments.to_vec(),
                    full_path: full_col,
                    namespace: namespace.clone(),
                    canonical_type: *canonical_type,
                    canonical,
                    semantic: *semantic,
                });
                Ok(Value::Null)
            } else {
                Ok(transforms::synthesize_pseudonym(
                    salt_ref,
                    namespace,
                    *canonical_type,
                    canonical.as_bytes(),
                    *semantic,
                    0,
                ))
            }
        }
        ResolvedRule::Fpe {
            namespace,
            canonical_type,
            width,
            preserve_format,
            on_parse_error,
        } => {
            let salt_ref = salt.ok_or_else(|| {
                MocksmithError::Policy(
                    "strategy 'fpe' requires a secret salt via --salt-env or --salt-file"
                        .to_string(),
                )
            })?;
            match transforms::apply_fpe(
                salt_ref,
                namespace,
                *canonical_type,
                *width,
                *preserve_format,
                &val,
            ) {
                Ok(v) => Ok(v),
                Err(msg) => match on_parse_error {
                    OnParseError::Redact => Ok(Value::String("[REDACTED]".to_string())),
                    OnParseError::Error => Err(MocksmithError::Anonymize {
                        record_index,
                        column: full_col,
                        message: msg.to_string(),
                    }),
                },
            }
        }
    }
}

fn set_nested_value(root: &mut Value, segments: &[String], new_val: Value) {
    let mut cur = root;
    for (idx, seg) in segments.iter().enumerate() {
        if idx + 1 == segments.len() {
            if let Value::Object(map) = cur {
                map.insert(seg.clone(), new_val);
            }
            return;
        }
        if let Value::Object(map) = cur {
            if let Some(next) = map.get_mut(seg) {
                cur = next;
            } else {
                return;
            }
        } else {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::io::{OutputFormat, create_dynamic_writer, create_reader};

    fn test_salt() -> Salt {
        let bytes: Vec<u8> = (0u8..32)
            .map(|i| i.wrapping_mul(7).wrapping_add(3))
            .collect();
        Salt::from_bytes(bytes, false).unwrap().0
    }

    #[test]
    fn cross_format_join_and_rayon_determinism() {
        let policy_toml = r#"
version = 1

[defaults]
on_unmatched_column = "error"
preserve_nulls = true

[namespaces.user_identity]
columns = ["users.id", "orders.user_id"]
canonical_type = "integer"
unique = true

[columns."users.email"]
strategy = "pseudonymize"
semantic = "email"

[columns."users.birth_date"]
strategy = "generalize"
precision = "decade"

[columns."orders.amount"]
strategy = "keep"

[columns."orders.notes"]
strategy = "scrub_text"
"#;
        let policy = Policy::from_toml_str(policy_toml).unwrap();

        let mut users_csv = String::from("id,email,birth_date\n");
        let mut orders_jsonl = String::new();
        for i in 1..=60 {
            users_csv.push_str(&format!(
                "{i},user{i}@private.example,198{}-05-12\n",
                i % 10
            ));
            orders_jsonl.push_str(&format!(
                "{{\"user_id\":{i},\"amount\":{},\"notes\":\"contact user{i}@private.example\"}}\n",
                i * 10
            ));
        }

        let run_with_jobs = |jobs: usize| -> (String, String) {
            let mut anon = Anonymizer::new(
                policy.clone(),
                Some(test_salt()),
                AnonymizeOptions {
                    verify_unique: true,
                    jobs: Some(jobs),
                    batch_size: 16,
                },
            )
            .unwrap();

            let mut u_reader = create_reader(
                Cursor::new(users_csv.clone().into_bytes()),
                OutputFormat::Csv,
            )
            .unwrap();
            let u_headers = anon
                .resolve_csv_output_headers("users", u_reader.headers().unwrap())
                .unwrap();
            let u_buf = SharedBuf::default();
            let u_writer =
                create_dynamic_writer(u_buf.clone(), OutputFormat::Csv, u_headers, None).unwrap();
            anon.anonymize_stream("users", u_reader.as_mut(), u_writer)
                .unwrap();

            let mut o_reader = create_reader(
                Cursor::new(orders_jsonl.clone().into_bytes()),
                OutputFormat::Jsonl,
            )
            .unwrap();
            let o_buf = SharedBuf::default();
            let o_writer =
                create_dynamic_writer(o_buf.clone(), OutputFormat::Jsonl, Vec::new(), None)
                    .unwrap();
            anon.anonymize_stream("orders", o_reader.as_mut(), o_writer)
                .unwrap();

            (u_buf.into_string(), o_buf.into_string())
        };

        let (u1, o1) = run_with_jobs(1);
        let (u4, o4) = run_with_jobs(4);

        // Byte-for-byte determinism across thread counts
        assert_eq!(u1, u4);
        assert_eq!(o1, o4);

        // Zero raw PII leaked
        assert!(!u1.contains("private.example"));
        assert!(!o1.contains("private.example"));
        assert!(o1.contains("[REDACTED_EMAIL]"));

        // Verify 100% cross-file referential integrity (CSV integer string == JSON integer)
        let mut csv_ids = Vec::new();
        let mut rdr = csv::Reader::from_reader(u1.as_bytes());
        for row in rdr.records() {
            csv_ids.push(row.unwrap()[0].to_string());
        }
        let jsonl_ids: Vec<String> = o1
            .lines()
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                v["user_id"].as_i64().unwrap().to_string()
            })
            .collect();
        assert_eq!(csv_ids, jsonl_ids);
    }

    #[test]
    fn nested_json_object_and_array_fail_closed() {
        let policy = Policy::from_toml_str(
            r#"
version = 1
[columns."users.profile.email"]
strategy = "pseudonymize"
semantic = "email"
[columns."users.profile.role"]
strategy = "keep"
"#,
        )
        .unwrap();

        let mut anon = Anonymizer::new(
            policy.clone(),
            Some(test_salt()),
            AnonymizeOptions::default(),
        )
        .unwrap();
        let ok_jsonl = "{\"profile\":{\"email\":\"a@corp.io\",\"role\":\"admin\"}}\n";
        let mut reader = create_reader(
            Cursor::new(ok_jsonl.as_bytes().to_vec()),
            OutputFormat::Jsonl,
        )
        .unwrap();
        let out_buf = SharedBuf::default();
        let writer =
            create_dynamic_writer(out_buf.clone(), OutputFormat::Jsonl, Vec::new(), None).unwrap();
        anon.anonymize_stream("users", reader.as_mut(), writer)
            .unwrap();
        let rendered = out_buf.into_string();
        assert!(!rendered.contains("a@corp.io"));
        assert!(rendered.contains("\"role\":\"admin\""));

        // Array at nested dot-path must fail closed
        let bad_jsonl = "{\"profile\":[{\"email\":\"a@corp.io\"}]}\n";
        let mut bad_reader = create_reader(
            Cursor::new(bad_jsonl.as_bytes().to_vec()),
            OutputFormat::Jsonl,
        )
        .unwrap();
        let bad_writer =
            create_dynamic_writer(SharedBuf::default(), OutputFormat::Jsonl, Vec::new(), None)
                .unwrap();
        let err = anon
            .anonymize_stream("users", bad_reader.as_mut(), bad_writer)
            .unwrap_err();
        assert!(matches!(err, MocksmithError::Anonymize { .. }));
    }

    #[test]
    fn fpe_cross_file_join_parity_integer_nulls_and_order_independence() {
        let policy_toml = r#"
version = 1

[defaults]
on_unmatched_column = "error"
preserve_nulls = true

[namespaces.account_ids]
columns = ["users.account_no"]
strategy = "fpe"
canonical_type = "string"
width = 9
preserve_format = true

[columns."orders.account_no"]
strategy = "fpe"
namespace = "account_ids"
preserve_format = false

[columns."users.seq_id"]
strategy = "fpe"
canonical_type = "integer"
width = 8

[columns."orders.seq_id"]
strategy = "fpe"
namespace = "users.seq_id"
canonical_type = "integer"
width = 8
"#;
        let policy = Policy::from_toml_str(policy_toml).unwrap();

        let users_records = vec![
            serde_json::json!({"account_no": "123-456-789", "seq_id": 42}),
            serde_json::json!({"account_no": "000-000-001", "seq_id": 99999999}),
            serde_json::json!({"account_no": null, "seq_id": null}),
        ];
        let orders_records = vec![
            serde_json::json!({"account_no": "000000001", "seq_id": 99999999}),
            serde_json::json!({"account_no": "123456789", "seq_id": 42}),
        ];

        let run = |jobs: usize| {
            let mut anon = Anonymizer::new(
                policy.clone(),
                Some(test_salt()),
                AnonymizeOptions {
                    verify_unique: true,
                    jobs: Some(jobs),
                    batch_size: 2,
                },
            )
            .unwrap();
            let (u_out, u_stats) = anon
                .anonymize_records("users", users_records.clone())
                .unwrap();
            let (o_out, o_stats) = anon
                .anonymize_records("orders", orders_records.clone())
                .unwrap();
            assert_eq!(u_stats.collisions_repaired, 0);
            assert_eq!(o_stats.collisions_repaired, 0);
            (u_out, o_out)
        };

        let (u1, o1) = run(1);
        let (u4, o4) = run(4);
        assert_eq!(u1, u4);
        assert_eq!(o1, o4);

        // Preserve nulls
        assert!(u1[2]["account_no"].is_null());
        assert!(u1[2]["seq_id"].is_null());

        // Cross-file join parity: formatted dashes vs raw 9 digits encrypt to identical digits
        let u_acct0 = u1[0]["account_no"].as_str().unwrap();
        let o_acct1 = o1[1]["account_no"].as_str().unwrap();
        assert_eq!(u_acct0.len(), 11);
        assert_eq!(&u_acct0[3..4], "-");
        assert_eq!(&u_acct0[7..8], "-");
        let u_digits: String = u_acct0.chars().filter(|c| c.is_ascii_digit()).collect();
        assert_eq!(u_digits, o_acct1);
        assert_ne!(u_digits, "123456789");

        // Integer FPE parity & reversed row order independence
        assert_eq!(u1[0]["seq_id"], o1[1]["seq_id"]);
        assert_eq!(u1[1]["seq_id"], o1[0]["seq_id"]);
        assert_ne!(u1[0]["seq_id"], u1[1]["seq_id"]);
        assert!(u1[0]["seq_id"].is_i64());

        // Fail-closed privacy guard: alphabetic prefix in preserve_format = true must error
        let mut anon_bad = Anonymizer::new(
            policy.clone(),
            Some(test_salt()),
            AnonymizeOptions::default(),
        )
        .unwrap();
        let err = anon_bad
            .anonymize_records(
                "users",
                vec![serde_json::json!({"account_no": "JASON-123456789", "seq_id": 42})],
            )
            .unwrap_err();
        assert!(matches!(err, MocksmithError::Anonymize { .. }));
        assert!(!err.to_string().contains("JASON"));

        // Integer domain overflow (>= 10^width) must fail closed
        let err_ovf = anon_bad
            .anonymize_records(
                "users",
                vec![serde_json::json!({"account_no": "123-456-789", "seq_id": 100_000_000})],
            )
            .unwrap_err();
        assert!(matches!(err_ovf, MocksmithError::Anonymize { .. }));
    }

    #[test]
    fn fpe_preserve_nulls_false_obeys_on_parse_error() {
        let toml_redact = r#"
version = 1
[defaults]
preserve_nulls = false
[columns."u.acct"]
strategy = "fpe"
width = 8
on_parse_error = "redact"
"#;
        let policy = Policy::from_toml_str(toml_redact).unwrap();
        let mut anon =
            Anonymizer::new(policy, Some(test_salt()), AnonymizeOptions::default()).unwrap();
        let (out, _) = anon
            .anonymize_records("u", vec![serde_json::json!({"acct": null})])
            .unwrap();
        assert_eq!(out[0]["acct"], "[REDACTED]");
    }

    #[derive(Clone, Default)]
    struct SharedBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl SharedBuf {
        fn into_string(self) -> String {
            let bytes = self.0.lock().unwrap().clone();
            String::from_utf8(bytes).unwrap()
        }
    }

    impl std::io::Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}
