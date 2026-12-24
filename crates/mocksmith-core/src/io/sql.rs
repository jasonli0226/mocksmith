use std::io::Write;

use serde_json::Value;

use crate::error::{MocksmithError, Result};
use crate::generator::Profile;
use crate::io::{LimitedWriter, RecordWriter, map_limit_err};
use crate::ir::ModelSchema;
use crate::parsers::sql_ddl::SqlDialect;

/// Configuration for SQL `INSERT` serialization.
#[derive(Debug, Clone)]
pub struct SqlWriterOptions {
    pub table_name: Option<String>,
    pub dialect: SqlDialect,
    pub batch_size: usize,
}

impl Default for SqlWriterOptions {
    fn default() -> Self {
        Self {
            table_name: None,
            dialect: SqlDialect::Generic,
            batch_size: 1,
        }
    }
}

/// Streaming single-table SQL `INSERT` writer.
pub struct SqlInsertWriter<W: Write> {
    out: LimitedWriter<W>,
    quoted_table: String,
    columns: Vec<String>,
    quoted_columns_list: String,
    dialect: SqlDialect,
    batch_size: usize,
    pending: Vec<String>,
}

impl<W: Write> SqlInsertWriter<W> {
    pub(crate) fn new(
        out: LimitedWriter<W>,
        model: &ModelSchema,
        profile: Profile,
        options: &SqlWriterOptions,
    ) -> Result<Self> {
        if options.batch_size == 0 {
            return Err(MocksmithError::InvalidArgument(
                "--sql-batch-size must be at least 1".to_string(),
            ));
        }
        let table_name = options.table_name.as_deref().unwrap_or(&model.name);
        let columns = select_columns(model, profile);
        let quoted_table = quote_identifier(table_name, options.dialect);
        let quoted_columns_list = columns
            .iter()
            .map(|c| quote_column_identifier(c, options.dialect))
            .collect::<Vec<_>>()
            .join(", ");

        Ok(Self {
            out,
            quoted_table,
            columns,
            quoted_columns_list,
            dialect: options.dialect,
            batch_size: options.batch_size,
            pending: Vec::with_capacity(options.batch_size.min(1024)),
        })
    }

    fn flush_batch(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        if self.batch_size == 1 && self.pending.len() == 1 {
            let line = format!(
                "INSERT INTO {} ({}) VALUES ({});\n",
                self.quoted_table, self.quoted_columns_list, self.pending[0]
            );
            self.out.write_all(line.as_bytes()).map_err(map_limit_err)?;
        } else {
            let header = format!(
                "INSERT INTO {} ({}) VALUES\n",
                self.quoted_table, self.quoted_columns_list
            );
            self.out
                .write_all(header.as_bytes())
                .map_err(map_limit_err)?;
            let last = self.pending.len() - 1;
            for (idx, tuple) in self.pending.iter().enumerate() {
                let term = if idx == last { ";\n" } else { ",\n" };
                let row = format!("  ({tuple}){term}");
                self.out.write_all(row.as_bytes()).map_err(map_limit_err)?;
            }
        }
        self.pending.clear();
        Ok(())
    }
}

impl<W: Write> RecordWriter for SqlInsertWriter<W> {
    fn write_record(&mut self, record: &Value) -> Result<()> {
        let tuple = format_row_tuple(record, &self.columns, self.dialect)?;
        self.pending.push(tuple);
        if self.pending.len() >= self.batch_size {
            self.flush_batch()?;
        }
        Ok(())
    }

    fn finish(mut self: Box<Self>) -> Result<u64> {
        self.flush_batch()?;
        self.out.flush().map_err(map_limit_err)?;
        Ok(self.out.bytes_written())
    }
}

/// Streaming multi-table SQL `INSERT` script writer sharing a single byte budget.
pub struct MultiTableSqlWriter<W: Write> {
    out: LimitedWriter<W>,
    dialect: SqlDialect,
    batch_size: usize,
    current_table: Option<ActiveSqlTable>,
    tables_written: usize,
}

struct ActiveSqlTable {
    raw_name: String,
    quoted_table: String,
    columns: Vec<String>,
    quoted_columns_list: String,
    header_emitted: bool,
    pending: Vec<String>,
}

impl<W: Write> MultiTableSqlWriter<W> {
    pub fn new(
        writer: W,
        dialect: SqlDialect,
        batch_size: usize,
        max_bytes: Option<u64>,
    ) -> Result<Self> {
        if batch_size == 0 {
            return Err(MocksmithError::InvalidArgument(
                "--sql-batch-size must be at least 1".to_string(),
            ));
        }
        Ok(Self {
            out: LimitedWriter::new(writer, max_bytes),
            dialect,
            batch_size,
            current_table: None,
            tables_written: 0,
        })
    }

    pub fn begin_table(
        &mut self,
        table_name: &str,
        model: &ModelSchema,
        profile: Profile,
    ) -> Result<()> {
        self.flush_current_table()?;
        let columns = select_columns(model, profile);
        let quoted_table = quote_identifier(table_name, self.dialect);
        let quoted_columns_list = columns
            .iter()
            .map(|c| quote_column_identifier(c, self.dialect))
            .collect::<Vec<_>>()
            .join(", ");
        self.current_table = Some(ActiveSqlTable {
            raw_name: table_name.to_string(),
            quoted_table,
            columns,
            quoted_columns_list,
            header_emitted: false,
            pending: Vec::with_capacity(self.batch_size.min(1024)),
        });
        Ok(())
    }

    pub fn write_record(&mut self, record: &Value) -> Result<()> {
        let dialect = self.dialect;
        let batch_size = self.batch_size;
        let active = self.current_table.as_mut().ok_or_else(|| {
            MocksmithError::Generation("no active table in MultiTableSqlWriter".to_string())
        })?;
        let tuple = format_row_tuple(record, &active.columns, dialect)?;
        active.pending.push(tuple);
        if active.pending.len() >= batch_size {
            self.flush_pending()?;
        }
        Ok(())
    }

    fn flush_current_table(&mut self) -> Result<()> {
        self.flush_pending()?;
        self.current_table = None;
        Ok(())
    }

    fn flush_pending(&mut self) -> Result<()> {
        let Some(active) = self.current_table.as_mut() else {
            return Ok(());
        };
        if active.pending.is_empty() {
            return Ok(());
        }
        if !active.header_emitted {
            if self.tables_written > 0 {
                self.out.write_all(b"\n").map_err(map_limit_err)?;
            }
            let comment = format!("-- Table: {}\n", active.raw_name);
            self.out
                .write_all(comment.as_bytes())
                .map_err(map_limit_err)?;
            active.header_emitted = true;
            self.tables_written += 1;
        }
        if self.batch_size == 1 && active.pending.len() == 1 {
            let line = format!(
                "INSERT INTO {} ({}) VALUES ({});\n",
                active.quoted_table, active.quoted_columns_list, active.pending[0]
            );
            self.out.write_all(line.as_bytes()).map_err(map_limit_err)?;
        } else {
            let header = format!(
                "INSERT INTO {} ({}) VALUES\n",
                active.quoted_table, active.quoted_columns_list
            );
            self.out
                .write_all(header.as_bytes())
                .map_err(map_limit_err)?;
            let last = active.pending.len() - 1;
            for (idx, tuple) in active.pending.iter().enumerate() {
                let term = if idx == last { ";\n" } else { ",\n" };
                let row = format!("  ({tuple}){term}");
                self.out.write_all(row.as_bytes()).map_err(map_limit_err)?;
            }
        }
        active.pending.clear();
        Ok(())
    }

    pub fn finish(mut self) -> Result<u64> {
        self.flush_current_table()?;
        self.out.flush().map_err(map_limit_err)?;
        Ok(self.out.bytes_written())
    }
}

/// Streaming multi-table grouped JSON writer (`{ "table1": [...], "table2": [...] }`)
/// sharing a single byte budget without buffering all rows in RAM.
pub struct MultiTableJsonWriter<W: Write> {
    out: LimitedWriter<W>,
    tables_opened: usize,
    in_table: bool,
    rows_in_table: usize,
}

impl<W: Write> MultiTableJsonWriter<W> {
    pub fn new(writer: W, max_bytes: Option<u64>) -> Result<Self> {
        let mut out = LimitedWriter::new(writer, max_bytes);
        out.write_all(b"{").map_err(map_limit_err)?;
        Ok(Self {
            out,
            tables_opened: 0,
            in_table: false,
            rows_in_table: 0,
        })
    }

    pub fn begin_table(&mut self, table_name: &str) -> Result<()> {
        if self.in_table {
            if self.rows_in_table > 0 {
                self.out.write_all(b"\n  ],\n  ").map_err(map_limit_err)?;
            } else {
                self.out.write_all(b"],\n  ").map_err(map_limit_err)?;
            }
        } else {
            self.out.write_all(b"\n  ").map_err(map_limit_err)?;
        }
        let encoded_name = serde_json::to_string(table_name)?;
        self.out
            .write_all(format!("{encoded_name}: [").as_bytes())
            .map_err(map_limit_err)?;
        self.tables_opened += 1;
        self.in_table = true;
        self.rows_in_table = 0;
        Ok(())
    }

    pub fn write_record(&mut self, record: &Value) -> Result<()> {
        if !self.in_table {
            return Err(MocksmithError::Generation(
                "no active table in MultiTableJsonWriter".to_string(),
            ));
        }
        if self.rows_in_table > 0 {
            self.out.write_all(b",\n    ").map_err(map_limit_err)?;
        } else {
            self.out.write_all(b"\n    ").map_err(map_limit_err)?;
        }
        let encoded = serde_json::to_string(record)?;
        self.out
            .write_all(encoded.as_bytes())
            .map_err(map_limit_err)?;
        self.rows_in_table += 1;
        Ok(())
    }

    pub fn finish(mut self) -> Result<u64> {
        if self.in_table {
            if self.rows_in_table > 0 {
                self.out.write_all(b"\n  ]").map_err(map_limit_err)?;
            } else {
                self.out.write_all(b"]").map_err(map_limit_err)?;
            }
        }
        if self.tables_opened > 0 {
            self.out.write_all(b"\n}\n").map_err(map_limit_err)?;
        } else {
            self.out.write_all(b"}\n").map_err(map_limit_err)?;
        }
        self.out.flush().map_err(map_limit_err)?;
        Ok(self.out.bytes_written())
    }
}

fn select_columns(model: &ModelSchema, profile: Profile) -> Vec<String> {
    if profile == Profile::Minimal && !model.required.is_empty() {
        model
            .fields
            .keys()
            .filter(|k| model.is_required(k))
            .cloned()
            .collect()
    } else {
        model.fields.keys().cloned().collect()
    }
}

/// Quote a single SQL identifier segment without splitting on `.` (used for column names).
pub fn quote_column_identifier(name: &str, dialect: SqlDialect) -> String {
    match dialect {
        SqlDialect::Mysql => format!("`{}`", name.replace('`', "``")),
        SqlDialect::Generic | SqlDialect::Postgres | SqlDialect::Sqlite => {
            format!("\"{}\"", name.replace('"', "\"\""))
        }
    }
}

/// Quote a SQL table identifier (splitting schema-qualified `schema.table` on `.`).
pub fn quote_identifier(name: &str, dialect: SqlDialect) -> String {
    name.split('.')
        .map(|seg| quote_column_identifier(seg, dialect))
        .collect::<Vec<_>>()
        .join(".")
}

fn format_row_tuple(record: &Value, columns: &[String], dialect: SqlDialect) -> Result<String> {
    let obj = record.as_object();
    let mut parts = Vec::with_capacity(columns.len());
    for col in columns {
        let val = obj.and_then(|m| m.get(col)).unwrap_or(&Value::Null);
        parts.push(format_sql_value(val, dialect)?);
    }
    Ok(parts.join(", "))
}

pub(crate) fn format_sql_value(val: &Value, dialect: SqlDialect) -> Result<String> {
    match val {
        Value::Null => Ok("NULL".to_string()),
        Value::Bool(b) => Ok(if *b { "TRUE" } else { "FALSE" }.to_string()),
        Value::Number(n) => Ok(n.to_string()),
        Value::String(s) => format_sql_string(s, dialect),
        Value::Array(_) | Value::Object(_) => {
            let json = serde_json::to_string(val)?;
            format_sql_string(&json, dialect)
        }
    }
}

fn format_sql_string(s: &str, dialect: SqlDialect) -> Result<String> {
    if s.contains('\0') {
        return Err(MocksmithError::Generation(
            "SQL string literal cannot contain embedded NUL byte".to_string(),
        ));
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\'' => out.push_str("''"),
            '\\' if dialect == SqlDialect::Mysql => out.push_str("\\\\"),
            other => out.push(other),
        }
    }
    out.push('\'');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{FieldSchema, FieldType};
    use serde_json::json;

    fn sample_model() -> ModelSchema {
        let mut m = ModelSchema::new("public.users");
        m.fields
            .insert("id".into(), FieldSchema::new(FieldType::Integer));
        m.fields
            .insert("name".into(), FieldSchema::new(FieldType::String));
        m.fields
            .insert("active".into(), FieldSchema::new(FieldType::Bool));
        m.fields.insert(
            "meta".into(),
            FieldSchema::new(FieldType::Object(ModelSchema::new("meta"))),
        );
        m.required = vec!["id".into(), "name".into(), "active".into(), "meta".into()];
        m
    }

    #[test]
    fn formats_postgres_and_mysql_quoting_escaping_and_batching() {
        let model = sample_model();
        let rec1 = json!({"id": 1, "name": "O'Reilly\\path", "active": true, "meta": {"k": "v"}});
        let rec2 = json!({"id": 2, "name": Value::Null, "active": false, "meta": {}});

        // Postgres batch_size = 1
        let mut pg_buf: Vec<u8> = Vec::new();
        {
            let w = Box::new(
                SqlInsertWriter::new(
                    LimitedWriter::new(&mut pg_buf, None),
                    &model,
                    Profile::Realistic,
                    &SqlWriterOptions {
                        table_name: None,
                        dialect: SqlDialect::Postgres,
                        batch_size: 1,
                    },
                )
                .unwrap(),
            );
            let mut w: Box<dyn RecordWriter> = w;
            w.write_record(&rec1).unwrap();
            w.write_record(&rec2).unwrap();
            let bytes = w.finish().unwrap();
            assert_eq!(bytes as usize, pg_buf.len());
        }
        let pg_sql = String::from_utf8(pg_buf).unwrap();
        assert!(pg_sql.contains(
            r#"INSERT INTO "public"."users" ("id", "name", "active", "meta") VALUES (1, 'O''Reilly\path', TRUE, '{"k":"v"}');"#
        ));
        assert!(pg_sql.contains(
            r#"INSERT INTO "public"."users" ("id", "name", "active", "meta") VALUES (2, NULL, FALSE, '{}');"#
        ));

        // MySQL batch_size = 2 (escapes backslashes and uses backticks)
        let mut my_buf: Vec<u8> = Vec::new();
        {
            let mut w: Box<dyn RecordWriter> = Box::new(
                SqlInsertWriter::new(
                    LimitedWriter::new(&mut my_buf, None),
                    &model,
                    Profile::Realistic,
                    &SqlWriterOptions {
                        table_name: Some("users".into()),
                        dialect: SqlDialect::Mysql,
                        batch_size: 2,
                    },
                )
                .unwrap(),
            );
            w.write_record(&rec1).unwrap();
            w.write_record(&rec2).unwrap();
            w.finish().unwrap();
        }
        let my_sql = String::from_utf8(my_buf).unwrap();
        assert!(
            my_sql.starts_with("INSERT INTO `users` (`id`, `name`, `active`, `meta`) VALUES\n")
        );
        assert!(my_sql.contains("'O''Reilly\\\\path'"));
    }

    #[test]
    fn rejects_nul_byte_and_enforces_max_bytes() {
        let model = sample_model();
        let bad = json!({"id": 1, "name": "bad\0val", "active": true, "meta": {}});
        let mut buf: Vec<u8> = Vec::new();
        let mut w = SqlInsertWriter::new(
            LimitedWriter::new(&mut buf, None),
            &model,
            Profile::Realistic,
            &SqlWriterOptions::default(),
        )
        .unwrap();
        let err = w.write_record(&bad).unwrap_err();
        assert!(matches!(err, MocksmithError::Generation(_)));

        let good = json!({"id": 1, "name": "ok", "active": true, "meta": {}});
        let mut small_buf: Vec<u8> = Vec::new();
        let mut w2 = SqlInsertWriter::new(
            LimitedWriter::new(&mut small_buf, Some(10)),
            &model,
            Profile::Realistic,
            &SqlWriterOptions::default(),
        )
        .unwrap();
        let err2 = w2.write_record(&good).unwrap_err();
        assert!(matches!(
            err2,
            MocksmithError::ByteLimitExceeded { limit: 10 }
        ));
    }

    #[test]
    fn multi_table_json_writer_streams_valid_json() {
        let mut buf: Vec<u8> = Vec::new();
        let mut w = MultiTableJsonWriter::new(&mut buf, None).unwrap();
        w.begin_table("users").unwrap();
        w.write_record(&json!({"id": 1})).unwrap();
        w.write_record(&json!({"id": 2})).unwrap();
        w.begin_table("empty").unwrap();
        w.finish().unwrap();
        let parsed: Value = serde_json::from_slice(&buf).expect("valid grouped json");
        assert_eq!(parsed["users"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["empty"].as_array().unwrap().len(), 0);
    }
}
