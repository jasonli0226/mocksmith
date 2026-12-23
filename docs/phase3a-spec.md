# Phase 3A Specification — Relational SQL DDL, FK Generation, SQL `INSERT` & OpenAPI 3.0/3.1 (`v0.3.0`)

This document specifies the design, IR extensions, parser contracts, streaming topological relational generator, SQL `INSERT` writer, CLI surface, and test/security boundaries for Phase 3A (`v0.3.0`).

---

## 1. Scope & Non-Goals

### In Scope (Phase 3A — `v0.3.0`)
1. **OpenAPI 3.0 & 3.1 Schema Parser (`parsers/openapi.rs`):**
   - Parse OpenAPI 3.0.x and 3.1.x documents in **JSON** or **YAML** (`.json`, `.yaml`, `.yml`, or `stdin`).
   - Select target schema via `--component <NAME>` from `#/components/schemas/<NAME>` (auto-selecting when exactly 1 schema exists).
   - Resolve local `$ref` pointers against the full OpenAPI root document with cycle guards and OpenAPI 3.0/3.1 compatibility (`nullable: true`, Draft-4 boolean `exclusiveMinimum`/`exclusiveMaximum`, numeric/string formats, metadata & vendor extensions).
   - Enable OpenAPI schemas in both `mocksmith generate` and `mocksmith validate`.
   - Support YAML-encoded JSON Schema fallback when a `.yaml`/`.yml` file lacks an `"openapi"`/`"swagger"` key and contains JSON Schema root keywords.
2. **SQL DDL Parser (`parsers/sql_ddl.rs`):**
   - Parse `CREATE TABLE`, `ALTER TABLE ... ADD [CONSTRAINT ...] FOREIGN KEY`, and Postgres `CREATE TYPE ... AS ENUM (...)` statements via `sqlparser` across `generic`, `postgres`, `mysql`, and `sqlite` dialects.
   - Compile multi-table relational schemas into `SchemaGraph` (`models`, `primary_key`, `unique_constraints`, `relations`).
   - Extract column types, `NOT NULL`, `PRIMARY KEY` (single & composite), `UNIQUE` (single & composite), `SERIAL`/`IDENTITY`/`AUTOINCREMENT`, `DEFAULT` literals, inline/Postgres `ENUM`, and deterministic `CHECK` constraints (`>=`, `>`, `<=`, `<`, `BETWEEN`, `IN`).
   - Fail loudly (exit `3`) on unsupported exotic column types, unresolved FK targets, column arity mismatches, duplicate/case-colliding table definitions, or multi-table FK cycles.
3. **Streaming Topological Relational Generator (`generator/relational.rs`):**
   - Order tables via deterministic Kahn's algorithm (tie-breaking by schema declaration order) so parent tables are always generated before child tables.
   - Stream rows per table through a callback / `RecordWriter` as each table is generated, retaining in memory **only** the column tuples actually referenced by downstream foreign keys (and uniqueness sets for PK/unique columns), rather than buffering entire parent row objects.
   - Generate per-table deterministic rows using derived per-table seeds so changing one table's `--table-rows` count does not perturb unrelated parent tables.
   - Enforce single and composite foreign keys (full-tuple sampling), nullable FKs, self-referential FKs, unique/PK FKs (sampling without replacement), auto-increment sequences, and composite `PRIMARY KEY` / `UNIQUE` constraints.
   - Support `--validate` across multi-table generation (validating each row against its `ModelSchema` plus FK referential integrity and PK/unique tuple uniqueness).
4. **SQL `INSERT` Writer (`io/sql.rs`) & Multi-Table Output Modes:**
   - Streaming `SqlInsertWriter` implementing `RecordWriter`, supporting `--sql-dialect generic|postgres|mysql|sqlite` and `--sql-batch-size <N>` (default `1`).
   - Dialect-aware identifier quoting and SQL literal escaping (strings, NUL-byte rejection, booleans, numbers, `NULL`, compact JSON for objects/arrays).
   - Multi-table output routing for `generate`:
     - `--format sql` (stdout or atomic `--output`): all tables streamed in topological parent-before-child order.
     - `--format json` (stdout or atomic `--output`): single JSON object `{ "table1": [...], "table2": [...] }` streamed in topological order (or per-table files under `--out-dir`).
     - `--out-dir <DIR>`: atomic per-table files (`<DIR>/<table>.<ext>`) for any format (`csv`, `jsonl`, `json`, `sql`).
     - `--table <NAME>`: emit one selected table to `stdout`/`--output` while streaming ancestor tables strictly to populate referenced FK key pools (also overrides SQL table name for `--format sql` on single-model schemas).

### Out of Scope (Deferred to Phase 3B / 3C)
- Parquet read/write (Apache Arrow) — Phase 3B (`v0.4.0`).
- Distribution-preserving empirical quantile/weight synthesis — Phase 3B (`v0.4.0`).
- Bijective FF1 FPE for fixed-width numeric IDs — Phase 3B (`v0.4.0`).
- Non-local / external `$ref` (HTTP URLs or relative file paths in OpenAPI/JSON Schema).
- Non-nullable multi-type unions in OpenAPI 3.1 / JSON Schema (e.g., `type: ["string", "number"]`); these remain fail-closed (exit `3`).
- Multi-table cyclic foreign keys requiring `SET CONSTRAINTS DEFERRED` / `UPDATE` backfills.
- SQL `MATCH SIMPLE` partial-null composite foreign keys (Phase 3A enforces full-tuple nullability: all FK columns `NULL` or all non-`NULL`).
- Quoted SQL identifier twins differing only in case (e.g., `"Users"` and `users` in the same DDL).
- Python (`PyO3`), Node (`NAPI-RS`), WASM bindings, and Agent Skill (`SKILL.md`) — Phase 3C (`v0.5.0`).

---

## 2. Dependencies

Add to workspace `Cargo.toml` and `crates/mocksmith-core/Cargo.toml`:
- `sqlparser = "0.53"` — SQL DDL AST parser supporting Generic, PostgreSQL, MySQL, and SQLite dialects.
- `serde_yaml_ng = "0.10"` — Pure-Rust YAML parser for OpenAPI 3.0/3.1 YAML documents (maintained fork of `serde_yaml`).

No new crates are required in `mocksmith-cli`.

---

## 3. Schema IR Extensions (`crates/mocksmith-core/src/ir.rs`)

Preserve existing structural IR purity (no empirical stats in IR) with minimal, explicit extensions:

1. **`Relation` (composite FK support — pre-1.0 breaking IR change documented in `CHANGELOG.md`):**
   Replace single-column `from_field`/`to_field` (unused in `v0.1.0`–`v0.2.0`) with composite-capable fields:
   ```rust
   #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
   pub struct Relation {
       pub from_model: String,
       pub from_fields: Vec<String>,
       pub to_model: String,
       pub to_fields: Vec<String>,
   }
   ```
   Provide constructors:
   - `Relation::single(from_model, from_field, to_model, to_field) -> Self`
   - `Relation::composite(from_model, from_fields, to_model, to_fields) -> Result<Self>` enforcing `!from_fields.is_empty() && from_fields.len() == to_fields.len()`.
   `CHANGELOG.md` explicitly records this pre-1.0 `Relation` field rename (`from_field`/`to_field` → `from_fields`/`to_fields`).

2. **`ModelSchema` (composite unique constraints):**
   Add:
   ```rust
   #[serde(default, skip_serializing_if = "Vec::is_empty")]
   pub unique_constraints: Vec<Vec<String>>,
   ```
   Single-column `UNIQUE` sets `field.constraints.unique = true`; multi-column `UNIQUE (a, b)` is recorded in `model.unique_constraints`. Composite `PRIMARY KEY (a, b)` populates `model.primary_key` and marks every PK column `nullable = false`.

3. **`Constraints` (auto-increment & decimal scale):**
   Add:
   ```rust
   #[serde(default)]
   pub auto_increment: bool,

   #[serde(default, skip_serializing_if = "Option::is_none")]
   pub decimal_scale: Option<u8>,
   ```
   - When `auto_increment` is `true` (SQL `SERIAL`, `BIGSERIAL`, `SMALLSERIAL`, `AUTOINCREMENT`, `AUTO_INCREMENT`, `GENERATED ... AS IDENTITY`), `Realistic` and `Minimal` integer generation emit deterministic sequential integers starting at `min_int.unwrap_or(1)` (incrementing by `1` per row) and fail with `MocksmithError::Generation` if the sequence exceeds `max_int`.
   - When `decimal_scale` is `Some(s)`, float generation rounds generated numbers to `s` decimal places (clamped within effective bounds) rather than hardcoding 2 decimals, so `DECIMAL(p, s)` / `NUMERIC(p, s)` values round-trip cleanly through SQL columns.

4. **`FieldSchema.default_value` activation:**
   `FieldSchema.default_value` (already present in `ir.rs`, populated by JSON Schema `default`, OpenAPI `default`, and SQL literal `DEFAULT`) is honored by `Profile::Minimal`: when `default_value` is `Some(v)` and `validate_field(v, field, "/")` passes with zero violations, `edge_cases::minimal_value(field)` returns `v.clone()` instead of a synthetic fallback. `Profile::Realistic` and `Profile::EdgeCases` continue generating varied/boundary values.

5. **`SchemaGraph` helpers:**
   - `pub fn is_multi_model(&self) -> bool { self.models.len() > 1 }`
   - `pub fn topological_order(&self) -> Result<Vec<String>>`: Deterministic Kahn's algorithm ordering parent tables before child tables (ignoring self-edges `from_model == to_model`). Tie-breaks strictly by original declaration index in `self.models`. If a multi-table cycle exists (`order.len() < self.models.len()`), returns `MocksmithError::SchemaParse` (exit `3`) reporting a deterministic cycle chain (e.g., `cyclic foreign-key dependency detected: a -> b -> a`).

---

## 4. OpenAPI 3.0 / 3.1 Parser (`crates/mocksmith-core/src/parsers/openapi.rs`)

### 4.1 Input Formats & Detection
- Accepts JSON or YAML text.
- Parsing strategy:
  - If content starts with `{` (after trimming whitespace/UTF-8 BOM), parse with `serde_json::from_str::<Value>` first; otherwise parse with `serde_yaml_ng::from_str::<Value>`.
  - Validate root is a JSON object with string field `"openapi"` starting with `"3.0."` or `"3.1."`.
  - Explicitly reject Swagger 2.0 (`"swagger"`) or unsupported OpenAPI versions with `MocksmithError::SchemaParse` at `"/openapi"` (exit `3`).
- `SchemaInputFormat::Auto` detection updates in `parsers/mod.rs`:
  - `.sql` / `.ddl` extension → `SchemaInputFormat::Sql`.
  - `.yaml` / `.yml` extension → parse YAML to `Value`:
    - If root object contains `"openapi"` or `"swagger"` → `SchemaInputFormat::OpenApi` (where `"swagger"` fails cleanly with exit `3`).
    - Otherwise, if root object contains JSON Schema keywords (`$schema`, `properties`, `$defs`, `definitions`, `allOf`, `oneOf`, `anyOf`) → route to `SchemaInputFormat::JsonSchema` via the parsed `Value` (so YAML-encoded JSON Schemas work seamlessly).
    - Otherwise → fail with `MocksmithError::SchemaParse` (exit `3`).
  - `.json` or `stdin`: before checking JSON Schema keywords, if parsed root object has `"openapi"` or `"swagger"` string key, resolve to `SchemaInputFormat::OpenApi`.

### 4.2 Component Selection (`--component <NAME>`)
- Look up `/components/schemas` as a JSON object.
- If `/components/schemas` is missing or empty → `MocksmithError::SchemaParse` at `"/components/schemas"` (exit `3`).
- Resolution rules:
  - `component = Some(name)`: look up exact key `name`. If missing → `MocksmithError::SchemaParse` at `"/components/schemas"` listing available component names (sorted).
  - `component = None`:
    - If exactly 1 schema exists in `/components/schemas`, select it automatically.
    - If >1 schemas exist → `MocksmithError::InvalidArgument` (exit `2`) listing available schema names and instructing the user to pass `--component <NAME>`.
- Passing `--component` with a non-OpenAPI schema type (e.g. `json-schema`, `sql`, `csv`) fails with `MocksmithError::InvalidArgument` (exit `2`).

### 4.3 OpenAPI 3.0 & 3.1 Schema Parsing Rules
Parameterize `parsers/json_schema.rs` via an internal `SchemaFlavor` enum (`JsonSchema`, `OpenApi30`, `OpenApi31`) so strict JSON Schema behavior remains unchanged while OpenAPI gets clear, deterministic rules:
- **`$ref` resolution:** Always resolved against the **full OpenAPI document root** so `#/components/schemas/Address` works natively. Non-local `$ref` fails closed (`UnsupportedKeyword`, exit `3`). Cycles fail with `CyclicRef` (`MAX_REF_DEPTH = 32`, exit `3`).
- **`$ref` sibling keywords:** In `OpenApi30` and `OpenApi31`, allow annotation/nullability siblings alongside `$ref` (`nullable`, `description`, `summary`, `title`, `default`, `example`, `examples`, `deprecated`, `readOnly`, `writeOnly`, and non-`x-mocksmith-*` vendor extensions `x-*`). Apply `nullable: true` and `default` overlays onto the resolved target field. Reject structural sibling overrides alongside `$ref` (e.g., `properties`, `allOf`, `required`) with `UnsupportedKeyword` (exit `3`).
- **Nullability:**
  - Both `OpenApi30` and `OpenApi31` accept boolean `nullable: true|false` (non-boolean `nullable` fails with `SchemaParse`, exit `3`) and `type: ["T", "null"]`.
  - Non-nullable multi-type unions (e.g., `type: ["string", "number"]`) remain fail-closed (`UnsupportedKeyword`, exit `3`) in both `JsonSchema` and `OpenApi31`.
- **OpenAPI 3.0 boolean `exclusiveMinimum` / `exclusiveMaximum`:**
  - In `OpenApi30`, `exclusiveMinimum: true` paired with `minimum: M` sets `exclusive_min_int`/`exclusive_min_float = Some(M)` and clears `min_int`/`min_float`. `exclusiveMinimum: false` is a no-op. `exclusiveMinimum: true` without `minimum` fails with `SchemaParse` (exit `3`). Same for `exclusiveMaximum` / `maximum`.
  - Numeric `exclusiveMinimum`/`exclusiveMaximum` (OpenAPI 3.1 / Draft 7+) continues working identically.
- **Allowed OpenAPI metadata keywords (ignored safely):** `example`, `summary`, `xml`, `externalDocs`, plus vendor extensions starting with `x-` **except** unrecognized `x-mocksmith-*` keys (only `x-mocksmith-unique` is recognized; unknown `x-mocksmith-*` fails closed with `UnsupportedKeyword`).
- **Fail-closed keywords:** `discriminator`, `not`, `if`/`then`/`else`, `dependentRequired`, `patternProperties`, and schema-valued `additionalProperties` fail with `UnsupportedKeyword` (exit `3`).
- **OpenAPI format rules:**
  - `format: "int32"` on `integer`: clamp bounds within `[i32::MIN, i32::MAX]` (only narrowing when explicit `min_int`/`max_int` are absent or wider).
  - `format: "int64"` on `integer`: standard `i64`.
  - `format: "float"` / `"double"` on `number`: `FieldType::Float`.
  - `format: "password"` on `string`: `FieldType::String` with `SemanticKind::SecretToken` (length fitted to `min_len`/`max_len`).
  - `format: "byte"` on `string`: generates deterministic standard RFC 4648 base64 ASCII strings (alphabet `A-Za-z0-9+/` with `=` padding, fitted to `min_len`/`max_len`).
- **Top-level target model:** Selected component must resolve to an `Object` model (including via `allOf` or `$ref`). Non-object root components fail with `SchemaParse` (exit `3`).

---

## 5. SQL DDL Parser (`crates/mocksmith-core/src/parsers/sql_ddl.rs`)

### 5.1 Dialect Selection (`SqlDialect`)
```rust
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SqlDialect {
    #[default]
    Generic,
    Postgres,
    Mysql,
    Sqlite,
}
```
Maps directly to `sqlparser::dialect::{GenericDialect, PostgreSqlDialect, MySqlDialect, SQLiteDialect}` for parsing, and controls identifier quoting & string escaping in `SqlInsertWriter`.

### 5.2 Supported Statements
Parse via `sqlparser::parser::Parser::parse_sql(dialect, input)`:
- `Statement::CreateTable(ct)`: builds a `ModelSchema`, records column definitions, table constraints (`PRIMARY KEY`, `UNIQUE`, `FOREIGN KEY`, `CHECK`), and inline column options (`NOT NULL`, `PRIMARY KEY`, `UNIQUE`, `DEFAULT`, `CHECK`, `GENERATED ... AS IDENTITY`, `AUTO_INCREMENT`, `REFERENCES`).
- `Statement::AlterTable { name, operations, .. }`: processes `AlterTableOperation::AddConstraint(TableConstraint::ForeignKey { .. } | Unique { .. } | PrimaryKey { .. } | Check { .. })` targeting a table defined in the same DDL file. Unknown target table → `SchemaParse` (exit `3`).
- `Statement::CreateType { name, representation: Some(UserDefinedTypeRepresentation::Enum { labels }), .. }`: registers a named PostgreSQL enum type so subsequent `CREATE TABLE` columns referencing that type map to `FieldType::Enum(labels)`.
- Benign DDL statements commonly present in dumps (`CreateIndex`, `Drop`, `CreateSchema`, `SetVariable`, `Comment`, `CreateExtension`, `StartTransaction`, `Commit`, `Use`, `Pragma`): skipped cleanly.
- Zero `CREATE TABLE` statements → `MocksmithError::SchemaParse` (exit `3`).
- Duplicate table name (case-insensitive) → `MocksmithError::SchemaParse` (exit `3`).

### 5.3 Identifier Normalization & Lookup
- Preserve each table's and column's declared identifier text (stripping surrounding SQL quote delimiters `"..."`, `` `...` ``, `[...]`). For schema-qualified names (`public.users`), join segments with `.` (`"public.users"`).
- Maintain a case-insensitive lookup index when resolving `FOREIGN KEY ... REFERENCES target(cols)`, `ALTER TABLE`, `--table`, and `--table-rows`. If two distinct tables or columns in the same DDL collide case-insensitively (including quoted mixed-case twins such as `"Users"` and `users` in PostgreSQL), fail closed with `SchemaParse` (exit `3`). Quoted mixed-case twins are intentionally unsupported in Phase 3A.
- Validate `--out-dir` filenames against path traversal and Windows reserved names: reject empty names, `.`, `..`, `/`, `\`, ASCII control characters, and Windows device stems (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, case-insensitive) with `MocksmithError::InvalidArgument` (exit `2`).

### 5.4 SQL Data Type Mapping
| SQL Data Type | IR `FieldType` | Constraints & Semantics |
| :--- | :--- | :--- |
| `TINYINT` / `INT1` | `Integer` | `min_int: -128`, `max_int: 127` (`0..=255` if `UNSIGNED`) |
| `SMALLINT` / `INT2` | `Integer` | `min_int: -32768`, `max_int: 32767` (`0..=65535` if `UNSIGNED`) |
| `MEDIUMINT` | `Integer` | `min_int: -8388608`, `max_int: 8388607` (`0..=16777215` if `UNSIGNED`) |
| `INT` / `INTEGER` / `INT4` | `Integer` | `min_int: i32::MIN`, `max_int: i32::MAX` (`0..=u32::MAX` if `UNSIGNED`) |
| `BIGINT` / `INT8` | `Integer` | Signed: full `i64` range. `UNSIGNED BIGINT`: clamped to `[0, i64::MAX]` with a non-fatal warning in `SqlParseResult.warnings` (IR integer bounds are `i64`). |
| `SERIAL` / `SMALLSERIAL` / `BIGSERIAL` | `Integer` | `auto_increment = true`, `nullable = false`, `unique = true`, `min_int = Some(1)`, `max_int` per width (`i16::MAX` / `i32::MAX` / `i64::MAX`) |
| `REAL` / `FLOAT` / `FLOAT4` / `FLOAT8` / `DOUBLE` / `DOUBLE PRECISION` | `Float` | Standard `Float` |
| `DECIMAL(p, s)` / `NUMERIC(p, s)` | `Float` | Exact max magnitude `min(10^(p-s) - 10^(-s), 1e12)`, `decimal_scale = Some(s)` (defaults to `DECIMAL(10, 2)` when precision/scale omitted) |
| `BOOLEAN` / `BOOL` | `Bool` | — |
| `VARCHAR(n)` / `NVARCHAR(n)` / `CHAR(n)` / `CHARACTER VARYING(n)` | `String` | `max_len: Some(n)`; name-based semantic hint applied |
| `TEXT` / `CLOB` / `STRING` / `TINYTEXT` / `MEDIUMTEXT` / `LONGTEXT` | `String` | Name-based semantic hint applied |
| `UUID` | `Uuid` | `semantic = Some(SemanticKind::Uuid)` |
| `DATE` | `Date` | `semantic = Some(SemanticKind::Date)` |
| `TIMESTAMP` / `TIMESTAMPTZ` / `DATETIME` | `DateTime` | `semantic = Some(SemanticKind::DateTime)` |
| `TIME` | `String` | Portable `HH:MM:SS` subset (`00:00:00`–`23:59:59`, pattern `^\d{2}:\d{2}:\d{2}$`); fractional subseconds and `TIMETZ` offsets are not emitted. |
| `JSON` / `JSONB` | `Object(empty ModelSchema)` | Generates `{}` (valid JSON / JSONB) |
| `ENUM('a', 'b')` / Postgres `CREATE TYPE ... AS ENUM` | `Enum(Vec<Value::String>)` | — |
| Unsupported types (`BYTEA`, `BLOB`, `BINARY`, `GEOMETRY`, `INTERVAL`, `ARRAY`, unknown custom types) | Hard error | `MocksmithError::SchemaParse` (exit `3`) naming table, column, and SQL type |

Notes on auto-increment:
- Set `constraints.auto_increment = true`, `nullable = false`, and `constraints.unique = true` for `SERIAL`/`SMALLSERIAL`/`BIGSERIAL`, `AUTO_INCREMENT`, `AUTOINCREMENT`, `GENERATED ... AS IDENTITY`, and SQLite `INTEGER PRIMARY KEY` (when `dialect == SqlDialect::Sqlite` and single-column PK).

### 5.5 Nullability, `required`, PK, UNIQUE, CHECK & FK Extraction
- **Nullability:** Columns default to `nullable = true` in SQL unless `NOT NULL`, `PRIMARY KEY`, or `SERIAL`/`IDENTITY` is declared.
- **`ModelSchema.required`:** Populated with all **non-nullable** columns (`!field.nullable`). Under `Profile::Realistic` and `Profile::EdgeCases`, writers emit all columns in `model.fields` order (including `NULL` values for nullable columns). Under `Profile::Minimal`, `SqlInsertWriter` and `CsvRecordWriter` emit only `model.required` columns (falling back to all columns if `model.required` is empty).
- **Single vs Composite PK / UNIQUE:**
  - Single-column PK: `model.primary_key = vec![col]`, `field.nullable = false`, `field.constraints.unique = true`.
  - Composite PK `(a, b)`: `model.primary_key = vec![a, b]`, both `a` and `b` get `nullable = false`. Individual fields do not get `field.constraints.unique = true`; uniqueness is enforced on the tuple `(a, b)`.
  - Single-column `UNIQUE`: `field.constraints.unique = true`.
  - Composite `UNIQUE (a, b)`: appended to `model.unique_constraints`.
- **`CHECK` constraints:**
  - Recursively split top-level `AND` conjunctions.
  - Recognize for a single column `col`:
    - `col >= N` / `N <= col` → tighten `min_int` / `min_float`
    - `col > N` / `N < col` → tighten `exclusive_min_int` / `exclusive_min_float`
    - `col <= N` / `N >= col` → tighten `max_int` / `max_float`
    - `col < N` / `N > col` → tighten `exclusive_max_int` / `exclusive_max_float`
    - `col BETWEEN A AND B` → tighten `[A, B]`
    - `col IN (lit1, lit2, ...)` → convert field to `FieldType::Enum(literals)` (preserving nullability)
    - `CHAR_LENGTH(col) >= N` / `LENGTH(col) <= N` → tighten `min_len` / `max_len`
  - Unrecognized complex `CHECK` expressions (e.g., cross-column `end_date >= start_date`, UDFs) are skipped and appended to `SqlParseResult.warnings`.
- **Foreign Keys:**
  - Inline column `REFERENCES target_table [(target_col)]`: if `target_col` is omitted, defaults to `target_table`'s single-column `primary_key` (fails with `SchemaParse` if target has no single-column PK).
  - Table-level `FOREIGN KEY (c1, c2) REFERENCES target_table [(p1, p2)]` and `ALTER TABLE ... ADD FOREIGN KEY`: if `(p1, p2)` omitted, defaults to `target_table.primary_key`.
  - Validate: target table exists; all `from_fields` exist on child table; all `to_fields` exist on parent table; `from_fields.len() == to_fields.len()`; no overlapping FKs assigning two distinct parent relations to the same child column (fail closed with `SchemaParse`, exit `3`).
  - Validate DAG acyclicity via `SchemaGraph::topological_order()` right at parse time so cyclic multi-table DDLs fail immediately with exit `3`.

---

## 6. Streaming Topological Relational Generator (`crates/mocksmith-core/src/generator/relational.rs`)

### 6.1 Public API
```rust
#[derive(Debug, Clone)]
pub struct RelationalGenerateOptions {
    pub seed_source: SeedSource,
    pub profile: Profile,
    pub default_rows: usize,
    pub table_rows: IndexMap<String, usize>,
    /// Total row cap summed across all tables (0 disables cap). Maps to CLI `--max-rows`.
    pub max_total_rows: usize,
}

#[derive(Debug, Clone)]
pub struct GeneratedDataset {
    pub table_order: Vec<String>,
    pub tables: IndexMap<String, Vec<Value>>,
}
```
- **Primary streaming entry point:**
  ```rust
  pub fn stream_relational<F>(
      schema: &SchemaGraph,
      options: &RelationalGenerateOptions,
      on_row: F,
  ) -> Result<Vec<String>>
  where
      F: FnMut(&str, usize, &Value) -> Result<()>;
  ```
  Streams rows table-by-table in topological order, invoking `on_row(table_name, row_index, &record)` immediately after each row is finalized.
  - **Bounded memory model:** Only column tuples referenced by at least one downstream `Relation` (`to_model`, `to_fields`) are retained in a key pool (`KeyPool`) across tables; unreferenced columns and finished row objects are dropped immediately after `on_row` returns.
  - For `--table <NAME>`, only `<NAME>` and its topological ancestors need to be generated; ancestor rows populate `KeyPool` without emitting to output, and `<NAME>` rows stream directly to the writer.
- **In-memory convenience wrapper (for tests & programmatic callers):**
  `pub fn generate_relational(schema: &SchemaGraph, options: &RelationalGenerateOptions) -> Result<GeneratedDataset>` builds `GeneratedDataset` on top of `stream_relational`.

### 6.2 Upfront Validation (Exit `2` before Generation Starts)
Before generating any row:
1. Verify every key in `options.table_rows` exists in `schema.models` → else `MocksmithError::InvalidArgument` (exit `2`).
2. Compute resolved row count per table (`table_rows.get(t)` or `default_rows`, or `edge_cases::suite_len(model)` when `profile == EdgeCases` and neither `--rows` nor `--table-rows` specified for that table).
3. Verify total rows summed across all tables to be generated `<= options.max_total_rows` (when `max_total_rows > 0`) → else `MocksmithError::InvalidArgument` (exit `2`).
4. For every non-self FK relation `(from_model, from_fields) -> (to_model, to_fields)`: if `rows[from_model] > 0`, `rows[to_model] == 0`, and any column in `from_fields` is `!nullable` → return `MocksmithError::InvalidArgument` (exit `2`) explaining that parent table `to_model` must have at least 1 row.

### 6.3 Deterministic Per-Table Seeding
- For each table `table_name` in `schema.topological_order()`:
  - Derive a deterministic per-table seed from `(options.seed_source, table_name)` using SHA-256 domain separation:
    - `SeedSource::Seeded(s)` → `u64::from_le_bytes(SHA-256("mocksmith-v1-table-seed" || s.to_le_bytes() || table_name)[0..8])`
    - `SeedSource::Keyed(k)` → `SHA-256("mocksmith-v1-table-key" || k || table_name)`
  - Changing `--table-rows orders=100` does not perturb `users` rows while keeping full cross-run determinism.

### 6.4 Per-Row Generation, FK Resolution & Uniqueness Ordering
To guarantee that resampling never invalidates an already-resolved self-referential FK, every row is constructed in strict phased order:

1. **Phase A — Base (non-FK) columns & non-FK uniqueness:**
   - Generate all columns that are NOT part of any FK relation on this table (`auto_increment` emits `start + row_index` checked against `max_int`; non-auto-increment uses `realistic` / `edge-cases` / `minimal`).
   - Fix `disambiguate_unique` in `generator/mod.rs` so unique string disambiguation respects `constraints.max_len` (truncating prefix to fit `_{seq}`, failing cleanly with `MocksmithError::Generation` if `max_len` cannot accommodate unique values).
   - Enforce single-column `unique` and any PK/composite `unique_constraints` composed solely of non-FK columns *before* resolving FKs. Once Phase A finishes, a table's own `to_fields` (referenced by self-FKs) are immutable for this row.
2. **Phase B — Foreign-key columns & FK-involving uniqueness:**
   - **Nullability rule (full-tuple nullability, not `MATCH SIMPLE`):**
     - A composite or single FK is nullable iff *every* column in `from_fields` has `nullable == true`.
     - Under `Profile::Realistic`: nullable non-self FK emits `NULL` with probability `0.10` (or `1.0` if parent has 0 rows); nullable self-FK emits `NULL` on row `0` and with probability `0.15` on rows `i > 0`.
     - Under `Profile::Minimal`: nullable FK (self or non-self) emits `NULL`; non-nullable FK emits a valid parent tuple (row `0`'s own `to_fields` for non-nullable self-FK, parent row `0` for non-self FK).
     - Under `Profile::EdgeCases`: nullable FK emits `NULL` on row `0` and cycles parent tuples on rows `i > 0`; non-nullable FK cycles parent tuples (row `0`'s own `to_fields` for row `0` of a non-nullable self-FK, earlier rows `0..i` thereafter).
   - **1-to-1 `UNIQUE` FK (single-FK column or composite FK matching a `PRIMARY KEY`/`UNIQUE` constraint):**
     - Draw parent row indices without replacement from a deterministically shuffled pool of `0..parent_rows`, succeeding in $O(n)$ with zero wasted retries and failing immediately with `MocksmithError::Generation` if required non-null rows exceed `parent_rows`.
   - **Multi-FK composite PK / `UNIQUE` (join tables, e.g., `PRIMARY KEY (user_id, role_id)`):**
     - Sample FK tuples randomly up to 32 attempts; on collision, deterministically enumerate unused combinations from the parent key pools before failing with `MocksmithError::Generation` if `rows` exceeds cartesian capacity.
   - **Non-nullable self-FK:** Copies row `0`'s already-finalized Phase-A `to_fields` on row `0` (and earlier finalized rows `0..i` on rows `i > 0`). If a self-FK column is itself part of `to_fields` (circular column self-dependency), reject at parse time with `SchemaParse` (exit `3`).
3. **Phase C — Record key pool & stream:**
   - Append this row's referenced `to_fields` tuples into `KeyPool` for any downstream (or self) FK targeting this table.
   - Invoke `on_row(table_name, row_index, &record)`.

### 6.5 Relational Validation (`--validate` on Multi-Table Generation)
Validate inline during streaming (zero extra row buffering):
1. Run `validate_model` on every generated row against its `ModelSchema`.
2. Track seen PK and `UNIQUE` tuples per table (non-null tuples) and report a violation on duplicates.
3. Verify every `Relation`: if all `from_fields` are non-null, assert the tuple exists in the parent table's `KeyPool` hash set; if some `from_fields` are null and others non-null, report a full-tuple FK consistency violation.

---

## 7. SQL `INSERT` Writer (`crates/mocksmith-core/src/io/sql.rs`)

### 7.1 `SqlInsertWriter`
Implements `RecordWriter` over `LimitedWriter<W>`:
- Constructor: `SqlInsertWriter::new(out: LimitedWriter<W>, model: &ModelSchema, table_name: String, profile: Profile, dialect: SqlDialect, batch_size: usize) -> Result<Self>`.
- **Column selection:** Under `Profile::Minimal` with non-empty `model.required`, emit `model.required` columns (in schema order); otherwise emit all `model.fields` keys in schema order (consistent with `CsvRecordWriter`).
- **Identifier quoting:** Split schema-qualified names on `.` and quote each segment:
  - `Generic` / `Postgres` / `Sqlite`: `"seg"` with internal `"` doubled (`""`).
  - `Mysql`: `` `seg` `` with internal `` ` `` doubled (`` `` ``).
- **Value serialization:**
  - `Value::Null` (or missing key) → `NULL`
  - `Value::Bool(true)` → `TRUE`, `Value::Bool(false)` → `FALSE`
  - `Value::Number(n)` → canonical numeric text (`42`, `3.14`)
  - `Value::String(s)` → reject embedded NUL (`\0`) with `MocksmithError::Generation` (PostgreSQL forbids NUL bytes in string literals); escape `'` → `''`; under `SqlDialect::Mysql` also escape `\` → `\\`.
    - *MySQL mode assumption:* `SqlDialect::Mysql` assumes default MySQL escaping (`NO_BACKSLASH_ESCAPES` disabled). Users targeting `NO_BACKSLASH_ESCAPES` or strict ANSI mode should use `--sql-dialect generic`.
  - `Value::Array(_)` / `Value::Object(_)` → compact JSON via `serde_json::to_string`, formatted as a SQL string literal.
- **Batching:**
  - `batch_size == 1` (default): one `INSERT INTO <table> (<cols>) VALUES (<vals>);\n` per row.
  - `batch_size > 1`: buffer up to `batch_size` formatted tuples and flush as multi-row `INSERT INTO <table> (<cols>) VALUES\n  (...),\n  (...);\n`.
  - `finish()` flushes remaining buffered rows and returns `bytes_written`.

### 7.2 Multi-Table SQL & JSON Stream Writers
- **Multi-table `--format sql` (`stdout` or `--output`):** Streams tables in `topological_order()`, emitting `-- Table: <name>\n` before each non-empty table's `SqlInsertWriter` output under a single shared `LimitedWriter` (`--max-bytes` enforced live mid-stream).
- **Multi-table `--format json` (`stdout` or `--output`):** Streams a single JSON object `{ "<table1>": [ ... ], "<table2>": [ ... ] }` in topological order through a single shared `LimitedWriter` (zero full-dataset buffering).

---

## 8. CLI Specification Updates

### 8.1 `mocksmith generate`
```bash
mocksmith generate \
  --schema <PATH|-> \
  [--schema-type auto|json-schema|openapi|sql|csv|json|jsonl] \
  [--component <NAME>] \
  [--table <NAME>] \
  [--table-rows <TABLE=N>...] \
  [--rows <N>] \
  [--max-rows <N>] \
  [--max-bytes <N>] \
  [--seed <U64>] \
  [--profile realistic|edge-cases|minimal] \
  [--format json|jsonl|csv|sql] \
  [--sql-dialect generic|postgres|mysql|sqlite] \
  [--sql-batch-size <N>] \
  [--output <PATH> | --out-dir <DIR>] \
  [--validate] \
  [--report none|text|json] \
  [--report-file <PATH>]
```

#### CLI Validation Rules (Exit `2` on violation)
1. `--output` and `--out-dir` are mutually exclusive.
2. `--sql-batch-size` must be `>= 1`.
3. `--max-rows` caps the **total rows generated across all tables** (`rows_requested` for single-model schemas; `sum(rows_per_table)` for multi-table schemas). Set `--max-rows 0` to disable.
4. `--component` is only valid with OpenAPI schemas.
5. `--table-rows <TABLE=N>` must parse as `NAME=USIZE`, is only valid with SQL schemas, must not specify duplicate tables, and every `TABLE` must exist in the parsed schema.
6. `--table <NAME>`:
   - Mutually exclusive with `--out-dir` (exit `2`).
   - On multi-table schemas: selects the single table to emit (case-insensitive lookup; must exist in schema). Ancestor tables are still generated in memory (key pools only) to preserve FK integrity.
   - On single-model schemas: valid only with `--format sql` (overrides the SQL table name); rejected with exit `2` for non-SQL formats so typos fail loudly.
7. Multi-table output routing (`schema.is_multi_model() && args.table.is_none()`):
   - `--format sql`: allowed with `stdout`, `--output <FILE>`, or `--out-dir <DIR>` (per-table `<table>.sql`).
   - `--format json`: allowed with `stdout`, `--output <FILE>` (grouped JSON object), or `--out-dir <DIR>` (per-table `<table>.json`).
   - `--format csv` or `--format jsonl`: requires `--out-dir <DIR>` (or `--table <NAME>`). Omitting both fails with exit `2`.
8. Atomic file writes (`--output` and `--out-dir`):
   - Create `--out-dir` if it does not exist.
   - Write every target file to a sibling `NamedTempFile` and persist atomically only after all tables finish without error (mid-stream `--max-bytes` or generation failures leave zero partial files on disk).
   - Reject unsafe `--out-dir` table filenames (empty, `.`, `..`, `/`, `\`, control chars, Windows device names) with exit `2`.

### 8.2 `mocksmith validate`
```bash
mocksmith validate \
  --schema <PATH|-> \
  [--schema-type auto|json-schema|openapi] \
  [--component <NAME>] \
  <INPUT|-> \
  [--format auto|json|jsonl|csv] \
  [--max-errors <N>] \
  [--json]
```
- `Auto` detects OpenAPI (JSON or YAML) vs JSON Schema (JSON or YAML).
- `--component <NAME>` selects the target OpenAPI component schema (same rules as `generate`).

### 8.3 Versioned Report (`--report json`, `report_version: "1"`)
Backward-compatible additive fields only:
- `resolved_options` adds optional keys when relevant (`"component"`, `"sql_dialect"`, `"tables"`).
- `metrics.rows_emitted` reports total rows emitted across all output tables.
- `warnings` surfaces skipped unsupported SQL `CHECK` clauses, `UNSIGNED BIGINT` clamping warnings, and default-seed warnings.

---

## 9. Testing & Verification Plan

1. **Unit tests (`mocksmith-core`):**
   - `parsers/openapi.rs`: OpenAPI 3.0 YAML & JSON, OpenAPI 3.1 `type: ["string", "null"]`, YAML JSON Schema fallback, `$ref` to `#/components/schemas/*`, `$ref` sibling `nullable: true` & `default`, Draft-4 boolean `exclusiveMinimum`/`exclusiveMaximum`, `int32` bounds, `format: "byte"` base64, vendor `x-*` ignored, unknown `x-mocksmith-*` rejected, `discriminator` rejected, multi-type union rejected, Swagger 2.0 rejected, missing/ambiguous `--component` errors, cycle detection.
   - `parsers/sql_ddl.rs`: Postgres (`SERIAL`, `TIMESTAMPTZ`, `UUID`, `JSONB`, `CREATE TYPE ... AS ENUM`, `ALTER TABLE ... ADD FOREIGN KEY`), MySQL (backticks, `AUTO_INCREMENT`, inline `ENUM`, `UNSIGNED BIGINT` clamp + warning, `DECIMAL(p,s)` exact bounds & scale), SQLite (`INTEGER PRIMARY KEY AUTOINCREMENT`), composite PK, composite `UNIQUE`, composite FK, `CHECK` (`BETWEEN`, `IN`, comparisons, unsupported `CHECK` warning), self-referential FK, multi-table FK cycle rejection, case-colliding table rejection, unresolved FK target rejection, unsupported column type rejection.
   - `generator/relational.rs`: deterministic topological order (parents before children), deterministic seed stability (changing child `--table-rows` preserves parent rows), streaming key-pool emission, single & composite FK integrity, nullable FK (full-tuple nullability across `Realistic`/`Minimal`/`EdgeCases`), self-referential FK (nullable & non-nullable), 1-to-1 `UNIQUE` FK without replacement + exhaustion error, join-table composite PK `(user_id, role_id)`, `auto_increment` sequential `1..=N`, `default_value` honored in `Minimal`, `max_len`-safe unique string disambiguation, upfront exit-2 parent-0-row check.
   - `io/sql.rs`: Postgres/MySQL/SQLite identifier quoting, single-quote & MySQL backslash escaping, NUL-byte rejection, `NULL`/bool/number/nested JSON serialization, `--sql-batch-size 1` vs `3`, `--max-bytes` enforcement.
2. **CLI integration tests (`crates/mocksmith-cli/tests/phase3a_integration.rs`):**
   - `generate` from OpenAPI YAML + `--component` + `--validate`, plus YAML JSON Schema fallback.
   - `validate` JSONL data against OpenAPI YAML `--component`.
   - `generate` from multi-table SQL DDL → `--format sql` (verifying parent `INSERT`s precede child `INSERT`s, `--sql-dialect postgres|mysql|sqlite`, `--sql-batch-size 2`, `--validate`).
   - `generate` from multi-table SQL DDL → `--out-dir` with `--format csv` and `--format jsonl` (and atomic rollback on `--max-bytes` failure).
   - `generate` from multi-table SQL DDL → `--table orders --format jsonl` and `--format json` (grouped streamed object).
   - Error exit codes: ambiguous `--component` (exit `2`), multi-table CSV without `--out-dir`/`--table` (exit `2`), parent `--table-rows parent=0` with NOT NULL FK (exit `2`), cyclic SQL DDL (exit `3`), unsupported SQL type (exit `3`), Swagger 2.0 (exit `3`).
3. **Live binary smoke test:**
   - Run compiled `target/debug/mocksmith` against a real multi-table SQLite/Postgres DDL (piping `--format sql --sql-dialect sqlite` into `sqlite3` with `PRAGMA foreign_keys = ON;` if available, or verifying round-trip) and against an OpenAPI 3.0 YAML spec.
