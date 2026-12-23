# Phase 3A Specification — Relational SQL DDL, FK Generation, SQL `INSERT` & OpenAPI 3.0/3.1 (`v0.3.0`)

This document specifies the design, IR extensions, parser contracts, topological relational generator, SQL `INSERT` writer, CLI surface, and test/security boundaries for Phase 3A (`v0.3.0`).

---

## 1. Scope & Non-Goals

### In Scope (Phase 3A — `v0.3.0`)
1. **OpenAPI 3.0 & 3.1 Schema Parser (`parsers/openapi.rs`):**
   - Parse OpenAPI 3.0.x and 3.1.x documents in **JSON** or **YAML** (`.json`, `.yaml`, `.yml`, or `stdin`).
   - Select target schema via `--component <NAME>` from `#/components/schemas/<NAME>` (auto-selecting when exactly 1 schema exists).
   - Resolve local `$ref` pointers against the full OpenAPI root document with cycle guards and OpenAPI 3.0/3.1 compatibility (`nullable: true`, Draft-4 boolean `exclusiveMinimum`/`exclusiveMaximum`, numeric/string formats, metadata & vendor extensions).
   - Enable OpenAPI schemas in both `mocksmith generate` and `mocksmith validate`.
2. **SQL DDL Parser (`parsers/sql_ddl.rs`):**
   - Parse `CREATE TABLE`, `ALTER TABLE ... ADD [CONSTRAINT ...] FOREIGN KEY`, and Postgres `CREATE TYPE ... AS ENUM (...)` statements via `sqlparser` across `generic`, `postgres`, `mysql`, and `sqlite` dialects.
   - Compile multi-table relational schemas into `SchemaGraph` (`models`, `primary_key`, `unique_constraints`, `relations`).
   - Extract column types, `NOT NULL`, `PRIMARY KEY` (single & composite), `UNIQUE` (single & composite), `SERIAL`/`IDENTITY`/`AUTOINCREMENT`, `DEFAULT` literals, inline/Postgres `ENUM`, and deterministic `CHECK` constraints (`>=`, `>`, `<=`, `<`, `BETWEEN`, `IN`).
   - Fail loudly (exit `3`) on unsupported exotic column types, unresolved FK targets, column arity mismatches, duplicate table definitions, or multi-table FK cycles.
3. **Topological Relational Generator (`generator/relational.rs`):**
   - Order tables via deterministic Kahn's algorithm (tie-breaking by schema declaration order) so parent tables are always generated before child tables.
   - Generate per-table deterministic rows using derived per-table seeds so changing one table's `--table-rows` count does not perturb unrelated parent tables.
   - Enforce single and composite foreign keys (sampling full parent key tuples), nullable FKs, self-referential FKs, unique/PK FKs (sampling without replacement), auto-increment sequences, and composite `PRIMARY KEY` / `UNIQUE` constraints.
   - Support `--validate` across multi-table generation (validating each row against its `ModelSchema` plus FK referential integrity and PK/unique tuple uniqueness).
4. **SQL `INSERT` Writer (`io/sql.rs`) & Multi-Table Output Modes:**
   - Streaming `SqlInsertWriter` implementing `RecordWriter`, supporting `--sql-dialect generic|postgres|mysql|sqlite` and `--sql-batch-size <N>` (default `1`).
   - Proper dialect-aware identifier quoting and SQL literal escaping (strings, NUL-byte safety, booleans, numbers, `NULL`, compact JSON for objects/arrays).
   - Multi-table output routing for `generate`:
     - `--format sql` (stdout or atomic `--output`): all tables in topological parent-before-child order.
     - `--format json` (stdout or atomic `--output`): single JSON object `{ "table1": [...], "table2": [...] }` in topological order (or per-table files under `--out-dir`).
     - `--out-dir <DIR>`: atomic per-table files (`<DIR>/<table>.<ext>`) for any format (`csv`, `jsonl`, `json`, `sql`).
     - `--table <NAME>`: emit one selected table to `stdout`/`--output` while still generating ancestor tables in memory for FK integrity (also overrides table name for `--format sql` on single-model schemas).

### Out of Scope (Deferred to Phase 3B / 3C)
- Parquet read/write (Apache Arrow) — Phase 3B (`v0.4.0`).
- Distribution-preserving empirical quantile/weight synthesis — Phase 3B (`v0.4.0`).
- Bijective FF1 FPE for fixed-width numeric IDs — Phase 3B (`v0.4.0`).
- Non-local / external `$ref` (HTTP URLs or relative file paths in OpenAPI/JSON Schema).
- Multi-table cyclic foreign keys requiring `SET CONSTRAINTS DEFERRED` / `UPDATE` backfills.
- Python (`PyO3`), Node (`NAPI-RS`), WASM bindings, and Agent Skill (`SKILL.md`) — Phase 3C (`v0.5.0`).

---

## 2. Dependencies

Add to workspace `Cargo.toml` and `crates/mocksmith-core/Cargo.toml`:
- `sqlparser = "0.53"` — SQL DDL AST parser supporting Generic, PostgreSQL, MySQL, and SQLite dialects.
- `serde_yaml_ng = "0.10"` — YAML parser for OpenAPI 3.0/3.1 YAML documents (maintained pure-Rust fork of `serde_yaml`).

No new crates are required in `mocksmith-cli`.

---

## 3. Schema IR Extensions (`crates/mocksmith-core/src/ir.rs`)

Preserve existing structural IR purity (no empirical stats in IR) with minimal, explicit extensions:

1. **`Relation` (composite FK support):**
   ```rust
   #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
   pub struct Relation {
       pub from_model: String,
       pub from_fields: Vec<String>,
       pub to_model: String,
       pub to_fields: Vec<String>,
   }
   ```
   Provide `Relation::single(from_model, from_field, to_model, to_field)` helper for ergonomics. Invariant: `from_fields.len() == to_fields.len() && !from_fields.is_empty()`.

2. **`ModelSchema` (composite unique constraints):**
   Add:
   ```rust
   #[serde(default, skip_serializing_if = "Vec::is_empty")]
   pub unique_constraints: Vec<Vec<String>>,
   ```
   Single-column `UNIQUE` sets `field.constraints.unique = true`; multi-column `UNIQUE (a, b)` is recorded in `model.unique_constraints`. Composite `PRIMARY KEY (a, b)` populates `model.primary_key` and marks every PK column `nullable = false`.

3. **`Constraints` (auto-increment sequence flag):**
   Add:
   ```rust
   #[serde(default)]
   pub auto_increment: bool,
   ```
   When `true` (SQL `SERIAL`, `BIGSERIAL`, `SMALLSERIAL`, `AUTOINCREMENT`, `AUTO_INCREMENT`, `GENERATED ... AS IDENTITY`), realistic/minimal integer generation emits deterministic sequential integers `1, 2, 3, ...` respecting `min_int`/`max_int` bounds (default starting at `min_int.unwrap_or(1)` and failing with `MocksmithError::Generation` if exceeding `max_int`).

4. **`SchemaGraph` helpers:**
   - `pub fn is_multi_model(&self) -> bool { self.models.len() > 1 }`
   - `pub fn topological_order(&self) -> Result<Vec<String>>`: Deterministic Kahn's algorithm ordering parent tables before child tables (ignoring self-edges `from_model == to_model`). Tie-breaks strictly by original declaration index in `self.models`. If a multi-table cycle exists (`order.len() < self.models.len()`), returns `MocksmithError::SchemaParse` (exit `3`) reporting a deterministic cycle chain (e.g., `cyclic foreign-key dependency detected: a -> b -> a`).

---

## 4. OpenAPI 3.0 / 3.1 Parser (`crates/mocksmith-core/src/parsers/openapi.rs`)

### 4.1 Input Formats & Detection
- Accepts JSON or YAML text.
- Parsing strategy:
  - If content starts with `{` (after trimming whitespace/BOM), parse with `serde_json::from_str::<Value>` first; on failure or non-`{` prefix, parse with `serde_yaml_ng::from_str::<Value>`.
  - Validate root is a JSON object with string field `"openapi"` starting with `"3.0."` or `"3.1."`.
  - Explicitly reject Swagger 2.0 (`"swagger"`) or unsupported OpenAPI versions with `MocksmithError::SchemaParse` at `"/openapi"` (exit `3`).
- `SchemaInputFormat::Auto` detection updates in `parsers/mod.rs`:
  - `.yaml` / `.yml` extension → `SchemaInputFormat::OpenApi` (validated at parse time).
  - `.sql` / `.ddl` extension → `SchemaInputFormat::Sql`.
  - `.json` or `stdin`: before checking JSON Schema keywords, if parsed root object has `"openapi"` string key, resolve to `SchemaInputFormat::OpenApi`.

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
Reuse and parameterize `parsers/json_schema.rs` via a `SchemaFlavor` enum (`JsonSchema` vs `OpenApi30` vs `OpenApi31`) so strict JSON Schema behavior remains completely unchanged while OpenAPI gains spec-accurate support:
- **`$ref` resolution:** Always resolved against the **full OpenAPI document root** so `#/components/schemas/Address` works natively. Non-local `$ref` fails closed (`UnsupportedKeyword`, exit `3`). Cycles fail with `CyclicRef` (`MAX_REF_DEPTH = 32`, exit `3`).
- **`$ref` sibling keywords:** In OpenAPI 3.0/3.1, allow annotation/nullability siblings alongside `$ref` (`nullable`, `description`, `summary`, `title`, `default`, `example`, `examples`, `deprecated`, `readOnly`, `writeOnly`, and non-`x-mocksmith-*` vendor extensions `x-*`). Apply `nullable: true` and `default` overlays onto the resolved target field. Reject structural sibling overrides (e.g., `properties` or `allOf` alongside `$ref`) with `UnsupportedKeyword` (exit `3`) to remain predictable.
- **OpenAPI 3.0 `nullable: true`:** Valid boolean keyword in `OpenApi30` (sets `field.nullable = true`; rejected in `OpenApi31` only? No—allow in both 3.0 and 3.1 with `OpenApi31` also supporting `type: ["string", "null"]`). If `nullable` is non-boolean → `SchemaParse` (exit `3`).
- **OpenAPI 3.0 boolean `exclusiveMinimum` / `exclusiveMaximum`:**
  - In `OpenApi30`, `exclusiveMinimum: true` paired with `minimum: M` sets `exclusive_min_int`/`exclusive_min_float = Some(M)` and clears `min_int`/`min_float`. `exclusiveMinimum: false` is a no-op. `exclusiveMinimum: true` without `minimum` → `SchemaParse` (exit `3`). Same for `exclusiveMaximum` / `maximum`.
  - Numeric `exclusiveMinimum`/`exclusiveMaximum` (OpenAPI 3.1 / Draft 7+) continues working identically.
- **Allowed OpenAPI metadata keywords (ignored safely):** `example`, `summary`, `xml`, `externalDocs`, plus vendor extensions starting with `x-` **except** unrecognized `x-mocksmith-*` keys (only `x-mocksmith-unique` is recognized; unknown `x-mocksmith-*` fails closed with `UnsupportedKeyword` so typos don't silently vanish!).
- **Fail-closed keywords:** `discriminator`, `not`, `if`/`then`/`else`, `dependentRequired`, `patternProperties`, schema-valued `additionalProperties` continue failing with `UnsupportedKeyword` (exit `3`).
- **OpenAPI format bounds:**
  - `format: "int32"` on `integer`: clamp effective default bounds within `[i32::MIN, i32::MAX]` (only narrowing if explicit `min_int`/`max_int` are absent or wider).
  - `format: "int64"` on `integer`: standard `i64`.
  - `format: "float"` / `"double"` on `number`: `FieldType::Float`.
  - `format: "password"` on `string`: `FieldType::String` with `SemanticKind::SecretToken` (or `min_len` honored via `fit_string_length`).
  - `format: "byte"` on `string`: `FieldType::String` (standard base64-safe ASCII or string).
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
- Benign DDL statements commonly present in dumps (`CreateIndex`, `Drop`, `CreateSchema`, `SetVariable`, `Comment`, `CreateExtension`, `StartTransaction`, `Commit`, `Use`, `Pragma`): skipped without failing.
- Zero `CREATE TABLE` statements → `MocksmithError::SchemaParse` (exit `3`).
- Duplicate table name (case-insensitive for unquoted identifiers) → `MocksmithError::SchemaParse` (exit `3`).

### 5.3 Identifier Normalization & Lookup
- Preserve each table's and column's declared identifier text (stripping surrounding SQL quote delimiters `"..."`, `` `...` ``, `[...]`). For schema-qualified names (`public.users`), join segments with `.` (`"public.users"`).
- Maintain a case-insensitive lookup index (for unquoted identifiers) when resolving `FOREIGN KEY ... REFERENCES target(cols)`, `ALTER TABLE`, `--table`, and `--table-rows`. If two distinct tables or columns collide case-insensitively, fail with `SchemaParse` (exit `3`).
- Reject empty identifiers or identifiers containing path separators (`/`, `\`) or `..` when writing to `--out-dir` (exit `2` safety guard against path traversal).

### 5.4 SQL Data Type Mapping
| SQL Data Type | IR `FieldType` | Constraints & Semantics |
| :--- | :--- | :--- |
| `TINYINT` / `INT1` | `Integer` | `min_int: -128`, `max_int: 127` (`0..=255` if `UNSIGNED`) |
| `SMALLINT` / `INT2` | `Integer` | `min_int: -32768`, `max_int: 32767` (`0..=65535` if `UNSIGNED`) |
| `MEDIUMINT` | `Integer` | `min_int: -8388608`, `max_int: 8388607` |
| `INT` / `INTEGER` / `INT4` | `Integer` | `min_int: i32::MIN`, `max_int: i32::MAX` (`0..=u32::MAX` if `UNSIGNED`) |
| `BIGINT` / `INT8` | `Integer` | `min_int: 1` (if unsigned) else standard `i64` range |
| `SERIAL` / `SMALLSERIAL` / `BIGSERIAL` (Postgres custom/keyword) | `Integer` | `auto_increment = true`, `nullable = false`, `unique = true`, `min_int = Some(1)`, `max_int` per width |
| `REAL` / `FLOAT` / `FLOAT4` / `FLOAT8` / `DOUBLE` / `DOUBLE PRECISION` | `Float` | Standard `Float` |
| `DECIMAL(p, s)` / `NUMERIC(p, s)` | `Float` | Bounds clamped to `(-10^(p-s), 10^(p-s))` (capped at `±1e12` for JSON float safety) so values never overflow column precision |
| `BOOLEAN` / `BOOL` | `Bool` | — |
| `VARCHAR(n)` / `NVARCHAR(n)` / `CHAR(n)` / `CHARACTER VARYING(n)` | `String` | `max_len: Some(n)`; name-based semantic hint applied |
| `TEXT` / `CLOB` / `STRING` / `TINYTEXT` / `MEDIUMTEXT` / `LONGTEXT` | `String` | Name-based semantic hint applied |
| `UUID` | `Uuid` | `semantic = Some(SemanticKind::Uuid)` |
| `DATE` | `Date` | `semantic = Some(SemanticKind::Date)` |
| `TIMESTAMP` / `TIMESTAMPTZ` / `DATETIME` | `DateTime` | `semantic = Some(SemanticKind::DateTime)` |
| `TIME` | `String` | Pattern `^\d{2}:\d{2}:\d{2}$` |
| `JSON` / `JSONB` | `Object(empty ModelSchema)` | Generates `{}` (valid JSON / JSONB) |
| `ENUM('a', 'b')` / Postgres `CREATE TYPE ... AS ENUM` | `Enum(Vec<Value::String>)` | — |
| Unsupported types (`BYTEA`, `BLOB`, `BINARY`, `GEOMETRY`, `INTERVAL`, `ARRAY`, unknown custom types) | Hard error | `MocksmithError::SchemaParse` (exit `3`) naming table, column, and SQL type |

Notes on SQLite `INTEGER PRIMARY KEY`:
- In SQLite dialect (`SqlDialect::Sqlite`) or when `AUTOINCREMENT` / `AUTO_INCREMENT` / `GENERATED ... AS IDENTITY` is present on an integer column, set `constraints.auto_increment = true`, `nullable = false`, `constraints.unique = true`.

### 5.5 Nullability, PK, UNIQUE, CHECK & FK Extraction
- **Nullability:** Columns default to `nullable = true` in SQL unless `NOT NULL`, `PRIMARY KEY`, or `SERIAL`/`IDENTITY` is declared.
- **`required`:** In SQL `ModelSchema`, every column is present in `required` (since SQL `INSERT` emits all columns, with `NULL` for nullable columns when null). Wait: under `--profile minimal`, non-nullable columns (plus PK/FK columns) are required while nullable columns without `NOT NULL` may be omitted in JSON/CSV or emitted as `NULL` in SQL! Therefore set `model.required` to all **non-nullable** columns (`!field.nullable`), while `SqlInsertWriter` emits all columns in `model.fields` order (or `required` columns under `Minimal` profile, matching `CsvRecordWriter`!).
- **Single vs Composite PK / UNIQUE:**
  - Single-column PK: `model.primary_key = vec![col]`, `field.nullable = false`, `field.constraints.unique = true`.
  - Composite PK `(a, b)`: `model.primary_key = vec![a, b]`, both `a` and `b` get `nullable = false`. (Do NOT set individual `field.constraints.unique = true` on `a` or `b` individually—uniqueness is enforced on the tuple `(a, b)`!)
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
  - Unrecognized complex `CHECK` expressions (e.g., cross-column `end_date >= start_date`, functions) are skipped and appended to `SqlParseResult.warnings` so real-world DDLs still parse cleanly while surfacing transparency in `--report`.
- **Foreign Keys:**
  - Inline column `REFERENCES target_table [(target_col)]`: if `target_col` is omitted, defaults to `target_table`'s single-column `primary_key` (fails with `SchemaParse` if target has no single-column PK).
  - Table-level `FOREIGN KEY (c1, c2) REFERENCES target_table [(p1, p2)]` and `ALTER TABLE ... ADD FOREIGN KEY`: if `(p1, p2)` omitted, defaults to `target_table.primary_key`.
  - Validate: target table exists; all `from_fields` exist on child table; all `to_fields` exist on parent table; `from_fields.len() == to_fields.len()`; no duplicate overlapping FK assigning conflicting parents to the same child column (fail closed with `SchemaParse`, exit `3`).
  - Validate DAG acyclicity via `SchemaGraph::topological_order()` right at parse time so cyclic multi-table DDLs fail immediately with exit `3`.

---

## 6. Topological Relational Generator (`crates/mocksmith-core/src/generator/relational.rs`)

### 6.1 Public API
```rust
#[derive(Debug, Clone)]
pub struct RelationalGenerateOptions {
    pub seed_source: SeedSource,
    pub profile: Profile,
    pub default_rows: usize,
    pub table_rows: IndexMap<String, usize>,
    pub max_total_rows: usize,
}

#[derive(Debug, Clone)]
pub struct GeneratedDataset {
    /// Table names in deterministic topological parent-before-child order.
    pub table_order: Vec<String>,
    /// Generated records per table.
    pub tables: IndexMap<String, Vec<Value>>,
}
```
`pub fn generate_relational(schema: &SchemaGraph, options: &RelationalGenerateOptions) -> Result<GeneratedDataset>`

### 6.2 Deterministic Per-Table Seeding
- For each table `table_name` in `schema.topological_order()`:
  - Derive a deterministic per-table seed from `(options.seed_source, table_name)` using SHA-256 domain separation:
    - `SeedSource::Seeded(s)` → `u64::from_le_bytes(SHA-256("mocksmith-v1-table-seed" || s.to_le_bytes() || table_name)[0..8])` → `SeedSource::Seeded(derived)`
    - `SeedSource::Keyed(k)` → `SHA-256("mocksmith-v1-table-key" || k || table_name)` → `SeedSource::Keyed(derived_32)`
  - Benefit: changing `--table-rows orders=100` does NOT perturb `users` rows, while remaining 100% deterministic.

### 6.3 Foreign Key & Uniqueness Semantics
- **Row count validation:**
  - Unknown table name in `table_rows` → `MocksmithError::InvalidArgument` (exit `2`).
  - Sum of all table row counts > `max_total_rows` (when `max_total_rows > 0`) → `MocksmithError::InvalidArgument` (exit `2`).
  - If a child table has `rows > 0` and has a non-nullable FK (at least one `from_field` with `!nullable`) referencing parent table `P` (where `P != child`) and `P` has `0` rows → `MocksmithError::Generation` (exit `1`) explaining that parent table `P` must have at least 1 row.
- **Generation per row (in topological order):**
  1. Generate base column values for the row:
     - `auto_increment` integer columns emit `start + row_index` (bounds-checked against `max_int`).
     - Non-FK columns use the standard `realistic` / `edge-cases` / `minimal` field generators.
     - Fix `disambiguate_unique` in `generator/mod.rs` so unique string disambiguation respects `constraints.max_len` (truncating prefix to make room for `_{seq}`, failing cleanly if `max_len` is too small for the requested row count).
  2. Resolve each FK relation on this table:
     - **Non-self FK (`to_model != from_model`):**
       - If every column in `from_fields` is nullable and either parent has `0` rows or (`profile == Realistic` and `rng.chance(0.10)`), set all `from_fields` to `Value::Null`.
       - Otherwise pick a parent row from `tables[to_model]` and copy `to_fields` values into `from_fields`.
     - **Self-referential FK (`to_model == from_model`):**
       - If all `from_fields` are nullable: row `0` gets `NULL` (tree root); row `i > 0` picks `NULL` with probability `0.15` (under `Realistic`) or picks an earlier row `0..i` and copies its `to_fields`.
       - If any `from_field` is `NOT NULL`: row `0` copies its own generated `to_fields` (valid SQL self-reference); row `i > 0` picks from `0..=i` (or `0..i`).
  3. Enforce single-column `unique`, composite `primary_key` (when `len > 1`), and composite `unique_constraints`:
     - If a row collides with previously emitted tuples for a PK or `UNIQUE` constraint (e.g., 1-to-1 `UNIQUE` FK or join table `PRIMARY KEY (user_id, role_id)`):
       - Re-sample FK(s) and/or non-FK columns up to a bounded retry limit; for single-FK unique columns, draw deterministically without replacement from a shuffled parent-row index pool so 1-to-1 FKs succeed in $O(n)$ with zero wasted retries and fail cleanly when `child_rows > parent_rows`!
       - For multi-FK composite PK/UNIQUE (join tables like `(user_id, role_id)`), if random retries hit collisions, deterministically enumerate unused pairs from parent pools before failing with `MocksmithError::Generation` if `child_rows > cartesian_capacity`.
- **Relational Validation (`validate_dataset`):**
  - When `--validate` is passed on multi-table generation:
    1. Run `validate_model` on every row of every table.
    2. Verify every table's `primary_key` (single or composite) and every `unique_constraints` / `field.constraints.unique` has zero duplicate non-null tuples.
    3. Verify every `Relation` holds: for every child row where all `from_fields` are non-null, the tuple exists in the parent table's generated `to_fields` set (and check partial-null consistency: either all `from_fields` null or all non-null when generated).

---

## 7. SQL `INSERT` Writer (`crates/mocksmith-core/src/io/sql.rs`)

### 7.1 `SqlInsertWriter`
Implements `RecordWriter` over `LimitedWriter<W>`:
- Constructor parameters: `out: LimitedWriter<W>`, `table_name: String`, `columns: Vec<String>`, `dialect: SqlDialect`, `batch_size: usize` (`>= 1`).
- **Column selection:**
  - Under `Profile::Minimal` with non-empty `model.required`, emit `required` columns; otherwise emit all `model.fields` keys in schema order (consistent with `CsvRecordWriter`).
- **Identifier quoting:**
  - Split schema-qualified names on `.` and quote each segment:
    - `Generic` / `Postgres` / `Sqlite`: `"seg"` with internal `"` doubled (`""`).
    - `Mysql`: `` `seg` `` with internal `` ` `` doubled (`` `` ``).
- **Value serialization:**
  - `Value::Null` (or missing key) → `NULL`
  - `Value::Bool(true)` → `TRUE`, `Value::Bool(false)` → `FALSE`
  - `Value::Number(n)` → canonical numeric text (e.g., `42`, `3.14`)
  - `Value::String(s)` → single-quoted SQL string literal:
    - Strip or reject? Replace `\0`? Actually generated strings never contain `\0`, and if a user-provided default/enum contains `\0`, fail cleanly or handle safely — specifically in `format_sql_string`: reject `\0` with `MocksmithError::Generation` (PostgreSQL rejects NUL bytes in text literals), escape `'` → `''`, and in `Mysql` dialect also escape `\` → `\\`.
  - `Value::Array(_)` / `Value::Object(_)` → compact JSON string serialized via `serde_json::to_string`, then formatted with `format_sql_string`.
- **Batching:**
  - `batch_size == 1` (default): one `INSERT INTO <table> (<cols>) VALUES (<vals>);\n` per row.
  - `batch_size > 1`: buffer up to `batch_size` formatted value tuples and flush as:
    ```sql
    INSERT INTO "users" ("id", "email") VALUES
      (1, 'maya.lin12@example.org'),
      (2, 'liam.chen45@example.com');
    ```
  - `finish()` flushes any remaining buffered rows and returns `bytes_written`.

### 7.2 Multi-Table SQL Script Writer
When writing multiple tables to a single SQL stream (`stdout` or `--output`):
- Iterate `dataset.table_order` (topological order).
- For each table with `rows > 0`, emit `-- Table: <name>\n` followed by `SqlInsertWriter` output, sharing a single byte budget (`--max-bytes`).

---

## 8. CLI Specification Updates

### 8.1 `mocksmith generate`
New / updated flags:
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
3. `--component` is only valid with OpenAPI schemas.
4. `--table-rows <TABLE=N>` must parse as `NAME=USIZE`, must only be used with SQL/multi-table schemas, must not specify duplicate tables, and every `TABLE` must exist in the parsed schema.
5. `--table <NAME>`:
   - On multi-table schemas: selects the single table to emit (must exist in schema, case-insensitive match). Cannot be combined with `--out-dir`? Actually `--table` with `--out-dir` is ambiguous, so disallow `--table` + `--out-dir` together (exit `2`).
   - On single-model schemas: overrides the SQL table name when `--format sql` is used (ignored or error if non-SQL? Error with exit `2` if non-SQL on single-model schema so typos fail loudly!).
6. Multi-table output routing (`schema.is_multi_model() && args.table.is_none()`):
   - `--format sql`: allowed with `stdout`, `--output <FILE>`, or `--out-dir <DIR>` (per-table `<table>.sql`).
   - `--format json`: allowed with `stdout` / `--output <FILE>` (emits `{ "table1": [...], "table2": [...] }`) or `--out-dir <DIR>` (per-table `<table>.json`).
   - `--format csv` or `--format jsonl`: requires `--out-dir <DIR>` (or `--table <NAME>`). Omitting both fails with exit `2`.
7. File writes (`--output` and `--out-dir`):
   - Create `--out-dir` if it does not exist.
   - Write via sibling `NamedTempFile` and persist atomically only after all tables succeed (if `--max-bytes` or generation fails mid-way, zero partial files remain on disk).
   - Reject table names that cannot produce a safe single-segment filename in `--out-dir` (e.g. containing `/`, `\`, or `..`).

### 8.2 `mocksmith validate`
Add OpenAPI support:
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
- `Auto` detects OpenAPI (JSON or YAML) vs JSON Schema.
- `--component <NAME>` selects the target OpenAPI component schema (same rules as `generate`).

### 8.3 Versioned Report (`--report json`, `report_version: "1"`)
Backward-compatible additive fields only:
- `resolved_options` adds optional keys when relevant (`"component"`, `"sql_dialect"`, `"tables"`).
- `metrics.rows_emitted` reports total rows emitted across all output tables.
- `warnings` surfaces any skipped unsupported SQL `CHECK` clauses in addition to default-seed warnings.

---

## 9. Testing & Verification Plan

1. **Unit tests (`mocksmith-core`):**
   - `parsers/openapi.rs`: OpenAPI 3.0 YAML & JSON, OpenAPI 3.1 `type: ["string", "null"]`, `$ref` to `#/components/schemas/*`, `$ref` sibling `nullable: true`, Draft-4 boolean `exclusiveMinimum`/`exclusiveMaximum`, `int32` bounds, vendor `x-*` ignored, unknown `x-mocksmith-*` rejected, `discriminator` rejected, Swagger 2.0 rejected, missing/ambiguous `--component` errors, cycle detection.
   - `parsers/sql_ddl.rs`: Postgres (`SERIAL`, `TIMESTAMPTZ`, `UUID`, `JSONB`, `CREATE TYPE ... AS ENUM`, `ALTER TABLE ... ADD FOREIGN KEY`), MySQL (backticks, `AUTO_INCREMENT`, inline `ENUM`, `UNSIGNED`, `DECIMAL(p,s)`), SQLite (`INTEGER PRIMARY KEY AUTOINCREMENT`), composite PK, composite `UNIQUE`, composite FK, `CHECK` (`BETWEEN`, `IN`, comparisons, unsupported `CHECK` warning), self-referential FK, multi-table FK cycle rejection, unresolved FK target rejection, unsupported column type rejection.
   - `generator/relational.rs`: deterministic topological order (parents before children), deterministic seed stability (changing child `--table-rows` preserves parent rows), single & composite FK integrity, nullable FK, self-referential FK (nullable & non-nullable), 1-to-1 `UNIQUE` FK without replacement + domain-exhaustion error when `child > parent`, join-table composite PK `(user_id, role_id)`, `auto_increment` sequential `1..=N`, `validate_dataset` catching synthetic FK/PK violations, `max_len`-safe unique string disambiguation.
   - `io/sql.rs`: Postgres/MySQL/SQLite identifier quoting, single-quote & MySQL backslash escaping, NUL-byte rejection, `NULL`/bool/number/nested JSON serialization, `--sql-batch-size 1` vs `3`, `--max-bytes` enforcement.
2. **CLI integration tests (`crates/mocksmith-cli/tests/phase3a_integration.rs`):**
   - `generate` from OpenAPI YAML + `--component` + `--validate`.
   - `validate` JSONL data against OpenAPI YAML `--component`.
   - `generate` from multi-table SQL DDL → `--format sql` (verifying parent `INSERT`s precede child `INSERT`s, `--sql-dialect postgres|mysql`, `--sql-batch-size 2`, `--validate`).
   - `generate` from multi-table SQL DDL → `--out-dir` with `--format csv` and `--format jsonl`.
   - `generate` from multi-table SQL DDL → `--table orders --format jsonl` and `--format json` (grouped object).
   - Error exit codes: ambiguous `--component` (exit `2`), multi-table CSV without `--out-dir`/`--table` (exit `2`), cyclic SQL DDL (exit `3`), unsupported SQL type (exit `3`), Swagger 2.0 (exit `3`).
3. **Live binary smoke test:**
   - Run compiled `target/debug/mocksmith` against real multi-table PostgreSQL/SQLite DDL (and if `sqlite3` is available on the machine, pipe `--format sql --sql-dialect sqlite` directly into `sqlite3` with `PRAGMA foreign_keys = ON;` to prove live database execution succeeds with zero FK or constraint errors!) and against an OpenAPI 3.0 YAML spec.
