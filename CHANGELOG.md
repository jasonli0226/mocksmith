# Changelog

All notable changes to `mocksmith` are documented in this file.

## [0.5.2] - 2026-12-25

### Changed
- **Multi-Channel Publishing & Package Distribution:**
  - Added `.github/workflows/release.yml` for automated 5-platform binary releases (`mocksmith` + `mocksmith-mcp` + `SHA256SUMS.txt` + `cargo-binstall` metadata) and registry publishing to **crates.io** (`mocksmith-core`, `mocksmith-cli`, `mocksmith-mcp`), **PyPI** (`mocksmith-rs` / `import mocksmith_rs`), and **npm** (`@jasonli0226/mocksmith`).
  - Added versioned internal `mocksmith-core` dependency constraints and `docs.rs` metadata across workspace crates.

## [0.5.1] - 2026-12-25

### Fixed & Hardened
- **MCP Windows Sandbox (`mocksmith-mcp`, #17):** Added `#[cfg(windows)]` `FILE_FLAG_OPEN_REPARSE_POINT` open-handle verification in `PathSandbox::open_regular_nofollow`, eliminating the symlink check-to-open TOCTOU window on Windows alongside Unix `O_NOFOLLOW`.
- **Parquet Precision & Downcast Safety (`mocksmith-core`, #13, #14):**
  - Preserved microsecond and nanosecond fractional precision when formatting `Time64` values on read (`format_time_ns`).
  - Failed closed on `Date64` under `strategy = "keep"` (preventing silent non-midnight millisecond truncation to `Date32`).
  - Replaced all guarded `.unwrap()` / `.expect()` Arrow array downcasts in `io/parquet.rs` with fallible `downcast_arrow` helpers returning `MocksmithError::DataParse`.
- **Typed Byte-Limit Error & UTF-8 Offset Detail (`mocksmith-core`, `mocksmith-mcp`, #12, #18):**
  - Added typed `MocksmithError::ByteLimitExceeded { limit }` backed by an `AtomicBool` flag + `ByteLimitIoError` in `LimitedWriter` and `ParquetRecordWriter`, eliminating fragile substring matching in Parquet and MCP inline cap mapping.
  - Preserved privacy-safe `Utf8Error` byte-offset diagnostics in `mocksmith-mcp`'s `read_bounded_utf8`.
- **Privacy & Dry-Run Clarity (`mocksmith-core`, `mocksmith-cli`, bindings, docs, #9, #10, #11):**
  - Removed `Serialize`/`Deserialize` from `GenerationHints` and `WeightedCategory` to prevent accidental serialization of non-PII categorical sample labels.
  - Distinguished `bijective: bool` (`fpe`) from active `CollisionGuard` `unique: bool` (`pseudonymize`) on `ColumnPlan` across core, CLI `--dry-run`, Python, Node.js, and WASM bindings.
  - Documented integer FPE JSON/Parquet wire leading-zero behavior in `docs/cli-spec.md`.

## [0.5.0] - 2026-12-25

### Added
- **WASM Compatibility & Pure-Compute `bindings/wasm` (`parallel` feature gate):**
  - Gated `rayon` behind the `parallel` Cargo feature (default on) in `mocksmith-core` and pinned WASM-safe features for `jiff`, `rand`, and `rand_chacha`, verified cleanly against `wasm32-unknown-unknown` with `--no-default-features` in CI.
  - Added optional `bindings/wasm` (`mocksmith-wasm`, `wasm-bindgen`, excluded from root workspace) exposing pure in-memory `version`, `generate`, `generateRelational`, `generateSql`, `inspect`, `emitPolicy`, `validate`, and `WasmAnonymizer`.
- **Stdio JSON-RPC 2.0 MCP Server (`crates/mocksmith-mcp`):**
  - Added synchronous `mocksmith-mcp` binary exposing `inspect_dataset`, `emit_policy`, `generate_fixtures`, and `validate_dataset` over newline-delimited JSON-RPC 2.0 (`stdin`/`stdout`, diagnostics on `stderr`, zero secret salt inputs).
  - Enforces fail-closed canonical directory allowlists (`--allow-dir`, `--allow-write-dir` — default empty) with Unix `O_NOFOLLOW` open-handle verification (and symlink metadata checks on non-Unix platforms), sibling temp-file atomic writes, and fail-fast startup caps (`--max-rows` up to `100_000`, `--max-inline-bytes` up to `4_194_304`, `--max-input-bytes` default 32 MiB up to 256 MiB).
- **Feature-Gated Apache Arrow / Parquet Batch Streaming (`parquet` feature):**
  - Added `mocksmith_core::io::parquet` (`ParquetRecordReader`, `ParquetRecordWriter`, `model_to_arrow_schema`, `derive_output_arrow_schema`, `infer_arrow_schema_from_records`, `infer_from_parquet`) backed by `arrow-array`/`arrow-buffer`/`arrow-schema`/`parquet` v54 (opt-in in `mocksmith-core`, enabled by default in `mocksmith-cli` and `mocksmith-mcp`).
  - Added byte-level `PAR1` magic-header & `.parquet` detection across `generate`, `inspect`, `validate`, and `anonymize` (including extensionless `PAR1` files, `stdin` up to 256 MiB, multi-table SQL `--out-dir` atomic `.parquet` writes, Parquet-to-Parquet schema derivation with `on_parse_error = "redact"` widening and fail-closed Arrow `List` nested-rule rejection, and CSV/JSON/JSONL-to-Parquet conversion).
  - Added `--parquet-compression snappy|zstd|gzip|none` and `--parquet-row-group-size` (`1..=1_048_576`, default `65_536`) to `generate` and `anonymize`; builds with `--no-default-features` parse flags uniformly and fail cleanly with exit code `2`.
- **Bijective NIST SP 800-38G FF1 Format-Preserving Encryption (`strategy = "fpe"`):**
  - Added `mocksmith_core::anonymize::ff1` implementing NIST SP 800-38G FF1 over AES-256 (`aes = "0.8"`) for fixed-width decimal numeric IDs (`6..=36` digits for strings, `6..=18` digits for integers), meeting NIST SP 800-38G Rev 1 minimum domain size ($\ge 10^6$) in $O(1)$ stack memory.
  - Domain-separated HMAC-SHA256 subkey derivation per namespace wrapped in `Zeroizing`, zero collisions, full Rayon parallelism, and order-independent cross-file joins (with fail-closed punctuation-only `preserve_format` support).
  - Supported in `[columns."..."]` and `[namespaces.<name>]` in `policy.toml` (`version = 1`), with `Policy::requires_salt()` enforcement across CLI, Python, and Node bindings.
- **Privacy-Gated Distribution-Preserving Synthesis (`--distribution`, `--distribution-from`):**
  - Added `EmpiricalCdf` (21-knot piecewise-linear Type-7 CDF), `NumericQuantiles` (`p05`/`p25`/`p50`/`p75`/`p95`), `WeightedCategory`, and `DistributionMode` (`auto` | `empirical` | `uniform`) in `mocksmith-core`.
  - Column-name-seeded deterministic Algorithm R reservoir sampling (`MAX_RESERVOIR_SAMPLES = 10_000`) immune to column reordering; strict privacy gate suppressing quantiles, CDFs, and categorical weights on PII columns and `< 10`-row samples.
  - Constraint-respecting bounded inverse-CDF sampling (`min`/`max`/`exclusive_*`/`multiple_of`/`decimal_scale`) and weighted categorical/boolean/string-length synthesis under `Profile::Realistic`.
  - Added `--distribution auto|empirical|uniform` and `--distribution-from <PATH|->` to `mocksmith generate`, plus `distribution` option and optional `quantiles` on `ColumnStats` in Python and Node.js bindings.

## [0.4.0] - 2026-12-24

### Added
- **Python Native Bindings (`bindings/python`, `PyO3` + `maturin`, `abi3-py39`)**:
  - Exposes `generate`, `generate_relational`, `generate_sql`, `inspect`, `inspect_file`, `emit_policy`, `validate`, stateful `Anonymizer` (cross-dataset join consistency + salted collision guard), `anonymize_records`, and `anonymize_text`.
  - Native PyO3 exception hierarchy (`MocksmithError` with `InvalidArgumentError`, `SchemaError`, `PolicyError`, `ValidationError` carrying `.violations`, `AnonymizeError`, `GenerationError`, `DataParseError`, `IoError`), strict Python ↔ JSON conversion (rejecting `NaN`/`Infinity`, non-string keys, and `bool` passed as integer options), GIL release (`py.allow_threads`), redacted `repr(Anonymizer)`, complete PEP 484 `.pyi` stubs + `py.typed`, and `pytest` suite.
- **Node.js Native Bindings (`bindings/node`, `NAPI-RS` v2)**:
  - Exposes `version`, `generate`, `generateRelational`, `generateSql`, `inspect`, `inspectFile`, `emitPolicy`, `validate`, stateful `Anonymizer`, `anonymizeRecords`, and `anonymizeText` with auto-generated `index.d.ts` and CJS loader (`index.js`).
  - Strict JS ↔ JSON conversion (rejecting `NaN`/`Infinity`/`Symbol`/`Function` and `undefined` array elements, preserving exact integers and emitting `BigInt` outside JS safe-integer bounds), strict `number | bigint` seed validation (using lossless `BigInt::get_u64()`), `Uint8Array` (including Node `Buffer`) and `string` salt support, machine-readable `[MOCKSMITH_*]` privacy-scrubbed error codes, and `node --test` suite.
- **Official Agent Skill (`skills/mocksmith/`)**:
  - Added `SKILL.md` (<100 lines, third-person trigger description, exit-code & privacy contract), `REFERENCE.md`, and `EXAMPLES.md`.
- **`mocksmith-core` Binding Helpers**:
  - Added `parsers::infer::infer_from_records`, `Anonymizer::anonymize_records`, `Anonymizer::anonymize_text`, `sniff_data_format`, and `parse_records_for_validation` (shared with `mocksmith-cli` `validate`).

## [0.3.0] - 2026-12-24

### Added
- **OpenAPI 3.0 / 3.1 Schema Parser (`mocksmith_core::parsers::openapi` & `--component`)**:
  - Supports OpenAPI 3.0.x and 3.1.x in JSON and YAML with `#/components/schemas/<NAME>` selection (`--component`), local `$ref` resolution against the full document root, `$ref` annotation/nullability siblings, OpenAPI 3.0 `nullable: true` & Draft-4 boolean `exclusiveMinimum`/`exclusiveMaximum`, `int32`/`password`/`byte` formats, and YAML JSON Schema auto-fallback.
  - Integrated into both `mocksmith generate` and `mocksmith validate`.
- **SQL DDL Parser (`mocksmith_core::parsers::sql_ddl` & `--schema-type sql`)**:
  - Multi-dialect SQL DDL parsing (`generic`, `postgres`, `mysql`, `sqlite`) supporting `CREATE TABLE`, `ALTER TABLE ... ADD CONSTRAINT`, Postgres `CREATE TYPE ... AS ENUM`, inline MySQL `ENUM`, single & composite `PRIMARY KEY`/`UNIQUE`/`FOREIGN KEY`, `SERIAL`/`IDENTITY`/`AUTOINCREMENT`, `DECIMAL(p, s)` precision/scale bounds, and deterministic `CHECK` extraction (`>=`, `>`, `<=`, `<`, `BETWEEN`, `IN`) with non-fatal warnings for complex `CHECK` expressions and `UNSIGNED BIGINT` clamping.
- **Streaming Topological Relational Generator (`mocksmith_core::generator::relational`)**:
  - Deterministic Kahn's algorithm (`SchemaGraph::topological_order`) with bounded key-pool streaming (`stream_relational`), per-table SHA-256 seed derivation, single & composite FK integrity (full-tuple nullability), self-referential FKs, 1-to-1 unique FKs without replacement, join-table composite PK/UNIQUE resolution, and inline `--validate` checking structural + PK/UNIQUE + FK referential integrity.
- **SQL `INSERT` Writer & Multi-Table CLI Routing (`mocksmith_core::io::sql`)**:
  - Streaming `--format sql` writer with `--sql-dialect`, `--sql-batch-size`, dialect-aware identifier quoting and literal escaping (rejecting embedded NUL bytes).
  - Multi-table CLI modes: `--format sql` (single topologically ordered script), `--format json` (streamed grouped JSON object), `--out-dir <DIR>` (atomic per-table files across all formats with Windows/POSIX safe filename validation), `--table <NAME>`, and repeatable `--table-rows TABLE=N`.

### Changed
- **Breaking (pre-1.0 IR):** `Relation` fields renamed from `from_field`/`to_field` (`String`) to `from_fields`/`to_fields` (`Vec<String>`) to support composite foreign keys (with `Relation::single` and checked `Relation::composite` constructors).
- `FieldSchema.default_value` is now honored under `Profile::Minimal` when valid against field constraints, and `disambiguate_unique` respects `max_len` constraints.

## [0.2.0] - 2026-12-24

### Added
- **Dataset Anonymizer (`mocksmith anonymize` & `mocksmith_core::anonymize`)**:
  - Fail-closed TOML policy engine (`policy.toml`, `version = 1`, `#[serde(deny_unknown_fields)]`, default `on_unmatched_column = "error"`).
  - Secret salt loading via `--salt-env` (strict UTF-8) and `--salt-file` (exact raw bytes), zeroized on drop (`zeroize`), enforcing ≥32 bytes and ≥8 distinct byte values unless `--allow-weak-salt` is passed.
  - Strict cross-format canonical normalization (`string`, `integer`, `uuid` + `case_fold`) feeding length-prefixed, domain-separated HMAC-SHA256 + `ChaCha20Rng` (`SeedSource::Keyed`).
  - Salted, hash-only in-memory `CollisionGuard` (`unique = true` / `--verify-unique`) shared across files in CLI order to preserve cross-file joins without retaining plaintext or unsalted enumerable hashes.
  - Full strategy suite: `pseudonymize`, `scrub_text` (single-pass overlap-resolved inline PII scrubber with Luhn & SSN validation), `mask` (`preserve_format` + short-value full-mask safety), `generalize` (date/datetime `decade`/`year`/`month`, IPv4 `/24` & `/16`, IPv6 `/48`, postal `prefix3`, numeric `bucket_size`), `redact`, `drop`, and `keep`.
  - Streaming CSV, JSONL, and strict JSON array readers (`RecordReader`), dynamic CSV writer, deterministic Rayon chunk parallelism (`--jobs`), atomic temp-file writes (zero partial output files on mid-stream error), in-place overwrite protection, `--alias` disambiguation, `--dry-run`, and `--auto` mode.
- **`mocksmith inspect --emit-policy <PATH>`** (with optional `--alias NAME=PATH`) emitting a fail-closed starter `policy.toml` containing zero raw dataset values.

### Changed
- **`semantic::recommended_action` for `SemanticKind::City`**: changed from `Generalize` (v0.1.0) to `Pseudonymize` (v0.2.0) so `inspect --emit-policy` emits directly executable Phase 2 strategies (`PostalCode` remains `Generalize` with `precision = "prefix3"`).

## [0.1.0] - 2026-12-23

### Added
- Initial Phase 1 MVP (`mocksmith-core` library + `mocksmith-cli` binary):
  - Purely structural Schema IR (`SchemaGraph`, `ModelSchema`, `FieldSchema`, `OneOf` vs `AnyOf`, cached compiled regexes) separated from `DatasetStats` / `ColumnStats` / `GenerationHints`.
  - JSON Schema Draft 7 / 2020-12 core subset parser with local `$ref` cycle guard, `allOf` merging, `x-mocksmith-unique`, and hard errors (exit `3`) on unsupported keywords.
  - Sample inference from CSV, JSON array, and JSONL dropping raw sample values immediately after aggregation.
  - Deterministic generator (`realistic`, `edge-cases`, `minimal`) with `SeedSource::Seeded(u64)` and `SeedSource::Keyed([u8; 32])`, curated RFC 2606/5737 dictionaries, `jiff` dates, and sequential `unique` enforcement.
  - Built-in Schema IR validator with privacy-hygienic violations (exit `5`).
  - CLI commands: `generate`, `inspect` (with `--fail-on-pii` exit `4` and opt-in `--show-top-values` for non-PII columns), and `validate`, plus versioned `--report json` (`report_version: "1"`).
