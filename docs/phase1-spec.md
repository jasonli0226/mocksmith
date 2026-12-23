# Phase 1 Technical Spec & Implementation Plan (`mocksmith` v0.1.0)

> **Environment:** `rustc 1.100.1`, `cargo 1.100.1`, `clippy`, `rustfmt` (`x86_64-unknown-linux-gnu`).  
> **Revision:** Updated with all 24 findings from `jas` (`openrouter/z-ai/glm-5.3`) architectural & security review.

---

## 1. Phase 1 Goal

Ship a working, thoroughly tested **`v0.1.0` Cargo workspace**:
1. **`mocksmith-core`** — Pure-Rust library with a purely structural Schema IR, separate `InferenceStats`, `SeedSource` abstraction, JSON Schema & CSV/JSON/JSONL inference parsers, deterministic generator (`realistic`, `edge-cases`, `minimal`), built-in IR validator, and streaming JSON/JSONL/CSV writers.
2. **`mocksmith-cli`** — Agent-friendly CLI binary (`mocksmith`) implementing `generate`, `inspect`, and `validate`, with versioned `--report json` on `stderr`, single-stdin validation, privacy-hygienic errors, and stable exit codes (`0/1/2/3/4/5`).

---

## 2. Workspace & Module Layout

```text
mocksmith/
├── Cargo.toml                        # Workspace root (edition = "2024", resolver = "3")
├── crates/
│   ├── mocksmith-core/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs                # Public API facade
│   │       ├── error.rs              # Typed MocksmithError (no raw field values in messages)
│   │       ├── ir.rs                 # Purely structural SchemaGraph, ModelSchema, FieldSchema, Constraints
│   │       ├── stats.rs              # DatasetStats & ColumnStats (separate from IR)
│   │       ├── semantic.rs           # Column-name & value-pattern semantic/PII classifier
│   │       ├── parsers/
│   │       │   ├── mod.rs            # SchemaInputFormat auto-detection & dispatch
│   │       │   ├── json_schema.rs    # Explicit JSON Schema kernel + local $ref + hard errors on unsupported keywords
│   │       │   └── infer.rs          # CSV, JSON array & JSONL inference (drops raw samples after stats)
│   │       ├── generator/
│   │       │   ├── mod.rs            # SeedSource, Generator, GenerateOptions, Profile
│   │       │   ├── data.rs           # Curated static dictionaries
│   │       │   ├── realistic.rs      # Seeded realistic generator (jiff dates, regex-aware, sequential unique)
│   │       │   └── edge_cases.rs     # Deterministic finite boundary suite + cycling
│   │       ├── validate.rs           # Structural & constraint validator (scrubbed Violation output)
│   │       └── io/
│   │           ├── mod.rs            # OutputFormat + RecordWriter trait
│   │           ├── json.rs           # JSON array & JSONL writers
│   │           └── csv.rs            # Schema-ordered CSV writer (compact JSON for nested fields)
│   └── mocksmith-cli/
│       ├── Cargo.toml
│       └── src/
│           ├── main.rs               # clap v4 CLI, single-stdin check, stable exit codes 0..=5
│           ├── report.rs             # Versioned JSON/text report (`report_version: "1"`) on stderr
│           └── commands/
│               ├── mod.rs
│               ├── generate.rs       # `mocksmith generate`
│               ├── inspect.rs        # `mocksmith inspect`
│               └── validate.rs       # `mocksmith validate`
└── docs/
```

### Dependencies
* **`mocksmith-core`**: `serde`, `serde_json`, `indexmap` (`serde`), `thiserror`, `rand`, `rand_chacha`, `uuid`, `csv`, `regex`, `jiff`.
* **`mocksmith-cli`**: `mocksmith-core`, `clap` (`derive`), `serde`, `serde_json`.

---

## 3. Core Contracts (Incorporating Spec Review)

### 3.1 Structural IR vs. `InferenceStats`
* `FieldSchema` holds **only** structural type (`ty`), `nullable`, `semantic`, `pii_class`, and `constraints` (including precompiled `Option<Arc<Regex>>` for `pattern`).
* `FieldType` explicitly distinguishes `OneOf(Vec<FieldSchema>)` (exactly one branch valid) from `AnyOf(Vec<FieldSchema>)` (at least one branch valid).
* `null_ratio`, `distinct_count`, `distinct_ratio`, and observed numeric/length stats live in `stats::ColumnStats`—never mixed into `FieldSchema`. Optional `GenerationHints` may pass empirical `null_ratio` to the generator without mutating the structural schema.

### 3.2 Explicit JSON Schema Supported Kernel (Hard-Error Policy)
* **Supported keywords:** `$schema`, `$id`, `$defs`, `definitions`, `$ref` (local `#/$defs/...` and `#/definitions/...` with max recursion depth 32), `title`, `description`, `default`, `examples`, `type` (string or array including `"null"`), `properties`, `required`, `additionalProperties` (boolean), `items`, `enum`, `const`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `multipleOf`, `minLength`, `maxLength`, `pattern`, `minItems`, `maxItems`, `uniqueItems`, `format` (`email`, `uuid`, `date`, `date-time`, `uri`, `ipv4`, `ipv6`, `hostname`), `allOf` (object property/required merging), `oneOf`, `anyOf`, `x-mocksmith-unique`.
* **Unsupported keywords:** Any structural validation keyword outside this kernel (including `if`, `then`, `else`, `not`, `dependentRequired`, `dependentSchemas`, `patternProperties`, `propertyNames`, `prefixItems`, `contains`, `unevaluatedProperties`, or remote/file `$ref`) **must fail with `MocksmithError::UnsupportedKeyword { pointer, keyword }` (exit code `3`)**—never silently ignored.

### 3.3 `SeedSource` & Determinism
* `SeedSource::Seeded(u64)` uses `ChaCha8Rng::seed_from_u64` (fast, non-cryptographic deterministic PRNG for fixtures).
* `SeedSource::Keyed([u8; 32])` is defined now in `mocksmith-core::gen` and drives full-round `ChaCha20Rng::from_seed` (ready for Phase 2 HMAC pseudonymization without breaking `Generator` APIs).
* `unique` field generation is **explicitly sequential** in Phase 1 so byte-for-byte determinism holds for identical `(schema, seed, profile, rows)`.

### 3.4 Profile & Output Semantics
* **`edge-cases` profile:** Produces a finite deterministic suite of size $K = \max(\text{variants per field}, 1)$. When `--rows` is omitted, emits all $K$ records; when `--rows N` is passed, truncates or cycles deterministically to $N$. For `OneOf`/`AnyOf`, rotates through each variant branch across boundary rows.
* **`minimal` + CSV:** Uses only `required` fields as the CSV column header (falling back to all top-level fields if `required` is empty) so all rows share a single header.
* **Nested fields in CSV:** `Object` and `Array` cell values serialize as compact JSON strings.
* **Safety limits:** `--max-rows` defaults to `1_000_000` (`0` = unlimited); `--max-bytes` stops with exit code `2` before exceeding budget.

### 3.5 Privacy & Error Hygiene
* `inspect` drops raw sample buffers immediately after computing `ColumnStats` and **never** prints raw values by default (not even for low-cardinality enums). `--show-top-values` reveals top values only for columns with `detected_pii == None`.
* All parse and validation errors (`MocksmithError`, `Violation`) report only row/line, column/JSON Pointer, and rule/expected type—**never** raw cell contents.

### 3.6 Exit Codes & Report Schema
* Exit codes: `0` success, `1` I/O/runtime error, `2` CLI/usage/double-stdin/limit error, `3` schema parse or unsupported keyword error, `4` PII detected (`--fail-on-pii`), `5` data validation failure (`validate` or `generate --validate`).
* `--report json` emits a versioned JSON object (`report_version: "1"`) to `stderr` (or `--report-file`) including `resolved_options` (with `seed_was_default`), `metrics`, `validation`, and `warnings`.

---

## 4. Verification Plan

* **Unit tests (`mocksmith-core`):**
  * JSON Schema parsing: nested objects, nullable arrays, local `$ref`, cycle detection, `allOf` merging, `oneOf` vs `anyOf`, and **hard error on unsupported keywords** (`if`/`then`/`else`, `not`, `patternProperties`).
  * Seed determinism: byte-for-byte identical output across repeated runs for `Realistic`, `EdgeCases`, and `Minimal`.
  * Constraint compliance: every record generated across all three profiles passes `validate()` (including numeric bounds, string length, `uniqueItems`, `format`, `enum`, `const`, `oneOf`, `anyOf`, leap-day/DST dates).
  * Privacy hygiene: `inspect` JSON output and `validate` error messages contain **zero** raw PII substrings from synthetic test inputs.
* **CLI integration tests (`mocksmith-cli`):**
  * `generate` from file & `stdin` (`--schema -`) in `json`, `jsonl`, and `csv`.
  * `generate --validate --report json` verifies exit `0` and `report_version == "1"` on `stderr`.
  * `generate --profile edge-cases` default finite suite vs explicit `--rows`.
  * `validate --schema - -` exits with code `2` (double-stdin rejected).
  * `validate` exits `0` on valid records, `3` on bad schema, `5` on invalid records (with zero raw value echoes).
  * `inspect --fail-on-pii --json` exits `4` on PII CSV and `0` on clean CSV; raw values absent from output.
* **Code quality:** `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
