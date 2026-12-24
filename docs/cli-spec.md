# CLI Specification

The `mocksmith` CLI is designed for composability over `stdin`/`stdout`, strict determinism, and stable machine-readable output for scripts and AI agents.

---

## Global Conventions

* **Stream separation:**
  * Primary command output (generated/anonymized records, or `inspect`/`validate` JSON output) goes to `stdout` (or `--output`).
  * Diagnostic summaries (`--report text|json`) and warnings always go to `stderr` (or `--report-file <PATH>`).
* **Single `stdin` rule:** At most one argument may be `-` (`stdin`). Passing `-` for two inputs (e.g., `validate --schema - -`) fails immediately with exit code `2`.
* **Error-message hygiene:** Error messages report row/line numbers, column names, JSON Pointers, and violated constraints—**never** raw cell/field values from input datasets.
* **Stable exit codes:**
  * `0`: Success
  * `1`: Runtime / I/O error
  * `2`: Invalid CLI arguments, double-stdin, or invalid policy configuration
  * `3`: Schema parse error or unsupported schema keyword
  * `4`: PII detected in `inspect --fail-on-pii`
  * `5`: Data validation failure (`validate` or `generate --validate`)

---

## Versioned JSON Report Schema (`--report json`)

All subcommands supporting `--report json` emit a single JSON object to `stderr` (or `--report-file`) conforming to `report_version: "1"`.

**Compatibility guarantee:** Within major version `"1"`, existing fields will never be removed or change type; new fields may only be added as optional keys.

```json
{
  "report_version": "1",
  "command": "generate",
  "status": "ok",
  "resolved_options": {
    "seed": 42,
    "seed_was_default": true,
    "profile": "realistic",
    "rows_requested": 500,
    "format": "jsonl"
  },
  "metrics": {
    "rows_emitted": 500,
    "bytes_written": 64210,
    "duration_ms": 4
  },
  "validation": {
    "enabled": true,
    "violations": 0
  },
  "warnings": []
}
```

---

## Commands

### 1. `mocksmith generate`
Generate deterministic synthetic records from a schema or sample file.

```bash
mocksmith generate \
  --schema <PATH|-> \
  [--schema-type auto|json-schema|openapi|sql|csv|json|jsonl|parquet] \
  [--component <NAME>] \
  [--table <NAME>] \
  [--table-rows <TABLE=N>...] \
  [--rows <N>] \
  [--max-rows <N>] \
  [--max-bytes <N>] \
  [--seed <U64>] \
  [--profile realistic|edge-cases|minimal] \
  [--distribution auto|empirical|uniform] \
  [--distribution-from <PATH|->] \
  [--format json|jsonl|csv|sql|parquet] \
  [--sql-dialect generic|postgres|mysql|sqlite] \
  [--sql-batch-size <N>] \
  [--parquet-compression snappy|zstd|gzip|none] \
  [--parquet-row-group-size <N>] \
  [--output <PATH> | --out-dir <DIR>] \
  [--validate] \
  [--report none|text|json] \
  [--report-file <PATH>]
```

#### Behavioral Rules
* **Defaults:** `--seed` defaults to `42` (recorded with `seed_was_default: true` in `--report json` and noted on `stderr` in `--report text` mode). `--rows` defaults to `10` for `realistic`/`minimal`.
* **`--profile edge-cases` row semantics:** Each schema produces a deterministic finite boundary suite of size $K$ (the maximum number of edge-case variants across fields, minimum `1`).
  * When `--rows` is **omitted** with `--profile edge-cases`, `mocksmith` emits all $K$ boundary records.
  * When `--rows <N>` is **explicitly passed**, `mocksmith` emits exactly $N$ records (truncating if $N < K$, or deterministically cycling with varied combinations if $N > K$).
* **Distribution-preserving synthesis (`--distribution`, `--distribution-from`):**
  * Under `--profile realistic`, sample-inferred schemas or formal schemas paired with `--distribution-from <SAMPLE_PATH|->` apply privacy-gated empirical distributions (21-knot inverse-CDF sampling for numeric columns & string lengths, weighted categories for non-PII low-cardinality columns, and empirical boolean/null ratios) while strictly honoring schema bounds (`minimum`, `maximum`, `exclusive*`, `multipleOf`, `enum`).
  * `--distribution auto` (default) applies empirical hints when present; `--distribution empirical` fails with exit `2` if no sample/hints source matches target schema columns; `--distribution uniform` ignores empirical hints.
  * PII columns (`detected_pii != null`) and small samples (`< 10` non-null rows) never record quantiles, CDFs, or categorical weights. `--profile edge-cases` and `--profile minimal` always ignore empirical hints.
* **Safety guards:** `--max-rows` defaults to `1_000_000` (total rows summed across all generated tables; set `--max-rows 0` to disable) and `--max-bytes` is optional so runaway agent commands fail fast with exit code `2` instead of filling disk or stdout.
* **OpenAPI 3.0 / 3.1 (`--schema-type openapi`, JSON or YAML):**
  * `--component <NAME>` selects `/components/schemas/<NAME>` (auto-selected when exactly 1 schema exists; omitted with >1 schemas exits `2`).
  * YAML files without `"openapi"`/`"swagger"` fall back to JSON Schema parsing when root JSON Schema keywords are present.
* **SQL DDL & multi-table output (`--schema-type sql`):**
  * Generates tables in deterministic topological parent-before-child order, streaming each table while retaining only referenced foreign-key column tuples in memory.
  * `--table-rows TABLE=N` (repeatable) overrides row counts per table; setting a parent table to `0` rows when a child has a `NOT NULL` FK fails upfront with exit `2`.
  * Multi-table output supports `--format sql` (stdout / `--output` / `--out-dir`), `--format json` (grouped streamed object or `--out-dir`), or `--format csv|jsonl|parquet` via `--out-dir <DIR>` or `--table <NAME>`.
  * File outputs (`--output` and `--out-dir`) write atomically via sibling temporary files so mid-stream failures leave zero partial files on disk.
* **SQL `INSERT` output (`--format sql`):**
  * Supports `--sql-dialect generic|postgres|mysql|sqlite` and `--sql-batch-size <N>` (default `1`).
  * `mysql` dialect escapes both `'` and `\` (assumes default MySQL mode without `NO_BACKSLASH_ESCAPES`; use `generic` for ANSI mode).
* **CSV output contract:**
  * Headers follow the deterministic schema field order.
  * Nested `Object` and `Array` values serialize as compact JSON strings within CSV cells.
  * Under `--profile minimal --format csv`, the header contains only `required` fields (if no fields are required, all top-level schema fields are included) so every CSV row has an identical column set.

**Examples:**
```bash
# Pipe JSON Schema via stdin and emit 50 validated JSONL records
cat user.schema.json | mocksmith generate --schema - --rows 50 --seed 1 --format jsonl --validate --report json

# Generate validated records from an OpenAPI 3.0 YAML component
mocksmith generate --schema api.yaml --component Customer --rows 25 --seed 7 --validate

# Generate topologically ordered SQL INSERTs from a multi-table Postgres DDL
mocksmith generate --schema schema.sql --sql-dialect postgres --sql-batch-size 5 --table-rows users=10 --table-rows orders=30 --format sql --validate

# Emit the full deterministic edge-case suite for a schema
mocksmith generate --schema user.schema.json --profile edge-cases --format json
```

---

### 2. `mocksmith inspect`
Scan one or more datasets to infer schema, aggregate stats, and likely PII columns **without printing raw field values**.

```bash
mocksmith inspect <INPUT...> \
  [--format auto|csv|json|jsonl|parquet] \
  [--alias <NAME=PATH>...] \
  [--sample-rows <N>] \
  [--show-top-values] \
  [--emit-policy <PATH>] \
  [--fail-on-pii] \
  [--json] \
  [--report none|text|json] \
  [--report-file <PATH>]
```

* **CSV null & whitespace handling:** `inspect` trims CSV cells before checking for emptiness (so whitespace-only cells such as `"   "` count as null during statistical profiling), while `validate` and `anonymize` treat only empty cells (`""`) as null so exact whitespace string values are preserved. All three preserve literal `"null"`/`"NULL"` strings and reject duplicate CSV header names.
* **Privacy rule:** Raw values (including low-cardinality enum values) are **never** printed by default—only counts and cardinality (`distinct_count`, `distinct_ratio`). `--show-top-values` explicitly opts into displaying top values **only for columns with `detected_pii == null`**.
* **`--fail-on-pii`:** Exits with code `4` if any column triggers a PII detector above threshold.
* **Primary output:** `--json` writes the versioned inspection payload (`report_version: "1"`) to `stdout`.

**Example JSON Output (`--json`):**
```json
{
  "report_version": "1",
  "files": [
    {
      "path": "customers.csv",
      "format": "csv",
      "rows_scanned": 5000,
      "columns": [
        {
          "name": "customer_id",
          "inferred_type": "uuid",
          "nullable": false,
          "null_ratio": 0.0,
          "distinct_count": 5000,
          "distinct_ratio": 1.0,
          "detected_pii": "identifier",
          "confidence": 0.95,
          "recommended_action": "pseudonymize"
        },
        {
          "name": "email",
          "inferred_type": "string",
          "nullable": true,
          "null_ratio": 0.004,
          "distinct_count": 4980,
          "distinct_ratio": 0.996,
          "detected_pii": "email",
          "confidence": 0.99,
          "recommended_action": "pseudonymize"
        },
        {
          "name": "plan_tier",
          "inferred_type": "enum",
          "nullable": false,
          "null_ratio": 0.0,
          "distinct_count": 3,
          "distinct_ratio": 0.0006,
          "detected_pii": null,
          "confidence": 0.0,
          "recommended_action": "keep"
        }
      ]
    }
  ]
}
```

---

### 3. `mocksmith validate`
Validate JSON, JSONL, CSV, or Parquet records against a JSON Schema or OpenAPI 3.0/3.1 component schema.

```bash
mocksmith validate \
  --schema <PATH|-> \
  [--schema-type auto|json-schema|openapi] \
  [--component <NAME>] \
  <INPUT|-> \
  [--format auto|json|jsonl|csv|parquet] \
  [--max-errors <N>] \
  [--json]
```

* `--max-errors <N>` defaults to `100` (caps the number of violation entries emitted; `0` emits `violations: []` while still reporting exact `violation_count` and `truncated: true` when violations exist).
* Exits `0` if all records pass, `3` if the schema itself is invalid/unsupported, and `5` if one or more records violate the schema.
* Violation objects report `{ "record_index", "pointer", "rule", "message" }`—never echoing raw field values.

---

### 4. `mocksmith anonymize`
Transform real datasets into safe, format-preserving synthetic mirrors.

```bash
mocksmith anonymize <INPUT...> \
  [--policy <PATH> | --auto] \
  [--alias <NAME=PATH>...] \
  [--salt-env <ENV_VAR> | --salt-file <PATH>] \
  [--allow-weak-salt] \
  [--verify-unique] \
  [--output <PATH> | --out-dir <DIR>] \
  [--format auto|csv|json|jsonl|parquet] \
  [--parquet-compression snappy|zstd|gzip|none] \
  [--parquet-row-group-size <N>] \
  [--max-bytes <N>] \
  [--sample-rows <N>] \
  [--jobs <N>] \
  [--dry-run] \
  [--report none|text|json] \
  [--report-file <PATH>]
```

* `--format` selects the **output** format (`auto` preserves each input's format, including Apache Arrow / Parquet streaming when built with the `parquet` feature—enabled by default in `mocksmith-cli`). Parquet inputs are detected via `.parquet` extension or `PAR1` magic bytes (local files stream in $O(\text{batch})$ memory; `stdin` Parquet buffers up to 256 MiB). `--parquet-row-group-size` defaults to `65536` (`1..=1048576`).

#### Multi-File Disambiguation Rules
* Policy column prefixes (e.g., `"users.email"`) resolve to each input's **filename stem** (e.g., `users.csv` → `users`), or an explicit `--alias users=prod_users.csv` override.
* Aliases must not contain `.` or `*`, and every `--alias NAME=PATH` must match an entry in `<INPUT...>` (else exit code `2`). Filename stems containing `.` require an explicit `--alias`.
* Duplicate stems without `--alias` fail with exit code `2`.
* Passing `--output <PATH>` with more than one input file fails with exit code `2` (use `--out-dir <DIR>`).
* In-place overwrite (output path matching an input path) fails immediately with exit code `2`. File outputs are written atomically via sibling temporary files so mid-stream failures leave no partial files on disk.
* When reading from `stdin` (`-`), the default alias is `stdin` (overridable via `--alias users=-`).

---

## Policy File Format (`policy.toml`)

```toml
version = 1

[defaults]
# Fail-closed default: every column must be explicitly classified in policy.toml
# unless the user intentionally switches to "keep" or "redact".
on_unmatched_column = "error"       # error | redact | drop | keep
preserve_nulls = true

[namespaces.user_identity]
columns = ["users.id", "orders.user_id", "events.actor_id"]
canonical_type = "uuid"             # uuid | integer | string
case_fold = true
strategy = "pseudonymize"
semantic = "uuid"
unique = true                       # Enforces collision check on PK/unique identifiers

[columns."users.email"]
strategy = "pseudonymize"
semantic = "email"
namespace = "emails"
case_fold = true

[columns."users.full_name"]
strategy = "pseudonymize"
semantic = "full_name"

[columns."users.phone"]
strategy = "pseudonymize"           # Prefer pseudonymize over keep_last=4 to reduce linkage risk
semantic = "phone"

[columns."orders.notes"]
strategy = "scrub_text"
detectors = ["email", "phone", "ssn", "credit_card", "ipv4"]

[columns."users.birth_date"]
strategy = "generalize"
precision = "decade"                # decade | year (decade reduces re-identification risk)

[namespaces.account_ids]
columns = ["users.account_no", "orders.account_no"]
strategy = "fpe"                    # Bijective NIST SP 800-38G FF1-AES256 (O(1) memory, zero collisions)
canonical_type = "string"           # string (width 6..=36 optional) | integer (width 6..=18 required)
width = 10
preserve_format = true              # Preserves only punctuation separators (- . / ( ) space); rejects letters
```

> **Note on integer FPE (`canonical_type = "integer"`):** Integer FPE zero-pads values to `width` digits internally and emits JSON/Parquet integers (`0..10^width`), which do not retain leading zeros on the wire. Use `canonical_type = "string"` with `width` when exact fixed-width strings preserving leading zeros are required.
