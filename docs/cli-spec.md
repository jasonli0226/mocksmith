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
  [--schema-type auto|json-schema|csv|json|jsonl] \
  [--rows <N>] \
  [--max-rows <N>] \
  [--max-bytes <N>] \
  [--seed <U64>] \
  [--profile realistic|edge-cases|minimal] \
  [--format json|jsonl|csv] \
  [--output <PATH>] \
  [--validate] \
  [--report none|text|json] \
  [--report-file <PATH>]
```

#### Behavioral Rules
* **Defaults:** `--seed` defaults to `42` (recorded with `seed_was_default: true` in `--report json` and noted on `stderr` in `--report text` mode). `--rows` defaults to `10` for `realistic`/`minimal`.
* **`--profile edge-cases` row semantics:** Each schema produces a deterministic finite boundary suite of size $K$ (the maximum number of edge-case variants across fields, minimum `1`).
  * When `--rows` is **omitted** with `--profile edge-cases`, `mocksmith` emits all $K$ boundary records.
  * When `--rows <N>` is **explicitly passed**, `mocksmith` emits exactly $N$ records (truncating if $N < K$, or deterministically cycling with varied combinations if $N > K$).
* **Safety guards:** `--max-rows` defaults to `1_000_000` (set `--max-rows 0` to disable) and `--max-bytes` is optional so runaway agent commands fail fast with exit code `2` instead of filling disk or stdout.
* **CSV output contract:**
  * Headers follow the deterministic schema field order.
  * Nested `Object` and `Array` values serialize as compact JSON strings within CSV cells.
  * Under `--profile minimal --format csv`, the header contains only `required` fields (if no fields are required, all top-level schema fields are included) so every CSV row has an identical column set.

**Examples:**
```bash
# Pipe JSON Schema via stdin and emit 50 validated JSONL records
cat user.schema.json | mocksmith generate --schema - --rows 50 --seed 1 --format jsonl --validate --report json

# Emit the full deterministic edge-case suite for a schema
mocksmith generate --schema user.schema.json --profile edge-cases --format json
```

---

### 2. `mocksmith inspect`
Scan one or more datasets to infer schema, aggregate stats, and likely PII columns **without printing raw field values**.

```bash
mocksmith inspect <INPUT...> \
  [--format auto|csv|json|jsonl] \
  [--alias <NAME=PATH>...] \
  [--sample-rows <N>] \
  [--show-top-values] \
  [--emit-policy <PATH>] \
  [--fail-on-pii] \
  [--json] \
  [--report none|text|json] \
  [--report-file <PATH>]
```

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
Validate JSON, JSONL, or CSV records against a JSON Schema.

```bash
mocksmith validate \
  --schema <PATH|-> \
  <INPUT|-> \
  [--format auto|json|jsonl|csv] \
  [--max-errors <N>] \
  [--json]
```

* Exits `0` if all records pass, `3` if the schema itself is invalid/unsupported, and `5` if one or more records violate the schema.
* Violation objects report `{ "record_index", "pointer", "rule", "message" }`—never echoing raw field values.

---

### 4. `mocksmith anonymize` *(Phase 2)*
Transform real datasets into safe, format-preserving synthetic mirrors.

```bash
mocksmith anonymize <INPUT...> \
  [--policy <PATH> | --auto] \
  [--alias <NAME=PATH>...] \
  [--salt-env <ENV_VAR> | --salt-file <PATH>] \
  [--allow-weak-salt] \
  [--verify-unique] \
  [--output <PATH> | --out-dir <DIR>] \
  [--format auto|csv|json|jsonl] \
  [--max-bytes <N>] \
  [--sample-rows <N>] \
  [--jobs <N>] \
  [--dry-run] \
  [--report none|text|json] \
  [--report-file <PATH>]
```

* `--format` selects the **output** format (`auto` preserves each input's format). Parquet support is planned for Phase 3.

#### Multi-File Disambiguation Rules
* Policy column prefixes (e.g., `"users.email"`) resolve to each input's **filename stem** (e.g., `users.csv` → `users`), or an explicit `--alias users=prod_users.csv` override.
* Aliases must not contain `.` or `*`, and every `--alias NAME=PATH` must match an entry in `<INPUT...>` (else exit code `2`). Filename stems containing `.` require an explicit `--alias`.
* Duplicate stems without `--alias` fail with exit code `2`.
* Passing `--output <PATH>` with more than one input file fails with exit code `2` (use `--out-dir <DIR>`).
* In-place overwrite (output path matching an input path) fails immediately with exit code `2`. File outputs are written atomically via sibling temporary files so mid-stream failures leave no partial files on disk.
* When reading from `stdin` (`-`), the default alias is `stdin` (overridable via `--alias users=-`).

---

## Policy File Format (`policy.toml`, Phase 2)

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
```
