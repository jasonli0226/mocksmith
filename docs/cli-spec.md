# CLI Specification

The `mocksmith` CLI is designed to feel like a modern Unix tool (`jq`, `rg`, `duckdb`): composable over `stdin`/`stdout`, fast, deterministic, and machine-readable for both scripts and AI agents.

---

## Global Conventions

* **Data on `stdout`, metadata on `stderr`:** When `--output` is omitted, generated or anonymized records stream to `stdout`. Diagnostic logs and `--report json` summaries go to `stderr` (or a path specified via `--report-file`).
* **Deterministic execution:** Pass `--seed <u64>` for reproducible mock data, or `--salt-env <ENV_VAR>` for reproducible anonymization.
* **Stable exit codes:**
  * `0`: Success
  * `1`: Runtime / I/O error
  * `2`: Invalid CLI arguments or policy configuration
  * `3`: Schema parse or validation error
  * `4`: PII detected in `--fail-on-pii` check mode

---

## Commands

### 1. `mocksmith generate`
Generate synthetic records from a schema or sample file.

```bash
mocksmith generate \
  --schema <PATH> \
  [--schema-type auto|json-schema|openapi|sql|csv|jsonl|parquet] \
  [--component <NAME>] \
  [--rows <N>] \
  [--seed <U64>] \
  [--profile realistic|edge-cases|minimal] \
  [--format json|jsonl|csv|sql|parquet] \
  [--output <PATH>] \
  [--validate] \
  [--report none|text|json]
```

**Examples:**
```bash
# Pipe JSON Schema via stdin and emit 50 JSONL records
cat user.schema.json | mocksmith generate --schema - --rows 50 --seed 1 --format jsonl

# Generate edge-case payloads for every model in a SQL DDL file
mocksmith generate --schema db/schema.sql --profile edge-cases --format json --output fixtures/
```

---

### 2. `mocksmith inspect`
Scan one or more datasets to infer schema, value distributions, and likely PII columns **without printing raw sensitive values**.

```bash
mocksmith inspect <INPUT...> \
  [--format auto|csv|json|jsonl|parquet] \
  [--sample-rows <N>] \
  [--emit-policy <PATH>] \
  [--fail-on-pii] \
  [--json]
```

**Example JSON Output (`--json`):**
```json
{
  "version": "1",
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
          "detected_pii": "email",
          "confidence": 0.99,
          "recommended_action": "pseudonymize"
        },
        {
          "name": "plan_tier",
          "inferred_type": "enum",
          "nullable": false,
          "null_ratio": 0.0,
          "top_values_count": 3,
          "detected_pii": null,
          "recommended_action": "keep"
        }
      ]
    }
  ]
}
```

Use `--emit-policy policy.toml` to scaffold a ready-to-edit anonymization policy directly from the inspection result.

---

### 3. `mocksmith anonymize`
Transform real datasets into safe, format-preserving synthetic mirrors.

```bash
mocksmith anonymize <INPUT...> \
  [--policy <PATH>] \
  [--auto] \
  [--salt-env <ENV_VAR>] \
  [--output <PATH> | --out-dir <DIR>] \
  [--format auto|csv|json|jsonl|parquet] \
  [--dry-run] \
  [--report none|text|json]
```

* `--policy <PATH>`: Explicit TOML rules per column/path (recommended for production pipelines).
* `--auto`: Automatically pseudonymize columns detected as PII above confidence threshold (great for quick local sanitization).
* `--salt-env <ENV_VAR>`: Read secret HMAC salt from an environment variable (never pass secrets as literal CLI flags that leak into shell history).
* `--dry-run`: Run detection and print the transformation plan without writing files.

---

### 4. `mocksmith validate`
Validate a JSON/JSONL/CSV dataset against a JSON Schema or OpenAPI component (useful for verifying generated fixtures or anonymized outputs).

```bash
mocksmith validate --schema <PATH> <INPUT> [--json]
```

---

## Policy File Format (`policy.toml`)

```toml
version = 1

[defaults]
on_unmatched_column = "keep"        # keep | redact | drop | error
preserve_nulls = true

# Shared namespace ensures identical values map identically across files
[namespaces.user_identity]
columns = ["users.id", "orders.user_id", "events.actor_id"]
strategy = "pseudonymize"
semantic = "uuid"

[columns."users.email"]
strategy = "pseudonymize"
semantic = "email"
namespace = "emails"

[columns."users.full_name"]
strategy = "pseudonymize"
semantic = "full_name"

[columns."users.phone"]
strategy = "mask"
keep_last = 4                       # e.g. "***-***-1234"

[columns."orders.notes"]
strategy = "scrub_text"             # Detect & replace inline PII inside free-text fields
detectors = ["email", "phone", "ssn", "credit_card", "ipv4"]

[columns."users.birth_date"]
strategy = "generalize"
precision = "year"                  # 1992-07-14 -> 1992-01-01
```

### Supported Strategies
* `keep`: Pass through unchanged.
* `pseudonymize`: Deterministic HMAC-seeded replacement preserving semantic type & cross-file joins.
* `fake`: Non-deterministic or seeded random replacement (no cross-row linkage).
* `mask`: Partial character masking (`keep_first` / `keep_last`).
* `scrub_text`: Scan unstructured string values and replace embedded PII spans inline.
* `generalize`: Bucket numbers or truncate dates/IPs (e.g., year-only dates, `/24` IPv4).
* `redact`: Replace with a fixed placeholder (e.g., `"[REDACTED]"`).
* `drop`: Omit the column/field from output.
