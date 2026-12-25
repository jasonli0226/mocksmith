# mocksmith Reference

## CLI Commands

### `mocksmith generate`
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

- Default `--seed`: `42`. Default `--rows`: `10` (`realistic`/`minimal`), or the full deterministic boundary suite (`edge-cases`).
- `--max-rows` defaults to `1_000_000` (`0` disables).
- At most one argument may be `-` (`stdin`).

### `mocksmith inspect`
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

### `mocksmith validate`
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

- `--max-errors` defaults to `100` (returns `truncated: true` when total violations exceed the cap).

### `mocksmith anonymize`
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

---

## `policy.toml` Quick Reference (`version = 1`)

- Strict parsing (`deny_unknown_fields`). Unknown keys fail with exit `2`.
- `[defaults]`:
  - `on_unmatched_column = "error"` (`error` | `redact` | `drop` | `keep`)
  - `preserve_nulls = true`
  - `on_parse_error = "error"` (`error` | `redact`)
- `[namespaces.<name>]`: shares deterministic HMAC-SHA256 pseudonym or bijective FF1 FPE mapping across columns in one or more files:
  - `columns = ["users.id", "orders.user_id"]`
  - `canonical_type = "uuid" | "integer" | "string"`
  - `case_fold = true | false`
  - `strategy = "pseudonymize" | "fpe"`
  - `semantic = "uuid" | "email" | "full_name" | "phone" | ...` (`pseudonymize` only)
  - `unique = true` (salted hash-only collision guard; `pseudonymize` only)
  - `width = 6..=36` (optional for string `fpe`, required `6..=18` for integer `fpe`) and `preserve_format = true | false` (string `fpe` only)
- `[columns."<alias>.<col>"]`:
  - Strategies: `keep`, `drop`, `redact`, `mask`, `generalize`, `scrub_text`, `pseudonymize`, `fpe`.
  - `generalize`: `precision = "decade" | "year" | "month" | "ipv4_24" | "ipv4_16" | "ipv6_48" | "prefix3"`, or `bucket_size = <number>`.
  - `scrub_text`: `detectors = ["email", "phone", "ssn", "credit_card", "ipv4"]`.

---

## Python & Node.js Native Bindings

Both bindings wrap `mocksmith-core` directly with strict JSON conversion (rejecting `NaN`/`Infinity`) and zero raw-value leakage.

| Capability | Python (`import mocksmith_rs`) | Node.js (`import ... from '@jasonli0226/mocksmith'`) |
|---|---|---|
| Single-model generation | `generate(schema, *, schema_type="auto", component=None, rows=None, max_rows=1_000_000, seed=42, profile="realistic", distribution="auto", validate=False)` | `generate(schema, { schemaType, component, rows, maxRows, seed, profile, distribution, validate })` |
| Multi-table SQL DDL | `generate_relational(ddl, *, dialect="generic", default_rows=None, table_rows=None, seed=42, profile="realistic", target_table=None, validate=False)` | `generateRelational(ddl, { dialect, defaultRows, tableRows, seed, profile, targetTable, validate })` |
| SQL `INSERT` script | `generate_sql(ddl, *, dialect="generic", batch_size=1, table_rows=None, seed=42, validate=False)` | `generateSql(ddl, { dialect, batchSize, tableRows, seed, validate })` |
| Inspect data / file | `inspect(content, ...)` / `inspect_file(path, ...)` / `emit_policy(content, alias=...)` | `inspect(content, ...)` / `inspectFile(path, ...)` / `emitPolicy(content, ...)` |
| Validate records | `validate(schema, records_or_str, *, schema_type="auto", component=None, data_format="auto", max_errors=100)` | `validate(schema, recordsOrStr, { schemaType, component, dataFormat, maxErrors })` |
| Stateful anonymizer | `Anonymizer(policy_toml, *, salt=..., allow_weak_salt=False, verify_unique=False, jobs=None)` | `new Anonymizer(policyToml, { salt, allowWeakSalt, verifyUnique, jobs })` |
| One-shot anonymizer | `anonymize_records(records, ...)` / `anonymize_text(content, ...)` | `anonymizeRecords(records, ...)` / `anonymizeText(content, ...)` |

---

## Stdio MCP Server (`mocksmith-mcp`) & WASM (`bindings/wasm`)

- **MCP startup flags (fail-closed defaults):**
  - `--allow-dir <DIR>` (repeatable, default empty = no file reads)
  - `--allow-write-dir <DIR>` (repeatable, default empty = no file writes)
  - `--max-rows <N>` (default `10_000`, ceiling `100_000`; invalid fails fast with exit `2`)
  - `--max-inline-bytes <N>` (default `262_144`, ceiling `4_194_304`; invalid fails fast with exit `2`)
  - `--max-input-bytes <N>` (default `33_554_432`, ceiling `268_435_456`; invalid fails fast with exit `2`)
- **MCP tools:** `inspect_dataset`, `emit_policy`, `generate_fixtures`, `validate_dataset` (never accepts secret salts; `show_top_values` is always disabled).
- **WASM (`bindings/wasm`):** compiles `mocksmith-core --no-default-features` for `wasm32-unknown-unknown`, exporting pure in-memory `version`, `generate`, `generateRelational`, `generateSql`, `inspect`, `emitPolicy`, `validate`, and `WasmAnonymizer`.
