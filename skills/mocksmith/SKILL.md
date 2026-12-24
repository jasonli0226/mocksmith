---
name: mocksmith
description: Generate deterministic schema-driven synthetic data, inspect datasets for PII without exposing raw values, validate records against JSON Schema or OpenAPI, and anonymize datasets with cross-file join consistency via the mocksmith CLI or Python/Node bindings. Use when creating test fixtures, seeding SQLite/Postgres/MySQL databases from DDL, checking files for PII in CI, or sanitizing production datasets before debugging.
---

# mocksmith

Generate schema-valid test data, inspect datasets safely, and anonymize PII without pulling raw values into context.

## Quick start

```bash
# Deterministic validated fixtures + compact JSON diagnostics on stderr
mocksmith generate --schema user.schema.json --rows 25 --seed 42 --validate --report json --output fixtures/users.jsonl

# Inspect a dataset's schema and PII risk without printing raw cell values
mocksmith inspect data/customers.csv --json
```

## Core workflows

### 1. Fixtures & systematic boundary tests
1. Run `mocksmith generate --schema <SCHEMA> --rows <N> --seed <SEED> --validate --report json --output <OUT>`.
2. Add `--profile edge-cases` (omit `--rows` for the full finite boundary suite) to test numeric bounds, nulls, Unicode, and quoting characters.
3. For OpenAPI 3.0/3.1 JSON or YAML specs, pass `--component <SchemaName>`.
4. Read only the `--report json` summary on `stderr` rather than dumping generated rows into chat.

### 2. Multi-table relational SQL DDL seeding
1. Run `mocksmith generate --schema schema.sql --sql-dialect sqlite --table-rows users=10 --table-rows orders=30 --format sql --validate --output seed.sql --report json`.
2. For per-table CSV/JSONL/JSON files, pass `--out-dir <DIR>` (atomic staging prevents partial files on error).

### 3. Pre-commit / CI PII guardrail
1. Run `mocksmith inspect tests/fixtures/*.csv tests/fixtures/*.json --fail-on-pii --json`.
2. Treat exit code `4` as a hard failure; inspect only column names and `detected_pii` classifications.

### 4. Safe cross-file dataset anonymization
1. Emit a fail-closed starter policy: `mocksmith inspect prod_users.csv prod_orders.jsonl --alias users=prod_users.csv --alias orders=prod_orders.jsonl --emit-policy policy.toml --json`.
2. Review `policy.toml` (keep `on_unmatched_column = "error"` and group join keys under `[namespaces.<name>]` with `unique = true`).
3. Run with a high-entropy salt file (>= 32 random bytes, never hardcoded in shell history):
   `mocksmith anonymize prod_users.csv prod_orders.jsonl --alias users=prod_users.csv --alias orders=prod_orders.jsonl --policy policy.toml --salt-file /run/secrets/salt --out-dir ./safe --report json`.
4. Use `--auto` only for throwaway local prototypes; heuristic detection is not a privacy guarantee.

## Contract & exit codes

- **Streams:** Data goes to `stdout` (or `--output`/`--out-dir`); diagnostics (`--report json`) and warnings go to `stderr`.
- **Privacy:** `inspect` and validation errors never echo raw field values. Only use `--show-top-values` when non-PII categorical counts are needed (PII columns stay hidden).
- **Runaway guard:** `--max-rows` defaults to `1_000_000`; set `--max-bytes` when piping to `stdout`.

| Exit code | Meaning |
|---|---|
| `0` | Success |
| `1` | Runtime or I/O error |
| `2` | Invalid CLI arguments, double-stdin, or invalid policy |
| `3` | Schema parse error or unsupported schema keyword |
| `4` | PII detected under `inspect --fail-on-pii` |
| `5` | Data validation failure (`validate` or `generate --validate`) |

## References

- Complete CLI flags, `policy.toml` syntax, `mocksmith-mcp` stdio server, and Python/Node/WASM bindings: [REFERENCE.md](REFERENCE.md)
- Copy-paste end-to-end recipes: [EXAMPLES.md](EXAMPLES.md)
