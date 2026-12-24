# AI Agent Integration Guide

`mocksmith` is built to be a reliable, token-efficient tool for AI coding agents, data engineering agents, and automated test pipelines.

---

## Why Agents Benefit From `mocksmith`

1. **Token-efficient fixture generation:** Generating 100 mock JSON records or CSV rows directly in an LLM response wastes thousands of tokens, slows down turns, and regularly violates schema constraints. One `mocksmith generate` call produces valid, seeded data in milliseconds.
2. **Privacy-hygienic inspection:** `mocksmith inspect --json` lets an agent understand a large dataset's schema, null rates, and PII classifications in ~200 tokens **without ever putting raw dataset values into the context window**.
3. **Systematic edge-case tests:** Agents tend to invent happy-path fixtures (`"Alice"`, `42`). `--profile edge-cases` deterministically exercises numeric bounds, empty strings, Unicode, CSV/JSON quoting characters, nulls, and leap/DST timestamps directly from the schema.

---

## Core Agent Workflows

### Workflow 1: Fast Fixture & Boundary Test Generation
```bash
# Deterministic realistic fixtures + built-in validation + JSON report on stderr
mocksmith generate \
  --schema schemas/invoice.schema.json \
  --rows 50 \
  --seed 2026 \
  --validate \
  --output tests/fixtures/invoices.jsonl \
  --report json

# Systematic boundary fixtures derived from the exact same schema
mocksmith generate \
  --schema schemas/invoice.schema.json \
  --profile edge-cases \
  --seed 2026 \
  --output tests/fixtures/invoices_edge_cases.json \
  --report json
```

The agent reads only the compact `--report json` output (pinned `report_version: "1"`) and points tests at the generated files.

---

### Workflow 2: Pre-Commit / CI PII Guardrail
Prevent agents or developers from accidentally committing real customer PII inside `tests/fixtures/`:

```bash
mocksmith inspect tests/fixtures/*.json tests/fixtures/*.csv --fail-on-pii --json
```

Exits with code `4` and reports the exact file and column name (without echoing raw values) if PII patterns are detected.

---

### Workflow 3: Local Dataset Sanitization Before Agent Debugging
```bash
# 1. Inspect structure & detected PII (zero raw values exposed)
mocksmith inspect prod_users.csv prod_orders.jsonl --emit-policy policy.toml --json

# 2. Human reviews policy.toml (fail-closed default: unmatched columns error)

# 3. Run anonymization with a high-entropy salt (>= 32 random bytes) from a secret file
mocksmith anonymize \
  --policy policy.toml \
  --salt-file /run/secrets/mocksmith_salt \
  --alias users=prod_users.csv \
  --alias orders=prod_orders.jsonl \
  --out-dir ./tmp_safe \
  --report json
```

> **Important Privacy Caveat:**
> * `--auto` mode is a **best-effort heuristic** for quick local prototyping—it is **not** a privacy guarantee. Free-text columns, custom identifiers, and combinations of quasi-identifiers (such as ZIP code + birth year) can still leak sensitive information or allow re-identification.
> * For real production datasets, always inspect with `--emit-policy`, review `policy.toml` (which fails closed on unclassified columns), and supply a high-entropy salt via `--salt-file` (never hardcode weak strings like `export MOCKSMITH_SALT="local-secret"` in shell history).
> * See the full [Privacy & Threat Model](architecture.md#5-privacy--threat-model) before using `mocksmith` on regulated data.

---

## Agent-Ergonomic Contract

1. **No raw values in `inspect` or error messages:** Neither `inspect --json` nor exit-code-3/5 error messages echo raw field values from input files.
2. **Clear stream separation:** Data on `stdout`, diagnostics (`--report json`) on `stderr`.
3. **Versioned, stable JSON outputs:** Both `inspect --json` and `--report json` carry `"report_version": "1"` with additive-only guarantees within v1.
4. **Explicit exit codes:** `0` ok, `1` I/O error, `2` CLI/config error, `3` schema/parse error, `4` PII found, `5` data validation failed.
5. **Runaway guards:** `--max-rows` (default `1_000_000`) and `--max-bytes` prevent accidental multi-gigabyte dumps into agent stdout buffers.
6. **Zero interactive prompts:** All flags are explicit; resolved defaults are surfaced in `--report json`.

---

## Agent Skill & Stdio MCP Server

### Official Agent Skill (`skills/mocksmith/`)
Ready-to-install `SKILL.md` (<100 lines) with progressive-disclosure `REFERENCE.md` and `EXAMPLES.md` teaching coding and data agents when and how to invoke `mocksmith`.

### Stdio MCP Server (`mocksmith-mcp`)
`crates/mocksmith-mcp` provides a lean, synchronous newline-delimited JSON-RPC 2.0 Model Context Protocol (MCP) server on `stdin`/`stdout` (diagnostics strictly on `stderr`):

```bash
mocksmith-mcp \
  --allow-dir ./schemas \
  --allow-dir ./samples \
  --allow-write-dir ./tests/fixtures \
  --max-rows 10000 \
  --max-inline-bytes 262144
```

**Fail-Closed Security Defaults:**
- `--allow-dir <DIR>` (repeatable): defaults to **empty** (all filesystem reads denied; only inline content works). Reads use canonical parent verification plus Unix `O_NOFOLLOW` open-handle checks (with symlink metadata checks on non-Unix platforms) to prevent symlink escapes.
- `--allow-write-dir <DIR>` (repeatable): defaults to **empty** (read-only mode; all file writes denied). Writes stage into sibling temp files inside the verified directory and persist atomically.
- `--max-rows <N>`: default `10_000`, hard ceiling `100_000` (out-of-range values exit `2` at startup).
- `--max-inline-bytes <N>`: default `262_144` (256 KiB), hard ceiling `4_194_304` (4 MiB; out-of-range values exit `2` at startup).
- `--max-input-bytes <N>`: default `33_554_432` (32 MiB), hard ceiling `268_435_456` (256 MiB; out-of-range values exit `2` at startup) capping allowlisted text file reads (Parquet streams in bounded batches).
- **Zero secrets in LLM context:** `mocksmith-mcp` intentionally omits salted anonymization so secret salts never pass through tool arguments or model transcripts.

**Exposed MCP Tools:**
1. `inspect_dataset`: privacy-hygienic profiling & PII detection for allowlisted CSV/JSON/JSONL/Parquet files or inline text (`show_top_values` is permanently disabled).
2. `emit_policy`: generates a fail-closed starter `policy.toml` (zero raw dataset values) ready for human review and offline `mocksmith anonymize` execution.
3. `generate_fixtures`: deterministic, schema-validated (`validate: true` by default) fixture generation for JSON Schema, OpenAPI, SQL DDL, or sample files (including `distribution` / `distribution_from_path`, multi-table `out_dir`, and Parquet writes to `--allow-write-dir`).
4. `validate_dataset`: validates CSV, JSON, JSONL, or Parquet datasets against JSON Schema or OpenAPI with privacy-scrubbed violation reports.
