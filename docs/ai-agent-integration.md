# AI Agent Integration Guide

`mocksmith` is built to be a first-class tool for AI coding agents, data engineering agents, and automated test pipelines.

---

## Why Agents Struggle Without a Tool Like This

1. **Token waste & schema drift:** Asking an LLM to generate 100 mock JSON records or SQL seed rows burns thousands of output tokens, slows down turns, and regularly produces duplicate IDs, broken foreign keys, or invalid formats.
2. **Privacy wall on real data:** Users want agents to debug a real CSV/JSON/Parquet failure or write a Polars/SQL query, but cannot paste raw customer PII into the prompt context.
3. **Blind spots on edge cases:** Agents tend to write happy-path fixtures (`"Alice"`, `42`) and miss boundary conditions like `i64::MAX`, empty strings, nullables, or invalid-looking valid UTF-8.

---

## Core Agent Workflows

### Workflow 1: Safe Production Data Debugging (Zero PII in Context)
Before an agent ever reads a production export, run `inspect` + `anonymize` locally (either by the user, a pre-tool hook, or an automated wrapper):

```bash
# 1. Agent inspects structure & stats only (zero raw values exposed)
mocksmith inspect prod/users.csv prod/orders.jsonl --json

# 2. Create a local, join-preserving anonymized mirror
export MOCKSMITH_SALT="local-session-secret"
mocksmith anonymize --auto --salt-env MOCKSMITH_SALT \
  --out-dir ./tmp_safe \
  prod/users.csv prod/orders.jsonl \
  --report json
```

Now the agent reads `./tmp_safe/users.csv` and `./tmp_safe/orders.jsonl`:
* All joins (`orders.user_id == users.id`) still match.
* Null rates, numeric ranges, and malformed edge rows remain intact.
* Zero real customer emails, names, phones, or IDs ever enter the LLM context.

---

### Workflow 2: Fast Fixture & Test Generation
When an agent implements an API endpoint or data transformation:

```bash
# Happy-path deterministic dataset
mocksmith generate \
  --schema api/openapi.yaml \
  --component CreateInvoiceRequest \
  --rows 50 \
  --seed 2026 \
  --validate \
  --output tests/fixtures/invoices.json \
  --report json

# Boundary / fuzz fixtures derived from the exact same schema
mocksmith generate \
  --schema api/openapi.yaml \
  --component CreateInvoiceRequest \
  --profile edge-cases \
  --seed 2026 \
  --output tests/fixtures/invoices_edge_cases.json
```

The agent inspects only the compact `--report json` output (~100 tokens) and points tests directly at the generated files.

---

### Workflow 3: Pre-Commit / CI PII Guardrail
Agents (and humans) occasionally commit sample data containing real secrets or customer PII into `tests/fixtures/`. Add a fast check in CI or a pre-commit hook:

```bash
mocksmith inspect tests/fixtures/*.json tests/fixtures/*.csv --fail-on-pii --json
```

Exits with code `4` and pinpoints the exact file and column if PII is detected.

---

## Agent-Ergonomic Design Rules

Every `mocksmith` subcommand follows these rules so agents can use it reliably without brittle parsing:

1. **Never print raw PII during `inspect`:** `inspect` reports types, counts, null ratios, and PII classifications—never raw example values of sensitive columns.
2. **Structured `--json` / `--report json` everywhere:** Compact, versioned JSON schemas so agents don't need regex to parse terminal tables.
3. **Explicit `--dry-run`:** Lets an agent preview what columns will be touched before writing output files.
4. **Deterministic seeds:** If a test fails on fixture row #17, re-running with the same `--seed` reproduces the exact same data every time.
5. **No interactive prompts:** All flags are explicit; missing required inputs fail immediately with actionable error messages and exit code `2`.

---

## Future Integration Targets
* **Agent Skill (`SKILL.md`):** Ship a concise skill file teaching coding agents when and how to invoke `mocksmith`.
* **Optional MCP Server (`mocksmith-mcp`):** Expose `inspect_dataset`, `generate_fixtures`, and `anonymize_dataset` as native MCP tools with strict path allowlists.
