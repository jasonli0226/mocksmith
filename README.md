# mocksmith

**Schema-driven synthetic data generator & referentially-consistent dataset anonymizer in Rust — built for applications, CLIs, and AI agents.**

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Version: v0.5.1](https://img.shields.io/badge/version-v0.5.1-brightgreen.svg)](CHANGELOG.md)
[![CI](https://github.com/jasonli0226/mocksmith/actions/workflows/ci.yml/badge.svg)](https://github.com/jasonli0226/mocksmith/actions/workflows/ci.yml)

`mocksmith` is a pure-Rust library, standalone CLI, stdio MCP server, and native Python/Node.js/WASM toolkit that solves two related problems with one unified schema engine:

1. **Generate realistic, schema-compliant mock data** from JSON Schema, OpenAPI 3.0/3.1 (JSON/YAML), SQL DDL (Generic/PostgreSQL/MySQL/SQLite), or inferred sample files (CSV/JSON/JSONL/Parquet) — deterministically, in milliseconds, with privacy-gated empirical distribution preservation (`--distribution`, `--distribution-from`) and an `--profile edge-cases` suite for boundary testing.
2. **Inspect and anonymize real datasets** (CSV, JSON, JSONL, and Apache Parquet) into safer, realistic synthetic mirrors **without breaking formats or cross-file joins**, using keyed HMAC-SHA256 pseudonymization and bijective NIST SP 800-38G FF1-AES256 format-preserving encryption (`strategy = "fpe"`).

---

## Installation

### Prebuilt Binaries (GitHub Releases / `cargo-binstall`)
Download the archive for your OS/arch from [GitHub Releases](https://github.com/jasonli0226/mocksmith/releases), or install via [`cargo-binstall`](https://github.com/cargo-bins/cargo-binstall):
```bash
cargo binstall mocksmith-cli mocksmith-mcp
```

### CLI & MCP Server (crates.io, Rust 1.85+)
```bash
cargo install mocksmith-cli mocksmith-mcp
mocksmith --help
```

### Python (`mocksmith-rs`, Python 3.9+)
```bash
pip install mocksmith-rs
```

### Node.js (`@jasonli0226/mocksmith`, Node.js 18+)
```bash
npm install @jasonli0226/mocksmith
```

### WebAssembly (`bindings/wasm`)
```bash
cargo check --manifest-path bindings/wasm/Cargo.toml --target wasm32-unknown-unknown
```

### AI Agent Skill
Copy or symlink [`skills/mocksmith/`](skills/mocksmith/SKILL.md) into your agent's skills directory (for example `~/.agents/skills/mocksmith/`).

---

## Why `mocksmith`?

### For Developers & Applications
* **One binary, native language bindings:** Drop the standalone CLI into CI/CD pipelines, embed `mocksmith-core` directly in Rust apps, or use the native Python (`PyO3` / `maturin`) and Node.js (`NAPI-RS`) packages in `bindings/`.
* **Format-preserving, consistent pseudonymization:** Instead of destroying data with `***`, `alice@acme.com` deterministically maps to the same realistic fake `maya.lin@example.org` across `users.csv` and `orders.jsonl`—keeping joins, schemas, and bug reproductions intact.
* **Fast & streaming:** Processes line-delimited and columnar datasets in bounded memory.

### For AI Coding & Data Agents
* **Token-efficient fixture generation:** Stop burning thousands of LLM tokens hand-writing repetitive mock JSON/SQL fixtures that violate constraints. One CLI call generates valid, seeded rows instantly.
* **Privacy-hygienic inspection:** `mocksmith inspect --json` summarizes inferred types, null rates, and detected PII columns **without printing raw field values** (and never echoes raw values in error messages).
* **Automated edge-case tests:** Generate boundary inputs (min/max bounds, nulls, empty collections, tricky Unicode, leap/DST timestamps) directly from your schema via `--profile edge-cases`.

---

## CLI Usage

### 1. Generate mock data from a schema
```bash
# Generate 500 deterministic JSONL rows from a JSON Schema
mocksmith generate \
  --schema schemas/user.schema.json \
  --rows 500 \
  --seed 42 \
  --format jsonl \
  --validate \
  --output fixtures/users.jsonl \
  --report json

# Generate validated records from an OpenAPI 3.0/3.1 YAML or JSON spec
mocksmith generate \
  --schema api/openapi.yaml \
  --component Customer \
  --rows 50 \
  --seed 42 \
  --validate

# Generate topologically ordered SQL INSERTs from a multi-table SQL DDL
mocksmith generate \
  --schema db/schema.sql \
  --sql-dialect postgres \
  --sql-batch-size 5 \
  --table-rows users=20 \
  --table-rows orders=100 \
  --format sql \
  --validate

# Generate boundary/edge-case fixtures for automated testing
mocksmith generate \
  --schema schemas/user.schema.json \
  --profile edge-cases \
  --seed 42 \
  --format json

# Generate zstd-compressed Parquet preserving empirical distributions from a sample dataset
mocksmith generate \
  --schema schemas/invoice.schema.json \
  --distribution-from samples/prod_invoices.parquet \
  --distribution empirical \
  --rows 1000 \
  --format parquet \
  --parquet-compression zstd \
  --validate \
  --output fixtures/invoices.parquet
```

### 2. Inspect a dataset (zero raw values printed by default)
```bash
mocksmith inspect prod_orders.csv --json
```
```json
{
  "report_version": "1",
  "files": [
    {
      "path": "prod_orders.csv",
      "format": "csv",
      "rows_scanned": 10000,
      "columns": [
        { "name": "user_id", "inferred_type": "uuid", "null_ratio": 0.0, "detected_pii": "identifier", "confidence": 0.95 },
        { "name": "email", "inferred_type": "string", "null_ratio": 0.01, "detected_pii": "email", "confidence": 0.99 },
        { "name": "amount_cents", "inferred_type": "integer", "min": 100, "max": 950000, "null_ratio": 0.0, "detected_pii": null }
      ]
    }
  ]
}
```

### 3. Validate records against a schema
```bash
mocksmith validate --schema schemas/user.schema.json fixtures/users.jsonl --json
```

### 4. Anonymize across multiple files
```bash
# Generate a fail-closed starter policy (zero raw values included)
mocksmith inspect prod_users.csv prod_orders.jsonl \
  --alias users=prod_users.csv \
  --alias orders=prod_orders.jsonl \
  --emit-policy policy.toml

# Anonymize multiple files with consistent cross-file joins
mocksmith anonymize \
  --policy policy.toml \
  --salt-file /run/secrets/mocksmith_salt \
  --out-dir ./safe_data \
  --alias users=prod_users.csv \
  --alias orders=prod_orders.jsonl \
  prod_users.csv prod_orders.jsonl
```

---

## Rust Library API (`mocksmith-core`)

```rust
use mocksmith_core::{GenerateOptions, Generator, Profile, SchemaGraph, SeedSource};

let schema = SchemaGraph::from_json_schema_str(include_str!("../schemas/user.json"))?;
let options = GenerateOptions::default()
    .seed_source(SeedSource::Seeded(42))
    .profile(Profile::Realistic);

let mut generator = Generator::new(schema, options)?;
for row in generator.take_records(100)? {
    println!("{}", serde_json::to_string(&row)?);
}
```

---

## Python & Node.js Native Bindings

### Python (`mocksmith-rs` — PyO3 + `maturin`, `abi3-py39`)
```python
import mocksmith_rs as mocksmith

rows = mocksmith.generate(schema_json, rows=20, seed=42, validate=True)
sql = mocksmith.generate_sql(ddl_sql, dialect="sqlite", table_rows={"users": 5, "orders": 20})["sql"]

anon = mocksmith.Anonymizer(policy_toml, salt=secret_32_byte_salt, verify_unique=True)
safe_users = anon.anonymize_records("users", users_rows)["records"]
safe_orders = anon.anonymize_records("orders", orders_rows)["records"]
```

### Node.js (`@jasonli0226/mocksmith` — `NAPI-RS` + auto-generated `index.d.ts`)
```js
import { generate, generateSql, Anonymizer } from '@jasonli0226/mocksmith'

const rows = generate(schemaJson, { rows: 20, seed: 42, validate: true })
const { sql } = generateSql(ddlSql, { dialect: 'postgres', tableRows: { users: 5, orders: 20 } })

const anon = new Anonymizer(policyToml, { salt: secret32ByteBuffer, verifyUnique: true })
const safeUsers = anon.anonymizeRecords('users', usersRows).records
const safeOrders = anon.anonymizeRecords('orders', ordersRows).records
```

---

## Documentation

* [Architecture & Design](docs/architecture.md) — Structural Schema IR, `SeedSource` separation, canonical HMAC pseudonymization, and Threat Model.
* [CLI Specification](docs/cli-spec.md) — Commands, flags, exit codes, versioned JSON reports, and `policy.toml` specification.
* [AI Agent Integration Guide](docs/ai-agent-integration.md) — Token-efficient workflows, honest privacy guardrails, and agent ergonomics.
* [Official Agent Skill](skills/mocksmith/SKILL.md) — Concise `agentskills.io`-formatted skill (`SKILL.md`, `REFERENCE.md`, `EXAMPLES.md`) for coding and data agents.
* [Changelog](CHANGELOG.md) — Release history and behavior-change notes.
* [Releasing & Publishing](docs/releasing.md) — Registry setup (crates.io, PyPI, npm, GitHub Releases) and release checklist.
* [Roadmap](docs/roadmap.md) — Delivery milestones and non-goals.
* [Contributing](CONTRIBUTING.md) & [Security Policy](SECURITY.md).

---

## Project Structure

```text
mocksmith/
├── Cargo.toml                 # Workspace root (edition = "2024")
├── crates/
│   ├── mocksmith-core/        # Pure Rust engine (features: parallel, parquet)
│   ├── mocksmith-cli/         # Standalone CLI binary (`mocksmith`)
│   └── mocksmith-mcp/         # Synchronous stdio JSON-RPC 2.0 MCP server (`mocksmith-mcp`)
├── bindings/
│   ├── python/                # PyO3 + maturin (`abi3-py39`) wheel + `.pyi` stubs
│   ├── node/                  # NAPI-RS native addon + auto-generated `index.d.ts`
│   └── wasm/                  # wasm-bindgen pure-compute package (`mocksmith-wasm`)
├── skills/
│   └── mocksmith/             # Official Agent Skill (`SKILL.md`, `REFERENCE.md`, `EXAMPLES.md`)
├── docs/                      # Architecture, CLI spec, agent guides, roadmap
├── LICENSE-MIT
└── LICENSE-APACHE
```

---

## License

Dual-licensed under either of:

* [MIT License](LICENSE-MIT)
* [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
