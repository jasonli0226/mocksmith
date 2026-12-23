# mocksmith

**Schema-driven synthetic data generator & referentially-consistent dataset anonymizer in Rust — built for applications, CLIs, and AI agents.**

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Status: Design & Docs](https://img.shields.io/badge/status-design%20%26%20docs-orange.svg)](docs/roadmap.md)

`mocksmith` is a zero-dependency Rust library and standalone CLI that solves two related problems with one unified schema engine:

1. **Generate realistic, schema-compliant mock data** from JSON Schema, OpenAPI 3.x, SQL DDL, or inferred sample files — deterministically, in milliseconds, with foreign-key consistency and an `--edge-cases` mode for testing.
2. **Anonymize and pseudonymize real datasets** (CSV, JSON/JSONL, SQL dumps, Parquet) into safe, realistic mirrors **without breaking formats or cross-file joins**, using stateless HMAC-seeded generation.

---

## Why `mocksmith`?

### For Developers & Applications
* **One binary, zero runtime dependencies:** Drop into CI/CD pipelines, local dev seeders, test suites, or embed `mocksmith-core` directly into Rust apps (and later Python/TypeScript via `PyO3` / `NAPI-RS` / `WASM`).
* **Format-preserving, consistent pseudonymization:** Instead of destroying data with `***`, `alice@acme.com` deterministically becomes the same realistic fake `maya.lin@example.org` across `users.csv` and `orders.jsonl`—keeping joins, schemas, and bug reproductions intact.
* **Fast & streaming:** Designed to process large datasets with constant memory overhead and multi-core parallelism.

### For AI Coding & Data Agents
* **Zero-token fixture generation:** Stop burning thousands of LLM tokens hand-writing repetitive mock JSON/SQL fixtures (that often violate constraints or foreign keys). One CLI call generates 1,000 valid, seeded rows instantly.
* **PII-safe debugging & analysis:** Inspect a dataset's inferred schema, null rates, and detected PII columns via compact JSON (`mocksmith inspect --json`), then anonymize production data locally *before* an agent ever reads it.
* **Automated edge-case tests:** Generate boundary inputs (min/max bounds, nulls, empty collections, tricky Unicode, DST timestamps) directly from your schema via `--profile edge-cases`.

---

## Planned CLI Usage

### 1. Generate mock data from a schema
```bash
# Generate 500 deterministic JSONL rows from a JSON Schema
mocksmith generate \
  --schema schemas/user.schema.json \
  --rows 500 \
  --seed 42 \
  --format jsonl \
  --output fixtures/users.jsonl

# Generate edge-case fixtures for automated testing
mocksmith generate \
  --schema openapi.yaml \
  --component Order \
  --profile edge-cases \
  --format json

# Generate referentially consistent SQL INSERTs from DDL
mocksmith generate \
  --schema db/schema.sql \
  --rows 200 \
  --format sql \
  --output seed.sql
```

### 2. Inspect a dataset (agent-friendly summary, no raw PII leaked)
```bash
mocksmith inspect prod_orders.csv --json
```
```json
{
  "file": "prod_orders.csv",
  "format": "csv",
  "rows_sampled": 10000,
  "columns": [
    { "name": "user_id", "type": "uuid", "null_ratio": 0.0, "pii": "identifier" },
    { "name": "email", "type": "string", "null_ratio": 0.01, "pii": "email", "confidence": 0.99 },
    { "name": "amount_cents", "type": "integer", "min": 100, "max": 950000, "null_ratio": 0.0 }
  ]
}
```

### 3. Anonymize across multiple files while preserving joins
```bash
mocksmith anonymize \
  --policy policy.toml \
  --salt-env MOCKSMITH_SALT \
  --out-dir ./safe_data \
  prod_users.csv prod_orders.jsonl
```

---

## Planned Rust Library API

```rust
use mocksmith_core::{Generator, GenerateOptions, Profile, Schema};

let schema = Schema::from_json_schema_str(include_str!("../schemas/user.json"))?;
let generator = Generator::new(schema, GenerateOptions::default().seed(42).profile(Profile::Realistic));

for row in generator.iter().take(100) {
    let record = row?;
    println!("{}", serde_json::to_string(&record)?);
}
```

---

## Documentation

* [Architecture & Design](docs/architecture.md) — Unified Schema IR, stateless HMAC pseudonymization, and workspace structure.
* [CLI Specification](docs/cli-spec.md) — Commands, flags, policy `.toml` format, and machine-readable JSON reports.
* [AI Agent Integration Guide](docs/ai-agent-integration.md) — Token-efficient workflows, PII-safe debugging, and skill/tool patterns.
* [Roadmap](docs/roadmap.md) — Phased delivery milestones from MVP to multi-language bindings.

---

## Project Structure (Planned)

```text
mocksmith/
├── Cargo.toml                 # Workspace root (coming in Phase 1)
├── crates/
│   ├── mocksmith-core/        # Pure Rust engine (no CLI/IO assumptions)
│   └── mocksmith-cli/         # Standalone CLI binary
├── docs/                      # Design docs, CLI spec, agent guides
├── LICENSE-MIT
└── LICENSE-APACHE
```

---

## License

Dual-licensed under either of:

* [MIT License](LICENSE-MIT)
* [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
