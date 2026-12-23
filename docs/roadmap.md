# Roadmap

`mocksmith` is developed in focused phases so each milestone ships a standalone, well-tested tool without scope bloat.

---

## Phase 0 — Design, Docs & Architecture Review *(Done)*
- [x] Define problem scope, architecture, CLI spec, and AI-agent workflows
- [x] External spec review (`jas` / GLM 5.3) and incorporation of all 24 findings (structural IR split, `SeedSource` separation, privacy threat model, versioned reports, exit code split)

---

## Phase 1 — MVP: Schema-Driven Generator, Inspector & Validator (`v0.1.0`) *(Done)*
**Goal:** Lean, thoroughly tested Rust core crate + CLI binary supporting JSON Schema and CSV/JSON/JSONL sample inference.

- [x] Cargo workspace (`crates/mocksmith-core`, `crates/mocksmith-cli`, Rust edition 2024)
- [x] Purely structural Unified Schema IR (`SchemaGraph`, `ModelSchema`, `FieldSchema`, `OneOf` vs `AnyOf`, cached compiled `Regex`) + separate `InferenceStats`
- [x] `SeedSource` abstraction (`Seeded(u64)` + `Keyed([u8; 32])` reserved for Phase 2)
- [x] Parsers:
  - [x] JSON Schema Draft 7 / 2020-12 core subset + local `$ref` with cycle guard + hard-error (exit `3`) on unsupported keywords
  - [x] Sample inference from CSV, JSON array, and JSONL (dropping raw values immediately after stat aggregation)
- [x] Generation engine: curated built-in dictionaries, `jiff` date/DST support, sequential `unique` enforcement, `realistic` / `edge-cases` / `minimal` profiles
- [x] Built-in Schema IR validator (scrubbed violation messages, exit code `5`)
- [x] Streaming writers: JSON, JSONL, CSV (schema-ordered headers, compact JSON serialization for nested fields)
- [x] CLI commands: `generate`, `inspect` (with `--fail-on-pii` exit `4` and `--show-top-values` opt-in), `validate`, plus versioned `--report json` on `stderr`
- [x] Comprehensive unit + CLI integration test suite, `cargo fmt`, zero-warning `clippy`

---

## Phase 2 — Dataset Anonymizer & Policy Engine (`v0.2.0`) *(Done)*
**Goal:** Streaming, format-preserving, cross-file dataset anonymization with honest security boundaries.

- [x] Fail-closed TOML policy parser (`policy.toml`, default `on_unmatched_column = "error"`, `deny_unknown_fields`) + `inspect --emit-policy`
- [x] `--salt-file` and `--salt-env` with minimum 32-byte + distinct-byte entropy enforcement and zeroized `Salt`
- [x] Strict canonical value normalization (`uuid`, `integer`, `string` + `case_fold`) before domain-separated HMAC-SHA256
- [x] Keyed `ChaCha20Rng` pseudonymizer + salted hash-only `--verify-unique` collision guard for PK/unique columns
- [x] Free-text inline PII scrubbing (`scrub_text`), masking (short-value safe), and date/IP/postal/numeric generalization
- [x] Multi-file `--alias` resolution, `--dry-run`, `--auto`, atomic temp-file writes, streaming I/O, and deterministic Rayon parallelism

---

## Phase 3 — Relational Schemas, Parquet & Multi-Language Ecosystem (`v0.3.0+`)
**Goal:** Full coverage for relational databases, OpenAPI specs, analytics pipelines, and non-Rust runtimes.

- [ ] SQL DDL parser (`sqlparser-rs`) with topological foreign-key ordering + SQL `INSERT` writer
- [ ] OpenAPI 3.0 / 3.1 parser (`--component` selection + `$ref` resolution)
- [ ] Feature-gated `parquet` support (Apache Arrow batch streaming)
- [ ] Distribution-preserving synthesis (empirical quantiles & categorical weights from `InferenceStats`)
- [ ] Bijective FF1-style format-preserving encryption for fixed-width numeric IDs
- [ ] Language bindings & agent packaging:
  - [ ] Python wheel via `PyO3` + `maturin`
  - [ ] Node.js / WASM package via `NAPI-RS`
  - [ ] Official Agent Skill (`SKILL.md`) & optional MCP server

---

## Non-Goals (Intentional Boundaries)
* **Not a deep-learning synthetic data trainer** (GANs/CTGAN/diffusion models — use Python's SDV).
* **Not a live HTTP mock server** (HTTP servers can embed `mocksmith-core`).
* **Not a reversible mapping vault or compliance certification tool** (local-first, stateless CLI & library).
