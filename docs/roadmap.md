# Roadmap

`mocksmith` is developed in focused phases so each milestone ships a standalone, genuinely useful tool without scope bloat.

---

## Phase 0 — Design & Documentation *(Current)*
- [x] Define problem scope, core architecture, and AI-agent workflows
- [x] Draft `README.md`, `docs/architecture.md`, `docs/cli-spec.md`, `docs/ai-agent-integration.md`
- [ ] Review and refine Schema IR & CLI flags

---

## Phase 1 — MVP: Schema-Driven Generator (`v0.1.0`)
**Goal:** Usable Rust core crate + CLI binary that generates deterministic, valid mock data from JSON Schema and inferred sample files.

- [ ] Initialize Cargo workspace (`crates/mocksmith-core`, `crates/mocksmith-cli`)
- [ ] Implement Unified Schema IR (`SchemaGraph`, `ModelSchema`, `FieldSchema`, `Constraints`)
- [ ] Parsers:
  - [ ] JSON Schema (Draft 7 / 2020-12 core subset: types, required, min/max, length, enum, format, nested objects/arrays, `$ref`)
  - [ ] Sample inference from CSV and JSON/JSONL
- [ ] Seeded generation engine (`ChaCha8Rng`) + core semantic generators (`uuid`, `email`, `full_name`, `phone`, `ipv4`, `url`, `date`, `datetime`, `company`, `address`)
- [ ] Profiles: `realistic`, `edge-cases`, `minimal`
- [ ] Writers: JSON, JSONL, CSV
- [ ] `mocksmith generate` + `mocksmith validate` + `--report json`
- [ ] Integration tests verifying schema compliance and seed determinism

---

## Phase 2 — Dataset Inspector & Anonymizer (`v0.2.0`)
**Goal:** Safe, streaming, cross-file dataset anonymization with zero PII leaked during inspection.

- [ ] PII detection engine (column-name heuristics + pattern/checksum detectors: email, phone, SSN, credit card Luhn, IPv4/IPv6, UUID, API tokens)
- [ ] `mocksmith inspect` with `--json`, `--emit-policy`, and `--fail-on-pii`
- [ ] TOML policy parser (`policy.toml`)
- [ ] Stateless HMAC-SHA256 format-preserving pseudonymizer (cross-file referential integrity)
- [ ] Free-text inline PII scrubbing (`scrub_text`) and masking/generalization strategies
- [ ] `mocksmith anonymize` with `--auto`, `--policy`, `--salt-env`, `--dry-run`, streaming I/O, and Rayon parallelism

---

## Phase 3 — Relational Schemas, Parquet & Multi-Language Ecosystem (`v0.3.0+`)
**Goal:** Full coverage for backend databases, OpenAPI workflows, data science pipelines, and non-Rust runtimes.

- [ ] SQL DDL parser (`sqlparser-rs`) with topological FK ordering + SQL `INSERT` writer
- [ ] OpenAPI 3.0 / 3.1 parser (`--component` selection + `$ref` resolution)
- [ ] Optional `parquet` feature flag (Apache Arrow batch streaming)
- [ ] Distribution-preserving synthesis (preserve empirical null rates, numeric quantiles, and categorical frequencies)
- [ ] Language bindings & agent packaging:
  - [ ] Python wheel via `PyO3` + `maturin`
  - [ ] Node.js / WASM package via `NAPI-RS`
  - [ ] Official Agent Skill (`SKILL.md`) & optional MCP wrapper

---

## Non-Goals (Intentional Boundaries)
To keep `mocksmith` fast, reliable, and lightweight:
* **Not a deep-learning synthetic data trainer** (e.g., GANs/CTGAN/diffusion models — use Python's SDV for that).
* **Not a live HTTP mock server** (focus on static/streaming data generation; HTTP servers can embed `mocksmith-core`).
* **Not a cloud SaaS or hosted vault** (local-first, stateless CLI & library).
