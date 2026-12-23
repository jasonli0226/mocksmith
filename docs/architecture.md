# Architecture & Design

`mocksmith` is designed as a **standalone, pure-Rust data engine** (`mocksmith-core`) wrapped by a fast CLI (`mocksmith-cli`), with clean seams for future `PyO3`, `NAPI-RS`, and `WASM` bindings.

---

## 1. Design Principles

1. **Zero framework lock-in:** Core library functions operate on in-memory schemas, streams, and structured values—no daemon, database, or external runtime required.
2. **One Unified Schema IR:** Every input format (JSON Schema, OpenAPI, SQL DDL, inferred CSV/JSONL/Parquet) compiles into the same Intermediate Representation (IR), so generation, validation, and anonymization share one engine.
3. **Deterministic by default:** Every generator and pseudonymizer accepts an explicit seed or secret salt so outputs are reproducible across CI runs, local debugging, and multi-agent workflows.
4. **Stateless referential integrity:** Cross-file foreign keys and entity IDs remain consistent without requiring an external lookup database or unbounded in-memory map.
5. **Streaming-first:** Tabular and line-delimited datasets (CSV, JSONL, Parquet) process row-by-row or batch-by-batch in bounded memory.

---

## 2. High-Level Pipeline

```text
┌───────────────────────────┐
│        Schema Inputs      │
│  • JSON Schema (Draft 7+) │
│  • OpenAPI 3.0 / 3.1      │
│  • SQL DDL (CREATE TABLE) │
│  • Sample Data Inference  │
└─────────────┬─────────────┘
              │ Parse / Infer
              ▼
┌───────────────────────────┐
│     Unified Schema IR     │
│  • Tables / Models        │
│  • Field Types & Bounds   │
│  • Semantic & PII Tags    │
│  • Foreign-Key Relations  │
│  • Optional Distributions │
└─────────────┬─────────────┘
              │
      ┌───────┴───────┐
      ▼               ▼
┌───────────┐   ┌─────────────────┐
│ Generator │   │  Anonymizer /   │
│  Engine   │   │  Pseudonymizer  │
│ (Seeded)  │   │  (HMAC-Seeded)  │
└─────┬─────┘   └────────┬────────┘
      └───────┬──────────┘
              ▼
┌───────────────────────────┐
│      Output Writers       │
│  JSON · JSONL · CSV       │
│  SQL INSERT · Parquet     │
└───────────────────────────┘
```

---

## 3. Unified Schema IR

The core abstraction separates **structural type**, **constraints**, **semantic meaning**, and **relational links**:

```rust
pub struct SchemaGraph {
    pub models: IndexMap<String, ModelSchema>,
    pub relations: Vec<Relation>,
}

pub struct ModelSchema {
    pub name: String,
    pub fields: IndexMap<String, FieldSchema>,
    pub primary_key: Vec<String>,
}

pub struct FieldSchema {
    pub ty: FieldType,
    pub nullable: bool,
    pub null_ratio: f64,               // Default 0.0 unless nullable or inferred
    pub semantic: Option<SemanticKind>, // Email, FullName, Phone, Uuid, IpV4, CreditCard, etc.
    pub pii_class: Option<PiiClass>,    // DirectIdentifier, QuasiIdentifier, Sensitive, None
    pub constraints: Constraints,       // min/max, length, regex, enum values, unique
}

pub enum FieldType {
    Null,
    Bool,
    Integer,
    Float,
    String,
    Date,
    DateTime,
    Uuid,
    Bytes,
    Enum(Vec<Value>),
    Array(Box<FieldSchema>),
    Object(IndexMap<String, FieldSchema>),
    OneOf(Vec<FieldSchema>),
}

pub struct Relation {
    pub from_model: String,
    pub from_field: String,
    pub to_model: String,
    pub to_field: String,
}
```

### Semantic Inference Layer
Schemas often declare `"type": "string"` without explicit format annotations. `mocksmith` uses a lightweight heuristic layer (configurable/overridable) combining:
* **Field name matching:** `email`, `user_email`, `phone`, `created_at`, `postal_code`, `ipv4`, `ssn`, etc.
* **Explicit format annotations:** JSON Schema `format: "email" | "uuid" | "date-time" | "uri" | "ipv4"`.
* **Value sampling (in `inspect` / `anonymize`):** Regex + checksum detectors (Luhn for payment cards, UUIDv4/v7, ISO-8601 dates, E.164 phones, IPv4/IPv6).

---

## 4. Stateless Cross-File Pseudonymization

A core challenge in anonymizing real datasets is preserving **referential integrity** across multiple tables/files (e.g., `users.csv` and `orders.parquet`) without storing a giant mapping table on disk.

`mocksmith` solves this using **keyed deterministic generation**:

1. Normalize the input value (with an optional namespace so `user_id` and `order_id` can either share or isolate keyspaces).
2. Compute a 256-bit deterministic seed:
   ```text
   seed = HMAC-SHA256(secret_salt, namespace || 0x00 || original_bytes)
   ```
3. Initialize a fast deterministic PRNG (`ChaCha8Rng::from_seed(seed)`).
4. Sample a replacement from the target **semantic generator** (e.g., `SemanticKind::Email`, `Uuid`, `FullName`, `Ipv4`) or format-preserving mask.

### Properties
* **Consistent across files & runs:** Given the same salt and namespace, `alice@acme.com` always produces the exact same fake email across `users.csv`, `orders.jsonl`, and `logs.csv`.
* **Constant memory:** $O(1)$ memory regardless of row count; trivially parallelizable with `rayon`.
* **Collision-resistant for high-entropy identifiers:** For unique keys (UUIDs, 64-bit IDs, emails with suffixing), the output domain is large enough to avoid practical collisions; an optional `--verify-unique` mode tracks seen hashes when small finite pools are used.
* **Non-reversible by default:** Without storing a vault, anonymized outputs cannot be reversed. (An optional encrypted local mapping vault may be added in a later release for workflows that explicitly require re-identification.)

---

## 5. Generation Profiles

`mocksmith` supports multiple sampling profiles on the same Schema IR:

| Profile | Goal | Behavior |
| :--- | :--- | :--- |
| `realistic` (default) | Prototyping, demos, benchmarks | Plausible names, domains, dates, weighted nulls, realistic lengths & distributions. |
| `edge-cases` | Unit/integration & fuzz testing | Systematically emits boundary values: `min`/`max` numbers, empty & max-length strings, nulls, empty arrays, leap/DST timestamps, multi-byte Unicode/emoji, special SQL/JSON characters. |
| `minimal` | Fast smoke tests | Smallest valid payload satisfying all required fields and constraints. |

---

## 6. Workspace & Feature Layout

```text
mocksmith/
├── crates/
│   ├── mocksmith-core/
│   │   ├── ir/           # SchemaGraph, ModelSchema, FieldSchema, Constraints
│   │   ├── parsers/      # json_schema, openapi, sql_ddl, infer
│   │   ├── gen/          # Seeded RNG, semantic generators, edge-case engine
│   │   ├── anon/         # PII detector, policy engine, HMAC pseudonymizer
│   │   └── io/           # json, jsonl, csv, sql, parquet (feature-gated)
│   └── mocksmith-cli/
│       └── ...           # clap CLI, stdin/stdout streaming, JSON report writer
└── bindings/             # Future: mocksmith-py (PyO3), mocksmith-js (NAPI-RS/WASM)
```

Heavy dependencies (like `arrow` / `parquet` or `sqlparser`) will be gated behind Cargo features in `mocksmith-core` so library consumers only pay compile time and binary size for what they use.
