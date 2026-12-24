# Architecture & Design

`mocksmith` is designed as a **standalone, pure-Rust data engine** (`mocksmith-core`) wrapped by a fast CLI (`mocksmith-cli`), a stdio MCP server (`mocksmith-mcp`), and native Python (`PyO3`), Node.js (`NAPI-RS`), and WebAssembly (`wasm-bindgen`) bindings.

---

## 1. Design Principles

1. **Zero framework lock-in:** Core library functions operate on in-memory schemas, streams, and structured values—no daemon, database, or external runtime required.
2. **Purely structural Schema IR:** Every input format (JSON Schema, OpenAPI, SQL DDL, inferred sample files) compiles into a purely structural Intermediate Representation (IR). Empirical statistics (like `null_ratio` or value quantiles) live in a separate `InferenceStats` / `GenerationHints` layer so schema identity stays clean.
3. **Explicit RNG security separation:** Fast seeded fixture generation (`SeedSource::Seeded(u64)`) and keyed pseudonymization (`SeedSource::Keyed([u8; 32])`) are separate types and RNG regimes—never conflated.
4. **Fail-loudly on unsupported features:** Unsupported JSON Schema keywords or ambiguous CLI inputs return typed errors with JSON Pointers rather than silently producing wrong output.
5. **Privacy hygiene throughout:** Inspection reports and error messages never echo raw sensitive field values.

---

## 2. High-Level Pipeline

```text
┌───────────────────────────┐
│        Schema Inputs      │
│  • JSON Schema (Draft 7+) │
│  • OpenAPI 3.0 / 3.1      │
│  • SQL DDL (4 dialects)   │
│  • Sample Data Inference  │
└─────────────┬─────────────┘
              │ Parse / Infer
              ▼
┌───────────────────────────┐     ┌────────────────────────────┐
│  Structural Schema IR     │     │ DatasetStats / GenHints    │
│  • Models & Field Types   │     │ (Optional, separate layer) │
│  • Constraints & Formats  │     │ • Empirical null_ratio     │
│  • Semantic & PII Tags    │     │ • Min/Max & Cardinality    │
│  • Foreign-Key Relations  │     │ • Distinct ratio           │
└─────────────┬─────────────┘     └─────────────┬──────────────┘
              └───────────────┬─────────────────┘
                              ▼
              ┌───────────────────────────────┐
              │       Execution Engines       │
              │  • Generator (single & FK)    │
              │  • Validator (IR -> Violations)│
              │  • Anonymizer (HMAC + Policy) │
              └───────────────┬───────────────┘
                              ▼
              ┌───────────────────────────────┐
              │         Output Writers        │
              │  JSON · JSONL · CSV · SQL     │
              │  Parquet (Arrow, feature-gated)│
              └───────────────────────────────┘
```

---

## 3. Unified Schema IR & Separate Inference Stats

The IR captures **structure and constraints only**; empirical dataset stats live in `InferenceStats`:

```rust
pub struct SchemaGraph {
    pub root_model: String,
    pub models: IndexMap<String, ModelSchema>,
    pub relations: Vec<Relation>,
}

pub struct ModelSchema {
    pub name: String,
    pub fields: IndexMap<String, FieldSchema>,
    pub required: Vec<String>,
    pub primary_key: Vec<String>,
    pub additional_properties: bool,
}

pub struct FieldSchema {
    pub ty: FieldType,
    pub nullable: bool,
    pub semantic: Option<SemanticKind>,
    pub pii_class: PiiClass,
    pub constraints: Constraints, // min/max, length, cached Regex, unique, multiple_of, format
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
    Object(ModelSchema),
    OneOf(Vec<FieldSchema>), // Exactly one branch must match
    AnyOf(Vec<FieldSchema>), // At least one branch must match
}
```

Empirical metadata from `inspect` / sample inference lives outside the IR:

```rust
pub struct ColumnStats {
    pub name: String,
    pub inferred_type: String,
    pub nullable: bool,
    pub null_count: u64,
    pub null_ratio: f64,
    pub distinct_count: u64,
    pub distinct_ratio: f64,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub min_len: Option<usize>,
    pub max_len: Option<usize>,
    pub quantiles: Option<NumericQuantiles>, // non-PII numeric columns with >= 10 rows only
    pub detected_pii: Option<SemanticKind>,
    pub pii_class: PiiClass,
    pub confidence: f64,
    pub recommended_action: RecommendedAction,
    pub top_values: Option<Vec<ValueCount>>, // opt-in --show-top-values, non-PII only
}
```

### Regex Compilation & Caching
Patterns declared in JSON Schema `pattern` are compiled **once** during schema parsing and cached inside `Constraints` (wrapped in an `Arc<Regex>`), preventing per-row regex compilation overhead and catching invalid regexes upfront at parse time (exit code `3`).

---

## 4. Seed & Pseudonymization Security Regimes

`mocksmith` separates non-cryptographic fixture seeding from cryptographic pseudonymization at the type level:

```rust
pub enum SeedSource {
    /// Fast deterministic seeding for synthetic fixtures (ChaCha8Rng::seed_from_u64).
    /// Explicitly NOT cryptographic — intended for repeatable tests and mock data.
    Seeded(u64),
    /// 256-bit keyed seed derived via HMAC-SHA256 for dataset pseudonymization
    /// (drives full-round ChaCha20Rng::from_seed).
    Keyed([u8; 32]),
}
```

### Cross-File Pseudonymization

#### 4.1 Canonical Normalization (Required for Cross-File Joins)
Cross-file joins break if CSV represents an integer as `"42"`, JSON as `42`, or emails differ in whitespace/case. Before computing HMAC, every input value in a namespace is normalized according to its declared canonical type:
* `string` / `identifier`: trim leading/trailing ASCII whitespace; optional `case_fold = true` (default `true` for emails/UUIDs, `false` for opaque case-sensitive IDs).
* `integer`: parse to canonical base-10 signed integer string (`"42"`, strictly rejecting fractional numbers such as `42.5` or `42.0` across all formats).
* `uuid`: lowercase hyphenated RFC 4122 representation (`550e8400-e29b-41d4-a716-446655440000`).

The keyed seed is then derived as:
```text
seed = HMAC-SHA256(secret_salt, namespace_utf8 || 0x00 || canonical_type_tag || 0x00 || canonical_bytes)
```

#### 4.2 Uniqueness & Collision Tradeoffs (Honest Memory Model)
Sampling from a finite dictionary (e.g., 500 first names × 500 last names) via HMAC is **not injective**: two distinct real emails or IDs can collide and silently corrupt primary-key uniqueness or joins.
* **High-entropy formats (`uuid`, 64/128-bit tokens, suffixed emails like `maya.lin.7f3a@example.org`):** Birthday-bound collision probability is negligible in $O(1)$ memory.
* **Finite/low-cardinality domains or strict primary keys:** `unique = true` / primary-key columns require either:
  * **Verify-and-repair (`--verify-unique`, default for declared PK/unique columns):** Tracks seen output hashes in memory ($O(n)$ memory, sequential or partitioned) and increments a deterministic collision counter on collision.
  * **Bijective format-preserving encryption (`strategy = "fpe"`, NIST SP 800-38G FF1-AES256):** Strictly bijective permutation over fixed-width base-10 numeric IDs (`6..=36` digits for strings, `6..=18` digits for integers; domain $\ge 10^6$ per SP 800-38G Rev 1) with domain-separated per-namespace HMAC-SHA256 subkeys, $O(1)$ memory, zero collisions, and order-independent cross-file joins.

---

## 5. Privacy & Threat Model

`mocksmith` is a **local developer and data-engineering utility**, not a turnkey legal compliance certification. Users and agents must understand these security boundaries:

1. **Salt entropy, dictionary attacks & FF1 reversibility:** HMAC pseudonymization and FF1 FPE are only secure if the secret salt is high-entropy and kept strictly secret. Small input domains (SSNs, phone numbers, dates of birth, common names, 6-digit numeric IDs) are enumerable by anyone who obtains the salt. Furthermore, **FF1 is a keyed reversible block cipher (PRP)**—anyone holding the salt can invert it (though `mocksmith` intentionally exposes encryption only and no decryption CLI/API). Destroy the salt after anonymization if irreversibility is required.
   * `mocksmith anonymize` enforces a minimum salt length of **32 random bytes** (erroring or requiring `--allow-weak-salt` for shorter values) and supports `--salt-file` alongside `--salt-env` so secrets never enter shell history.
2. **`--auto` is best-effort, never a hard guarantee:** Automatic PII detection relies on column-name heuristics and value regex/checksum patterns. Free-text columns, custom IDs, rare international formats, and subtle quasi-identifiers can be missed.
   * Production sanitization **must** use a human-reviewed `policy.toml`.
   * Policy files default to **`on_unmatched_column = "error"` (fail-closed)** rather than silently passing unknown columns through.
3. **Quasi-identifiers & k-anonymity:** Even when direct identifiers (names, emails, IDs) are pseudonymized, combinations of `keep` or partially masked fields (e.g., 5-digit ZIP + birth year + last 4 phone digits) can re-identify individuals. `mocksmith` documents per-strategy tradeoffs (e.g., preferring decade-level date bucketing over year-level for sensitive age data) and does not claim formal k-anonymity or differential privacy.
4. **Stateless by design (no mapping vault):** `mocksmith` intentionally does **not** maintain a re-identification mapping vault. Maintaining a reversible vault introduces key-management and breach-amplification risks outside this tool's scope.
5. **Memory & error-message hygiene:**
   * `inspect` holds sampled values in memory only while computing aggregate statistics and drops them immediately afterward; reports never emit raw field values (including low-cardinality enum values) unless the user explicitly passes `--show-top-values` on non-PII columns.
   * Parse and validation errors report line/row/column/JSON Pointer and expected type—**never** raw offending cell values.

---

## 6. Generation Profiles

| Profile | Goal | Behavior |
| :--- | :--- | :--- |
| `realistic` (default) | Prototyping, demos, benchmarks | Curated plausible values respecting constraints & semantic hints with sequential `unique` enforcement. |
| `edge-cases` | Unit/integration & fuzz testing | Systematically iterates boundary values per field (`min`/`max`, `0`, `-1`, `""`, max-length strings, Unicode/emoji, CSV/JSON quotes & newlines, `null` when nullable, empty arrays, leap-day/DST timestamps). |
| `minimal` | Fast smoke tests | Smallest valid payload containing only `required` fields and minimal constraint-satisfying values. |

---

## 7. Workspace & Feature Layout

```text
mocksmith/
├── Cargo.toml                  # Workspace root (edition = "2024", resolver = "3")
├── crates/
│   ├── mocksmith-core/         # Features: default = ["parallel"], parallel, parquet
│   │   ├── error.rs            # Typed MocksmithError (scrubbed messages)
│   │   ├── ir.rs               # Structural SchemaGraph, ModelSchema, FieldSchema, Relation, Constraints
│   │   ├── stats.rs            # DatasetStats, NumericQuantiles, EmpiricalCdf, GenerationHints
│   │   ├── semantic.rs         # Column-name & value-pattern semantic/PII heuristics
│   │   ├── parsers/            # json_schema, openapi, sql_ddl, infer
│   │   ├── generator/          # SeedSource, data, realistic, edge_cases, relational
│   │   ├── anonymize/          # policy, crypto (Salt, CollisionGuard), ff1 (NIST FF1-AES256), transforms
│   │   ├── validate.rs         # Structural & constraint validator
│   │   └── io/                 # json, jsonl, csv, sql, parquet (#[cfg(feature = "parquet")]), reader
│   ├── mocksmith-cli/          # clap v4 CLI (default: parquet), stdin/stdout streaming, versioned JSON reports
│   └── mocksmith-mcp/          # Synchronous stdio JSON-RPC 2.0 MCP server with O_NOFOLLOW path allowlists
├── bindings/
│   ├── python/                 # PyO3 + maturin (abi3-py39) native package + .pyi stubs
│   ├── node/                   # NAPI-RS native addon + auto-generated index.d.ts
│   └── wasm/                   # wasm-bindgen pure-compute package (mocksmith-core --no-default-features)
└── skills/
    └── mocksmith/              # Official Agent Skill (SKILL.md, REFERENCE.md, EXAMPLES.md)
```
