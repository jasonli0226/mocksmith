# Phase 2 Technical Spec & Implementation Plan (`mocksmith` v0.2.0)

> **Milestone:** Phase 2 — Dataset Anonymizer & Policy Engine (`v0.2.0`)  
> **Revision:** Updated with all 18 findings (H1–H3, M1–M7, L1–L8) from `jas` (`openrouter/z-ai/glm-5.3`) spec review.

---

## 1. Phase 2 Goal

Extend `mocksmith-core` and `mocksmith-cli` with a production-grade, local-first anonymization engine while preserving Phase 1's privacy hygiene, determinism, and zero-daemon design:

1. **Fail-closed TOML Policy Engine (`policy.toml`)** with strict schema validation (`deny_unknown_fields`), explicit unmatched-column defaults (`on_unmatched_column = "error"`), shared cross-file `[namespaces.*]` rules, and `mocksmith inspect --emit-policy <PATH>`.
2. **Cryptographic Pseudonymization (`SeedSource::Keyed([u8; 32])`)**: canonical value normalization (`string`, `integer`, `uuid` + `case_fold`), length-prefixed HMAC-SHA256 key derivation with zeroized per-value keys, `ChaCha20Rng` format-preserving synthesis, and zeroized `Salt` handling with ≥32-byte entropy enforcement.
3. **Salted, Hash-Only Collision Guard (`--verify-unique` & `unique = true`)**: $O(n)$ per-namespace salted HMAC digest tables shared across all files in a single invocation, preserving cross-file foreign-key joins without retaining plaintext values or unsalted enumerable hashes.
4. **Complete Transform Suite**: `pseudonymize`, `scrub_text`, `mask`, `generalize`, `redact`, `drop`, `keep`.
5. **Streaming Multi-File CLI (`mocksmith anonymize`)**: $O(\text{batch\_size})$ streaming I/O for CSV, JSONL, and JSON arrays (excluding the $O(n)$ collision guard when enabled and single-pass `stdin` buffering in `--auto` mode); atomic temp-file writes; `--alias` disambiguation; `--dry-run`; `--auto` (best-effort with explicit warning); in-place overwrite protection; and deterministic Rayon chunk parallelism.

---

## 2. Workspace & Module Layout

### New Dependencies (`Cargo.toml`)
* `toml = "0.8"` — strict `policy.toml` parsing and serialization (`inspect --emit-policy`).
* `hmac = "0.12"` + `sha2 = "0.10"` — domain-separated HMAC-SHA256 key derivation and salted collision-guard digests.
* `zeroize = { version = "1", features = ["derive"] }` — zeroize `Salt` secret bytes and per-value derived keys on drop.
* `rayon = "1"` — chunk-level parallel stateless record transformation with deterministic output ordering.
* `tempfile = "3"` (promote to runtime dependency for `mocksmith-cli`) — atomic sibling temp-file writes before rename.

### Module Additions
```text
crates/mocksmith-core/src/
├── error.rs                  # Add Policy(String) and Anonymize { record_index, column, message }
├── semantic.rs               # Align recommended_action: City -> Pseudonymize (v0.2.0 change, noted in CHANGELOG)
├── io/
│   ├── mod.rs                # Add RecordReader trait & create_dynamic_writer
│   ├── reader.rs             # Streaming CsvRecordReader, JsonlRecordReader, strict JsonArrayRecordReader
│   └── csv.rs                # Add CsvDynamicWriter (explicit header list for anonymize)
└── anonymize/
    ├── mod.rs                # Salt, AnonymizeOptions, Anonymizer, AnonymizePlan, batch streaming + Rayon
    ├── policy.rs             # Policy TOML types, strict validation, column resolution, emit_policy_toml
    ├── crypto.rs             # Canonical normalization, HMAC-SHA256 derivation, salted CollisionGuard
    └── transforms.rs         # pseudonymize, scrub_text, mask, generalize, redact

crates/mocksmith-cli/src/
├── main.rs                   # Register `anonymize` subcommand & map Policy error -> exit 2
└── commands/
    ├── inspect.rs            # Add `--emit-policy <PATH>` and `--alias <NAME=PATH>`
    └── anonymize.rs          # `mocksmith anonymize` subcommand
```

> **Behavior change note (`v0.1.0` → `v0.2.0`):** `semantic::recommended_action` changes `SemanticKind::City` from `Generalize` to `Pseudonymize` (keeping `PostalCode` → `Generalize` via `prefix3`) so `inspect --emit-policy` emits directly executable Phase 2 strategies without invalid generalize rules. Documented in `CHANGELOG.md`.

---

## 3. Secret Salt & Entropy Policy

### 3.1 `Salt` Type & Memory Hygiene
* `Salt` wraps secret bytes inside `zeroize::Zeroizing<Vec<u8>>` so key material is wiped on drop.
* `Debug` prints `Salt([REDACTED])`; `Salt` does **not** implement `Display` or `Serialize`.
* **No literal `--salt <VALUE>` CLI flag** is exposed so secrets never enter shell history or process arguments.

### 3.2 Salt Sources (Mutually Exclusive)
* `--salt-env <ENV_VAR>`: reads the named environment variable as UTF-8 (`std::env::var_os` + strict UTF-8 check; rejects unset, empty, or non-UTF-8 env vars with exit `2` and recommends `--salt-file` for raw binary keys).
* `--salt-file <PATH>`: reads exact raw bytes of the file (supporting both binary keys from `/dev/urandom` and UTF-8 keyfiles without mangling binary bytes ending in `0x0a`). Unreadable/missing file → exit `1` (I/O error); empty file → exit `2`.

### 3.3 Entropy Enforcement
* Unless `--allow-weak-salt` is passed, `Salt::from_bytes` enforces:
  1. `bytes.len() >= 32` (at least 256 bits).
  2. At least **8 distinct byte values** (rejects repeated-byte inputs like `"a".repeat(32)` or `[0u8; 32]`; false-positive rate on 32 random bytes is $< 10^{-25}$).
* Failure returns `MocksmithError::Policy(...)` (exit `2`) without echoing any salt bytes.
* With `--allow-weak-salt`, any non-empty salt is accepted and a warning is recorded in `CommandReport.warnings`.

### 3.4 When a Salt Is Required
* Required whenever any resolved column uses `strategy = "pseudonymize"` and `--dry-run` is **not** set (missing salt → exit `2`).
* Optional when all resolved strategies are keyless (`keep`, `drop`, `redact`, `mask`, `generalize`, `scrub_text`).
* Under `--dry-run`, if a salt flag is supplied it is validated normally; if omitted and `pseudonymize` is used, dry-run succeeds and emits a warning noting that `--salt-env` or `--salt-file` is required for execution.

---

## 4. Policy File Specification (`policy.toml`)

Every policy struct uses `#[serde(deny_unknown_fields)]` so typos or unsupported keys fail loudly with exit `2`.

```toml
version = 1

[defaults]
on_unmatched_column = "error"   # error (default) | redact | drop | keep
preserve_nulls = true           # global-only; default: true
on_parse_error = "error"        # error (default) | redact

[namespaces.user_identity]
columns = ["users.id", "orders.user_id"]
canonical_type = "uuid"         # string (default) | integer | uuid
case_fold = true                # default: true for email/uuid, false otherwise
strategy = "pseudonymize"       # namespaces only support "pseudonymize"
semantic = "uuid"
unique = true                   # optional; enforces salted collision guard

[columns."users.email"]
strategy = "pseudonymize"
semantic = "email"
namespace = "emails"            # optional shared namespace key
case_fold = true

[columns."orders.notes"]
strategy = "scrub_text"
detectors = ["email", "phone", "ssn", "credit_card", "ipv4", "ipv6", "secret_token"]

[columns."users.ssn"]
strategy = "mask"
keep_last = 4
mask_char = "*"
preserve_format = true

[columns."users.birth_date"]
strategy = "generalize"
precision = "decade"            # decade | year | month | ipv4_24 | ipv4_16 | ipv6_48 | prefix3

[columns."users.salary"]
strategy = "generalize"
bucket_size = 10000

[columns."*.created_at"]
strategy = "keep"
```

### 4.1 Validation Rules (Exit Code `2`)
1. `version` must equal `1`.
2. Every `[namespaces.<ns>]` must have non-empty `<ns>`, non-empty `columns`, and `strategy == "pseudonymize"`.
3. A column selector may not appear in more than one `[namespaces.*]` block, nor in both `[namespaces.*]` and `[columns.*]` (ambiguous dual declaration → exit `2`).
4. If multiple `[columns.*]` entries share an explicit `namespace = "<ns>"` (or reference an existing `[namespaces.<ns>]`), their effective `canonical_type` and `case_fold` must agree; mismatched normalization within one namespace fails with exit `2` so cross-file joins cannot silently diverge.
5. `preserve_nulls` is **global-only** (allowed only in `[defaults]`; rejected on column/namespace rules via `deny_unknown_fields`). `on_parse_error` may be set globally in `[defaults]` and optionally overridden on `pseudonymize` or `generalize` rules only.
6. Strategy-specific parameter validation:
   * `keep` / `drop`: forbid all extra strategy parameters (`semantic`, `namespace`, `precision`, `bucket_size`, `detectors`, `keep_first`, `keep_last`, `mask_char`, `preserve_format`, `replacement`, `canonical_type`, `case_fold`, `unique`, `on_parse_error`).
   * `redact`: allows only optional `replacement` (default `"[REDACTED]"`).
   * `mask`: allows `keep_first`, `keep_last`, `mask_char` (single char, default `'*'`), `preserve_format`.
   * `generalize`: requires **exactly one** of `precision` or `bucket_size` (where `bucket_size > 0.0 && bucket_size.is_finite()`), plus optional `on_parse_error`.
   * `scrub_text`: allows `detectors` (non-empty when specified; defaults to all 7 detectors) and optional `replacement` (when omitted, uses per-detector semantic tags; when set, replaces all matched detectors with that single literal string, omitting type tags).
   * `pseudonymize`: allows `namespace`, `canonical_type`, `case_fold`, `semantic`, `unique`, `on_parse_error`.

### 4.2 Unambiguous Alias/Field Parsing, Precedence & Nested JSON
* **No dots in aliases:** Dataset aliases (whether derived from filename stem or passed via `--alias`) must be non-empty and must **not** contain `.` (nor `*`). If an input filename stem contains `.` (e.g., `prod.users.csv`), `mocksmith` rejects it with exit `2` instructing the user to bind a clean alias via `--alias users=prod.users.csv`.
* **Selector grammar:**
  * Contains `.`: split on the **first** `.` → `(prefix, field_path)` where `prefix` is either `"*"` (wildcard across all datasets) or a specific dataset `<alias>`, and `field_path` is a top-level field name or dot-separated nested JSON object path (e.g., `users.profile.email` → alias `users`, path `profile.email`).
  * No `.`: treated identically to `"*.<field>"` (matches top-level `<field>` in any dataset).
* **Resolution order for dataset `<alias>` and path `<path>`:**
  1. Exact qualified match `"<alias>.<path>"` (from `[namespaces.*]` or `[columns.*]`).
  2. Wildcard match `"*.<path>"` (or unqualified `"<path>"` for top-level fields).
  3. Fallback to `[defaults].on_unmatched_column` (`"error"` → exit `2` naming `<alias>.<path>`, never raw values).
* **Nested JSON objects & arrays:**
  * If a literal top-level key contains `.` (e.g., CSV header `user.email`), exact top-level key match under `<alias>` is checked first.
  * When a JSON field value is a nested `Value::Object`: if a rule directly targets the parent path (`<alias>.profile`), that rule applies to the object (`keep`, `drop`, `redact`). Otherwise, if any policy rule has prefix `<alias>.profile.` or `*.profile.`, the anonymizer recurses into that object and applies fail-closed resolution to every child field inside it. If no rule targets the parent or any child path, `on_unmatched_column` applies to the parent field (failing closed under `"error"`).
  * **Arrays (Phase 2 boundary):** Direct rules on an array field (`keep`, `drop`, `redact`) are supported. Traversing nested dot-paths *into* arrays of objects (e.g. `users.contacts[].email`) is out of scope for Phase 2; if a dot-path rule attempts to traverse through a `Value::Array`, the anonymizer fails closed with `MocksmithError::Anonymize` (exit `1`).

---

## 5. Canonical Normalization, HMAC Derivation & Salted Collision Guard

### 5.1 Canonical Normalization (Strict Cross-Format Parity)
Before HMAC computation, non-null inputs are normalized strictly so JSON and CSV always agree:

| `canonical_type` | Accepted Inputs | Normalization | Type Tag |
| :--- | :--- | :--- | :--- |
| `string` | JSON string, number, bool; CSV cell | Trim leading/trailing ASCII whitespace; if `case_fold == true`, Unicode `to_lowercase()`. | `b"string"` |
| `integer` | JSON exact integer (`n.as_i64()` / `n.as_u64()`); CSV/JSON string matching optional `-`/`+` + ASCII base-10 digits after ASCII trim (parsed as `i128`). **Rejects** both JSON floats (including `42.0`) and CSV decimal strings (`"42.0"`) so cross-format joins never diverge. | Base-10 canonical signed integer string without `+` or leading zeros (`"-42"`, `"0"`, `"42"`). | `b"integer"` |
| `uuid` | JSON string or CSV cell valid under `uuid::Uuid::parse_str` | Lowercase hyphenated RFC 4122 (`550e8400-e29b-41d4-a716-446655440000`). | `b"uuid"` |

* Default `canonical_type`: `"uuid"` when `semantic == Some(SemanticKind::Uuid)`, otherwise `"string"`.
* Default `case_fold`: `true` when `canonical_type == Uuid` or `semantic == Some(SemanticKind::Email)`, otherwise `false`.
* On normalization parse failure: honor effective `on_parse_error` (`"error"` → `MocksmithError::Anonymize` exit `1` without raw value; `"redact"` → emit `"[REDACTED]"`).

### 5.2 Domain-Separated HMAC-SHA256 Key Derivation
For `(salt, namespace, canonical_type_tag, counter, canonical_bytes)`:
```text
msg = b"mocksmith-v1"
      || 0x00 || u32_be(namespace.len()) || namespace_utf8
      || 0x00 || u32_be(tag.len())       || canonical_type_tag
      || 0x00 || u64_be(counter)
      || 0x00 || canonical_bytes

key_32 = Zeroizing::new(HMAC-SHA256(salt.as_bytes(), msg))
rng    = ChaCha20Rng::from_seed(*key_32)   // via SeedSource::Keyed(*key_32); key_32 zeroized on drop
```
Length-prefixing (`u32_be`) eliminates separator-injection ambiguity regardless of namespace characters.

### 5.3 Format-Preserving Pseudonym Synthesis
Using `ChaCha20Rng::from_seed(*key_32)`:
* **`semantic = "uuid"`** (or `canonical_type = "uuid"` with no semantic): RFC 4122 v4-formatted UUID derived from `ChaCha20Rng`.
* **`semantic = "email"`**: high-entropy RFC 2606 suffixed address `{first}.{last}.{6_hex}@{safe_domain}` (e.g., `maya.lin.7f3a9c@example.org`), minimizing birthday collisions in $O(1)$ memory.
* **`canonical_type = "integer"` with `semantic = None` or `Identifier`**: deterministic positive 53-bit safe integer in `1..=((1i64 << 53) - 1)` ($\approx 9 \times 10^{15}$ space; birthday-bound $50\%$ collision threshold $\approx 10^8$ distinct values, strictly zero collisions under `--verify-unique`) emitted as JSON `Number` (CSV serializes the identical base-10 string for cross-format joins).
* **Other `SemanticKind` variants** (`full_name`, `first_name`, `last_name`, `username`, `phone`, `ip_v4`, `ip_v6`, `street_address`, `city`, `country`, `postal_code`, `company`, `ssn`, `credit_card`, `date`, `date_time`, `url`, `hostname`, `identifier`): reuse `mocksmith-core`'s curated static dictionaries and format generators driven by `ChaCha20Rng`.
* **`semantic = None` with `canonical_type = "string"`**: opaque high-entropy deterministic token `anon_{16_hex}`.

### 5.4 Salted, Hash-Only Collision Guard (`unique = true` / `--verify-unique`)
* A **collision** is strictly two *distinct* canonical inputs producing the same pseudonymized output (`in_tag_1 != in_tag_2` with `out_tag_1 == out_tag_2`). Repeated occurrences of the *same* input (e.g., foreign keys in `orders.csv`) map identically and are **not** collisions.
* **Salt-keyed digests (memory-disclosure hardening):** To prevent offline dictionary enumeration of small domains (SSNs, phones, DOBs) from a memory/core dump, `CollisionGuard` stores **salted HMAC-SHA256 digests only**—never plaintext and never unsalted SHA-256:
  ```text
  in_tag  = HMAC-SHA256(salt, b"mocksmith-v1-col-in"  || 0x00 || u32_be(ns.len()) || ns || 0x00 || u32_be(tag.len()) || tag || 0x00 || canonical_bytes)
  out_tag = HMAC-SHA256(salt, b"mocksmith-v1-col-out" || 0x00 || u32_be(ns.len()) || ns || 0x00 || output_canonical_bytes)
  ```
* **Memory model (honest bound):** Each distinct value in an active `unique` namespace stores `(in_tag -> counter: u64)` and `(out_tag -> in_tag)` ($\approx 104\text{ bytes} + \text{hash-map overhead}$ per distinct value per namespace — **$O(n)$ memory**). High-cardinality columns with `--verify-unique` can consume substantial RAM.
* **Resolution algorithm:**
  1. Compute `in_tag`. If cached in `namespace`, reuse its resolved `counter` and synthesize the identical output.
  2. Otherwise iterate `counter = 0..MAX_COLLISION_ATTEMPTS` (1024), synthesize candidate, compute `out_tag`, and claim the first unused `out_tag`. If exhausted, return `MocksmithError::Anonymize` (exit `1`).
* **Deterministic cross-file ordering:** A single `CollisionGuard` instance is shared across all files in one invocation. Files are processed **sequentially in exact `<INPUT...>` CLI argument order**, guaranteeing byte-for-byte determinism and 100% referential integrity within an invocation. (Cross-invocation caveat: across *separate* CLI runs, collision-repaired outputs match only if colliding inputs arrive in the same order.)

---

## 6. Non-Pseudonymization Transforms

### 6.1 `mask`
* Stringifies non-null input.
* Parameters: `keep_first` (default `0`), `keep_last` (default `0`), `mask_char` (default `'*'`), `preserve_format` (default `false`).
* **Short-value safety rule:** If the count of maskable characters (total chars when `preserve_format = false`, or alphanumeric chars when `preserve_format = true`) is `<= keep_first + keep_last`, **all** maskable characters are replaced with `mask_char` so short values are never leaked verbatim.

### 6.2 `generalize`
* **Dates & DateTimes (`precision = "decade" | "year" | "month"`):**
  * Parses `jiff::civil::Date` (`YYYY-MM-DD`) or RFC 3339 `jiff::Timestamp`.
  * `decade`: floors year to `(year / 10) * 10` → `YYYY-01-01` (date) or `YYYY-01-01T00:00:00Z` (datetime).
  * `year`: `YYYY-01-01` / `YYYY-01-01T00:00:00Z`.
  * `month`: `YYYY-MM-01` / `YYYY-MM-01T00:00:00Z`.
* **IP Addresses:**
  * `ipv4_24`: parses `Ipv4Addr`, zeroes last octet (`a.b.c.0`).
  * `ipv4_16`: parses `Ipv4Addr`, zeroes last two octets (`a.b.0.0`).
  * `ipv6_48`: parses `Ipv6Addr`, preserves top 48 bits (`[s0, s1, s2, 0, 0, 0, 0, 0]`).
* **Postal Code (`precision = "prefix3"`):** keeps first 3 characters and replaces remaining alphanumeric chars with `'0'`; if fewer than 4 alphanumeric chars exist, replaces all alphanumeric chars with `'0'`.
* **Numeric Bucketing (`bucket_size = N`):** parses JSON number or numeric CSV cell as `f64`, computes `(v / bucket_size).floor() * bucket_size`. Emits JSON integer when input and `bucket_size` are exact integers, otherwise float.
* **Malformed values:** Honor effective `on_parse_error` (`"error"` fail-closed by default, or `"redact"` → `"[REDACTED]"`).

### 6.3 `scrub_text`
* Scans string values for inline matches across enabled `detectors` (default: `email`, `phone`, `ssn`, `credit_card`, `ipv4`, `ipv6`, `secret_token`). Non-string JSON scalars pass through unchanged (use `pseudonymize`, `redact`, or `mask` for numeric PII columns).
* Candidate `ssn` and `credit_card` matches are validated with area/group/serial and Luhn checks to avoid false positives on order numbers/timestamps.
* Collects all valid spans, resolves overlaps deterministically (higher-priority detector / longer span wins), and rebuilds the string in a **single pass**. Default replacement emits per-detector tags (`[REDACTED_EMAIL]`, `[REDACTED_PHONE]`, `[REDACTED_SSN]`, `[REDACTED_CREDIT_CARD]`, `[REDACTED_IPV4]`, `[REDACTED_IPV6]`, `[REDACTED_SECRET]`); setting `replacement = "..."` overrides all tags globally with that literal string.

### 6.4 Null & Empty-Cell Handling
* When `[defaults].preserve_nulls = true` (default):
  * JSON / JSONL `Value::Null` remains `Value::Null` (except under `drop`, which omits the field).
  * CSV empty cell `""` remains `""` (except under `drop`, which omits the column).
* When `preserve_nulls = false`: `null` / `""` is passed through the configured strategy.

---

## 7. Streaming I/O, Atomic Writes & Deterministic Rayon Parallelism

* **Streaming Readers (`io/reader.rs`):**
  * `CsvRecordReader`: streams rows via `csv::Reader`, preserving header order.
  * `JsonlRecordReader`: streams non-empty lines via `BufRead`, reporting 0-based `record_index` on parse errors without raw text.
  * `JsonArrayRecordReader`: strictly streams top-level JSON array elements from `BufRead` — validates opening `[`, requires `,` between elements, rejects trailing commas, trailing garbage after `]`, and non-object elements with `MocksmithError::DataParse { record_index, message }` (exit `1`, zero raw input echoed).
* **Memory Profile:**
  * Streaming I/O uses $O(\text{batch\_size})$ memory (`BATCH_SIZE = 1024` records) per file.
  * Two intentional, documented $O(n)$ exceptions: (1) `CollisionGuard` when `unique = true` / `--verify-unique` is active, and (2) `--auto` reading from non-seekable `stdin` (`-`), which buffers `stdin` once for inference + anonymization.
* **Pinned Execution Order & Rayon Determinism:**
  * Input files are processed **sequentially in CLI `<INPUT...>` order**.
  * Within each file, records are read in ordered chunks of up to 1,024 rows.
  * Stateless cells transform in parallel across the chunk via `rayon::par_iter()` (respecting `--jobs <N>`).
  * Any column requiring `CollisionGuard` (`unique = true` or `--verify-unique`) resolves in deterministic input row order within the chunk, guaranteeing **byte-for-byte identical output regardless of `--jobs` thread count**.
* **Atomic File Writes (No Partial Output Hazard):**
  * When writing to `--output <PATH>` or `--out-dir <DIR>`, each output file is written to a sibling `tempfile::NamedTempFile` in the target directory and atomically persisted/renamed only after the entire input finishes without error.
  * Any mid-stream error (late unmatched JSONL key, parse failure, `--max-bytes` exceeded, collision exhaustion) drops the temp file, leaving no partial or un-anonymized file on disk. (When streaming to `stdout`, errors still abort immediately and report non-zero exit code on `stderr`.)

---

## 8. CLI Specification (`mocksmith anonymize` & `inspect --emit-policy`)

### 8.1 `mocksmith anonymize`
```bash
mocksmith anonymize <INPUT...> \
  [--policy <PATH> | --auto] \
  [--alias <NAME=PATH>...] \
  [--salt-env <ENV_VAR> | --salt-file <PATH>] \
  [--allow-weak-salt] \
  [--verify-unique] \
  [--output <PATH> | --out-dir <DIR>] \
  [--format auto|csv|json|jsonl] \
  [--max-bytes <N>] \
  [--sample-rows <N>] \
  [--jobs <N>] \
  [--dry-run] \
  [--report none|text|json] \
  [--report-file <PATH>]
```

#### Behavioral & Safety Rules
1. **Policy mode:** Exactly one of `--policy <PATH>` or `--auto` must be supplied (neither or both → exit `2`).
2. **Single `stdin` rule:** At most one `-` input across `<INPUT...>` (else exit `2`). Default alias for `-` is `"stdin"` (overridable via `--alias users=-`).
3. **Strict alias resolution:**
   * Every `--alias NAME=PATH` must bind a `PATH` that matches an entry in `<INPUT...>`, and `NAME` must be non-empty and contain neither `.` nor `*` (else exit `2`).
   * Inputs without an explicit `--alias` derive their alias from the filename stem (e.g., `prod/users.csv` → `users`). If a derived stem contains `.`, fail with exit `2` requiring `--alias`.
   * Duplicate resolved aliases fail with exit `2`.
4. **Output format & destination safety:**
   * `--format` selects the **output** format (`auto` preserves each input's detected format: CSV, JSON, or JSONL). Passing `.parquet` inputs fails with exit `2` noting Parquet support is planned for Phase 3.
   * `--output <PATH>` and `--out-dir <DIR>` are mutually exclusive.
   * Multiple inputs with `--output <PATH>` or `stdout` fail with exit `2` (require `--out-dir <DIR>`).
   * In `--out-dir <DIR>`: default output filename is `<input_basename>` (or `<alias>.<ext>` when input is `-`, when `--format` changes extension, or when `--alias` disambiguates colliding basenames). Duplicate resolved output paths fail with exit `2`.
   * **In-place overwrite protection:** If any resolved output path matches any input path, fail immediately with exit `2` before opening output files.
5. **`--auto` mode:** Runs sample inference (`--sample-rows`, default `10_000`) to synthesize an in-memory `Policy` using the same mapping as `inspect --emit-policy`, and always appends a warning to `CommandReport.warnings` noting both heuristic best-effort detection and that keys appearing only after `--sample-rows` in heterogeneous JSONL/JSON inputs will trigger fail-closed unmatched-column errors at execution time.
6. **`--dry-run` mode:** Parses policy, validates salt (if given), inspects headers/sampled keys of each input to verify fail-closed column coverage, prints the resolved transformation plan to `stdout` (zero raw values, noting that heterogeneous JSONL/JSON keys beyond inspected records are fully verified at execution time), and emits the report without creating output files.

### 8.2 `mocksmith inspect --emit-policy <PATH>`
* Adds `--emit-policy <PATH>` and optional `--alias <NAME=PATH>...` to `mocksmith inspect`.
* Emits a valid, commented `policy.toml` (`version = 1`, `on_unmatched_column = "error"`, `preserve_nulls = true`) classifying every column discovered across all inspected inputs, containing **zero** raw dataset values.
* Column classification mapping:
  * `SecretToken` → `redact`
  * `PostalCode` → `generalize` (`precision = "prefix3"`)
  * `Date` with birth-date/DOB column name (`birth_date`, `dob`, `birthday`) → `generalize` (`precision = "decade"`)
  * Other PII (`Email`, `FullName`, `FirstName`, `LastName`, `Username`, `Phone`, `Uuid`, `IpV4`, `IpV6`, `StreetAddress`, `City`, `Country`, `Company`, `CreditCard`, `Ssn`, `Identifier`) → `pseudonymize`
  * Non-PII → `keep`

### 8.3 Exit Codes & Report Schema
* Exit `0`: success
* Exit `1`: I/O error, malformed input data, canonical normalization / generalize parse failure (`on_parse_error = "error"`), array dot-path error, or collision exhaustion
* Exit `2`: invalid CLI args, double-stdin, invalid/unknown-field `policy.toml`, unmatched column (`on_unmatched_column = "error"`), missing/weak/non-UTF-8-env salt, invalid/duplicate alias or output path, in-place overwrite attempt, unsupported `.parquet` input, `--max-bytes` exceeded (mirrors `generate`)
* `--report json` continues using `report_version: "1"` with `command: "anonymize"` and optional `resolved_options` (mode, verify_unique, dry_run, jobs, files, collisions_repaired — **never** salt bytes).

---

## 9. Verification Plan

### Unit Tests (`mocksmith-core`)
1. **Policy parsing & validation:** valid TOML, unknown field rejection (`deny_unknown_fields`), wrong `version`, duplicate column in two namespaces, dual namespace+column declaration, mismatched `canonical_type`/`case_fold` in shared namespace, `preserve_nulls` rejected at column level, invalid strategy parameter combinations, selector precedence (`alias.col` > `*.col` > default), dotted-alias rejection, array dot-path fail-closed rejection.
2. **Salt & crypto:** ≥32-byte and ≥8-distinct-byte enforcement, `--allow-weak-salt`, `Debug` redaction (`[REDACTED]`), strict cross-format `integer` parity (CSV `"42"` == JSON `42`, both CSV `"42.0"` and JSON `42.0` rejected), UUID canonical parity, cross-namespace isolation.
3. **Salted CollisionGuard:** identical input repeated across rows/files maps identically; forced collision repairs deterministically with counter increment; guard digests are salt-dependent (two different salts produce different internal digest tags for the same input); zero plaintext stored.
4. **Transforms:** `mask` (normal, `preserve_format`, short-string full-mask safety), `generalize` (date decade/year/month, datetime, IPv4 `/24` & `/16`, IPv6 `/48`, postal `prefix3`, numeric `bucket_size`, fail-closed parse error vs `on_parse_error = "redact"`), `scrub_text` (inline email, phone, SSN valid vs invalid, credit card Luhn valid vs invalid, IPv4, secret token, overlapping spans single-pass, custom `replacement`), `redact`, `drop`, `keep`, `preserve_nulls` true vs false.
5. **Strict streaming readers:** `JsonArrayRecordReader` rejects missing comma, trailing comma, trailing garbage, and non-object elements with `DataParse` (zero raw input echoed).
6. **Determinism & parallelism:** byte-for-byte identical output across repeated runs and across `jobs = 1` vs `jobs = 4`, both with and without `--verify-unique`.
7. **Privacy hygiene:** error messages and dry-run plans contain **zero** raw PII substrings or salt bytes.

### CLI Integration Tests (`mocksmith-cli`)
1. Multi-file cross-join anonymization (`users.csv` + `orders.jsonl` with `--out-dir` and shared `[namespaces.user_identity]`): verify 100% referential integrity and zero raw PII remaining in output files.
2. Fail-closed `on_unmatched_column = "error"` exits `2` without printing raw values, and mid-stream failure on late JSONL key leaves **no** partial output file on disk (atomic write verification).
3. Missing salt, weak salt, and non-UTF-8 env salt exit `2`; `--allow-weak-salt` exits `0` with warning in `--report json`.
4. `inspect --emit-policy policy.toml` followed immediately by `anonymize --policy policy.toml` round-trips cleanly with exit `0`.
5. `--dry-run` validates coverage and writes no output files.
6. `--auto` anonymizes CSV/JSONL and emits best-effort + sampling-boundary warning in `--report json`.
7. Safety guards: `--output` with >1 input (exit `2`), duplicate stems / dotted stems without `--alias` (exit `2`), unmatched `--alias` path (exit `2`), in-place overwrite attempt (exit `2`), `--max-bytes` exceeded (exit `2`), double-stdin (exit `2`).
8. End-to-end live smoke test on compiled `mocksmith` binary + `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
