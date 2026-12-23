# Changelog

All notable changes to `mocksmith` are documented in this file.

## [0.2.0] - 2026-12-24

### Added
- **Dataset Anonymizer (`mocksmith anonymize` & `mocksmith_core::anonymize`)**:
  - Fail-closed TOML policy engine (`policy.toml`, `version = 1`, `#[serde(deny_unknown_fields)]`, default `on_unmatched_column = "error"`).
  - Secret salt loading via `--salt-env` (strict UTF-8) and `--salt-file` (exact raw bytes), zeroized on drop (`zeroize`), enforcing ≥32 bytes and ≥8 distinct byte values unless `--allow-weak-salt` is passed.
  - Strict cross-format canonical normalization (`string`, `integer`, `uuid` + `case_fold`) feeding length-prefixed, domain-separated HMAC-SHA256 + `ChaCha20Rng` (`SeedSource::Keyed`).
  - Salted, hash-only in-memory `CollisionGuard` (`unique = true` / `--verify-unique`) shared across files in CLI order to preserve cross-file joins without retaining plaintext or unsalted enumerable hashes.
  - Full strategy suite: `pseudonymize`, `scrub_text` (single-pass overlap-resolved inline PII scrubber with Luhn & SSN validation), `mask` (`preserve_format` + short-value full-mask safety), `generalize` (date/datetime `decade`/`year`/`month`, IPv4 `/24` & `/16`, IPv6 `/48`, postal `prefix3`, numeric `bucket_size`), `redact`, `drop`, and `keep`.
  - Streaming CSV, JSONL, and strict JSON array readers (`RecordReader`), dynamic CSV writer, deterministic Rayon chunk parallelism (`--jobs`), atomic temp-file writes (zero partial output files on mid-stream error), in-place overwrite protection, `--alias` disambiguation, `--dry-run`, and `--auto` mode.
- **`mocksmith inspect --emit-policy <PATH>`** (with optional `--alias NAME=PATH`) emitting a fail-closed starter `policy.toml` containing zero raw dataset values.

### Changed
- **`semantic::recommended_action` for `SemanticKind::City`**: changed from `Generalize` (v0.1.0) to `Pseudonymize` (v0.2.0) so `inspect --emit-policy` emits directly executable Phase 2 strategies (`PostalCode` remains `Generalize` with `precision = "prefix3"`).

## [0.1.0] - 2026-12-23

### Added
- Initial Phase 1 MVP (`mocksmith-core` library + `mocksmith-cli` binary):
  - Purely structural Schema IR (`SchemaGraph`, `ModelSchema`, `FieldSchema`, `OneOf` vs `AnyOf`, cached compiled regexes) separated from `DatasetStats` / `ColumnStats` / `GenerationHints`.
  - JSON Schema Draft 7 / 2020-12 core subset parser with local `$ref` cycle guard, `allOf` merging, `x-mocksmith-unique`, and hard errors (exit `3`) on unsupported keywords.
  - Sample inference from CSV, JSON array, and JSONL dropping raw sample values immediately after aggregation.
  - Deterministic generator (`realistic`, `edge-cases`, `minimal`) with `SeedSource::Seeded(u64)` and `SeedSource::Keyed([u8; 32])`, curated RFC 2606/5737 dictionaries, `jiff` dates, and sequential `unique` enforcement.
  - Built-in Schema IR validator with privacy-hygienic violations (exit `5`).
  - CLI commands: `generate`, `inspect` (with `--fail-on-pii` exit `4` and opt-in `--show-top-values` for non-PII columns), and `validate`, plus versioned `--report json` (`report_version: "1"`).
