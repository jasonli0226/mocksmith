# Security Policy

## Reporting a Vulnerability

If you discover a security or privacy vulnerability in `mocksmith` (for example, raw PII leaking into `inspect` reports or error messages, salt handling flaws, or parser panics/DoS on untrusted schemas):

- **Do not** open a public GitHub issue with sensitive details or exploit payloads.
- Report it privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability** on this repository).

Please include:
- A minimal reproduction (using synthetic data, never real PII)
- Affected component (`mocksmith-core`, `mocksmith-cli`, `mocksmith-mcp`, `bindings/python`, `bindings/node`, or `bindings/wasm`) and version
- Expected vs. actual behavior

## Privacy & Threat Model Scope

`mocksmith` is a local developer and data-engineering utility, not a legal compliance certification tool. Before using `mocksmith anonymize` or `mocksmith-mcp` on regulated or production datasets, review the documented boundaries in [docs/architecture.md](docs/architecture.md#5-privacy--threat-model) and [docs/ai-agent-integration.md](docs/ai-agent-integration.md), including:

- Minimum 32-byte high-entropy salt requirements (`--salt-file` / `--salt-env`) and FF1 keyed PRP reversibility
- Fail-closed `policy.toml` review (`--auto` is heuristic-only and not a privacy guarantee)
- Fail-closed `mocksmith-mcp` directory allowlists (`--allow-dir`, `--allow-write-dir`) and size caps (`--max-rows`, `--max-inline-bytes`, `--max-input-bytes`)
- Quasi-identifier linkage and k-anonymity limits
