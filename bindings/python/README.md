# mocksmith-rs (Python)

Native Rust-powered Python bindings (`PyO3` + `abi3`) for [`mocksmith`](https://github.com/jasonli0226/mocksmith): deterministic schema-driven synthetic data generation, privacy-hygienic dataset inspection, schema validation, and referentially-consistent dataset anonymization.

## Installation

```bash
pip install mocksmith-rs
```

## Quick Start

```python
import mocksmith_rs as mocksmith

schema = """
{
  "type": "object",
  "required": ["id", "email", "amount"],
  "properties": {
    "id": { "type": "string", "format": "uuid" },
    "email": { "type": "string", "format": "email" },
    "amount": { "type": "integer", "minimum": 1, "maximum": 10000 }
  }
}
"""

# Deterministic realistic fixtures with inline validation
rows = mocksmith.generate(schema, rows=10, seed=42, validate=True)

# Distribution-preserving synthesis from a sample dataset (empirical | uniform | auto)
sampled_rows = mocksmith.generate(sample_csv, schema_type="csv", rows=100, seed=42, distribution="empirical")

# Systematic edge-case boundary suite
edge_cases = mocksmith.generate(schema, profile="edge-cases", seed=42, validate=True)

# Privacy-hygienic PII inspection (never exposes raw field values; emits quantiles for non-PII numeric columns with >= 10 rows)
report = mocksmith.inspect("id,email\n1,alice@example.org\n")
assert report["has_pii"] is True
```

## Notes
- `strategy = "fpe"` (NIST SP 800-38G FF1-AES256 bijective FPE) is supported in `Anonymizer` and requires a secret `salt` (≥ 32 high-entropy bytes).
- Empirical `GenerationHints` extracted internally from sample datasets retain non-PII categorical labels solely for weighted sampling; `inspect()` never returns raw categorical labels unless `show_top_values=True` is explicitly passed on non-PII columns.
- Python wheels intentionally omit Apache Arrow/Parquet to stay lightweight (use PyArrow/Polars/DuckDB alongside `mocksmith`, or the `mocksmith` CLI).

## Relational SQL DDL & Cross-Dataset Anonymization

```python
# Generate topologically ordered SQL INSERTs from SQL DDL
res = mocksmith.generate_sql(ddl, dialect="sqlite", table_rows={"users": 5, "orders": 20}, validate=True)

# Cross-dataset referentially consistent anonymization
anon = mocksmith.Anonymizer(policy_toml, salt=secret_32_byte_salt, verify_unique=True)
safe_users = anon.anonymize_records("users", users_rows)["records"]
safe_orders = anon.anonymize_records("orders", orders_rows)["records"]
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
