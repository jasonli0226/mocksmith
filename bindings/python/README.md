# mocksmith (Python)

Native Rust-powered Python bindings (`PyO3` + `abi3`) for [`mocksmith`](https://github.com/jasonli0226/mocksmith): deterministic schema-driven synthetic data generation, privacy-hygienic dataset inspection, schema validation, and referentially-consistent dataset anonymization.

## Quick Start

```python
import mocksmith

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

# Systematic edge-case boundary suite
edge_cases = mocksmith.generate(schema, profile="edge-cases", seed=42, validate=True)

# Privacy-hygienic PII inspection (never exposes raw field values)
report = mocksmith.inspect("id,email\n1,alice@example.org\n")
assert report["has_pii"] is True
```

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
