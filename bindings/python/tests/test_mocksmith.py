from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

import mocksmith_rs as mocksmith

SAMPLE_SCHEMA = json.dumps(
    {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Invoice",
        "type": "object",
        "required": ["id", "email", "amount", "status"],
        "additionalProperties": False,
        "properties": {
            "id": {"type": "string", "format": "uuid"},
            "email": {"type": "string", "format": "email"},
            "amount": {"type": "integer", "minimum": 1, "maximum": 10000},
            "status": {"enum": ["draft", "sent", "paid"]},
            "note": {"type": ["string", "null"], "maxLength": 40},
        },
    }
)

OPENAPI_YAML = """\
openapi: "3.0.3"
info:
  title: Shop API
  version: "1.0"
components:
  schemas:
    Customer:
      type: object
      required: [id, email]
      properties:
        id:
          type: string
          format: uuid
        email:
          type: string
          format: email
        vip:
          type: boolean
          nullable: true
    Order:
      type: object
      required: [order_id]
      properties:
        order_id:
          type: integer
          minimum: 1
"""

SQL_DDL = """\
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    tier TEXT NOT NULL CHECK (tier IN ('free', 'pro'))
);

CREATE TABLE orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    amount INTEGER NOT NULL CHECK (amount >= 10 AND amount <= 500)
);
"""

STRONG_SALT = bytes(range(32))


def test_version_and_exception_hierarchy() -> None:
    assert mocksmith.__version__ == "0.5.2"
    for cls in (
        mocksmith.InvalidArgumentError,
        mocksmith.SchemaError,
        mocksmith.PolicyError,
        mocksmith.ValidationError,
        mocksmith.AnonymizeError,
        mocksmith.GenerationError,
        mocksmith.DataParseError,
        mocksmith.IoError,
    ):
        assert issubclass(cls, mocksmith.MocksmithError)


def test_generate_json_schema_determinism_profiles_and_validation() -> None:
    r1 = mocksmith.generate(SAMPLE_SCHEMA, rows=12, seed=123, validate=True)
    r2 = mocksmith.generate(SAMPLE_SCHEMA, rows=12, seed=123, validate=True)
    assert len(r1) == 12
    assert r1 == r2
    assert all(set(row.keys()) >= {"id", "email", "amount", "status"} for row in r1)

    edge = mocksmith.generate(SAMPLE_SCHEMA, profile="edge-cases", seed=7, validate=True)
    assert len(edge) >= 1

    minimal = mocksmith.generate(SAMPLE_SCHEMA, rows=3, profile="minimal", validate=True)
    assert len(minimal) == 3
    assert all("note" not in row for row in minimal)


def test_generate_openapi_and_multi_table_sql_guard() -> None:
    customers = mocksmith.generate(
        OPENAPI_YAML,
        schema_type="openapi",
        component="Customer",
        rows=5,
        seed=9,
        validate=True,
    )
    assert len(customers) == 5
    assert all("@" in c["email"] for c in customers)

    # Ambiguous OpenAPI without component fails with InvalidArgumentError
    with pytest.raises(mocksmith.InvalidArgumentError):
        mocksmith.generate(OPENAPI_YAML, schema_type="openapi")

    # Multi-table SQL DDL directs caller to generate_relational/generate_sql
    with pytest.raises(mocksmith.InvalidArgumentError):
        mocksmith.generate(SQL_DDL, schema_type="sql")


def test_generate_strict_option_validation() -> None:
    with pytest.raises(mocksmith.InvalidArgumentError):
        mocksmith.generate(SAMPLE_SCHEMA, seed=True)  # type: ignore[arg-type]

    with pytest.raises(mocksmith.InvalidArgumentError):
        mocksmith.generate(SAMPLE_SCHEMA, rows=False)  # type: ignore[arg-type]

    with pytest.raises(mocksmith.InvalidArgumentError):
        mocksmith.generate(SAMPLE_SCHEMA, seed=-1)

    with pytest.raises(mocksmith.InvalidArgumentError):
        mocksmith.generate(SAMPLE_SCHEMA, rows=50, max_rows=10)

    with pytest.raises(mocksmith.SchemaError):
        mocksmith.generate(
            '{"type": "object", "patternProperties": {"^a": {"type": "string"}}}',
            schema_type="json-schema",
        )


def test_generate_relational_and_live_sqlite_fk_integrity() -> None:
    rel = mocksmith.generate_relational(
        SQL_DDL,
        dialect="sqlite",
        table_rows={"users": 6, "orders": 18},
        seed=42,
        validate=True,
    )
    assert rel["table_order"] == ["users", "orders"]
    assert len(rel["tables"]["users"]) == 6
    assert len(rel["tables"]["orders"]) == 18
    user_ids = {u["id"] for u in rel["tables"]["users"]}
    assert all(o["user_id"] in user_ids for o in rel["tables"]["orders"])
    assert rel["summary"]["violation_count"] == 0

    sql_res = mocksmith.generate_sql(
        SQL_DDL,
        dialect="sqlite",
        batch_size=3,
        table_rows={"users": 5, "orders": 15},
        seed=42,
        validate=True,
    )
    assert "INSERT INTO" in sql_res["sql"]
    conn = sqlite3.connect(":memory:")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(SQL_DDL)
    conn.executescript(sql_res["sql"])
    fk_errors = conn.execute("PRAGMA foreign_key_check;").fetchall()
    assert fk_errors == []
    assert conn.execute("SELECT COUNT(*) FROM users;").fetchone()[0] == 5
    assert conn.execute("SELECT COUNT(*) FROM orders;").fetchone()[0] == 15
    conn.close()


def test_inspect_inspect_file_and_emit_policy_hide_raw_pii(tmp_path: Path) -> None:
    csv_data = (
        "user_id,email,tier\n"
        "1001,secret.person@private-corp.internal,pro\n"
        "1002,other.person@private-corp.internal,free\n"
    )
    stats = mocksmith.inspect(csv_data, format="csv", show_top_values=True)
    assert stats["rows_scanned"] == 2
    assert stats["has_pii"] is True
    serialized = json.dumps(stats)
    assert "secret.person@private-corp.internal" not in serialized
    assert "other.person@private-corp.internal" not in serialized
    # Non-PII column may include top_values when opted in
    tier_col = next(c for c in stats["columns"] if c["name"] == "tier")
    assert tier_col["detected_pii"] is None
    assert "top_values" in tier_col

    sample_file = tmp_path / "users.csv"
    sample_file.write_text(csv_data, encoding="utf-8")
    file_stats = mocksmith.inspect_file(str(sample_file))
    assert file_stats["format"] == "csv"
    assert file_stats["has_pii"] is True

    policy_toml = mocksmith.emit_policy(csv_data, alias="users")
    assert "version = 1" in policy_toml
    assert 'on_unmatched_column = "error"' in policy_toml
    assert "secret.person@private-corp.internal" not in policy_toml


def test_validate_list_csv_and_strict_json_conversion() -> None:
    records = mocksmith.generate(SAMPLE_SCHEMA, rows=4, seed=11)
    ok = mocksmith.validate(SAMPLE_SCHEMA, records)
    assert ok["valid"] is True
    assert ok["records_checked"] == 4
    assert ok["violation_count"] == 0
    assert ok["truncated"] is False

    bad = [
        {
            "id": "NOT-A-UUID-SECRET",
            "email": "leak.me@private.internal",
            "amount": -5,
            "status": "SECRET_STATUS",
        }
    ]
    res = mocksmith.validate(SAMPLE_SCHEMA, bad, max_errors=2)
    assert res["valid"] is False
    assert res["violation_count"] >= 3
    assert len(res["violations"]) == 2
    assert res["truncated"] is True
    dumped = json.dumps(res)
    assert "NOT-A-UUID-SECRET" not in dumped
    assert "SECRET_STATUS" not in dumped

    # Typed CSV validation coerces integer column cleanly
    csv_schema = json.dumps(
        {
            "type": "object",
            "required": ["id", "active"],
            "properties": {
                "id": {"type": "integer", "minimum": 1},
                "active": {"type": "boolean"},
            },
        }
    )
    csv_ok = mocksmith.validate(csv_schema, "id,active\n10,true\n20,false\n")
    assert csv_ok["valid"] is True
    assert csv_ok["records_checked"] == 2

    # Non-finite floats rejected strictly
    with pytest.raises(mocksmith.InvalidArgumentError):
        mocksmith.validate(SAMPLE_SCHEMA, [{"amount": float("nan")}])


def test_anonymizer_cross_dataset_join_consistency_and_salt_guards() -> None:
    policy_toml = """\
version = 1

[defaults]
on_unmatched_column = "error"
preserve_nulls = true

[namespaces.user_ids]
columns = ["users.id", "orders.user_id"]
canonical_type = "integer"
strategy = "pseudonymize"
semantic = "uuid"
unique = true

[columns."users.email"]
strategy = "pseudonymize"
semantic = "email"

[columns."users.secret_col"]
strategy = "drop"

[columns."orders.order_id"]
strategy = "keep"
"""
    # Weak salt rejected without allow_weak_salt
    with pytest.raises(mocksmith.PolicyError):
        mocksmith.Anonymizer(policy_toml, salt=b"too-short")

    # Missing salt rejected upfront for pseudonymize policy
    with pytest.raises(mocksmith.PolicyError):
        mocksmith.Anonymizer(policy_toml)

    anon = mocksmith.Anonymizer(policy_toml, salt=STRONG_SALT, verify_unique=True)
    assert "too-short" not in repr(anon)
    assert repr(anon).startswith("Anonymizer(collisions_repaired=")

    plan = anon.plan_columns("users", ["id", "email", "secret_col"])
    assert [p["strategy"] for p in plan] == ["pseudonymize", "pseudonymize", "drop"]

    users_res = anon.anonymize_records(
        "users",
        [
            {"id": 101, "email": "alice@private.internal", "secret_col": "DROP_ME"},
            {"id": 202, "email": "bob@private.internal", "secret_col": "DROP_ME"},
        ],
    )
    orders_res = anon.anonymize_records(
        "orders",
        [
            {"order_id": 1, "user_id": 101},
            {"order_id": 2, "user_id": 202},
            {"order_id": 3, "user_id": 101},
        ],
    )
    # Cross-dataset join consistency preserved
    assert orders_res["records"][0]["user_id"] == users_res["records"][0]["id"]
    assert orders_res["records"][1]["user_id"] == users_res["records"][1]["id"]
    assert orders_res["records"][2]["user_id"] == users_res["records"][0]["id"]
    assert "secret_col" not in users_res["records"][0]
    assert users_res["records"][0]["email"] != "alice@private.internal"

    # CSV text anonymization drops secret_col from header too
    csv_in = "id,email,secret_col\n101,alice@private.internal,DROP_ME\n"
    csv_out = anon.anonymize_text("users", csv_in, input_format="csv", output_format="csv")
    assert csv_out["output"].splitlines()[0] == "id,email"
    assert "DROP_ME" not in csv_out["output"]
    assert "alice@private.internal" not in csv_out["output"]


def test_one_shot_anonymize_auto_mode_and_mutual_exclusion() -> None:
    records = [
        {"id": 1, "email": "real.user@private.internal", "tier": "pro"},
        {"id": 2, "email": "second.user@private.internal", "tier": "free"},
    ]
    res = mocksmith.anonymize_records(records, alias="users", auto=True, salt=STRONG_SALT)
    assert len(res["records"]) == 2
    assert res["records"][0]["email"] != "real.user@private.internal"
    assert res["records"][0]["tier"] == "pro"
    assert any("heuristics" in w for w in res["warnings"])

    with pytest.raises(mocksmith.InvalidArgumentError):
        mocksmith.anonymize_records(records, auto=False)

    with pytest.raises(mocksmith.InvalidArgumentError):
        mocksmith.anonymize_records(records, policy_toml="version = 1", auto=True)

    # Reject non-sequence containers (str/dict) and non-dict elements upfront
    with pytest.raises(mocksmith.InvalidArgumentError):
        mocksmith.anonymize_records("not-a-list", auto=True, salt=STRONG_SALT)  # type: ignore[arg-type]

    with pytest.raises(mocksmith.InvalidArgumentError):
        mocksmith.anonymize_records({"id": 1}, auto=True, salt=STRONG_SALT)  # type: ignore[arg-type]

    with pytest.raises(mocksmith.InvalidArgumentError):
        mocksmith.anonymize_records([123], auto=True, salt=STRONG_SALT)  # type: ignore[list-item]

    # Duplicate CSV headers fail cleanly instead of silently collapsing
    with pytest.raises(mocksmith.DataParseError):
        mocksmith.inspect("id,id\n1,2\n", format="csv")

    # Literal "Null" strings in CSV are preserved (only empty cells are null)
    null_stats = mocksmith.inspect("last_name,note\nNull,\nSmith,ok\n", format="csv")
    last_name_col = next(c for c in null_stats["columns"] if c["name"] == "last_name")
    note_col = next(c for c in null_stats["columns"] if c["name"] == "note")
    assert last_name_col["null_count"] == 0
    assert note_col["null_count"] == 1


def test_fpe_strategy_and_empirical_distribution_modes() -> None:
    policy = """
version = 1
[namespaces.acct]
columns = ["users.acct"]
strategy = "fpe"
width = 9
preserve_format = true
[columns."orders.acct"]
strategy = "fpe"
namespace = "acct"
preserve_format = false
"""
    # FPE requires salt
    with pytest.raises(mocksmith.PolicyError):
        mocksmith.Anonymizer(policy)

    anon = mocksmith.Anonymizer(policy, salt=STRONG_SALT)
    u = anon.anonymize_records("users", [{"acct": "123-456-789"}])["records"][0]["acct"]
    o = anon.anonymize_records("orders", [{"acct": "123456789"}])["records"][0]["acct"]
    assert "".join(c for c in u if c.isdigit()) == o
    assert o != "123456789"

    # Empirical distribution mode on skewed sample CSV + quantiles in inspect
    lines = ["amount,tier"]
    for i in range(100):
        amt = 10 + (i % 10) if i < 90 else 950
        tier = "free" if i < 85 else "pro"
        lines.append(f"{amt},{tier}")
    csv_sample = "\n".join(lines) + "\n"

    stats = mocksmith.inspect(csv_sample, format="csv")
    amt_col = next(c for c in stats["columns"] if c["name"] == "amount")
    assert "quantiles" in amt_col
    assert amt_col["quantiles"]["p50"] <= 20

    emp = mocksmith.generate(
        csv_sample, schema_type="csv", rows=300, seed=7, distribution="empirical"
    )
    med_emp = sorted(r["amount"] for r in emp)[150]
    assert med_emp <= 30

    uni = mocksmith.generate(
        csv_sample, schema_type="csv", rows=300, seed=7, distribution="uniform"
    )
    med_uni = sorted(r["amount"] for r in uni)[150]
    assert med_uni > 300

    with pytest.raises(mocksmith.InvalidArgumentError):
        mocksmith.generate(
            '{"type":"object","properties":{"x":{"type":"integer"}}}',
            distribution="empirical",
        )

