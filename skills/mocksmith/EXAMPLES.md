# mocksmith Examples

## 1. JSON Schema Fixtures + Edge Cases
```bash
mocksmith generate \
  --schema schemas/invoice.schema.json \
  --rows 50 \
  --seed 2026 \
  --validate \
  --output tests/fixtures/invoices.jsonl \
  --report json

mocksmith generate \
  --schema schemas/invoice.schema.json \
  --profile edge-cases \
  --seed 2026 \
  --validate \
  --output tests/fixtures/invoices_edge_cases.json \
  --report json
```

## 2. OpenAPI 3.0/3.1 YAML Component Generate & Validate
```bash
mocksmith generate \
  --schema api/openapi.yaml \
  --component Customer \
  --rows 20 \
  --seed 7 \
  --format jsonl \
  --validate \
  --output tests/fixtures/customers.jsonl \
  --report json

mocksmith validate \
  --schema api/openapi.yaml \
  --component Customer \
  tests/fixtures/customers.jsonl \
  --json
```

## 3. SQL DDL to Live SQLite Database With Foreign Keys Enabled
```bash
mocksmith generate \
  --schema db/schema.sql \
  --sql-dialect sqlite \
  --sql-batch-size 5 \
  --table-rows users=10 \
  --table-rows orders=30 \
  --format sql \
  --validate \
  --output seed.sql \
  --report json

sqlite3 test.db <<'SQL'
PRAGMA foreign_keys = ON;
.read db/schema.sql
.read seed.sql
PRAGMA foreign_key_check;
SQL
```

## 4. Multi-File Fail-Closed Anonymization Pipeline
```bash
# Step 1: Generate a 32-byte high-entropy salt file outside the repo
head -c 32 /dev/urandom > /tmp/mocksmith.salt
chmod 600 /tmp/mocksmith.salt

# Step 2: Inspect and emit a fail-closed starter policy (zero raw values)
mocksmith inspect prod_users.csv prod_orders.jsonl \
  --alias users=prod_users.csv \
  --alias orders=prod_orders.jsonl \
  --emit-policy policy.toml \
  --json

# Step 3: Dry-run policy coverage after human review
mocksmith anonymize prod_users.csv prod_orders.jsonl \
  --alias users=prod_users.csv \
  --alias orders=prod_orders.jsonl \
  --policy policy.toml \
  --salt-file /tmp/mocksmith.salt \
  --dry-run \
  --report json

# Step 4: Anonymize atomically into ./safe_out
mocksmith anonymize prod_users.csv prod_orders.jsonl \
  --alias users=prod_users.csv \
  --alias orders=prod_orders.jsonl \
  --policy policy.toml \
  --salt-file /tmp/mocksmith.salt \
  --verify-unique \
  --out-dir ./safe_out \
  --report json
```

## 5. Python (`pytest`) Fixture Generation & SQLite Seeding
```python
import sqlite3
import mocksmith_rs as mocksmith

def make_seeded_db(ddl: str) -> sqlite3.Connection:
    res = mocksmith.generate_sql(
        ddl,
        dialect="sqlite",
        table_rows={"users": 5, "orders": 20},
        seed=42,
        validate=True,
    )
    conn = sqlite3.connect(":memory:")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(ddl)
    conn.executescript(res["sql"])
    assert conn.execute("PRAGMA foreign_key_check;").fetchall() == []
    return conn
```

## 6. Node.js (`node:test`) Cross-Dataset Anonymization
```js
import crypto from 'node:crypto'
import { Anonymizer } from '@jasonli0226/mocksmith'

const salt = crypto.randomBytes(32)
const anon = new Anonymizer(policyToml, { salt, verifyUnique: true })

const safeUsers = anon.anonymizeRecords('users', usersRows).records
const safeOrders = anon.anonymizeRecords('orders', ordersRows).records
```

## 7. Parquet Streaming + Empirical Synthesis + FF1 Anonymization
```bash
# Generate 1,000 zstd-compressed Parquet rows matching an empirical sample distribution
mocksmith generate \
  --schema schemas/invoice.schema.json \
  --distribution-from samples/prod_invoices.parquet \
  --distribution empirical \
  --rows 1000 \
  --format parquet \
  --parquet-compression zstd \
  --validate \
  --output fixtures/invoices.parquet \
  --report json

# Anonymize Parquet -> Parquet using bijective FF1 FPE for fixed-width account IDs
mocksmith anonymize fixtures/invoices.parquet \
  --alias invoices=fixtures/invoices.parquet \
  --policy fpe_policy.toml \
  --salt-file /run/secrets/mocksmith_salt \
  --format parquet \
  --parquet-compression gzip \
  --output safe/invoices.parquet \
  --report json
```

## 8. Stdio MCP Server Configuration
```json
{
  "mcpServers": {
    "mocksmith": {
      "command": "mocksmith-mcp",
      "args": [
        "--allow-dir", "./schemas",
        "--allow-write-dir", "./tests/fixtures",
        "--max-rows", "10000"
      ]
    }
  }
}
```
