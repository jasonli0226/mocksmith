# @jasonli0226/mocksmith (Node.js)

Native Rust-powered Node.js bindings (`NAPI-RS`) for [`mocksmith`](https://github.com/jasonli0226/mocksmith): deterministic schema-driven synthetic data generation, privacy-hygienic dataset inspection, schema validation, and referentially-consistent dataset anonymization.

## Installation

```bash
npm install @jasonli0226/mocksmith
```

## Quick Start

```js
import { generate, inspect, validate, generateSql, Anonymizer } from '@jasonli0226/mocksmith'

const schema = JSON.stringify({
  type: 'object',
  required: ['id', 'email', 'amount'],
  properties: {
    id: { type: 'string', format: 'uuid' },
    email: { type: 'string', format: 'email' },
    amount: { type: 'integer', minimum: 1, maximum: 10000 },
  },
})

// Deterministic realistic fixtures with inline validation
const rows = generate(schema, { rows: 10, seed: 42, validate: true })

// Distribution-preserving synthesis from a sample dataset ('auto' | 'empirical' | 'uniform')
const sampledRows = generate(sampleCsv, { schemaType: 'csv', rows: 100, seed: 42, distribution: 'empirical' })

// Privacy-hygienic PII inspection (never exposes raw field values; emits quantiles for non-PII numeric columns with >= 10 rows)
const report = inspect('id,email\n1,alice@example.org\n')
console.log(report.hasPii) // true

// Cross-dataset referentially consistent anonymization (supports pseudonymize and bijective FF1 fpe)
const anon = new Anonymizer(policyToml, { salt: secret32ByteBuffer, verifyUnique: true })
const safeUsers = anon.anonymizeRecords('users', usersRows).records
const safeOrders = anon.anonymizeRecords('orders', ordersRows).records
```

## Notes
- `strategy = "fpe"` (NIST SP 800-38G FF1-AES256 bijective FPE) is supported in `Anonymizer` and requires a secret `salt` (≥ 32 high-entropy bytes).
- Empirical `GenerationHints` extracted internally from sample datasets retain non-PII categorical labels solely for weighted sampling; `inspect()` never returns raw categorical labels unless `showTopValues: true` is explicitly passed on non-PII columns.
- The native addon intentionally omits Apache Arrow/Parquet to keep package size small (use the `mocksmith` CLI for Parquet streaming).

## License

Dual-licensed under `MIT OR Apache-2.0`.
