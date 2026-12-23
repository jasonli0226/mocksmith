# mocksmith (Node.js)

Native Rust-powered Node.js bindings (`NAPI-RS`) for [`mocksmith`](https://github.com/jasonli0226/mocksmith): deterministic schema-driven synthetic data generation, privacy-hygienic dataset inspection, schema validation, and referentially-consistent dataset anonymization.

## Quick Start

```js
import { generate, inspect, validate, generateSql, Anonymizer } from 'mocksmith'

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

// Privacy-hygienic PII inspection (never exposes raw field values)
const report = inspect('id,email\n1,alice@example.org\n')
console.log(report.hasPii) // true

// Cross-dataset referentially consistent anonymization
const anon = new Anonymizer(policyToml, { salt: secret32ByteBuffer, verifyUnique: true })
const safeUsers = anon.anonymizeRecords('users', usersRows).records
const safeOrders = anon.anonymizeRecords('orders', ordersRows).records
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
