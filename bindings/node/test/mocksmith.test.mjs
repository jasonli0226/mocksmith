import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import {
  version,
  generate,
  generateRelational,
  generateSql,
  inspect,
  inspectFile,
  emitPolicy,
  validate,
  Anonymizer,
  anonymizeRecords,
  anonymizeText,
} from '../index.js'

const SAMPLE_SCHEMA = JSON.stringify({
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  title: 'Invoice',
  type: 'object',
  required: ['id', 'email', 'amount', 'status'],
  additionalProperties: false,
  properties: {
    id: { type: 'string', format: 'uuid' },
    email: { type: 'string', format: 'email' },
    amount: { type: 'integer', minimum: 1, maximum: 10000 },
    status: { enum: ['draft', 'sent', 'paid'] },
    note: { type: ['string', 'null'], maxLength: 40 },
  },
})

const OPENAPI_YAML = `openapi: "3.0.3"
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
    Order:
      type: object
      required: [order_id]
      properties:
        order_id:
          type: integer
          minimum: 1
`

const SQL_DDL = `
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
`

const STRONG_SALT = Uint8Array.from({ length: 32 }, (_, i) => i)

test('version matches 0.4.0', () => {
  assert.equal(version(), '0.4.0')
})

test('generate determinism, profiles, OpenAPI, and BigInt seeds', () => {
  const r1 = generate(SAMPLE_SCHEMA, { rows: 10, seed: 123, validate: true })
  const r2 = generate(SAMPLE_SCHEMA, { rows: 10, seed: 123n, validate: true })
  assert.equal(r1.length, 10)
  assert.deepEqual(r1, r2)

  // Max u64 BigInt seed succeeds
  const maxSeed = generate(SAMPLE_SCHEMA, { rows: 2, seed: (1n << 64n) - 1n })
  assert.equal(maxSeed.length, 2)

  // Edge cases and minimal
  const edges = generate(SAMPLE_SCHEMA, { profile: 'edge-cases', seed: 7, validate: true })
  assert.ok(edges.length >= 1)
  const minimal = generate(SAMPLE_SCHEMA, { rows: 3, profile: 'minimal', validate: true })
  assert.equal(minimal.length, 3)
  assert.ok(minimal.every((r) => !('note' in r)))

  // OpenAPI component
  const customers = generate(OPENAPI_YAML, {
    schemaType: 'openapi',
    component: 'Customer',
    rows: 4,
    seed: 9,
    validate: true,
  })
  assert.equal(customers.length, 4)
  assert.ok(customers.every((c) => String(c.email).includes('@')))
})

test('strict numeric and BigInt validation rejects bad options', () => {
  assert.throws(
    () => generate(SAMPLE_SCHEMA, { seed: 1.5 }),
    /MOCKSMITH_INVALID_ARGUMENT/,
  )
  assert.throws(
    () => generate(SAMPLE_SCHEMA, { seed: -1 }),
    /MOCKSMITH_INVALID_ARGUMENT/,
  )
  assert.throws(
    () => generate(SAMPLE_SCHEMA, { seed: 1n << 64n }),
    /MOCKSMITH_INVALID_ARGUMENT/,
  )
  assert.throws(
    () => generate(SAMPLE_SCHEMA, { seed: -5n }),
    /MOCKSMITH_INVALID_ARGUMENT/,
  )
  assert.throws(
    () => generate(SAMPLE_SCHEMA, { rows: 50, maxRows: 10 }),
    /MOCKSMITH_INVALID_ARGUMENT/,
  )
  assert.throws(
    () => generate(SQL_DDL, { schemaType: 'sql' }),
    /MOCKSMITH_INVALID_ARGUMENT/,
  )
  assert.throws(
    () =>
      generate('{"type":"object","patternProperties":{"^a":{"type":"string"}}}', {
        schemaType: 'json-schema',
      }),
    /MOCKSMITH_SCHEMA_ERROR/,
  )
})

test('generateRelational and generateSql enforce topological FK integrity', () => {
  const rel = generateRelational(SQL_DDL, {
    dialect: 'sqlite',
    tableRows: { users: 5, orders: 15 },
    seed: 42,
    validate: true,
  })
  assert.deepEqual(rel.tableOrder, ['users', 'orders'])
  assert.equal(rel.tables.users.length, 5)
  assert.equal(rel.tables.orders.length, 15)
  const userIds = new Set(rel.tables.users.map((u) => u.id))
  assert.ok(rel.tables.orders.every((o) => userIds.has(o.user_id)))
  assert.equal(rel.summary.violationCount, 0)

  const sqlRes = generateSql(SQL_DDL, {
    dialect: 'postgres',
    batchSize: 3,
    tableRows: { users: 4, orders: 12 },
    seed: 42,
    validate: true,
  })
  assert.ok(sqlRes.sql.includes('INSERT INTO "users"'))
  assert.ok(sqlRes.sql.includes('INSERT INTO "orders"'))
  assert.equal(sqlRes.summary.totalRowsEmitted, 16)
})

test('inspect, inspectFile, and emitPolicy never leak raw PII', () => {
  const csvData =
    'user_id,email,tier\n' +
    '1001,secret.person@private-corp.internal,pro\n' +
    '1002,other.person@private-corp.internal,free\n'

  const stats = inspect(csvData, { format: 'csv', showTopValues: true })
  assert.equal(stats.rowsScanned, 2)
  assert.equal(stats.hasPii, true)
  const serialized = JSON.stringify(stats)
  assert.ok(!serialized.includes('secret.person@private-corp.internal'))
  assert.ok(!serialized.includes('other.person@private-corp.internal'))

  const tierCol = stats.columns.find((c) => c.name === 'tier')
  assert.equal(tierCol.detectedPii, undefined)
  assert.ok(Array.isArray(tierCol.topValues))

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mocksmith-node-'))
  try {
    const csvPath = path.join(tmpDir, 'users.csv')
    fs.writeFileSync(csvPath, csvData, 'utf8')
    const fileStats = inspectFile(csvPath)
    assert.equal(fileStats.format, 'csv')
    assert.equal(fileStats.hasPii, true)
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }

  const policy = emitPolicy(csvData, { alias: 'users' })
  assert.ok(policy.includes('version = 1'))
  assert.ok(!policy.includes('secret.person@private-corp.internal'))
})

test('validate supports arrays, typed CSV, privacy-safe errors, and rejects NaN/Infinity', () => {
  const records = generate(SAMPLE_SCHEMA, { rows: 4, seed: 11 })
  const ok = validate(SAMPLE_SCHEMA, records)
  assert.equal(ok.valid, true)
  assert.equal(ok.recordsChecked, 4)
  assert.equal(ok.violationCount, 0)
  assert.equal(ok.truncated, false)

  const bad = [
    {
      id: 'SECRET-BAD-ID',
      email: 'leak@private.internal',
      amount: -10,
      status: 'SECRET_STATUS',
    },
  ]
  const res = validate(SAMPLE_SCHEMA, bad, { maxErrors: 2 })
  assert.equal(res.valid, false)
  assert.ok(res.violationCount >= 3)
  assert.equal(res.violations.length, 2)
  assert.equal(res.truncated, true)
  const serialized = JSON.stringify(res)
  assert.ok(!serialized.includes('SECRET-BAD-ID'))
  assert.ok(!serialized.includes('SECRET_STATUS'))

  const csvSchema = JSON.stringify({
    type: 'object',
    required: ['id', 'active'],
    properties: {
      id: { type: 'integer', minimum: 1 },
      active: { type: 'boolean' },
    },
  })
  const csvRes = validate(csvSchema, 'id,active\n10,true\n20,false\n')
  assert.equal(csvRes.valid, true)
  assert.equal(csvRes.recordsChecked, 2)

  assert.throws(
    () => validate(SAMPLE_SCHEMA, [{ amount: Number.NaN }]),
    /MOCKSMITH_INVALID_ARGUMENT/,
  )
  assert.throws(
    () => validate(SAMPLE_SCHEMA, [{ amount: Number.POSITIVE_INFINITY }]),
    /MOCKSMITH_INVALID_ARGUMENT/,
  )
})

test('Anonymizer preserves cross-dataset joins with Buffer and Uint8Array salts', () => {
  const policyToml = `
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
`
  assert.throws(
    () => new Anonymizer(policyToml, { salt: Buffer.from('short') }),
    /MOCKSMITH_POLICY_ERROR/,
  )
  assert.throws(() => new Anonymizer(policyToml), /MOCKSMITH_POLICY_ERROR/)

  const anon = new Anonymizer(policyToml, {
    salt: Buffer.from(STRONG_SALT),
    verifyUnique: true,
  })
  const plan = anon.planColumns('users', ['id', 'email', 'secret_col'])
  assert.deepEqual(
    plan.map((p) => p.strategy),
    ['pseudonymize', 'pseudonymize', 'drop'],
  )

  const users = anon.anonymizeRecords('users', [
    { id: 101, email: 'alice@private.internal', secret_col: 'DROP_ME' },
    { id: 202, email: 'bob@private.internal', secret_col: 'DROP_ME' },
  ])
  const orders = anon.anonymizeRecords('orders', [
    { order_id: 1, user_id: 101 },
    { order_id: 2, user_id: 202 },
    { order_id: 3, user_id: 101 },
  ])
  assert.equal(orders.records[0].user_id, users.records[0].id)
  assert.equal(orders.records[1].user_id, users.records[1].id)
  assert.equal(orders.records[2].user_id, users.records[0].id)
  assert.ok(!('secret_col' in users.records[0]))

  const csvOut = anon.anonymizeText(
    'users',
    'id,email,secret_col\n101,alice@private.internal,DROP_ME\n',
    { inputFormat: 'csv', outputFormat: 'csv' },
  )
  assert.equal(csvOut.output.split('\n')[0], 'id,email')
  assert.ok(!csvOut.output.includes('DROP_ME'))
  assert.ok(!csvOut.output.includes('alice@private.internal'))
})

test('one-shot anonymizeRecords and anonymizeText auto mode and guards', () => {
  const records = [
    { id: 1, email: 'real.user@private.internal', tier: 'pro' },
    { id: 2, email: 'other.user@private.internal', tier: 'free' },
  ]
  const res = anonymizeRecords(records, {
    alias: 'users',
    auto: true,
    salt: STRONG_SALT,
  })
  assert.equal(res.records.length, 2)
  assert.notEqual(res.records[0].email, 'real.user@private.internal')
  assert.equal(res.records[0].tier, 'pro')
  assert.ok(res.warnings.some((w) => w.includes('heuristics')))

  const textRes = anonymizeText('id,email,tier\n1,real.user@private.internal,pro\n', {
    alias: 'users',
    auto: true,
    salt: STRONG_SALT,
  })
  assert.ok(!textRes.output.includes('real.user@private.internal'))

  assert.throws(
    () => anonymizeRecords(records),
    /MOCKSMITH_INVALID_ARGUMENT/,
  )
  assert.throws(
    () => anonymizeText('id\n1\n'),
    /MOCKSMITH_INVALID_ARGUMENT/,
  )
  assert.throws(
    () => anonymizeRecords(records, { auto: false }),
    /MOCKSMITH_INVALID_ARGUMENT/,
  )
  assert.throws(
    () => anonymizeRecords(records, { policyToml: 'version = 1', auto: true }),
    /MOCKSMITH_INVALID_ARGUMENT/,
  )
  assert.throws(
    () => anonymizeRecords([123], { auto: true, salt: STRONG_SALT }),
    /MOCKSMITH_INVALID_ARGUMENT/,
  )
  assert.throws(
    () => inspect('id,id\n1,2\n', { format: 'csv' }),
    /MOCKSMITH_DATA_PARSE_ERROR/,
  )
  const nullStats = inspect('last_name,note\nNull,\nSmith,ok\n', { format: 'csv' })
  assert.equal(nullStats.columns.find((c) => c.name === 'last_name').nullCount, 0)
  assert.equal(nullStats.columns.find((c) => c.name === 'note').nullCount, 1)
})

test('FPE strategy and empirical distribution modes', () => {
  const policy = `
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
`
  assert.throws(() => new Anonymizer(policy), /MOCKSMITH_POLICY_ERROR/)

  const anon = new Anonymizer(policy, { salt: STRONG_SALT })
  const u = anon.anonymizeRecords('users', [{ acct: '123-456-789' }]).records[0].acct
  const o = anon.anonymizeRecords('orders', [{ acct: '123456789' }]).records[0].acct
  assert.equal(u.replace(/[^0-9]/g, ''), o)
  assert.notEqual(o, '123456789')

  const lines = ['amount,tier']
  for (let i = 0; i < 100; i += 1) {
    const amt = i < 90 ? 10 + (i % 10) : 950
    const tier = i < 85 ? 'free' : 'pro'
    lines.push(`${amt},${tier}`)
  }
  const csvSample = `${lines.join('\n')}\n`

  const stats = inspect(csvSample, { format: 'csv' })
  const amtCol = stats.columns.find((c) => c.name === 'amount')
  assert.ok(amtCol.quantiles && amtCol.quantiles.p50 <= 20)

  const emp = generate(csvSample, {
    schemaType: 'csv',
    rows: 300,
    seed: 7,
    distribution: 'empirical',
  })
  const medEmp = emp.map((r) => r.amount).sort((a, b) => a - b)[150]
  assert.ok(medEmp <= 30)

  const uni = generate(csvSample, {
    schemaType: 'csv',
    rows: 300,
    seed: 7,
    distribution: 'uniform',
  })
  const medUni = uni.map((r) => r.amount).sort((a, b) => a - b)[150]
  assert.ok(medUni > 300)

  assert.throws(
    () =>
      generate('{"type":"object","properties":{"x":{"type":"integer"}}}', {
        distribution: 'empirical',
      }),
    /MOCKSMITH_INVALID_ARGUMENT/,
  )
})
