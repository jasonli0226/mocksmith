# mocksmith (WebAssembly / `wasm-bindgen`)

Pure in-memory WebAssembly bindings for [`mocksmith-core`](../../crates/mocksmith-core), built without Rayon or filesystem dependencies so they run cleanly in browsers, Web Workers, Cloudflare Workers, and Deno.

## Building

```bash
# Check wasm32-unknown-unknown target compilation
cargo check --manifest-path bindings/wasm/Cargo.toml --target wasm32-unknown-unknown

# Package with wasm-pack (optional)
wasm-pack build bindings/wasm --target bundler
```

## Exported API

All functions operate strictly on in-memory strings and JS objects (zero filesystem I/O):

- `version(): string`
- `generate(schema: string, options?: GenerateOptions): Array<Record<string, unknown>>`
- `generateRelational(ddl: string, options?: RelationalGenerateOptions)`
- `generateSql(ddl: string, options?: SqlGenerateOptions)`
- `inspect(content: string, options?: InspectOptions)`
- `emitPolicy(content: string, options?: EmitPolicyOptions): string`
- `validate(schema: string, data: string, options?: ValidateOptions)`
- `new WasmAnonymizer(policyToml: string, options?: AnonymizerOptions)`
  - `planColumns(alias: string, columns: string[])`
  - `anonymizeRecords(alias: string, records: Array<Record<string, unknown>>)`
  - `anonymizeText(alias: string, content: string, options?: AnonymizeTextOptions)`
  - `totalCollisionsRepaired(): bigint`
  - `warnings: string[]`

## Notes

- `mocksmith-wasm` compiles `mocksmith-core` with `default-features = false` (sequential execution, no `rayon`, no Apache Arrow/Parquet).
- `strategy = "fpe"` (NIST SP 800-38G FF1-AES256) and `strategy = "pseudonymize"` require a `salt` (`Uint8Array` of >= 32 high-entropy bytes).
- Empirical `GenerationHints` extracted internally from sample datasets retain non-PII categorical labels solely for weighted sampling; `inspect()` never returns raw categorical labels unless `showTopValues: true` is explicitly passed on non-PII columns.

## License

Dual-licensed under `MIT OR Apache-2.0`.
