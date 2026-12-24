# Contributing to `mocksmith`

Contributions are welcome! Please read the guidelines below before opening a pull request.

## Development Setup

### Rust (`mocksmith-core`, `mocksmith-cli`, `mocksmith-mcp`, & `bindings/wasm`)
Requires Rust `1.85+` (Edition 2024) and the `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`):
```bash
cargo fmt --all -- --check
cargo fmt --manifest-path bindings/wasm/Cargo.toml -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --no-default-features --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --no-default-features
cargo test -p mocksmith-core --features parquet
cargo check -p mocksmith-core --no-default-features --target wasm32-unknown-unknown
cargo check --manifest-path bindings/wasm/Cargo.toml --target wasm32-unknown-unknown
cargo clippy --manifest-path bindings/wasm/Cargo.toml --target wasm32-unknown-unknown -- -D warnings
cargo test --manifest-path bindings/wasm/Cargo.toml
```

### Python Bindings (`bindings/python`)
Requires Python `3.9+` and `maturin`:
```bash
cd bindings/python
python3 -m venv .venv && source .venv/bin/activate
pip install maturin pytest
maturin develop --release
pytest -v
```

### Node.js Bindings (`bindings/node`)
Requires Node.js `18+`:
```bash
cd bindings/node
npm ci
npm run build
npm test
```

## Pull Request Guidelines

- Keep PRs focused on a single concern and include unit/integration tests for new behavior or bug fixes.
- Preserve `mocksmith`'s privacy invariants: error messages and `inspect` reports must never echo raw dataset values, and salt material must remain zeroized and redacted.
- Update relevant documentation (`README.md`, `docs/`, `skills/mocksmith/`, `CHANGELOG.md`) when user-visible behavior changes.
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`).

## License

By contributing to `mocksmith`, you agree that your contributions will be dual-licensed under `MIT OR Apache-2.0`, matching [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
