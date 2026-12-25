# Releasing & Publishing `mocksmith`

Releases are automated by [`.github/workflows/release.yml`](../.github/workflows/release.yml) whenever a `v*` tag is pushed to GitHub (and can be dry-run anytime via **Actions → Release → Run workflow**).

## Published Packages

| Channel | Package(s) | Install Command |
| :--- | :--- | :--- |
| **GitHub Releases** | `mocksmith` + `mocksmith-mcp` binaries (Linux x64/arm64, macOS arm64/x64, Windows x64) + `SHA256SUMS.txt` | `cargo binstall mocksmith-cli mocksmith-mcp` |
| **crates.io** | `mocksmith-core`, `mocksmith-cli`, `mocksmith-mcp` | `cargo install mocksmith-cli mocksmith-mcp` |
| **PyPI** | `mocksmith-rs` (`import mocksmith_rs`) | `pip install mocksmith-rs` |
| **npm** | `@jasonli0226/mocksmith` (+ 5 platform packages) | `npm install @jasonli0226/mocksmith` |

---

## One-Time Registry Setup

Create three GitHub Actions environments under **Settings → Environments**: `crates-io`, `pypi`, and `npm`.

### 1. PyPI (OIDC Trusted Publishing — Zero Tokens)
1. Sign in to [pypi.org](https://pypi.org) → **Your account → Publishing → Add a new pending publisher**.
2. Fill in:
   - **PyPI Project Name:** `mocksmith-rs`
   - **Owner:** `jasonli0226`
   - **Repository name:** `mocksmith`
   - **Workflow name:** `release.yml`
   - **Environment name:** `pypi`

### 2. crates.io (One-Time Bootstrap, Then OIDC Trusted Publishing)
crates.io requires a crate to exist before enabling Trusted Publishing:
1. Generate a temporary crates.io API token (`publish-new` + `publish-update`) at [crates.io/settings/tokens](https://crates.io/settings/tokens), add it as secret `CARGO_REGISTRY_TOKEN` in the `crates-io` GitHub Environment (or run `cargo publish -p mocksmith-core`, wait 20s, then `cargo publish -p mocksmith-cli` and `cargo publish -p mocksmith-mcp` locally once).
2. After the first release succeeds, open each crate's **Settings → Trusted Publishing** on crates.io (`mocksmith-core`, `mocksmith-cli`, `mocksmith-mcp`) and add:
   - **Publisher:** GitHub
   - **Repository:** `jasonli0226/mocksmith`
   - **Workflow filename:** `release.yml`
   - **Environment:** `crates-io`
3. Revoke the temporary token on crates.io and delete `CARGO_REGISTRY_TOKEN` from the `crates-io` environment. Subsequent releases authenticate automatically via `rust-lang/crates-io-auth-action@v1`.

### 3. npm (`@jasonli0226/mocksmith`)
1. On [npmjs.com](https://www.npmjs.com), ensure your scope matches `@jasonli0226`.
2. Create a **Granular Access Token** with **Read and write** access to **Packages and scopes → All packages** (with **Bypass 2FA** enabled for CI automation) and save it as secret `NPM_TOKEN` in the `npm` GitHub Environment.
   *(Once published, you can optionally switch each package on npmjs.com to npm Trusted Publishing for GitHub Actions and remove `NPM_TOKEN`.)*

---

## Cutting a Release

1. Bump versions in sync across:
   - `Cargo.toml` (`[workspace.package].version`)
   - `crates/mocksmith-cli/Cargo.toml` & `crates/mocksmith-mcp/Cargo.toml` (`mocksmith-core` version)
   - `bindings/python/{Cargo.toml,pyproject.toml,tests/test_mocksmith.py}`
   - `bindings/node/{Cargo.toml,package.json,package-lock.json,test/mocksmith.test.mjs}`
   - `bindings/wasm/Cargo.toml`
   - `README.md` version badge and `CHANGELOG.md`
2. Merge the release PR to `main` once CI is green.
3. Tag and push `main`:
   ```bash
   git tag -a vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   ```
4. `.github/workflows/release.yml` automatically builds all 5 platforms, attaches tarballs + `SHA256SUMS.txt` to the GitHub Release, and publishes to crates.io, PyPI, and npm.
