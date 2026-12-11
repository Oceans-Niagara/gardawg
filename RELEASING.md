# Releasing Gardawg

A release touches the open repo, `oceans-niagara.github.io`, `gardawg-pro`, `gardawg-action`, and `gardawg-check-action`. Use the automated scripts in `scripts/` so versions, WASM bundles, `Cargo.lock`, and SHA-256 pins stay in sync.

## Quick Release (`scripts/release.ps1`)

During development, run the ~5-second pre-flight anytime:

~~~powershell
.\scripts\verify-sandboxes.ps1
~~~

When ready to cut `X.Y.Z`:

~~~powershell
.\scripts\release.ps1 -Version X.Y.Z -DryRun   # optional preview
.\scripts\release.ps1 -Version X.Y.Z           # live release
~~~

`release.ps1` is idempotent (safe to re-run if CI stalls or times out) and executes in order:

1. **Rebuild & sync WASM:** Runs `wasm-pack build wasm-sandbox --target web --out-dir ../target/wasm-pkg`, removes `wasm-pack`'s `.gitignore`, and copies the bundle into `docs/pkg` and `oceans-niagara.github.io/see-your-data/pkg`.
2. **Bump, verify, and tag the open repo:** Updates `Cargo.toml` (package + `gardawg-core` dep) and `crates/gardawg-core/Cargo.toml`, runs `scripts/verify-sandboxes.ps1` (`cargo test --workspace`, `.wasm`/`.js` SHA-256 parity, HTML/JS DOM ID parity) plus `cargo check --workspace --locked`, commits/pushes `oceans-niagara.github.io` and `gardawg`, and pushes `vX.Y.Z`.
   - `gardawg/.github/workflows/release.yml` runs a fail-fast `verify-version` job matching `${GITHUB_REF_NAME#v}` against both `Cargo.toml` files before building the 4 open binaries, uploading `SHA256SUMS`, publishing `gardawg-core` + `gardawg` to crates.io, and updating the MCP Registry.
3. **Wait for release artifacts & crates.io:** Polls the public `vX.Y.Z` GitHub Release for `SHA256SUMS` and `crates.io` for `gardawg-core` `X.Y.Z`.
4. **Release `gardawg-pro`:** Updates `gardawg-pro/Cargo.toml`, retries `cargo update -p gardawg-core` until the sparse index resolves `X.Y.Z`, runs fast `cargo check --workspace` and `cargo check --features gui` (skipping heavy local `--release`/GUI builds), commits, pushes, and tags `vX.Y.Z`. Its CI attaches the 8 `gardawg-pro-*` and `gardawg-pro-gui-*` assets asynchronously to the public release from step 2.
5. **Update `gardawg-action` & `gardawg-check-action` + floating `v1` tags:** Parses the 4 binary hashes from `SHA256SUMS`, updates `action.yml` and `README.md` in both action repos, commits, tags each repo's next immutable `v1.x.0`, and force-moves `v1`.
6. **Post-release checks:** Confirm all 13 assets (`4` open, `4` pro, `4` pro-gui, `SHA256SUMS`) appear on the `vX.Y.Z` release once `gardawg-pro` CI finishes, and re-run `gardawg-zephyr-demo` CI against `@v1`.

## Moving the floating `v1` tag

`v1` is a floating major tag on both `gardawg-action` and `gardawg-check-action`. Immutable `v1.x.y` tags stay pinned for users who want exact versions, while `git tag -f v1 && git push -f origin v1` updates every `@v1` consumer (including `gardawg-zephyr-demo`).

## Guardrails against drift

- **`verify-version` job (CI):** Blocks releases if a `vX.Y.Z` tag doesn't match `Cargo.toml` and `crates/gardawg-core/Cargo.toml`.
- **`scripts/verify-sandboxes.ps1`:** Fails if `docs/pkg` and `oceans-niagara.github.io/see-your-data/pkg` diverge or if JS references missing HTML DOM IDs.
- **`SHA256SUMS` pinning:** `gardawg-action` and `gardawg-check-action` only run versions whose hashes are pinned in their `action.yml`.
- **Re-running stalled CI jobs:** Both release workflows use `fail-fast: false`; re-running failed jobs in GitHub Actions is safe, and re-running `release.ps1 -Version X.Y.Z` resumes cleanly.