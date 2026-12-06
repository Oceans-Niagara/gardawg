# Releasing Gardawg

A release touches five places. Do them in this order; each step depends on the one before.

1. **Bump the open repo.** Set the new version in `Cargo.toml` (package version and the `gardawg-core` dependency version) and in `crates/gardawg-core/Cargo.toml`. Run `cargo test --workspace` and `cargo publish -p gardawg-core --dry-run`, then commit with `Cargo.lock`. The publish steps in `release.yml` ignore "already published" errors, so a release without a version bump silently publishes nothing.
2. **Tag the open repo.** `git push`, then `git tag vX.Y.Z` and `git push origin vX.Y.Z`. The workflow builds binaries, creates the public release, publishes `gardawg-core` and then `gardawg` to crates.io, and updates the MCP Registry.
3. **Release gardawg-pro.** In the private repo, set the same version and the `gardawg-core` dependency, run `cargo update -p gardawg-core` and `cargo build`, then commit, push, and tag `vX.Y.Z`. Its workflow uploads the `gardawg-pro-*` assets to the public release created in step 2, so the open tag must exist first.
4. **Refresh the WASM bench.** Run `wasm-pack build wasm-sandbox --target web --out-dir ../target/wasm-pkg`, copy the output into `docs/pkg` here and into `see-your-data/pkg` in the `oceans-niagara.github.io` repo, and push both.
5. **Update the GitHub Action.** In `gardawg-action`, download the four release binaries, compute their SHA-256 with `Get-FileHash`, replace the checksum rows and the pinned version in `action.yml`, test on a throwaway branch of `gardawg-zephyr-demo`, and tag `vX.Y.Z`.

## Moving the floating `v1` tag

`v1` is a floating major tag. When you ship a new action version, move it with `git tag -f v1` and `git push -f origin v1`, so workflows using `@v1` pick it up. Keep the immutable `v1.x.y` tags, and test before moving `v1`, because the force-push changes every consumer at once.

## Where drift happens

- The action only accepts the version whose checksums it pins.
- The web bench only updates when the WASM is rebuilt and copied to both places.
- Pro lags the open core until it is re-tagged.