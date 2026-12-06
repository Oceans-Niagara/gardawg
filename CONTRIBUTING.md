# Contributing

Thanks for helping improve Gardawg.

## Before you start

- Open an issue first for anything larger than a small fix, so we can agree on the approach.
- Security problems go through the process in SECURITY.md, not public issues.

## Build and test

Run the full test suite with:

    cargo test --workspace

For the WASM package, build `wasm-sandbox/` with `wasm-pack`.

## Guidelines

- `crates/gardawg-core/src/audit.rs` must stay pure `std` + `serde` so it remains WASM-safe. Do not add dependencies to it without discussion.
- Changes to the audit engine must keep the calibration tests passing, including the detection-power table in `crates/gardawg-core/tests/calibration.rs`.
- Add or update tests for behavior changes, and keep `cargo test --workspace` green.
- Keep commits focused, with a clear message.

## License

By submitting a contribution you agree it is licensed under the Apache License 2.0, the same as this project.