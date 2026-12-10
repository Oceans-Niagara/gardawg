# Gardawg <img src="docs/assets/dawg.png" alt="Gardawg" height="44" align="absmiddle" />

**Offline static safety checks, physical-layer link budgets, entropy triage, and a rootless chaos proxy for embedded C/C++, edge gateways, and constrained links.**

[![crates.io](https://img.shields.io/crates/v/gardawg.svg)](https://crates.io/crates/gardawg) [![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)

Gardawg is a single offline-first Rust binary (plus stdio MCP server) by [Oceans Niagara, LLC](https://oceansniagara.com) built for embedded C/C++, Zephyr, and edge-gateway teams (with full AST support for Python, Rust, TypeScript, and JS). Zero cloud calls, zero LLM dependency, and zero code leaving your machine:

- **Multi-language & embedded static analysis (40 rules):** Catches leaked file/socket handles, unchecked `memcpy`/`malloc`, missing socket timeouts, blocking I/O in RTOS/async tasks, unbatched loop sends, JSON bloat, and `sizeof`/array MTU overflows before you flash.
- **Rootless userspace chaos proxy (`proxy` / `verify`):** Seeded TCP/UDP/HTTP impairment proxy with directional drop/latency stats for testing retries and timeouts on Windows, macOS, Linux, or CI—no `sudo` or `tc netem` required.
- **Offline binary & entropy triage (`audit`):** Clean-room NIST SP 800-90B (7 estimators) + SP 800-22 battery, multi-stride QFT periodicity sweeps, lag-k autocorrelation, and XOR-collapse nonce-reuse diffs (`--diff`).
- **Deterministic AI agent guardrails (`mcp`):** Exposes link budgets, AST checks, and proxy smoke tests over MCP so coding agents stop blowing past MTU, timing, and safety constraints.

CI is free on public repositories; private CI uses an offline-verified Ed25519 license key.

- **Website & licensing:** https://oceansniagara.com/gardawg
- **Interactive link sandbox:** https://oceans-niagara.github.io/gardawg/sandbox.html
- **Entropy & PQC triage bench:** https://oceansniagara.com/see-your-data/

## What It Catches (40 Rules)

* **C/C++ memory & resource safety (`GR004`–`GR007`):** Intra-function `fopen`/`open`/`socket`/`accept` leaks on early return, `memcpy`/`memmove` without `sizeof(dst)` or bounds checks, `malloc`/`calloc`/`realloc` without `NULL` checks, `strcpy`/`sprintf`/`gets`/`system`, ignored critical C returns, empty error branches, and `assert()` in non-test builds.
* **Network & RTOS timing (`GR002`, `BLOCKING_IO_IN_ASYNC`, `TIMEOUT_BELOW_LINK_LATENCY`):** C/C++ `recv`/`recvfrom`/`connect` without socket or `poll`/`select` timeouts, timeouts shorter than physical link latency, and blocking sleep/sync I/O inside async or RTOS tasks.
* **Physical link budgets & loop sends (`budget`, `--link`):** First-order analytical airtime, Shannon ceiling, MTU fragmentation, BER loss, and daily fair-use limits; `--link` catches `JSON_IN_LOOP`, `UNBATCHED_SEND_IN_LOOP`, `UNFRAMED_LOSSY_PAYLOAD`, and C/C++ `MTU_EXCEEDED_PAYLOAD` via `sizeof`/array inference.
* **Entropy, periodicity & nonce reuse (`audit`):** Clean-room NIST SP 800-90B/22 triage, QFT multi-stride sweep, lag-1..32 autocorrelation, and XOR-collapse `--diff` (`gardawg audit --format sarif`).
* **Chaos, verify & SARIF (`proxy`, `verify`):** Reproducible seeded TCP/UDP/HTTP impairment proxies with directional drop reporting and OASIS SARIF 2.1.0 output (`--format sarif`).

<details>
<summary>Additional multi-language, secret, and hygiene rules (Python / Rust / TypeScript / JS)</summary>

* **`GR000` Syntax & stray fences:** Parse errors and stray Markdown code fences across C, C++, Rust, Python, TypeScript, and JavaScript without invoking external compilers.
* **`GR001` Precision floats:** Flags `float`/`f32`/`f64`/`number` on sensitive quantity or currency identifiers (Python, Rust, TS, JS).
* **`GR002`–`GR003` Client timeouts & idempotency:** Flags `reqwest`, `requests`, `httpx`, `socket.socket()`, `HTTPServer`, `fetch`, and `axios` without explicit timeouts, plus mutating POST calls missing idempotency headers.
* **`GR004`–`GR007` Safety, secrets & stubs:** Swallowed `catch`/`except: pass`, non-atomic state writes, hardcoded secrets (`AKIA`, `ghp_`, private keys), `eval`/`exec`/`shell=True`, `todo!()`/`NotImplementedError`, and non-test Rust `.unwrap()`/`.expect()`.

Run `gardawg rules` to list all 40 rules.
</details>

`init` detects your stack and generates `gardawg.toml`, `AGENTS.md`, `.mcp.json`, and `opencode.json`. Re-sync them after editing `gardawg.toml` with `gardawg sync`.

## See It in CI

[gardawg-zephyr-demo](https://github.com/Oceans-Niagara/gardawg-zephyr-demo) is a small public Zephyr-style C project with a missing socket timeout and a LoRa payload overflow. The free Gardawg binary passes on `main` and blocks [PR #2](https://github.com/Oceans-Niagara/gardawg-zephyr-demo/pull/2), with no license needed on a public repo.
## Install & Multi-Project Quickstart

**Prebuilt binaries (no Rust required):** download from [GitHub Releases](https://github.com/Oceans-Niagara/gardawg/releases/latest). The open binaries are free, including CI on public repositories. Commercial `gardawg-pro-*` binaries (private CI, desktop GUI) are on the same releases page.

| OS | Binary |
|---|---|
| Windows | `gardawg-windows-x86_64.exe` |
| macOS (Apple Silicon) | `gardawg-macos-arm64` |
| macOS (Intel) | `gardawg-macos-x86_64` |
| Linux (x86_64) | `gardawg-linux-x86_64` |

### Option 1: Global `PATH` Install (Recommended for Multiple Repos)

Run `gardawg install` (alias `install-path`) to copy the binary + adjacent `gardawg.lic` into `%LOCALAPPDATA%\Programs\gardawg` (Windows) or `~/.local/bin` (macOS/Linux) and add it to your user `PATH` - or move `gardawg.exe` + `gardawg.lic` there manually:

```powershell
# Windows (PowerShell)
.\gardawg-windows-x86_64.exe install

# In ANY repo root (new terminal):
gardawg init --link
gardawg check --format text
```

```bash
# macOS / Linux
chmod +x ./gardawg-macos-arm64
./gardawg-macos-arm64 install
gardawg init --link
```

`init --link` defaults to `wifi-24g-congested` (for general networked apps). Pass `--link-profile ble-1m` or `--link-profile lora-sf12` for constrained RF/serial links, or edit `[link] profile = "..."` in `gardawg.toml` anytime.

### Option 2: Point at Any Project Without Modifying `PATH` (`-w`)

```powershell
.\gardawg-windows-x86_64.exe -w C:\path\to\project init --link
```

`init` automatically writes the binary's full path into `.mcp.json` and `opencode.json`, so MCP works from your AI tools even without `gardawg` on `PATH`.

## Build from Source & Core Commands

```bash
cargo install gardawg

gardawg check --format sarif
gardawg audit payload.bin --policy pqc-key-material --format sarif
gardawg budget --profile lora-sf12 --bytes 64 --hz 10
gardawg proxy --listen 127.0.0.1:9000 --target 127.0.0.1:9001 --profile ble-1m --seed 42
gardawg verify --profile wifi-24g-congested --udp --listen 127.0.0.1:9000 --upstream 127.0.0.1:9001 --cmd "python client.py"
gardawg mcp
```

## Free vs Pro

| | Free (Apache-2.0) | Pro / Team / Enterprise |
|---|---|---|
| Core CLI: `check`, `audit`, `budget`, `proxy`, `verify`, `fix`, `mcp`, `init`, `install` | Yes | Yes |
| Built-in RF/serial profiles, standard SARIF | Yes | Yes |
| CI on public / open-source repos | Unlimited | Unlimited |
| CI on private repos | No | Team and Enterprise (Pro is local workstations only) |
| Desktop GUI, `resilience`, `sync --check`, custom `profiles.toml`, `[agents].custom_rules`, `--baseline`, `--profile-matrix`, org-stamped SARIF | No | Yes, by tier (see Licensing below) |

Pro binaries are named `gardawg-pro-*` (headless) and `gardawg-pro-gui-*` (desktop dashboard) on the [releases page](https://github.com/Oceans-Niagara/gardawg/releases/latest). They are inert without a license: pass `--license-key`, set `GARDAWG_LICENSE_KEY`, or place `gardawg.lic` next to the binary. Keys are verified offline with Ed25519, so air-gapped CI works.

```powershell
# Desktop GUI: standalone simulator, or live UDP impairment proxy with real-time plots
.\gardawg-pro-gui-windows-x86_64.exe
.\gardawg-pro-gui-windows-x86_64.exe gui --udp --listen 127.0.0.1:9000 --target 127.0.0.1:9001 --profile ble-1m

# Fault-injection suite (requires schemathesis on PATH, or [resilience] keploy_cmd)
gardawg resilience --openapi openapi.yaml
```
## Entropy & Payload Audit

`gardawg audit` triages raw keys, nonces, firmware captures, and telemetry dumps for weak PRNGs, periodic leaks, and reused nonces. It runs fully offline, and the same engine powers the [in-browser bench](https://oceansniagara.com/see-your-data/). Input can be a file, `--hex`, `--base64`, or `--stdin`.

```bash
gardawg audit session-key.bin --policy pqc-key-material --format text
gardawg audit ct1.bin --diff ct2.bin            # XOR-collapse: reused nonce / two-time pad
gardawg audit capture.bin --format sarif --output audit.sarif
```

- **Gates:** size-tiered (under 64 B, 64 B-1 KB, 1-125 KB, 125 KB and up): NIST SP 800-90B min-entropy suite (`mcv`, `collision`, `t_tuple`, `lrs`, `compression`, `multi_mmc`, and `lz78y`, gated automatically by required sample size with skipped estimators listed in `skipped_gates`), the SP 800-22 battery (monobit, block frequency, runs, longest run, DFT), a multi-stride QFT periodicity sweep, and lag-1..32 autocorrelation. All p-values are Holm-Bonferroni corrected as one family.
- **Policies:** `default`, `pqc-key-material`, `csprng-stream`, `ml-kem-ciphertext`, `rf-telemetry-trace`.
- **Exit code:** 1 on Fail; add `--fail-on-inconclusive` to also gate inputs too small for a verdict (under 64 B).

**What a verdict means:** this is statistical triage, not a certified NIST SP 800-90B/22 entropy-source validation. A Pass means nothing was detected at that sample size; it cannot prove a seed is secure, because strong-generator output from a weak seed looks random. By design (`p_alpha = 0.01`, or `0.005` on `rf-telemetry-trace`), clean CSPRNG output has a ~1% family false-alarm rate from 64 B to 125 KB—treat isolated single-gate borderlines accordingly. `policy.pq_margin` is informational triage only and is omitted outside `pqc-key-material` (and on `--diff` XOR audits, which report `xor_sha256`, `input_a_sha256`, and `input_b_sha256`). Estimators skipped for insufficient sample size are listed explicitly in `skipped_gates`.

**Large inputs:** the two FFT-based checks (the SP 800-22 DFT gate and the 1D peak-bin check inside the stride sweep) analyze the leading power-of-two block of bits, capped at 2^18 bits (32 KB) and 2^16 bits (8 KB) respectively. The other gates read the full input, apart from trailing partial blocks. Whenever an FFT window is shorter than the input, the gate note in the report states how many bits were analyzed.

### Detection Power (Measured)

Empirical fail rates across sample sizes (`cargo test --release -p gardawg-core --test calibration detection_power_table -- --ignored --nocapture`):

| Input / Weakness | 64 B | 256 B | 1 KB | 4 KB | 16 KB | 125 KB | Primary Gate(s) |
|---|---|---|---|---|---|---|---|
| **CSPRNG (`ChaCha20Rng`, false-fail)** | 0.8% | - | 0.4% | - | 1.3% | 1.0% | Holm-Bonferroni family (`p_alpha = 0.01`) |
| **51%-biased bitstream (`P(1) = 0.51`)** | - | - | 9.5% | 61.0% | 100% | 100% | `nist22.monobit`, `nist22.runs`, `qft.stride_sweep` |
| **55%-biased bitstream (`P(1) = 0.55`)** | - | 90.0% | 100% | 100% | - | - | `nist22.monobit`, `nist22.runs`, `qft.stride_sweep` |
| **7-bit LFSR (period = 127 bits)** | 0.0% | 100% | 100% | 100% | - | - | `nist22.dft`, `qft.stride_sweep` |
| **11-bit LFSR (period = 2,047 bits)** | - | 100% | 100% | 100% | 100% | - | `nist22.dft`, `qft.stride_sweep` (`>= 16 KB`) |
| **5% partial nonce reuse (`--diff`, ASCII)** | - | - | 17.0% | 85.0% | - | - | `nist22.block_freq`, `qft.stride_sweep` |
| **10% partial nonce reuse (`--diff`, ASCII)** | - | - | 84.0% | 100% | - | - | `nist22.block_freq`, `qft.stride_sweep`, `nist22.monobit` |
| **25%+ partial nonce reuse (`--diff`, ASCII)** | - | - | 100% | 100% | - | - | `nist22.block_freq`, `nist22.monobit`, `serial.lag_autocorr`, `qft.stride_sweep` |

### In CI (GitHub Action)

The [Gardawg Audit action](https://github.com/Oceans-Niagara/gardawg-action) runs `gardawg audit` on a file in CI. It verifies a pinned checksum, uploads SARIF to code scanning, and fails the job on a Fail verdict. The file never leaves the runner.

```yaml
- uses: Oceans-Niagara/gardawg-action@v1
  with:
    path: captures/session-key.bin
    policy: pqc-key-material
```
## AI Agents (MCP) & Local Models

Gardawg itself is 100% offline - your host coding CLI (OpenCode, Claude Code, Cursor, Windsurf, etc.) chooses which LLM runs.

* **Primary Workflow - Agentic MCP Guardrails (`AGENTS.md` + `.mcp.json` / `opencode.json`):** `gardawg init` wires Gardawg's stdio MCP server into your project and writes a 3-step `AGENTS.md` contract (`evaluate_payload` -> `gardawg_check` -> `verify_runtime`). Pair it with OpenCode's built-in models or any tool-capable coding model so your agent checks link budgets before designing frames, fixes AST findings after every edit, and smoke-tests through the impairment proxy automatically.
* **100% Local Ollama in `opencode.json`:** `gardawg init` includes a commented Ollama `"provider"` template (`http://127.0.0.1:11434/v1` with `"tool_call": true`) in `opencode.json` so you can uncomment it with any tool-capable `ollama list` tag.
* **Lightweight CLI Repair Helper (`gardawg fix`):** for localized single-file fixes (such as adding missing `timeout=` arguments or moving hardcoded secrets to `os.environ`) using small local Ollama models (1.5B-3B) without full agentic overhead:

```bash
gardawg fix --model ollama/qwen2.5-coder:3b
gardawg fix --model ollama/qwen2.5-coder:1.5b --file src/client.py --dry-run
```
## Tools

When run as an MCP server (`gardawg mcp`), Gardawg exposes the following five tools to AI coding agents:

### `list_link_profiles`
List physical-layer RF/serial link profiles (`lora-sf12`, `ble-1m`, `wifi-24g-congested`, `leo-sat`, `uart-9600`, plus licensed custom profiles).
- **Parameters:** None

### `evaluate_payload`
**Step 1 (Budget first):** Compute Shannon ceiling, protocol goodput, MTU fragmentation, safe byte limit, and BER loss before writing wire framing code.
- `profile` *(string, required)*: Physical link profile ID (e.g., `lora-sf12`, `ble-1m`, `wifi-24g-congested`, `leo-sat`, `uart-9600`).
- `payload_bytes` *(integer, required)*: Payload size in bytes (minimum `1`).
- `hz` *(number, required)*: Transmit rate in Hz (minimum `0.001`).

### `check`
**Step 2 (Check every edit):** Run unified single-pass AST + physical-layer link rules + external compiler/linter gate *(alias: `gardawg_check`)*.
- `path` *(string, optional)*: Subpath or file to scan.
- `profile` *(string, optional)*: RF/serial link profile ID (e.g., `lora-sf12`).
- `hz` *(number, optional, default `10.0`)*: Assumed transmit rate in Hz.
- `ast_only` *(boolean, optional, default `false`)*: Run only AST rules without external compiler/linter gates.
- `pedantic` *(boolean, optional, default `false`)*: Enable pedantic rule checks.

### `verify_runtime`
**Step 3 (Verify runtime):** Run an automated black-box smoke test through the impairment/chaos proxy and return structured runtime diagnostics *(alias: `smoke_test`)*.
- `command` *(string, required)*: Shell command to run (e.g., `"python app.py"`).
- `profile` *(string, optional)*: Physical link profile ID (e.g., `lora-sf12`, `ble-1m`).
- `upstream` *(string, optional)*: Target `host:port` to proxy to (e.g., `127.0.0.1:8080`).
- `probe_path` *(string, optional)*: HTTP path to probe through the chaos proxy (e.g., `/health`).
- `duration_secs` *(integer, optional, default `4`)*: Duration of the smoke test in seconds.
- `udp` *(boolean, optional, default `false`)*: Use UDP proxy mode instead of TCP/HTTP.

> **Security note:** Unlike the other four read-only MCP tools, `verify_runtime` intentionally omits `readOnlyHint: true` because it executes the provided `command` in a local shell alongside the loopback proxy. Sandbox the workspace/process if exposing `gardawg mcp` to untrusted agents. (On Windows, `proxy` enables a 1 ms multimedia timer period during runs to avoid ~15.6 ms OS sleep quantization, and reports drops by direction.)



### `audit_payload`
**Binary & entropy triage:** Run clean-room NIST SP 800-90B/22 entropy gates, multi-stride QFT periodicity sweep, and lag-k autocorrelation on raw bytes, with optional XOR-collapse diff to catch reused nonces.
- `path` *(string, optional)*: Relative file path inside workspace.
- `hex` *(string, optional)*: Hex-encoded payload bytes.
- `base64` *(string, optional)*: Base64-encoded payload bytes.
- `diff_path` / `diff_hex` / `diff_base64` *(string, optional)*: Second payload for XOR-collapse/NMI diff.
- `policy` *(string, optional, default `"default"`)*: Threshold profile (`default`, `pqc-key-material`, `csprng-stream`, `ml-kem-ciphertext`, `rf-telemetry-trace`).

See [BENCHMARKS.md](BENCHMARKS.md) for latency measurements (`45 ms` median `check`) and an early 46-run pilot agent evaluation (small samples) (`0/5` -> `5/5` bilateral CRC-16/CCITT-FALSE and binary framing on constrained UART/LoRa tasks).

### Licensing & Commercial Editions

Gardawg is open-core. The core CLI and engine in this repository are licensed under **Apache-2.0** and are free to use, including in CI on public/open-source repositories.

Commercial editions (**Pro**, **Team**, and **Enterprise**) unlock additional local and CI capabilities using **offline Ed25519-signed license keys (`LG1...`)** verified locally with zero network calls:

* **Free (Apache-2.0):** Core CLI, AST rules, quality gates, `gardawg audit` entropy/periodicity triage, SARIF output, built-in link profiles, seeded proxy/chaos/verify, `gardawg fix --model ollama/<tag>`, stdio MCP server, and browser sandbox.
* **Pro (Local Workstations):** Adds `gardawg resilience`, custom `profiles.toml`, local `--baseline` ratchet, and `gardawg-pro-gui` desktop dashboard with CSV/JSON export (`ci_allowed: false`).
* **Team (Up to 6 Seats + CI):** Adds CI/CD runner authorization (`ci_allowed: true`), `gardawg sync --check` config drift gate, `[agents].custom_rules` enforcement, and offline 90-day contributor cap (`<= 6` non-bot committers via `git shortlog`).
* **Enterprise (Unlimited Seats & CI):** Adds unlimited developers & CI runners (`max_seats: null`), multi-profile matrix sweeps (`gardawg check --profile-matrix ble-1m,wifi-24g-congested,lora-sf12`), and organization-stamped SARIF audit headers (`Licensed to <Org> - Enterprise`).

See [oceansniagara.com/gardawg](https://oceansniagara.com/gardawg) for current pricing and licensing details.

**License Lookup Order (first match wins):**
1. `--license-key <key-or-path>`
2. `GARDAWG_LICENSE_KEY` (or `LINKGUARD_LICENSE`) environment variable
3. `./gardawg.lic` (or `./linkguard.lic`) in the current working directory
4. `<exe_dir>/gardawg.lic` (or `<exe_dir>/linkguard.lic`) next to the `gardawg` binary (global fallback across all repos)
5. `%APPDATA%\gardawg\license.lic` (Windows) or `~/.config/gardawg/license.lic` (macOS/Linux)

Verify anytime with `gardawg license`.

---

© 2026 Oceans Niagara, LLC • connect@oceansniagara.com

MCP Registry: `mcp-name: io.github.Oceans-Niagara/gardawg`
