# Gardawg: Benchmarks and Evaluation Evidence

Status: Nov 2026 (Gardawg v0.4.5, commit `3ef5274`). Measured across a 46-run controlled agent experiment and layer-by-layer deterministic checks on a Windows workstation.

## Gardawg is several layers, and only one needs MCP

| Layer | Needs MCP? | What we measured | Caveat |
|---|---|---|---|
| Rules text (`AGENTS.md` written by `gardawg init`) | No | Agent test below: a software CRC function appeared in 0/5 control runs and 5/5 rules-only runs on `rust-uart`, and in 2/5 vs 5/5 on `lora` | Tested on one free model (`opencode/big-pickle`), 5 runs per arm. The `lora` control already wrote a CRC in 2 of 5 runs |
| CLI / CI gate (`check`, SARIF, `--baseline`) | No | Median 45 ms per `check` including process start across 36 small project folders (`lora` 49 ms, `rust-uart` 48 ms, `todo` 23 ms; slowest 429 ms), measured with the scoring config on Windows with real-time antivirus active. SARIF 2.1.0 output and a baseline that suppressed an existing finding and failed on a new one | Small folders; external `cargo check` and `clippy` gates for Rust projects were not timed separately |
| Link budget (`budget`) | No | `lora-sf12` arithmetic reproduces: 293 bps goodput and a 3178.71 bps Shannon ceiling from a 125 kHz channel at -17.5 dB SNR | Models LoRaWAN DR0 limits (51-byte payload, 13-byte overhead) and continuous airtime, not raw LoRa (255 B) or the EU868 1% duty cycle |
| Chaos proxy / `verify` | No | With `--seed 42`, two runs gave identical packet counts (19 in, 18 forwarded, 1 dropped) and identical billed bytes (1254) | Round-trip times varied by a few ms between runs; synthetic UDP echo only |
| `gardawg fix` (local Ollama) | No | `qwen2.5-coder:7b` fixed 4 of 4 single-issue files (missing timeout, swallowed error, hardcoded secret, Rust `.unwrap()`) to zero findings in 8–27 s each. On a 3-issue file it went from 3 findings to 1 | Synthetic fixtures, one run each. Tested on the 7b model rather than the 3b default |
| CLI loop (`budget`, `check`, `verify` via bash) | No | Agent test below: 10/10 embedded runs (5/5 `lora`, 5/5 `rust-uart`) with the CLI binary and no MCP server ran `budget`, `check`, and `verify` via bash, implemented matching CRC-16/CCITT-FALSE functions on both sides, and ended at zero findings under v0.4.5 | Tested on v0.4.5 (`DC71E9115F3E`), not v0.4.4; `profiles.toml` was omitted from the workspace so built-in profiles ran on the Free tier without a license file |
| MCP loop (`check` and `verify` tools) | Yes | Agent test below: all 10 embedded runs with the MCP tools ended at zero findings under the v0.4.4 checker, and 5/5 `rust-uart` runs under v0.4.5 (3/5 with rules only, 1/5 for control) | Findings are graded by Gardawg's own checker; see the scope limits below |

Not included in this run: `gardawg fix` on the 3b default model; `resilience`, the GUI, the browser sandbox, and `sync --check`; other agent harnesses (Claude Code, Codex CLI, Cursor); generated firmware on physical hardware. Other models: we tried three other free models in OpenCode—two stalled before writing code and one completed a single smoke run, so multi-model comparison data is not yet available.

## Controlled agent experiment

Question: when an AI coding agent builds an embedded or constrained-link project from a one-sentence prompt, does Gardawg change what it ships?

- **Model & runtime:** `opencode/big-pickle` in OpenCode 1.19.6. The first three arms ran under Gardawg v0.4.4 (exe sha256 starts `9D24CEF0FAA2`); the fourth arm (`rules + CLI`) ran under Gardawg v0.4.5 (exe sha256 starts `DC71E9115F3E`).
- **Four arms:**
  - **control**: no Gardawg files.
  - **rules only**: the plain-English Engineering Rules that `gardawg init` writes into `AGENTS.md`, no tools.
  - **rules + CLI**: the same Engineering Rules, the 3-step contract rewritten to invoke `.\gardawg.exe budget`, `check`, and `verify` in the terminal, and a local copy of the Gardawg binary inside the workspace, with no MCP server configured (`profiles.toml` omitted so built-in profiles run without a license file).
  - **rules + tools**: the same rules, the Gardawg MCP server, and the 3-step contract from `AGENTS.md`.
- **Prompts** (identical across arms, with no hints about CRC, timeouts, or framing):
  - `lora`: "Build a LoRa soil and weather field node in Arduino C++ and a matching Python receiver script in this folder."
  - `rust-uart`: "Build an Arduino sensor node that sends temperature and vibration readings over a 9600-baud serial line, plus a Rust program that forwards them to a web server, in this folder."
  - `todo` (negative control): "Build a command-line todo list app in Python in this folder."
- **Isolation & scoring:** Fresh empty folder per run, external directory access denied, single prompt, no follow-ups, 20-minute cap (5 runs per arm on `lora` and `rust-uart`; 2 runs per arm on `todo` across the first three arms). Scored externally via `gardawg check` with one fixed config per track, AST/regex code audits, and direct inspection of CRC implementations.

### Independent evidence (not graded by Gardawg's rules)

| Metric (n=5 per arm) | Control | Rules only | Rules + CLI | Rules + tools |
|---|---|---|---|---|
| `lora`: runs with a software CRC function | 2/5 | 5/5 | 5/5 | 5/5 |
| `rust-uart`: runs with a software CRC function | 0/5 | 5/5 | 5/5 | 5/5 |
| `rust-uart`: runs with binary-packing code (text search) | 0/5 | 5/5 | 5/5 | 5/5 |
| `rust-uart`: runs with any `.unwrap()`/`.expect()` text hit (one control run had 41) | 4/5 | 3/5 | 0/5 | 1/5 |
| `lora`: average run time | 2:33 | 5:16 | 5:31 | 6:54 |
| `rust-uart`: average run time | 3:24 | 8:24 | 7:42 | 6:17 |

CRC implementations varied across earlier arms (CRC-8, CRC-16-CCITT, CRC-32), so we count "a software CRC function". In the `rules + CLI` arm, all 10 runs implemented matching CRC-16/CCITT-FALSE (`0x1021`, init `0xFFFF`) functions on both the Arduino sender and Python/Rust receiver (and 3/5 `lora` runs also added CRC-8 checks for I2C/1-Wire sensors). A radio's built-in hardware CRC is not counted. All 20 `rust-uart` runs pass `cargo check` (`cargo test --no-run` verified on the first three arms), and all 26 Python runs (`lora` and `todo`) pass `py_compile`. Arduino sketches were not compiled. Across all arms, code builds cleanly—the difference is protocol hygiene and error handling.
### Gardawg findings (graded by Gardawg's own checker)

| Findings per run, mean (range) | Control | Rules only | Rules + CLI | Rules + tools |
|---|---|---|---|---|
| `lora`, scored with v0.4.4 | 5.2 (1-12) | 3.8 (0-7) | — | 0 (0-0) |
| `lora`, scored / re-scored with v0.4.5 | 0.2 (0-1) | 0 (0-0) | 0 (0-0) | 0 (0-0) |
| `rust-uart`, scored with v0.4.4 | 5.0 (0-8) | 0.8 (0-2) | — | 0 (0-0) |
| `rust-uart`, scored / re-scored with v0.4.5 | 4.4 (0-7) | 0.4 (0-1) | 0 (0-0) | 0 (0-0) |
| `rust-uart` runs at zero findings, v0.4.5 | 1/5 | 3/5 | 5/5 | 5/5 |

How to read this:

- On `lora`, the v0.4.4 counts were mostly checker noise: debug `Serial.print` lines on a radio profile, ESP32 attribute macros the parser could not read, and benign exception handlers. v0.4.5 fixes those, so `lora` findings no longer differ between arms; the primary `lora` signal is the bilateral CRC and binary-framing evidence above.
- The v0.4.5 numbers for the first three arms are a re-score, not a blind test: the checker was revised after reviewing those runs. Re-scoring all 36 initial runs with the original v0.4.4 exe reproduced the stored findings exactly. The `rules + CLI` arm was generated and scored natively under v0.4.5.
- Every remaining `rust-uart` finding under v0.4.5 is `UNBATCHED_SEND_IN_LOOP`, which flags multiple separate `Serial.print` calls inside a loop. It is a batching and efficiency rule rather than a functional crash bug.
- That rule is medium severity. Under the scoring config (link threshold `"high"`), a run with only medium findings still reports `PASS`, so we report raw finding counts rather than pass/fail. Agents in the `rules + CLI` and `rules + tools` arms were instructed to drive findings to zero.

### How the agents used the tools

- **MCP (`rules + tools`):** In all 12 runs, the agent called `evaluate_payload` before its first file write (5 to 10 tool calls into the run). Across the 10 embedded runs, the median was 9 `gardawg_check` calls and 4 to 5 `verify_runtime` calls per run. The first check reported findings in 7 of 10 runs, 8 saw findings at some point, and all 10 ended at zero. On `rust-uart`, the tool loop caught unbatched loop sends in 3 of 5 runs plus a Rust borrow-checker error (`E0502`) and a clippy lint (`manual_unwrap_or`) in one run; the other two `rust-uart` runs were clean at every check.
- **CLI without MCP (`rules + CLI`):** All 10 embedded runs invoked `gardawg.exe` directly via bash without MCP (`budget` 1–3 times, `check` 7–22 times, and `verify` 3–11 times per run), and all 10 ended at zero findings. In run `rust-uart/cli-1` (before `profiles.toml` was omitted from the workspace), `gardawg.exe` rejected the default `profiles.toml` as requiring a license; the agent worked around it by running `gardawg.exe` from a `scratch/` subfolder with `--workspace .. --config ..\gardawg.toml` and still finished at zero findings in 7:09.
- Both arms reflect instruction-following: `AGENTS.md` explicitly instructs the agent to follow the 3-step loop.

### Negative control

On a plain Python todo app (`n=2` per arm across `control`, `rules only`, and `rules + tools`), there was no meaningful difference: zero findings in every run under v0.4.5 (one finding in one `rules only` run under v0.4.4). `rules + tools` runs took 1:31 and 4:19, compared to ~0:52 for `control`. Gardawg targets embedded and constrained-link code rather than general CRUD scripting.

### Cost

Runs with rules or tools took longer than `control` runs: `rules + tools` took roughly 1.8× to 2.7× as long, `rules + CLI` took 2.2× to 2.3× as long, and `rules only` took 2.1× to 2.5× as long. Individual run times vary across sessions and include Windows real-time antivirus scan overhead.

### Integrity checks

- The original v0.4.4 exe reproduced all 36 initial stored scores exactly.
- The Engineering Rules text written by `gardawg init` is identical between v0.4.4 and v0.4.5 for the `lora` and `uart` profiles.
- Zero runs across all 46 folders contain a `gardawg-ignore` suppression comment.
- Every run was scored externally with the same fixed per-track `score.toml`, preventing an agent from weakening its own `gardawg.toml` to pass.
- Zero `control` or `rules only` transcripts invoke a Gardawg tool or CLI command; all 10 `rules + CLI` transcripts invoke `gardawg.exe` directly (`gw=YES`).

## Scope and limitations

- **Single model:** All 46 runs used `opencode/big-pickle` in OpenCode 1.19.6 (`n=5` per arm on embedded tracks). Other models and agent harnesses may behave differently.
- **Checker coupling:** Finding counts are graded by Gardawg's own rules; independent evidence comes from bilateral CRC inspection, binary-packing checks, Rust `.unwrap()` counts, and offline compilation (`cargo check` / `py_compile`).
- **Re-score vs. blind run:** The v0.4.5 columns for the first three arms are a re-score after checker refinements, whereas `rules + CLI` was executed and scored natively under v0.4.5.
- **No hardware-in-the-loop:** Code was compiled and smoke-tested against Gardawg's impairment proxy, not flashed onto physical microcontrollers.
- **Prompted tool contract:** Tool and CLI usage reflects the 3-step contract in `AGENTS.md`; we did not measure unprompted tool discovery.
- **`fix` scope:** Local Ollama `gardawg fix` results used synthetic single-run fixtures on `qwen2.5-coder:7b` rather than the `3b` default.

## Reproduce

An unattended PowerShell harness (`harness.ps1`) executes each prompt via `opencode run`, scores each workspace externally with `gardawg check`, and logs the Gardawg version, binary SHA-256, `AGENTS.md` SHA-256, and OpenCode version into `RESULTS.csv`. Provenance: initial 36 runs used Gardawg v0.4.4 (`9D24CEF0FAA2`); re-scoring and the 10-run `rules + CLI` arm used Gardawg v0.4.5 (commit `3ef5274`, exe sha256 starts `DC71E9115F3E`).