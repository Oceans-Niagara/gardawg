# Security Policy

## Supported versions

Security fixes are made against the latest release (currently 0.5.x). Please reproduce on the latest release before reporting.

## Reporting a vulnerability

Please do not open a public issue for security problems.

Use GitHub private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**
(https://github.com/Oceans-Niagara/gardawg/security/advisories/new).

Please include the version, platform, the input or command that triggers the problem, and the impact you expect.

What to expect:
- Acknowledgement within 5 business days.
- A fix or mitigation plan, and a coordinated disclosure date, agreed with you. We aim to disclose within 90 days.
- Credit in the advisory if you want it.

## Scope

In scope: `gardawg-core`, the `gardawg` CLI, the stdio MCP server, the WASM sandbox, the GitHub Action, and the released binaries (including `gardawg-pro-*` assets published on this repo's Releases page).

Out of scope:
- Audit verdicts that are statistically wrong on a given input. `gardawg audit` is a triage tool with a calibrated false-fail rate of about 1%, not a certification. Report those as ordinary issues.
- Findings that need an already-compromised machine or build environment.