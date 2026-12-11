use crate::analyzer::{scan_workspace, ScanOptions};
use crate::config::GardawgConfig;
use crate::gate::run_unified_gate;
use crate::physics::{all_profiles, builtin_profiles, evaluate_payload, resolve_profile};
use crate::sarif::CheckReport;
use crate::verify::{run_verify, VerifyOptions};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub async fn run_mcp_stdio(workspace: PathBuf, custom_profiles: Option<PathBuf>) -> anyhow::Result<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();
    let mut lines = stdin.lines();

    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                stdout.write_all(err.to_string().as_bytes()).await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req["method"].as_str().unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(json!({}));

        let result = match method {
            "initialize" => Ok(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "gardawg", "version": env!("CARGO_PKG_VERSION") }
            })),
            "notifications/initialized" => continue,
                        "tools/list" => Ok(json!({
                "tools": [
                    {
                        "name": "list_link_profiles",
                        "title": "List Physical-Layer Link Profiles",
                        "description": "Retrieve all available physical-layer RF and serial link profiles (including built-in profiles such as lora-sf12, ble-1m, wifi-24g-congested, leo-sat, and uart-9600, plus any licensed custom profiles) along with their bandwidth, MTU, latency, and bit-error-rate parameters. Use this tool when you need valid profile IDs or physical link specifications before calling evaluate_payload, check, or verify_runtime.",
                        "annotations": {
                            "title": "List Physical-Layer Link Profiles",
                            "readOnlyHint": true,
                            "destructiveHint": false,
                            "idempotentHint": true,
                            "openWorldHint": false
                        },
                        "inputSchema": {
                            "type": "object",
                            "properties": {},
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "evaluate_payload",
                        "title": "Evaluate Payload Link Budget",
                        "description": "Calculate physical-layer link budget metrics—including Shannon channel capacity ceiling, protocol goodput, MTU fragmentation count, safe maximum payload byte limit, airtime, and bit-error-rate (BER) packet loss—for a given payload size and transmission frequency. Use this before designing wire framing or serialization formats to verify that message sizes fit within link constraints; do not use this to scan source code files (use check instead).",
                        "annotations": {
                            "title": "Evaluate Payload Link Budget",
                            "readOnlyHint": true,
                            "destructiveHint": false,
                            "idempotentHint": true,
                            "openWorldHint": false
                        },
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "profile": {
                                    "type": "string",
                                    "description": "Physical link profile identifier (for example: lora-sf12, ble-1m, wifi-24g-congested, leo-sat, or uart-9600). Call list_link_profiles to discover all valid IDs."
                                },
                                "payload_bytes": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "description": "Application payload size in bytes to transmit per packet (must be at least 1 byte)."
                                },
                                "hz": {
                                    "type": "number",
                                    "minimum": 0.001,
                                    "description": "Packet transmission rate in Hertz (packets per second, minimum 0.001 Hz)."
                                }
                            },
                            "required": ["profile", "payload_bytes", "hz"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "check",
                        "title": "Run AST & Link-Aware Static Analysis",
                        "description": "Scan source code files (Python, Rust, TypeScript, JavaScript, C, and C++/Arduino) using single-pass deterministic AST guardrails, physical-layer link rules, and optional external compiler or linter gates, returning structured findings and SARIF-compatible diagnostics. Use this after creating or editing code to catch missing timeouts, swallowed errors, money floats, hardcoded secrets, and link-budget violations without executing the program.",
                        "annotations": {
                            "title": "Run AST & Link-Aware Static Analysis",
                            "readOnlyHint": true,
                            "destructiveHint": false,
                            "idempotentHint": true,
                            "openWorldHint": false
                        },
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": {
                                    "type": "string",
                                    "description": "Optional relative file path or subdirectory within the workspace to scan. Omit to scan the entire project."
                                },
                                "profile": {
                                    "type": "string",
                                    "description": "Optional RF or serial link profile ID (for example: lora-sf12, ble-1m, wifi-24g-congested, leo-sat, or uart-9600) used to enforce loop-send batching, framing, and timeout rules."
                                },
                                "hz": {
                                    "type": "number",
                                    "default": 10.0,
                                    "minimum": 0.001,
                                    "description": "Assumed transmit rate in Hertz used when evaluating physical-layer link rules (minimum 0.001 Hz, defaults to 10.0 Hz)."
                                },
                                "ast_only": {
                                    "type": "boolean",
                                    "default": false,
                                    "description": "When true, run only built-in deterministic AST rules and skip external compiler or linter subprocess gates (defaults to false)."
                                },
                                "pedantic": {
                                    "type": "boolean",
                                    "default": false,
                                    "description": "When true, enable stricter pedantic static-analysis rules in addition to default quality gates (defaults to false)."
                                }
                            },
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "verify_runtime",
                        "title": "Verify Runtime Through Chaos Proxy",
                        "description": "Execute a local command inside an isolated, time-bounded loopback impairment and chaos proxy that simulates packet loss, jitter, bandwidth caps, and latency for a target link profile, returning structured runtime diagnostics and pass/fail telemetry. Use this to smoke-test networked or serial client behavior under realistic link degradation; use check instead for static code analysis without execution.",
                        "annotations": {
                            "title": "Verify Runtime Through Chaos Proxy",
                            "readOnlyHint": false,
                            "destructiveHint": false,
                            "idempotentHint": false,
                            "openWorldHint": false
                        },
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "command": {
                                    "type": "string",
                                    "description": "Local shell command to launch the target application or test harness (for example: 'python app.py')."
                                },
                                "profile": {
                                    "type": "string",
                                    "description": "Optional physical link profile ID (for example: lora-sf12 or ble-1m) defining latency, jitter, bandwidth, and loss parameters."
                                },
                                "upstream": {
                                    "type": "string",
                                    "description": "Optional upstream target host and port to forward proxied traffic to (for example: '127.0.0.1:8080')."
                                },
                                "probe_path": {
                                    "type": "string",
                                    "description": "Optional HTTP endpoint path to actively probe through the impairment proxy during the test (for example: '/health')."
                                },
                                "duration_secs": {
                                    "type": "integer",
                                    "default": 4,
                                    "minimum": 1,
                                    "description": "Maximum duration in seconds to run the smoke test before terminating the process and collecting diagnostics (defaults to 4 seconds)."
                                },
                                "udp": {
                                    "type": "boolean",
                                    "default": false,
                                    "description": "When true, route traffic over a UDP impairment proxy instead of TCP/HTTP (defaults to false)."
                                }
                            },
                            "required": ["command"],
                            "additionalProperties": false
                        }
                    }                    ,
                    {
                        "name": "audit_payload",
                        "title": "Audit Entropy & Structure of Binary Payload",
                        "description": "Run clean-room NIST SP 800-90B/22 entropy/statistical gates, multi-stride QFT periodicity sweep, and lag-k autocorrelation on raw bytes (via file path, hex, or base64), with optional XOR-collapse diff against a second payload to detect nonce reuse.",
                        "annotations": {
                            "title": "Audit Entropy & Structure of Binary Payload",
                            "readOnlyHint": true,
                            "destructiveHint": false,
                            "idempotentHint": true,
                            "openWorldHint": false
                        },
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string", "description": "Relative file path inside workspace to audit." },
                                "hex": { "type": "string", "description": "Hex-encoded payload bytes." },
                                "base64": { "type": "string", "description": "Base64-encoded payload bytes." },
                                "diff_path": { "type": "string", "description": "Optional second file path for XOR-collapse/NMI diff." },
                                "diff_hex": { "type": "string", "description": "Optional second hex payload for XOR-collapse/NMI diff." },
                                "diff_base64": { "type": "string", "description": "Optional second base64 payload for XOR-collapse/NMI diff." },
                                "policy": { "type": "string", "enum": ["default", "pqc-key-material", "csprng-stream", "ml-kem-ciphertext", "rf-telemetry-trace", "firmware-image"], "default": "default", "description": "Audit threshold policy profile." }
                            },
                            "additionalProperties": false
                        }
                    }
                ]
            })),
            "tools/call" => handle_tool_call(&workspace, custom_profiles.as_deref(), &params).await,
            _ => Err((-32601, format!("Method not found: {method}"))),
        };

        if let Some(id) = id {
            let resp = match result {
                Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
                Err((code, msg)) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg } }),
            };
            stdout.write_all(resp.to_string().as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

async fn handle_tool_call(
    workspace: &PathBuf,
    custom_profiles: Option<&std::path::Path>,
    params: &Value,
) -> Result<Value, (i32, String)> {
    let tool_name = params["name"].as_str().unwrap_or("");
    let args = &params["arguments"];

    match tool_name {
        "list_link_profiles" => {
            let profs = all_profiles(custom_profiles).unwrap_or_else(|_| builtin_profiles());
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&profs).unwrap_or_default() }]
            }))
        }

        "evaluate_payload" => {
            let pid = args["profile"].as_str().unwrap_or("lora-sf12");
            let bytes = args["payload_bytes"].as_u64().unwrap_or(32) as usize;
            let hz = args["hz"].as_f64().unwrap_or(1.0);
            if !hz.is_finite() || hz < 0.001 {
                return Ok(json!({
                    "isError": true,
                    "content": [{ "type": "text", "text": "Invalid 'hz': must be a finite number >= 0.001." }]
                }));
            }
            match resolve_profile(pid, custom_profiles) {
                Ok(prof) => {
                    let rep = evaluate_payload(&prof, bytes, hz);
                    let out = json!({
                        "recommended_max_app_bytes": prof.max_payload_bytes,
                        "conservative_app_bytes": prof.recommended_app_payload_bytes(),
                        "mtu_bytes": prof.max_payload_bytes,
                        "header_overhead_bytes": prof.header_overhead_bytes,
                        "report": rep
                    });
                    Ok(json!({
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&out).unwrap_or_default() }]
                    }))
                }
                Err(e) => Ok(json!({
                    "isError": true,
                    "content": [{ "type": "text", "text": e }]
                })),
            }
        }

        "check" | "gardawg_check" => {
            let target = args["path"]
                .as_str()
                .map(|p| workspace.join(p))
                .unwrap_or_else(|| workspace.clone());
            let cfg = GardawgConfig::load(workspace, None).unwrap_or_default();
            let pedantic = args["pedantic"].as_bool().unwrap_or(false);
            let ast_only = args["ast_only"].as_bool().unwrap_or(false);
            let hz = args["hz"].as_f64().unwrap_or(cfg.link.assumed_hz);

            let profile_id = args["profile"]
                .as_str()
                .map(|s| s.to_string())
                .or_else(|| if cfg.link.enabled { cfg.link.profile.clone() } else { None });

            let resolved_profile = match profile_id.as_deref() {
                Some(pid) => match resolve_profile(pid, custom_profiles) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        return Ok(json!({
                            "isError": true,
                            "content": [{ "type": "text", "text": e }]
                        }));
                    }
                },
                None => None,
            };

            let scan = scan_workspace(
                &target,
                &ScanOptions {
                    exclude: &cfg.ast.exclude,
                    link_profile: resolved_profile.as_ref(),
                    assumed_hz: hz,
                    pedantic,
                },
            )
            .map_err(|e| (-32603, e.to_string()))?;

            let mut findings = scan.findings;
            if !ast_only && target.is_dir() {
                findings.extend(
                    run_unified_gate(&target, &cfg.gate, pedantic)
                        .await
                        .unwrap_or_default(),
                );
            }

            findings.retain(|f| cfg.is_rule_enabled(&f.rule_id));
            let mut seen = HashSet::new();
            findings.retain(|f| {
                seen.insert((
                    f.rule_id.clone(),
                    f.file.clone(),
                    f.start_line,
                    f.start_col,
                    f.message.clone(),
                ))
            });

            let payload_results = if let Some(ref prof) = resolved_profile {
                crate::budgets::evaluate_payload_checks_with_limits(
                    prof,
                    &cfg.link.payload_checks,
                    cfg.link.max_loss_pct,
                    cfg.link.max_airtime_ms,
                )
            } else {
                vec![]
            };
            let link_failures_count = payload_results.iter().filter(|p| !p.passed).count();
            let passed = findings.is_empty() && link_failures_count == 0;

            let report = CheckReport {
                passed,
                files_scanned: scan.files_scanned,
                rules_evaluated: scan.rules_evaluated,
                profile: resolved_profile.map(|p| p.id.to_string()),
                pedantic,
                suppressed_by_baseline: 0,
                link_failures_count,
                findings_count: findings.len() + link_failures_count,
                findings,
                payload_results,
            };

            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&report).unwrap_or_default() }]
            }))
        }

        "verify_runtime" | "smoke_test" => {
            let cmd = args["command"].as_str().unwrap_or("").trim().to_string();
            if cmd.is_empty() {
                return Ok(json!({
                    "isError": true,
                    "content": [{ "type": "text", "text": "Provide a non-empty 'command' string." }]
                }));
            }
            let cfg = GardawgConfig::load(workspace, None).unwrap_or_default();
            let opts = VerifyOptions {
                listen: None,
                command: cmd,
                profile: args["profile"].as_str().map(|s| s.to_string()),
                custom_profiles: custom_profiles.map(|p| p.to_path_buf()),
                upstream: args["upstream"].as_str().map(|s| s.to_string()),
                probe_path: args["probe_path"].as_str().map(|s| s.to_string()),
                duration_secs: args["duration_secs"].as_u64().unwrap_or(4),
                seed: cfg.resilience.seed,
                drop_rate: cfg.resilience.drop_rate,
                rate_429: cfg.resilience.rate_429,
                max_jitter_ms: cfg.resilience.max_jitter_ms,
                udp: args["udp"].as_bool().unwrap_or(false),
            };
            match run_verify(workspace, opts).await {
                Ok(report) => Ok(json!({
                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&report).unwrap_or_default() }]
                })),
                Err(e) => Ok(json!({
                    "isError": true,
                    "content": [{ "type": "text", "text": e.to_string() }]
                })),
            }
        }

                "audit_payload" => {
            let load_bytes = |p: Option<&str>, h: Option<&str>, b: Option<&str>| -> Result<Vec<u8>, String> {
                if let Some(rel) = p {
                    std::fs::read(workspace.join(rel)).map_err(|e| format!("failed to read {rel}: {e}"))
                } else if let Some(hx) = h {
                    crate::audit::decode_hex(hx)
                } else if let Some(b64) = b {
                    crate::audit::decode_base64(b64)
                } else {
                    Err("provide one of 'path', 'hex', or 'base64'".into())
                }
            };
            let data = match load_bytes(args["path"].as_str(), args["hex"].as_str(), args["base64"].as_str()) {
                Ok(d) => d,
                Err(e) => return Ok(json!({ "isError": true, "content": [{ "type": "text", "text": e }] })),
            };
            let has_diff = args["diff_path"].is_string() || args["diff_hex"].is_string() || args["diff_base64"].is_string();
            if has_diff {
                let other = match load_bytes(args["diff_path"].as_str(), args["diff_hex"].as_str(), args["diff_base64"].as_str()) {
                    Ok(d) => d,
                    Err(e) => return Ok(json!({ "isError": true, "content": [{ "type": "text", "text": e }] })),
                };
                let pol = match crate::audit::AuditPolicy::parse(args["policy"].as_str().unwrap_or("default")) { Ok(p) => p, Err(e) => return Ok(json!({ "isError": true, "content": [{ "type": "text", "text": e }] })) };
                let diff = crate::audit::audit_diff_with_policy(&data, &other, pol);
                Ok(json!({
                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&diff).unwrap_or_default() }]
                }))
            } else {
                let pol = match crate::audit::AuditPolicy::parse(args["policy"].as_str().unwrap_or("default")) { Ok(p) => p, Err(e) => return Ok(json!({ "isError": true, "content": [{ "type": "text", "text": e }] })) };
                let rep = crate::audit::audit_with_policy(&data, pol);
                Ok(json!({
                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&rep).unwrap_or_default() }]
                }))
            }
        }
_ => Err((-32601, format!("Unknown tool: {tool_name}"))),
    }
}
