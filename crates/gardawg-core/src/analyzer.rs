use crate::physics::{evaluate_payload, LinkProfile};
use crate::sarif::{Finding, Severity};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct RuleInfo {
    pub id: &'static str,
    pub category: &'static str,
    pub languages: &'static str,
    pub summary: &'static str,
}

pub const RULE_CATALOG: &[RuleInfo] = &[
    RuleInfo { id: "GR000-SYNTAX-ERROR", category: "Syntax", languages: "py,rs,c,cpp,ts,js", summary: "Parse/syntax errors and stray Markdown code fences" },
    RuleInfo { id: "GR001-FLOAT-MONEY-PY", category: "Correctness", languages: "py", summary: "Python float used on money/quantity identifiers" },
    RuleInfo { id: "GR001-FLOAT-MONEY-RUST", category: "Correctness", languages: "rs", summary: "Rust f32/f64 used on money/quantity identifiers" },
    RuleInfo { id: "GR001-FLOAT-MONEY-TS", category: "Correctness", languages: "ts", summary: "TypeScript number used on money/quantity identifiers" },
    RuleInfo { id: "GR001-FLOAT-MONEY-JS", category: "Correctness", languages: "js", summary: "JavaScript float/literal used on money/quantity identifiers" },
    RuleInfo { id: "GR002-MISSING-TIMEOUT-PY", category: "Reliability", languages: "py", summary: "Python requests/urllib calls without explicit timeout" },
    RuleInfo { id: "GR002-MISSING-TIMEOUT-HTTPX", category: "Reliability", languages: "py", summary: "Python httpx calls without explicit timeout" },
    RuleInfo { id: "GR002-MISSING-TIMEOUT-PY-SOCKET", category: "Reliability", languages: "py", summary: "Python socket.socket() without settimeout()" },
    RuleInfo { id: "GR002-MISSING-TIMEOUT-PY-HTTPSERVER", category: "Reliability", languages: "py", summary: "Python HTTPServer without timeout" },
    RuleInfo { id: "GR002-MISSING-TIMEOUT-RUST", category: "Reliability", languages: "rs", summary: "Rust reqwest client calls without timeout" },
    RuleInfo { id: "GR002-MISSING-TIMEOUT-CPP", category: "Reliability", languages: "c,cpp", summary: "C/C++ recv/recvfrom/connect without socket or poll/select timeout" },
    RuleInfo { id: "GR002-MISSING-TIMEOUT-TS", category: "Reliability", languages: "ts", summary: "TypeScript fetch/axios calls without timeout/AbortSignal" },
    RuleInfo { id: "GR002-MISSING-TIMEOUT-JS", category: "Reliability", languages: "js", summary: "JavaScript fetch/axios calls without timeout/AbortSignal" },
    RuleInfo { id: "GR003-IDEMPOTENCY", category: "Reliability", languages: "py,ts,js", summary: "Mutating HTTP POST calls missing idempotency key headers" },
    RuleInfo { id: "GR004-SWALLOWED-ERR", category: "Error Handling", languages: "py,rs,c,cpp,ts,js", summary: "Empty catch/except blocks and swallowed error handlers" },
    RuleInfo { id: "GR004-NON-ATOMIC-WRITE", category: "Durability", languages: "py", summary: "State/JSON file writes without atomic temporary-file replace" },
    RuleInfo { id: "GR004-IGNORED-RETURN-CPP", category: "Error Handling", languages: "c,cpp", summary: "Ignored return codes on critical C/C++ I/O and system calls" },
    RuleInfo { id: "GR004-EMPTY-ERROR-BRANCH-CPP", category: "Error Handling", languages: "c,cpp", summary: "Empty C/C++ if/else branch leaving error/control path silent" },
    RuleInfo { id: "GR004-RESOURCE-LEAK-CPP", category: "Resource Safety", languages: "c,cpp", summary: "Intra-function fopen/open/socket/accept handle leaked or unclosed on early return" },
    RuleInfo { id: "GR005-STUB", category: "Completeness", languages: "py,rs,ts,js", summary: "todo!(), unimplemented!(), and NotImplementedError stubs" },
    RuleInfo { id: "GR005-AI-COMMENT-PLACEHOLDER", category: "Completeness", languages: "all", summary: "PLACEHOLDER comments left in source" },
    RuleInfo { id: "GR005-AI-COMMENT-TODO", category: "Completeness", languages: "all", summary: "TODO/FIXME comments (pedantic mode)" },
    RuleInfo { id: "GR005-STUB-BODY-CPP", category: "Completeness", languages: "c,cpp", summary: "Empty C/C++ function bodies or stub returns marked TODO/FIXME/STUB" },
    RuleInfo { id: "GR006-HARDCODED-SECRET", category: "Security & Memory Safety", languages: "all", summary: "Hardcoded API tokens, cloud keys, and PEM private keys" },
    RuleInfo { id: "GR006-UNSAFE-CALL", category: "Security & Memory Safety", languages: "py", summary: "Python eval/exec/subprocess shell=True" },
    RuleInfo { id: "GR006-UNSAFE-EVAL", category: "Security & Memory Safety", languages: "ts,js", summary: "Dynamic eval() execution" },
    RuleInfo { id: "GR006-UNSAFE-C-CALL", category: "Security & Memory Safety", languages: "c,cpp", summary: "Unbounded C calls (strcpy, strcat, sprintf, gets, system, popen)" },
    RuleInfo { id: "GR006-UNCHECKED-MEMCPY-CPP", category: "Security & Memory Safety", languages: "c,cpp", summary: "memcpy/memmove without sizeof(dst) or visible bounds check" },
    RuleInfo { id: "GR007-PANIC-UNWRAP-RUST", category: "Reliability", languages: "rs", summary: "Production Rust .unwrap() / .expect() calls" },
    RuleInfo { id: "GR007-ASSERT-IN-PROD-CPP", category: "Reliability", languages: "c,cpp", summary: "assert() in non-test C/C++ code" },
    RuleInfo { id: "GR007-UNCHECKED-ALLOC-CPP", category: "Memory Safety", languages: "c,cpp", summary: "malloc/calloc/realloc without visible NULL check" },
    RuleInfo { id: "JSON_IN_LOOP", category: "Link Assurance", languages: "py,rs,c,cpp,ts,js", summary: "Text/JSON serialization inside a transmit loop" },
    RuleInfo { id: "UNFRAMED_LOSSY_PAYLOAD", category: "Link Assurance", languages: "py,rs,ts,js", summary: "Raw binary packing on lossy RF links without CRC/sequence/FEC" },
    RuleInfo { id: "MTU_EXCEEDED_LITERAL", category: "Link Assurance", languages: "py,rs,c,cpp,ts,js", summary: "String literal send exceeding link MTU" },
    RuleInfo { id: "MTU_EXCEEDED_PAYLOAD", category: "Link Assurance", languages: "c,cpp", summary: "C/C++ send buffer/length (via sizeof/array declaration or constant) exceeding link MTU" },
    RuleInfo { id: "UNBATCHED_SEND_IN_LOOP", category: "Link Assurance", languages: "py,rs,c,cpp,ts,js", summary: "Unbatched send/write inside a loop incurring excessive header overhead" },
    RuleInfo { id: "BLOCKING_IO_IN_ASYNC", category: "Concurrency", languages: "py,rs,c,cpp,ts,js", summary: "Blocking sleep/sync I/O inside async/RTOS task" },
    RuleInfo { id: "TIMEOUT_BELOW_LINK_LATENCY", category: "Link Assurance", languages: "py,rs,c,cpp", summary: "Socket timeout shorter than physical link base latency" },
    RuleInfo { id: "MISSING_ABORT_TIMEOUT", category: "Link Assurance", languages: "ts,js", summary: "fetch() without AbortSignal timeout on high-latency link" },
    RuleInfo { id: "NO_TIMEOUT_ON_LOSSY_LINK", category: "Link Assurance", languages: "py,rs,c,cpp", summary: "Socket created without timeout on lossy/high-latency link" },
];

pub fn list_rules() -> &'static [RuleInfo] {
    RULE_CATALOG
}

pub const TOTAL_RULES_COUNT: usize = RULE_CATALOG.len();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Python,
    Rust,
    Cpp,
    TypeScript,
    JavaScript,
}

impl Lang {
    pub fn from_path(path: &Path) -> Option<Self> {
        match path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("py") => Some(Self::Python),
            Some("rs") => Some(Self::Rust),
            Some("c" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp" | "hxx" | "ino") => {
                Some(Self::Cpp)
            }
            Some("ts" | "tsx" | "mts" | "cts") => Some(Self::TypeScript),
            Some("js" | "jsx" | "mjs" | "cjs") => Some(Self::JavaScript),
            _ => None,
        }
    }

    #[allow(dead_code)]

    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_lowercase().as_str() {
            "py" | "python" => Some(Self::Python),
            "rs" | "rust" => Some(Self::Rust),
            "c" | "cc" | "cpp" | "c++" | "h" | "hpp" | "ino" => Some(Self::Cpp),
            "ts" | "tsx" | "typescript" => Some(Self::TypeScript),
            "js" | "jsx" | "javascript" => Some(Self::JavaScript),
            _ => None,
        }
    }

    #[allow(dead_code)]

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::Rust => "rust",
            Self::Cpp => "cpp",
            Self::TypeScript => "typescript",
            Self::JavaScript => "javascript",
        }
    }

    pub fn suffix(self) -> &'static str {
        match self {
            Self::Python => "PY",
            Self::Rust => "RUST",
            Self::Cpp => "CPP",
            Self::TypeScript => "TS",
            Self::JavaScript => "JS",
        }
    }

    fn comment_prefix(self) -> &'static str {
        match self {
            Self::Python => "#",
            _ => "//",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScanOptions<'a> {
    pub exclude: &'a [String],
    pub link_profile: Option<&'a LinkProfile>,
    pub assumed_hz: f64,
    pub pedantic: bool,
}

#[derive(Debug, Clone)]
pub struct UnifiedScanResult {
    pub files_scanned: usize,
    pub rules_evaluated: usize,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Default)]
struct WalkContext {
    in_loop: bool,
    in_async: bool,
    in_batch_guard: bool,
    in_rust_test_mod: bool,
    in_py_test_fn: bool,
    loop_hz_inferred: Option<f64>,
    has_timeout_in_file: bool,
    has_http_timeout_in_file: bool,
    has_atomic_replace_in_file: bool,
    has_c_socket_timeout_in_file: bool,
    has_c_connect_timeout_in_file: bool,
    has_framing_in_file: bool,
    local_sink_vars: HashSet<String>,
    cpp_array_sizes: HashMap<String, usize>,
}

const MONEY_KEYWORDS: &[&str] = &[
    "price", "amount", "total", "subtotal", "tax", "fee", "balance", "qty", "quantity", "cents",
];

fn is_money_name(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    MONEY_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn build_exclude_set(patterns: &[String]) -> anyhow::Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for p in patterns {
        builder.add(Glob::new(p)?);
    }
    Ok(builder.build()?)
}

fn is_test_or_example_path(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    norm.starts_with("tests/")
        || norm.contains("/tests/")
        || norm.starts_with("examples/")
        || norm.contains("/examples/")
        || norm.starts_with("benches/")
        || norm.contains("/benches/")
        || norm.starts_with("fuzz/")
        || norm.contains("/fuzz/")
        || norm.ends_with("_test.rs")
        || norm.ends_with("_test.cpp")
        || norm.ends_with("_test.c")
        || norm.contains("test_")
}

fn line_suppressed(src: &str, line_idx: usize, rule_id: &str) -> bool {
    let line = src.lines().nth(line_idx).unwrap_or("");
    for marker in ["gardawg-ignore", "linkguard-ignore"] {
        if let Some(pos) = line.find(marker) {
            let after = line[pos + marker.len()..].trim_start();
            if after.starts_with('(') {
                if let Some(end) = after.find(')') {
                    let spec = after[1..end].trim().to_ascii_uppercase();
                    let upper_rule = rule_id.to_ascii_uppercase();
                    if upper_rule == spec || upper_rule.starts_with(&format!("{spec}-")) || spec.is_empty() {
                        return true;
                    }
                    continue;
                }
            }
            return true;
        }
    }
    false
}

fn make_hint(lang: Lang, rule_id: &str) -> String {
    format!("{} gardawg-ignore({rule_id})", lang.comment_prefix())
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
    out: &mut Vec<Finding>,
    src: &str,
    lang: Lang,
    rule_id: &str,
    tool: &str,
    severity: Severity,
    tier: &str,
    file: &str,
    line: usize,
    col: usize,
    snippet: Option<String>,
    message: String,
    physics_law: Option<String>,
    remediation: Option<String>,
    budget: Option<crate::physics::PayloadBudgetReport>,
) {
    if line_suppressed(src, line.saturating_sub(1), rule_id) {
        return;
    }
    out.push(Finding {
        rule_id: rule_id.to_string(),
        tool: tool.to_string(),
        severity,
        tier: Some(tier.to_string()),
        message,
        file: file.to_string(),
        start_line: line.max(1),
        start_col: col.max(1),
        snippet,
        physics_law,
        remediation,
        suppression_hint: Some(make_hint(lang, rule_id)),
        budget,
    });
}

pub fn scan_workspace(root: &Path, opts: &ScanOptions<'_>) -> anyhow::Result<UnifiedScanResult> {
    scan_workspace_with_hooks(root, opts, None, &crate::OpenEditionHooks)
}

pub const DEFAULT_MAX_AST_FILE_BYTES: usize = 512 * 1024;

pub fn scan_workspace_with_hooks(
    root: &Path,
    opts: &ScanOptions<'_>,
    cfg: Option<&crate::config::GardawgConfig>,
    hooks: &dyn crate::EditionHooks,
) -> anyhow::Result<UnifiedScanResult> {
    std::thread::scope(|s| {
        let handle = std::thread::Builder::new()
            .name("gardawg-ast-scan".into())
            .stack_size(16 * 1024 * 1024)
            .spawn_scoped(s, || scan_workspace_inner(root, opts, cfg, hooks))?;
        handle
            .join()
            .map_err(|_| anyhow::anyhow!("AST scan worker thread panicked"))?
    })
}

fn scan_workspace_inner(
    root: &Path,
    opts: &ScanOptions<'_>,
    cfg: Option<&crate::config::GardawgConfig>,
    hooks: &dyn crate::EditionHooks,
) -> anyhow::Result<UnifiedScanResult> {
    let excludes = build_exclude_set(opts.exclude)?;
    let max_file_bytes = match cfg.map(|c| c.ast.max_file_bytes) {
        Some(0) => usize::MAX,
        Some(n) => n,
        None => DEFAULT_MAX_AST_FILE_BYTES,
    };
    let mut files: Vec<(PathBuf, String, Lang)> = Vec::new();

    if root.is_file() {
        let size_ok = fs::metadata(root).map(|m| m.len() <= max_file_bytes as u64).unwrap_or(true);
        if size_ok {
            if let Some(lang) = Lang::from_path(root) {
                let rel = root.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_string();
                files.push((root.to_path_buf(), rel, lang));
            }
        } else {
            tracing::debug!("Skipping oversized file {} (> {} bytes)", root.display(), max_file_bytes);
        }
    } else {
        for entry in WalkBuilder::new(root)
            .hidden(true)
            .git_ignore(true)
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    if let Some(name) = e.file_name().to_str() {
                        if matches!(
                            name,
                            "target"
                                | "node_modules"
                                | ".venv"
                                | "venv"
                                | "__pycache__"
                                | "dist"
                                | "build"
                                | ".next"
                                | ".git"
                                | "Middlewares"
                                | "Third_Party"
                                | "managed_components"
                                | "external_libs"
                                | "vendor"
                                | "CMSIS"
                        ) || (name.starts_with("STM32") && name.ends_with("_HAL_Driver"))
                        {
                            return false;
                        }
                    }
                }
                true
            })
            .build()
            .flatten()
        {
            if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                continue;
            }
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            if excludes.is_match(&rel) {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if meta.len() > max_file_bytes as u64 {
                    tracing::debug!("Skipping oversized file {rel} ({} B > {max_file_bytes} B)", meta.len());
                    continue;
                }
            }
            if let Some(lang) = Lang::from_path(path) {
                files.push((path.to_path_buf(), rel, lang));
            }
        }
    }

    let mut findings = Vec::new();
    for (path, rel, lang) in &files {
        let Ok(src) = fs::read_to_string(path) else { continue };
        let file_findings = analyze_source(
            &src,
            *lang,
            rel,
            opts.link_profile,
            if opts.assumed_hz > 0.0 { opts.assumed_hz } else { 10.0 },
            opts.pedantic,
        )?;
        findings.extend(file_findings);
        if let Some(c) = cfg {
            findings.extend(hooks.extra_ast_findings(Path::new(rel), &src, c));
        }
    }

    Ok(UnifiedScanResult {
        files_scanned: files.len(),
        rules_evaluated: TOTAL_RULES_COUNT,
        findings,
    })
}

fn mask_arduino_attr_macros(source: &str) -> std::borrow::Cow<'_, str> {
    const MACROS: &[&str] = &[
        "RTC_DATA_ATTR",
        "RTC_RODATA_ATTR",
        "RTC_NOINIT_ATTR",
        "IRAM_ATTR",
        "DRAM_ATTR",
        "ICACHE_RAM_ATTR",
        "ICACHE_FLASH_ATTR",
        "PROGMEM",
    ];
    if !MACROS.iter().any(|m| source.contains(m)) {
        return std::borrow::Cow::Borrowed(source);
    }
    let bytes = source.as_bytes();
    let mut out = bytes.to_vec();
    for mac in MACROS {
        let mb = mac.as_bytes();
        let mut i = 0;
        while i + mb.len() <= bytes.len() {
            if &bytes[i..i + mb.len()] == mb {
                let left_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                let right_ok = i + mb.len() == bytes.len()
                    || !(bytes[i + mb.len()].is_ascii_alphanumeric() || bytes[i + mb.len()] == b'_');
                let line_start = bytes[..i].iter().rposition(|&b| b == b'\n').map(|p| p + 1).unwrap_or(0);
                let on_pp_line = source[line_start..i].trim_start().starts_with('#');
                if left_ok && right_ok && !on_pp_line {
                    for b in &mut out[i..i + mb.len()] {
                        *b = b' ';
                    }
                    i += mb.len();
                    continue;
                }
            }
            i += 1;
        }
    }
    std::borrow::Cow::Owned(String::from_utf8(out).unwrap_or_else(|_| source.to_string()))
}

pub fn analyze_source(
    source: &str,
    lang: Lang,
    file_label: &str,
    profile: Option<&LinkProfile>,
    assumed_hz: f64,
    pedantic: bool,
) -> anyhow::Result<Vec<Finding>> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    if lang == Lang::Cpp && is_generated_c_data_table(source) {
        tracing::debug!("Skipping generated C/C++ data table {file_label} ({} B)", source.len());
        return Ok(Vec::new());
    }
    let mut parser = Parser::new();
    match lang {
        Lang::Python => parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .map_err(|e| anyhow::anyhow!("Python grammar error: {e}"))?,
        Lang::Rust => parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .map_err(|e| anyhow::anyhow!("Rust grammar error: {e}"))?,
        Lang::Cpp => parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .map_err(|e| anyhow::anyhow!("C/C++ grammar error: {e}"))?,
        Lang::TypeScript => {
            let ts_lang = if file_label.to_ascii_lowercase().ends_with(".tsx") {
                tree_sitter_typescript::LANGUAGE_TSX.into()
            } else {
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
            };
            parser
                .set_language(&ts_lang)
                .map_err(|e| anyhow::anyhow!("TypeScript grammar error: {e}"))?;
        }
        Lang::JavaScript => parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .map_err(|e| anyhow::anyhow!("JavaScript grammar error: {e}"))?,
    }

    let parse_source = if lang == Lang::Cpp {
        mask_arduino_attr_macros(source)
    } else {
        std::borrow::Cow::Borrowed(source)
    };
    let tree = parser
        .parse(parse_source.as_ref(), None)
        .ok_or_else(|| anyhow::anyhow!("Tree-sitter failed to parse {file_label}"))?;

    let mut findings = Vec::new();

    // 0. Syntax / parse errors (GR000)
    let mut error_locs = Vec::new();
    collect_error_nodes(tree.root_node(), lang, source, &mut error_locs);
    let mut seen_err_lines = HashSet::new();
    for (line, col) in error_locs {
        if !seen_err_lines.insert(line) {
            continue;
        }
        let line_txt = source.lines().nth(line.saturating_sub(1)).map(|s| s.trim().to_string());
        if lang == Lang::TypeScript {
            if let Some(ref lt) = line_txt {
                if lt.starts_with("export type *") {
                    continue;
                }
            }
        }
        if lang == Lang::Cpp && !pedantic {
            let has_fence = line_txt.as_deref().map_or(false, |l| l.contains("```"));
            if !has_fence {
                continue;
            }
        }
        push_finding(
            &mut findings,
            source,
            lang,
            &format!("GR000-SYNTAX-ERROR-{}", lang.suffix()),
            "gardawg-ast",
            Severity::Error,
            "critical",
            file_label,
            line,
            col,
            source.lines().nth(line.saturating_sub(1)).map(|s| s.trim().to_string()),
            "Syntax/parse error detected; file may contain invalid syntax or stray markdown fences (```).".into(),
            None,
            Some("Fix the syntax error or remove stray markdown code fences before continuing.".into()),
            None,
        );
    }

    let has_timeout_in_file = source.contains(".settimeout(")
        || source.contains("set_read_timeout")
        || source.contains("set_write_timeout")
        || source.contains("tokio::time::timeout")
        || source.contains("AbortController")
        || source.contains("AbortSignal.timeout")
        || source.contains("SO_RCVTIMEO")
        || source.contains("SO_SNDTIMEO")
        || source.contains("Serial.setTimeout");

    let has_http_timeout_in_file = source.contains(".timeout =")
        || source.contains("settimeout(")
        || source.contains("daemon_threads = True")
        || source.contains("daemon_threads=True");

    let has_atomic_replace_in_file = source.contains("os.replace(")
        || source.contains("os.rename(")
        || source.contains("NamedTemporaryFile");

    let has_c_socket_timeout_in_file = source.contains("SO_RCVTIMEO")
        || source.contains("SO_SNDTIMEO")
        || source.contains("select(")
        || source.contains("poll(")
        || source.contains("epoll_wait(");

    let has_c_connect_timeout_in_file = source.contains("select(")
        || source.contains("poll(")
        || source.contains("epoll_wait(")
        || source.contains("O_NONBLOCK")
        || source.contains("SOCK_NONBLOCK")
        || source.contains("FIONBIO")
        || source.contains("WSAWaitForMultipleEvents");

    let lower_src = source.to_ascii_lowercase();
    let has_framing_in_file = lower_src.contains("crc")
        || lower_src.contains("checksum")
        || lower_src.contains("hmac")
        || lower_src.contains("sha256")
        || lower_src.contains("cobs")
        || lower_src.contains("slip")
        || lower_src.contains("seq")
        || lower_src.contains("frame_id")
        || lower_src.contains("fec")
        || lower_src.contains("reed_solomon");

    let local_sink_vars = collect_local_sink_vars(source);
    let cpp_array_sizes = if lang == Lang::Cpp {
        collect_cpp_array_sizes(tree.root_node(), source)
    } else {
        HashMap::new()
    };

    let ctx = WalkContext {
        in_loop: false,
        in_async: false,
        in_batch_guard: false,
        in_rust_test_mod: false,
        in_py_test_fn: false,
        loop_hz_inferred: None,
        has_timeout_in_file,
        has_http_timeout_in_file,
        has_atomic_replace_in_file,
        has_c_socket_timeout_in_file,
        has_c_connect_timeout_in_file,
        has_framing_in_file,
        local_sink_vars,
        cpp_array_sizes,
    };

    walk_node(
        tree.root_node(),
        source,
        lang,
        file_label,
        profile,
        assumed_hz,
        pedantic,
        ctx,
        &mut findings,
    );

    // Line-level secrets + AI comment checks
    let skip_secret_self_scan = file_label.ends_with("analyzer.rs") || file_label.ends_with("ast_rules.rs");
    for (idx, line) in source.lines().enumerate() {
        let line_no = idx + 1;
        if !skip_secret_self_scan && contains_hardcoded_secret(line) {
            push_finding(
                &mut findings,
                source,
                lang,
                "GR006-HARDCODED-SECRET",
                "gardawg-ast",
                Severity::Error,
                "critical",
                file_label,
                line_no,
                1,
                Some(line.trim().to_string()),
                "Hardcoded secret or private key material detected in source.".into(),
                None,
                Some("Load credentials from environment variables (`std::env::var` / `os.environ` / `process.env`).".into()),
                None,
            );
        }
        let trimmed = line.trim();
        let is_comment = trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*");
        if is_comment {
            if trimmed.contains("PLACEHOLDER") {
                push_finding(
                    &mut findings,
                    source,
                    lang,
                    "GR005-AI-COMMENT-PLACEHOLDER",
                    "gardawg-ast",
                    Severity::Warning,
                    "high",
                    file_label,
                    line_no,
                    1,
                    Some(trimmed.to_string()),
                    "Unresolved PLACEHOLDER comment left in code.".into(),
                    None,
                    Some("Replace placeholder with complete implementation.".into()),
                    None,
                );
            } else if pedantic && (trimmed.contains("TODO:") || trimmed.contains("FIXME:")) {
                push_finding(
                    &mut findings,
                    source,
                    lang,
                    "GR005-AI-COMMENT-TODO",
                    "gardawg-ast",
                    Severity::Note,
                    "pedantic",
                    file_label,
                    line_no,
                    1,
                    Some(trimmed.to_string()),
                    "Unresolved TODO/FIXME comment left in code.".into(),
                    None,
                    Some("Resolve TODO/FIXME or convert into a tracked issue.".into()),
                    None,
                );
            }
        }
    }

    // Deduplicate overlapping GR002-MISSING-TIMEOUT-(JS|TS) + MISSING_ABORT_TIMEOUT on the same AST span.
    let mut abort_by_span: std::collections::HashMap<(String, usize, usize), (Option<String>, Option<String>)> =
        std::collections::HashMap::new();
    for f in &findings {
        if f.rule_id == "MISSING_ABORT_TIMEOUT" {
            abort_by_span.insert(
                (f.file.clone(), f.start_line, f.start_col),
                (f.physics_law.clone(), f.remediation.clone()),
            );
        }
    }
    if !abort_by_span.is_empty() {
        let mut gr002_spans: HashSet<(String, usize, usize)> = HashSet::new();
        for f in &mut findings {
            if f.rule_id == "GR002-MISSING-TIMEOUT-JS" || f.rule_id == "GR002-MISSING-TIMEOUT-TS" {
                let key = (f.file.clone(), f.start_line, f.start_col);
                if let Some((law, rem)) = abort_by_span.get(&key) {
                    gr002_spans.insert(key);
                    if f.physics_law.is_none() {
                        f.physics_law = law.clone();
                    }
                    if let Some(r) = rem {
                        f.remediation = Some(r.clone());
                    }
                }
            }
        }
        findings.retain(|f| {
            !(f.rule_id == "MISSING_ABORT_TIMEOUT"
                && gr002_spans.contains(&(f.file.clone(), f.start_line, f.start_col)))
        });
    }

    Ok(findings)
}

fn is_generated_c_data_table(source: &str) -> bool {
    if source.len() < 16_384 {
        return false;
    }
    let mut commas = 0usize;
    let mut semis = 0usize;
    for &b in source.as_bytes() {
        match b {
            b',' => commas += 1,
            b';' => semis += 1,
            _ => {}
        }
    }
    commas > 4_000 && commas > semis.saturating_mul(50)
}

fn is_rust_attr_delimiter_error(err_node: Node, source: &str) -> bool {
    let lines: Vec<&str> = source.lines().collect();
    let row = err_node.start_position().row;
    let cur_line = lines.get(row).copied().unwrap_or("");
    if cur_line.contains("```") {
        return false;
    }

    // 0. Macro definition / token_tree raw punctuation tokens (e.g. `($)` in macro_rules!, `quote!(~)`)
    let mut mcur = err_node.parent();
    for _ in 0..5 {
        let Some(p) = mcur else { break };
        if matches!(p.kind(), "macro_definition" | "token_tree") {
            return true;
        }
        mcur = p.parent();
    }

    let err_txt = err_node.utf8_text(source.as_bytes()).unwrap_or("").trim_start();
    let cur_trim = cur_line.trim_start();

    // 1. #[cfg(...)] / #[allow(...)] inside tuple_expression, arguments, array_expression (or aborted paren/bracket container)
    let mut in_expr_container = false;
    let mut cur = err_node.parent();
    for _ in 0..5 {
        let Some(p) = cur else { break };
        if matches!(
            p.kind(),
            "tuple_expression"
                | "arguments"
                | "array_expression"
                | "call_expression"
                | "assignment_expression"
                | "let_declaration"
                | "return_expression"
        ) {
            in_expr_container = true;
            break;
        }
        cur = p.parent();
    }
    if in_expr_container && (err_txt.starts_with("#[") || cur_trim.starts_with("#[")) {
        return true;
    }

    // 2. Sibling/trailing element broken inside (...) or [...] after an earlier #[cfg line in the same expression
    if let Some(prev_non_empty) = (row.saturating_sub(6)..row)
        .rev()
        .map(|r| lines.get(r).copied().unwrap_or("").trim())
        .find(|l| !l.is_empty())
    {
        if (prev_non_empty.starts_with("#[cfg") || prev_non_empty.starts_with("#[allow"))
            && in_expr_container
        {
            return true;
        }
    }
    if (row.saturating_sub(15)..row).rev().any(|r| {
        let l = lines.get(r).copied().unwrap_or("").trim_start();
        l.starts_with("#[cfg")
    }) {
        // Check if bounded by enclosing '('..')' or '['..']' without crossing ';'
        let has_open_paren = (row.saturating_sub(15)..=row).rev().any(|r| {
            let l = lines[r];
            (l.contains('(') || l.contains('[')) && !l.contains(';')
        });
        let has_close_paren = (row..=(row + 15).min(lines.len().saturating_sub(1))).any(|r| {
            let l = lines[r];
            l.contains(')') || l.contains(']')
        });
        if has_open_paren && has_close_paren && cur_trim.starts_with("#[") {
            return true;
        }
    }

    // 3. #[cfg(...)] inside struct_pattern / { ... } pattern
    let mut open_row = None;
    for r in (row.saturating_sub(25)..=row).rev() {
        let l = lines.get(r).copied().unwrap_or("");
        if l.contains('{') {
            open_row = Some(r);
            break;
        }
        if r < row && (l.contains(';') || l.trim_start().starts_with("fn ")) {
            return false;
        }
    }
    let Some(open_r) = open_row else { return false };

    let mut close_row = None;
    for r in row..=(row + 25).min(lines.len().saturating_sub(1)) {
        let l = lines.get(r).copied().unwrap_or("");
        if l.contains('}') {
            close_row = Some(r);
            break;
        }
        if r > row && (l.trim_start().starts_with("fn ") || l.trim_start().starts_with("impl ")) {
            return false;
        }
    }
    let Some(close_r) = close_row else { return false };

    let open_l = lines[open_r];
    let close_l = lines[close_r];
    let is_pattern_ctx = open_l.contains("let ")
        || open_l.contains("for ")
        || close_l.contains("} =")
        || close_l.contains("} =>")
        || close_l.contains("})");
    if !is_pattern_ctx {
        return false;
    }

    (open_r..=close_r).any(|r| {
        let segment = if r == open_r {
            lines[r].split_once('{').map(|(_, after)| after).unwrap_or("")
        } else if r == close_r {
            lines[r].split_once('}').map(|(before, _)| before).unwrap_or("")
        } else {
            lines[r]
        };
        segment.contains("#[cfg")
    })
}

fn collect_error_nodes(root: Node, lang: Lang, source: &str, out: &mut Vec<(usize, usize)>) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.is_error() {
            if lang == Lang::Rust && is_rust_attr_delimiter_error(node, source) {
                continue;
            }
            let pos = node.start_position();
            out.push((pos.row + 1, pos.column + 1));
            continue;
        }
        for i in (0..node.child_count()).rev() {
            if let Some(child) = node.child(i) {
                stack.push(child);
            }
        }
    }
}

/// Identifies variable names bound to local disk writers or in-memory channels (mpsc, BufWriter, File).
fn collect_local_sink_vars(source: &str) -> HashSet<String> {
    let mut vars = HashSet::new();
    for line in source.lines() {
        let t = line.trim();
        let is_local_sink = t.contains("mpsc::")
            || t.contains("oneshot::")
            || t.contains("crossbeam")
            || t.contains("BufWriter")
            || t.contains("File::create")
            || t.contains("File::open")
            || t.contains("OpenOptions")
            || t.contains("queue.Queue(")
            || t.contains("asyncio.Queue(")
            || t.contains("open(");

        if is_local_sink {
            if let Some(lhs) = t.split('=').next() {
                for tok in lhs.split(|c: char| !c.is_alphanumeric() && c != '_') {
                    if !tok.is_empty() && !matches!(tok, "let" | "mut" | "const" | "var" | "with" | "as") {
                        vars.insert(tok.to_string());
                    }
                }
            }
        }
    }
    vars
}

fn is_loop_kind(kind: &str) -> bool {
    matches!(
        kind,
        "for_statement"
            | "for_in_statement"
            | "for_range_loop"
            | "while_statement"
            | "do_statement"
            | "for_expression"
            | "while_expression"
            | "loop_expression"
    )
}

fn is_function_boundary(kind: &str, lang: Lang) -> bool {
    match lang {
        Lang::Python => matches!(kind, "function_definition" | "lambda"),
        Lang::Rust => matches!(kind, "function_item" | "closure_expression"),
        Lang::Cpp => matches!(kind, "function_definition" | "lambda_expression"),
        Lang::TypeScript | Lang::JavaScript => matches!(
            kind,
            "function_declaration" | "function_expression" | "arrow_function" | "method_definition"
        ),
    }
}

fn is_batch_if_guard(node: Node, source: &str) -> bool {
    let kind = node.kind();
    if kind != "if_statement" && kind != "if_expression" {
        return false;
    }
    if let Some(cond) = node.child_by_field_name("condition") {
        let cond_txt = cond.utf8_text(source.as_bytes()).unwrap_or("");
        let has_len = cond_txt.contains("len(")
            || cond_txt.contains(".len()")
            || cond_txt.contains(".length")
            || cond_txt.contains(".byteLength")
            || cond_txt.contains(".size()");
        let has_cmp = cond_txt.contains(">=") || cond_txt.contains("==") || cond_txt.contains('>');
        return has_len && has_cmp;
    }
    false
}

fn cpp_function_name<'a>(node: Node<'a>, source: &'a str) -> Option<&'a str> {
    if node.kind() != "function_definition" {
        return None;
    }
    let decl = node.child_by_field_name("declarator")?;
    let inner = decl.child_by_field_name("declarator").unwrap_or(decl);
    inner.utf8_text(source.as_bytes()).ok()
}

fn is_cpp_loop_fn(node: Node, source: &str) -> bool {
    cpp_function_name(node, source) == Some("loop")
}

fn is_cpp_rtos_or_async_fn(node: Node, source: &str) -> bool {
    if node.kind() != "function_definition" {
        return false;
    }
    let text = node.utf8_text(source.as_bytes()).unwrap_or("");
    let header = text.split('{').next().unwrap_or("");
    if header.contains("pvParameters") || text.contains("co_await") || text.contains("co_return") {
        return true;
    }
    if let Some(name) = cpp_function_name(node, source) {
        let lower = name.to_ascii_lowercase();
        return lower.contains("task")
            || lower.contains("worker")
            || lower.contains("thread")
            || lower.contains("async");
    }
    false
}

fn extract_setinterval_hz(node: Node, source: &str) -> Option<f64> {
    if node.kind() != "call_expression" {
        return None;
    }
    let callee = node
        .child_by_field_name("function")
        .and_then(|n| n.utf8_text(source.as_bytes()).ok())
        .unwrap_or("");
    if callee != "setInterval" && !callee.ends_with(".setInterval") {
        return None;
    }
    let args = node.child_by_field_name("arguments")?;
    let ms_node = args.named_child(1)?;
    let ms_text = ms_node.utf8_text(source.as_bytes()).ok()?.trim();
    let ms = ms_text.replace('_', "").parse::<f64>().ok()?;
    if ms > 0.0 {
        Some((1000.0 / ms).clamp(0.001, 100_000.0))
    } else {
        None
    }
}

fn infer_loop_hz(loop_node: Node, source: &str, lang: Lang) -> Option<f64> {
    fn scan(node: Node, source: &str, lang: Lang, is_root: bool) -> Option<f64> {
        let kind = node.kind();
        if !is_root && (is_loop_kind(kind) || is_function_boundary(kind, lang)) {
            return None;
        }
        if matches!(kind, "call" | "call_expression") {
            let text = node.utf8_text(source.as_bytes()).unwrap_or("");
            let callee = node
                .child_by_field_name("function")
                .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                .unwrap_or("");

            match lang {
                Lang::Python => {
                    if callee.ends_with("time.sleep") || callee.ends_with("asyncio.sleep") {
                        if let Some(secs) = extract_single_float_in_parens(text) {
                            if secs > 0.0 {
                                return Some((1.0 / secs).clamp(0.001, 100_000.0));
                            }
                        }
                    }
                }
                Lang::Rust => {
                    if callee.ends_with("thread::sleep") || callee.ends_with("time::sleep") {
                        if let Some(secs) = extract_rust_duration_secs(text) {
                            if secs > 0.0 {
                                return Some((1.0 / secs).clamp(0.001, 100_000.0));
                            }
                        }
                    }
                }
                Lang::Cpp => {
                    if callee == "delay" || callee == "HAL_Delay" || callee == "pdMS_TO_TICKS" {
                        if let Some(ms) = extract_single_float_in_parens(text) {
                            if ms > 0.0 {
                                return Some((1000.0 / ms).clamp(0.001, 100_000.0));
                            }
                        }
                    } else if callee == "usleep" || callee == "delayMicroseconds" {
                        if let Some(us) = extract_single_float_in_parens(text) {
                            if us > 0.0 {
                                return Some((1_000_000.0 / us).clamp(0.001, 100_000.0));
                            }
                        }
                    } else if callee == "sleep" {
                        if let Some(secs) = extract_single_float_in_parens(text) {
                            if secs > 0.0 {
                                return Some((1.0 / secs).clamp(0.001, 100_000.0));
                            }
                        }
                    }
                }
                Lang::TypeScript | Lang::JavaScript => {
                    if callee == "sleep" || callee.ends_with(".sleep") {
                        if let Some(ms) = extract_single_float_in_parens(text) {
                            if ms > 0.0 {
                                return Some((1000.0 / ms).clamp(0.001, 100_000.0));
                            }
                        }
                    }
                }
            }
        }
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                if let Some(hz) = scan(child, source, lang, false) {
                    return Some(hz);
                }
            }
        }
        None
    }

    scan(loop_node, source, lang, true)
}

fn extract_single_float_in_parens(call_text: &str) -> Option<f64> {
    let open = call_text.rfind('(')?;
    let close = call_text[open + 1..].find(')')?;
    let inner = call_text[open + 1..open + 1 + close].trim();
    inner.parse::<f64>().ok()
}

fn extract_rust_duration_secs(text: &str) -> Option<f64> {
    if let Some(pos) = text.find("from_millis(") {
        let rest = &text[pos + "from_millis(".len()..];
        let end = rest.find(')')?;
        let ms = rest[..end].trim().replace('_', "").parse::<f64>().ok()?;
        return Some(ms / 1000.0);
    }
    if let Some(pos) = text.find("from_micros(") {
        let rest = &text[pos + "from_micros(".len()..];
        let end = rest.find(')')?;
        let us = rest[..end].trim().replace('_', "").parse::<f64>().ok()?;
        return Some(us / 1_000_000.0);
    }
    for prefix in ["from_secs_f64(", "from_secs_f32(", "from_secs("] {
        if let Some(pos) = text.find(prefix) {
            let rest = &text[pos + prefix.len()..];
            let end = rest.find(')')?;
            return rest[..end].trim().replace('_', "").parse::<f64>().ok();
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn walk_node(
    node: Node,
    source: &str,
    lang: Lang,
    file_label: &str,
    profile: Option<&LinkProfile>,
    assumed_hz: f64,
    pedantic: bool,
    ctx: WalkContext,
    findings: &mut Vec<Finding>,
) {
    let kind = node.kind();
    let text = node.utf8_text(source.as_bytes()).unwrap_or("");

    // Detect #[cfg(test)] mod tests in Rust
    let enters_py_test_fn = lang == Lang::Python
        && kind == "function_definition"
        && node
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(source.as_bytes()).ok())
            .map(|name| {
                let l = name.to_ascii_lowercase();
                l.starts_with("test_") || l.contains("selftest") || l.contains("self_test")
            })
            .unwrap_or(false);

    let enters_rust_test = lang == Lang::Rust
        && kind == "mod_item"
        && node
            .prev_named_sibling()
            .and_then(|s| s.utf8_text(source.as_bytes()).ok())
            .map(|t| t.contains("cfg(test)"))
            .unwrap_or(false);

    let setinterval_hz = match lang {
        Lang::TypeScript | Lang::JavaScript => extract_setinterval_hz(node, source),
        _ => None,
    };

    let is_loop = is_loop_kind(kind)
        || (lang == Lang::Cpp && is_cpp_loop_fn(node, source))
        || setinterval_hz.is_some();

    let is_fn_boundary = is_function_boundary(kind, lang) && !(lang == Lang::Cpp && is_cpp_loop_fn(node, source));

    // Only stop loop propagation at nested function/closure boundaries (NOT try/except/if/match)
    let inherited_in_loop = if is_fn_boundary { false } else { ctx.in_loop };
    let inherited_batch_guard = if is_fn_boundary { false } else { ctx.in_batch_guard };
    let inherited_hz = if is_fn_boundary { None } else { ctx.loop_hz_inferred };

    let inferred_hz = if setinterval_hz.is_some() {
        setinterval_hz.or(inherited_hz)
    } else if is_loop {
        infer_loop_hz(node, source, lang).or(inherited_hz)
    } else {
        inherited_hz
    };

    let is_async_fn = match lang {
        Lang::Python => kind == "function_definition" && text.trim_start().starts_with("async "),
        Lang::Rust => {
            kind == "function_item"
                && text
                    .split('{')
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .any(|w| w == "async")
        }
        Lang::Cpp => is_cpp_rtos_or_async_fn(node, source),
        Lang::TypeScript | Lang::JavaScript => {
            matches!(
                kind,
                "function_declaration" | "function_expression" | "arrow_function" | "method_definition"
            ) && text
                .split('{')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .any(|w| w == "async")
        }
    };

    let next_ctx = WalkContext {
        in_loop: inherited_in_loop || is_loop,
        in_async: if is_fn_boundary { is_async_fn } else { ctx.in_async || is_async_fn },
        in_batch_guard: inherited_batch_guard || is_batch_if_guard(node, source),
        in_rust_test_mod: ctx.in_rust_test_mod || enters_rust_test,
        in_py_test_fn: ctx.in_py_test_fn || enters_py_test_fn,
        loop_hz_inferred: inferred_hz,
        has_timeout_in_file: ctx.has_timeout_in_file,
        has_http_timeout_in_file: ctx.has_http_timeout_in_file,
        has_atomic_replace_in_file: ctx.has_atomic_replace_in_file,
        has_c_socket_timeout_in_file: ctx.has_c_socket_timeout_in_file,
        has_c_connect_timeout_in_file: ctx.has_c_connect_timeout_in_file,
        has_framing_in_file: ctx.has_framing_in_file,
        local_sink_vars: ctx.local_sink_vars.clone(),
        cpp_array_sizes: ctx.cpp_array_sizes.clone(),
    };

    inspect_gardawg_node(
        node,
        source,
        text,
        lang,
        file_label,
        pedantic,
        &next_ctx,
        findings,
    );

    if let Some(prof) = profile {
        let is_call = matches!(kind, "call" | "call_expression" | "macro_invocation");
        if is_call {
            inspect_link_call(
                node,
                source,
                text,
                lang,
                file_label,
                prof,
                assumed_hz,
                &next_ctx,
                findings,
            );
        }
    }

    for i in 0..node.child_count() {
        if let Some(child) = node.child(i) {
            walk_node(
                child,
                source,
                lang,
                file_label,
                profile,
                assumed_hz,
                pedantic,
                next_ctx.clone(),
                findings,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_gardawg_node(
    node: Node,
    source: &str,
    text: &str,
    lang: Lang,
    file_label: &str,
    pedantic: bool,
    ctx: &WalkContext,
    findings: &mut Vec<Finding>,
) {
    let kind = node.kind();
    let pos = node.start_position();
    let line = pos.row + 1;
    let col = pos.column + 1;
    let snippet = Some(text.lines().next().unwrap_or(text).trim().to_string());

    match lang {
        Lang::Rust => {
            // GR001: f64 / f32 on money/quantity identifiers
            if matches!(kind, "parameter" | "let_declaration" | "field_declaration") {
                if let Some(ty_node) = node.child_by_field_name("type") {
                    let ty = ty_node.utf8_text(source.as_bytes()).unwrap_or("").trim();
                    if matches!(ty, "f64" | "f32") {
                        let ident = node
                            .child_by_field_name("pattern")
                            .or_else(|| node.child_by_field_name("name"))
                            .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                            .unwrap_or("");
                        if is_money_name(ident) {
                            let rule_id = if ty == "f32" {
                                "GR001-FLOAT-MONEY-RUST-F32"
                            } else {
                                "GR001-FLOAT-MONEY-RUST"
                            };
                            push_finding(
                                findings, source, lang, rule_id, "gardawg-ast",
                                Severity::Error, "high", file_label, line, col, snippet.clone(),
                                format!("Floating-point type `{ty}` used for monetary or quantity identifier `{ident}`."),
                                None,
                                Some("Use integer minor units or `rust_decimal::Decimal`:\n```rust\nlet amount_cents: i64 = 1999;\n```".into()),
                                None,
                            );
                        }
                    }
                }
            }

            // GR004: let _ = <expr>; with smart exemptions
            if kind == "let_declaration" {
                let pat = node
                    .child_by_field_name("pattern")
                    .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                    .unwrap_or("")
                    .trim();
                if pat == "_" {
                    let val_txt = node
                        .child_by_field_name("value")
                        .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                        .unwrap_or("");
                    if !is_rust_let_underscore_exempt(val_txt) && !is_rust_fmt_write(val_txt, source) {
                        let is_io_risk = is_rust_critical_io_expr(val_txt);
                        if is_io_risk || pedantic {
                            push_finding(
                                findings, source, lang, "GR004-SWALLOWED-ERR-RUST", "gardawg-ast",
                                if is_io_risk { Severity::Warning } else { Severity::Note },
                                if is_io_risk { "high" } else { "pedantic" },
                                file_label, line, col, snippet.clone(),
                                "Swallowed Result/Option via `let _ = ...` on I/O or state operation.".into(),
                                None,
                                Some("Propagate with `?` or log the failure:\n```rust\nif let Err(e) = op() { tracing::warn!(\"op failed: {e}\"); }\n```".into()),
                                None,
                            );
                        }
                    }
                }
            }

            // GR005: todo!() / unimplemented!()
            if kind == "macro_invocation" {
                let mac = node
                    .child_by_field_name("macro")
                    .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                    .unwrap_or("");
                if mac == "todo" {
                    push_finding(
                        findings, source, lang, "GR005-AI-STUB-RUST-TODO", "gardawg-ast",
                        Severity::Error, "critical", file_label, line, col, snippet.clone(),
                        "Unfinished `todo!()` macro left in code.".into(),
                        None,
                        Some("Implement the function body or return a typed `Err` before merge.".into()),
                        None,
                    );
                } else if mac == "unimplemented" {
                    push_finding(
                        findings, source, lang, "GR005-AI-STUB-RUST-UNIMPL", "gardawg-ast",
                        Severity::Error, "critical", file_label, line, col, snippet.clone(),
                        "Unfinished `unimplemented!()` macro left in code.".into(),
                        None,
                        Some("Implement the function body or return a typed `Err` before merge.".into()),
                        None,
                    );
                }
            }

            // GR002 & GR007: reqwest::Client::new(), .unwrap()
            if kind == "call_expression" {
                let callee = node
                    .child_by_field_name("function")
                    .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                    .unwrap_or("");
                if callee == "reqwest::Client::new" || callee == "reqwest::blocking::get" || callee == "reqwest::get" {
                    push_finding(
                        findings, source, lang, "GR002-MISSING-TIMEOUT-RUST", "gardawg-ast",
                        Severity::Error, "high", file_label, line, col, snippet.clone(),
                        format!("`{callee}()` has no request timeout configured."),
                        None,
                        Some("Configure an explicit timeout:\n```rust\nlet client = reqwest::Client::builder().timeout(Duration::from_secs(10)).build()?;\n```".into()),
                        None,
                    );
                }
                if (callee.ends_with(".unwrap") || callee.ends_with(".expect"))
                    && !ctx.in_rust_test_mod
                    && !is_test_or_example_path(file_label)
                    && !source[..node.start_byte()].contains("#[cfg(test)]")
                {
                    push_finding(
                        findings, source, lang, "GR007-PANIC-UNWRAP-RUST", "gardawg-ast",
                        Severity::Warning, "high", file_label, line, col, snippet,
                        "`.unwrap()` in production Rust code can panic at runtime.".into(),
                        None,
                        Some("Propagate errors with `?` or `.ok_or_else(...)`:\n```rust\nlet val = expr.context(\"missing value\")?;\n```".into()),
                        None,
                    );
                }
            }
        }

        Lang::Python => {
            // GR001: typed float annotation on money identifier
            if kind == "typed_parameter" || kind == "assignment" || kind == "typed_default_parameter" {
                if let Some(ty_node) = node.child_by_field_name("type") {
                    let ty = ty_node.utf8_text(source.as_bytes()).unwrap_or("").trim();
                    let has_float = ty == "float"
                        || ty.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                            .any(|tok| tok == "float");
                    if has_float {
                        let lhs = node
                            .child_by_field_name("left")
                            .or_else(|| node.named_child(0))
                            .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                            .unwrap_or("");
                        if is_money_name(lhs) {
                            push_finding(
                                findings, source, lang, "GR001-FLOAT-MONEY-PY", "gardawg-ast",
                                Severity::Error, "high", file_label, line, col, snippet.clone(),
                                format!("Python `float` annotation used on monetary/quantity identifier `{lhs}`."),
                                None,
                                Some("Use `decimal.Decimal` or integer cents:\n```python\nfrom decimal import Decimal\namount: Decimal = Decimal(\"19.99\")\n```".into()),
                                None,
                            );
                        }
                    }
                }
            }

            // GR004: except ...: pass (always flag bare `except:` and broad `Exception`/`BaseException`;
            // exempt typed handlers in cleanup, KeyboardInterrupt, and tests/self-tests)
            if kind == "except_clause" {
                let body_txt = node
                    .children(&mut node.walk())
                    .find(|c| c.kind() == "block")
                    .and_then(|b| b.utf8_text(source.as_bytes()).ok())
                    .unwrap_or("")
                    .trim();
                if body_txt == "pass" {
                    let header = text.split(':').next().unwrap_or("").trim();
                    let catches_broad = header == "except"
                        || header
                            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                            .any(|tok| matches!(tok, "Exception" | "BaseException"));
                    let exempt = if catches_broad {
                        false
                    } else {
                        let is_kb_interrupt = header.contains("KeyboardInterrupt");
                        let in_test = ctx.in_py_test_fn || is_test_or_example_path(file_label);
                        let is_cleanup_exc =
                            header.contains("FileNotFoundError") || header.contains("ProcessLookupError");
                        let (has_else, try_is_cleanup) = node
                            .parent()
                            .filter(|p| p.kind() == "try_statement")
                            .map(|p| {
                                let mut has_else = false;
                                let mut try_cleanup = false;
                                let mut w = p.walk();
                                for ch in p.children(&mut w) {
                                    if ch.kind() == "else_clause" {
                                        has_else = true;
                                    } else if ch.kind() == "block" {
                                        let bt = ch
                                            .utf8_text(source.as_bytes())
                                            .unwrap_or("")
                                            .to_ascii_lowercase();
                                        if bt.contains("unlink")
                                            || bt.contains(".remove(")
                                            || bt.contains("os.remove")
                                            || bt.contains("rmtree")
                                            || bt.contains("rmdir")
                                            || bt.contains(".close(")
                                            || bt.contains("shutdown(")
                                            || bt.contains("kill(")
                                            || bt.contains("terminate(")
                                        {
                                            try_cleanup = true;
                                        }
                                    }
                                }
                                (has_else, try_cleanup)
                            })
                            .unwrap_or((false, false));
                        is_kb_interrupt || in_test || has_else || try_is_cleanup || is_cleanup_exc
                    };
                    if !exempt {
                        push_finding(
                            findings, source, lang, "GR004-SWALLOWED-ERR-PY", "gardawg-ast",
                            Severity::Error, "high", file_label, line, col, snippet.clone(),
                            "`except ...: pass` silently swallows failures.".into(),
                            None,
                            Some("Log and handle or re-raise the exception:\n```python\nimport logging\n\nexcept OSError as exc:\n    logging.warning(\"I/O error: %s\", exc)\n```".into()),
                            None,
                        );
                    }
                }
            }

            // GR005: raise NotImplementedError(...)
            if kind == "raise_statement" && text.contains("NotImplementedError") {
                push_finding(
                    findings, source, lang, "GR005-AI-STUB-PY", "gardawg-ast",
                    Severity::Error, "critical", file_label, line, col, snippet.clone(),
                    "Unfinished `NotImplementedError` placeholder left in code.".into(),
                    None,
                    Some("Implement the behavior before finishing.".into()),
                    None,
                );
            }

            if kind == "call" {
                let callee = node
                    .child_by_field_name("function")
                    .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                    .unwrap_or("");

                // GR002 HTTP clients
                if matches!(callee, "requests.post" | "requests.get" | "requests.put" | "requests.request")
                    && !text.contains("timeout")
                {
                    push_finding(
                        findings, source, lang, "GR002-MISSING-TIMEOUT-PY", "gardawg-ast",
                        Severity::Error, "high", file_label, line, col, snippet.clone(),
                        format!("`{callee}()` called without `timeout=` (can hang indefinitely)."),
                        None,
                        Some("Always pass an explicit timeout:\n```python\nresp = requests.post(url, json=payload, timeout=(3.05, 10))\n```".into()),
                        None,
                    );
                }
                if matches!(callee, "httpx.post" | "httpx.get" | "httpx.put") && !text.contains("timeout") {
                    push_finding(
                        findings, source, lang, "GR002-MISSING-TIMEOUT-HTTPX", "gardawg-ast",
                        Severity::Error, "high", file_label, line, col, snippet.clone(),
                        format!("`{callee}()` called without explicit `timeout=`."),
                        None,
                        Some("Pass `timeout=10.0` or use `httpx.Client(timeout=10.0)`.".into()),
                        None,
                    );
                }
                if matches!(callee, "urllib.request.urlopen" | "urlopen") && !text.contains("timeout") {
                    push_finding(
                        findings, source, lang, "GR002-MISSING-TIMEOUT-PY", "gardawg-ast",
                        Severity::Error, "high", file_label, line, col, snippet.clone(),
                        "`urllib.request.urlopen()` called without explicit `timeout=` (can hang indefinitely).".into(),
                        None,
                        Some("Pass `timeout=10.0` to `urllib.request.urlopen(url, timeout=10.0)`.".into()),
                        None,
                    );
                }
                if callee.contains("__builtins__") && (callee.contains("eval") || callee.contains("exec")) {
                    push_finding(
                        findings, source, lang, "GR006-UNSAFE-EXEC-PY", "gardawg-ast",
                        Severity::Error, "critical", file_label, line, col, snippet.clone(),
                        "Indirect dynamic `eval`/`exec` lookup executes arbitrary code.".into(),
                        None,
                        Some("Use `ast.literal_eval()` or an explicit operator/handler map.".into()),
                        None,
                    );
                }

                // GR002 Python stdlib socket.socket() & HTTPServer / ThreadingHTTPServer
                if (callee == "socket.socket" || callee == "socket") && !ctx.has_timeout_in_file {
                    push_finding(
                        findings, source, lang, "GR002-MISSING-TIMEOUT-PY-SOCKET", "gardawg-ast",
                        Severity::Error, "high", file_label, line, col, snippet.clone(),
                        "`socket.socket()` created without `.settimeout(...)` \u{2014} blocking recv/connect can hang forever.".into(),
                        None,
                        Some("Set an explicit socket timeout immediately after creation:\n```python\nsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\nsock.settimeout(2.0)\n```".into()),
                        None,
                    );
                }
                if (callee.ends_with("HTTPServer") || callee.ends_with("ThreadingHTTPServer"))
                    && !ctx.has_http_timeout_in_file
                {
                    push_finding(
                        findings, source, lang, "GR002-MISSING-TIMEOUT-PY-HTTPSERVER", "gardawg-ast",
                        Severity::Error, "high", file_label, line, col, snippet.clone(),
                        "`HTTPServer`/`ThreadingHTTPServer` created without `.timeout` / `daemon_threads = True`.".into(),
                        None,
                        Some("Set socket/server timeout and daemon threads:\n```python\nserver = ThreadingHTTPServer(addr, Handler)\nserver.daemon_threads = True\nserver.timeout = 5.0\n```".into()),
                        None,
                    );
                }

                // Non-atomic JSON/state overwrites: open(..., "w") without os.replace()
                if callee == "open" && (text.contains("\"w\"") || text.contains("'w'")) {
                    let lower_t = text.to_ascii_lowercase();
                    if (lower_t.contains(".json") || lower_t.contains("state") || lower_t.contains("config"))
                        && !ctx.has_atomic_replace_in_file
                    {
                        push_finding(
                            findings, source, lang, "GR004-NON-ATOMIC-WRITE-PY", "gardawg-ast",
                            Severity::Warning, "high", file_label, line, col, snippet.clone(),
                            "Direct `open(..., \"w\")` overwrite of JSON/state file risks corruption on crash.".into(),
                            None,
                            Some("Write to a temp file and atomically swap with `os.replace()`:\n```python\nwith open(path + \".tmp\", \"w\") as f:\n    json.dump(data, f)\nos.replace(path + \".tmp\", path)\n```".into()),
                            None,
                        );
                    }
                }

                // GR003 idempotency
                if callee == "requests.post" && missing_idempotency_nearby(source, node.start_byte()) {
                    push_finding(
                        findings, source, lang, "GR003-IDEMPOTENCY-PY", "gardawg-ast",
                        Severity::Warning, "medium", file_label, line, col, snippet.clone(),
                        "POST request missing visible idempotency key header.".into(),
                        None,
                        Some("Include `headers={\"Idempotency-Key\": str(uuid.uuid4())}`.".into()),
                        None,
                    );
                }

                // GR006 security
                if callee == "eval" {
                    push_finding(
                        findings, source, lang, "GR006-UNSAFE-EVAL-PY", "gardawg-ast",
                        Severity::Error, "critical", file_label, line, col, snippet.clone(),
                        "Dynamic `eval()` risks arbitrary code execution.".into(),
                        None,
                        Some("Use `ast.literal_eval()` for literals or `json.loads()` for JSON.".into()),
                        None,
                    );
                } else if callee == "exec" {
                    push_finding(
                        findings, source, lang, "GR006-UNSAFE-EXEC-PY", "gardawg-ast",
                        Severity::Error, "critical", file_label, line, col, snippet.clone(),
                        "Dynamic `exec()` risks arbitrary code execution.".into(),
                        None,
                        Some("Avoid `exec()` and use explicit functions or dispatch tables.".into()),
                        None,
                    );
                } else if matches!(callee, "subprocess.run" | "subprocess.Popen")
                    && (text.contains("shell=True") || text.contains("shell = True"))
                {
                    let rule_id = if callee.ends_with("Popen") {
                        "GR006-SHELL-POPEN-PY"
                    } else {
                        "GR006-SHELL-INJECTION-PY"
                    };
                    push_finding(
                        findings, source, lang, rule_id, "gardawg-ast",
                        Severity::Error, "critical", file_label, line, col, snippet,
                        format!("`{callee}(..., shell=True)` risks command injection."),
                        None,
                        Some("Pass an argument list with `shell=False`:\n```python\nsubprocess.run([\"cmd\", arg], shell=False, check=True, timeout=10)\n```".into()),
                        None,
                    );
                }
            }
        }

        Lang::TypeScript | Lang::JavaScript => {
            let sfx = lang.suffix();

            // GR001: multiplication on money identifier
            if kind == "binary_expression" && text.contains('*') && is_money_name(text) {
                push_finding(
                    findings, source, lang, &format!("GR001-FLOAT-MONEY-{sfx}"), "gardawg-ast",
                    Severity::Warning, "medium", file_label, line, col, snippet.clone(),
                    "Floating-point multiplication on monetary/quantity identifier.".into(),
                    None,
                    Some("Compute in integer minor units (cents) or `decimal.js`.".into()),
                    None,
                );
            }

            // GR001: TS/JS property_signature with `: number` on monetary identifier (excluding integer minor-unit suffixes like _cents / _bps)
            let prop_ident = text
                .split(':')
                .next()
                .unwrap_or("")
                .trim()
                .trim_end_matches('?')
                .to_ascii_lowercase();
            let is_minor_unit_name = prop_ident.ends_with("_cents")
                || prop_ident.ends_with("cents")
                || prop_ident.ends_with("_minor")
                || prop_ident.ends_with("minor")
                || prop_ident.ends_with("_bps")
                || prop_ident.ends_with("bps");
            if kind == "property_signature" && text.contains(": number") && is_money_name(text) && !is_minor_unit_name {
                push_finding(
                    findings, source, lang, &format!("GR001-FLOAT-MONEY-{sfx}"), "gardawg-ast",
                    Severity::Warning, "medium", file_label, line, col, snippet.clone(),
                    "Floating-point `number` type used on monetary/quantity property.".into(),
                    None,
                    Some("Represent currency in integer minor units (cents) or `decimal.js`.".into()),
                    None,
                );
            }

            // GR004: empty or comment-only catch block
            if kind == "catch_clause" {
                let has_stmt = node
                    .child_by_field_name("body")
                    .map(|b| {
                        let mut w = b.walk();
                        let has = b.named_children(&mut w).any(|c| c.kind() != "comment");
                        has
                    })
                    .unwrap_or(false);
                if !has_stmt {
                    push_finding(
                        findings, source, lang, &format!("GR004-SWALLOWED-ERR-{sfx}"), "gardawg-ast",
                        Severity::Error, "high", file_label, line, col, snippet.clone(),
                        "Empty or comment-only `catch` block silently swallows exception.".into(),
                        None,
                        Some("Log, rethrow, or return a typed error inside `catch`.".into()),
                        None,
                    );
                }
            }

            // GR005: throw new Error("not implemented")
            if kind == "throw_statement" && text.to_ascii_lowercase().contains("not implemented") {
                push_finding(
                    findings, source, lang, &format!("GR005-AI-STUB-{sfx}"), "gardawg-ast",
                    Severity::Error, "critical", file_label, line, col, snippet.clone(),
                    "Placeholder `Error(\"not implemented\")` left in code.".into(),
                    None,
                    Some("Implement behavior before merge.".into()),
                    None,
                );
            }

            // GR006: new Function(...)
            if kind == "new_expression" {
                let ctor = node
                    .child_by_field_name("constructor")
                    .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                    .unwrap_or("");
                if ctor == "Function" {
                    push_finding(
                        findings, source, lang, &format!("GR006-UNSAFE-FUNC-{sfx}"), "gardawg-ast",
                        Severity::Error, "critical", file_label, line, col, snippet.clone(),
                        "`new Function()` compiles arbitrary strings as executable code.".into(),
                        None,
                        Some("Replace dynamic code construction with static functions or lookup tables.".into()),
                        None,
                    );
                }
            }

            if kind == "call_expression" {
                let callee = node
                    .child_by_field_name("function")
                    .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                    .unwrap_or("");
                if callee == "fetch" && !text.contains("signal") && !text.contains("timeout") {
                    push_finding(
                        findings, source, lang, &format!("GR002-MISSING-TIMEOUT-{sfx}"), "gardawg-ast",
                        Severity::Error, "high", file_label, line, col, snippet.clone(),
                        "`fetch()` called without an `AbortSignal` / timeout.".into(),
                        None,
                        Some("Pass an AbortSignal timeout:\n```js\nconst res = await fetch(url, { signal: AbortSignal.timeout(10_000) });\n```".into()),
                        None,
                    );
                }
                if callee.starts_with("axios.") && !text.contains("timeout") {
                    push_finding(
                        findings, source, lang, &format!("GR002-MISSING-TIMEOUT-AXIOS-{sfx}"), "gardawg-ast",
                        Severity::Error, "high", file_label, line, col, snippet.clone(),
                        format!("`{callee}()` called without explicit `timeout`."),
                        None,
                        Some("Pass `{ timeout: 10000 }` in Axios request config.".into()),
                        None,
                    );
                }
                if callee == "fetch"
                    && text.to_ascii_uppercase().contains("POST")
                    && missing_idempotency_nearby(source, node.start_byte())
                {
                    push_finding(
                        findings, source, lang, &format!("GR003-IDEMPOTENCY-{sfx}"), "gardawg-ast",
                        Severity::Warning, "medium", file_label, line, col, snippet.clone(),
                        "POST request missing visible idempotency key header.".into(),
                        None,
                        Some("Include an `Idempotency-Key` header in `fetch` headers.".into()),
                        None,
                    );
                }
                if callee == "eval" {
                    push_finding(
                        findings, source, lang, &format!("GR006-UNSAFE-EVAL-{sfx}"), "gardawg-ast",
                        Severity::Error, "critical", file_label, line, col, snippet,
                        "Dynamic `eval()` execution enables code injection.".into(),
                        None,
                        Some("Parse structured data with `JSON.parse()` instead of `eval()`.".into()),
                        None,
                    );
                }
            }
        }

        Lang::Cpp => {
            if kind == "call_expression" {
                let callee = node
                    .child_by_field_name("function")
                    .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                    .unwrap_or("");
                let base_name = callee.rsplit("::").next().unwrap_or(callee);

                // GR002: Blocking recv/recvfrom/connect without appropriate timeout handling
                if matches!(base_name, "recv" | "recvfrom") && !ctx.has_c_socket_timeout_in_file {
                    push_finding(
                        findings, source, lang, "GR002-MISSING-TIMEOUT-CPP", "gardawg-ast",
                        Severity::Error, "high", file_label, line, col, snippet.clone(),
                        format!("Blocking `{base_name}()` call without `SO_RCVTIMEO` or `select`/`poll` timeout."),
                        None,
                        Some("Configure socket receive timeout before I/O:\n```c\nstruct timeval tv = { .tv_sec = 5, .tv_usec = 0 };\nsetsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));\n```".into()),
                        None,
                    );
                } else if base_name == "connect" && !ctx.has_c_connect_timeout_in_file && !callee.contains('.') && !callee.contains("->") && (callee == "connect" || callee == "::connect") && extract_cpp_call_args(node, source).len() == 3 {
                    push_finding(
                        findings, source, lang, "GR002-MISSING-TIMEOUT-CPP", "gardawg-ast",
                        Severity::Error, "high", file_label, line, col, snippet.clone(),
                        "Blocking `connect()` call without non-blocking `select`/`poll` timeout (`SO_RCVTIMEO` does not bound `connect()`).".into(),
                        None,
                        Some("Use non-blocking `connect()` with `poll()`/`select()`:\n```c\nfcntl(sock, F_SETFL, fcntl(sock, F_GETFL, 0) | O_NONBLOCK);\nif (connect(sock, addr, addrlen) < 0 && errno == EINPROGRESS) {\n    struct pollfd pfd = { .fd = sock, .events = POLLOUT };\n    if (poll(&pfd, 1, 5000) <= 0) { /* timeout or error */ }\n}\n```".into()),
                        None,
                    );
                }

                // GR004: Ignored return codes on critical I/O/system calls without (void) cast
                if matches!(
                    base_name,
                    "write"
                        | "fwrite"
                        | "fflush"
                        | "fsync"
                        | "sendto"
                        | "send"
                        | "recv"
                        | "recvfrom"
                        | "read"
                        | "fread"
                        | "connect"
                        | "bind"
                        | "listen"
                        | "snprintf"
                        | "scanf"
                        | "sscanf"
                        | "fscanf"
                        | "fopen"
                        | "pthread_mutex_lock"
                ) {
                    let is_bare_stmt = node
                        .parent()
                        .map(|p| p.kind() == "expression_statement")
                        .unwrap_or(false);
                    if is_bare_stmt {
                        push_finding(
                            findings, source, lang, "GR004-IGNORED-RETURN-CPP", "gardawg-ast",
                            Severity::Warning, "high", file_label, line, col, snippet.clone(),
                            format!("Return value of `{base_name}()` is silently ignored."),
                            None,
                            Some(ignored_cpp_return_remediation(base_name)),
                            None,
                        );
                    }
                }

                // GR006: Unchecked memcpy/memmove without sizeof(dst) or bounds guard
                if matches!(base_name, "memcpy" | "memmove") {
                    let args = extract_cpp_call_args(node, source);
                    if args.len() == 3 {
                        let dst_compact: String = args[0].chars().filter(|c| !c.is_whitespace()).collect();
                        let len_compact: String = args[2].chars().filter(|c| !c.is_whitespace()).collect();
                        let dst_base = dst_compact.trim_start_matches('&');
                        let bounded_by_dst_sizeof = len_compact == format!("sizeof({dst_base})")
                            || len_compact == format!("sizeof*{dst_base}");
                        let mut win_start = node.start_byte().saturating_sub(640);
                        while win_start > 0 && !source.is_char_boundary(win_start) {
                            win_start -= 1;
                        }
                        let before = &source[win_start..node.start_byte()];
                        let len_trim = args[2].trim();
                        let len_lower = len_compact.to_ascii_lowercase();
                        let has_bounds_guard = len_lower.contains("min(") || (len_compact.contains('?') && len_compact.contains(':'))
                            || (before.contains("sizeof(") && (before.contains('<') || before.contains("<=") || before.contains('>')))
                            || before.contains(&format!("{len_trim}<"))
                            || before.contains(&format!("{len_trim} <"))
                            || before.contains(&format!("{len_trim}<="))
                            || before.contains(&format!("{len_trim} <="));
                        let is_ptr_expr = dst_compact.contains('+')
                            || dst_compact.contains('-')
                            || dst_compact.contains('(')
                            || dst_compact.starts_with('*');
                        let root_ident = dst_base
                            .split(['.', '[', '>'])
                            .filter(|s| !s.is_empty())
                            .last()
                            .unwrap_or(dst_base);
                        let is_known_fixed_array = !is_ptr_expr
                            && (ctx.cpp_array_sizes.contains_key(dst_base)
                                || ctx.cpp_array_sizes.contains_key(root_ident));
                        if (is_known_fixed_array || pedantic) && !bounded_by_dst_sizeof && !has_bounds_guard {
                            push_finding(
                                findings, source, lang, "GR006-UNCHECKED-MEMCPY-CPP", "gardawg-ast",
                                Severity::Error, "high", file_label, line, col, snippet.clone(),
                                format!("Unchecked `{base_name}()` length `{}` has no visible `sizeof({})` or bounds check.", args[2].trim(), args[0].trim()),
                                None,
                                Some(format!("Validate length against destination capacity before `{base_name}`:\n```c\nif (len > sizeof(dst)) {{ return -EINVAL; }}\n{base_name}(dst, src, len);\n```")),
                                None,
                            );
                        }
                    }
                }

                // GR006: Unsafe unbounded buffer/command calls
                if matches!(base_name, "strcpy" | "strcat" | "sprintf" | "gets" | "system" | "popen") {
                    push_finding(
                        findings, source, lang, "GR006-UNSAFE-C-CALL", "gardawg-ast",
                        Severity::Error, "critical", file_label, line, col, snippet.clone(),
                        format!("Unsafe unbounded C call `{base_name}()` risks buffer overflow or command injection."),
                        None,
                        Some("Use bounded equivalents (`snprintf`, `strncpy` with null-termination, or `execvp`) instead.".into()),
                        None,
                    );
                }

                // GR007: assert() in non-test paths or unchecked malloc/calloc/realloc
                if base_name == "assert" && !is_test_or_example_path(file_label) {
                    push_finding(
                        findings, source, lang, "GR007-ASSERT-IN-PROD-CPP", "gardawg-ast",
                        Severity::Warning, "medium", file_label, line, col, snippet.clone(),
                        "`assert()` in non-test C/C++ code aborts the process in debug builds and vanishes under `-DNDEBUG`.".into(),
                        None,
                        Some("Return an explicit error code instead of `assert()`.".into()),
                        None,
                    );
                }
                if matches!(base_name, "malloc" | "calloc" | "realloc") {
                    let window_end = (node.end_byte() + 200).min(source.len());
                    let after = &source[node.end_byte()..window_end];
                    if !after.contains("NULL") && !after.contains("nullptr") && !after.contains("if (!") && !after.contains("if(!") {
                        push_finding(
                            findings, source, lang, "GR007-UNCHECKED-ALLOC-CPP", "gardawg-ast",
                            Severity::Warning, "high", file_label, line, col, snippet.clone(),
                            format!("Allocation `{base_name}()` has no visible NULL check."),
                            None,
                            Some("Check allocation result before use:\n```c\nvoid *p = malloc(n);\nif (!p) { return -ENOMEM; }\n```".into()),
                            None,
                        );
                    }
                }
            } else if kind == "if_statement" {
                if let Some(conseq) = node.child_by_field_name("consequence") {
                    if conseq.kind() == "compound_statement" && cpp_compound_stmt_count(conseq) == 0 {
                        push_finding(
                            findings, source, lang, "GR004-EMPTY-ERROR-BRANCH-CPP", "gardawg-ast",
                            Severity::Warning, "high", file_label, line, col, snippet.clone(),
                            "Empty `if` branch leaves error or control path silently unhandled.".into(),
                            None,
                            Some("Handle or log the condition explicitly (or return an error code) rather than leaving an empty block.".into()),
                            None,
                        );
                    }
                }
                if let Some(alt) = node.child_by_field_name("alternative") {
                    if let Some(body) = (0..alt.named_child_count())
                        .filter_map(|i| alt.named_child(i))
                        .find(|n| n.kind() == "compound_statement")
                    {
                        if cpp_compound_stmt_count(body) == 0 {
                            let ap = alt.start_position();
                            let alt_snip = alt.utf8_text(source.as_bytes()).ok().map(|s| s.lines().next().unwrap_or(s).trim().to_string());
                            push_finding(
                                findings, source, lang, "GR004-EMPTY-ERROR-BRANCH-CPP", "gardawg-ast",
                                Severity::Warning, "high", file_label, ap.row + 1, ap.column + 1, alt_snip,
                                "Empty `else` branch leaves fallback/error path silently unhandled.".into(),
                                None,
                                Some("Handle the `else` path explicitly or remove the dead branch.".into()),
                                None,
                            );
                        }
                    }
                }
            } else if kind == "function_definition" {
                if let Some(body) = node.child_by_field_name("body") {
                    if body.kind() == "compound_statement" {
                        // GR005-STUB-BODY-CPP
                        let is_ctor_init = (0..node.child_count())
                            .filter_map(|i| node.child(i))
                            .any(|c| c.kind() == "field_initializer_list");
                        let decl_txt = node
                            .child_by_field_name("declarator")
                            .and_then(|d| d.utf8_text(source.as_bytes()).ok())
                            .unwrap_or("");
                        let fn_header = node
                            .utf8_text(source.as_bytes())
                            .unwrap_or("")
                            .split('{')
                            .next()
                            .unwrap_or("");
                        let prev_txt = node
                            .prev_named_sibling()
                            .and_then(|s| s.utf8_text(source.as_bytes()).ok())
                            .unwrap_or("");
                        let is_weak_hook = fn_header.contains("__weak")
                            || prev_txt.contains("__weak")
                            || (fn_header.contains("__attribute__") && fn_header.contains("weak"))
                            || fn_header.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').any(|w| w == "WEAK");
                        let is_arduino_hook = decl_txt.starts_with("loop(") || decl_txt.starts_with("setup(");
                        let is_header = file_label.ends_with(".h") || file_label.ends_with(".hpp");
                        if !is_test_or_example_path(file_label) && !is_ctor_init && !is_arduino_hook && !is_weak_hook {
                            let stmt_cnt = cpp_compound_stmt_count(body);
                            let body_txt = body.utf8_text(source.as_bytes()).unwrap_or("");
                            let body_lower = body_txt.to_ascii_lowercase();
                            let has_stub_marker = body_lower.contains("todo")
                                || body_lower.contains("fixme")
                                || body_lower.contains("stub")
                                || body_lower.contains("placeholder")
                                || body_lower.contains("not implemented")
                                || body_lower.contains("unimplemented");
                            let is_trivial_stub_ret = stmt_cnt == 1 && is_cpp_trivial_return_body(body, source);
                            if (stmt_cnt == 0 && (!is_header || has_stub_marker)) || (is_trivial_stub_ret && has_stub_marker) {
                                push_finding(
                                    findings, source, lang, "GR005-STUB-BODY-CPP", "gardawg-ast",
                                    Severity::Warning, "medium", file_label, line, col, snippet.clone(),
                                    "C/C++ function has an empty or stubbed body.".into(),
                                    None,
                                    Some("Implement the function body or return an explicit status/error rather than leaving a stub.".into()),
                                    None,
                                );
                            }
                        }

                        // GR004-RESOURCE-LEAK-CPP: intra-function fopen/open/socket/accept leak or early return leak
                        check_cpp_resource_leaks(body, source, lang, file_label, findings);
                    }
                }
            }
        }
    }
}

fn ignored_cpp_return_remediation(base_name: &str) -> String {
    let example = match base_name {
        "fopen" => "FILE *fp = fopen(path, \"r\");\nif (!fp) { perror(\"fopen\"); return -1; }".to_string(),
        "snprintf" => "int n = snprintf(buf, sizeof(buf), ...);\nif (n < 0 || (size_t)n >= sizeof(buf)) { /* handle truncation/error */ }".to_string(),
        "scanf" | "sscanf" | "fscanf" => format!("if ({base_name}(...) != expected_fields) {{ /* handle parse error */ }}"),
        "connect" | "bind" | "listen" => format!("if ({base_name}(...) < 0) {{ perror(\"{base_name}\"); return -1; }}"),
        "send" | "sendto" | "recv" | "recvfrom" | "read" | "write" => {
            format!("ssize_t n = {base_name}(...);\nif (n < 0) {{ perror(\"{base_name}\"); }}")
        }
        "fread" | "fwrite" => format!("if ({base_name}(...) != expected_count) {{ /* handle short I/O */ }}"),
        "pthread_mutex_lock" => "if (pthread_mutex_lock(&mtx) != 0) { /* handle lock failure */ }".to_string(),
        _ => format!("if ({base_name}(...) < 0) {{ perror(\"{base_name}\"); }}"),
    };
    format!("Check the return code of `{base_name}()` or cast `(void)` if intentionally ignored:\n```c\n{example}\n```")
}

fn extract_cpp_call_args<'a>(node: Node, source: &'a str) -> Vec<&'a str> {
    let mut out = Vec::new();
    if let Some(args_node) = node.child_by_field_name("arguments") {
        for i in 0..args_node.named_child_count() {
            if let Some(ch) = args_node.named_child(i) {
                if let Ok(t) = ch.utf8_text(source.as_bytes()) {
                    out.push(t);
                }
            }
        }
    }
    out
}

fn cpp_compound_stmt_count(compound: Node) -> usize {
    (0..compound.named_child_count())
        .filter_map(|i| compound.named_child(i))
        .filter(|n| n.kind() != "comment")
        .count()
}

fn is_cpp_trivial_return_body(compound: Node, source: &str) -> bool {
    for i in 0..compound.named_child_count() {
        if let Some(ch) = compound.named_child(i) {
            if ch.kind() == "comment" {
                continue;
            }
            if ch.kind() == "return_statement" {
                let compact: String = ch
                    .utf8_text(source.as_bytes())
                    .unwrap_or("")
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                return matches!(
                    compact.as_str(),
                    "return;" | "return0;" | "return-1;" | "returnNULL;" | "returnnullptr;" | "returnfalse;" | "returntrue;"
                );
            }
            return false;
        }
    }
    false
}

fn cpp_type_elem_bytes(type_text: &str) -> usize {
    let t = type_text.trim();
    if t.contains("uint16_t") || t.contains("int16_t") || t.contains("short") {
        2
    } else if t.contains("uint32_t") || t.contains("int32_t") || t.contains("float") {
        4
    } else if t.contains("uint64_t") || t.contains("int64_t") || t.contains("double") {
        8
    } else {
        1
    }
}

fn collect_cpp_array_sizes(root: Node, source: &str) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "declaration" | "field_declaration") {
            let type_txt = node
                .child_by_field_name("type")
                .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                .unwrap_or("");
            let elem_sz = cpp_type_elem_bytes(type_txt);
            for i in 0..node.named_child_count() {
                if let Some(ch) = node.named_child(i) {
                    let decl = if ch.kind() == "init_declarator" {
                        ch.child_by_field_name("declarator")
                    } else {
                        Some(ch)
                    };
                    if let Some(arr) = decl.filter(|d| d.kind() == "array_declarator") {
                        let name = arr
                            .child_by_field_name("declarator")
                            .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                            .map(|s| s.trim().to_string());
                        let size_val = arr
                            .child_by_field_name("size")
                            .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                            .and_then(|s| s.trim().parse::<usize>().ok());
                        if let (Some(name), Some(len)) = (name, size_val) {
                            if !name.is_empty() && len > 0 {
                                map.insert(name, len.saturating_mul(elem_sz));
                            }
                        }
                    }
                }
            }
        }
        for i in (0..node.child_count()).rev() {
            if let Some(ch) = node.child(i) {
                stack.push(ch);
            }
        }
    }
    map
}

fn check_cpp_resource_leaks(
    body: Node,
    source: &str,
    lang: Lang,
    file_label: &str,
    findings: &mut Vec<Finding>,
) {
    struct Acq {
        var: String,
        callee: String,
        start_byte: usize,
        end_byte: usize,
        line: usize,
        col: usize,
        snippet: Option<String>,
    }

    fn walk_collect<'t, 's>(
        node: Node<'t>,
        source: &'s str,
        acqs: &mut Vec<Acq>,
        closes: &mut Vec<(String, usize)>,
        returns: &mut Vec<(Node<'t>, usize, String)>,
        gotos: &mut Vec<usize>,
    ) {
        match node.kind() {
            "init_declarator" => {
                if let (Some(decl), Some(val)) = (node.child_by_field_name("declarator"), node.child_by_field_name("value")) {
                    if val.kind() == "call_expression" {
                        let callee = val
                            .child_by_field_name("function")
                            .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                            .unwrap_or("");
                        let base = callee.rsplit("::").next().unwrap_or(callee);
                        if matches!(base, "fopen" | "open" | "socket" | "accept") {
                            let dtxt = decl.utf8_text(source.as_bytes()).unwrap_or("").trim();
                            let var = dtxt.trim_start_matches('*').trim().to_string();
                            if var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !var.is_empty() {
                                let pos = node.start_position();
                                let snip = node.utf8_text(source.as_bytes()).ok().map(|s| s.lines().next().unwrap_or(s).trim().to_string());
                                acqs.push(Acq {
                                    var,
                                    callee: base.to_string(),
                                    start_byte: node.start_byte(),
                                    end_byte: node.end_byte(),
                                    line: pos.row + 1,
                                    col: pos.column + 1,
                                    snippet: snip,
                                });
                            }
                        }
                    }
                }
            }
            "assignment_expression" => {
                if let (Some(lhs), Some(rhs)) = (node.child_by_field_name("left"), node.child_by_field_name("right")) {
                    if rhs.kind() == "call_expression" {
                        let callee = rhs
                            .child_by_field_name("function")
                            .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                            .unwrap_or("");
                        let base = callee.rsplit("::").next().unwrap_or(callee);
                        if matches!(base, "fopen" | "open" | "socket" | "accept") {
                            let var = lhs.utf8_text(source.as_bytes()).unwrap_or("").trim().to_string();
                            if var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !var.is_empty() {
                                let pos = node.start_position();
                                let snip = node.utf8_text(source.as_bytes()).ok().map(|s| s.lines().next().unwrap_or(s).trim().to_string());
                                acqs.push(Acq {
                                    var,
                                    callee: base.to_string(),
                                    start_byte: node.start_byte(),
                                    end_byte: node.end_byte(),
                                    line: pos.row + 1,
                                    col: pos.column + 1,
                                    snippet: snip,
                                });
                            }
                        }
                    }
                }
            }
            "call_expression" => {
                let callee = node
                    .child_by_field_name("function")
                    .and_then(|n| n.utf8_text(source.as_bytes()).ok())
                    .unwrap_or("");
                let base = callee.rsplit("::").next().unwrap_or(callee);
                if matches!(base, "fclose" | "close" | "closesocket") {
                    let args = extract_cpp_call_args(node, source);
                    if let Some(arg0) = args.first() {
                        closes.push((arg0.trim().to_string(), node.start_byte()));
                    }
                }
            }
            "return_statement" => {
                let txt = node.utf8_text(source.as_bytes()).unwrap_or("").trim().to_string();
                returns.push((node, node.start_byte(), txt));
            }
            "goto_statement" => {
                gotos.push(node.start_byte());
            }
            _ => {}
        }
        for i in 0..node.child_count() {
            if let Some(ch) = node.child(i) {
                walk_collect(ch, source, acqs, closes, returns, gotos);
            }
        }
    }

    let mut acqs = Vec::new();
    let mut closes = Vec::new();
    let mut returns = Vec::new();
    let mut gotos = Vec::new();
    walk_collect(body, source, &mut acqs, &mut closes, &mut returns, &mut gotos);

    for acq in acqs {
        let returned_handle = returns.iter().any(|(_, _, txt)| {
            let val = txt.strip_prefix("return").unwrap_or("").trim().trim_end_matches(';').trim();
            val == acq.var
        });
        if returned_handle {
            continue;
        }
        let close_bytes: Vec<usize> = closes
            .iter()
            .filter(|(v, b)| v == &acq.var && *b > acq.end_byte)
            .map(|(_, b)| *b)
            .collect();

        if close_bytes.is_empty() {
            push_finding(
                findings, source, lang, "GR004-RESOURCE-LEAK-CPP", "gardawg-ast",
                Severity::Warning, "high", file_label, acq.line, acq.col, acq.snippet.clone(),
                format!("Handle `{}` opened via `{}()` has no matching `fclose`/`close` in this function.", acq.var, acq.callee),
                None,
                Some(format!("Ensure `{}` is closed on all exit paths before returning.", acq.var)),
                None,
            );
            continue;
        }

        let max_close = *close_bytes.iter().max().unwrap_or(&0);
        let has_goto_cleanup = gotos.iter().any(|&gb| gb > acq.end_byte && gb < max_close);
        if has_goto_cleanup {
            continue;
        }

        for (ret_node, ret_byte, _) in &returns {
            if *ret_byte <= acq.end_byte || *ret_byte >= max_close {
                continue;
            }
            // Check if this early return is inside an error/null guard on the handle itself
            let mut is_self_guard = false;
            let mut cur = ret_node.parent();
            while let Some(p) = cur {
                if p.start_byte() < acq.start_byte {
                    break;
                }
                if p.kind() == "if_statement" {
                    if let Some(cond) = p.child_by_field_name("condition") {
                        let c: String = cond.utf8_text(source.as_bytes()).unwrap_or("").chars().filter(|ch| !ch.is_whitespace()).collect();
                        let v = &acq.var;
                        if c.contains(&format!("!{v}"))
                            || c.contains(&format!("{v}==NULL"))
                            || c.contains(&format!("NULL=={v}"))
                            || c.contains(&format!("{v}==nullptr"))
                            || c.contains(&format!("{v}<0"))
                            || c.contains(&format!("{v}<=-1"))
                            || c.contains(&format!("{v}==-1"))
                            || c.contains("INVALID_SOCKET")
                        {
                            is_self_guard = true;
                            break;
                        }
                    }
                }
                cur = p.parent();
            }
            if is_self_guard {
                continue;
            }
            let closed_before_ret_in_block = ret_node.parent().map(|blk| {
                close_bytes.iter().any(|&cb| cb >= blk.start_byte() && cb < *ret_byte)
            }).unwrap_or(false);
            if !closed_before_ret_in_block {
                let rp = ret_node.start_position();
                let rsnip = ret_node.utf8_text(source.as_bytes()).ok().map(|s| s.trim().to_string());
                push_finding(
                    findings, source, lang, "GR004-RESOURCE-LEAK-CPP", "gardawg-ast",
                    Severity::Warning, "high", file_label, rp.row + 1, rp.column + 1, rsnip,
                    format!("Early `return` leaks handle `{}` opened via `{}()`.", acq.var, acq.callee),
                    None,
                    Some(format!("Close `{}` before returning (or jump to a shared cleanup label).", acq.var)),
                    None,
                );
                break;
            }
        }
    }
}

fn is_rust_let_underscore_exempt(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    // Non-blocking channel teardown / send (mpsc, oneshot, crossbeam, etc.)
    if (lower.contains(".send(") || lower.contains(".try_send("))
        && (lower.contains("tx") || lower.contains("sender") || lower.contains("chan") || lower.contains("notify") || lower.contains("metrics"))
    {
        return true;
    }
    if lower.contains("mpsc") || lower.contains("oneshot") || lower.contains("tx.") || lower.contains("sender.") {
        return true;
    }
    // Best-effort temp file / cleanup
    if lower.contains("remove_file") || lower.contains("remove_dir") || lower.contains("fs::remove") {
        return true;
    }
    // Graceful shutdown / close / timeout close / join / abort
    if lower.contains("shutdown") || lower.contains("close(") || lower.contains("abort(") || lower.contains("kill(") {
        return true;
    }
    if lower.contains("timeout(") && (lower.contains("close") || lower.contains("shutdown")) {
        return true;
    }
    false
}

fn is_rust_fmt_write(val: &str, source: &str) -> bool {
    let t = val.trim_start();
    if !(t.starts_with("write!(") || t.starts_with("writeln!(")) {
        return false;
    }
    if source.contains("fmt::Write") && !source.contains("io::Write") {
        return true;
    }
    if let Some((_, rest)) = t.split_once('(') {
        let target = rest
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches("&mut ")
            .trim();
        let tl = target.to_ascii_lowercase();
        if matches!(
            tl.as_str(),
            "out" | "s" | "buf" | "dst" | "output" | "text" | "msg" | "line" | "hex" | "json"
        ) {
            return true;
        }
    }
    false
}

fn is_rust_critical_io_expr(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    lower.contains("write")
        || lower.contains("flush")
        || lower.contains("sync")
        || lower.contains("fs::")
        || lower.contains("file")
        || lower.contains("socket")
        || lower.contains("stream")
        || lower.contains("send")
        || lower.contains("recv")
        || lower.contains("connect")
        || lower.contains("bind")
        || lower.contains("persist")
        || lower.contains("save")
        || lower.contains("commit")
        || lower.contains("db")
        || lower.contains("sql")
        || lower.contains("http")
}

fn missing_idempotency_nearby(src: &str, offset: usize) -> bool {
    let mut start = offset.saturating_sub(300).min(src.len());
    while start > 0 && !src.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (offset + 400).min(src.len());
    while end < src.len() && !src.is_char_boundary(end) {
        end += 1;
    }
    let window = src[start..end].to_ascii_lowercase();
    !(window.contains("idempotency") || window.contains("idempotent"))
}

fn is_radio_rf_profile(profile: &LinkProfile) -> bool {
    let id = profile.id.as_ref();
    id.starts_with("lora-")
        || id.starts_with("ble-")
        || id.starts_with("leo-sat")
        || id.starts_with("esp-now")
}

fn is_uart_profile(profile: &LinkProfile) -> bool {
    let id = profile.id.as_ref();
    id.starts_with("uart-") || id.starts_with("rs485-")
}

fn is_pc_receiver_file(file_label: &str) -> bool {
    let lower = file_label.to_ascii_lowercase();
    let fname = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    lower.contains("receiver")
        || lower.contains("forwarder")
        || lower.contains("gateway")
        || lower.contains("bridge")
        || fname.starts_with("forward")
}

fn is_pc_forwarder_call(callee: &str) -> bool {
    let lower = callee.to_ascii_lowercase();
    lower.starts_with("forwarder.")
        || lower.starts_with("http_client.")
        || lower.starts_with("requests.")
        || lower.starts_with("httpx.")
        || lower.starts_with("urllib.")
        || lower.starts_with("ureq::")
        || lower.starts_with("reqwest::")
        || lower == "fetch"
        || lower.ends_with(".fetch")
}

fn is_inside_local_disk_or_log(node: Node, source: &str) -> bool {
    let mut cur = node.parent();
    for _ in 0..4 {
        let Some(p) = cur else { break };
        if matches!(p.kind(), "call" | "call_expression" | "macro_invocation") {
            let pt = p.utf8_text(source.as_bytes()).unwrap_or("").to_ascii_lowercase();
            if pt.starts_with("print(")
                || pt.contains("logging.")
                || pt.contains("logger.")
                || pt.contains("log_file.")
                || pt.contains("jsonl")
                || pt.contains("csv_file.")
                || pt.contains("writeln!(")
                || pt.contains("f.write(")
                || pt.contains("fp.write(")
            {
                return true;
            }
        }
        cur = p.parent();
    }
    false
}

fn is_non_network_sink_call(callee: &str, text: &str, ctx: &WalkContext) -> bool {
    let lower = callee.to_ascii_lowercase();
    // Explicit in-memory channel or local disk writer keywords
    if lower.contains("mpsc")
        || lower.contains("oneshot")
        || lower.contains("channel")
        || lower.contains("bufwriter")
        || lower.contains("stderr")
        || lower.contains("stdout")
        || lower.contains("file")
        || lower.contains("logger")
        || lower.contains("log.")
        || lower.contains("u8g2")
        || lower.contains("tft.")
        || lower.contains("oled")
        || lower.contains("lcd.")
        || lower.contains("epd.")
        || lower.contains("display.")
        || lower.contains("update.write")
        || lower.contains("eeprom")
        || lower.contains("preferences")
        || lower.contains("spiffs")
        || lower.contains("littlefs")
        || text.contains("BufWriter")
        || text.contains("mpsc::")
    {
        return true;
    }
    let parts: Vec<&str> = callee.split('.').map(|s| s.trim()).collect();
    if parts.len() >= 2 {
        let leaf_recv = parts[parts.len() - 2];
        if ctx.local_sink_vars.contains(leaf_recv) {
            return true;
        }
        let rlow = leaf_recv.to_ascii_lowercase();
        if rlow == "f"
            || rlow == "fp"
            || rlow == "file"
            || rlow == "out_file"
            || rlow == "log_file"
            || rlow == "out_h"
            || rlow == "u8g2"
            || rlow == "tft"
            || rlow == "oled"
            || rlow == "lcd"
            || rlow == "epd"
            || rlow == "display"
            || rlow == "update"
            || rlow == "eeprom"
            || rlow == "preferences"
            || rlow == "buf"
            || rlow == "buf_writer"
            || rlow == "writer"
            || rlow == "tx"
            || rlow.ends_with("_tx")
            || rlow.starts_with("out_")
        {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn inspect_link_call(
    node: Node,
    source: &str,
    text: &str,
    lang: Lang,
    file_label: &str,
    profile: &LinkProfile,
    assumed_hz: f64,
    ctx: &WalkContext,
    findings: &mut Vec<Finding>,
) {
    let pos = node.start_position();
    let line = pos.row + 1;
    let col = pos.column + 1;
    if is_test_or_example_path(file_label) {
        return;
    }
    let snippet = text.lines().next().unwrap_or(text).trim().to_string();

    let callee = node
        .child_by_field_name("function")
        .and_then(|n| n.utf8_text(source.as_bytes()).ok())
        .unwrap_or("");

    let effective_hz = ctx.loop_hz_inferred.unwrap_or(assumed_hz);
    let hz_source = if let Some(h) = ctx.loop_hz_inferred {
        format!("{:.2} Hz (inferred from loop period)", (h * 100.0).round() / 100.0)
    } else {
        format!("{assumed_hz} Hz")
    };
    let safe_bytes = profile.recommended_app_payload_bytes();

    // Rule 1: JSON / text serialization inside a loop
    let is_json_ser = match lang {
        Lang::Python | Lang::Rust => {
            callee.ends_with("json.dumps")
                || callee.ends_with("serde_json::to_string")
                || callee.ends_with("serde_json::to_vec")
        }
        Lang::Cpp => {
            callee == "serializeJson"
                || callee == "serializeJsonPretty"
                || (matches!(callee, "snprintf" | "sprintf" | "vsnprintf")
                    && (text.contains('{') || text.contains("\\\"")))
        }
        Lang::TypeScript | Lang::JavaScript => callee == "JSON.stringify",
    };

    let suppress_json_on_link = (is_radio_rf_profile(profile) || is_uart_profile(profile))
        && ((lang != Lang::Cpp && is_pc_receiver_file(file_label))
            || is_inside_local_disk_or_log(node, source));

    if is_json_ser && ctx.in_loop && !suppress_json_on_link {
        let estimated_json_bytes = 96;
        let budget = evaluate_payload(profile, estimated_json_bytes, effective_hz);
        let ultra_constrained = matches!(
            profile.id.as_ref(),
            "lora-sf12" | "lora-us915-dr0" | "uart-9600" | "rs485-modbus-9600"
        );
        if budget.utilization_pct >= 5.0 || budget.fragments_per_message > 1 || ultra_constrained {
        let sev = if budget.exceeds_effective_capacity { Severity::Error } else { Severity::Warning };
        let tier = if budget.exceeds_effective_capacity { "critical" } else { "high" };

        let fix = match lang {
            Lang::Python => format!(
                "Pack binary frames (<= {safe_bytes} B for {}) with `struct.pack` + sequence/CRC16-CCITT:\n```python\nimport binascii, struct\nframe = struct.pack('<BHH', seq & 0xFF, temp_x10, volt_mv)\nframe += struct.pack('<H', binascii.crc_hqx(frame, 0xFFFF))\n```",
                profile.id
            ),
            Lang::Rust => format!(
                "Serialize compact binary (<= {safe_bytes} B for {}) into a reusable buffer:\n```rust\nlet mut buf = [0u8; {safe_bytes}];\nlet n = postcard::to_slice(&sample, &mut buf)?.len();\n```",
                profile.id
            ),
            Lang::Cpp => format!(
                "Pack binary frames (<= {safe_bytes} B for {}) into an explicit byte array with CRC16-CCITT:\n```c\nuint8_t buf[5] = {{ seq, (uint8_t)(temp_x10 >> 8), (uint8_t)temp_x10, (uint8_t)(crc >> 8), (uint8_t)crc }};\n```",
                profile.id
            ),
            Lang::TypeScript | Lang::JavaScript => format!(
                "Pack into a binary `DataView` (<= {safe_bytes} B for {}) instead of `JSON.stringify()`:\n```js\nconst buf = new ArrayBuffer(8); const dv = new DataView(buf);\ndv.setUint8(0, seq); dv.setInt16(1, tempX10, true); dv.setUint16(3, crc16, true);\n```",
                profile.id
            ),
        };

        push_finding(
            findings, source, lang, "JSON_IN_LOOP", "linkguard-ast",
            sev, tier, file_label, line, col, Some(snippet.clone()),
            format!(
                "Text/JSON serialization inside a loop at {hz_source}. Needs ~{:.0} bps ({:.1}% of {}'s {:.0} bps goodput; max app payload <= {safe_bytes} B).",
                budget.required_wire_bps, budget.utilization_pct, profile.id, profile.effective_goodput_bps
            ),
            Some(format!(
                "Information Theory & Framing Tax (Shannon: {:.0} bps, Goodput: {:.0} bps, MTU: {} B)",
                budget.shannon_ceiling_bps, budget.effective_goodput_bps, profile.max_payload_bytes
            )),
            Some(fix),
            Some(budget),
        );
        }
    }

    // Rule 2: Unframed binary packing on lossy RF profiles (UNFRAMED_LOSSY_PAYLOAD)
    let is_binary_pack = match lang {
        Lang::Python => callee.ends_with("struct.pack") || callee.ends_with("struct.pack_into"),
        Lang::Rust => callee.ends_with("bincode::serialize") || callee.ends_with("postcard::to_vec"),
        Lang::TypeScript | Lang::JavaScript => text.contains("DataView") || callee.ends_with("Buffer.alloc"),
        Lang::Cpp => false,
    };

    let src_lower = source.to_ascii_lowercase();
    let has_transport_hint = src_lower.contains("socket")
        || src_lower.contains("sendto")
        || src_lower.contains("sendall")
        || src_lower.contains("serial")
        || src_lower.contains("ble")
        || src_lower.contains("lora")
        || src_lower.contains("gatt")
        || src_lower.contains("uart")
        || src_lower.contains("mqtt")
        || src_lower.contains("radio");
    let local_disk_only = is_inside_local_disk_or_log(node, source)
        || (!ctx.local_sink_vars.is_empty() && !has_transport_hint);

    if is_binary_pack && profile.is_lossy_rf() && !ctx.has_framing_in_file && !local_disk_only {
        push_finding(
            findings, source, lang, "UNFRAMED_LOSSY_PAYLOAD", "linkguard-ast",
            Severity::Warning, "high", file_label, line, col, Some(snippet.clone()),
            format!(
                "Raw binary payload packed for lossy RF profile '{}' without sequence counter, length prefix, CRC/hash, or FEC.",
                profile.id
            ),
            Some("Lossy RF Channel Integrity: silent bit flips & dropped frames corrupt unframed structs.".into()),
            Some(format!(
                "Add a 1B sequence counter + 2B CRC16-CCITT (keep total <= {safe_bytes} B for {}):\n```python\nimport binascii, struct\npkt = struct.pack('<Bhh', seq & 0xFF, temp_x10, volt_mv)\npkt += struct.pack('<H', binascii.crc_hqx(pkt, 0xFFFF))\n```",
                profile.id
            )),
            None,
        );
    }

    // Rule 3: Transport send/write inside a loop (excluding local disk writers & in-memory channels)
    let is_send = match lang {
        Lang::Python | Lang::Rust => {
            callee.ends_with(".send")
                || callee.ends_with(".sendall")
                || callee.ends_with(".sendto")
                || callee.ends_with(".write")
                || callee.ends_with(".write_all")
                || callee.ends_with(".send_to")
        }
        Lang::Cpp => {
            callee == "send"
                || callee == "sendto"
                || callee.ends_with("::send")
                || callee.ends_with("::sendto")
                || callee.ends_with(".send")
                || callee.ends_with(".write")
                || callee.ends_with(".print")
                || callee.ends_with(".println")
        }
        Lang::TypeScript | Lang::JavaScript => {
            callee.ends_with(".send")
                || callee.ends_with(".write")
                || callee == "fetch"
                || callee.ends_with(".fetch")
        }
    };

    let recv_upper = callee.split('.').next().unwrap_or("").trim().to_ascii_uppercase();
    let is_debug_macro_recv = recv_upper.starts_with("DEBUG")
        || recv_upper.starts_with("DBG")
        || recv_upper.starts_with("LOG_")
        || recv_upper == "LOG";
    let suppress_send_on_link = (lang == Lang::Cpp
        && ((is_radio_rf_profile(profile) && callee.starts_with("Serial"))
            || (!is_uart_profile(profile) && is_debug_macro_recv)))
        || ((is_radio_rf_profile(profile) || is_uart_profile(profile))
            && lang != Lang::Cpp
            && (is_pc_receiver_file(file_label) || is_pc_forwarder_call(callee)));

    if is_send && ctx.in_loop && !suppress_send_on_link && !is_non_network_sink_call(callee, text, ctx) {
        let mut emitted_mtu = false;
        if let Some(lit_len) = extract_string_literal_len(text) {
            if lit_len > profile.max_payload_bytes {
                emitted_mtu = true;
                let budget = evaluate_payload(profile, lit_len, effective_hz);
                push_finding(
                    findings, source, lang, "MTU_EXCEEDED_LITERAL", "linkguard-ast",
                    Severity::Error, "high", file_label, line, col, Some(snippet.clone()),
                    format!(
                        "Literal payload ({} B) exceeds {} MTU ({} B), splitting into {} fragments (loss={:.2}%).",
                        lit_len, profile.id, profile.max_payload_bytes, budget.fragments_per_message, budget.packet_loss_prob_pct
                    ),
                    Some("Fragmentation & BER Amplification: P(loss) = 1 - (1 - BER)^(wire_bits)".into()),
                    Some(format!("Shrink or pack binary payload to <= {safe_bytes} B for {} single-MTU delivery.", profile.id)),
                    Some(budget),
                );
            }
        } else if lang == Lang::Cpp {
            if let Some(inferred_len) = infer_cpp_send_payload_bytes(node, source, callee, ctx) {
                if inferred_len > profile.max_payload_bytes {
                    emitted_mtu = true;
                    let budget = evaluate_payload(profile, inferred_len, effective_hz);
                    push_finding(
                        findings, source, lang, "MTU_EXCEEDED_PAYLOAD", "linkguard-ast",
                        Severity::Error, "high", file_label, line, col, Some(snippet.clone()),
                        format!(
                            "Inferred send payload ({} B) exceeds {} MTU ({} B), splitting into {} fragments (loss={:.2}%).",
                            inferred_len, profile.id, profile.max_payload_bytes, budget.fragments_per_message, budget.packet_loss_prob_pct
                        ),
                        Some("Fragmentation & BER Amplification: P(loss) = 1 - (1 - BER)^(wire_bits)".into()),
                        Some(format!("Chunk or compress payload to <= {safe_bytes} B for {} single-MTU delivery.", profile.id)),
                        Some(budget),
                    );
                }
            }
        }
        if !emitted_mtu && !ctx.in_batch_guard {
            let budget = evaluate_payload(profile, 16, effective_hz);
            let sev = if budget.exceeds_effective_capacity { Severity::Error } else { Severity::Warning };
            let tier = if budget.exceeds_effective_capacity { "high" } else { "medium" };
            push_finding(
                findings, source, lang, "UNBATCHED_SEND_IN_LOOP", "linkguard-ast",
                sev, tier, file_label, line, col, Some(snippet.clone()),
                format!(
                    "Unbatched network send `{callee}()` inside a loop at {hz_source} (header tax {:.1}% on {}, max single-MTU <= {safe_bytes} B).",
                    budget.header_overhead_pct, profile.id
                ),
                Some("Framing Efficiency = payload / (payload + header_overhead)".into()),
                Some(match lang {
                    Lang::Cpp => {
                        let flush_stmt = if is_uart_profile(profile) {
                            "Serial.write(ring_buf, ring_len);"
                        } else if is_radio_rf_profile(profile) || file_label.to_ascii_lowercase().ends_with(".ino") {
                            "LoRa.beginPacket(); LoRa.write(ring_buf, ring_len); LoRa.endPacket();"
                        } else {
                            "sendto(sock, ring_buf, ring_len, 0, addr, addrlen);"
                        };
                        format!(
                            "Batch samples in a fixed C/C++ ring buffer (<= {safe_bytes} B) before transmitting:\n```c\nstatic uint8_t ring_buf[{safe_bytes}];\nstatic size_t ring_len = 0;\n// Inside loop: append sample bytes; flush once batch reaches MTU:\nif (ring_len + sample_len > sizeof(ring_buf)) {{ {flush_stmt} ring_len = 0; }}\nmemcpy(&ring_buf[ring_len], sample, sample_len); ring_len += sample_len;\n```"
                        )
                    }
                    Lang::Rust => format!(
                        "Batch samples in a reusable buffer (<= {safe_bytes} B) before transmitting:\n```rust\nbatch.extend_from_slice(&sample);\nif batch.len() >= {safe_bytes} {{\n    sock.send(&batch)?;\n    batch.clear();\n}}\n```"
                    ),
                    Lang::TypeScript | Lang::JavaScript => format!(
                        "Batch samples up to <= {safe_bytes} B before transmitting:\n```js\nbatch.push(sample);\nif (batch.length >= 4) {{ await sendBatch(batch.splice(0)); }}\n```"
                    ),
                    Lang::Python => format!(
                        "Batch readings up to <= {safe_bytes} B before transmitting:\n```python\nbuf.append(sample)\nif len(buf) >= 4:\n    sock.sendto(b\"\".join(buf), addr); buf.clear()\n```"
                    ),
                }),
                Some(budget),
            );
        }
    }

    // Rule 4: Blocking I/O in async / RTOS task
    let is_blocking_call = match lang {
        Lang::Python | Lang::Rust => {
            callee.ends_with("time.sleep")
                || callee.ends_with("thread::sleep")
                || callee.ends_with("requests.get")
                || callee.ends_with("requests.post")
        }
        Lang::Cpp => {
            callee == "delay"
                || callee == "HAL_Delay"
                || callee == "sleep"
                || callee == "usleep"
                || callee.ends_with("sleep_for")
                || callee.ends_with("sleep_until")
        }
        Lang::TypeScript | Lang::JavaScript => callee.ends_with("Sync") && callee.contains('.'),
    };

    if is_blocking_call && ctx.in_async {
        push_finding(
            findings, source, lang, "BLOCKING_IO_IN_ASYNC", "linkguard-ast",
            Severity::Error, "high", file_label, line, col, Some(snippet.clone()),
            "Blocking sleep or synchronous I/O inside an async/RTOS task stalls sibling handlers.".into(),
            Some("Queueing Delay & Executor Starvation".into()),
            Some(match lang {
                Lang::Python => "Replace with `await asyncio.sleep(...)` or an async HTTP client (`httpx.AsyncClient`).".into(),
                Lang::Rust => "Replace with `tokio::time::sleep(...).await` or `tokio::task::spawn_blocking`.".into(),
                Lang::Cpp => "Replace blocking delay with `vTaskDelay(pdMS_TO_TICKS(...))` or `co_await`.".into(),
                Lang::TypeScript | Lang::JavaScript => "Replace `*Sync` calls with `await fs.promises.*`.".into(),
            }),
            None,
        );
    }

    // Rule 5: Timeout shorter than physical link latency
    let timeout_ms = if callee.ends_with(".settimeout") {
        extract_single_float_in_parens(text).map(|s| s * 1000.0)
    } else if callee.ends_with(".set_read_timeout") || callee.ends_with(".set_write_timeout") {
        extract_rust_duration_secs(text).map(|s| s * 1000.0)
    } else if lang == Lang::Cpp && callee.ends_with(".setTimeout") {
        extract_single_float_in_parens(text)
    } else {
        None
    };

    if let Some(t_ms) = timeout_ms {
        if t_ms > 0.0 && t_ms < profile.base_latency_ms {
            push_finding(
                findings, source, lang, "TIMEOUT_BELOW_LINK_LATENCY", "linkguard-ast",
                Severity::Error, "high", file_label, line, col, Some(snippet.clone()),
                format!(
                    "Socket timeout ({t_ms:.1} ms) is shorter than '{}' base latency ({:.0} ms).",
                    profile.id, profile.base_latency_ms
                ),
                Some("Timeout Floor > Physical Base RTT + Serialization Airtime".into()),
                Some(format!(
                    "Set timeout >= {:.1} s for {} (3x base latency).",
                    (profile.base_latency_ms * 3.0) / 1000.0,
                    profile.id
                )),
                None,
            );
        }
    }

    // Rule 6: JS/TS fetch() without AbortSignal on high-latency link
    if matches!(lang, Lang::TypeScript | Lang::JavaScript)
        && (callee == "fetch" || callee.ends_with(".fetch"))
        && !text.contains("signal")
        && !ctx.has_timeout_in_file
    {
        push_finding(
            findings, source, lang, "MISSING_ABORT_TIMEOUT", "linkguard-ast",
            if profile.base_latency_ms >= 20.0 { Severity::Error } else { Severity::Warning },
            "high", file_label, line, col, Some(snippet.clone()),
            format!("`fetch()` without `AbortSignal.timeout` on '{}' ({:.0} ms latency).", profile.id, profile.base_latency_ms),
            Some("Head-of-Line Blocking & Unbounded Stall on Lossy RF Channels".into()),
            Some(format!("Pass `signal: AbortSignal.timeout({:.0})`.", (profile.base_latency_ms * 4.0).max(2000.0))),
            None,
        );
    }

    // Rule 7: Socket creation without timeout on lossy/high-latency link
    let is_socket_init = callee.ends_with("socket.socket")
        || callee.ends_with("TcpStream::connect")
        || callee.ends_with("UdpSocket::bind")
        || (lang == Lang::Cpp && (callee == "socket" || callee.ends_with("::socket")));

    if is_socket_init && !ctx.has_timeout_in_file && profile.base_latency_ms >= 20.0 {
        push_finding(
            findings, source, lang, "NO_TIMEOUT_ON_LOSSY_LINK", "linkguard-ast",
            Severity::Warning, "medium", file_label, line, col, Some(snippet),
            format!("Socket initialized without timeout on lossy/high-latency profile '{}'.", profile.id),
            Some("Head-of-Line Blocking & Unbounded Stall on Lossy RF Channels".into()),
            Some("Configure explicit read/write timeouts (e.g. `.settimeout(2.0)` / `SO_RCVTIMEO`).".into()),
            None,
        );
    }
}

fn infer_cpp_send_payload_bytes(node: Node, source: &str, callee: &str, ctx: &WalkContext) -> Option<usize> {
    let args = extract_cpp_call_args(node, source);
    let base = callee.rsplit("::").next().unwrap_or(callee).rsplit('.').next().unwrap_or(callee);
    let len_expr = if matches!(base, "send" | "sendto" | "write") && args.len() >= 3 {
        args[2].trim()
    } else if args.len() == 2 {
        args[1].trim()
    } else {
        return None;
    };

    if let Ok(n) = len_expr.parse::<usize>() {
        return (n > 0).then_some(n);
    }
    let compact: String = len_expr.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(inner) = compact.strip_prefix("sizeof(").and_then(|s| s.strip_suffix(')')) {
        if let Some(&sz) = ctx.cpp_array_sizes.get(inner) {
            return Some(sz);
        }
        // Handle sizeof(uint8_t[128]) style expressions
        if let Some((ty, rest)) = inner.split_once('[') {
            if let Some(num) = rest.strip_suffix(']').and_then(|n| n.parse::<usize>().ok()) {
                return Some(num.saturating_mul(cpp_type_elem_bytes(ty)));
            }
        }
    }
    None
}

fn extract_string_literal_len(call_text: &str) -> Option<usize> {
    let start = call_text.find('"')?;
    let rest = &call_text[start + 1..];
    let end = rest.find('"')?;
    Some(end)
}

fn has_token_with_prefix(line: &str, prefix: &str, min_tail_len: usize, upper_only: bool) -> bool {
    let mut search_from = 0;
    while let Some(idx) = line[search_from..].find(prefix) {
        let start = search_from + idx + prefix.len();
        let tail_len = line[start..]
            .chars()
            .take_while(|c| {
                if upper_only {
                    c.is_ascii_uppercase() || c.is_ascii_digit()
                } else {
                    c.is_ascii_alphanumeric() || *c == '_' || *c == '-'
                }
            })
            .count();
        if tail_len >= min_tail_len {
            return true;
        }
        search_from = start;
    }
    false
}

fn contains_hardcoded_secret(line: &str) -> bool {
    has_token_with_prefix(line, "sk_live_", 12, false)
        || has_token_with_prefix(line, "rk_live_", 12, false)
        || has_token_with_prefix(line, "ghp_", 20, false)
        || has_token_with_prefix(line, "github_pat_", 20, false)
        || has_token_with_prefix(line, "xoxb-", 12, false)
        || has_token_with_prefix(line, "AKIA", 16, true)
        || line.contains("-----BEGIN PRIVATE KEY-----")
        || line.contains("-----BEGIN RSA PRIVATE KEY-----")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::physics::get_profile;

    #[test]
    fn valid_rust_raw_identifier_borrow_emits_no_syntax_error() {
        let src = r#"
pub fn f(raw: &[u8]) -> &[u8] { &raw[0..4] }

pub fn parse_frame(raw: &[u8]) -> Option<usize> {
    if raw.len() < 40 || &raw[0..4] != b"MAGI" {
        return None;
    }
    let cid_bytes = &raw[8..40];
    let _val: usize = serde_json::from_slice(&raw).ok()?;
    Some(cid_bytes.len())
}
"#;
        let findings = analyze_source(src, Lang::Rust, "src/frame.rs", None, 1.0, false).unwrap();
        assert!(
            !findings.iter().any(|f| f.rule_id.starts_with("GR000-SYNTAX-ERROR")),
            "Unexpected syntax error on valid Rust `&raw`: {findings:?}"
        );
    }

    #[test]
    fn recurses_into_try_except_inside_loop_for_unbatched_send() {
        let src = r#"
import socket, time
sock = socket.socket()
sock.settimeout(2.0)
while True:
    try:
        sock.sendto(b"abc", ("127.0.0.1", 9000))
    except OSError as exc:
        print(exc)
    time.sleep(0.1)
"#;
        let lora = get_profile("lora-sf12").unwrap();
        let findings = analyze_source(src, Lang::Python, "bad_test.py", Some(&lora), 1.0, false).unwrap();
        assert!(
            findings.iter().any(|f| f.rule_id == "UNBATCHED_SEND_IN_LOOP"),
            "Expected UNBATCHED_SEND_IN_LOOP inside try/except, got: {findings:?}"
        );
    }

    #[test]
    fn filters_mpsc_and_bufwriter_from_unbatched_send_and_gr004_exempts() {
        let src = r#"
use std::fs::File;
use std::io::{BufWriter, Write};
use std::sync::mpsc;

pub struct Worker {
    journal_tx: mpsc::Sender<Vec<u8>>,
}

impl Worker {
    pub fn pump(&self, writer: &mut BufWriter<File>) -> std::io::Result<()> {
        for i in 0..10 {
            let _ = self.journal_tx.send(vec![i as u8]);
            writer.write_all(&[i as u8])?;
        }
        let _ = std::fs::remove_file("/tmp/old.tmp");
        Ok(())
    }
}
"#;
        let lora = get_profile("lora-sf12").unwrap();
        let findings = analyze_source(src, Lang::Rust, "src/fabric.rs", Some(&lora), 10.0, false).unwrap();
        assert!(
            !findings.iter().any(|f| f.rule_id == "UNBATCHED_SEND_IN_LOOP"),
            "False positive UNBATCHED_SEND_IN_LOOP on mpsc/BufWriter: {findings:?}"
        );
        assert!(
            !findings.iter().any(|f| f.rule_id == "GR004-SWALLOWED-ERR-RUST"),
            "False positive GR004 on mpsc/remove_file: {findings:?}"
        );
    }

    #[test]
    fn flags_unframed_lossy_payload_and_clears_with_crc_seq() {
        let bad = r#"
import struct
pkt = struct.pack("<ff", 23.4, 3.3)
"#;
        let lora = get_profile("lora-sf12").unwrap();
        let f_bad = analyze_source(bad, Lang::Python, "tx.py", Some(&lora), 1.0, false).unwrap();
        assert!(f_bad.iter().any(|f| f.rule_id == "UNFRAMED_LOSSY_PAYLOAD"));

        let good = r#"
import struct, zlib
seq = 1
body = struct.pack("<Bff", seq, 23.4, 3.3)
crc = zlib.crc32(body) & 0xFFFF
pkt = body + struct.pack("<H", crc)
"#;
        let f_good = analyze_source(good, Lang::Python, "tx_ok.py", Some(&lora), 1.0, false).unwrap();
        assert!(!f_good.iter().any(|f| f.rule_id == "UNFRAMED_LOSSY_PAYLOAD"));
    }

    #[test]
    fn flags_python_socket_httpserver_timeout_and_non_atomic_write() {
        let src = r#"
import json, socket
from http.server import HTTPServer
s = socket.socket()
srv = HTTPServer(("127.0.0.1", 8080), object)
with open("state.json", "w") as f:
    json.dump({"ok": True}, f)
"#;
        let findings = analyze_source(src, Lang::Python, "srv.py", None, 1.0, false).unwrap();
        assert!(findings.iter().any(|f| f.rule_id == "GR002-MISSING-TIMEOUT-PY-SOCKET"));
        assert!(findings.iter().any(|f| f.rule_id == "GR002-MISSING-TIMEOUT-PY-HTTPSERVER"));
        assert!(findings.iter().any(|f| f.rule_id == "GR004-NON-ATOMIC-WRITE-PY"));
    }

    #[test]
    fn cpp_and_js_gardawg_parity() {
        let c_src = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
void bad(int sock, int fd, const char *in) {
    char buf[16];
    strcpy(buf, in);
    recv(sock, buf, sizeof(buf), 0);
    write(fd, buf, 4);
    char *p = (char *)malloc(64);
    p[0] = 'x';
}
"#;
        let c_findings = analyze_source(c_src, Lang::Cpp, "bad.c", None, 1.0, false).unwrap();
        assert!(c_findings.iter().any(|f| f.rule_id == "GR006-UNSAFE-C-CALL"));
        assert!(c_findings.iter().any(|f| f.rule_id == "GR002-MISSING-TIMEOUT-CPP"));
        assert!(c_findings.iter().any(|f| f.rule_id == "GR004-IGNORED-RETURN-CPP"));
        assert!(c_findings.iter().any(|f| f.rule_id == "GR007-UNCHECKED-ALLOC-CPP"));

        let js_src = r#"
async function go(u, x) {
    try {
        await fetch(u);
    } catch (e) {}
    return eval(x);
}
"#;
        let js_findings = analyze_source(js_src, Lang::JavaScript, "app.mjs", None, 1.0, false).unwrap();
        assert!(js_findings.iter().any(|f| f.rule_id == "GR002-MISSING-TIMEOUT-JS"));
        assert!(js_findings.iter().any(|f| f.rule_id == "GR004-SWALLOWED-ERR-JS"));
        assert!(js_findings.iter().any(|f| f.rule_id == "GR006-UNSAFE-EVAL-JS"));
    }

    #[test]
    fn inline_ignore_and_scoped_rule_ignore_work() {
        let src = r#"
fn a() -> usize { "1".parse::<usize>().unwrap() } // gardawg-ignore(GR007-PANIC-UNWRAP-RUST)
fn b() -> usize { "2".parse::<usize>().unwrap() }
"#;
        let findings = analyze_source(src, Lang::Rust, "src/lib.rs", None, 1.0, false).unwrap();
        let lines: Vec<usize> = findings.iter().map(|f| f.start_line).collect();
        assert_eq!(lines, vec![3]);
    }

    #[test]
    fn cpp_ring_buffer_remedy_and_js_timeout_dedup() {
        let lora = get_profile("lora-sf12").unwrap();
        let uart = get_profile("uart-9600").unwrap();
        let debug_ino = r#"
void loop() {
    while (1) {
        Serial.println("x");
    }
}
"#;
        // Serial.* debug output should NOT fire on radio profiles (lora), only on UART
        let lora_dbg = analyze_source(debug_ino, Lang::Cpp, "node.ino", Some(&lora), 1.0, false).unwrap();
        assert!(!lora_dbg.iter().any(|f| f.rule_id == "UNBATCHED_SEND_IN_LOOP"), "Serial debug fired on lora: {lora_dbg:?}");

        let uart_findings = analyze_source(debug_ino, Lang::Cpp, "node.ino", Some(&uart), 1.0, false).unwrap();
        let unbatched = uart_findings
            .iter()
            .find(|f| f.rule_id == "UNBATCHED_SEND_IN_LOOP")
            .expect("expected UNBATCHED_SEND_IN_LOOP on uart-9600");
        let rem = unbatched.remediation.as_deref().unwrap_or("");
        assert!(rem.contains("ring_buf"), "expected C/C++ ring_buf snippet, got: {rem}");
        assert!(rem.contains("Serial.write"), "expected Arduino Serial.write flush, got: {rem}");
        assert!(!rem.contains("sendto("), "unexpected POSIX sendto in .ino snippet: {rem}");
        assert!(!rem.contains("```python"), "unexpected Python snippet for .ino");

        let lora_ino = r#"
void loop() {
    LoRa.print("x");
}
"#;
        let lora_tx = analyze_source(lora_ino, Lang::Cpp, "node.ino", Some(&lora), 1.0, false).unwrap();
        let lora_unbatched = lora_tx
            .iter()
            .find(|f| f.rule_id == "UNBATCHED_SEND_IN_LOOP")
            .expect("expected UNBATCHED_SEND_IN_LOOP for LoRa.print");
        let lora_rem = lora_unbatched.remediation.as_deref().unwrap_or("");
        assert!(lora_rem.contains("LoRa.write"), "expected LoRa flush snippet, got: {lora_rem}");
        assert!(!lora_rem.contains("sendto("), "unexpected POSIX sendto in LoRa .ino snippet: {lora_rem}");

        let js = "async function ping(u) { return await fetch(u); }\n";
        let js_findings = analyze_source(js, Lang::JavaScript, "client.js", Some(&lora), 1.0, false).unwrap();
        let fetch_findings: Vec<_> = js_findings
            .iter()
            .filter(|f| f.rule_id == "GR002-MISSING-TIMEOUT-JS" || f.rule_id == "MISSING_ABORT_TIMEOUT")
            .collect();
        assert_eq!(fetch_findings.len(), 1, "expected deduplicated timeout finding, got: {fetch_findings:?}");
        assert_eq!(fetch_findings[0].rule_id, "GR002-MISSING-TIMEOUT-JS");
    }

    #[test]
    fn v042_v044_regressions_and_blind_spots() {
        // 1. UTF-8 BOM + Pydantic Field(gt=0) float + urllib.request.urlopen without timeout
        let py = "\u{feff}import urllib.request\nfrom pydantic import BaseModel, Field\nclass Tx(BaseModel):\n    amount: float = Field(gt=0)\ndef pull():\n    return urllib.request.urlopen('https://example.com')\n";
        let py_f = analyze_source(py, Lang::Python, "models.py", None, 1.0, false).unwrap();
        assert!(py_f.iter().any(|f| f.rule_id == "GR001-FLOAT-MONEY-PY"));
        assert!(py_f.iter().any(|f| f.rule_id == "GR002-MISSING-TIMEOUT-PY"));

        // 2. Rust reqwest::blocking::get + .expect()
        let rs = "pub fn pull() -> String { reqwest::blocking::get(\"https://example.com\").expect(\"req\").text().expect(\"txt\") }\n";
        let rs_f = analyze_source(rs, Lang::Rust, "src/client.rs", None, 1.0, false).unwrap();
        assert!(rs_f.iter().any(|f| f.rule_id == "GR002-MISSING-TIMEOUT-RUST"));
        assert!(rs_f.iter().any(|f| f.rule_id == "GR007-PANIC-UNWRAP-RUST"));

        // 3. TS 5.0 `export type *` + `_cents: number` pass cleanly, while `amount: number` & comment-only `catch` fail
        let ts = "export type * from './types';\nexport interface Good { unit_price_cents: number; }\nexport interface Bad { amount: number; }\nexport function run() { try { work(); } catch (e) { // ignore\n } }\n";
        let ts_f = analyze_source(ts, Lang::TypeScript, "src/index.ts", None, 1.0, false).unwrap();
        assert!(!ts_f.iter().any(|f| f.rule_id.starts_with("GR000-SYNTAX-ERROR")), "unexpected syntax error: {ts_f:?}");
        let money_hits: Vec<_> = ts_f.iter().filter(|f| f.rule_id == "GR001-FLOAT-MONEY-TS").collect();
        assert_eq!(money_hits.len(), 1, "expected only `amount: number` to trigger GR001, got: {money_hits:?}");
        assert!(ts_f.iter().any(|f| f.rule_id == "GR004-SWALLOWED-ERR-TS"));
    }

    #[test]
    fn cpp_safety_rules_and_sizeof_inference() {
        let src = r#"
#include <stdio.h>
#include <string.h>
#include <stdint.h>

void empty_stub() {}

// TODO stub
int pending_handler() { return -1; }

int copy_and_read(int sock, const char *path, const char *in, size_t n, int flag) {
    char dst[32];
    memcpy(dst, in, n);
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    if (flag < 0) {}
    if (flag == 99) return -2;
    fclose(fp);
    return 0;
}

void leak_no_close(const char *path) {
    FILE *f = fopen(path, "r");
    (void)f;
}

void tx_loop(int sock) {
    uint8_t pkt[128];
    while (1) {
        send(sock, pkt, sizeof(pkt), 0);
    }
}
"#;
        let lora = get_profile("lora-sf12").unwrap();
        let f = analyze_source(src, Lang::Cpp, "src/fw.c", Some(&lora), 1.0, false).unwrap();
        assert!(f.iter().any(|x| x.rule_id == "GR005-STUB-BODY-CPP"), "missing stub body: {f:?}");
        assert!(f.iter().any(|x| x.rule_id == "GR006-UNCHECKED-MEMCPY-CPP"), "missing memcpy: {f:?}");
        assert!(f.iter().any(|x| x.rule_id == "GR004-EMPTY-ERROR-BRANCH-CPP"), "missing empty branch: {f:?}");
        assert!(f.iter().any(|x| x.rule_id == "GR004-RESOURCE-LEAK-CPP"), "missing resource leak: {f:?}");
        assert!(f.iter().any(|x| x.rule_id == "GR004-IGNORED-RETURN-CPP"), "missing ignored return: {f:?}");
        assert!(f.iter().any(|x| x.rule_id == "MTU_EXCEEDED_PAYLOAD"), "missing sizeof MTU inference: {f:?}");
    }

    #[test]
    fn v045_fp_reduction_and_snippet_fixes() {
        // 1. ESP32 attribute macros in .ino do not trigger GR000
        let esp_ino = r#"
#ifndef RTC_DATA_ATTR
#define RTC_DATA_ATTR
#endif
RTC_DATA_ATTR uint16_t seq = 0;
const char msg[] PROGMEM = "ok";
void IRAM_ATTR onRx() { seq++; }
"#;
        let esp_f = analyze_source(esp_ino, Lang::Cpp, "field_node.ino", None, 1.0, false).unwrap();
        assert!(!esp_f.iter().any(|f| f.rule_id.starts_with("GR000")), "unexpected GR000 on ESP32 macros: {esp_f:?}");

        // 2. GR004 Python: typed cleanup, KeyboardInterrupt, test/else-assert exempt; bare/Exception still fire
        let py = r#"
import os
def cleanup(p):
    try:
        os.unlink(p)
    except FileNotFoundError:
        pass
def run_loop():
    try:
        work()
    except KeyboardInterrupt:
        pass
def selftest():
    try:
        decode(b"bad")
    except ValueError:
        pass
    else:
        raise AssertionError("missed")
def bad_bare():
    try:
        risky()
    except:
        pass
def bad_broad():
    try:
        risky()
    except Exception:
        pass
"#;
        let py_f = analyze_source(py, Lang::Python, "app.py", None, 1.0, false).unwrap();
        let gr004_lines: Vec<usize> = py_f
            .iter()
            .filter(|f| f.rule_id == "GR004-SWALLOWED-ERR-PY")
            .map(|f| f.start_line)
            .collect();
        assert_eq!(gr004_lines, vec![23, 28], "expected only bare/Exception except: pass to fire, got: {py_f:?}");

        // 3. Rust fmt::Write into String buffer exempt from GR004
        let rs = r#"
use std::fmt::Write;
pub fn esc(out: &mut String, c: char) {
    let _ = write!(out, "\u{:04x}", c as u32);
}
"#;
        let rs_f = analyze_source(rs, Lang::Rust, "src/protocol.rs", None, 1.0, false).unwrap();
        assert!(!rs_f.iter().any(|f| f.rule_id == "GR004-SWALLOWED-ERR-RUST"), "unexpected GR004 on fmt::Write: {rs_f:?}");

        // 4. PC-side receiver JSONL logging & forwarder send exempt on lora-sf12; CRC16 snippet uses binascii.crc_hqx
        let lora = get_profile("lora-sf12").unwrap();
        let rx_py = r#"
import json
def main(log_file, forwarder):
    while True:
        log_file.write(json.dumps({"ok": True}) + "
")
        forwarder.send(b"pkt")
"#;
        let rx_f = analyze_source(rx_py, Lang::Python, "receiver.py", Some(&lora), 1.0, false).unwrap();
        assert!(rx_f.is_empty(), "PC receiver should not trigger link findings on lora-sf12: {rx_f:?}");

        let node_py = "import json
while True:
    payload = json.dumps({'t': 1})
";
        let node_f = analyze_source(node_py, Lang::Python, "node.py", Some(&lora), 1.0, false).unwrap();
        let json_f = node_f.iter().find(|f| f.rule_id == "JSON_IN_LOOP").expect("expected JSON_IN_LOOP");
        let rem = json_f.remediation.as_deref().unwrap_or("");
        assert!(rem.contains("binascii.crc_hqx"), "expected binascii.crc_hqx in snippet, got: {rem}");
        assert!(!rem.contains("zlib.crc32"), "unexpected zlib.crc32 in snippet: {rem}");
    }

    #[test]
    fn v064_corpus_false_positive_regressions() {
        // 1. Rust #[cfg(...)] inside struct destructuring pattern must not trigger GR000
        let rs_cfg = r#"
fn decode(x: InitSyn) {
    let InitSyn {
        ext_qos_link,
        #[cfg(feature = "shared-memory")]
        ext_shm,
        ext_auth,
    } = x;
}
"#;
        let rs_f = analyze_source(rs_cfg, Lang::Rust, "src/init.rs", None, 1.0, false).unwrap();
        assert!(!rs_f.iter().any(|f| f.rule_id.starts_with("GR000")), "unexpected GR000 on Rust #[cfg] struct pattern: {rs_f:?}");

        // 2. __weak and __attribute__((weak)) empty HAL hooks must not trigger GR005-STUB-BODY-CPP
        let weak_c = r#"
__weak void HAL_MspInit(void) {}
__attribute__((weak)) void vApplicationIdleHook(void) {}
"#;
        let weak_f = analyze_source(weak_c, Lang::Cpp, "Core/Src/hal_msp.c", None, 1.0, false).unwrap();
        assert!(!weak_f.iter().any(|f| f.rule_id == "GR005-STUB-BODY-CPP"), "weak hooks flagged as stubs: {weak_f:?}");

        // 3. DEBUG_PRINTER.print on ble-1m must not trigger UNBATCHED_SEND_IN_LOOP
        let ble = get_profile("ble-1m").unwrap();
        let dbg_cpp = r#"
void loop() {
    DEBUG_PRINTER.print("ok");
}
"#;
        let dbg_f = analyze_source(dbg_cpp, Lang::Cpp, "Adafruit_MQTT.cpp", Some(&ble), 1.0, false).unwrap();
        assert!(!dbg_f.iter().any(|f| f.rule_id == "UNBATCHED_SEND_IN_LOOP"), "DEBUG_PRINTER flagged on ble-1m: {dbg_f:?}");

        // 4. JSON_IN_LOOP at 0.20 Hz (0.0% util) on ble-1m is suppressed
        let low_json = r#"
void eth_mqtt_task(void *pvParameters) {
    while (1) {
        snprintf(buf, sizeof(buf), "{\"v\":1}");
        vTaskDelay(pdMS_TO_TICKS(5000));
    }
}
"#;
        let low_f = analyze_source(low_json, Lang::Cpp, "main/eth_mqtt_task.cpp", Some(&ble), 10.0, false).unwrap();
        assert!(!low_f.iter().any(|f| f.rule_id == "JSON_IN_LOOP"), "0% util JSON_IN_LOOP fired on ble-1m: {low_f:?}");

        // 5. Local disk struct.pack without transport APIs must not trigger UNFRAMED_LOSSY_PAYLOAD
        let disk_py = r#"
import struct
with open("model.ggml", "wb") as f:
    f.write(struct.pack("<I", 42))
"#;
        let disk_f = analyze_source(disk_py, Lang::Python, "convert-ggml.py", Some(&ble), 1.0, false).unwrap();
        assert!(!disk_f.iter().any(|f| f.rule_id == "UNFRAMED_LOSSY_PAYLOAD"), "local file struct.pack flagged: {disk_f:?}");

        // 6. benches/ and fuzz/ treated as non-production paths
        assert!(is_test_or_example_path("benches/throughput.rs"));
        assert!(is_test_or_example_path("crates/core/fuzz/fuzz_parse.rs"));
    }

    #[test]
    fn v064_oversized_file_rust_expr_cfg_and_memcpy_array_scoping() {
        // Fix A: scan_workspace skips files > 512 KB cleanly
        let tmp = std::env::temp_dir().join(format!("gardawg_big_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let mut big = String::from("const unsigned char img[] = {");
        for _ in 0..160_000 {
            big.push_str("0xff,");
        }
        big.push_str("0x00};\n");
        assert!(big.len() > DEFAULT_MAX_AST_FILE_BYTES);
        std::fs::write(tmp.join("img_data.c"), big).unwrap();
        std::fs::write(tmp.join("ok.c"), "int ok(void) { return 1; }\n").unwrap();
        let scan = scan_workspace(&tmp, &ScanOptions::default()).unwrap();
        assert_eq!(scan.files_scanned, 1, "expected oversized C asset to be skipped");
        let _ = std::fs::remove_dir_all(&tmp);

        // Fix B: Rust #[cfg(...)] inside tuple, arguments, and array expressions must not emit GR000
        let rs_expr = r#"
fn test_cfgs() -> Option<(Option<()>,)> {
    let _linked = Some((
        #[cfg(not(feature = "no_function"))]
        None,
        #[cfg(feature = "no_function")]
        Option::<()>::None,
    ));
    let _arr = [
        #[cfg(unix)]
        1,
        2,
    ];
    foo(
        #[cfg(unix)]
        1,
        2,
    );
    let _ = _arr;
    _linked
}
"#;
        let rs_f = analyze_source(rs_expr, Lang::Rust, "src/func/call.rs", None, 1.0, false).unwrap();
        assert!(!rs_f.iter().any(|f| f.rule_id.starts_with("GR000")), "unexpected GR000 on Rust #[cfg] exprs: {rs_f:?}");

        // Fix C: memcpy on fixed-size array triggers in default mode; pointer arithmetic/params require --pedantic
        let c_mem = r#"
#include <string.h>
#include <stdint.h>
void crypto_step(uint8_t *iv_out, uint8_t *buffer, const uint8_t *src, size_t n) {
    uint8_t local[16];
    memcpy(local, src, n);
    memcpy(iv_out + 2, src, 2);
    memcpy((uint8_t*)((uint8_t*)buffer + 4), src, n);
}
"#;
        let def_f = analyze_source(c_mem, Lang::Cpp, "lora_crypto.c", None, 1.0, false).unwrap();
        let def_mc: Vec<_> = def_f.iter().filter(|f| f.rule_id == "GR006-UNCHECKED-MEMCPY-CPP").collect();
        assert_eq!(def_mc.len(), 1, "expected only fixed array `local` in default mode, got: {def_mc:?}");

        let ped_f = analyze_source(c_mem, Lang::Cpp, "lora_crypto.c", None, 1.0, true).unwrap();
        let ped_mc: Vec<_> = ped_f.iter().filter(|f| f.rule_id == "GR006-UNCHECKED-MEMCPY-CPP").collect();
        assert_eq!(ped_mc.len(), 3, "expected all 3 memcpy calls in pedantic mode, got: {ped_mc:?}");

        // Generated LVGL-style byte table (< 512 KB, > 4000 commas, few semicolons) skips safely
        let mut tbl = String::from("static const uint8_t img[] = {\n");
        for _ in 0..5_000 {
            tbl.push_str("0xf0,");
        }
        tbl.push_str("0x00};\n");
        let tbl_f = analyze_source(&tbl, Lang::Cpp, "img_data.c", None, 1.0, false).unwrap();
        assert!(tbl_f.is_empty());

        // Rust macro_rules! ($) and quote!(~) must not trigger GR000
        let rs_mac = r#"
macro_rules! tok {
    ($) => { Dollar };
}
fn q() {
    assert_quote!(cx, [Tilde], quote!(~));
}
"#;
        let mac_f = analyze_source(rs_mac, Lang::Rust, "src/generated.rs", None, 1.0, false).unwrap();
        assert!(!mac_f.iter().any(|f| f.rule_id.starts_with("GR000")), "unexpected GR000 on Rust macro tokens: {mac_f:?}");
    }
}

