#[path = "../../crates/gardawg-core/src/physics.rs"]
mod physics;

use physics::{builtin_profiles, evaluate_payload, get_profile, LinkProfile};
use std::borrow::Cow;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn list_profiles_json() -> String {
    serde_json::to_string(&builtin_profiles()).unwrap_or_else(|_| "[]".into())
}

#[wasm_bindgen]
pub fn evaluate_payload_json(profile_id: &str, payload_bytes: usize, hz: f64) -> String {
    match get_profile(profile_id) {
        Some(prof) => {
            let report = evaluate_payload(&prof, payload_bytes, hz);
            serde_json::to_string(&report).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
        }
        None => format!("{{\"error\":\"Unknown profile: {profile_id}\"}}"),
    }
}

#[wasm_bindgen]
pub fn evaluate_custom_json(
    bandwidth_hz: f64,
    snr_db: f64,
    effective_goodput_bps: f64,
    max_payload_bytes: usize,
    header_overhead_bytes: usize,
    base_latency_ms: f64,
    payload_bytes: usize,
    hz: f64,
) -> String {
    let prof = LinkProfile {
        id: Cow::Borrowed("custom"),
        name: Cow::Borrowed("Custom Sandbox Link"),
        bandwidth_hz: bandwidth_hz.max(1.0),
        snr_db,
        effective_goodput_bps: effective_goodput_bps.max(1.0),
        max_payload_bytes: max_payload_bytes.max(1),
        header_overhead_bytes,
        base_latency_ms: base_latency_ms.max(0.0),
        jitter_ms: 0.0,
        queue_capacity_bytes: 4096,
        notes: Cow::Borrowed(""),
    };
    let report = evaluate_payload(&prof, payload_bytes, hz);
    serde_json::to_string(&report).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
}

#[path = "../../crates/gardawg-core/src/audit.rs"]
mod audit;

#[wasm_bindgen]
pub fn audit_bytes_json(data: &[u8]) -> String {
    serde_json::to_string(&audit::audit(data)).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
}

#[wasm_bindgen]
pub fn audit_hex_json(hex: &str) -> String {
    match audit::decode_hex(hex) {
        Ok(bytes) => audit_bytes_json(&bytes),
        Err(e) => format!("{{\"error\":\"{e}\"}}"),
    }
}

#[wasm_bindgen]
pub fn audit_base64_json(b64: &str) -> String {
    match audit::decode_base64(b64) {
        Ok(bytes) => audit_bytes_json(&bytes),
        Err(e) => format!("{{\"error\":\"{e}\"}}"),
    }
}

#[wasm_bindgen]
pub fn audit_diff_bytes_json(a: &[u8], b: &[u8]) -> String {
    serde_json::to_string(&audit::audit_diff(a, b)).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
}
#[wasm_bindgen]
pub fn audit_bytes_with_policy_json(data: &[u8], policy: &str) -> String {
    match audit::AuditPolicy::parse(policy) {
        Ok(pol) => serde_json::to_string(&audit::audit_with_policy(data, pol))
            .unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")),
        Err(e) => format!("{{\"error\":\"{e}\"}}"),
    }
}

#[wasm_bindgen]
pub fn audit_diff_bytes_with_policy_json(a: &[u8], b: &[u8], policy: &str) -> String {
    match audit::AuditPolicy::parse(policy) {
        Ok(pol) => serde_json::to_string(&audit::audit_diff_with_policy(a, b, pol))
            .unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")),
        Err(e) => format!("{{\"error\":\"{e}\"}}"),
    }
}