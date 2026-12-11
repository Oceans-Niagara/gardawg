//! Pure, I/O-free entropy/structure audit (std + serde only, WASM-safe).
use serde::{Deserialize, Serialize};
use std::f64::consts::{PI, SQRT_2};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditPolicy {
    Default,
    PqcKeyMaterial,
    CsprngStream,
    MlKemCiphertext,
    RfTelemetryTrace,
}

impl AuditPolicy {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "default" => Ok(Self::Default),
            "pqc-key-material" | "pqc" => Ok(Self::PqcKeyMaterial),
            "csprng-stream" | "csprng" => Ok(Self::CsprngStream),
            "ml-kem-ciphertext" | "ml-kem" => Ok(Self::MlKemCiphertext),
            "rf-telemetry-trace" | "rf-telemetry" | "rf" => Ok(Self::RfTelemetryTrace),
            other => Err(format!(
                "unknown audit policy '{other}' (expected: default, pqc-key-material, csprng-stream, ml-kem-ciphertext, rf-telemetry-trace)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::PqcKeyMaterial => "pqc-key-material",
            Self::CsprngStream => "csprng-stream",
            Self::MlKemCiphertext => "ml-kem-ciphertext",
            Self::RfTelemetryTrace => "rf-telemetry-trace",
        }
    }
}

struct PolicyParams {
    p_alpha: f64,
    mcv_small: f64,
    mcv_medium: f64,
    mcv_large: f64,
    collision_min: f64,
    check_pq_margin: bool,
}

impl AuditPolicy {
    fn params(self) -> PolicyParams {
        match self {
            Self::Default | Self::MlKemCiphertext => PolicyParams {
                p_alpha: 0.01, mcv_small: 2.0, mcv_medium: 4.0, mcv_large: 7.0, collision_min: 6.0, check_pq_margin: false,
            },
            Self::PqcKeyMaterial => PolicyParams {
                p_alpha: 0.01, mcv_small: 2.5, mcv_medium: 4.5, mcv_large: 7.2, collision_min: 6.5, check_pq_margin: true,
            },
            Self::CsprngStream => PolicyParams {
                p_alpha: 0.01, mcv_small: 2.5, mcv_medium: 4.5, mcv_large: 7.2, collision_min: 6.5, check_pq_margin: false,
            },
            Self::RfTelemetryTrace => PolicyParams {
                p_alpha: 0.005, mcv_small: 1.5, mcv_medium: 2.5, mcv_large: 5.0, collision_min: 4.0, check_pq_margin: false,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Tiny,   // < 64 B: structural checks only
    Small,  // 64 B .. < 1 KB
    Medium, // 1 KB .. < 125 KB
    Large,  // >= 125 KB (1e6 bits)
}

impl Tier {
    pub fn from_len(bytes: usize) -> Self {
        match bytes {
            0..=63 => Tier::Tiny,
            64..=1023 => Tier::Small,
            1024..=124_999 => Tier::Medium,
            _ => Tier::Large,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Fail,
    Inconclusive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateResult {
    pub id: String,
    pub verdict: Verdict,
    pub metric: f64,
    pub threshold: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p_adjusted: Option<f64>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signature {
    pub alg: String,
    pub key_id: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepSummary {
    pub worst_stride_bits: usize,
    pub peak_snr_db: f64,
    pub p_adjusted: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedGate {
    pub id: String,
    pub min_bytes: usize,
    pub actual_bytes: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: String,
    pub input_len: usize,
    pub input_sha256: Option<String>,
    pub policy: AuditPolicy,
    pub tier: Tier,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_entropy_bpb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_margin_bits: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sweep: Option<SweepSummary>,
    pub gates: Vec<GateResult>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub skipped_gates: Vec<SkippedGate>,
    pub signatures: Vec<Signature>,
}

impl Report {
    pub fn overall(&self) -> Verdict {
        if self.gates.iter().any(|g| g.verdict == Verdict::Fail) {
            Verdict::Fail
        } else if self.gates.iter().any(|g| g.verdict == Verdict::Inconclusive) {
            Verdict::Inconclusive
        } else {
            Verdict::Pass
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub len_compared: usize,
    pub nmi: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_a_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_b_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xor_sha256: Option<String>,
    pub xor_report: Report,
}

fn norm_zero(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

fn gate(id: &str, verdict: Verdict, metric: f64, threshold: f64, p_adj: Option<f64>, note: &str) -> GateResult {
    GateResult {
        id: id.into(),
        verdict,
        metric: norm_zero(metric),
        threshold: norm_zero(threshold),
        p_adjusted: p_adj.map(norm_zero),
        note: note.into(),
    }
}

// --- Pure-Rust SHA-256 (FIPS 180-4) ---

pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:08x}", word);
    }
    out
}

// --- Special math & helpers ---

#[inline]
fn bit_at(data: &[u8], idx: usize) -> u8 {
    (data[idx >> 3] >> (7 - (idx & 7))) & 1
}

/// Max leading bits analyzed by the SP 800-22 DFT gate.
const DFT_MAX_BITS: usize = 1 << 18;
/// Max leading bits analyzed by the 1D Fisher peak-bin check in the stride sweep.
const FISHER_MAX_BITS: usize = 1 << 16;

/// Bits analyzed by an arbitrary-length FFT gate (capped at `cap`).
fn fft_span_bits(n_bits: usize, cap: usize) -> usize {
    n_bits.min(cap)
}

fn erfc(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let r = t
        * (-z * z - 1.26551223
            + t * (1.00002368
                + t * (0.37409196
                    + t * (0.09678418
                        + t * (-0.18628806
                            + t * (0.27886807
                                + t * (-1.13520398
                                    + t * (1.48851587 + t * (-0.82215223 + t * 0.17087277)))))))))
            .exp();
    if x >= 0.0 { r } else { 2.0 - r }
}

fn ln_gamma(xx: f64) -> f64 {
    const COF: [f64; 6] = [
        76.18009172947146,
        -86.50532032941677,
        24.01409824083091,
        -1.231739572450155,
        0.001208650973866179,
        -0.000005395239384953,
    ];
    let mut y = xx;
    let mut tmp = xx + 5.5;
    tmp -= (xx + 0.5) * tmp.ln();
    let mut ser = 1.000000000190015;
    for &c in &COF {
        y += 1.0;
        ser += c / y;
    }
    -tmp + (2.5066282746310005 * ser / xx).ln()
}

/// Upper regularized incomplete gamma Q(a, x) = igamc(a, x).
fn igamc(a: f64, x: f64) -> f64 {
    if x <= 0.0 || a <= 0.0 {
        return 1.0;
    }
    let gln = ln_gamma(a);
    if x < a + 1.0 {
        let mut ap = a;
        let mut sum = 1.0 / a;
        let mut del = sum;
        for _ in 0..200 {
            ap += 1.0;
            del *= x / ap;
            sum += del;
            if del.abs() < sum.abs() * 1e-12 {
                break;
            }
        }
        let p = sum * (-x + a * x.ln() - gln).exp();
        (1.0 - p).clamp(0.0, 1.0)
    } else {
        let mut b = x + 1.0 - a;
        let mut c = 1.0 / 1e-30;
        let mut d = 1.0 / b;
        let mut h = d;
        for i in 1..=200 {
            let an = -(i as f64) * (i as f64 - a);
            b += 2.0;
            d = an * d + b;
            if d.abs() < 1e-30 { d = 1e-30; }
            c = b + an / c;
            if c.abs() < 1e-30 { c = 1e-30; }
            d = 1.0 / d;
            let del = d * c;
            h *= del;
            if (del - 1.0).abs() < 1e-12 {
                break;
            }
        }
        ((-x + a * x.ln() - gln).exp() * h).clamp(0.0, 1.0)
    }
}

/// Arbitrary-length complex DFT via Bluestein's chirp z-transform (WASM-safe, O(N log N)).
fn fft_arbitrary(buf: &mut [(f64, f64)]) {
    let n = buf.len();
    if n <= 1 {
        return;
    }
    if n.is_power_of_two() {
        fft_in_place(buf);
        return;
    }
    let m = (2 * n - 1).next_power_of_two();
    let two_n = 2 * (n as u64);

    let mut chirp = Vec::with_capacity(n);
    for k in 0..n {
        let kk = ((k as u64) * (k as u64)) % two_n;
        let ang = -PI * (kk as f64) / (n as f64);
        let (s, c) = ang.sin_cos();
        chirp.push((c, s));
    }

    let mut a = vec![(0.0, 0.0); m];
    let mut b = vec![(0.0, 0.0); m];
    b[0] = (1.0, 0.0);
    for k in 0..n {
        let (xr, xi) = buf[k];
        let (wr, wi) = chirp[k];
        a[k] = (xr * wr - xi * wi, xr * wi + xi * wr);
        if k > 0 {
            let conj = (wr, -wi);
            b[k] = conj;
            b[m - k] = conj;
        }
    }

    fft_in_place(&mut a);
    fft_in_place(&mut b);
    for i in 0..m {
        let (ar, ai) = a[i];
        let (br, bi) = b[i];
        a[i] = (ar * br - ai * bi, -(ar * bi + ai * br));
    }
    fft_in_place(&mut a);
    let inv_m = 1.0 / (m as f64);
    for k in 0..n {
        let (cr, ci) = (a[k].0 * inv_m, -a[k].1 * inv_m);
        let (wr, wi) = chirp[k];
        buf[k] = (cr * wr - ci * wi, cr * wi + ci * wr);
    }
}

/// In-place radix-2 Cooley-Tukey FFT; `buf.len()` must be a power of 2.
fn fft_in_place(buf: &mut [(f64, f64)]) {
    let n = buf.len();
    if n <= 1 { return; }
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            buf.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= n {
        let ang = -2.0 * PI / (len as f64);
        let (w_sin, w_cos) = ang.sin_cos();
        let half = len >> 1;
        for i in (0..n).step_by(len) {
            let (mut wr, mut wi) = (1.0, 0.0);
            for k in 0..half {
                let (ur, ui) = buf[i + k];
                let (vr, vi) = buf[i + k + half];
                let tr = vr * wr - vi * wi;
                let ti = vr * wi + vi * wr;
                buf[i + k] = (ur + tr, ui + ti);
                buf[i + k + half] = (ur - tr, ui - ti);
                let nwr = wr * w_cos - wi * w_sin;
                wi = wr * w_sin + wi * w_cos;
                wr = nwr;
            }
        }
        len <<= 1;
    }
}

pub fn holm_bonferroni(p_values: &[f64]) -> Vec<f64> {
    let m = p_values.len();
    if m == 0 { return Vec::new(); }
    let mut idx: Vec<usize> = (0..m).collect();
    idx.sort_by(|&a, &b| p_values[a].total_cmp(&p_values[b]));
    let mut adj = vec![1.0; m];
    let mut running_max = 0.0f64;
    for (rank, &orig) in idx.iter().enumerate() {
        let mult = (m - rank) as f64;
        let val = (p_values[orig] * mult).min(1.0);
        running_max = running_max.max(val);
        adj[orig] = running_max;
    }
    adj
}

// --- SP 800-90B Min-Entropy Estimators ---

/// SP 800-90B 6.3.1 Most Common Value estimate, bits per byte.
pub fn mcv_min_entropy(data: &[u8]) -> f64 {
    let n = data.len() as f64;
    if data.len() < 2 { return 0.0; }
    let mut counts = [0u64; 256];
    for &b in data { counts[b as usize] += 1; }
    let pmax = *counts.iter().max().unwrap_or(&0) as f64 / n;
    let pu = (pmax + 2.576 * (pmax * (1.0 - pmax) / (n - 1.0)).sqrt()).min(1.0);
    norm_zero(-pu.log2())
}

/// SP 800-90B 6.3.2 Binary Collision estimate, bits per bit in [0, 1].
pub fn collision_min_entropy_per_bit(data: &[u8]) -> f64 {
    let n_bits = data.len() * 8;
    if n_bits < 16 { return 0.0; }
    let mut i = 0usize;
    let mut sum_t = 0.0f64;
    let mut sum_t2 = 0.0f64;
    let mut v = 0usize;
    while i + 2 < n_bits {
        let b0 = bit_at(data, i);
        let b1 = bit_at(data, i + 1);
        let t = if b0 == b1 {
            i += 2;
            2.0
        } else {
            i += 3;
            3.0
        };
        sum_t += t;
        sum_t2 += t * t;
        v += 1;
    }
    if v < 2 { return 0.0; }
    let vf = v as f64;
    let mean = sum_t / vf;
    let var = ((sum_t2 - sum_t * mean) / (vf - 1.0)).max(0.0);
    let x_prime = mean - 2.576 * (var / vf).sqrt();
    if x_prime >= 2.5 {
        1.0
    } else if x_prime <= 2.0 {
        0.0
    } else {
        let p = (0.5 + 0.5 * (5.0 - 2.0 * x_prime).max(0.0).sqrt()).clamp(0.5, 1.0);
        -p.log2()
    }
}

/// SP 800-90B 6.3.5 t-Tuple Min-Entropy estimate, bits per byte.
/// Returns `None` if no byte appears at least 35 times (sample too small for Q >= 35).
pub fn t_tuple_min_entropy_bpb(data: &[u8]) -> Option<f64> {
    use std::collections::HashMap;
    let l = data.len();
    if l < 35 {
        return None;
    }
    let mut best_h = f64::INFINITY;
    let max_t = 16usize.min(l / 2);
    for t in 1..=max_t {
        let q_max = if t == 1 {
            let mut counts = [0usize; 256];
            for &b in data {
                counts[b as usize] += 1;
            }
            *counts.iter().max().unwrap_or(&0)
        } else {
            let mut counts: HashMap<&[u8], usize> = HashMap::new();
            for win in data.windows(t) {
                *counts.entry(win).or_insert(0) += 1;
            }
            counts.values().copied().max().unwrap_or(0)
        };
        if q_max < 35 {
            break;
        }
        let denom = (l - t + 1) as f64;
        let p_max = (q_max as f64) / denom;
        let p_hat = p_max.powf(1.0 / (t as f64));
        let p_u = (p_hat + 2.576 * (p_hat * (1.0 - p_hat) / (denom - 1.0).max(1.0)).sqrt()).min(1.0);
        let mut h = -p_u.log2(); if h == 0.0 { h = 0.0; }
        if h < best_h {
            best_h = h;
        }
    }
    best_h.is_finite().then_some(best_h.clamp(0.0, 8.0))
}

fn build_sa_and_lcp(data: &[u8]) -> (Vec<usize>, Vec<usize>) {
    let n = data.len();
    if n == 0 {
        return (Vec::new(), Vec::new());
    }
    let mut sa: Vec<usize> = (0..n).collect();
    let mut rk: Vec<i32> = data.iter().map(|&b| b as i32).collect();
    let mut tmp = vec![0i32; n];
    let mut k = 1usize;
    while k < n {
        sa.sort_unstable_by(|&a, &b| {
            let ra = rk[a];
            let rb = rk[b];
            if ra != rb {
                return ra.cmp(&rb);
            }
            let rka = if a + k < n { rk[a + k] } else { -1 };
            let rkb = if b + k < n { rk[b + k] } else { -1 };
            rka.cmp(&rkb)
        });
        tmp[sa[0]] = 0;
        for i in 1..n {
            let prev = sa[i - 1];
            let cur = sa[i];
            let diff = rk[prev] != rk[cur]
                || (if prev + k < n { rk[prev + k] } else { -1 })
                    != (if cur + k < n { rk[cur + k] } else { -1 });
            tmp[cur] = tmp[prev] + if diff { 1 } else { 0 };
        }
        rk.copy_from_slice(&tmp);
        if rk[sa[n - 1]] == (n as i32) - 1 {
            break;
        }
        k <<= 1;
    }

    let mut inv = vec![0usize; n];
    for (idx, &pos) in sa.iter().enumerate() {
        inv[pos] = idx;
    }
    let mut lcp = vec![0usize; n];
    let mut h = 0usize;
    for i in 0..n {
        let r = inv[i];
        if r == 0 {
            h = 0;
            continue;
        }
        let j = sa[r - 1];
        while i + h < n && j + h < n && data[i + h] == data[j + h] {
            h += 1;
        }
        lcp[r] = h;
        if h > 0 {
            h -= 1;
        }
    }
    (sa, lcp)
}

/// SP 800-90B 6.3.6 Longest Repeated Substring (LRS) Min-Entropy estimate, bits per byte.
pub fn lrs_min_entropy_bpb(data: &[u8]) -> Option<f64> {
    use std::collections::HashMap;
    if data.len() < 1024 {
        return None;
    }
    let slice = if data.len() > 262_144 { &data[..262_144] } else { data };
    let l = slice.len();

    // Find u: smallest t >= 1 with Q[t] < 35
    let mut u = 1usize;
    loop {
        let q_max = if u == 1 {
            let mut counts = [0usize; 256];
            for &b in slice {
                counts[b as usize] += 1;
            }
            *counts.iter().max().unwrap_or(&0)
        } else {
            let mut counts: HashMap<&[u8], usize> = HashMap::new();
            for win in slice.windows(u) {
                *counts.entry(win).or_insert(0) += 1;
            }
            counts.values().copied().max().unwrap_or(0)
        };
        if q_max < 35 || u >= 16 {
            break;
        }
        u += 1;
    }

    let (_sa, lcp) = build_sa_and_lcp(slice);
    let v = lcp.iter().copied().max().unwrap_or(0);
    if v < u || v == 0 {
        return None;
    }

    let mut best_h = f64::INFINITY;
    let max_span = (u + 16).min(v);
    let mut ts: Vec<usize> = (u..=max_span).collect();
    if v > max_span {
        ts.push(v);
    }

    for t in ts {
        let mut w_t = 0.0f64;
        let mut run = 1usize;
        for &val in lcp.iter().skip(1) {
            if val >= t {
                run += 1;
            } else {
                if run >= 2 {
                    let rf = run as f64;
                    w_t += rf * (rf - 1.0) * 0.5;
                }
                run = 1;
            }
        }
        if run >= 2 {
            let rf = run as f64;
            w_t += rf * (rf - 1.0) * 0.5;
        }
        if w_t <= 0.0 {
            continue;
        }
        let m = (l - t + 1) as f64;
        let pairs = m * (m - 1.0) * 0.5;
        let p_t = (w_t / pairs).min(1.0);
        let p_hat = p_t.powf(1.0 / (t as f64));
        let p_u = (p_hat + 2.576 * (p_hat * (1.0 - p_hat) / (m - 1.0).max(1.0)).sqrt()).min(1.0);
        let mut h = -p_u.log2(); if h == 0.0 { h = 0.0; }
        if h < best_h {
            best_h = h;
        }
    }
    best_h.is_finite().then_some(best_h.clamp(0.0, 8.0))
}

fn maurer_g(z: f64, d: usize, v: usize) -> f64 {
    let q = 1.0 - z;
    let mut prefix = 0.0f64;
    let mut q_pow = 1.0f64; // q^(u-1)
    for u in 1..=d {
        if u > 1 {
            prefix += (u as f64).log2() * z * q_pow;
        }
        q_pow *= q;
    }
    let mut sum_t = 0.0f64;
    for t in (d + 1)..=(d + v) {
        let log_t = (t as f64).log2();
        sum_t += prefix + log_t * q_pow;
        prefix += log_t * z * q_pow;
        q_pow *= q;
    }
    sum_t / (v as f64)
}

/// SP 800-90B 6.3.4 Compression (Maurer) Min-Entropy estimate, bits per byte.
/// Uses 6-bit blocks with d = 1000 init blocks; returns `None` if fewer than 2000 6-bit blocks (1,500 B).
pub fn compression_min_entropy_bpb(data: &[u8]) -> Option<f64> {
    let n_bits = data.len() * 8;
    let b = 6usize;
    let d = 1000usize;
    let total_blocks = n_bits / b;
    if total_blocks < d + 1000 {
        return None;
    }
    let v = total_blocks - d;
    let mut dict = [0usize; 64];
    for idx in 0..d {
        let mut sym = 0usize;
        let base = idx * b;
        for j in 0..b {
            sym = (sym << 1) | (bit_at(data, base + j) as usize);
        }
        dict[sym] = idx + 1;
    }
    let mut sum_x = 0.0f64;
    let mut sum_x2 = 0.0f64;
    for idx in d..total_blocks {
        let mut sym = 0usize;
        let base = idx * b;
        for j in 0..b {
            sym = (sym << 1) | (bit_at(data, base + j) as usize);
        }
        let pos = idx + 1;
        let dist = pos - dict[sym];
        dict[sym] = pos;
        let x = (dist as f64).log2();
        sum_x += x;
        sum_x2 += x * x;
    }
    let vf = v as f64;
    let mean = sum_x / vf;
    let var = ((sum_x2 - sum_x * mean) / (vf - 1.0)).max(0.0);
    let x_prime = mean - 2.576 * (var / vf).sqrt();

    let eval_g = |p: f64| -> f64 {
        let q = (1.0 - p) / 63.0;
        p * maurer_g(p, d, v) + 63.0 * q * maurer_g(q, d, v)
    };
    let g_min = eval_g(1.0 / 64.0);
    if x_prime >= g_min {
        return Some(8.0);
    }
    let mut lo = 1.0 / 64.0;
    let mut hi = 1.0 - 1e-12;
    for _ in 0..40 {
        let mid = 0.5 * (lo + hi);
        if eval_g(mid) > x_prime {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let p_est = 0.5 * (lo + hi);
    Some((-p_est.log2() * (8.0 / (b as f64))).clamp(0.0, 8.0))
}

fn prediction_min_entropy_bpb(correct: usize, total: usize, max_run: usize) -> f64 {
    if total < 2 {
        return 0.0;
    }
    let nf = total as f64;
    let p_glob = (correct as f64) / nf;
    let p_glob_u = if p_glob <= 0.0 {
        1.0 - 0.01f64.powf(1.0 / nf)
    } else {
        (p_glob + 2.576 * (p_glob * (1.0 - p_glob) / (nf - 1.0)).sqrt()).min(1.0)
    };

    // Local prediction bound from longest run of consecutive correct predictions (SP 800-90B 6.3.7-6.3.10)
    let r = (max_run + 1) as f64;
    let prob_no_run = |p: f64| -> f64 {
        let q = 1.0 - p;
        let pr = p.powf(r);
        let mut x = 1.0f64;
        for _ in 0..10 {
            x = (1.0 + q * pr * x.powf(r + 1.0)).min(1e12);
        }
        let denom = (r + 1.0 - r * x) * q;
        if denom.abs() < 1e-15 {
            return 0.0;
        }
        ((1.0 - p * x) / (denom * x.powf(nf + 1.0))).clamp(0.0, 1.0)
    };
    let mut lo = 0.0f64;
    let mut hi = 1.0 - 1e-12;
    for _ in 0..40 {
        let mid = 0.5 * (lo + hi);
        if prob_no_run(mid) > 0.99 {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let p_loc = 0.5 * (lo + hi);
    let p_max = p_glob_u.max(p_loc).clamp(1.0 / 256.0, 1.0);
    (-p_max.log2()).clamp(0.0, 8.0)
}

#[inline]
fn fnv1a_step(h: u64, b: u8) -> u64 {
    (h ^ (b as u64)).wrapping_mul(1099511628211)
}

/// SP 800-90B 6.3.9 MultiMMC Prediction Min-Entropy estimate (byte symbols, D = 16), bits per byte.
pub fn multi_mmc_min_entropy_bpb(data: &[u8]) -> Option<f64> {
    use std::collections::HashMap;
    if data.len() < 1024 {
        return None;
    }
    const D: usize = 16;
    const MAX_ENTRIES: usize = 100_000;
    let n = data.len();
    let mut counts: Vec<HashMap<(u64, u8), u32>> = (0..D).map(|_| HashMap::new()).collect();
    let mut best: Vec<HashMap<u64, (u8, u32)>> = (0..D).map(|_| HashMap::new()).collect();
    let mut scoreboard = [0usize; D];
    let mut total_entries = 0usize;

    let mut correct = 0usize;
    let mut cur_run = 0usize;
    let mut max_run = 0usize;
    let mut winner = 0usize;
    let mut total_preds = 0usize;

    for i in 1..n {
        let actual = data[i];
        let mut pred_sym = None;
        if let Some(&(s, _)) = best[winner].get(&{
            let mut h = 14695981039346656037u64;
            let len = winner + 1;
            if i >= len {
                for k in 1..=len {
                    h = fnv1a_step(h, data[i - k]);
                }
                h
            } else {
                0
            }
        }) {
            if i >= winner + 1 {
                pred_sym = Some(s);
            }
        }
        total_preds += 1;
        if pred_sym == Some(actual) {
            correct += 1;
            cur_run += 1;
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            cur_run = 0;
        }

        let mut h = 14695981039346656037u64;
        for d in 0..D {
            let len = d + 1;
            if i < len {
                break;
            }
            h = fnv1a_step(h, data[i - len]);
            if let Some(&(ps, _)) = best[d].get(&h) {
                if ps == actual {
                    scoreboard[d] += 1;
                    if scoreboard[d] >= scoreboard[winner] {
                        winner = d;
                    }
                }
            }
            if total_entries < MAX_ENTRIES || counts[d].contains_key(&(h, actual)) {
                let is_new = !counts[d].contains_key(&(h, actual));
                let e = counts[d].entry((h, actual)).or_insert(0);
                *e += 1;
                if is_new {
                    total_entries += 1;
                }
                let val = *e;
                match best[d].get_mut(&h) {
                    Some(slot) => {
                        if val > slot.1 {
                            *slot = (actual, val);
                        }
                    }
                    None => {
                        best[d].insert(h, (actual, val));
                    }
                }
            }
        }
    }

    Some(prediction_min_entropy_bpb(correct, total_preds, max_run))
}

/// SP 800-90B 6.3.10 LZ78Y Prediction Min-Entropy estimate (byte symbols, B = 16), bits per byte.
pub fn lz78y_min_entropy_bpb(data: &[u8]) -> Option<f64> {
    use std::collections::HashMap;
    if data.len() < 1024 {
        return None;
    }
    const B: usize = 16;
    const MAX_DICT: usize = 65_536;
    let n = data.len();
    let mut counts: HashMap<(u64, u8), u32> = HashMap::new();
    let mut best: HashMap<u64, (u8, u32)> = HashMap::new();
    let mut dict_size = 0usize;

    let mut correct = 0usize;
    let mut cur_run = 0usize;
    let mut max_run = 0usize;
    let mut total_preds = 0usize;

    for i in (B + 1)..n {
        let actual = data[i];
        let mut best_pred: Option<(u8, u32)> = None;
        let mut hashes = [0u64; B];
        let mut h = 14695981039346656037u64;
        for len in 1..=B {
            h = fnv1a_step(h, data[i - len]);
            h = fnv1a_step(h, len as u8);
            hashes[len - 1] = h;
            if let Some(&(sym, cnt)) = best.get(&h) {
                if best_pred.map(|(_, bc)| cnt > bc).unwrap_or(true) {
                    best_pred = Some((sym, cnt));
                }
            }
        }

        total_preds += 1;
        if best_pred.map(|(s, _)| s) == Some(actual) {
            correct += 1;
            cur_run += 1;
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            cur_run = 0;
        }

        let mut added = false;
        for len in 1..=B {
            let ph = hashes[len - 1];
            let has_prefix = best.contains_key(&ph);
            if has_prefix {
                let is_new = !counts.contains_key(&(ph, actual));
                if !is_new || dict_size < MAX_DICT {
                    let e = counts.entry((ph, actual)).or_insert(0);
                    *e += 1;
                    if is_new {
                        dict_size += 1;
                    }
                    let val = *e;
                    if let Some(slot) = best.get_mut(&ph) {
                        if val > slot.1 {
                            *slot = (actual, val);
                        }
                    }
                }
            } else if !added && dict_size < MAX_DICT {
                counts.insert((ph, actual), 1);
                best.insert(ph, (actual, 1));
                dict_size += 1;
                added = true;
            }
        }
    }

    Some(prediction_min_entropy_bpb(correct, total_preds, max_run))
}

// --- SP 800-22 Core Statistical Tests ---

/// SP 800-22 2.1 Frequency (Monobit) p-value.
pub fn monobit_p(data: &[u8]) -> f64 {
    let n = (data.len() * 8) as f64;
    if n == 0.0 { return 0.0; }
    let ones: i64 = data.iter().map(|b| b.count_ones() as i64).sum();
    let s = 2 * ones - n as i64;
    erfc((s.abs() as f64 / n.sqrt()) / SQRT_2)
}

/// SP 800-22 2.2 Frequency Test within a Block p-value.
pub fn block_freq_p(data: &[u8], block_bits: usize) -> f64 {
    let n_bits = data.len() * 8;
    if block_bits == 0 || n_bits < block_bits { return 0.0; }
    let num_blocks = n_bits / block_bits;
    let m = block_bits as f64;
    let mut sum = 0.0;
    for blk in 0..num_blocks {
        let start = blk * block_bits;
        let mut ones = 0usize;
        for k in 0..block_bits {
            ones += bit_at(data, start + k) as usize;
        }
        let pi = (ones as f64) / m;
        let d = pi - 0.5;
        sum += d * d;
    }
    let chi2 = 4.0 * m * sum;
    igamc((num_blocks as f64) / 2.0, chi2 / 2.0)
}

/// SP 800-22 2.3 Runs p-value.
pub fn runs_p(data: &[u8]) -> f64 {
    let n = data.len() * 8;
    if n < 2 { return 0.0; }
    let nf = n as f64;
    let ones: usize = data.iter().map(|b| b.count_ones() as usize).sum();
    let pi = (ones as f64) / nf;
    if (pi - 0.5).abs() >= 2.0 / nf.sqrt() {
        return 0.0;
    }
    let mut vn = 1usize;
    let mut prev = bit_at(data, 0);
    for i in 1..n {
        let cur = bit_at(data, i);
        if cur != prev {
            vn += 1;
            prev = cur;
        }
    }
    let denom = 2.0 * (2.0 * nf).sqrt() * pi * (1.0 - pi);
    if denom == 0.0 { return 0.0; }
    erfc(((vn as f64) - 2.0 * nf * pi * (1.0 - pi)).abs() / denom)
}

/// SP 800-22 2.4 Longest Run of Ones in a Block p-value.
pub fn longest_run_p(data: &[u8]) -> f64 {
    let n = data.len() * 8;
    let (m, k, thresholds, probs): (usize, usize, &[usize], &[f64]) = if n >= 750_000 {
        (10_000, 6, &[10, 11, 12, 13, 14, 15], &[0.0882, 0.2092, 0.2483, 0.1933, 0.1208, 0.0675, 0.0728])
    } else if n >= 6_272 {
        (128, 5, &[4, 5, 6, 7, 8], &[0.1174035788, 0.242955959, 0.249363483, 0.17517706, 0.102701071, 0.112398847])
    } else if n >= 128 {
        (8, 3, &[1, 2, 3], &[0.2148, 0.3672, 0.2305, 0.1875])
    } else {
        return 0.0;
    };

    let num_blocks = n / m;
    let mut counts = [0usize; 7];
    for blk in 0..num_blocks {
        let start = blk * m;
        let mut cur = 0usize;
        let mut max_run = 0usize;
        for j in 0..m {
            if bit_at(data, start + j) == 1 {
                cur += 1;
                if cur > max_run { max_run = cur; }
            } else {
                cur = 0;
            }
        }
        let mut bin = k;
        for (idx, &th) in thresholds.iter().enumerate() {
            if max_run <= th {
                bin = idx;
                break;
            }
        }
        counts[bin] += 1;
    }
    let nf = num_blocks as f64;
    let mut chi2 = 0.0;
    for i in 0..=k {
        let exp = nf * probs[i];
        let diff = (counts[i] as f64) - exp;
        chi2 += (diff * diff) / exp;
    }
    igamc((k as f64) / 2.0, chi2 / 2.0)
}

/// SP 800-22 2.6 Discrete Fourier Transform (Spectral) p-value (capped at 2^18 bits for WASM speed).
pub fn dft_p(data: &[u8]) -> f64 {
    let n_bits = data.len() * 8;
    if n_bits < 128 { return 0.0; }
    let n_fft = fft_span_bits(n_bits, DFT_MAX_BITS) & !1;
    let mut buf: Vec<(f64, f64)> = (0..n_fft)
        .map(|i| (if bit_at(data, i) == 1 { 1.0 } else { -1.0 }, 0.0))
        .collect();
    fft_arbitrary(&mut buf);

    let mf = n_fft as f64;
    let thresh = (2.995732274 * mf).sqrt();
    let half = n_fft / 2;
    let mut n1 = 0usize;
    for &(re, im) in &buf[..half] {
        if (re * re + im * im).sqrt() < thresh {
            n1 += 1;
        }
    }
    let n0 = 0.95 * mf / 2.0;
    let denom = (mf * 0.95 * 0.05 / 4.0).sqrt();
    let d = ((n1 as f64) - n0) / denom;
    erfc(d.abs() / SQRT_2)
}

// --- Multi-Stride Periodicity Sweep & Serial Autocorrelation ---

fn prime_factors_of(mut n: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut d = 2usize;
    while d * d <= n {
        if n % d == 0 {
            out.push(d);
            while n % d == 0 { n /= d; }
        }
        d += 1;
    }
    if n > 1 { out.push(n); }
    out
}

/// Per-column sum of +1/-1 bit values when `data` is folded into rows of `w` bits.
/// Requires `w % 8 == 0`, so every row starts on a byte boundary (bit order matches `bit_at`).
fn stride_col_sums(data: &[u8], w: usize, rows: usize) -> Vec<i64> {
    debug_assert!(w % 8 == 0);
    let wb = w / 8;
    let mut ones = vec![0u32; w];
    for r in 0..rows {
        let row = &data[r * wb..(r + 1) * wb];
        for (j, &byte) in row.iter().enumerate() {
            let base = j * 8;
            for b in 0..8usize {
                ones[base + b] += ((byte >> (7 - b)) & 1) as u32;
            }
        }
    }
    ones.iter().map(|&o| 2 * (o as i64) - (rows as i64)).collect()
}
/// Multi-stride bit-folding + 1D FFT peak-bin sweep with Holm-Bonferroni correction.
pub fn spectral_peak_sweep(data: &[u8]) -> SweepSummary {
    let n_bits = data.len() * 8;
    let mut candidates: Vec<usize> = vec![8, 16, 32, 64, 128, 256, 512, 1024];
    for f in prime_factors_of(data.len()) {
        let bits = f.saturating_mul(8);
        if bits > 1 && bits <= 4096 {
            candidates.push(bits);
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    candidates.retain(|&w| n_bits / w >= 8);

    let mut strides = Vec::new();
    let mut raw_p = Vec::new();
    let mut snrs = Vec::new();

    for w in candidates {
        let rows = n_bits / w;
        let rf = rows as f64;
        let mut q = 0.0;
        let mut max_col = 0.0f64;
        let sums = stride_col_sums(data, w, rows);
        for &sum in &sums {
            let z2 = ((sum as f64) * (sum as f64)) / rf;
            q += z2;
            if z2 > max_col { max_col = z2; }
        }
        let p = igamc((w as f64) / 2.0, q / 2.0);
        let snr = 10.0 * max_col.max(1e-12).log10();
        strides.push(w);
        raw_p.push(p);
        snrs.push(snr);
    }

    // Also include 1D FFT Fisher's g peak-bin check (size-dependent bound ln(K/alpha)).
    if n_bits >= 256 {
        let n_fft = fft_span_bits(n_bits, FISHER_MAX_BITS);
        let mut buf: Vec<(f64, f64)> = (0..n_fft)
            .map(|i| (if bit_at(data, i) == 1 { 1.0 } else { -1.0 }, 0.0))
            .collect();
        fft_arbitrary(&mut buf);
        let k_bins = (n_fft / 2).saturating_sub(1);
        if k_bins > 0 {
            let mut sum_p = 0.0;
            let mut max_p = 0.0f64;
            for &(re, im) in &buf[1..(n_fft / 2)] {
                let pwr = re * re + im * im;
                sum_p += pwr;
                if pwr > max_p { max_p = pwr; }
            }
            let mean_p = sum_p / (k_bins as f64);
            let (snr, p_fft) = if mean_p > 0.0 {
                let r_max = max_p / mean_p;
                (10.0 * r_max.max(1e-12).log10(), ((k_bins as f64) * (-r_max).exp()).min(1.0))
            } else {
                (0.0, 0.0)
            };
            strides.push(n_fft);
            raw_p.push(p_fft);
            snrs.push(snr);
        }
    }

    if raw_p.is_empty() {
        return SweepSummary { worst_stride_bits: 0, peak_snr_db: 0.0, p_adjusted: 1.0 };
    }
    let adj = holm_bonferroni(&raw_p);
    let mut best_idx = 0;
    for i in 1..adj.len() {
        if adj[i] < adj[best_idx] || (adj[i] == adj[best_idx] && snrs[i] > snrs[best_idx]) {
            best_idx = i;
        }
    }
    SweepSummary {
        worst_stride_bits: strides[best_idx],
        peak_snr_db: snrs[best_idx],
        p_adjusted: adj[best_idx],
    }
}

/// Count positions i in 0..(n-k) where bit i differs from bit i+k (MSB-first, same order as `bit_at`).
fn lag_disagreements(data: &[u8], k: usize) -> usize {
    let n = data.len() * 8;
    let m = n - k;
    let full = m / 8;
    let q = k >> 3;
    let s = (k & 7) as u32;
    let mut diff = 0usize;
    for j in 0..full {
        let a = data[j];
        let b = if s == 0 {
            data[j + q]
        } else {
            (data[j + q] << s) | (data[j + q + 1] >> (8 - s))
        };
        diff += (a ^ b).count_ones() as usize;
    }
    for i in (full * 8)..m {
        if bit_at(data, i) != bit_at(data, i + k) { diff += 1; }
    }
    diff
}

/// Lag-k bit autocorrelation (k = 1..=32) with Holm-Bonferroni correction.
pub fn lag_autocorr_sweep(data: &[u8]) -> (usize, f64, f64) {
    let n = data.len() * 8;
    if n < 128 { return (0, 0.0, 1.0); }
    let max_lag = 32.min(n / 4);
    let mut lags = Vec::with_capacity(max_lag);
    let mut corrs = Vec::with_capacity(max_lag);
    let mut raw_p = Vec::with_capacity(max_lag);

    for k in 1..=max_lag {
        let m = n - k;
        let dot = (m as i64) - 2 * (lag_disagreements(data, k) as i64);
        let r = (dot as f64) / (m as f64);
        let z = r.abs() * (m as f64).sqrt();
        let p = erfc(z / SQRT_2);
        lags.push(k);
        corrs.push(r.abs());
        raw_p.push(p);
    }

    let adj = holm_bonferroni(&raw_p);
    let mut best = 0;
    for i in 1..adj.len() {
        if adj[i] < adj[best] { best = i; }
    }
    (lags[best], corrs[best], adj[best])
}

fn windowed_bitplane_max_nmi(a: &[u8], b: &[u8]) -> f64 {
    let n = a.len().min(b.len());
    if n < 256 {
        return 0.0;
    }
    let win = 256usize;
    let step = 128usize;
    let mut max_nmi = 0.0f64;
    let mut start = 0usize;
    while start + win <= n {
        let sa = &a[start..start + win];
        let sb = &b[start..start + win];
        let total = win as f64;
        for bit in 0..8usize {
            let mut joint = [[0u64; 2]; 2];
            let mut ca = [0u64; 2];
            let mut cb = [0u64; 2];
            for i in 0..win {
                let x = ((sa[i] >> bit) & 1) as usize;
                let y = ((sb[i] >> bit) & 1) as usize;
                joint[x][y] += 1;
                ca[x] += 1;
                cb[y] += 1;
            }
            let ha: f64 = ca.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / total; -p * p.log2() }).sum();
            let hb: f64 = cb.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / total; -p * p.log2() }).sum();
            if ha + hb > 0.0 {
                let mut mi = 0.0;
                for x in 0..2 {
                    for y in 0..2 {
                        let c = joint[x][y];
                        if c > 0 {
                            let pxy = c as f64 / total;
                            let px = ca[x] as f64 / total;
                            let py = cb[y] as f64 / total;
                            mi += pxy * (pxy / (px * py)).log2();
                        }
                    }
                }
                let nmi = (2.0 * mi / (ha + hb)).clamp(0.0, 1.0);
                if nmi > max_nmi {
                    max_nmi = nmi;
                }
            }
        }
        start += step;
    }
    max_nmi
}

/// Normalized Mutual Information between two byte streams (max of global NMI and windowed bit-plane NMI).
pub fn normalized_mutual_info(a: &[u8], b: &[u8]) -> f64 {
    let n = a.len().min(b.len());
    if n < 2 { return 0.0; }
    let global = if n >= 1024 {
        let mut joint = [[0u64; 16]; 16];
        let mut ca = [0u64; 16];
        let mut cb = [0u64; 16];
        let total = (n * 2) as f64;
        for i in 0..n {
            for shift in [4u8, 0u8] {
                let x = ((a[i] >> shift) & 0x0f) as usize;
                let y = ((b[i] >> shift) & 0x0f) as usize;
                joint[x][y] += 1;
                ca[x] += 1;
                cb[y] += 1;
            }
        }
        let ha: f64 = ca.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / total; -p * p.log2() }).sum();
        let hb: f64 = cb.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / total; -p * p.log2() }).sum();
        if ha + hb == 0.0 { return 0.0; }
        let mut mi = 0.0;
        for x in 0..16 {
            for y in 0..16 {
                let c = joint[x][y];
                if c > 0 {
                    let pxy = c as f64 / total;
                    let px = ca[x] as f64 / total;
                    let py = cb[y] as f64 / total;
                    mi += pxy * (pxy / (px * py)).log2();
                }
            }
        }
        (2.0 * mi / (ha + hb)).clamp(0.0, 1.0)
    } else {
        let n_bits = n * 8;
        let mut joint = [[0u64; 2]; 2];
        let mut ca = [0u64; 2];
        let mut cb = [0u64; 2];
        let total = n_bits as f64;
        for i in 0..n_bits {
            let x = bit_at(a, i) as usize;
            let y = bit_at(b, i) as usize;
            joint[x][y] += 1;
            ca[x] += 1;
            cb[y] += 1;
        }
        let ha: f64 = ca.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / total; -p * p.log2() }).sum();
        let hb: f64 = cb.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / total; -p * p.log2() }).sum();
        if ha + hb == 0.0 { return 0.0; }
        let mut mi = 0.0;
        for x in 0..2 {
            for y in 0..2 {
                let c = joint[x][y];
                if c > 0 {
                    let pxy = c as f64 / total;
                    let px = ca[x] as f64 / total;
                    let py = cb[y] as f64 / total;
                    mi += pxy * (pxy / (px * py)).log2();
                }
            }
        }
        (2.0 * mi / (ha + hb)).clamp(0.0, 1.0)
    };
    global.max(windowed_bitplane_max_nmi(a, b))
}

pub fn audit(data: &[u8]) -> Report {
    audit_with_policy(data, AuditPolicy::Default)
}

pub fn audit_with_policy(data: &[u8], policy: AuditPolicy) -> Report {
    let tier = Tier::from_len(data.len());
    let params = policy.params();
    let digest = sha256_hex(data);
    let mut gates = Vec::new();

    // 1. Structural checks (valid at all sizes >= 2 B)
    let constant = data.len() >= 2 && data.iter().all(|&b| b == data[0]);
    gates.push(if data.len() < 2 {
        gate("structural.constant", Verdict::Inconclusive, 0.0, 0.0, None, "need at least 2 bytes")
    } else if constant {
        gate("structural.constant", Verdict::Fail, 0.0, 0.0, None, "all bytes identical")
    } else {
        gate("structural.constant", Verdict::Pass, 1.0, 0.0, None, "bytes vary")
    });

    if data.len() >= 8 {
        let ones: usize = data.iter().map(|b| b.count_ones() as usize).sum();
        let hw = (ones as f64) / ((data.len() * 8) as f64);
        let v = if !(0.10..=0.90).contains(&hw) { Verdict::Fail } else { Verdict::Pass };
        gates.push(gate("structural.hamming_weight", v, hw, 0.10, None, "bit density in [0.10, 0.90]"));
    }

    if tier == Tier::Tiny {
        gates.push(gate("nist90b.mcv", Verdict::Inconclusive, 0.0, 0.0, None, "insufficient data (<64 B)"));
        gates.push(gate("nist22.monobit", Verdict::Inconclusive, 0.0, 0.0, None, "insufficient data (<64 B)"));
        return Report {
            schema_version: "1".into(),
            input_len: data.len(),
            input_sha256: Some(digest),
            policy,
            tier,
            min_entropy_bpb: None,
            pq_margin_bits: None,
            sweep: None,
            gates,
            skipped_gates: vec![
                SkippedGate { id: "nist90b.collision".into(), min_bytes: 125_000, actual_bytes: data.len(), reason: "requires >= 125,000 B (Large tier)".into() },
                SkippedGate { id: "nist90b.t_tuple".into(), min_bytes: 1_024, actual_bytes: data.len(), reason: "requires >= 64 B and Q >= 35 repeated tuples".into() },
                SkippedGate { id: "nist90b.lrs".into(), min_bytes: 1_024, actual_bytes: data.len(), reason: "requires >= 1,024 B".into() },
                SkippedGate { id: "nist90b.compression".into(), min_bytes: 1_500, actual_bytes: data.len(), reason: "requires >= 1,500 B (2,000 6-bit blocks)".into() },
                SkippedGate { id: "nist90b.multi_mmc".into(), min_bytes: 1_024, actual_bytes: data.len(), reason: "requires >= 1,024 B".into() },
                SkippedGate { id: "nist90b.lz78y".into(), min_bytes: 1_024, actual_bytes: data.len(), reason: "requires >= 1,024 B".into() },
            ],
            signatures: Vec::new(),
        };
    }

    // 2. SP 800-90B Min-Entropy
    let mut skipped_gates: Vec<SkippedGate> = Vec::new();
    let h_mcv = mcv_min_entropy(data);
    let th = match tier {
        Tier::Tiny => 0.0,
        Tier::Small => params.mcv_small,
        Tier::Medium => params.mcv_medium,
        Tier::Large => params.mcv_large,
    };
    let mcv_v = if h_mcv >= th {
        Verdict::Pass
    } else if tier == Tier::Small && h_mcv >= 1.0 {
        Verdict::Inconclusive
    } else {
        Verdict::Fail
    };
    gates.push(gate("nist90b.mcv", mcv_v, h_mcv, th, None, "min-entropy bits/byte (MCV estimator)"));

    let mut h_eff_bpb = h_mcv;
    if tier == Tier::Large {
        let h_col_bpb = collision_min_entropy_per_bit(data) * 8.0;
        let cv = if h_col_bpb >= params.collision_min { Verdict::Pass } else { Verdict::Fail };
        gates.push(gate("nist90b.collision", cv, h_col_bpb, params.collision_min, None, "binary collision min-entropy bits/byte"));
        h_eff_bpb = h_eff_bpb.min(h_col_bpb);
    } else {
        skipped_gates.push(SkippedGate {
            id: "nist90b.collision".into(),
            min_bytes: 125_000,
            actual_bytes: data.len(),
            reason: "requires >= 125,000 B (1M bits) for stable SP 800-90B binary collision bound".into(),
        });
    }

    let est_th = match tier {
        Tier::Large => (params.collision_min - 0.5).max(3.5),
        Tier::Medium => (params.mcv_medium - 0.5).max(2.0),
        _ => params.mcv_small,
    };
    if let Some(h_tt) = t_tuple_min_entropy_bpb(data) {
        let v = if h_tt >= est_th { Verdict::Pass } else { Verdict::Fail };
        gates.push(gate("nist90b.t_tuple", v, h_tt, est_th, None, "t-Tuple min-entropy bits/byte (SP 800-90B 6.3.5)"));
        h_eff_bpb = h_eff_bpb.min(h_tt);
    } else {
        skipped_gates.push(SkippedGate {
            id: "nist90b.t_tuple".into(),
            min_bytes: 16_384,
            actual_bytes: data.len(),
            reason: "no symbol reached Q >= 35 occurrences at this sample size".into(),
        });
    }

    if let Some(h_lrs) = lrs_min_entropy_bpb(data) {
        let lrs_th = (est_th - 0.5).max(2.0);
        let v = if h_lrs >= lrs_th { Verdict::Pass } else { Verdict::Fail };
        gates.push(gate("nist90b.lrs", v, h_lrs, lrs_th, None, "LRS min-entropy bits/byte (SP 800-90B 6.3.6)"));
        h_eff_bpb = h_eff_bpb.min(h_lrs);
    } else {
        skipped_gates.push(SkippedGate {
            id: "nist90b.lrs".into(),
            min_bytes: 16_384,
            actual_bytes: data.len(),
            reason: "requires >= 1,024 B and repeated tuples above Q < 35 threshold".into(),
        });
    }

    if tier == Tier::Large {
        if let Some(h_comp) = compression_min_entropy_bpb(data) {
            let comp_th = (params.collision_min - 1.0).max(3.5);
            let v = if h_comp >= comp_th { Verdict::Pass } else { Verdict::Fail };
            gates.push(gate("nist90b.compression", v, h_comp, comp_th, None, "Maurer compression min-entropy bits/byte (SP 800-90B 6.3.4)"));
            h_eff_bpb = h_eff_bpb.min(h_comp);
        }
    } else {
        skipped_gates.push(SkippedGate {
            id: "nist90b.compression".into(),
            min_bytes: 125_000,
            actual_bytes: data.len(),
            reason: "gated at >= 125,000 B (requires >= 1,500 B for d=1000 init + 1000 test blocks)".into(),
        });
    }

    if let Some(h_mmc) = multi_mmc_min_entropy_bpb(data) {
        let v = if h_mmc >= est_th { Verdict::Pass } else { Verdict::Fail };
        gates.push(gate("nist90b.multi_mmc", v, h_mmc, est_th, None, "MultiMMC prediction min-entropy bits/byte (SP 800-90B 6.3.9)"));
        h_eff_bpb = h_eff_bpb.min(h_mmc);
    } else {
        skipped_gates.push(SkippedGate {
            id: "nist90b.multi_mmc".into(),
            min_bytes: 1_024,
            actual_bytes: data.len(),
            reason: "requires >= 1,024 B".into(),
        });
    }

    if let Some(h_lz) = lz78y_min_entropy_bpb(data) {
        let v = if h_lz >= est_th { Verdict::Pass } else { Verdict::Fail };
        gates.push(gate("nist90b.lz78y", v, h_lz, est_th, None, "LZ78Y prediction min-entropy bits/byte (SP 800-90B 6.3.10)"));
        h_eff_bpb = h_eff_bpb.min(h_lz);
    } else {
        skipped_gates.push(SkippedGate {
            id: "nist90b.lz78y".into(),
            min_bytes: 1_024,
            actual_bytes: data.len(),
            reason: "requires >= 1,024 B".into(),
        });
    }

    // 3. SP 800-22 Battery
    let p_mono = monobit_p(data);
    let p_blk = block_freq_p(data, if tier == Tier::Small { 32 } else { 128 });
    let p_runs = runs_p(data);
    let p_lrun = longest_run_p(data);

    let mut sp22_raw = vec![p_mono, p_blk, p_runs, p_lrun];
    let has_dft = data.len() >= 128;
    if has_dft {
        sp22_raw.push(dft_p(data));
    }
    let sweep = spectral_peak_sweep(data);
    let (_lag, max_r, lag_p) = lag_autocorr_sweep(data);
    let mut fam_raw = sp22_raw.clone();
    fam_raw.push(sweep.p_adjusted);
    fam_raw.push(lag_p);
    let fam_adj = holm_bonferroni(&fam_raw);
    let sp22_adj: Vec<f64> = fam_adj[..sp22_raw.len()].to_vec();
    let sweep_adj = fam_adj[sp22_raw.len()];
    let lag_adj = fam_adj[sp22_raw.len() + 1];

    let push_p = |gates: &mut Vec<GateResult>, id: &str, raw: f64, adj: f64, note: &str| {
        let v = if adj >= params.p_alpha { Verdict::Pass } else { Verdict::Fail };
        gates.push(gate(id, v, raw, params.p_alpha, Some(adj), note));
    };
    push_p(&mut gates, "nist22.monobit", p_mono, sp22_adj[0], "frequency (monobit) p-value");
    push_p(&mut gates, "nist22.block_freq", p_blk, sp22_adj[1], "block frequency p-value");
    push_p(&mut gates, "nist22.runs", p_runs, sp22_adj[2], "runs test p-value");
    push_p(&mut gates, "nist22.longest_run", p_lrun, sp22_adj[3], "longest run of ones p-value");
    if has_dft {
        let dft_win = fft_span_bits(data.len() * 8, DFT_MAX_BITS) & !1;
        let dft_note = if dft_win < data.len() * 8 {
            format!("spectral DFT p-value (analyzes leading {} of {} bits)", dft_win, data.len() * 8)
        } else {
            "spectral DFT p-value".to_string()
        };
        push_p(&mut gates, "nist22.dft", sp22_raw[4], sp22_adj[4], &dft_note);
    }

    // 4. QFT Multi-Stride Periodicity Sweep & Lag-k Autocorrelation
    let n_bits_all = data.len() * 8;
    let fisher_win = fft_span_bits(n_bits_all, FISHER_MAX_BITS);
    let stride_note = if n_bits_all >= 256 && fisher_win < n_bits_all {
        format!("worst-stride peak SNR (dB); Holm-Bonferroni p_adjusted (1D FFT peak-bin check analyzes leading {} of {} bits)", fisher_win, n_bits_all)
    } else {
        "worst-stride peak SNR (dB); Holm-Bonferroni p_adjusted".to_string()
    };
    gates.push(gate(
        "qft.stride_sweep",
        if sweep_adj >= params.p_alpha { Verdict::Pass } else { Verdict::Fail },
        sweep.peak_snr_db,
        params.p_alpha,
        Some(sweep_adj),
        &stride_note,
    ));

    gates.push(gate(
        "serial.lag_autocorr",
        if lag_adj >= params.p_alpha { Verdict::Pass } else { Verdict::Fail },
        max_r,
        params.p_alpha,
        Some(lag_adj),
        "max |lag-k| bit correlation (k=1..32); Holm-Bonferroni p_adjusted",
    ));

    let pq_margin = 0.5 * (h_eff_bpb / 8.0) * ((data.len() * 8) as f64);
    let pq_margin_opt = if params.check_pq_margin {
        let mv = if pq_margin >= 128.0 { Verdict::Pass } else { Verdict::Fail };
        gates.push(gate(
            "policy.pq_margin",
            mv,
            pq_margin,
            128.0,
            None,
            "informational triage: 0.5 * H_inf_per_bit * key_bits >= 128 (assumes CSPRNG seed provenance)",
        ));
        Some(pq_margin)
    } else {
        None
    };

    Report {
        schema_version: "1".into(),
        input_len: data.len(),
        input_sha256: Some(digest),
        policy,
        tier,
        min_entropy_bpb: Some(h_eff_bpb),
        pq_margin_bits: pq_margin_opt,
        sweep: Some(sweep),
        gates,
        skipped_gates,
        signatures: Vec::new(),
    }
}

pub fn audit_diff(a: &[u8], b: &[u8]) -> DiffReport {
    audit_diff_with_policy(a, b, AuditPolicy::Default)
}

pub fn audit_diff_with_policy(a: &[u8], b: &[u8], policy: AuditPolicy) -> DiffReport {
    let n = a.len().min(b.len());
    let xor: Vec<u8> = a[..n].iter().zip(&b[..n]).map(|(x, y)| x ^ y).collect();
    let nmi = normalized_mutual_info(&a[..n], &b[..n]);
    let mut xor_report = audit_with_policy(&xor, policy);
    xor_report.pq_margin_bits = None;
    xor_report.gates.retain(|g| g.id != "policy.pq_margin");
    let xor_sha256 = xor_report.input_sha256.take();
    if n >= 64 {
        let v = if nmi > 0.15 { Verdict::Fail } else { Verdict::Pass };
        xor_report.gates.push(gate("diff.nmi", v, nmi, 0.15, None, "normalized mutual information"));
    }
    DiffReport {
        len_compared: n,
        nmi,
        input_a_sha256: Some(sha256_hex(a)),
        input_b_sha256: Some(sha256_hex(b)),
        xor_sha256,
        xor_report,
    }
}


pub fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let s: String = input.trim().strip_prefix("0x").unwrap_or(input.trim())
        .chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if s.len() % 2 != 0 { return Err("hex input must have even length".into()); }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or_else(|| "invalid hex digit".to_string())?;
        let lo = (pair[1] as char).to_digit(16).ok_or_else(|| "invalid hex digit".to_string())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() { return Ok(Vec::new()); }
    if bytes.len() % 4 != 0 { return Err("invalid base64 length".into()); }
    let val = |b: u8| -> Result<u8, String> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' | b'-' => Ok(62),
            b'/' | b'_' => Ok(63),
            _ => Err("invalid base64 character".into()),
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return Err("invalid base64 padding".into());
        }
    }
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;

    fn prng(n: usize) -> Vec<u8> {
        let mut x: u64 = 0x9E3779B97F4A7C15;
        (0..n)
            .map(|_| {
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                (x.wrapping_mul(0x2545F4914F6CDD1D) >> 56) as u8
            })
            .collect()
    }

    fn pack_bits(bits: &str) -> Vec<u8> {
        let b: Vec<u8> = bits.bytes().filter(|&c| c == b'0' || c == b'1').collect();
        assert_eq!(b.len() % 8, 0);
        b.chunks_exact(8)
            .map(|c| c.iter().enumerate().fold(0u8, |acc, (i, &ch)| acc | ((ch - b'0') << (7 - i))))
            .collect()
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn nist_sp800_22_rev1a_vectors() {
        // NIST SP 800-22 Rev 1a, Sec 2.1.8 / 2.2.8 / 2.3.8 example (100 bits padded? Need multiple of 8: use 96? No, 100 bits = 12.5 bytes; test helper on 104 bits? Let's test exact 128-bit Sec 2.4.8 vector + 100-bit bit-exact math via 100-bit check):
        // Sec 2.4.8 Longest Run (128 bits = 16 bytes):
        let lrun_bits = "11001100000101010110110001001100111000000000001001001101010100010001001111010110100000001101011111001100111001101101100010110010";
        let bytes = pack_bits(lrun_bits);
        let p = longest_run_p(&bytes);
        assert!((p - 0.180609).abs() < 1e-4, "longest_run_p={p}");

        // Check igamc against NIST Sec 2.2.8: igamc(5.0, 3.6) == 0.706438
        assert!((igamc(5.0, 3.6) - 0.706438).abs() < 1e-5);
    }

    #[test]
    fn tiers_and_tiny_inconclusive() {
        assert_eq!(Tier::from_len(32), Tier::Tiny);
        assert_eq!(Tier::from_len(64), Tier::Small);
        assert_eq!(Tier::from_len(1024), Tier::Medium);
        assert_eq!(Tier::from_len(125_000), Tier::Large);
        assert_eq!(audit(&prng(32)).overall(), Verdict::Inconclusive);
        assert_eq!(audit(&vec![0u8; 32]).overall(), Verdict::Fail);
    }

    #[test]
    fn good_prng_passes_all_active_tiers() {
        assert_eq!(audit(&prng(256)).overall(), Verdict::Pass);
        assert_eq!(audit(&prng(4096)).overall(), Verdict::Pass);
        assert_eq!(audit(&prng(150_000)).overall(), Verdict::Pass);
    }

    #[test]
    fn catches_biased_periodic_and_lfsr_like_inputs() {
        // Biased bits
        let biased: Vec<u8> = prng(4096).iter().map(|b| b | 0x0F).collect();
        assert_eq!(audit(&biased).overall(), Verdict::Fail);

        // Repeating 16-byte key/header period (256-bit stride)
        let pat = prng(16);
        let periodic: Vec<u8> = pat.iter().copied().cycle().take(4096).collect();
        let rep = audit(&periodic);
        assert_eq!(rep.overall(), Verdict::Fail);
        assert!(rep.gates.iter().any(|g| g.id == "qft.stride_sweep" && g.verdict == Verdict::Fail));

        // 1-bit lag correlation (each byte repeats adjacent bits)
        let sticky: Vec<u8> = prng(4096).iter().map(|&b| {
            let mut out = 0u8;
            for i in 0..4 {
                let bit = (b >> i) & 1;
                out |= (bit << (2 * i)) | (bit << (2 * i + 1));
            }
            out
        }).collect();
        let rep_lag = audit(&sticky);
        assert_eq!(rep_lag.overall(), Verdict::Fail);
        assert!(rep_lag.gates.iter().any(|g| g.id == "serial.lag_autocorr" && g.verdict == Verdict::Fail));
    }

    #[test]
    fn diff_catches_two_time_pad_nonce_reuse() {
        let keystream = prng(2048);
        let p1 = vec![b'A'; 2048];
        let mut p2 = vec![b'B'; 2048];
        p2[0..12].copy_from_slice(b"SECRET_TOKEN");
        let c1: Vec<u8> = keystream.iter().zip(&p1).map(|(k, p)| k ^ p).collect();
        let c2: Vec<u8> = keystream.iter().zip(&p2).map(|(k, p)| k ^ p).collect();
        let diff = audit_diff(&c1, &c2);
        assert_eq!(diff.xor_report.overall(), Verdict::Fail);
    }
    #[test]
    fn policy_profiles_parse_and_gate() {
        assert_eq!(AuditPolicy::parse("pqc-key-material").unwrap(), AuditPolicy::PqcKeyMaterial);
        assert_eq!(AuditPolicy::parse("ml-kem-ciphertext").unwrap(), AuditPolicy::MlKemCiphertext);
        assert_eq!(AuditPolicy::parse("rf-telemetry-trace").unwrap(), AuditPolicy::RfTelemetryTrace);
        assert!(AuditPolicy::parse("bogus").is_err());
        let r = audit_with_policy(&prng(1024), AuditPolicy::PqcKeyMaterial);
        assert_eq!(r.overall(), Verdict::Pass);
        assert!(r.gates.iter().any(|g| g.id == "policy.pq_margin"));
    }

    #[test]
    fn mlkem_tail_64_bytes_are_not_truncated_by_fft() {
        let mut buf = prng(1088);
        for b in &mut buf[1024..] {
            *b = 0xAA;
        }
        let rep = audit_with_policy(&buf, AuditPolicy::MlKemCiphertext);
        let dft = rep.gates.iter().find(|g| g.id == "nist22.dft").unwrap();
        assert!(!dft.note.contains("leading"), "unexpected truncation note: {}", dft.note);
        assert_eq!(rep.pq_margin_bits, None);
    }

    #[test]
    fn diff_uses_explicit_xor_and_input_hashes_without_pq_margin() {
        let a = prng(512);
        let b = prng(512);
        let diff = audit_diff_with_policy(&a, &b, AuditPolicy::PqcKeyMaterial);
        assert!(diff.xor_sha256.is_some());
        assert!(diff.input_a_sha256.is_some());
        assert!(diff.input_b_sha256.is_some());
        assert_eq!(diff.xor_report.input_sha256, None);
        assert_eq!(diff.xor_report.pq_margin_bits, None);
        assert!(!diff.xor_report.gates.iter().any(|g| g.id == "policy.pq_margin"));
    }

    #[test]
    fn nist90b_suite_catches_lcg_and_surfaces_skipped_on_small_files() {
        // Small/Medium file surfaces skipped_gates instead of silently omitting collision
        let med = prng(2048);
        let rep_med = audit(&med);
        assert_eq!(rep_med.overall(), Verdict::Pass);
        assert!(rep_med.skipped_gates.iter().any(|s| s.id == "nist90b.collision"));

        // 32-bit LCG fails overall; byte-stepped LCG is caught directly by 90B predictors
        let mut s: u32 = 1;
        let mut lcg32 = Vec::with_capacity(4096);
        for _ in 0..1024 {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            lcg32.extend_from_slice(&s.to_le_bytes());
        }
        assert_eq!(audit(&lcg32).overall(), Verdict::Fail);

        let mut b: u8 = 1;
        let mut lcg8 = Vec::with_capacity(2048);
        for _ in 0..2048 {
            b = b.wrapping_mul(77).wrapping_add(53);
            lcg8.push(b);
        }
        let rep_lcg8 = audit(&lcg8);
        assert_eq!(rep_lcg8.overall(), Verdict::Fail);
        assert!(rep_lcg8.min_entropy_bpb.unwrap_or(8.0) < 2.0, "expected low 90B min-entropy, got {:?}", rep_lcg8.min_entropy_bpb);
    }
}

#[cfg(test)]
mod lag_exact_tests {
    use super::*;

    fn naive(data: &[u8], k: usize) -> usize {
        let m = data.len() * 8 - k;
        (0..m).filter(|&i| bit_at(data, i) != bit_at(data, i + k)).count()
    }

    #[test]
    fn lag_disagreements_matches_naive() {
        let mut x: u64 = 0x9E3779B97F4A7C15;
        for len in [16usize, 17, 33, 64, 100, 129] {
            let data: Vec<u8> = (0..len)
                .map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; (x >> 24) as u8 })
                .collect();
            for k in 1..=32usize.min(len * 8 / 4) {
                assert_eq!(lag_disagreements(&data, k), naive(&data, k), "len={} k={}", len, k);
            }
        }
    }
}

#[cfg(test)]
mod stride_exact_tests {
    use super::*;

    fn naive(data: &[u8], w: usize, rows: usize) -> Vec<i64> {
        (0..w)
            .map(|c| (0..rows).map(|r| if bit_at(data, r * w + c) == 1 { 1i64 } else { -1 }).sum())
            .collect()
    }

    #[test]
    fn stride_col_sums_matches_naive() {
        let mut x: u64 = 0x2545F4914F6CDD1D;
        for len in [64usize, 100, 257, 1000, 4096] {
            let data: Vec<u8> = (0..len)
                .map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; (x >> 24) as u8 })
                .collect();
            for w in [8usize, 16, 24, 32, 56, 64, 128, 256, 1024] {
                let rows = data.len() * 8 / w;
                if rows == 0 { continue; }
                assert_eq!(stride_col_sums(&data, w, rows), naive(&data, w, rows), "len={} w={}", len, w);
            }
        }
    }
}

#[cfg(test)]
mod window_tests {
    use super::*;

    #[test]
    fn fft_window_caps() {
        assert_eq!(fft_span_bits(0, DFT_MAX_BITS), 0);
        assert_eq!(fft_span_bits(8000, DFT_MAX_BITS), 8000);
        assert_eq!(fft_span_bits(8704, FISHER_MAX_BITS), 8704);
        assert_eq!(fft_span_bits(1 << 18, DFT_MAX_BITS), 1 << 18);
        assert_eq!(fft_span_bits(1 << 30, DFT_MAX_BITS), 1 << 18);
        assert_eq!(fft_span_bits(1 << 30, FISHER_MAX_BITS), 1 << 16);
    }

    #[test]
    fn bluestein_matches_naive_dft() {
        let input: Vec<(f64, f64)> = (0..34)
            .map(|i| (if (i * 7 + 3) % 5 < 2 { 1.0 } else { -1.0 }, 0.0))
            .collect();
        let mut got = input.clone();
        fft_arbitrary(&mut got);
        let n = input.len() as f64;
        for (k, &(gr, gi)) in got.iter().enumerate() {
            let (mut er, mut ei) = (0.0, 0.0);
            for (j, &(xr, _)) in input.iter().enumerate() {
                let ang = -2.0 * PI * ((k * j) as f64) / n;
                let (s, c) = ang.sin_cos();
                er += xr * c;
                ei += xr * s;
            }
            assert!((gr - er).abs() < 1e-9 && (gi - ei).abs() < 1e-9, "k={k}");
        }
    }
}