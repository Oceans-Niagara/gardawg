use gardawg_core::audit::{audit, audit_diff, Verdict};
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use std::collections::BTreeMap;

fn run(label: &str, size: usize, trials: usize, mut gen: impl FnMut() -> Vec<u8>) -> f64 {
    let (mut fail, mut inc) = (0usize, 0usize);
    let mut by_gate: BTreeMap<String, usize> = BTreeMap::new();
    for _ in 0..trials {
        let r = audit(&gen());
        match r.overall() {
            Verdict::Fail => {
                fail += 1;
                for g in r.gates.iter().filter(|g| g.verdict == Verdict::Fail) {
                    *by_gate.entry(g.id.clone()).or_insert(0) += 1;
                }
            }
            Verdict::Inconclusive => inc += 1,
            _ => {}
        }
    }
    let n = trials as f64;
    println!(
        "{label:<18} size={size:<7} trials={trials:<4} fail={:.1}% inconclusive={:.1}% {:?}",
        fail as f64 / n * 100.0,
        inc as f64 / n * 100.0,
        by_gate
    );
    fail as f64 / n
}

fn run_diff(
    label: &str,
    size: usize,
    trials: usize,
    mut gen: impl FnMut() -> (Vec<u8>, Vec<u8>),
) -> f64 {
    let (mut fail, mut inc) = (0usize, 0usize);
    let mut by_gate: BTreeMap<String, usize> = BTreeMap::new();
    for _ in 0..trials {
        let (a, b) = gen();
        let d = audit_diff(&a, &b);
        match d.xor_report.overall() {
            Verdict::Fail => {
                fail += 1;
                for g in d.xor_report.gates.iter().filter(|g| g.verdict == Verdict::Fail) {
                    *by_gate.entry(g.id.clone()).or_insert(0) += 1;
                }
            }
            Verdict::Inconclusive => inc += 1,
            _ => {}
        }
    }
    let n = trials as f64;
    println!(
        "{label:<18} size={size:<7} trials={trials:<4} fail={:.1}% inconclusive={:.1}% {:?}",
        fail as f64 / n * 100.0,
        inc as f64 / n * 100.0,
        by_gate
    );
    fail as f64 / n
}

fn gen_biased_bits(rng: &mut ChaCha20Rng, bytes: usize, p_one: f64) -> Vec<u8> {
    let mut out = vec![0u8; bytes];
    for b in &mut out {
        let mut val = 0u8;
        for bit in 0..8 {
            if rng.gen_bool(p_one) {
                val |= 1 << (7 - bit);
            }
        }
        *b = val;
    }
    out
}

/// Maximal-length Fibonacci LFSR: 7-bit (x^7 + x^6 + 1, period 127 bits) or 11-bit (x^11 + x^9 + 1, period 2047 bits).
fn gen_lfsr(seed: u16, width: u8, bytes: usize) -> Vec<u8> {
    let mask = (1u16 << width) - 1;
    let mut state = (seed & mask).max(1);
    let mut out = vec![0u8; bytes];
    for b in &mut out {
        let mut val = 0u8;
        for bit in 0..8 {
            let out_bit = (state & 1) as u8;
            let fb = match width {
                7 => (state ^ (state >> 1)) & 1,
                11 => (state ^ (state >> 2)) & 1,
                _ => unreachable!(),
            };
            state = (state >> 1) | (fb << (width - 1));
            val |= out_bit << (7 - bit);
        }
        *b = val;
    }
    out
}

fn gen_ascii_plaintext(rng: &mut ChaCha20Rng, len: usize) -> Vec<u8> {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789 _=:\n";
    (0..len)
        .map(|_| ALPHABET[(rng.next_u32() as usize) % ALPHABET.len()])
        .collect()
}

#[test]
#[ignore]
fn false_positive_rate_on_csprng() {
    for (size, trials) in [(32usize, 200usize), (64, 2000), (256, 2000), (1024, 2000), (4096, 1000), (125_000, 1000)] {
        let mut rng = ChaCha20Rng::seed_from_u64(size as u64);
        let rate = run("csprng", size, trials, || {
            let mut v = vec![0u8; size];
            rng.fill_bytes(&mut v);
            v
        });
        if size >= 64 {
            if rate > 0.015 { println!("  ^ above 1.5% target"); }
        }
    }
}

#[test]
#[ignore]
fn weak_inputs_detection() {
    let size = 4096usize;
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let mut biased = vec![0u8; size];
    rng.fill_bytes(&mut biased);
    for b in biased.iter_mut() { *b |= 0x0F; }
    let mut x: u32 = 1;
    let lcg: Vec<u8> = (0..size).map(|_| { x = x.wrapping_mul(1103515245).wrapping_add(12345); x as u8 }).collect();

    let must_fail: Vec<(&str, Vec<u8>)> = vec![
        ("zeros", vec![0u8; size]),
        ("repeat16", (0..size).map(|i| b"0123456789abcdef"[i % 16]).collect()),
        ("biased_bits", biased),
    ];
    for (name, d) in must_fail {
        let r = audit(&d);
        println!("{name:<12} -> {:?}", r.overall());
        assert_eq!(r.overall(), Verdict::Fail, "{name} should fail");
    }
    // Discovery only (not asserted): these show real detection power.
    let counter: Vec<u8> = (0..size).map(|i| i as u8).collect();
    for (name, d) in [("counter", counter), ("lcg_low_byte", lcg)] {
        println!("{name:<12} -> {:?}", audit(&d).overall());
    }
}

#[test]
#[ignore]
fn detection_power_table() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026_12_06);

    println!("=== 1. CSPRNG False-Fail Baseline ===");
    for &(size, trials) in &[(64usize, 500usize), (1024, 500), (16_384, 300), (125_000, 100)] {
        run("csprng", size, trials, || {
            let mut v = vec![0u8; size];
            rng.fill_bytes(&mut v);
            v
        });
    }

    println!("\n=== 2. 51%-Biased Bit Stream (P(1)=0.51) ===");
    for &(size, trials) in &[(1024usize, 200usize), (4096, 200), (16_384, 200), (125_000, 50)] {
        run("bias_51pct", size, trials, || gen_biased_bits(&mut rng, size, 0.51));
    }

    println!("\n=== 3. 55%-Biased Bit Stream (P(1)=0.55) ===");
    for &(size, trials) in &[(256usize, 200usize), (1024, 200), (4096, 200)] {
        run("bias_55pct", size, trials, || gen_biased_bits(&mut rng, size, 0.55));
    }

    println!("\n=== 4. Short-Period LFSR (7-bit, period=127 bits) ===");
    for &(size, trials) in &[(64usize, 100usize), (256, 100), (1024, 100), (4096, 100)] {
        run("lfsr_7bit", size, trials, || {
            let seed = (rng.next_u32() as u16) & 0x7F;
            gen_lfsr(seed, 7, size)
        });
    }

    println!("\n=== 5. Medium-Period LFSR (11-bit, period=2047 bits) ===");
    for &(size, trials) in &[(256usize, 100usize), (1024, 100), (4096, 100), (16_384, 100)] {
        run("lfsr_11bit", size, trials, || {
            let seed = (rng.next_u32() as u16) & 0x7FF;
            gen_lfsr(seed, 11, size)
        });
    }

    println!("\n=== 6. Partial Nonce Reuse (audit_diff on structured ASCII payloads) ===");
    for (label, overlap_pct) in [("diff_5pct_reuse", 5usize), ("diff_10pct_reuse", 10), ("diff_25pct_reuse", 25), ("diff_50pct_reuse", 50), ("diff_100pct_reuse", 100)] {
        for &(size, trials) in &[(1024usize, 100usize), (4096, 100)] {
            run_diff(label, size, trials, || {
                let p1 = gen_ascii_plaintext(&mut rng, size);
                let p2 = gen_ascii_plaintext(&mut rng, size);
                let mut k1 = vec![0u8; size];
                let mut k2 = vec![0u8; size];
                rng.fill_bytes(&mut k1);
                rng.fill_bytes(&mut k2);
                let shared = (size * overlap_pct) / 100;
                k2[..shared].copy_from_slice(&k1[..shared]);
                let c1: Vec<u8> = p1.iter().zip(&k1).map(|(p, k)| p ^ k).collect();
                let c2: Vec<u8> = p2.iter().zip(&k2).map(|(p, k)| p ^ k).collect();
                (c1, c2)
            });
        }
    }
}