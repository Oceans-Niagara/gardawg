use gardawg_core::audit::{audit, Verdict};
use rand::{RngCore, SeedableRng};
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
        "{label:<12} size={size:<7} trials={trials:<4} fail={:.1}% inconclusive={:.1}% {:?}",
        fail as f64 / n * 100.0,
        inc as f64 / n * 100.0,
        by_gate
    );
    fail as f64 / n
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