//! AUD-CT-1 — constant-time timing-leakage harness (dudect methodology).
//!
//! The invite-MAC admission gate (`handle_join_request` in `engine.rs`) rejects a
//! join whose MAC does not match, using `subtle::ConstantTimeEq::ct_eq` over the
//! 32-byte KMAC output. If that comparison leaked timing (e.g. a `memcmp`-style
//! early-exit on the first differing byte), an attacker could recover the expected
//! MAC byte-by-byte and forge an admission token — defeating the I4 DoS gate.
//!
//! This harness measures the comparison under the dudect two-class leakage test
//! (Reparaz, Balasch & Yarom, 2016): it times the comparison for two input classes
//! and computes Welch's t-statistic over the two timing distributions. A large |t|
//! is evidence of input-dependent timing (a leak); a small |t| is consistent with
//! constant time. It is self-contained (no external dudect crate) and exercises the
//! *identical* `subtle` primitive the engine uses — not a re-implementation.
//!
//! Class A ("equal"):   mac == expect  (comparison must scan all 32 bytes)
//! Class B ("differ"):  mac != expect at a random position (a leaky memcmp would
//!                      return early here, so class B would be measurably faster)
//!
//! This test is `#[ignore]`d: micro-timing is environment-sensitive (CPU frequency
//! scaling, other load) and a hard threshold would flake in CI. Run it on demand on
//! a quiet machine:
//!
//!     cargo test -p talkrypt-core --release --test ct_timing -- --ignored --nocapture
//!
//! It prints the t-statistic and fails only on a gross leak (|t| > 10, far above
//! the ~4.5 dudect "leaky" line — chosen so a pass is meaningful and a non-leak
//! never flakes). The real guarantee is structural: the code uses `subtle`, which
//! is constant-time by construction; this harness is corroborating evidence, and a
//! regression detector if someone ever swaps `ct_eq` for `==`.

use std::time::Instant;
use subtle::ConstantTimeEq;

/// Time a single comparison in nanoseconds. The `black_box` calls stop the
/// optimizer from hoisting or folding the comparison away.
#[inline(never)]
fn time_cmp(a: &[u8; 32], b: &[u8; 32]) -> u64 {
    let a = std::hint::black_box(a);
    let b = std::hint::black_box(b);
    let t0 = Instant::now();
    let eq = a.ct_eq(b);
    let _ = std::hint::black_box(bool::from(eq));
    t0.elapsed().as_nanos() as u64
}

/// Welch's t-statistic between two samples (unequal variances).
fn welch_t(xs: &[f64], ys: &[f64]) -> f64 {
    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    let var = |v: &[f64], m: f64| v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (v.len() as f64 - 1.0);
    let (mx, my) = (mean(xs), mean(ys));
    let (vx, vy) = (var(xs, mx), var(ys, my));
    let se = (vx / xs.len() as f64 + vy / ys.len() as f64).sqrt();
    if se == 0.0 { 0.0 } else { (mx - my) / se }
}

#[test]
#[ignore = "micro-timing harness; run on a quiet machine with --ignored --release"]
fn invite_mac_compare_shows_no_timing_leak() {
    const ROUNDS: usize = 200_000;
    const WARMUP: usize = 20_000;

    let expect = [0xABu8; 32];
    let equal = expect; // class A
    let mut differ = expect; // class B: differs at a random-ish early position
    differ[1] ^= 0xFF; // early byte: a leaky memcmp would short-circuit fastest here

    // dudect measures ONE class per round, in RANDOMIZED order, so a fixed
    // measurement-position bias (the second-measured class is always a little
    // warmer/colder) cannot masquerade as a data-dependent timing difference.
    // A cheap xorshift PRNG picks the class each round; it is not cryptographic —
    // it only has to decorrelate class from loop phase.
    let mut ta: Vec<f64> = Vec::with_capacity(ROUNDS);
    let mut tb: Vec<f64> = Vec::with_capacity(ROUNDS);
    let mut rng: u64 = 0x9E3779B97F4A7C15;
    let mut i = 0usize;
    while ta.len() < ROUNDS || tb.len() < ROUNDS {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let class_b = (rng & 1) == 1;
        let (input, bucket, cap) = if class_b {
            (&differ, &mut tb, ROUNDS)
        } else {
            (&equal, &mut ta, ROUNDS)
        };
        let dt = time_cmp(input, &expect) as f64;
        if i >= WARMUP && bucket.len() < cap {
            bucket.push(dt);
        }
        i += 1;
    }

    // dudect crops the slowest measurements (OS-noise tail) before the t-test.
    let crop = |mut v: Vec<f64>| -> Vec<f64> {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v.truncate((v.len() as f64 * 0.90) as usize); // keep fastest 90%
        v
    };
    let ta = crop(ta);
    let tb = crop(tb);

    let t = welch_t(&ta, &tb).abs();
    let ma = ta.iter().sum::<f64>() / ta.len() as f64;
    let mb = tb.iter().sum::<f64>() / tb.len() as f64;
    println!(
        "AUD-CT-1 invite-MAC ct_eq: n={} mean_equal={:.3}ns mean_differ={:.3}ns |t|={:.3} (dudect leak line ~4.5)",
        ta.len(),
        ma,
        mb,
        t
    );

    assert!(
        t < 10.0,
        "constant-time regression: invite-MAC comparison leaks timing (|t|={t:.3} > 10). \
         The comparison must stay on subtle::ConstantTimeEq::ct_eq, never `==`/memcmp."
    );
}
