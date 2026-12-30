//! TALKRYPT PATCH (see TALKRYPT-PATCH.md): this build script is REPLACED relative to the
//! upstream curve25519-elligator2 0.1.0-alpha.2. The upstream `build.rs` DEFAULTS to the
//! `simd` backend on x86_64/64-bit, which pulls in the AVX2 / AVX-512-IFMA vector scalar-mul
//! code — the surface of RUSTSEC-2026-0620 (curve25519-dalek AVX-512 scalar-mul bug). talkrypt
//! uses this crate ONLY for the classical, non-load-bearing CPace-X25519 generator map, so we
//! force the constant-time **serial** backend unconditionally and never compile the vector
//! backend (its source tree is also removed from the vendored copy). This drops a build
//! dependency (`rustc_version`) and the simd-only target deps too.
//!
//! The only cfgs emitted are the pointer-width-derived `curve25519_dalek_bits` and a fixed
//! `curve25519_dalek_backend="serial"`.

fn main() {
    let bits = match std::env::var("CARGO_CFG_TARGET_POINTER_WIDTH").as_deref() {
        Ok("64") => "64",
        Ok("32") => "32",
        // Unknown width: the serial backend's 32-bit path is the safe lowest-common-denominator.
        _ => "32",
    };
    println!("cargo:rustc-cfg=curve25519_dalek_bits=\"{bits}\"");
    // FORCED: serial backend only — never simd (RUSTSEC-2026-0620 AVX path excluded).
    println!("cargo:rustc-cfg=curve25519_dalek_backend=\"serial\"");
}
