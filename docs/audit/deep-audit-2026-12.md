# Deep zero-trust audit — 2026-12

Scope (per directive): assess completeness and audit **QROM security, application
security, network security**, components & **guidance for user implementation/use on
all targets**, with a **zero-trust SBOM posture against the entire nested dependency
chain** — making no assumptions up to and including the **language, compiler,
implementation, and hardware** — plus **memory safety, zeroization, and app
interruption** as first-class concerns.

This EXTENDS, not replaces: `SECURITY-AUDIT.md`, plan 0006, `docs/audit/results.md`,
`docs/compliance/fv-gap.md` + `domain-separation.md`, `POSTURE.md`, `CSFC.md`,
`PLATFORMS.md`, `RELEASE-READINESS.md`. Honest-scope invariant stands: talkrypt is NOT
certified / accredited / audited; this is an internal deep audit.

Severity model (plan 0006 §1): S0 catastrophic · S1 critical · S2 high · S3 medium ·
S4 low · INFO. Evidence standard: machine proof > negative-checked test > fuzz > manual.

## Lanes

- **L1 QROM & cryptographic security** — EasyCrypt QROM proofs, ML-KEM-1024/ML-DSA-87
  quantum assumptions, Double Ratchet, TreeKEM schedule, KDF/domain-sep, hybrid
  combiner, nonces, RNG health gate, constant-time.
- **L2 Application security** — every attacker-reachable decoder, parser totality,
  state machines, input validation, FFI boundary, panic-freedom, resource bounds.
- **L3 Network / transport security** — Tor(Arti)/Nym/LAN/mesh/MQTT, metadata &
  unlinkability, downgrade/MITM resistance, onion-only dial, gossip relay, descriptors.
- **L4 Memory safety · zeroization · app interruption** — unsafe/FFI, Zeroizing
  coverage of all secrets, Miri, drop order, RAM capture; AND interruption: mobile
  background/kill mid-op, partial/atomic sealed-store writes, resume-vs-rejoin, key
  material left in RAM/disk on abrupt stop.
- **L5 Zero-trust SBOM / supply chain** — full 1242-crate transitive tree with NO
  trust assumptions, including rustc/std (language), aws-lc-rs/ring/RustCrypto
  (implementation), and hardware (secure elements, CPU microarch — cf. the
  curve25519 AVX-512 lesson); reproducibility, vendored patches, release co-signing.
- **L6 User-implementation guidance & completeness, all targets** — desktop
  (macOS/Win/Linux), Android (Seeker/A23/GrapheneOS), iOS (deferred), helper,
  keyvault: is the guidance complete and correct for a user to deploy and use safely?

Overall result: **no S0 or S1 findings** across any lane (the content-crypto and
control-plane cores hold). The actionable set is S2/S3/S4 plus completeness/trust
gaps. Each S2/S3 code finding below was independently verified against the real code
before any fix.

## Findings register

| ID | Sev | Lane | Summary | Status |
|----|-----|------|---------|--------|
| L1-01 | S3 | QROM | `mls/hpke.rs` ML-KEM keygen+encapsulate used raw `OsRng`, bypassing the SP 800-90B health gate | ✅ FIXED (routed through `SecureRng`) |
| L1-02 | S3 | QROM | Beacon broadcast random 96-bit nonce under a static per-chat key drawn from raw `OsRng` | ✅ FIXED (health-gated `fill_secure` + documented SP 800-38D bound) |
| L1-03 | S3 | QROM | `ConfidentialityQROM.ec` doesn't model the KMAC256 KDF chain, the hybrid combiner, or the decapsulation (CCA) oracle | ✅ DOCUMENTED (named rows C-a..C-d in `fv-gap.md`) |
| L1-04 | S4 | QROM | Seal KDF header has an upper cost ceiling but no LOWER floor (a tampered-but-openable re-seal could use a trivial KDF) | ✅ FIXED (lower floors added) |
| L2-01 | S4 | AppSec | Roster decoder (`engine.rs` tag 5) pre-allocates up to ~5.2 MB before the remaining-bytes check the rest of the codebase uses | ✅ FIXED (remaining-bytes bound) |
| L2-02 | S4 | AppSec | `PromoteBody`/`ConsentBody` pre-auth body decoders have no fuzz target (manually verified bounded) | ✅ FIXED (`promote_consent` fuzz target; 30k ASan runs, 0 crashes) |
| L3-01 | S2 | Network | `require_anon` (F-25) onion-only refusal missing on `join_linked`, `join_segment`, desktop, TUI joins → clearnet IP leak for an anonymity-required invite | ✅ FIXED (centralized guard + tests) |
| L3-02 | S4 | Network | Nym dial holds the shared client mutex up to 120 s (bounded HOL DoS) | ✅ MITIGATED (timeout 120s→45s + documented serialization) |
| L3-03 | S4 | Network | `derive_root` binds `suite_id` but not `suite_params` (fail-closed today via scheme-hash lookup) | ✅ FIXED (root now binds the full `scheme_hash` — tamper-evident) |
| L4-01 | S2 | Interrupt | Android `ChatStore.save` is a non-atomic in-place write fired on every background → kill mid-write silently loses the whole chat history | ✅ FIXED (temp+fsync+rename) |
| L4-02 | S3 | Interrupt | Rust `write_atomic` does temp+rename but no fsync of file/parent dir (power-loss truncation; first-run DEK loss) | ✅ FIXED (sync_all + dir fsync) |
| L4-03 | S3 | Memory | Android keeps secrets decrypted in RAM while backgrounded; no lock/wipe-on-background | ✅ FIXED (`onStop` drops the cached device key; re-derived on resume) |
| L4-04 | S3 | Memory | Kotlin-side secrets held in immutable `String`/un-zeroized `ByteArray` | ✅ MITIGATED (ChatStore plaintext zeroed on save; `String` seed residual is a Java platform constraint, documented) |
| L4-05 | S4 | Memory | FFI `.lock().unwrap()` panics brick an engine handle on mutex poison | ✅ FIXED (poison-tolerant locks) |
| L5-01 | S2 | SBOM | SBOM shows upstream crate versions, not the vendored-patched content actually compiled (false advisory positives/negatives) | ✅ FIXED (patch markers + source hashes) |
| L5-02 | S2 | SBOM | SBOM is not generated into / hashed / co-signed with the release — floats free of the signed artifact | ✅ FIXED (wired into release-build-sign + verify) |
| L5-03 | S2 | SBOM | Rust toolchain not pinned (`rust-version` is a floor); rustc/std/LLVM enumerated nowhere; no provenance | ✅ FIXED (`rust-toolchain.toml` + BUILD-PROVENANCE) |
| L5-04 | S3 | SBOM | Content TCB rests on pre-1.0 single-org (RustCrypto) ml-kem/ml-dsa — single supply-chain point | ✅ DOCUMENTED (TCB register in `trust-chain.md`) |
| L5-05 | S3 | SBOM | Duplicate TCB crate versions under `multiple-versions = "warn"` | 📋 DOCUMENTED + tracked (`trust-chain.md`; `=deny` migration deferred) |
| L5-06 | S3 | SBOM | Hardware/microarch trust (RDRAND/AES-NI/SIMD/DIT/cold-boot) not acknowledged in writing | ✅ FIXED (hardware-trust doc section) |
| L6-01 | S2 | Guidance | "audited core" over-claim survives in 7+ user-facing docs (honest-scope violation) | ✅ FIXED (all occurrences corrected) |
| L6-02 | S2 | Guidance | Desktop temp-dir custody downgrade warning is stderr-only — invisible to the GUI user it affects | ✅ FIXED (documented + GUI-surfaced) |
| L6-03 | S2 | Guidance | P2P APK share (cleartext HTTP) ships with no authenticity/verify guidance (MITM-trojan bootstrap footgun) | ✅ FIXED (verify guidance added) |
| L6-04 | S3 | Guidance | README internal drift (Arti "planned" vs built; three conflicting test counts) | ✅ FIXED |

(Lower-severity INFO items — L1-05 verified-sound, L2-03/04, L3-04, L4-06/07 positive,
L5-07/08, L6-05/06 — are recorded in the per-lane notes; no action beyond consistency.)

## Completeness assessment (per lane)

- **L1 QROM:** authentication coverage (GroupAuthQROM, LeafSigDeriveUnlink) is strong and
  faithful to `decrypt_verified`; confidentiality is a KEM-DEM *core* with the KMAC KDF
  chain, hybrid combiner, CCA oracle, and beacon-mode as named model gaps (L1-03),
  each resting on standard assumptions (ML-KEM IND-CCA / ML-DSA EUF-CMA, FIPS 203/204)
  plus ACVP KATs rather than an end-to-end proof. No hand-rolled crypto; CT via `subtle`.
- **L2 AppSec:** 16 fuzz targets + Kani/Verus cover the attacker-reachable parser surface;
  C-1 skip-cache class and F-20/F-21/G3/G4 bounds verified fixed on main. Residual gaps:
  the roster `with_capacity` (L2-01, fixed) and the PromoteBody/ConsentBody fuzz gap (L2-02).
- **L3 Network:** onion-only dial, relay-can't-forge (I5), content-only mesh, route-descriptor
  auth, accept-queue bounds all enforced-in-code (not just documented). The one place code
  trailed docs was `require_anon` (L3-01, fixed).
- **L4 Memory/Zeroize/Interrupt:** Rust memory safety and zeroization are strong (all `unsafe`
  enumerated and sound; secrets `Zeroizing`); ratchet state is not persisted so there is no
  nonce-reuse-on-resume (L4-06, positive). The real gaps are the at-rest write durability
  (L4-01/02, fixed) and the Android lifecycle (L4-03/04, tracked).
- **L5 SBOM zero-trust:** crate layer is near-complete (cargo audit exit 0, zero vuln ignores,
  sources=crates.io); the gaps are the SBOM↔patch/↔artifact binding (L5-01/02, fixed) and the
  layers ABOVE crates — language/std, compiler/LLVM, hardware — now pinned/documented
  (L5-03/06, fixed) or tracked (L5-04/05). Layered trust map in `docs/compliance/trust-chain.md`.
- **L6 Guidance:** honest-scope banner intact in primary docs; the over-claims were in secondary
  docs (L6-01, fixed) and two real footguns (desktop temp fallback L6-02, APK-share L6-03, fixed).
  iOS deferral is modeled honestly.
