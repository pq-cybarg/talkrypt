# talkrypt — Independent review & pentest engagement package (Workstream J / G-10)

This is the package plan 0006 §12 requires: everything an **independent
cryptographer and penetration tester** needs to begin a controlled engagement on
day one. Assembling and handing off this package is the self-closable half of Ship
Gate **G-10**; the reviewers' *result* is the other half and is **required before
any "audited" or "validated" claim is ever made** — which this project does not make.

> **Honest scope (binding).** talkrypt is **NOT certified, NOT accredited, NOT
> audited, NOT FIPS-validated, NOT CSfC-accredited, NOT NSA-approved.** "CNSA 2.0"
> refers to the *algorithm choice* only. The `fips` feature routes the inner AEAD
> through the vendor-validated aws-lc-rs backend (backend validation only — the app
> is not validated). This package is an invitation to earn an external review, not a
> claim of one. Nothing here may be cited as an independent audit until a named
> external party signs off.

---

## 1. What talkrypt is (one paragraph for the reviewer)

A minimalist, IRC-like, post-quantum end-to-end encrypted group chat. Content is
sealed with a PQ Double Ratchet (ML-KEM-1024 / ML-DSA-87 / AES-256-GCM, KMAC256 KDF,
SHA3-384 fingerprints — CNSA 2.0 algorithm set) and a custom TreeKEM group layer with
host-only / epoch-fenced ML-DSA commit authority and per-message leaf signatures. It
runs over Tor (Arti onion services), optional Nym mixnet, LAN, and LoRa/MQTT mesh
bearers; every transport sees ciphertext only. The default asymmetric step is PQ-pure
ML-KEM-1024; a hybrid X25519+ML-KEM posture is optional. Identity/auth is pure PQ
(ML-DSA-87 — no load-bearing EC).

## 2. Engagement scope

**In scope (please focus here):**
1. **Cryptographic design review** — the ratchet, the TreeKEM group key schedule,
   domain separation (`docs/compliance/domain-separation.md`), the hybrid combiner,
   the sealing/at-rest KDF, and the QROM reduction assumptions behind the EasyCrypt
   proofs.
2. **Protocol / control-plane review** — the topology-resilience invariants I1–I5
   (single committer per epoch, no premature key, provisional∉trust, DoS-bounded
   admission, relay-can't-forge) and the F-17 commit/roster authority.
3. **Implementation pentest** — the attacker-reachable surface, prioritized in §6.
4. **FV abstraction-gap audit** — check the hand-written F*/EasyCrypt models against
   the Rust they claim to model, using `docs/compliance/fv-gap.md` as the starting
   map. The top residual risk we self-report is proof↔code drift.
5. **Supply chain** — dependency posture, `--locked` backstop, release co-signing.

**Out of scope / known deferrals (not findings):**
- **iOS** — no committed app target (`ios/README.md`); the `*.swift` files are
  leave-behinds, not built.
- **talkrypt 2.0** (polymorphic crypto / covert channels) — a separate gated research
  branch (`twozero-branch-and-gate`), never on 1.0/main.
- **Constrained-device fork** — deferred (`constrained-device-forks`).
- **PQ-in-secure-element** — silicon-blocked: no shipping SE/TPM/Secure Enclave can
  custody ML-DSA-87; only at-rest sealing is available (documented, not a gap).
- **RFC 9420 divergence** — the group layer is a *custom* TreeKEM, deliberately not
  wire-compatible MLS; review it on its own terms.
- **Metadata privacy is per-bearer** — Tor/Nym give anonymity; LAN/mesh broadcast do
  not. Mesh carries move content only; membership/commits ride the primary transport.

## 3. Threat model (full text in plan 0006 §2)

**Assets.** A1 content confidentiality · A2 authenticity & attribution · A3 long-term
identity keys (at rest + RAM) · A4 group-control-plane integrity · A5 metadata /
unlinkability · A6 availability · A7 release/supply-chain integrity.

**Trust boundaries.** TB1 transport (Tor/Nym/LAN/mesh/**MQTT broker**) — untrusted,
ciphertext-only · TB2 relaying/bridging member — untrusted for integrity/attribution ·
TB3 a gossip relay — cannot author commits · TB4 committer/host — authoritative but
must not be impersonable or duplicable across failover · TB5 host OS / secure element
— classical-only, cannot custody PQ keys · TB6 build/release pipeline · TB7
brand-new/provisional joiner — holds no trust until confirmed.

**Adversaries.** ADV-NET (passive+active network) · ADV-MEM (malicious member) ·
ADV-RELAY (malicious relay/bridge/hub) · ADV-JOIN (unconfirmed/flooding joiner) ·
ADV-DEV (compromised device) · ADV-SUPPLY (supply-chain) · ADV-SIGINT (global passive)
· ADV-QUANTUM (harvest-now-decrypt-later / future CRQC).

## 4. Reproducible build & exact toolchain pins

```sh
# Rust workspace (MSRV 1.95, pinned in workspace rust-version)
cargo build --workspace                 # default: no tor/nym
cargo test  --workspace --locked        # --locked is the supply-chain backstop
cargo build --features tor,nym          # full transport build
bash scripts/audit-deps.sh              # cargo audit + deny, triaged by build path
bash scripts/gen-sbom.sh                # CycloneDX 1.5 SBOM (AUD-SBOM-1)
bash scripts/verify.sh <artifact>       # SHA-384 + SHA3-384 + every PQ co-signature
```

Pins: **Rust 1.95**; **F\* v2026.07.05** (the formal CI job rejects `op_Multiply`,
accepts infix `*`); **z3**, **Kani**, **EasyCrypt** (opam `discus-verified` switch).
Formal suite: `make -C formal fstar` → 11/11 F\* modules discharged; EasyCrypt proofs
under `formal/*.ec`. CI workflows (all green on `main`): android, audit, compliance,
desktop, formal, fuzz, miri, pages, test.

## 5. Artifact inventory

- **Crates:** wire, crypto, transport, core, topology, server, cli, tui, desktop,
  helper, ffi, keyvault, relsign, replcmd.
- **Formal (F\*):** GroupAuth, IdentityChain, RatchetFS, Handshake, TreeKemKS,
  EngineAuth (18 theorems), GossipLiveness, PresumptiveKey, ProvisionalTrust,
  RateBound, DecodeTotality. **EasyCrypt (QROM):** GroupAuthQROM, ConfidentialityQROM,
  LeafSigDeriveUnlink. Pre-overhaul archive: `formal/archive/2026-11-24-*/`.
- **Fuzz:** 16 targets in `fuzz/fuzz_targets/` incl. `engine_frame` (the
  topology-overhaul Frame decoder, tags 0–23) and `treekem_parser`.
- **Governing docs:** this spec set (plan 0006), `SECURITY-AUDIT.md`,
  `pentest-2026-10.md`, `CONFORMANCE`, `RELEASE-READINESS`, `POSTURE`, plans 0001–0005,
  `docs/compliance/domain-separation.md`, `docs/compliance/fv-gap.md`,
  `docs/audit/results.md`, `docs/audit/external-review-2026-11.md`.

## 6. Prioritized pentest focus (highest first)

1. **Control-plane & attribution (ADV-MEM, ADV-RELAY — S0/S1).** Commit/roster forgery,
   committer hijack / split-brain across graceful + ungraceful failover, relay-JOIN
   mis-attribution, the BFT promotion quorum. Our negative controls:
   `committer_handoff_*`, `bft_quorum_*`, `quorum_without_host_designation_*`,
   `relay_join_attributes_to_the_joiner_not_the_relay`,
   `malicious_relay_cannot_inject_forged_name_into_relayed_group`. Try to break them.
2. **Join DoS/DDoS & trust abuse (ADV-JOIN — S2/S3).** Invite-MAC admission + token
   bucket (I4); sybil/vouch (I3); premature-key (I2). See `RateBound.fst`,
   `ProvisionalTrust.fst`, `PresumptiveKey.fst`.
3. **Decoder / parser hardening (ADV-NET, pre-auth — S1/S2).** Every byte parsed before
   a signature/AEAD check. 16 fuzz targets; please fuzz longer and add structured
   corpora. Note the group skip-cache fix in `docs/audit/external-review-2026-11.md`
   (C-1) — re-examine `treekem.rs decrypt_body` for any residual unbounded state.
4. **Transport, metadata & downgrade (ADV-NET, ADV-SIGINT — S1/S2).** Onion-only dial
   guard, Nym timeouts, descriptor auth, posture/suite-floor downgrade resistance,
   MQTT-broker-as-adversary.
5. **Device & at-rest (ADV-DEV — S0/S1).** Sealed-seed (`TKS1` envelope) KDF hardness,
   `Zeroizing`/LockedBox RAM hygiene (Miri-checked), cold-boot. Note the seal KDF
   hostile-parameter fix (S-2) in the external-review doc.

## 7. Known findings disclosed up front (full transparency)

- **Internal register:** `docs/audit/results.md` (AUD-001 = a stale-branch base, fixed).
- **Prior external read (Grok, 2026-11):** `docs/audit/external-review-2026-11.md` —
  two Medium findings (C-1 group skip-cache unbounded state; S-2 seal KDF panic on a
  hostile blob) and six Low/Info, **all fixed with tests** on branch
  `fix/external-review-c1-s2`. That review was author-adjacent tooling, **not** the
  independent engagement this package invites; it raised the bar, it did not clear G-10.
- **Self-reported residuals:** proof↔code drift (hand-written FV models), S-4 Android
  cleartext (mitigated by a `networkSecurityConfig` base-deny; wants an on-device
  APK-share smoke test), and the honest known-boundary list in §2.

## 8. Rules of engagement

- **Severity model:** S0 Catastrophic / S1 Critical (hard ship-blocks) · S2 High · S3
  Medium · S4 Low (plan 0006 §1). Report each finding with an ID, severity, affected
  invariant/CWE, a repro, and a suggested fix. S0/S1 require a second-reviewer
  confirmation and are the maintainer's to disposition.
- **Test infrastructure:** a dedicated test group/invite and the maintainer's own test
  hardware (Solana Seeker, Galaxy A23) are provided — **never** third-party relays,
  public brokers, or other people's infrastructure.
- **Opsec:** the repo holds **zero** keys; never commit key material; never print
  secrets to a shared shell. Commit identity and co-signing are the maintainer's.
- **Remediation loop:** external findings fold back into plan 0006 §6 and the findings
  register; fixes get negative-controlled tests; re-verify all security properties at
  every change (the project's standing rule).
- **Exit:** reviewer sign-off on scope + a tracked remediation loop. Only then may the
  maintainer consider any external-result-dependent language — and even then, only what
  the reviewers actually attest.

## 9. Ship-gate position

Internal gates **G-1..G-9 are met** (see `docs/audit/results.md`). **G-10's package is
assembled (this document)**; the remaining G-10 step is the *human* handoff to a named
external cryptographer + pentester and their independent result. Per plan 0006 §13,
controlled external **testing begins** when G-1..G-9 are green and this package is
handed off — which is the state this document establishes. Any "audited / validated"
status waits on the external result and is never asserted before it.
