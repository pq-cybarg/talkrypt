# Plan 0006 — Pre-Ship Audit, Functionality, and Red-Team Formal Specification

Status: **AUTHORITATIVE / LIVING** (opened 2026-11-28). This is the master program that
governs the audit, conformance, and adversarial testing talkrypt must pass **before it is
declared ready to ship 1.0 and begin external testing**. It does not replace the existing
artifacts — it unifies and extends them, assigns every property an owner, a procedure, an
acceptance criterion, and an evidence record, and defines the single consolidated ship gate.

> **Honest-scope invariant (binding, never weakened).** talkrypt is **NOT FIPS-validated,
> NOT CSfC-accredited, NOT NSA-approved, NOT independently audited or cryptographically
> reviewed, and NOT authorized for any classification level.** "CNSA 2.0-aligned" means
> *algorithm choice only*. Nothing in this audit — passing or failing — changes that. The
> purpose of this program is to make the system *worthy of* an independent review and safe to
> begin controlled testing, and to hand an external reviewer a complete, honest package.

## 0. How to read this document

- **Workstreams A–I** each own a slice of the system. Every workstream has: *scope*,
  *entry artifacts*, *procedure*, *acceptance criteria (AC-x.y)*, and *evidence sink*.
- **§1** defines the common severity model, evidence standard, roles, and rules of engagement.
- **§2** is the consolidated threat model that every workstream traces back to.
- **§13** is the single **Ship Gate** — a checklist of exit criteria that, when all green,
  means "ready to ship 1.0 and begin external testing."
- **Appendix T** is the traceability matrix: *threat → control → test → formal proof*.
- Prior artifacts this plan governs and extends: `docs/SECURITY-AUDIT.md` (self-audit,
  R-1..R-8, findings register, residual group-layer risks), `docs/pentest-2026-10.md`
  (F-17..F-27, rounds 1–3 — **pre-topology-overhaul**, so §6 adds a round 4),
  `docs/CONFORMANCE.md` (RFC 9420 honest divergence), `docs/RELEASE-READINESS.md` (platform
  matrix + ship punch-list), `docs/POSTURE.md`, `docs/COMPLIANCE.md`, `docs/CSFC.md`,
  `docs/plans/0005-topology-resilience.md` (invariants I1–I5), `formal/` (F*/EasyCrypt/Kani),
  `fuzz/`, `.github/workflows/`.

---

## 1. Program fundamentals

### 1.1 Severity model (single scale, used everywhere)

| Sev | Definition | Ship impact |
|-----|------------|-------------|
| **S0 Catastrophic** | Breaks confidentiality, integrity, or authenticity of message content for a non-participant, OR lets any member forge/attribute content as another, OR silently exfiltrates key material. | **Hard block.** No ship. |
| **S1 Critical** | Group-control-plane compromise (committer hijack, roster/commit forgery, split-brain), unrevocable unauthorized key access, remote pre-auth crash/RCE, metadata deanonymization of a Tor/Nym user. | **Hard block.** |
| **S2 High** | Remote DoS with low cost, admission/rate-limit bypass, downgrade, a decoder panic reachable pre-auth, a privacy leak that correlates identities within a chat. | Block unless an explicit, signed-off, time-boxed mitigation + honest-scope note. |
| **S3 Medium** | Local/authenticated DoS, resource amplification bounded by a quorum/invite, a hardening gap with a compensating control. | Fix before external testing or accept-with-justification in the findings register. |
| **S4 Low / process** | Defense-in-depth, test/fuzz-coverage gaps, documentation/honest-scope drift. | Track; may ship with a logged rationale. |

Every finding gets an ID (`AUD-NNN`), a severity, a CWE/affected-invariant tag, a repro, and
a disposition (fixed / mitigated / accepted-with-justification / wontfix-out-of-scope).

### 1.2 Evidence standard (what "passed" means)

A property is **not** "audited" because someone read the code. Each acceptance criterion must
cite at least one, ideally layered:
1. **Machine-checked proof** (`formal/*.fst`/`*.ec`, Kani) — strongest, but bounded by the
   model↔code abstraction gap (§4 tracks that gap explicitly).
2. **Executed test** — a named, reproducible test (unit/integration/property/KAT), with a
   **negative control** (verified to FAIL without the control it exercises — this program
   requires negative controls for every security-critical test, per the topology-overhaul
   discipline).
3. **Fuzzing / differential** — a corpus-backed campaign with a stated run length and clean
   result, re-run in CI on change.
4. **Manual review with a written rationale** — the weakest; only acceptable for S3/S4 or as a
   supplement, and must name the reviewer, date, and the exact lines/commit.

### 1.3 Roles & independence

- **Builder** may run every workstream to *reach* green, but **no builder may sign off their
  own red-team finding as closed** — closure requires a second reviewer (another session or,
  for S0/S1, the human maintainer). This is the internal analogue of independent review and is
  mandatory for Workstream D.
- **Human maintainer** owns all S0/S1 dispositions and the final §13 Ship Gate sign-off.
- **Future external party** (R-2): the independent cryptographic review and third-party
  pentest remain *required* and *out of scope to self-certify*; §12 defines the hand-off package.

### 1.4 Rules of engagement (red-team)

- All adversarial work runs against **local/ephemeral instances and the maintainer's own test
  hardware** (Solana Seeker SM02G4061972692, Galaxy A23) — never third-party relays, public
  Nym/Tor infrastructure as a *target*, or any non-consenting node.
- No destructive techniques, DoS, or mass targeting against anything but the local lab.
- Attacker-supplied inputs (fuzz corpora, captured frames, crafted blobs) are treated as
  untrusted data: each in its own directory, run interpreters with `-I`, never execute from a
  download dir — consistent with the repo's untrusted-data handling rules.
- Opsec: no test key, seed, or passphrase is ever printed to an agent-visible shell; sealed
  (`--encrypt`) or keyvault-mediated only; the repo holds zero keys. Materials stay
  unattributable; commits as `pq-cybarg <resistant@tuta.com>`.

---

## 2. Consolidated threat model

Extends `SECURITY-AUDIT.md §2` with the topology-resilience surface. Assets, boundaries, and
adversary classes below are the spine every workstream traces to (Appendix T).

### 2.1 Assets (in priority order)
A1 message **content confidentiality** (ML-KEM-1024 + AES-256-GCM, Double Ratchet FS/PCS).
A2 message **authenticity & attribution** (per-sender ML-DSA-87; roster/commit F-17 authority).
A3 **long-term identity keys** at rest and in RAM (sealing, LockedBox, no-SE-PQ reality).
A4 **group-control-plane integrity** (single committer per epoch; membership correctness).
A5 **metadata / unlinkability** (Tor onion, Nym mixnet, mesh broadcast, descriptor opsec).
A6 **availability** (delivery under hub loss, DoS resistance, resource bounds).
A7 **release/supply-chain integrity** (co-signed releases, pinned deps, reproducibility).

### 2.2 Trust boundaries
TB1 the transport (Tor exit/Arti, Nym mixnet, LAN peer, LoRa mesh, **MQTT broker**) — sees
ciphertext only; is **untrusted**. TB2 a relaying/bridging group member — forwards opaque
authenticated bytes; **untrusted for integrity/attribution** (A-1 any-member bridging). TB3 a
*malicious group member* — has the group key but must not forge another's content or hijack
the committer. TB4 the committer/host — authoritative for membership, but failover must not let
it be impersonated or duplicated. TB5 the host OS / secure element — classical-only, cannot
custody PQ keys. TB6 the build/release pipeline. TB7 a brand-new / provisional joiner — holds
no key and no trust until confirmed.

### 2.3 Adversary classes
ADV-NET passive + active network attacker (MITM, drop, reorder, replay, downgrade, traffic
analysis). ADV-MEM a malicious **member** (forge, restamp, poison roster, sybil-vouch, flood
joins, premature-key). ADV-RELAY a malicious **relay/bridge/hub** (amplify, mis-attribute,
withhold, split-brain-induce). ADV-JOIN an **unconfirmed/flooding joiner** (DoS/DDoS, trust
manufacture). ADV-DEV a **compromised device** (RAM capture, at-rest theft, cold-boot).
ADV-SUPPLY a **supply-chain** attacker (dep tampering, build injection, un-pin). ADV-SIGINT a
**global passive** adversary (metadata correlation across Nym/Tor/mesh). ADV-QUANTUM a
**harvest-now-decrypt-later / CRQC** adversary (the reason for PQ-pure default).

---

## 3. Workstream A — Cryptographic & protocol audit

**Scope.** Primitive selection, parameterization, protocol composition, key lifecycle, RNG,
constant-time, nonce/domain-separation, downgrade resistance. **Entry:** `crates/crypto`,
`SECURITY-AUDIT.md §3/§3a/§3b`, `docs/POSTURE.md`, `CONFORMANCE.md`.

**Procedure & AC.**
- **AC-3.1 Primitive floor.** Confirm CNSA-2.0-set choice (ML-KEM-1024, ML-DSA-87, AES-256-GCM,
  SHA3-384/KMAC256; optional strict CNSA SHA-384) and the suite-floor gate rejects sub-floor
  params. *Evidence:* `floor_check_*`, `mislabeled_subfloor_*`, `weak_suite_rejected_*` tests.
- **AC-3.2 Ratchet/handshake/identity soundness.** FS + PCS, mutual auth + key secrecy, chain
  soundness/impersonation/validity/revocation. *Evidence:* `formal/RatchetFS.fst`,
  `Handshake.fst`, `IdentityChain.fst` (machine-checked) **plus** the named tests in
  SECURITY-AUDIT §6. Open obligation **R-2**: independent human cryptographic review — *not
  self-closable*.
- **AC-3.3 Group key schedule.** TreeKEM PCS/FS, add/remove/update, epoch binding, no key
  reuse. *Evidence:* `formal/TreeKemKS.fst`, `GroupAuth.fst`, `GroupAuthQROM.ec`, treekem tests.
- **AC-3.4 Confidentiality reduction (QROM).** Per-message confidentiality reduces to ML-KEM
  IND-CCA + DEM. *Evidence:* `ConfidentialityQROM.ec`.
- **AC-3.5 Constant-time & side-channel.** No secret-dependent branch/index/compare in our
  code; `subtle` for all MAC/key equality (incl. the increment-3b invite-MAC check). *Evidence:*
  SECURITY-AUDIT §3a; **new obligation AUD-CT-1:** add a `dudect`/statistical timing harness
  (R-4 "next") — target S4, before external testing.
- **AC-3.6 RNG health.** SP 800-90B health-gated keygen (F-4), POST + per-keygen PCT, abort on
  fail. *Evidence:* `crypto-self-tests-r5` POST/PCT + ACVP KATs (ML-KEM-1024 FIPS-203, ML-DSA-87
  FIPS-204, AES-GCM, SHA3). KDF remains an implementation KAT (noted, honest).
- **AC-3.7 Nonce/IV & domain separation.** Fresh nonce per seal; every signed transcript is
  domain-separated + length-prefixed + injective (commit/roster/join/handoff/standby/vote,
  presence, beacon). *Evidence:* `nonce_is_fresh_per_seal`; the injectivity/domain-sep
  assumptions discharged in `EngineAuth.fst` (CommitInj/RosterInj/JoinInj/HandoffInj/StandbyInj
  + CommitRosterDomainSep). **New obligation AUD-DS-1:** confirm every *new* 3b/4x transcript
  constant (`JOIN_SIG_CONTEXT`, `JOIN_MAC_LABEL`, `HANDOFF_CONTEXT`, `STANDBY_CONTEXT`,
  `VOTE_CONTEXT`) is globally unique vs all pre-existing contexts (grep + table in evidence).
- **AC-3.8 Downgrade resistance.** Posture (PQ-pure vs hybrid) and transport choice are bound
  into the invite/root and cannot be silently downgraded. *Evidence:* F-25 (transport
  authenticated), `wrong_root_cannot_decrypt`, padded-pure wire-indistinguishability tests.
- **AC-3.9 Hybrid half is non-load-bearing.** Identity/auth are pure PQ; X25519 only as a
  defense-in-depth KEM half. *Evidence:* `ec-never-load-bearing` memory + posture tests.

---

## 4. Workstream B — Formal-verification audit (coverage + abstraction-gap register)

**Scope.** What is machine-checked, under which assumptions, and **what is NOT** — so no
reviewer over-reads the proofs. **Entry:** `formal/*`, `formal/Makefile`, `formal.yml`,
`docs/FORMAL-SEAL.md`, `fv-heap-decoder-spike.md`.

**Procedure & AC.**
- **AC-4.1 Suite re-runs green on the pinned toolchain.** `make -C formal fstar` (F* **v2026.07.05**
  — the CI pin; local must match, see memory) + EasyCrypt + Kani all discharge. *Evidence:*
  `formal.yml` green; 11 F* modules + 3 EasyCrypt + Kani.
- **AC-4.2 Invariant coverage ledger.** Every security invariant maps to a discharged theorem:
  G1/G2/F-17 (EngineAuth 1–9, GroupAuth*, LeafSigDeriveUnlink), I1 (EngineAuth 14/18), I2
  (PresumptiveKey 1–5), I3 (ProvisionalTrust 1–3), I4-admission (EngineAuth 10/16/17) +
  I4-rate (RateBound 1–4), I5 (EngineAuth 8/11 + GossipLiveness 7/8), decoder totality
  (DecodeTotality + Verus/Kani heap decoders). *Evidence:* Appendix T + plan 0005 §obligations.
- **AC-4.3 Abstraction-gap register (REQUIRED, honest).** Produce `docs/compliance/fv-gap.md`
  enumerating, per module, exactly which real-code behaviors are *modeled abstractly* (e.g.
  EUF-CMA/PRF/MAC as oracles; `log`/`seen` as predicates; the token bucket as integer tokens;
  Welcome confidentiality lives in EC/TreeKEM not PresumptiveKey; the quantitative rate bound
  models floor-token math, not the wall-clock `Instant` refill). A proof is only as strong as
  its model; this register is what an external reviewer checks the gap against. *Evidence:* the
  new gap doc, cross-linked from each `formal/*.fst` header (several already say this).
- **AC-4.4 Proof↔code drift guard.** Each `formal/*.fst` cites the engine function it models;
  spot-check that the modeled decision still matches the code after the overhaul (e.g.
  `apply_commit_with` ↔ EngineAuth THM 18; `handle_join_request` ordering ↔ THM 10). **New
  obligation AUD-FV-1:** a short review note per module confirming the citation is current.

---

## 5. Workstream C — Functionality / conformance audit

**Scope.** Does every shipped capability work as specified, on every claimed platform.
**Entry:** `docs/RELEASE-READINESS.md` (matrix + punch-list), `docs/CONFORMANCE.md`,
`docs/PLATFORMS.md`, the workspace tests, the on-device runs.

**Feature × behavior acceptance (AC-5.x — each needs a passing test or a recorded manual run
with steps + result):**
- **AC-5.1 Transports:** LAN/TCP, Tor onion (Arti, d2d ~27s), Nym mixnet (~2s/msg), LoRa mesh
  (Meshtastic + Meshcore, BLE + serial), **mesh-over-internet MQTT (Meshtastic + Meshcore)** —
  each delivers a sealed message end-to-end; broker/relay sees ciphertext only.
- **AC-5.2 Topology & resilience (new surface — the core of this ship):** hub, p2p, hybrid,
  **RelayChain**, **ResilientHybrid**; any-to-any bridging (peer↔mesh, mesh↔mesh), **multi-hop**
  (incl. the 5-step multi-type chain), **hub-dropout** content continuity, **multi-hub** active-
  active, **presumptive queue-only**, **relay-JOIN**, **committer handoff / BFT-quorum failover /
  committing takeover**. *Evidence:* the engine integration tests from plan 0005 (each negative-
  checked) + topology-crate tests + the live CLI `relay`/`beacon` TCP smoke.
- **AC-5.3 Group lifecycle:** create/join/leave, commit ordering under concurrent joins, roster
  attribution, D1/D2/D3 store-and-forward (keeper/anchor), promotion/consent, vouching.
- **AC-5.4 Identity & accounts:** ephemeral pseudonym default, named personas/compartments,
  device linking, account↔leaf binding (T-3), revocation, registry cross-compare, callsign/CQ.
- **AC-5.5 Markings (feature-gated):** classification handling-markings originate/display per
  `docs/COMPLIANCE.md` — **honest-scope: advisory, build-gated, no authorization claim.**
- **AC-5.6 Platform parity:** CLI, desktop (eframe), TUI, **Android APK on the Solana Seeker**
  (Tor+Nym+Mesh build loads, MainActivity runs, FFI `.so` bindings present incl.
  `startMeshMqtt`), keyvault TUI/GUI signer. iOS is **explicitly out-of-scope for 1.0** (record
  it). *Evidence:* `RELEASE-READINESS.md` matrix reconciled to reality; on-device logs.
- **AC-5.7 Conformance honesty:** RFC 9420 status stated exactly as `CONFORMANCE.md` (PQ group
  is a talkrypt-KAT-validated divergence, **not** RFC 9420-conformant) — no overclaim.
- **AC-5.8 Release artifact verification:** `scripts/verify.sh` validates SHA-384 **and**
  SHA3-384 and **every** PQ co-signature (ML-DSA-87 + SLH-DSA via `talkrypt-relsign`); the
  signed 1.0.0 draft verifies; keys live outside the repo (keyvault). *Evidence:* a clean
  `verify.sh` run against the draft release.

---

## 6. Workstream D — Red-team / adversarial testing plan

**Scope.** Drive each adversary class (§2.3) against each asset, prove the control holds, and —
critically — **re-run the Oct-2026 pentest's methodology against the NEW topology surface
(round 4)**, which F-17..F-27 predate. Every scenario below gets an `AUD-RT-NNN`, a crafted
input or multi-party harness, and a pass only when the attack is *demonstrably* blocked (with a
negative control showing the attack would succeed if the control were removed).

### 6.1 Control-plane & attribution (ADV-MEM, ADV-RELAY — highest priority, S0/S1)
- **RT-01 Forged Commit / Roster** (G1/G2/F-17): a member/relay crafts a `Commit`/`Roster`
  not signed by the committer → rejected. *Control:* `apply_commit_with` + roster F-17 gate.
  *Negative control:* strip the sig check → accept (proving the gate bites). Maps EngineAuth 1–9.
- **RT-02 Relay restamping** (A-1 / F-18): a bridge rewrites `from` → attribution follows the
  signature, not the stamp. Maps I5 (EngineAuth 8/11).
- **RT-03 Relay-JOIN mis-attribution** (new, 3b): a relay forwards a joiner's `JoinRequest` and
  tries to attribute the new leaf to itself/another device → committer attributes to the
  device-signed identity only. Maps EngineAuth 11; `relay_join_attributes_to_the_joiner_not_the_relay`.
- **RT-04 Committer hijack / split-brain** (new, 4x): (a) a non-host tries to issue a
  `CommitterHandoff`/`StandbyDesignation` → rejected (no self-promotion); (b) a <1/3 minority
  tries quorum promotion → fails; (c) a revived old committer tries to commit for a fenced epoch
  → rejected. Maps EngineAuth 13–18; `committer_handoff_*`, `non_delegated_*`, `bft_quorum_*`,
  `quorum_without_host_designation_promotes_no_one`.
- **RT-05 Leaf-key substitution** (T-1/T-2/T-4): PoP re-verify on add; a committer can't rewrite
  a victim's leaf sig key; member self-update is a fork-free proposal. Maps treekem T-* tests.

### 6.2 Join DoS/DDoS & trust abuse (ADV-JOIN — S2/S3)
- **RT-06 Join flood** (I4): non-invite-holders rejected at the invite-MAC pre-filter before any
  ML-DSA verify; valid-invite flood bounded by the token bucket; replays deduped. *Negative
  control:* remove the MAC check / bucket → unbounded work. Maps EngineAuth 10/16/17, RateBound.
- **RT-07 Premature-key / later-rejected joiner** (I2): a presumptive joiner never holds the
  group key before the committer's Welcome; a rejected join leaves no key. Maps PresumptiveKey.
- **RT-08 Sybil / vouch-on-unconfirmed** (I3): an unconfirmed identity accrues zero trust; a
  vouch for a non-roster target is rejected/deferred. Maps ProvisionalTrust; sub-spec-C antibody.

### 6.3 Decoder / parser hardening (ADV-NET, pre-auth — S1/S2)
- **RT-09 Fuzz every attacker-reachable decoder** — the 15 existing targets **plus new targets
  for the overhaul frames**: `JoinRequest` (tag 20), `CommitterHandoff` (21),
  `StandbyDesignation` (22), `PromotionVote` (23). **New obligation AUD-FZ-1:** add a fuzz
  target exercising `Frame::decode` across the new tags (flat/total decoders, but prove it).
  Each ≥ a defined run length clean, re-run in CI (`fuzz.yml`). Maps R-6.
- **RT-10 Transport-layer decoders** (F-20/F-21 regression): Meshtastic protobuf overflow,
  fragment reassembler bound, ServiceEnvelope + the **Meshcore recv-frame** codec (new) — fuzz
  `mesh_parsers` incl. the Meshcore `encode/parse_channel_recv_b64` path. No panic, bounded mem.

### 6.4 Transport, metadata & downgrade (ADV-NET, ADV-SIGINT — S1/S2)
- **RT-11 MITM / downgrade** (F-23/F-25): Arti won't dial arbitrary clearnet from an invite;
  transport+posture are descriptor-authenticated; anonymity-required invite refuses clearnet.
- **RT-12 Metadata correlation**: confirm the stated unlinkability model per bearer — Nym
  mixnet (metadata-resistance trade, ~2s), Tor onion, mesh broadcast dedup, descriptor opsec
  (sub-spec-B linkage modes, isolated tint). **Honest-scope:** mesh/MQTT and LAN are **not**
  metadata-private; state the per-bearer privacy boundary explicitly.
- **RT-13 Replay / epoch rollback**: stale-epoch message rejected, monotonic roster epoch,
  commit epoch-binding. Maps `stale_epoch_message_rejected`, EngineAuth 3/5/6.
- **RT-14 DoS on connect/accept** (F-24/F-26/F-27 regression): dial/handshake timeouts, bounded
  accept queues, no mutex-across-open.
- **RT-15 MQTT broker as adversary** (new): a hostile/compromised broker drops/reorders/injects
  — content stays sealed; foreign/junk on the topic is dropped (Meshcore vs Meshtastic carriage
  isolation `meshcore_receiver_ignores_meshtastic_frames`); no panic.

### 6.5 Device & at-rest (ADV-DEV — S0/S1)
- **RT-16 At-rest theft / cold-boot**: sealed seed (`TKS1` envelope) is useless without the KDF
  passphrase/HW-wrapped KEK; fuzz `seal_envelope` on tampered blobs. Maps R-8, F-15.
- **RT-17 RAM capture**: LockedBox mlock/MADV_DONTDUMP, no core dumps, zeroize-on-drop
  (Miri-verified). Maps R-8, `drop_zeroizes_*`.
- **RT-18 Keyvault / signer isolation**: the agent-isolated signer never exposes a seed to an
  agent shell; TTY-guarded secret output; sealed `*.seed.enc` only. Maps keyvault plan 0004.

**Methodology for Workstream D:** crafted-frame unit tests + multi-party in-process harnesses
(the plan-0005 pattern) + cargo-fuzz campaigns + differential tests + manual exploit attempts on
the Seeker. **Every RT item requires a negative control.** A second reviewer must confirm each
S0/S1 closure (§1.3). Findings land in a new round-4 section of `docs/pentest-2026-10.md` (or a
`docs/pentest-2026-11-topology.md`).

---

## 7. Workstream E — Supply-chain & build-integrity audit

**Entry:** `deny.toml`, `scripts/audit-deps.sh`, `third-party/*/TALKRYPT-PATCH.md`, `audit.yml`,
`docs/NYM-DEP-ADVISORIES.md`, plan 0003 (release co-signing).
- **AC-7.1** `cargo audit` + `cargo deny` (advisories/bans/licenses/sources) pass; the ignore
  list is reviewed per-entry with justification; default/tor/nym build-path triage current.
- **AC-7.2** Vendored `[patch.crates-io]` crates (`rsa`, `sqlx-sqlite`, `superboring`, the nym
  tree patches) each have a written rationale; no hand-rolled crypto.
- **AC-7.3 Un-pin guard (task #134, DONE):** CI runs all cargo with `--locked`; rust-analyzer is
  `--locked`+offline locally; no un-attributed `Cargo.lock` churn. Re-verify the backstop.
- **AC-7.4 Reproducible / signed release:** release built + co-signed through the keyvault
  (ML-DSA-87 + SLH-DSA, SHA3-384+SHA-384 dual hash), repo holds zero keys, `verify.sh` all-green.
  **New obligation AUD-SBOM-1:** emit an SBOM (cargo-auditable/syft) for the release.
- **AC-7.5** `cargo deny` sources: only trusted registries/gits; nym pinned to the audited rev.

---

## 8. Workstream F — Operational / opsec / key-custody audit

**Entry:** `docs/custody-options.md`, `custody-testing-status.md`, `hardware-backed-sealing.md`,
`FORMAL-SEAL.md`, the keyvault, the opsec/git-identity memory.
- **AC-8.1** No secret ever printed to an agent-visible shell; keygen is sealed/TTY-guarded;
  repo holds zero keys; materials unattributable; commits as `pq-cybarg`.
- **AC-8.2** At-rest sealing: KDF seam (Argon2id/PBKDF2 presets desktop/mobile/embedded/fips),
  QRL-2.0 seeds, hardware-wrapped KEK (StrongBox/SE/TPM) where available; **honest-scope: no
  PQ-in-secure-element signing exists — silicon dependency, documented.**
- **AC-8.3** Release signing routed through the isolated signer; `*.seed.enc` sealed; do not read
  the key files.
- **AC-8.4** Platform secure-element reality documented (PQC not in SE/StrongBox/Enclave/TPM) so
  no custody overclaim reaches users.

---

## 9. Workstream G — Platform & integration audit

**Entry:** `docs/PLATFORMS.md`, `docs/PACKAGING.md`, `android/`, `crates/ffi`, the on-device run.
- **AC-9.1** FFI/UniFFI bindings regenerate and match the Rust API after every change touching
  FFI (incl. `start_mesh_mqtt(…, meshcore)`); the Android app is AndroidX/Compose-free per
  `CLAUDE.md`.
- **AC-9.2** The full `TALKRYPT_TOR=1 TALKRYPT_NYM=1 TALKRYPT_MESH=1` APK builds, installs, and
  runs on the Seeker (and Galaxy A23); vendored-OpenSSL mesh-mqtt cross-compiles for aarch64.
- **AC-9.3** Desktop/TUI/CLI build + clippy clean (`desktop.yml`), gradle unit tests
  (`android.yml`), Miri drop-zeroize (`miri.yml`), docs pages (`pages.yml`) all green.
- **AC-9.4** The `relay`/`beacon` CLI tooling runs headless end-to-end (verified live over TCP).

---

## 10. Workstream H — Performance, resource & DoS-resilience audit

**Entry:** measured numbers in memory + README.
- **AC-10.1** Record and bound: Nym ~2s/msg, Tor d2d ~27s (post Arti 0.42→0.48), mesh airtime
  pacing (duty-cycle), MQTT broker RTT; group fan-out cost; PQ material sizes (ML-DSA-87 sig
  4627 B, vk 2592 B; ML-KEM-1024 ek 1568 B) and their memory/bandwidth budget.
- **AC-10.2** DoS resource bounds are *quantified and tested*: join token bucket (32/8-per-sec),
  fragment reassembler cap, accept-queue bound, gossip dedup cap (SeenSet FIFO), provisional
  queue cap (256). Maps RateBound + the F-21/F-27 regressions.
- **AC-10.3** Constrained-device note: the post-1.0 fork (low-mem/power/SDR) is scoped but NOT
  shipped; 1.0 assumes `std`+tokio. Record as a known boundary, not a defect.

---

## 11. Workstream I — Honest-scope / compliance-posture audit

**Entry:** `ci/fips-compliance-check.sh`, `compliance.yml`, `docs/COMPLIANCE.md`, `POSTURE.md`,
`CSFC.md`, the README banner.
- **AC-11.1** Grep the entire tree (code, docs, UI strings, commit templates, release notes) for
  any certification/accreditation/validation claim; confirm **zero** overclaims; "CNSA-aligned"
  appears only as algorithm-choice. *Evidence:* `compliance.yml` green + a recorded grep audit.
- **AC-11.2** Every FIPS/CSfC-adjacent statement carries the honest-scope disclaimer in the tone
  of `ci/fips-compliance-check.sh`.
- **AC-11.3** The markings feature is clearly advisory + build-gated + not an authorization.
- **AC-11.4** This very audit's results are reported **without** implying certification (§0).

---

## 12. Workstream J — Independent external review & pentest readiness package

The internal program (A–I) makes the system *review-worthy*; it does **not** substitute for
independent review (R-2). Deliver to the external cryptographer + pentester:
- This spec (0006) + `SECURITY-AUDIT.md` + `pentest-*.md` + plan 0005 + the FV gap register (§4.3).
- Reproducible build + `verify.sh` + SBOM + the exact toolchain pins (Rust MSRV 1.95, F*
  v2026.07.05, z3, Kani, EasyCrypt).
- The threat model (§2), the traceability matrix (Appendix T), and the known-boundary list
  (iOS deferred, constrained-device fork deferred, PQ-in-SE silicon-blocked, metadata-privacy
  per-bearer, RFC-9420 divergence).
- Rules of engagement + a dedicated test group/invite + the maintainer's test hardware.
- **Exit:** sign-off on scope and a tracked remediation loop; external findings fold back into
  §6 and the findings register. The 2.0 gate (`twozero-branch-and-gate`) remains separate.

---

## 13. SHIP GATE — consolidated exit criteria

talkrypt is **"ready to ship 1.0 and begin external testing"** when **all** of the following
hold, each with evidence recorded in the findings register / workstream sinks:

- [ ] **G-1** No open **S0 or S1** finding anywhere (A–I); every S0/S1 closed by a second reviewer.
- [ ] **G-2** All S2 findings fixed, or each has a signed-off, time-boxed mitigation + honest note.
- [ ] **G-3** `formal.yml` green on the pinned toolchain; **every I1–I5 / G1/G2/F-17 invariant**
      maps to a discharged proof (AC-4.2) **and** the abstraction-gap register (AC-4.3) is published.
- [ ] **G-4** `test.yml` (`cargo test --workspace --locked`), `desktop.yml`, `android.yml`,
      `miri.yml`, `audit.yml`, `compliance.yml`, `fuzz.yml`, `pages.yml` **all green on `main`.**
- [ ] **G-5** Red-team round 4 (§6) complete: every `AUD-RT-*` blocked **with a negative control**;
      the new overhaul decoders (RT-09) and transport paths (RT-10/RT-15) fuzzed clean in CI.
- [ ] **G-6** Functionality matrix (§5) fully green incl. the on-Seeker Tor+Nym+Mesh run and the
      live `relay`/`beacon` path; `RELEASE-READINESS.md` reconciled to ground truth.
- [ ] **G-7** Supply chain (§7): `cargo audit`/`deny` clean-or-justified, `--locked` backstop
      verified, release co-signed + `verify.sh` all-green, SBOM emitted.
- [ ] **G-8** Opsec/custody (§8): zero repo keys, sealed custody, no secret-in-shell, HW-SE
      reality documented.
- [ ] **G-9** Honest-scope (§11): zero certification overclaims; disclaimers present; markings
      advisory.
- [ ] **G-10** Independent-review package (§12) assembled and handed to the external
      cryptographer + pentester (their review is **required** and tracked, not a ship blocker for
      *controlled testing* but a blocker for any "audited/validated" claim — which is never made).

When G-1..G-9 are green and G-10 is handed off, the maintainer signs the Ship Gate; controlled
external **testing** begins. Any "audited" / "validated" status waits on G-10's external result.

---

## Appendix T — Traceability matrix (threat → control → test → proof)

| Threat (§2.3) | Asset | Control | Executed test (negative-checked) | Machine proof |
|---|---|---|---|---|
| ADV-MEM forge commit/roster | A2/A4 | F-17 authority | treekem F-17 tests, `stale_epoch_message_rejected` | EngineAuth 1–9 |
| ADV-RELAY restamp | A2 | signature-is-authority | relay/bridge tests | EngineAuth 8/11 (I5) |
| ADV-RELAY relay-JOIN mis-attrib | A2 | device-signed join | `relay_join_attributes_to_the_joiner_not_the_relay` | EngineAuth 11 |
| ADV-MEM/RELAY committer hijack/split-brain | A4 | epoch-fenced single authority | `committer_handoff_*`, `bft_quorum_*`, `quorum_without_*` | EngineAuth 13–18 (I1) |
| ADV-JOIN join DoS | A6 | invite-MAC + token bucket | `join_request_with_bad_invite_mac_is_rejected`, quorum tests | EngineAuth 10/16/17 + RateBound (I4) |
| ADV-JOIN premature key | A1/A3 | key-only-via-Welcome | `presumptive_queue_delivers_messages_composed_before_join` | PresumptiveKey 1–5 (I2) |
| ADV-JOIN sybil/vouch | A2 | provisional∉trust | sub-spec-C vouch tests | ProvisionalTrust 1–3 (I3) |
| ADV-NET decoder panic | A6 | total decoders | 15+ fuzz targets (+ new tags) | DecodeTotality + Verus/Kani |
| ADV-NET MITM/downgrade | A1/A5 | descriptor-auth transport/posture | F-23/F-25 tests | — (manual + tests) |
| ADV-DEV at-rest/RAM | A3 | seal + LockedBox + zeroize | `seal_envelope` fuzz, `drop_zeroizes_*` (Miri) | — (Miri-verified) |
| ADV-SUPPLY un-pin/tamper | A7 | `--locked` + co-sign | audit/deny CI, `verify.sh` | — |
| ADV-SIGINT metadata | A5 | Nym/Tor/opsec | sub-spec-B linkage tests | LeafSigDeriveUnlink.ec |
| ADV-QUANTUM HNDL/CRQC | A1/A2 | PQ-pure CNSA set | floor-check KATs, ACVP | ConfidentialityQROM/GroupAuthQROM.ec |

## Appendix A — Artifact inventory

- **Crates:** wire, crypto, transport, core, topology, server, cli, tui, desktop, helper, ffi,
  keyvault, relsign, replcmd.
- **Formal:** `formal/` F* (GroupAuth, IdentityChain, RatchetFS, Handshake, TreeKemKS, EngineAuth
  [18 thms], GossipLiveness, PresumptiveKey, ProvisionalTrust, RateBound, DecodeTotality),
  EasyCrypt (GroupAuthQROM, ConfidentialityQROM, LeafSigDeriveUnlink), Kani/Verus heap decoders;
  archive under `formal/archive/2026-11-24-pre-topology-overhaul/`.
- **Fuzz:** 15 targets in `fuzz/fuzz_targets/` (+ the AUD-FZ-1 overhaul-frame target to add).
- **CI:** android, audit, compliance, desktop, formal, fuzz, miri, pages, test.
- **Key docs this spec governs:** SECURITY-AUDIT, pentest-2026-10, CONFORMANCE, RELEASE-READINESS,
  POSTURE, COMPLIANCE, CSFC, PLATFORMS, custody-*, FORMAL-SEAL, plans 0001–0005.

## Appendix B — New obligations opened by this spec (tracked to closure)

AUD-CT-1 (timing harness), AUD-DS-1 (new-transcript domain-sep table), AUD-FV-1 (proof↔code
drift notes), AUD-FZ-1 (overhaul-frame fuzz target), AUD-SBOM-1 (release SBOM), plus the
round-4 red-team pass (§6) and the FV gap register (`docs/compliance/fv-gap.md`, AC-4.3).

NOT certified / NOT accredited / NOT audited. This specification is a program to *earn* an
honest external review — it asserts no certification of its own.
