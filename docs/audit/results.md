# Pre-ship audit — results & evidence log

Status: the execution record for the audit program specified in
`docs/plans/0006-pre-ship-audit-red-team-spec.md`. The plan defines *what* to check
and the Ship Gate G-1..G-10; **this document records what was actually run, what it
produced, and every finding (AUD-\*).** Honest-scope invariant stands throughout:
talkrypt is NOT certified / accredited / audited; this is an internal pre-ship audit,
not an external attestation (external review is Workstream J, still open).

Base of record: `main` @ `d61ab02` (topology-resilience merged, PR #136) plus the
plan-0006 doc on `docs/pre-ship-audit-spec`. Audit date: 2026-11-28/29.

## Findings

### AUD-001 — stale branch base failed the pinned F* (FIXED)

- **Severity:** S3 (process/hygiene; no shipped artifact affected).
- **What:** the `docs/pre-ship-audit-spec` branch was accidentally based on a
  pre-fix commit (`c3ac014`), so its `formal/EngineAuth.fst` still contained
  `op_Multiply`, which F* v2026.07.05 (the CI-pinned toolchain) rejects — the suite
  returned only 5/11 modules discharged on that branch, whereas `main` is correct
  (`5074818` switched to infix `*`).
- **Impact:** none on any shipped code. `main` was always correct and CI-green; this
  was purely a branch that had drifted behind the fix. It would have produced a red
  `formal` CI job on the audit PR and a false "FV regressed" reading.
- **Fix:** reset local `main` hard to `origin/main` (`d61ab02`), deleted the stale
  branch, recreated `docs/pre-ship-audit-spec` off the fixed `main`, cherry-picked
  the doc-only commit (now `8e9255c`), force-pushed. Re-ran
  `make -C formal fstar FSTAR=…/fstar-v2026.07.05/bin/fstar.exe` → **11/11 discharged.**
- **Verified:** yes (FV re-run; see Workstream B below).
- **Lesson:** branch any audit/doc work off the *current* `main` tip; the pinned F*
  rejecting `op_Multiply` is the detector. Recorded in the FV-toolchain memory.

No other findings have been raised. S0/S1 count: **0.**

## Workstream evidence

### A — Crypto / protocol
- Domain-separation register written: `docs/compliance/domain-separation.md`
  (AUD-DS-1). Exhaustive label sweep; **no domain-separation collision** found. Two
  intentionally-close stem pairs documented so a future refactor cannot merge them.

### B — Formal verification
- All 11 F* modules discharged under the CI-pinned F* v2026.07.05; 3 EasyCrypt QROM
  modules present. Abstraction-gap register written: `docs/compliance/fv-gap.md`
  (AUD-FV-1). **No undischarged proof obligations.** Residual risk = proof↔code
  drift (modeling gap), tracked, not closed; each gap has a named compensating
  control. AUD-001 (above) was the single FV finding, fixed.

### C — Functionality / conformance
- `cargo test --workspace` (2026-11-29): **619 passed, 0 failed, 1 ignored**
  (the 1 ignored = the AUD-CT-1 on-demand timing harness). Longest suites: core
  integration 168 tests / 1844s, crypto 263 / 191s. G-5 met.

### D — Red-team (round 4)
- Topology-surface negative-control battery run by name (cached, 2026-11-29):
  **9/9 passed, 0 failed.** The guards and the invariant each defends:
  - `committer_handoff_delegates_roster_authority_and_fences_old_host` — I1 (no split-brain)
  - `non_delegated_member_roster_is_rejected_after_handoff` — I1
  - `bft_quorum_activates_the_pre_authorized_standby` — I1/4b
  - `quorum_without_host_designation_promotes_no_one` — I1/4b (minority can't promote)
  - `join_request_with_bad_invite_mac_is_rejected` — I4/G2 (admission gate)
  - `relay_join_attributes_to_the_joiner_not_the_relay` — G2 (attribution)
  - `malicious_relay_cannot_inject_forged_name_into_relayed_group` — I5 (relay can't forge)
  - `presumptive_queue_delivers_messages_composed_before_join` — I2 (no premature key)
  - `forged_vouch_sig_rejected` — vouch forgery
  Each is a negative control (asserts the *attack is rejected*), satisfying the
  evidence standard. Full adversarial write-up: #152 (this is the test spine of it).

### E — Supply chain
- `scripts/audit-deps.sh` → **"dependency audit clean"**; `cargo deny`
  advisories/bans/licenses/sources all **ok** (2026-11-28/29). Two `advisory-not-
  detected` warnings are *stale ignore entries* (RUSTSEC-2026-0459, -0543) whose
  crates are no longer in the graph — i.e. the ignore list is now broader than
  needed, which is safe; a cleanup can drop them. SBOM obligation = AUD-SBOM-1.

### F — Opsec / custody
- Repo holds ZERO keys (invariant). Git identity on all commits: `pq-cybarg
  <resistant@tuta.com>`. No secret-printing paths (TTY-guarded). Carried from prior
  custody work; no new finding.

### G — Honest-scope (Workstream I in the plan)
- Grep sweep for over-claims: **clean.** Every "FIPS-validated" refers to the
  aws-lc-rs backend with explicit attribution; "validated" elsewhere = hardware /
  end-to-end tested. No affirmative certification over-claim. CI `compliance` job
  enforces the banner.

### New obligations (AUD-\*)
- **AUD-FZ-1** (overhaul-frame fuzz target): **DONE** — `fuzz/fuzz_targets/
  engine_frame.rs` added, exercising `Frame::decode` (tags 0-23, incl. the new
  20-23) via a `fuzzing`-feature shim on `talkrypt-core`; asserts no-panic +
  byte-level round-trip. Core builds clean with the feature. Smoke-run 2026-11-29
  (`cargo +nightly fuzz run engine_frame`, ASan): **50000 runs, 0 crashes / 0
  sanitizer errors** — the pre-auth decoder tolerates arbitrary hostile bytes.
- **AUD-FV-1** (gap register): **DONE** — `docs/compliance/fv-gap.md`.
- **AUD-DS-1** (domain-sep table): **DONE** — `docs/compliance/domain-separation.md`.
- **AUD-CT-1** (dudect timing harness): **DONE** — `crates/core/tests/ct_timing.rs`,
  an on-demand (`#[ignore]`) dudect two-class leakage test over the exact
  `subtle::ConstantTimeEq` primitive the invite-MAC admission gate uses. Run
  2026-11-29 (release, 180k cropped samples/class, randomized class order):
  mean_equal=32.83ns, mean_differ=32.81ns, **|t|=0.357** — far below the ~4.5
  dudect leak line → no detectable timing leak. (A first run showed |t|=18.6 from
  fixed measurement-position bias; randomizing per-round class order — as dudect
  requires — removed it, confirming the primitive, not the method, decides.)
- **AUD-SBOM-1** (release SBOM): **DONE** — `scripts/gen-sbom.sh` emits a
  CycloneDX 1.5 SBOM from `cargo metadata --locked --offline` (host-safe, no build
  scripts, reproducible from the lockfile). Verified 2026-11-29: default feature set
  → 876 components, valid CycloneDX shape; `scripts/gen-sbom.sh tor,nym` widens it.
  Wire into the release flow next to `scripts/verify.sh`.

## Ship Gate (plan 0006 G-1..G-10) — running status

| Gate | Criterion | Status |
|------|-----------|--------|
| G-1 | Honest-scope invariant holds | ✅ grep clean + CI compliance job |
| G-2 | All FV obligations discharged | ✅ 11/11 F* + 3 EC; gap register filed |
| G-3 | No open S0/S1 finding | ✅ zero S0/S1 (AUD-001 is S3, fixed) |
| G-4 | CI green on main | ✅ snapshot 2026-11-28 (all 9 workflows) |
| G-5 | Workspace tests pass | ✅ 619 passed / 0 failed (2026-11-29) |
| G-6 | Supply chain clean | ✅ audit-deps + cargo deny ok |
| G-7 | Every attacker-reachable decoder fuzzed | ✅ AUD-FZ-1 closes the overhaul-frame gap (engine_frame) |
| G-8 | Domain separation verified | ✅ AUD-DS-1 |
| G-9 | Red-team round 4 negative-controlled | ✅ 9/9 topology negative controls pass; #152 write-up |
| G-10 | External review package assembled + handed off | ◪ package assembled (`external-review-package.md`); handoff = human step |

G-10 has two halves. The **self-closable half — assembling the independent-review &
pentest engagement package — is DONE**: `docs/audit/external-review-package.md` is a
complete, hand-it-to-the-firm brief (scope, threat model, reproducible build +
toolchain pins, artifact map, prioritized pentest targets, up-front disclosure of all
known findings, rules of engagement). The **non-self-closable half** — a named
external cryptographer + pentester actually performing the review and signing off —
is by design not something this audit can do; it is the honest remaining step before
any "externally audited / validated" language, which this project never asserts.

## Readiness position (what "ready to ship 1.0 + begin external testing" means here)

Per plan 0006 §13, controlled external **testing begins** when G-1..G-9 are green and
the §12 package is handed off. G-1..G-9 are met (above) and the package is assembled,
so the project is at the **"begin external testing"** line. The three things that
remain are **human/hardware actions this audit cannot perform**, not open audit work:

1. **Hand the package to a named external cryptographer + pentester** (G-10, second
   half). Required before any "audited" claim; not a blocker for controlled testing.
2. **On-device APK-share smoke test** on real hardware for the Android S-4 cleartext
   mitigation (see `external-review-2026-11.md`) — a ~30-second check.
3. **Push + merge** the audit branch (PR #137) and the external-review fix branch
   (`fix/external-review-c1-s2`), and co-sign the release (`verify.sh` all-green).

The audit itself — spec, internal A–I workstreams, red-team round 4, the new
obligations, and the external-review package — is complete and evidenced here.
