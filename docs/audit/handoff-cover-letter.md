# External review & pentest — handoff cover note (template)

> **Maintainer action:** fill in the bracketed fields, pick a recipient (a named
> independent cryptographer and a named penetration tester / firm), and send. This is
> the human half of Ship Gate **G-10** (plan 0006 §13) — the one step this project's
> own process reserves for you, because the review's value is its independence. Sending
> this note *is* the handoff. Nothing in the repo may be described as "audited" until a
> named external party has actually reviewed it and signed off.

---

**To:** [independent cryptographer / pentest firm]
**From:** [maintainer]
**Re:** talkrypt 1.0 — request for independent cryptographic review & penetration test
**Date:** [date]

Hello [name],

I'm requesting an independent review of **talkrypt**, a post-quantum, end-to-end
encrypted group-chat system (ML-KEM-1024 / ML-DSA-87 / AES-256-GCM, custom TreeKEM
group layer, over Tor / Nym / LAN / mesh). It has completed a thorough **internal**
pre-ship audit and I'd like a genuinely independent party to review it before any
"audited/validated" language is ever used — which, to be clear, we do not use today.

**Scope & everything you need to start** is in a single self-contained brief:
`docs/audit/external-review-package.md` (in the repo at commit [main SHA]). It contains:

- the honest-scope statement (not certified / accredited / audited; CNSA = algorithm
  choice only; `fips` = vendor-validated AES backend only);
- the engagement scope and explicit out-of-scope deferrals;
- the full threat model (assets A1–A7, trust boundaries TB1–TB7, adversaries ADV-*);
- a reproducible build + the exact toolchain pins (Rust 1.95, F* v2026.07.05, z3, Kani,
  EasyCrypt) and `scripts/verify.sh` / `scripts/gen-sbom.sh`;
- the artifact inventory (crates, the 11 F* + 3 EasyCrypt modules, 16 fuzz targets, CI);
- **prioritized pentest targets** (control-plane/attribution, join DoS, pre-auth
  decoders, transport/metadata, device/at-rest);
- **full up-front disclosure of every known finding** (internal `docs/audit/results.md`
  incl. AUD-001; the prior author-adjacent review `docs/audit/external-review-2026-11.md`
  with its two Medium fixes + six Low/Info, all remediated with tests; self-reported
  residuals incl. FV proof↔code drift);
- the rules of engagement (severity model S0–S4, a dedicated test group/invite and my
  own test hardware — never third-party infrastructure, reporting format, remediation
  loop).

**What I'm asking for:** an independent cryptographic-design review and an
implementation pentest against the scope above, each finding reported with a severity,
the affected invariant/CWE, and a repro. S0/S1 findings I'll treat as hard ship-blocks.
I'll run a tracked remediation loop and re-verify every property on each change.

**Logistics:** [timeline / budget / NDA / preferred comms]. I can provide the dedicated
test group invite and test devices on start. The codebase is at [repo URL], `main`
@ [SHA]; CI is green across audit / formal / fuzz / test / miri / desktop / android.

Thank you — happy to answer anything before you scope it.

[maintainer]

---

## After they accept / report

1. Record the engagement (who, scope signed off, date) in `docs/audit/results.md` under
   G-10 — that closes the "handoff recorded" half of the gate.
2. Fold their findings into plan 0006 §6 and the findings register; fix with
   negative-controlled tests; re-verify.
3. Only language the external party actually attests may then be used — and "audited"
   only if they actually audited it.
