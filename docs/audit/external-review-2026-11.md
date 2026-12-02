# External review (2026-11) — findings & dispositions

An independent read-only code review (Grok) was performed against commit
`c3ac014`. It is explicitly **not** a certification, accreditation, or an
independent audit in the accredited sense; it is an external reviewer's account,
and it did not re-run the tests, fuzzers, or the F*/EasyCrypt proofs. This document
records each actionable finding and exactly what was done. It is the first external
input to Workstream J of the pre-ship audit (plan 0006); the master log is
`docs/audit/results.md`.

The review's framing is preserved: the pairwise ratchet holds; the group receive
path and several documents overreached the code. The honest-scope banner controls.

## Fixed in this branch (`fix/external-review-c1-s2`)

| ID | Sev | Finding | Disposition |
|----|-----|---------|-------------|
| C-1 / S-1 | Medium | `treekem.rs decrypt_body` commits skip-seeds and advances the receive chain **before** `aead_open`, and caps only the per-frame gap, not the **total** cached skip map — an authenticated leaf-key holder can grow every peer's receive state without bound. | **FIXED.** `decrypt_body` now mirrors the pairwise `Session::decrypt` discipline: all mutation runs on a trial clone of the `RecvChain` and is committed only after `aead_open` succeeds, and the budget is `skipped.len() + gap ≤ MAX_SKIP` (total). Regression tests `group_recv_caps_total_skip_not_just_gap` and `group_recv_out_of_order_then_replay_and_bad_frame`. |
| C-2 | Low | Same path removes a cached skip seed **before** `aead_open`, so a failed open erases a peer's one cached out-of-order key. | **FIXED** by the same trial-clone: the cached seed is dropped only after a successful open (second test above). |
| S-2 / C-4 | Medium (cap) | `seal.rs derive_pw_key` `expect`s on Argon2 `Params::new` with `(m,t,p)` taken straight from an attacker-controlled sealed-blob header (`read_kdf`) — a hostile local blob panics or forces a huge allocation. | **FIXED.** `read_kdf` now bounds `m ≤ 1 GiB`, `t ≤ 16`, `p ≤ 16`, PBKDF2 `iter ≤ 10M` (all far above shipped presets) and returns `CoreError::Seal`; `derive_pw_key` returns `Result` and maps both Argon2 errors to `CoreError::Seal` instead of `expect`. Tests `hostile_kdf_params_error_not_panic` + Kani `read_kdf_rejects_out_of_bounds_cost`. |
| S-3 | Low | `helper/src/lib.rs` calls the core "audited" while the same file says it is not audited — a deployer could read it as an external audit (honest-scope). | **FIXED.** "audited" → "shared"; the file keeps its explicit not-certified/not-audited line. |
| S-6 / C-6 | Low | README and `crypto/src/lib.rs`, `hash.rs` describe the default as **hybrid** X25519+ML-KEM and the default KDF/hash as **HKDF/SHA-384**, but `KemProfile::default` is PQ-pure ML-KEM-1024 and the default KDF is **KMAC256** (HKDF-HMAC-SHA384 only under `cnsa-sha2`). | **FIXED.** README algorithm table + ratchet paragraph now say PQ-pure default / optional hybrid / KMAC256 default; `crypto/src/lib.rs` and `hash.rs` headers corrected; `lib.rs` now states `fips` is present (routes AEAD through aws-lc-rs), not "planned". |
| C-3 / C-7 | Info | Unsigned v1 `TreeKemGroup::decrypt` is a **public** API (a later caller could lose signature-before-decrypt); and `group.rs` says TreeKEM is "future work" though `treekem.rs` is the live group path. | **FIXED.** `TreeKemGroup::decrypt` is now `#[cfg(test)] pub(crate)` (engine only ever calls `decrypt_verified`); `group.rs` header now says it is NOT the live path and points to `treekem`. |
| C-5 | Low | `handshake.rs random_nonce` draws from `OsRng` directly, bypassing the health-gated `fill_secure` the stated design uses. | **FIXED.** Routed through `talkrypt_crypto::fill_secure`. |
| S-5 | Low | `desktop/src/main.rs app_data_dir` silently roots identity + chat under the temp directory when HOME/XDG/LOCALAPPDATA are unset. | **FIXED (de-silenced).** The fallback now prints a prominent stderr warning naming the temp path and the custody downgrade. A hard startup refusal would need a `Result` threaded through the egui init and is deferred. |
| S-4 | Low | Android `usesCleartextTraffic="true"` is app-wide. | **FIXED.** Investigation showed the flag gates only Android's HTTP **client** stacks, and the app has **none**: the APK share is a raw `ServerSocket` (listening sockets are not gated) downloaded by the friend's browser; MQTT/mesh is `rumqttc` raw TCP in the Rust core; LAN transport hands `host:port` to the Rust FFI socket. So the flag was unnecessary. Replaced with `android:networkSecurityConfig="@xml/network_security_config"` whose `base-config` sets `cleartextTrafficPermitted="false"` — none of the real paths change, and any future accidental platform-HTTP cleartext is now blocked. **VERIFIED ON EMULATOR (QEMU, API 33, 2026-11-29):** APK built from this branch; baked manifest confirmed (`networkSecurityConfig` present, `usesCleartextTraffic` gone; the config resource decodes to `cleartextTrafficPermitted=false`); app installs, launches and runs with no crash / no SecurityException; the "Share app (P2P over Wi-Fi)" `ServerSocket` starts and serves `http://10.0.2.16:<port>/talkrypt.apk`, and the full APK was fetched back **byte-identical** (9,378,321 bytes, `Content-Type: application/vnd.android.package-archive`) under the deny policy — confirming the `ServerSocket` path is not gated and the mitigation does not break sharing. |

## On-emulator (QEMU) validation of the fixed build — 2026-11-29

Beyond S-4, the whole fix-branch APK was exercised on an API-33 emulator to confirm
the C-1 (treekem), S-2 (seal) and C-5 (handshake) changes do not regress the live
FFI engine:
- App installs, launches, runs; PQ identity generated through the FFI
  (`OS_KEYSTORE · ML-DSA-87`) — the Rust core with the fixed crypto loaded and ran.
- **Host a chat** succeeded: a persistent `#general` was created with a SHA3-384
  safety number and a valid `talkrypt://…` invite, "hosting" active, nearby
  broadcast on — i.e. TreeKEM group-create **and the S-2 persistent-seal path** ran
  with no panic / no FATAL / no SecurityException.
- Host dialog shows `POSTURE: pq-pure` (matches the S-6/C-6 doc correction).
This is emulator evidence, not a substitute for the independent review (G-10).

## Explicitly affirmed by the review (no action)

The pairwise ratchet's trial-clone/commit-on-success and total skip cap; commit
authentication (`apply_commit_with`, single epoch-fenced committer, ML-DSA over the
transcript before proposals); `decrypt_verified` checks version/leaf/signature
before `decrypt_body`; bounded wire framing (16 MiB cap) and typed-error pre-auth
decoders; Zeroizing of KDF outputs and shared secrets; `send_n` wrap guard;
PQ-pure default posture is a defensible choice. The README's refusal of
certification/independent-audit is correct and must stay.

## Scope honesty

This review is author-adjacent tooling output, not the independent crypto review +
pentest that plan 0006 Ship Gate **G-10** requires and that the README says has not
happened. It raises the external-review bar but does not clear G-10.
