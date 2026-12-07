# Crypto posture & schemes

talkrypt lets each chat select its **KEM posture**, identifies every crypto
**scheme** by a stable fingerprint, and advertises a scheme only through
encrypted **beacons**. This document explains the model and the privacy
properties.

## KEM postures

The asymmetric ("DH") ratchet step and TreeKEM node keys use a selectable
`KemProfile { posture, pad_pure }`. Identity and authentication are **ML-DSA-87
(pure post-quantum) in every posture** — the posture only concerns key
establishment.

| Posture | KEM | EC? | Suite id token | When |
|---|---|---|---|---|
| **PQ-pure (default)** | ML-KEM-1024 only | none | `mlkem1024+pad` | Strict CNSA 2.0; zero elliptic curve. Padded on the wire (see below). |
| **Hybrid** | ML-KEM-1024 + X25519 | non-load-bearing | `mlkem1024+x25519` | IETF defense-in-depth: confidentiality holds if *either* primitive is unbroken. Always available in every build. |
| **PQ-pure compact** | ML-KEM-1024 only | none | `mlkem1024` | Pure with no wire padding — 36 bytes smaller, but the posture is visible to a relay by frame size. |

Why PQ-pure by default: NSA CNSA 2.0 prescribes *pure* ML-KEM/ML-DSA, not
hybrids. Against a quantum adversary a hybrid's security already rests entirely
on ML-KEM (X25519 falls to Shor's); the hybrid only hedges a *classical* break
of ML-KEM before quantum computers exist. Both are offered; hybrid is one flag
away (`--posture hybrid`) and can never be removed from a build.

The X25519 half, when present, is the **only** elliptic curve in talkrypt and is
never load-bearing.

## Wire indistinguishability (padding)

A relay carrying ciphertext can fingerprint a chat by **frame size**. A hybrid
ratchet public key is 36 bytes larger than a bare PQ-pure one (it carries the
32-byte X25519 public + a 4-byte length prefix). So padded PQ-pure (the default)
writes 36 filler bytes in the X25519 slot:

- **Length-identical** to hybrid (both 1608 bytes for the ratchet public).
- **Shape-identical**: the filler's high bit is cleared, matching a real X25519
  u-coordinate (`< 2^255−19`), so it is content-indistinguishable too.
- **Inert**: the filler never enters key derivation — PQ-pure IKM is the ML-KEM
  shared secret alone (locked by test). It is cosmetic wire bytes, not a key.

Result: a relay cannot tell a padded-PQ-pure chat from a hybrid chat. The
compact variant trades this away for bandwidth. Padding is a per-chat setting,
default on.

The posture is bound into the session root key via the suite id, so a posture
**mismatch between peers fails closed** (different roots, no shared key).

## Schemes & fingerprints

A *scheme* is a complete construction: a suite id plus opaque params. Its
identity is `scheme_hash = SHA3-256(len(id)‖id‖len(params)‖params)` (stable
across the `cnsa-sha2` build). To participate in a chat, a receiver must hold a
**registered scheme whose fingerprint matches** the chat's
(`SuiteRegistry::get_by_scheme_hash`); a miss means "this build lacks that
scheme, cannot join." Custom schemes are added deliberately, out of band.

Posture is **optional in an invite**: a blank suite id resolves to the protocol
default (PQ-pure), so a minimal/private invite need not state anything, and a
blank-posture invite interoperates with an explicit-default one.

## Beacons (always encrypted)

A *beacon* advertises a chat's scheme. **A beacon is never sent in cleartext** —
it is always post-quantum + AES-256-GCM protected:

- **Broadcast / server advertisement** (`seal_broadcast`): AES-256-GCM under a
  key derived from the chat root. AES-256 under a 256-bit key is
  quantum-resistant, so no asymmetric step is needed; only descriptor holders
  can open it, so a relay that stores it for discovery holds **opaque
  ciphertext** and learns nothing.
- **To-recipient** (`seal_to_recipient`): the PQ HPKE (ML-KEM-1024 +
  AES-256-GCM) to one peer's public key.

A beacon's granularity is the sender's choice: a bare **fingerprint** (the
receiver must already hold a matching scheme) or the **full definition** (suite
id + params, adoptable only after *explicit* receiver confirmation — a sender
must never silently dictate a peer's crypto).

Publication is layered and never forced: (1) peers must agree on the posture
(it's in the private invite, bound into the root); (2) the invite field is
optional; (3) the beacon / server advertisement is **opt-in, default off**.
Private users emit no beacon and the relay learns nothing.

## Using it

```sh
# Default (PQ-pure, padded, zero EC):
talkrypt host --channel '#general'

# Hybrid defense-in-depth:
talkrypt host --posture hybrid

# Require an explicit choice (mandatory-posture setting; no silent default):
talkrypt host --require-posture --posture pq-pure

# Publish a sealed scheme advertisement (opt-in; prints an opaque blob):
talkrypt host --advertise full        # or: fingerprint | off (default)

# Joining resolves the chat's scheme by fingerprint; a scheme this build
# doesn't have registered is refused:
talkrypt join talkrypt://...
```

The TUI (`talkrypt-tui host --posture ...`) and the FFI
(`TalkryptClient.host(listen, channel, posture)`) expose the same selection.

**Build gating** (`offered_profiles`): every build offers padded PQ-pure (the
default) and hybrid; the posture-leaking *compact* variant is dropped from
`--features fips` builds. `--features cnsa-sha2` switches the hash token
(`sha3-384` → `sha384`) in every suite id.

## Classification markings (advisory)

The crypto is uniform and already maximal for **all** classification levels —
CNSA 2.0 is single-tier (ML-KEM-1024 / ML-DSA-87 / AES-256) and approved up to
TOP SECRET, so there is no per-level crypto. What talkrypt adds is optional
**handling markings**: a per-channel classification level plus advisory SCI
**compartments** and dissemination **caveats** (`TOP SECRET//SI//NOFORN`).

- **Advisory, not a control.** A label never changes how strongly something is
  protected. Its *integrity* is protected, though: a marking rides inside the
  AEAD-encrypted payload (pairwise and group), so it is confidential and
  tamper-evident. Compartment **access** is enforced by TreeKEM **group
  membership** (being in the group = holding the key); the compartment name is
  the advisory label for that boundary.
- **Build-gated** (`--features markings`): off in consumer builds, on for the
  intended audience. *Reading and displaying* a received marking always works
  (a safety property); the feature gates *originating* one. `host
  --classification secret --caveat NOFORN --compartment SI` marks a channel;
  every build then shows `[SECRET//SI//NOFORN]` on those messages.

## Prior-generation hash usage (SHA-256 / HMAC-SHA-256) — interop-only policy

**Policy.** SHA-256 and HMAC/HKDF-SHA-256 are prior-generation and **not** CNSA 2.0
(CNSA 2.0 requires **SHA-384**) and are not the modern NIST default for new designs.
talkrypt therefore uses them **only where an external interface fixes the algorithm**
and a newer hash cannot be negotiated — never on the live content path. Every
content/context/fingerprint hash on the chat path is **SHA3-384** (default) or
**SHA-384** under the `cnsa-sha2` feature (which should be enabled when operating in a
CNSA 2.0 posture — it makes SHA-384 the required hash and HKDF-HMAC-SHA384 the KDF).

**Complete inventory of remaining SHA-256 (each interop-mandated, isolated):**

| Site | Why SHA-256 | Isolation |
|------|-------------|-----------|
| `crypto/src/mls/*` (HKDF-SHA-256) | RFC 9420 MLS base ciphersuite 1 fixes SHA-256; required to interop with other MLS implementations and to pass the official `mls-implementations` vectors. | A standalone conformance module; **not wired into the live engine**, which uses the custom TreeKEM (SHA3-384/KMAC256). Prefer an RFC 9420 SHA-384 ciphersuite where a peer supports one. |
| `scripts/gen-sbom.sh` component hashes | The crates.io / `Cargo.lock` checksum format **is** SHA-256; the SBOM must match it to be diffable against the registry and RustSec. | A file-integrity digest (not a keyed MAC / not an `H(secret‖msg)` construction), so length extension is irrelevant; dictated by the external registry format. |
| `crates/helper` OS-native wrappers (OAEP-SHA256, X963-KDF-SHA256) | The platform Secure Enclave / Keychain / CNG APIs fix these KDF/padding hashes; the OS, not talkrypt, chooses them. | At-rest key-wrap only, inside the OS custody boundary; OAEP and X9.63-KDF are not length-extendable. |

**NOT in this list (not prior-gen):** `SlhDsaSha2-256s` in `relsign` is a FIPS 205
SLH-DSA *parameter set name* (a PQ signature, CNSA-2.0-relevant), not an HMAC/SHA-256
construction. The at-rest PBKDF2 option is PBKDF2-**HMAC-SHA384** (FIPS SP 800-132),
not SHA-256.

The content path's length-extension-sensitive `H(secret‖message)` construction
(`presence::chat_context`) and all other internal fingerprints use the SHA3-384 /
SHA-384 `hash::fingerprint` helper — both immune to length extension, unlike SHA-256.
