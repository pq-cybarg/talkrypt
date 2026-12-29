//! Chat descriptor — the shareable invite.
//!
//! Encodes everything a peer needs to join: topology, persistence, crypto
//! suite id + params, endpoint(s), a one-time invite token (first-contact
//! PSK), and the initial channel. Serialized to a `talkrypt://<base32>` URI
//! (also a QR payload).
//!
//! The invite token is the initial shared secret from which the session root
//! key is derived, so only descriptor holders can complete a handshake.

use rand::RngCore;

use crate::b32;
use crate::error::{CoreError, Result};

pub const URI_SCHEME: &str = "talkrypt://";
// v4 appended F-16 `message_padding` (SECURITY-AUDIT); v5 appends Sub-spec C
// `vouch_policy`; v6 appends Sub-spec D2 `promotion`; v7 appends F-25
// `require_anon`. All strictly append-only and read only when `version` is high
// enough, so v1-v6 invites still parse.
const DESCRIPTOR_VERSION: u16 = 9;
const ROOT_SALT: &[u8] = b"talkrypt-root-v1";
const PW_ROOT_SALT: &[u8] = b"talkrypt-pw-root-v1";
/// Folded into `derive_root` ONLY when `require_anon` is set (SECURITY-AUDIT
/// F-25), so a non-anon invite's root is byte-identical to pre-v7 (no interop
/// break) while an anon invite's root is bound to the flag — tampering it fails
/// the handshake closed.
const ANON_ROOT_SALT: &[u8] = b"talkrypt-anon-root-v1";

/// SUB-SPEC D2 (v6+): the persistent successor a promotion produced — its target tier
/// (app-level) and stable onion, so a rejoining member reconnects to the right room.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromotionMeta {
    pub tier: u8,
    pub onion: String,
}

/// An out-of-band **channel password**. Never serialized into the invite URI —
/// it is shared separately (spoken, typed) and mixed into the session root via
/// Argon2id, so the invite token *alone* cannot derive the root: an attacker who
/// captures the `talkrypt://` link still cannot join without the password.
///
/// `Debug` is redacted so the password never lands in logs or error output.
#[derive(Clone, PartialEq, Eq)]
pub struct ChannelPassword(String);

/// How an out-of-band channel password authenticates a join (Onyx L-1 / plan 0008).
/// Runtime-only — paired with [`ChannelPassword`] out of band, never encoded into the
/// invite (so there is no on-wire downgrade vector and the v8 format is unchanged).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum PasswordMode {
    /// DEFAULT, stable: fold Argon2id(password) into the session root. Strong against
    /// outsiders, but an invite-holder can offline-guess at the Argon2 cost (L-1).
    #[default]
    Argon2Fold,
    /// EXPERIMENTAL (feature `pq-pake`): talkrypt's original PQ-PAKE — an EKE/OCAKE-style
    /// construction (ideal-cipher Feistel mask over a Kemeleon-encoded ML-KEM key) with
    /// mutual key confirmation. Balanced. No password-derived value is offline-testable.
    /// See docs/plans/0008-pq-pake.md and docs/formal/oquake-uc-proof.md.
    OquakePlus,
    // --- draft-vos-cfrg-pqpake family (plan 0009), all balanced unless noted. Each is a
    // distinct runtime-only mode (never encoded into the invite → no wire downgrade). A
    // mode a build/implementation hasn't wired yet fails CLOSED (see
    // `pake_support`) rather than falling through to a weaker path. ---
    /// EXPERIMENTAL (feature `pq-pake`): the standardized **OQUAKE** balanced PAKE
    /// (draft §6) — Tempo + splittable BUA-sKEM + KDF-as-RO, no ideal cipher. Plan 0009 I1.
    Oquake,
    /// EXPERIMENTAL (feature `pq-pake`): **OQUAKE+** augmented aPAKE (draft §8.2). In
    /// talkrypt's host/joiner mapping the host stores a password VERIFIER (not the
    /// password). Plan 0009 I2/I4.
    OquakePlusStd,
    /// EXPERIMENTAL (feature `pq-pake`): **CPaceOQUAKE** hybrid balanced PAKE (draft §7) —
    /// sequential combiner of CPace (X25519) ∘ OQUAKE, classical+PQ defense-in-depth.
    /// Plan 0009 I3.
    CpaceOquake,
    /// EXPERIMENTAL (feature `pq-pake`): **CPaceOQUAKE+** hybrid augmented aPAKE
    /// (draft §8.3) — CpaceOquake + hybrid-KEM (X-Wing) confirmation, host stores a
    /// verifier. The highest-assurance option. Plan 0009 I5.
    CpaceOquakePlus,
}

impl PasswordMode {
    /// True for every PAKE mode (everything except the legacy Argon2 fold). A PAKE mode
    /// authenticates the password *inside the handshake* and deliberately keeps the
    /// session root free of any offline-testable password material.
    pub fn is_pake(self) -> bool {
        !matches!(self, PasswordMode::Argon2Fold)
    }

    /// True for the AUGMENTED (aPAKE) modes, where the host stores a password VERIFIER
    /// rather than the shared password (draft "+" variants; host-as-server mapping).
    pub fn is_augmented(self) -> bool {
        matches!(self, PasswordMode::OquakePlusStd | PasswordMode::CpaceOquakePlus)
    }

    /// Whether this mode's PAKE is actually wired in THIS build. Modes still being
    /// implemented (plan 0009) return `false` so the engine can refuse them fail-closed
    /// instead of silently weakening to a password-unbound handshake. `Argon2Fold` and the
    /// original `OquakePlus` are the currently-wired options.
    pub fn runtime_supported(self) -> bool {
        matches!(
            self,
            PasswordMode::Argon2Fold
                | PasswordMode::OquakePlus
                | PasswordMode::Oquake
                | PasswordMode::OquakePlusStd
                | PasswordMode::CpaceOquake
                | PasswordMode::CpaceOquakePlus
        )
    }

    /// Short stable label for errors/UX (never a certification claim).
    pub fn label(self) -> &'static str {
        match self {
            PasswordMode::Argon2Fold => "Argon2Fold",
            PasswordMode::OquakePlus => "OquakePlus",
            PasswordMode::Oquake => "Oquake",
            PasswordMode::OquakePlusStd => "OquakePlusStd",
            PasswordMode::CpaceOquake => "CpaceOquake",
            PasswordMode::CpaceOquakePlus => "CpaceOquakePlus",
        }
    }
}

impl ChannelPassword {
    pub fn new(password: impl Into<String>) -> Self {
        ChannelPassword(password.into())
    }
}

impl std::fmt::Debug for ChannelPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelPassword(<redacted>)")
    }
}

/// Argon2id of a channel password under a salt → 32-byte key. The memory-hard work
/// factor is what makes a weak channel password costly to brute-force if the invite
/// token leaks.
///
/// Onyx L-1: raised from the old 19 MiB / 2-pass cost to **64 MiB / 3 passes** — the
/// project's `mobile` seal preset (`seal::Kdf::mobile`), chosen so the cost is a
/// meaningful increase on every target (the `desktop` 256 MiB preset would OOM a
/// mobile join). This changes the derived root for password-gated channels, so both
/// sides must run a build with the same cost — a clean flag day on the pre-1.0 rc
/// line (password invites are out-of-band and rare).
///
/// SCOPE (honest): this folds the password into the root via a memory-hard KDF; it is
/// NOT a PAKE. It resists OUTSIDERS strongly (a non-invite-holder lacks the token and
/// transcript). But an INVITE-HOLDER who captures a password-gated handshake can still
/// mount an OFFLINE dictionary attack — any value deterministically derived from the
/// password (the root, and hence the M-1 key-confirmation MAC) is offline-testable —
/// bounded only by this Argon2 cost (~64 MiB/guess). Removing the offline surface
/// requires a true PAKE (no password-derived value is offline-checkable); a PQ-PAKE
/// (OCAKE/OQUAKE-family, ML-KEM + an ideal cipher over Kemeleon-encoded keys) is
/// tracked and gated on a vetted implementation — see docs/plans/0008-pq-pake.md.
fn argon2id_key(password: &[u8], salt: &[u8]) -> [u8; 32] {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(65_536, 3, 1, Some(32)).expect("valid argon2 params");
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    a.hash_password_into(password, salt, &mut out)
        .expect("argon2id derivation");
    out
}

/// Network topology for a chat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopologyKind {
    /// Each peer hosts its own onion; messages flow peer-to-peer.
    P2P,
    /// One onion relays (IRC-like hub); relay sees ciphertext only.
    Hub,
    /// Hub for rendezvous; messages flow peer-to-peer.
    Hybrid,
}

impl TopologyKind {
    fn tag(self) -> u8 {
        match self {
            TopologyKind::P2P => 0,
            TopologyKind::Hub => 1,
            TopologyKind::Hybrid => 2,
        }
    }
    fn from_tag(t: u8) -> Result<Self> {
        Ok(match t {
            0 => TopologyKind::P2P,
            1 => TopologyKind::Hub,
            2 => TopologyKind::Hybrid,
            _ => return Err(CoreError::Malformed("topology tag")),
        })
    }
}

/// Onion-service persistence mode (meaningful for Hub/Hybrid).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Persistence {
    /// Fresh onion key per session.
    Ephemeral,
    /// Stable onion that survives restarts.
    Persistent,
}

impl Persistence {
    fn tag(self) -> u8 {
        match self {
            Persistence::Ephemeral => 0,
            Persistence::Persistent => 1,
        }
    }
    fn from_tag(t: u8) -> Result<Self> {
        Ok(match t {
            0 => Persistence::Ephemeral,
            1 => Persistence::Persistent,
            _ => return Err(CoreError::Malformed("persistence tag")),
        })
    }
}

/// The full, shareable chat descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatDescriptor {
    pub version: u16,
    pub topology: TopologyKind,
    pub persistence: Persistence,
    pub suite_id: String,
    pub suite_params: Vec<u8>,
    /// Endpoint(s): the hub for Hub/Hybrid, or the inviter's rendezvous onion.
    pub endpoints: Vec<String>,
    /// One-time pre-shared secret authenticating first contact (32 bytes).
    pub invite_token: Vec<u8>,
    /// Initial channel name.
    pub channel: String,
    /// Whether this is a TreeKEM group chat (host coordinates membership).
    pub group: bool,
    /// Optional channel classification marking/policy (advisory). Present only
    /// for marked channels; consumer builds leave it `None`.
    pub channel_marking: Option<crate::marking::Marking>,
    /// Per-chat policy (advisory display) for how a lower-tier self-declared name
    /// that collides with a verified one is shown. v2+; a v1 invite decodes with
    /// the default (`SignalStyle`). See [`crate::nametrust::NameTrustPolicy`].
    pub name_trust_policy: crate::nametrust::NameTrustPolicy,
    /// SUB-SPEC B (v3+): the group's DISPLAY policy — surface isolated (unlinked)
    /// identities with a caveat. Controls only how THIS group renders unproven
    /// identities; never compels a member's disclosure. v1/v2 default false.
    pub group_display_amplify_isolated: bool,
    /// SUB-SPEC B (v3+): an optional access predicate — only parties satisfying it
    /// (via a Backend-0 claim) are admitted. v1/v2 default `None`.
    pub access_predicate: Option<crate::linkage::Predicate>,
    /// SECURITY-AUDIT F-16 (v4+): length-bucket step in bytes for group messages. When
    /// `Some(step)`, every group message plaintext is padded to a multiple of `step`
    /// before the AEAD, so a non-member relay / observer sees quantized ciphertext
    /// sizes, not exact lengths. `None` = off (v1-v3 default; unpadded, back-compat).
    /// All members read this from the shared invite, so they agree.
    pub message_padding: Option<u32>,
    /// SUB-SPEC C (v5+): the chat's baseline vouch policy (eligibility + weighting +
    /// threshold + freshness window). Display-only — NEVER gates access (invariant 2).
    /// v1-v4 invites default to `VouchPolicy::default()` (vouching off → never tinted).
    pub vouch_policy: crate::vouch::VouchPolicy,
    /// SUB-SPEC D2 (v6+): if this chat was promoted from ephemeral, the successor's
    /// target tier + stable onion, so a rejoining member reconnects to the persistent
    /// room. `None` for an un-promoted (or v1-v5) chat.
    pub promotion: Option<PromotionMeta>,
    /// SECURITY-AUDIT F-25 (v7+): the chat REQUIRES an anonymizing transport
    /// (Tor/Nym) — a joiner must never fall back to clearnet TCP. The flag is
    /// folded into [`Self::derive_root`] when set, so a man-in-the-middle who
    /// strips the `.onion` (or flips this flag) to force a downgrade produces a
    /// different root and fails the handshake closed. v1-v6 invites default
    /// `false`. Set at creation (not late-bound like the onion endpoint), so both
    /// sides agree on the root.
    pub require_anon: bool,
    /// Onyx H-1 (v8+): the group host's committer (leaf-0) ML-DSA-87 signing
    /// public key, as `IdentityPublic` bytes. This is the joiner's INDEPENDENT
    /// trust anchor for the TreeKEM Welcome: `join_with_welcome` verifies the
    /// Welcome's embedded commit signature against this key, so an invite-holding
    /// relay hop cannot seed a joiner into a self-consistent fake group (the PoPs
    /// in a Welcome prove key *ownership*, not group *membership*). Required for a
    /// group invite (`group == true`); `None` for a pairwise invite. Set at group
    /// creation from the host's own leaf key. v1-v7 group invites decode with
    /// `None` and are rejected on the join path (fail-closed) — re-issue as v8+.
    pub host_committer_key: Option<Vec<u8>>,
    /// Augmented-PAKE registration salt (v9+), carried in the invite. The draft
    /// (§8.1.1.2) allows the salt to travel in plain text, and the client needs it
    /// before its first `OquakePlusStd`/`CpaceOquakePlus` message. `None` ⇒ derive it
    /// deterministically from the invite token (see [`Self::oquakeplus_salt`]); `Some`
    /// ⇒ use this explicit salt, which lets a host register a verifier under a RANDOM
    /// salt (draft-recommended) or a salt chosen by a cross-implementation registrar.
    /// Ignored for non-augmented modes. It is NOT secret.
    pub oquakeplus_salt_override: Option<[u8; 32]>,
    /// Optional out-of-band channel password. **In-memory only — never encoded
    /// into the invite URI.** When set, it is folded into [`Self::derive_root`]
    /// via Argon2id, so both the invite token *and* the password are required to
    /// join (a password-gated channel). Set it on both sides out of band.
    pub password: Option<ChannelPassword>,
    /// How [`Self::password`] authenticates (Onyx L-1 / plan 0008). **In-memory only —
    /// never encoded into the invite URI**, paired with the password out of band.
    /// Defaults to [`PasswordMode::Argon2Fold`] (the stable, legacy fold).
    pub password_mode: PasswordMode,
}

impl ChatDescriptor {
    /// Build a descriptor with a freshly generated 32-byte invite token.
    pub fn new(
        topology: TopologyKind,
        persistence: Persistence,
        suite_id: impl Into<String>,
        endpoints: Vec<String>,
        channel: impl Into<String>,
    ) -> Self {
        let mut invite_token = vec![0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut invite_token);
        Self {
            version: DESCRIPTOR_VERSION,
            topology,
            persistence,
            suite_id: suite_id.into(),
            suite_params: Vec::new(),
            endpoints,
            invite_token,
            channel: channel.into(),
            group: false,
            channel_marking: None,
            name_trust_policy: crate::nametrust::NameTrustPolicy::default(),
            group_display_amplify_isolated: false,
            access_predicate: None,
            message_padding: None,
            vouch_policy: crate::vouch::VouchPolicy::default(),
            promotion: None,
            require_anon: false,
            host_committer_key: None,
            oquakeplus_salt_override: None,
            password: None,
            password_mode: PasswordMode::default(),
        }
    }

    /// Set (or clear) the group host committer anchor (Onyx H-1). Chainable; set at
    /// group creation from the host's leaf-0 signing public key bytes.
    pub fn with_host_committer_key(mut self, key: Option<Vec<u8>>) -> Self {
        self.host_committer_key = key;
        self
    }

    /// Mark this chat as requiring an anonymizing transport (Tor/Nym); a joiner
    /// must refuse a clearnet-TCP fallback (SECURITY-AUDIT F-25). Chainable.
    /// Set (or clear) an explicit augmented-PAKE registration salt carried in the invite
    /// (v9+). `None` keeps the deterministic invite-token-derived salt. Use `Some(random(32))`
    /// to register the host verifier under a fresh random salt (draft §8.1.1.2). Chainable.
    pub fn with_oquakeplus_salt(mut self, salt: Option<[u8; 32]>) -> Self {
        self.oquakeplus_salt_override = salt;
        self
    }

    pub fn with_require_anon(mut self, require: bool) -> Self {
        self.require_anon = require;
        self
    }

    /// Set (or clear) the out-of-band channel password. Chainable.
    pub fn with_password(mut self, password: Option<ChannelPassword>) -> Self {
        self.password = password;
        self
    }

    /// Select how the channel password authenticates (Onyx L-1 / plan 0008). Chainable;
    /// set out of band on both sides alongside the password. Defaults to
    /// [`PasswordMode::Argon2Fold`].
    pub fn with_password_mode(mut self, mode: PasswordMode) -> Self {
        self.password_mode = mode;
        self
    }

    /// EXPERIMENTAL (feature `pq-pake`): derive the OQUAKE+ password-derived key `prk`
    /// from the channel password via the memory-hard [`argon2id_key`] KSF, bound to the
    /// invite token (so the same password in different chats yields unlinkable prks).
    /// Returns `None` if there is no password or the mode is not [`PasswordMode::OquakePlus`].
    /// The caller feeds this into `talkrypt_crypto::oquake` to run the PAKE; it never
    /// touches the session root, so no password-derived value is offline-testable.
    #[cfg(feature = "pq-pake")]
    pub fn oquake_prk(&self) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        if !self.password_mode.is_pake() {
            return None;
        }
        let pw = self.password.as_ref()?;
        // Domain-separate from the Argon2Fold root derivation by salting with a label
        // alongside the invite token.
        let mut salt = Vec::with_capacity(self.invite_token.len() + 16);
        salt.extend_from_slice(&self.invite_token);
        salt.extend_from_slice(b"oquake-prk-v1");
        Some(zeroize::Zeroizing::new(argon2id_key(pw.0.as_bytes(), &salt)))
    }

    /// EXPERIMENTAL (feature `pq-pake`): the augmented OQUAKE+ (`OquakePlusStd`/`CpaceOquakePlus`)
    /// registration `salt`. If an explicit salt is carried in the invite
    /// ([`Self::oquakeplus_salt_override`], v9+) it is used verbatim — this is what lets a host
    /// register a verifier under a RANDOM salt (draft §8.1.1.2) or a cross-implementation
    /// registrar's salt. Otherwise it is derived deterministically from the invite token so both
    /// peers agree without carrying it. The KSF inside `oquake_plus::gen_verifier_material`
    /// consumes it; it is NOT secret.
    #[cfg(feature = "pq-pake")]
    pub(crate) fn oquakeplus_salt(&self) -> [u8; 32] {
        if let Some(salt) = self.oquakeplus_salt_override {
            return salt;
        }
        let mut out = [0u8; 32];
        talkrypt_crypto::kdf::mac_kdf(&self.invite_token, b"oquakeplus-salt", b"v1", &mut out);
        out
    }

    /// EXPERIMENTAL (feature `pq-pake`): the raw channel password bytes (the PRS the augmented
    /// OQUAKE+ KSF stretches). `None` if the channel has no password. Distinct from
    /// [`Self::oquake_prk`], which pre-stretches with argon2id for the symmetric modes; the
    /// augmented mode does its own KSF inside `gen_verifier_material`, so it needs the raw PRS.
    #[cfg(feature = "pq-pake")]
    pub(crate) fn raw_password(&self) -> Option<&[u8]> {
        self.password.as_ref().map(|p| p.0.as_bytes())
    }

    /// The effective suite id: the stated one, or the protocol default
    /// (PQ-pure) when the descriptor leaves it blank. Posture is **optional** in
    /// an invite — a minimal/private invite need not state it; absent means the
    /// fixed protocol default so two peers still agree (and nothing extra is
    /// carried even in the private invite).
    pub fn resolved_suite_id(&self) -> &str {
        if self.suite_id.is_empty() {
            talkrypt_crypto::DEFAULT_SUITE_ID
        } else {
            &self.suite_id
        }
    }

    /// This chat's **scheme fingerprint** (SHA3-256 over the resolved suite id +
    /// params). A receiver can only participate if it has a registered scheme
    /// with this fingerprint. Also the value carried in (always-encrypted)
    /// beacons.
    pub fn scheme_hash(&self) -> [u8; talkrypt_crypto::SCHEME_HASH_LEN] {
        talkrypt_crypto::scheme_hash(self.resolved_suite_id(), &self.suite_params)
    }

    /// Derive the initial session root key from the invite token, bound to the
    /// resolved suite id. Both peers compute the same value — and because the
    /// suite id encodes the KEM posture, a posture mismatch yields a different
    /// root and the handshake fails closed.
    pub fn derive_root(&self) -> [u8; 32] {
        // Keyed by the secret invite token; the full SCHEME FINGERPRINT (resolved
        // suite id ‖ suite_params, SHA3-256 via `scheme_hash`) as the domain label.
        // L3-03: binding the whole scheme — not just the suite id — makes a MITM
        // downgrade of `suite_params` (e.g. weaker padding/scheme options) change the
        // root, so the handshake fails *because the roots differ* (tamper-evident),
        // not merely because a registry lookup misses. KMAC256 under SHA-3,
        // HKDF-HMAC-SHA384 under cnsa-sha2.
        let mut base = [0u8; 32];
        talkrypt_crypto::kdf::mac_kdf(
            &self.invite_token,
            ROOT_SALT,
            &self.scheme_hash(),
            &mut base,
        );
        // F-25: when the chat requires an anonymizing transport, bind that policy
        // into the root. Only applied when set, so a non-anon invite's root is
        // byte-identical to pre-v7 (no interop break); an anon invite whose flag or
        // onion a MITM alters derives a different root and fails the handshake.
        if self.require_anon {
            let mut a = [0u8; 32];
            talkrypt_crypto::kdf::mac_kdf(&base, ANON_ROOT_SALT, b"require-anon", &mut a);
            base = a;
        }
        // Any PAKE mode (plan 0008/0009): the password authenticates via the PAKE in the
        // handshake, NOT by folding into the root — so a PAKE channel's root is the
        // token/anon base, carrying NO offline-testable password material. The PAKE key is
        // mixed into the session root inside the handshake instead.
        if self.password_mode.is_pake() {
            return base;
        }
        match &self.password {
            // Unprotected channel: the invite token alone derives the root.
            None => base,
            // Password-gated channel: fold an Argon2id(password) key in as the
            // KDF key over the token-derived base. Without the password, the
            // base differs, so an invite-only holder fails the handshake closed.
            // The password itself is never transmitted — only the ability to
            // derive this root proves knowledge of it.
            Some(pw) => {
                let pw_key = argon2id_key(pw.0.as_bytes(), &self.invite_token);
                let mut out = [0u8; 32];
                talkrypt_crypto::kdf::mac_kdf(&pw_key, PW_ROOT_SALT, &base, &mut out);
                out
            }
        }
    }

    fn encode_bytes(&self) -> Vec<u8> {
        let mut w = talkrypt_wire::Writer::new();
        w.put_u32(self.version as u32);
        w.put_u8(self.topology.tag());
        w.put_u8(self.persistence.tag());
        w.put_bytes(self.suite_id.as_bytes());
        w.put_bytes(&self.suite_params);
        w.put_u32(self.endpoints.len() as u32);
        for e in &self.endpoints {
            w.put_bytes(e.as_bytes());
        }
        w.put_bytes(&self.invite_token);
        w.put_bytes(self.channel.as_bytes());
        w.put_u8(self.group as u8);
        crate::marking::put_opt(&mut w, &self.channel_marking);
        // v2+: per-chat name trust policy (advisory display). Appended last so a
        // v1 reader that stops after channel_marking is unaffected — and ONLY when
        // this descriptor is itself v2+. Writing it for a parsed v1 descriptor would
        // append a trailing byte that the v1 decode path (which never reads it) then
        // rejects in `r.finish()`, breaking re-encode->re-parse round-trip. A v1
        // descriptor predates this field, so its policy is always the default.
        if self.version >= 2 {
            w.put_u8(self.name_trust_policy.tag());
        }
        // v3+: SUB-SPEC B group display policy + optional access predicate. Written
        // ONLY when this descriptor is v3+ (same round-trip discipline as v2).
        if self.version >= 3 {
            w.put_u8(self.group_display_amplify_isolated as u8);
            match &self.access_predicate {
                Some(pr) => {
                    w.put_u8(1);
                    w.put_bytes(&pr.encode());
                }
                None => w.put_u8(0),
            }
        }
        // v4+: SECURITY-AUDIT F-16 message-padding bucket (0 = off). Written ONLY when
        // this descriptor is v4+ (same round-trip discipline as v2/v3).
        if self.version >= 4 {
            w.put_u32(self.message_padding.unwrap_or(0));
        }
        // v5+: SUB-SPEC C chat vouch policy. Appended after F-16, read only at v5+
        // (a parsed v4 must re-encode equal — strictly append-only).
        if self.version >= 5 {
            w.put_bytes(&self.vouch_policy.encode());
        }
        // v6+: SUB-SPEC D2 promotion successor metadata (append-only after vouch_policy;
        // MUST match the decode order below).
        if self.version >= 6 {
            match &self.promotion {
                None => w.put_u8(0),
                Some(m) => {
                    w.put_u8(1);
                    w.put_u8(m.tier);
                    w.put_bytes(m.onion.as_bytes());
                }
            }
        }
        // v7+: F-25 require-anonymizing-transport flag (append-only after promotion).
        if self.version >= 7 {
            w.put_u8(self.require_anon as u8);
        }
        // v8+: Onyx H-1 host committer anchor (append-only after require_anon).
        // 0 = absent (pairwise), 1 = present (group) followed by the key bytes.
        if self.version >= 8 {
            match &self.host_committer_key {
                None => w.put_u8(0),
                Some(k) => {
                    w.put_u8(1);
                    w.put_bytes(k);
                }
            }
        }
        // v9+: augmented-PAKE registration salt (append-only after host_committer_key).
        // 0 = absent (derive from the invite token), 1 = present followed by 32 salt bytes.
        if self.version >= 9 {
            match &self.oquakeplus_salt_override {
                None => w.put_u8(0),
                Some(salt) => {
                    w.put_u8(1);
                    w.put_bytes(salt);
                }
            }
        }
        w.into_vec()
    }

    fn decode_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = talkrypt_wire::Reader::new(bytes);
        // Onyx L-5: the version is a u32 on the wire; reject anything that would not
        // round-trip through the u16 field BEFORE truncating (else e.g. 0x10001 would
        // alias to v1 and slip past the `> DESCRIPTOR_VERSION` check below).
        let version_u32 = r.get_u32()?;
        if version_u32 == 0 || version_u32 > DESCRIPTOR_VERSION as u32 {
            return Err(CoreError::UnsupportedVersion(version_u32 as u16));
        }
        let version = version_u32 as u16;
        let topology = TopologyKind::from_tag(r.get_u8()?)?;
        let persistence = Persistence::from_tag(r.get_u8()?)?;
        let suite_id = string(r.get_bytes()?)?;
        let suite_params = r.get_vec()?;
        let n = r.get_u32()? as usize;
        if n > 1024 {
            return Err(CoreError::Malformed("too many endpoints"));
        }
        let mut endpoints = Vec::with_capacity(n);
        for _ in 0..n {
            endpoints.push(string(r.get_bytes()?)?);
        }
        let invite_token = r.get_vec()?;
        // Onyx L-5: the invite token is the 32-byte KMAC key for root0; reject any
        // other length rather than keying the root with a short/empty attacker value.
        if invite_token.len() != 32 {
            return Err(CoreError::Malformed("invite token must be 32 bytes"));
        }
        let channel = string(r.get_bytes()?)?;
        let group = r.get_u8()? != 0;
        let channel_marking = crate::marking::get_opt(&mut r)?;
        // v2+ appends the name trust policy; a v1 invite ends here and defaults it.
        let name_trust_policy = if version >= 2 {
            crate::nametrust::NameTrustPolicy::from_tag(r.get_u8()?)
                .ok_or(CoreError::Malformed("name trust policy tag"))?
        } else {
            crate::nametrust::NameTrustPolicy::default()
        };
        // v3+: SUB-SPEC B group display policy + optional access predicate.
        let (group_display_amplify_isolated, access_predicate) = if version >= 3 {
            let amplify = r.get_u8()? != 0;
            let pred = match r.get_u8()? {
                0 => None,
                1 => Some(
                    crate::linkage::Predicate::decode(r.get_bytes()?)
                        .ok_or(CoreError::Malformed("access predicate"))?,
                ),
                _ => return Err(CoreError::Malformed("access predicate flag")),
            };
            (amplify, pred)
        } else {
            (false, None)
        };
        // v4+: F-16 message-padding bucket. 0 (or absent) = off.
        let message_padding = if version >= 4 {
            match r.get_u32()? {
                0 => None,
                step => Some(step),
            }
        } else {
            None
        };
        // v5+: SUB-SPEC C chat vouch policy; v1-v4 default to vouching off.
        let vouch_policy = if version >= 5 {
            crate::vouch::VouchPolicy::decode(r.get_bytes()?)
                .ok_or(CoreError::Malformed("vouch policy"))?
        } else {
            crate::vouch::VouchPolicy::default()
        };
        // v6+: SUB-SPEC D2 promotion successor metadata (0 = none, 1 = present).
        let promotion = if version >= 6 {
            match r.get_u8()? {
                0 => None,
                1 => {
                    let tier = r.get_u8()?;
                    let onion = string(r.get_bytes()?)?;
                    Some(PromotionMeta { tier, onion })
                }
                _ => return Err(CoreError::Malformed("promotion flag")),
            }
        } else {
            None
        };
        let require_anon = if version >= 7 {
            r.get_u8()? != 0
        } else {
            false
        };
        // v8+: Onyx H-1 host committer anchor (0 = absent, 1 = present + key bytes).
        let host_committer_key = if version >= 8 {
            match r.get_u8()? {
                0 => None,
                1 => Some(r.get_vec()?),
                _ => return Err(CoreError::Malformed("host committer key flag")),
            }
        } else {
            None
        };
        // v9+: augmented-PAKE registration salt (0 = absent, 1 = present + 32 bytes).
        let oquakeplus_salt_override = if version >= 9 {
            match r.get_u8()? {
                0 => None,
                1 => {
                    let b = r.get_bytes()?;
                    if b.len() != 32 {
                        return Err(CoreError::Malformed("oquakeplus salt must be 32 bytes"));
                    }
                    Some(<[u8; 32]>::try_from(b).unwrap())
                }
                _ => return Err(CoreError::Malformed("oquakeplus salt flag")),
            }
        } else {
            None
        };
        r.finish()
            .map_err(|_| CoreError::Malformed("trailing descriptor bytes"))?;
        Ok(Self {
            version,
            topology,
            persistence,
            suite_id,
            suite_params,
            endpoints,
            invite_token,
            channel,
            group,
            channel_marking,
            name_trust_policy,
            group_display_amplify_isolated,
            access_predicate,
            message_padding,
            vouch_policy,
            promotion,
            require_anon,
            host_committer_key,
            oquakeplus_salt_override,
            // The password is out-of-band; a parsed invite never carries it.
            password: None,
            password_mode: PasswordMode::default(),
        })
    }

    /// Encode to a `talkrypt://<base32>` URI.
    pub fn to_uri(&self) -> String {
        format!("{}{}", URI_SCHEME, b32::encode(&self.encode_bytes()))
    }

    /// Parse a `talkrypt://` URI back into a descriptor.
    pub fn from_uri(uri: &str) -> Result<Self> {
        let body = uri
            .strip_prefix(URI_SCHEME)
            .ok_or(CoreError::Malformed("missing talkrypt:// scheme"))?;
        let bytes = b32::decode(body.trim()).ok_or(CoreError::Malformed("bad base32"))?;
        Self::decode_bytes(&bytes)
    }
}

fn string(b: &[u8]) -> Result<String> {
    String::from_utf8(b.to_vec()).map_err(|_| CoreError::Malformed("invalid utf-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ChatDescriptor {
        ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Persistent,
            talkrypt_crypto::DEFAULT_SUITE_ID,
            vec!["abcdefghij.onion".into()],
            "#general",
        )
    }

    #[test]
    fn uri_roundtrip() {
        let d = sample();
        let uri = d.to_uri();
        assert!(uri.starts_with(URI_SCHEME));
        let d2 = ChatDescriptor::from_uri(&uri).unwrap();
        assert_eq!(d, d2);
    }

    #[test]
    fn both_sides_derive_same_root() {
        let d = sample();
        let d2 = ChatDescriptor::from_uri(&d.to_uri()).unwrap();
        assert_eq!(d.derive_root(), d2.derive_root());
    }

    #[test]
    fn different_tokens_give_different_roots() {
        let a = sample();
        let b = sample(); // fresh random invite token
        assert_ne!(a.invite_token, b.invite_token);
        assert_ne!(a.derive_root(), b.derive_root());
    }

    #[test]
    fn invite_token_is_32_bytes() {
        assert_eq!(sample().invite_token.len(), 32);
    }

    #[test]
    fn blank_suite_id_resolves_to_default() {
        let mut d = sample();
        d.suite_id = String::new();
        assert_eq!(d.resolved_suite_id(), talkrypt_crypto::DEFAULT_SUITE_ID);
        // A blank-posture invite and an explicit-default invite derive the same
        // root (so they interoperate) and share a scheme fingerprint.
        let mut explicit = d.clone();
        explicit.suite_id = talkrypt_crypto::DEFAULT_SUITE_ID.to_string();
        assert_eq!(d.derive_root(), explicit.derive_root());
        assert_eq!(d.scheme_hash(), explicit.scheme_hash());
    }

    #[test]
    fn distinct_postures_have_distinct_scheme_hashes_and_roots() {
        let mut hybrid = sample();
        hybrid.suite_id = talkrypt_crypto::dr_suite_id(talkrypt_crypto::KemProfile::hybrid());
        let mut pure = hybrid.clone();
        pure.suite_id = talkrypt_crypto::dr_suite_id(talkrypt_crypto::KemProfile::pq_pure());
        // Same invite token, different posture → different fingerprint and a
        // different root, so a posture mismatch fails closed.
        assert_ne!(hybrid.scheme_hash(), pure.scheme_hash());
        assert_ne!(hybrid.derive_root(), pure.derive_root());
    }

    #[test]
    fn password_gates_the_root_and_must_match() {
        let base = sample();
        // Same invite token; only the password differs.
        let no_pw = base.clone();
        let pw = base.clone().with_password(Some(ChannelPassword::new("hunter2")));
        // Invite-only (no password) derives a DIFFERENT root than the gated one,
        // so leaking the URI without the password doesn't grant access.
        assert_ne!(no_pw.derive_root(), pw.derive_root());
        // Matching password on both sides → same root (they can talk).
        let pw2 = base.clone().with_password(Some(ChannelPassword::new("hunter2")));
        assert_eq!(pw.derive_root(), pw2.derive_root());
        // Wrong password → different root → handshake fails closed.
        let wrong = base.with_password(Some(ChannelPassword::new("nope")));
        assert_ne!(pw.derive_root(), wrong.derive_root());
    }

    #[test]
    fn password_mode_defaults_to_argon2_fold_and_is_runtime_only() {
        let d = sample().with_password(Some(ChannelPassword::new("pw")));
        assert_eq!(d.password_mode, PasswordMode::Argon2Fold);
        // The mode is never encoded, so selecting OquakePlus does not change the wire
        // bytes — the v8 known-stable state is preserved.
        let oq = d.clone().with_password_mode(PasswordMode::OquakePlus);
        assert_eq!(d.encode_bytes(), oq.encode_bytes());
    }

    #[cfg(feature = "pq-pake")]
    #[test]
    fn oquake_prk_only_in_oquake_mode_and_binds_token() {
        let base = sample().with_password(Some(ChannelPassword::new("hunter2")));
        // Argon2Fold (default) and no-password both yield no prk.
        assert!(base.oquake_prk().is_none());
        assert!(sample().with_password_mode(PasswordMode::OquakePlus).oquake_prk().is_none());

        let a = base.clone().with_password_mode(PasswordMode::OquakePlus);
        let prk_a = a.oquake_prk().expect("prk in OquakePlus with a password");
        // Deterministic for the same (password, token, mode).
        let prk_a2 = a.clone().oquake_prk().unwrap();
        assert_eq!(*prk_a, *prk_a2);
        // Different invite token → unlinkable prk.
        let mut b = a.clone();
        b.invite_token = vec![0x5Au8; 32];
        assert_ne!(*prk_a, *b.oquake_prk().unwrap());
        // A wrong password yields a different prk.
        let wrong = a.with_password(Some(ChannelPassword::new("nope")));
        assert_ne!(*prk_a, *wrong.with_password_mode(PasswordMode::OquakePlus).oquake_prk().unwrap());
    }

    /// Plan 0009 selection seam: the whole PAKE family classifies correctly, every mode
    /// is runtime-only (never on the wire), and `derive_root` omits the Argon2 fold for
    /// EVERY PAKE mode (so the password binds via the PAKE, not the root) — which is why
    /// the engine must fail-closed on an unwired mode (tested in engine::tests).
    #[test]
    fn pake_modes_classify_and_omit_root_fold() {
        use PasswordMode::*;
        for m in [Argon2Fold, OquakePlus, Oquake, OquakePlusStd, CpaceOquake, CpaceOquakePlus] {
            assert_eq!(m.is_pake(), m != Argon2Fold, "{}", m.label());
            assert!(!m.label().is_empty());
        }
        assert!(OquakePlusStd.is_augmented() && CpaceOquakePlus.is_augmented());
        assert!(!Oquake.is_augmented() && !CpaceOquake.is_augmented() && !OquakePlus.is_augmented());
        // Plan 0009 A–F complete: every PasswordMode is now a wired, runtime-supported option.
        for m in [Argon2Fold, OquakePlus, Oquake, OquakePlusStd, CpaceOquake, CpaceOquakePlus] {
            assert!(m.runtime_supported(), "{} must be runtime-supported", m.label());
        }
        // derive_root (same descriptor / same invite token throughout — `sample()` picks a
        // fresh random token each call, so the baseline is derived from `d` itself):
        // Argon2Fold WITH a password FOLDS (differs from the no-password base); every PAKE
        // mode returns the token/anon base (no offline-testable password material).
        let d = sample().with_password(Some(ChannelPassword::new("pw")));
        let base = d.clone().with_password(None).derive_root(); // no-password Argon2Fold = base
        assert_ne!(d.derive_root(), base, "Argon2Fold must fold the password");
        for m in [OquakePlus, Oquake, OquakePlusStd, CpaceOquake, CpaceOquakePlus] {
            assert_eq!(
                d.clone().with_password_mode(m).derive_root(),
                base,
                "{} root must omit the password fold",
                m.label()
            );
        }
    }

    #[test]
    fn f25_require_anon_binds_the_root_and_round_trips() {
        let base = sample();
        let anon = base.clone().with_require_anon(true);
        // The flag is bound into the root: a MITM who flips require_anon (or
        // strips the onion to force a downgrade) derives a different root and
        // fails the handshake closed.
        assert_ne!(base.derive_root(), anon.derive_root());
        // require_anon == false is byte-identical to a descriptor that never had
        // the flag (no interop break for non-anon invites).
        assert_eq!(base.derive_root(), base.clone().with_require_anon(false).derive_root());
        // Both anon sides agree.
        assert_eq!(anon.derive_root(), base.with_require_anon(true).derive_root());
        // The flag round-trips through the v7 invite.
        assert!(ChatDescriptor::from_uri(&anon.to_uri()).unwrap().require_anon);
        assert!(!ChatDescriptor::from_uri(&sample().to_uri()).unwrap().require_anon);
    }

    /// Plan 0009 H: an explicit augmented-PAKE salt (v9) round-trips through the invite, and
    /// its absence keeps the pre-v9 URI byte-identical (no interop break). The salt does NOT
    /// enter the root (it is public registration material), so it must not change `derive_root`.
    #[test]
    fn oquakeplus_salt_override_round_trips() {
        let base = sample();
        // Absent → the v9 block is a single 0 byte; derive_root unchanged vs a descriptor that
        // never had the field, and the carried salt equals the token-derived one.
        assert_eq!(ChatDescriptor::from_uri(&base.to_uri()).unwrap().oquakeplus_salt_override, None);

        let salt = [0x5au8; 32];
        let d = base.clone().with_oquakeplus_salt(Some(salt));
        let back = ChatDescriptor::from_uri(&d.to_uri()).unwrap();
        assert_eq!(back.oquakeplus_salt_override, Some(salt), "explicit salt must round-trip");
        // The salt is NOT folded into the root (it is public, like the token).
        assert_eq!(d.derive_root(), base.derive_root());
    }

    /// The `oquakeplus_salt()` accessor prefers the carried override, else derives from the
    /// token — both peers sharing the descriptor therefore agree on the salt.
    #[cfg(feature = "pq-pake")]
    #[test]
    fn oquakeplus_salt_accessor_prefers_override() {
        let base = sample();
        let derived = base.oquakeplus_salt();
        let salt = [0x42u8; 32];
        let d = base.with_oquakeplus_salt(Some(salt));
        assert_eq!(d.oquakeplus_salt(), salt);
        assert_ne!(derived, salt, "override must differ from the derived salt here");
    }

    #[test]
    fn password_is_never_serialized_into_the_uri() {
        let d = sample().with_password(Some(ChannelPassword::new("topsecret")));
        let uri = d.to_uri();
        let parsed = ChatDescriptor::from_uri(&uri).unwrap();
        // The URI carries no password — a recipient must obtain it out of band.
        assert!(parsed.password.is_none());
        // And so the URI-only parse derives the *unprotected* base root, which
        // differs from the password-gated root.
        assert_ne!(parsed.derive_root(), d.derive_root());
    }

    #[test]
    fn password_debug_is_redacted() {
        let p = ChannelPassword::new("supersecret");
        assert!(!format!("{p:?}").contains("supersecret"));
    }

    #[test]
    fn bad_uri_rejected() {
        assert!(ChatDescriptor::from_uri("http://nope").is_err());
        assert!(ChatDescriptor::from_uri("talkrypt://!!!").is_err());
    }

    #[test]
    fn all_topologies_roundtrip() {
        for topo in [TopologyKind::P2P, TopologyKind::Hub, TopologyKind::Hybrid] {
            let mut d = sample();
            d.topology = topo;
            let d2 = ChatDescriptor::from_uri(&d.to_uri()).unwrap();
            assert_eq!(d2.topology, topo);
        }
    }
}

#[cfg(test)]
mod kat {
    use super::*;

    /// Known-answer vector locking the descriptor wire format (talkrypt-mlspq
    /// wire v2). A canonical descriptor with fixed fields must always produce
    /// this exact `talkrypt://` URI; any change to the field order, tags, or
    /// base32 encoding breaks it.
    #[test]
    fn descriptor_uri_kat() {
        let d = ChatDescriptor {
            version: 2,
            topology: TopologyKind::P2P,
            persistence: Persistence::Ephemeral,
            suite_id: "tk.dr.kat".to_string(),
            suite_params: vec![],
            endpoints: vec![],
            invite_token: vec![0u8; 32],
            channel: "#kat".to_string(),
            group: false,
            channel_marking: None,
            name_trust_policy: crate::nametrust::NameTrustPolicy::SignalStyle,
            group_display_amplify_isolated: false,
            access_predicate: None,
            message_padding: None,
            vouch_policy: crate::vouch::VouchPolicy::default(),
            promotion: None,
            require_anon: false,
            host_committer_key: None,
            oquakeplus_salt_override: None,
            password: None,
            password_mode: PasswordMode::default(),
        };
        assert_eq!(
            d.to_uri(),
            "talkrypt://aaaaaaqaaaaaaaajorvs4zdsfzvwc5aaaaaaaaaaaaaaaaaaeaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaccg23boqaaaaa"
        );
        // And it must round-trip back to the same descriptor.
        assert_eq!(ChatDescriptor::from_uri(&d.to_uri()).unwrap(), d);
    }

    /// v2 carries the per-chat name trust policy; a v1 invite (the frozen v1 KAT
    /// string) still decodes and defaults the policy to `SignalStyle`.
    #[test]
    fn v2_policy_roundtrips_and_v1_defaults() {
        use crate::nametrust::NameTrustPolicy;
        let d = ChatDescriptor {
            version: 2,
            topology: TopologyKind::P2P,
            persistence: Persistence::Ephemeral,
            suite_id: "tk.dr.kat".to_string(),
            suite_params: vec![],
            endpoints: vec![],
            invite_token: vec![0u8; 32],
            channel: "#kat".to_string(),
            group: false,
            channel_marking: None,
            name_trust_policy: NameTrustPolicy::WarnOnCollision,
            group_display_amplify_isolated: false,
            access_predicate: None,
            message_padding: None,
            vouch_policy: crate::vouch::VouchPolicy::default(),
            promotion: None,
            require_anon: false,
            host_committer_key: None,
            oquakeplus_salt_override: None,
            password: None,
            password_mode: PasswordMode::default(),
        };
        let back = ChatDescriptor::from_uri(&d.to_uri()).unwrap();
        assert_eq!(back.name_trust_policy, NameTrustPolicy::WarnOnCollision);
        // The frozen v1 URI still decodes, defaulting to SignalStyle.
        let v1 = ChatDescriptor::from_uri(
            "talkrypt://aaaaaaiaaaaaaaajorvs4zdsfzvwc5aaaaaaaaaaaaaaaaaaeaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaccg23boqaaa",
        )
        .unwrap();
        assert_eq!(v1.name_trust_policy, NameTrustPolicy::SignalStyle);
        assert_eq!(v1.version, 1);
        // Regression (fuzzer descriptor_parser round-trip panic): re-encoding a
        // PARSED v1 descriptor must produce a URI that parses back to an equal
        // value. encode must NOT append the v2 policy byte for a v1 descriptor,
        // else the v1 decode path rejects the trailing byte in `finish()`.
        let v1_reparsed = ChatDescriptor::from_uri(&v1.to_uri())
            .expect("a re-encoded v1 descriptor must still parse");
        assert_eq!(v1, v1_reparsed, "v1 descriptor must round-trip through re-encode");
        assert_eq!(v1_reparsed.version, 1, "re-encode preserves the v1 version");
    }

    /// v4 (SUB-SPEC C) carries the chat vouch policy; it round-trips, and a parsed v3
    /// descriptor re-encodes/re-parses equal (the fuzz-caught round-trip guard, across
    /// the v3->v4 boundary). A v1 invite still decodes with vouching defaulted OFF.
    #[test]
    fn v4_vouch_policy_roundtrips_and_v3_defaults() {
        use crate::vouch::{Threshold, VoucherEligibility, VouchPolicy, VouchWeighting};
        let mut d = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            "tk.dr.kat",
            vec![],
            "#v4",
        );
        d.vouch_policy = VouchPolicy {
            eligibility: VoucherEligibility::ContactsOfViewer,
            weighting: VouchWeighting { friend: 5, contact: 3, stranger: 1 },
            threshold: Threshold::Percent(60),
            freshness_interval_rounds: 32,
        };
        let back = ChatDescriptor::from_uri(&d.to_uri()).unwrap();
        assert_eq!(back.vouch_policy, d.vouch_policy);
        assert_eq!(back, d, "v4 descriptor round-trips");

        // The frozen v1 URI still decodes with vouching defaulted OFF.
        let v1 = ChatDescriptor::from_uri(
            "talkrypt://aaaaaaiaaaaaaaajorvs4zdsfzvwc5aaaaaaaaaaaaaaaaaaeaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaccg23boqaaa",
        )
        .unwrap();
        assert_eq!(v1.vouch_policy, VouchPolicy::default());
        // A parsed v3 descriptor must re-encode/re-parse equal (no trailing v4 bytes).
        let mut v3 = ChatDescriptor::new(TopologyKind::P2P, Persistence::Ephemeral, "tk.dr.kat", vec![], "#c");
        v3.version = 3;
        let v3_reparsed = ChatDescriptor::from_uri(&v3.to_uri()).expect("v3 re-encode parses");
        assert_eq!(v3, v3_reparsed);
        assert_eq!(v3_reparsed.version, 3);
    }

    /// v3 (SUB-SPEC B) carries the group display policy + optional access predicate;
    /// they round-trip, and a parsed v2 descriptor re-encodes/re-parses equal (the
    /// fuzz-caught round-trip guard, now across the v2->v3 boundary).
    #[test]
    fn v3_fields_roundtrip_and_v2_defaults() {
        use crate::linkage::Predicate;
        let mut d = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            "tk.dr.kat",
            vec![],
            "#v3",
        );
        d.group_display_amplify_isolated = true;
        d.access_predicate = Some(Predicate::LinkedToAccount { account_fp: [7u8; 48] });
        let back = ChatDescriptor::from_uri(&d.to_uri()).unwrap();
        assert!(back.group_display_amplify_isolated);
        assert_eq!(back.access_predicate, Some(Predicate::LinkedToAccount { account_fp: [7u8; 48] }));
        assert_eq!(back, d, "v3 descriptor round-trips");

        // The frozen v1 URI still decodes with v3 fields defaulted.
        let v1 = ChatDescriptor::from_uri(
            "talkrypt://aaaaaaiaaaaaaaajorvs4zdsfzvwc5aaaaaaaaaaaaaaaaaaeaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaccg23boqaaa",
        )
        .unwrap();
        assert!(!v1.group_display_amplify_isolated);
        assert!(v1.access_predicate.is_none());
        // A parsed v2 descriptor must re-encode/re-parse equal (no trailing v3 bytes).
        let mut v2 = ChatDescriptor::new(TopologyKind::P2P, Persistence::Ephemeral, "tk.dr.kat", vec![], "#c");
        v2.version = 2;
        let v2_reparsed = ChatDescriptor::from_uri(&v2.to_uri()).expect("v2 re-encode parses");
        assert_eq!(v2, v2_reparsed);
        assert_eq!(v2_reparsed.version, 2);
    }

    /// v4 (SECURITY-AUDIT F-16) carries the message-padding bucket; it round-trips,
    /// a parsed v3 re-encodes/re-parses equal (no trailing v4 bytes), and a v1 invite
    /// still decodes with padding OFF.
    #[test]
    fn v4_message_padding_roundtrips_and_v3_defaults() {
        let mut d = ChatDescriptor::new(TopologyKind::P2P, Persistence::Ephemeral, "tk.dr.kat", vec![], "#v4");
        d.message_padding = Some(256);
        let back = ChatDescriptor::from_uri(&d.to_uri()).unwrap();
        assert_eq!(back.message_padding, Some(256));
        assert_eq!(back, d, "v4 descriptor round-trips");

        // A genuine v1 descriptor (built programmatically, not a trusted magic
        // constant) decodes with padding defaulted OFF — a v1 invite predates the
        // field, so it can never carry padding.
        let mut v1 = ChatDescriptor::new(TopologyKind::P2P, Persistence::Ephemeral, "tk.dr.kat", vec![], "#v1");
        v1.version = 1;
        let v1 = ChatDescriptor::from_uri(&v1.to_uri()).unwrap();
        assert_eq!(v1.version, 1);
        assert!(v1.message_padding.is_none());
        // A parsed v3 descriptor must re-encode/re-parse equal (no trailing v4 bytes).
        let mut v3 = ChatDescriptor::new(TopologyKind::P2P, Persistence::Ephemeral, "tk.dr.kat", vec![], "#c");
        v3.version = 3;
        let v3_reparsed = ChatDescriptor::from_uri(&v3.to_uri()).expect("v3 re-encode parses");
        assert_eq!(v3, v3_reparsed);
        assert_eq!(v3_reparsed.version, 3);
    }

    #[test]
    fn v6_promotion_roundtrips_and_v5_defaults() {
        let mut d = ChatDescriptor::new(TopologyKind::Hub, Persistence::Persistent, "tk.dr.kat", vec![], "#v6");
        d.promotion = Some(PromotionMeta { tier: 2, onion: "successor.onion".into() });
        let back = ChatDescriptor::from_uri(&d.to_uri()).unwrap();
        assert_eq!(back.promotion, Some(PromotionMeta { tier: 2, onion: "successor.onion".into() }));
        assert_eq!(back, d, "v6 descriptor round-trips");
        // A parsed v5 descriptor re-encodes equal (no trailing v6 bytes) + defaults promotion.
        let mut v5 = ChatDescriptor::new(TopologyKind::P2P, Persistence::Ephemeral, "tk.dr.kat", vec![], "#v5");
        v5.version = 5;
        let v5_reparsed = ChatDescriptor::from_uri(&v5.to_uri()).expect("v5 re-encode parses");
        assert_eq!(v5_reparsed.version, 5);
        assert!(v5_reparsed.promotion.is_none());
        assert_eq!(v5, v5_reparsed);
    }
}
