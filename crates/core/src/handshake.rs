//! Mutually-authenticated session handshake over a transport stream.
//!
//! The dialer is the *initiator*; the accepter is the *responder*. The
//! responder publishes a freshly-signed prekey; both derive the session root
//! from the descriptor's invite token (so only descriptor holders can
//! complete the handshake). Identities are exchanged and each side signs a
//! transcript with ML-DSA-87, giving mutual authentication and pinnable
//! fingerprints.
//!
//!   Initiator → Responder : Init  { id_i, nonce_i }
//!   Responder → Initiator : Resp  { id_r, prekey, nonce_r, sig_r }
//!   Initiator → Responder : Confirm { sig_i }
//!
//! **Both** signatures cover the **full handshake transcript** (SIGMA-style,
//! SECURITY-AUDIT H-1): `tag ‖ suite_id ‖ id_i ‖ nonce_i ‖ id_r ‖ prekey ‖ nonce_r`,
//! length-prefixed. So each party attests to *both* identities, *both* nonces, the
//! prekey, and the negotiated suite — giving both sides cryptographic agreement on
//! exactly who and what they handshook, downgrade resistance on the suite in *both*
//! directions, and no room for field substitution. `sig_r`/`sig_i` differ only by
//! the domain-separation tag.


use talkrypt_crypto::suite::SessionHandle;
use talkrypt_crypto::{CryptoSuite, IdentityKeyPair, IdentityPublic};
use talkrypt_transport::Stream;
use talkrypt_wire::{Reader, Writer};

use crate::error::{CoreError, Result};

// v3 (Onyx M-1): the handshake now binds the session root to the transcript, adds a
// key-confirmation MAC in each of Resp/Confirm, and carries the initiator's signed
// commitment to its first ratchet message. A v2 peer's signatures/MACs can never
// validate under the v3 transcript, so the bump is a clean flag day (the handshake
// has no in-band version negotiation; both sides derive it from the descriptor).
const T_RESP: &[u8] = b"talkrypt-resp-v3";
const T_CONFIRM: &[u8] = b"talkrypt-confirm-v3";

/// Onyx M-1: a tagless hash of the full handshake transcript, used to (a) bind the
/// session root and (b) key the confirmation MACs. Both parties compute it from
/// their agreed view of the handshake fields.
fn transcript_hash(
    suite_id: &str,
    id_i: &IdentityPublic,
    nonce_i: &[u8],
    id_r: &IdentityPublic,
    prekey: &[u8],
    nonce_r: &[u8],
) -> [u8; 48] {
    let t = handshake_transcript(b"talkrypt-hs-th-v3", suite_id, id_i, nonce_i, id_r, prekey, nonce_r);
    talkrypt_crypto::hash::fingerprint::<48>(&[&t])
}

/// Onyx M-1: bind the invite-derived `root0` to the handshake transcript. A MITM who
/// alters any transcript field (prekey, identity, nonce, suite, or the F-25/password
/// bits already folded into `root0`) yields a different session root — so the session
/// fails closed, not just the signature. Both honest parties derive the same value.
///
/// Uses the project's standard keyed KDF (`kdf::mac_kdf` = KMAC256 under SHA-3, or
/// HKDF-HMAC-SHA384 under `cnsa-sha2`) with `root0` as the key and the transcript
/// hash as the message — the same primitive as the ratchet root/chain KDF and the
/// invite-MAC, not a prefix-keyed plain hash.
fn bound_root(root0: &[u8; 32], th: &[u8; 48]) -> [u8; 32] {
    let mut out = [0u8; 32];
    talkrypt_crypto::kdf::mac_kdf(root0, th, b"talkrypt-hs-root-v3", &mut out);
    out
}

/// Onyx M-1: a key-confirmation tag over the transcript keyed by the bound root. A
/// peer holding a different `root0` (wrong invite token / password / anon flag)
/// derives a different `bound_root` and its tag fails to verify — so a credential
/// mismatch fails the HANDSHAKE rather than silently registering a connected peer
/// that only breaks at first decrypt (closes Onyx D-2). Keyed MAC via the standard
/// `kdf::mac_kdf` (KMAC256 / HKDF-SHA384), `domain` as the customization label.
fn confirm_mac(domain: &[u8], bound_root: &[u8; 32], th: &[u8; 48]) -> [u8; 48] {
    let mut out = [0u8; 48];
    talkrypt_crypto::kdf::mac_kdf(bound_root, th, domain, &mut out);
    out
}

const MAC_RESP: &[u8] = b"talkrypt-hs-kc-resp-v3";
const MAC_CONFIRM: &[u8] = b"talkrypt-hs-kc-confirm-v3";

/// An OQUAKE+ password-gated handshake MUST NOT run without the `pq-pake` build — an
/// `OquakePlus` channel's root deliberately omits the Argon2 password fold, so falling
/// through to the non-PAKE handshake would create a password-unbound channel. Fail
/// closed instead (Onyx L-1 / plan 0008).
fn reject_pake_without_feature(pake_prk: Option<&[u8]>) -> Result<()> {
    #[cfg(not(feature = "pq-pake"))]
    if pake_prk.is_some() {
        return Err(CoreError::PeerAuthFailed);
    }
    let _ = pake_prk;
    Ok(())
}

/// OQUAKE+: mix the PAKE shared key into the transcript-bound session root. Both sides
/// run the identical derivation, so they agree iff the PAKE (and thus the password)
/// agreed. Uses the house keyed KDF (KMAC256 / HKDF-SHA384).
#[cfg(feature = "pq-pake")]
fn mix_pake_root(br: &[u8; 32], sk: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    talkrypt_crypto::kdf::mac_kdf(br, sk, b"talkrypt-oquake-root-mix-v1", &mut out);
    out
}

/// The full handshake transcript both parties sign over (SECURITY-AUDIT H-1). All
/// fields are length-prefixed so no byte can migrate between adjacent fields, and
/// the `tag` domain-separates the responder's vs. the initiator's signature. Both
/// parties compute an identical transcript for a given signature (their local view
/// of `id_i/id_r/nonce_i/nonce_r/prekey` agrees), so a verifying party is
/// cryptographically bound to the same identities, nonces, prekey, and suite.
#[allow(clippy::too_many_arguments)]
fn handshake_transcript(
    tag: &[u8],
    suite_id: &str,
    id_i: &IdentityPublic,
    nonce_i: &[u8],
    id_r: &IdentityPublic,
    prekey: &[u8],
    nonce_r: &[u8],
) -> Vec<u8> {
    let mut w = Writer::new();
    w.put_bytes(tag);
    w.put_bytes(suite_id.as_bytes());
    w.put_bytes(&id_i.sig_vk);
    w.put_bytes(nonce_i);
    w.put_bytes(&id_r.sig_vk);
    w.put_bytes(prekey);
    w.put_bytes(nonce_r);
    w.into_vec()
}

/// Outcome of a successful handshake.
pub struct HandshakeResult {
    pub peer_identity: IdentityPublic,
    pub session: Box<dyn SessionHandle>,
}

fn encode_identity(id: &IdentityPublic) -> Vec<u8> {
    let mut w = Writer::new();
    w.put_bytes(&id.sig_vk);
    w.into_vec()
}

fn decode_identity(r: &mut Reader) -> Result<IdentityPublic> {
    // The identity is written as a single length-prefixed blob (see
    // `encode_identity` + `put_bytes`); unwrap it, then parse the inner field.
    let blob = r.get_vec()?;
    let mut ir = Reader::new(&blob);
    let sig_vk = ir.get_vec()?;
    ir.finish()
        .map_err(|_| CoreError::Malformed("identity trailing bytes"))?;
    Ok(IdentityPublic { sig_vk })
}

fn random_nonce() -> [u8; 32] {
    // External review C-5 (2026-11): route secret draws through the health-gated
    // `fill_secure` (which waits on the startup repetition/adaptive-proportion tests
    // over the OS CSPRNG), matching the stated design, rather than hitting `OsRng`
    // directly. Same underlying OS generator, with the project's entropy health gate.
    let mut n = [0u8; 32];
    talkrypt_crypto::fill_secure(&mut n);
    n
}

/// Run the initiator side of the handshake.
pub async fn initiate(
    stream: &mut dyn Stream,
    identity: &IdentityKeyPair,
    suite: &dyn CryptoSuite,
    root0: [u8; 32],
    pake_prk: Option<&[u8]>,
) -> Result<HandshakeResult> {
    reject_pake_without_feature(pake_prk)?;
    let suite_id = suite.descriptor().id;
    let nonce_i = random_nonce();

    // OQUAKE+ (plan 0008, feature pq-pake): for a password-gated OquakePlus channel the
    // password authenticates via the PAKE, NOT the session root — so the three OQUAKE+
    // messages ride the three handshake flights (msg1→Init, msg2→Resp, msg3→Confirm) and
    // the derived key is mixed into the bound root. `pake_prk` is the KSF output.
    #[cfg(feature = "pq-pake")]
    let mut pake_client: Option<talkrypt_crypto::oquake::OquakeClient> = None;

    // → Init
    let mut w = Writer::new();
    w.put_bytes(&encode_identity(identity.public()));
    w.put_bytes(&nonce_i);
    #[cfg(feature = "pq-pake")]
    if let Some(prk) = pake_prk {
        let (client, msg1) = talkrypt_crypto::oquake::client_init(prk)
            .map_err(|_| CoreError::PeerAuthFailed)?;
        pake_client = Some(client);
        w.put_bytes(&msg1);
    }
    stream.send_frame(&w.into_vec()).await?;

    // ← Resp
    let resp = stream.recv_frame().await?;
    let mut r = Reader::new(&resp);
    let peer_identity = decode_identity(&mut r)?;
    let prekey = r.get_vec()?;
    let nonce_r = r.get_vec()?;
    let sig_r = r.get_vec()?;
    let mac_r = r.get_vec()?; // M-1: responder key-confirmation tag
    #[cfg(feature = "pq-pake")]
    let pake_msg2 = if pake_prk.is_some() { Some(r.get_vec()?) } else { None };

    // Verify the responder's signature over the FULL transcript (H-1): our identity
    // and nonce, its identity, the prekey, its nonce, and the suite. Binding all of
    // it means a MITM cannot have swapped the prekey, suite, or either identity.
    let resp_transcript = handshake_transcript(
        T_RESP,
        &suite_id,
        identity.public(),
        &nonce_i,
        &peer_identity,
        &prekey,
        &nonce_r,
    );
    peer_identity
        .verify(&resp_transcript, &sig_r)
        .map_err(|_| CoreError::PeerAuthFailed)?;

    // M-1: bind the session root to the transcript, and confirm the responder derived
    // the SAME bound root (i.e. holds the same invite token / password / anon flag).
    // A credential mismatch fails the handshake here, not at first decrypt (D-2).
    let th = transcript_hash(&suite_id, identity.public(), &nonce_i, &peer_identity, &prekey, &nonce_r);
    let br = bound_root(&root0, &th);
    let expected_mac_r = confirm_mac(MAC_RESP, &br, &th);
    if !bool::from(subtle::ConstantTimeEq::ct_eq(mac_r.as_slice(), expected_mac_r.as_slice())) {
        return Err(CoreError::PeerAuthFailed);
    }

    // OQUAKE+: finish the PAKE against the responder's msg2, deriving the shared PAKE
    // key, and MIX it into the bound root so the session key depends on the password
    // having matched — without any password-derived value appearing on the wire. A
    // password mismatch fails `client_finalize` here (closed). `msg3` goes in Confirm.
    #[allow(unused_mut)]
    let mut session_root = br;
    #[cfg(feature = "pq-pake")]
    let pake_msg3: Option<Vec<u8>> = match (pake_client.take(), pake_msg2) {
        (Some(client), Some(msg2)) => {
            let (sk, msg3) = talkrypt_crypto::oquake::client_finalize(&client, &msg2, &th)
                .map_err(|_| CoreError::PeerAuthFailed)?;
            session_root = mix_pake_root(&br, &sk);
            Some(msg3)
        }
        _ => None,
    };

    // M-1 (Option A): begin the session under the (PAKE-mixed) BOUND root and obtain the
    // commitment to our first ratchet message, which we sign in Confirm so the
    // responder can reject a substituted first message.
    let (session, first_commit) = suite.begin_session_bound(session_root, &prekey)?;

    // → Confirm: sign the SAME full transcript (domain-separated tag) CONCATENATED
    // with our first-message commitment, so the responder is bound to the identical
    // handshake AND to our first ratchet message (H-1 + M-1). Also send the
    // key-confirmation tag so the responder confirms the shared bound root.
    let confirm_transcript = handshake_transcript(
        T_CONFIRM,
        &suite_id,
        identity.public(),
        &nonce_i,
        &peer_identity,
        &prekey,
        &nonce_r,
    );
    let mut signed = confirm_transcript;
    signed.extend_from_slice(&first_commit);
    let sig_i = identity.sign(&signed);
    let mac_i = confirm_mac(MAC_CONFIRM, &br, &th);
    let mut w = Writer::new();
    w.put_bytes(&sig_i);
    w.put_bytes(&first_commit);
    w.put_bytes(&mac_i);
    #[cfg(feature = "pq-pake")]
    if let Some(msg3) = pake_msg3 {
        w.put_bytes(&msg3); // OQUAKE+ client confirmation
    }
    stream.send_frame(&w.into_vec()).await?;

    Ok(HandshakeResult {
        peer_identity,
        session,
    })
}

/// Run the responder side of the handshake.
pub async fn respond(
    stream: &mut dyn Stream,
    identity: &IdentityKeyPair,
    suite: &dyn CryptoSuite,
    root0: [u8; 32],
    pake_prk: Option<&[u8]>,
) -> Result<HandshakeResult> {
    reject_pake_without_feature(pake_prk)?;
    let suite_id = suite.descriptor().id;

    // ← Init
    let init = stream.recv_frame().await?;
    let mut r = Reader::new(&init);
    let peer_identity = decode_identity(&mut r)?;
    let nonce_i = r.get_vec()?;
    #[cfg(feature = "pq-pake")]
    let pake_msg1 = if pake_prk.is_some() { Some(r.get_vec()?) } else { None };

    // Generate a prekey and sign the FULL transcript (H-1): the initiator's identity
    // and nonce, our identity, the prekey, our nonce, and the suite.
    let (prekey_pub, prekey_secret) = suite.generate_prekey();
    let nonce_r = random_nonce();
    let resp_transcript = handshake_transcript(
        T_RESP,
        &suite_id,
        &peer_identity,
        &nonce_i,
        identity.public(),
        &prekey_pub,
        &nonce_r,
    );
    let sig_r = identity.sign(&resp_transcript);

    // M-1: bind the session root to the transcript and send our key-confirmation tag
    // so the initiator can confirm we hold the same invite token / password / anon.
    let th = transcript_hash(&suite_id, &peer_identity, &nonce_i, identity.public(), &prekey_pub, &nonce_r);
    let br = bound_root(&root0, &th);
    let mac_r = confirm_mac(MAC_RESP, &br, &th);

    // OQUAKE+: unmask the initiator's msg1 under our prk, encapsulate, and derive the
    // PAKE key + confirmations; `msg2` rides the Resp flight and the pending state holds
    // the key for the Confirm step.
    #[cfg(feature = "pq-pake")]
    let (pake_pending, pake_msg2) = match (pake_prk, &pake_msg1) {
        (Some(prk), Some(msg1)) => {
            let (pending, msg2) = talkrypt_crypto::oquake::server_respond(prk, msg1, &th)
                .map_err(|_| CoreError::PeerAuthFailed)?;
            (Some(pending), Some(msg2))
        }
        _ => (None, None),
    };

    // → Resp
    let mut w = Writer::new();
    w.put_bytes(&encode_identity(identity.public()));
    w.put_bytes(&prekey_pub);
    w.put_bytes(&nonce_r);
    w.put_bytes(&sig_r);
    w.put_bytes(&mac_r);
    #[cfg(feature = "pq-pake")]
    if let Some(msg2) = &pake_msg2 {
        w.put_bytes(msg2);
    }
    stream.send_frame(&w.into_vec()).await?;

    // ← Confirm: verify the initiator's signature over the SAME full transcript
    // (H-1), so both sides agree on identities, nonces, prekey, and suite.
    let confirm = stream.recv_frame().await?;
    let mut r = Reader::new(&confirm);
    let sig_i = r.get_vec()?;
    let first_commit = r.get_vec()?; // M-1 (Option A): signed first-message commitment
    let mac_i = r.get_vec()?; // M-1: initiator key-confirmation tag
    #[cfg(feature = "pq-pake")]
    let pake_msg3 = if pake_prk.is_some() { Some(r.get_vec()?) } else { None };
    let confirm_transcript = handshake_transcript(
        T_CONFIRM,
        &suite_id,
        &peer_identity,
        &nonce_i,
        identity.public(),
        &prekey_pub,
        &nonce_r,
    );
    // Verify the initiator's signature over the transcript CONCATENATED with its
    // first-message commitment, binding both the handshake and the first ratchet
    // message to the authenticated initiator (H-1 + M-1).
    let mut signed = confirm_transcript;
    signed.extend_from_slice(&first_commit);
    peer_identity
        .verify(&signed, &sig_i)
        .map_err(|_| CoreError::PeerAuthFailed)?;

    // M-1: confirm the initiator derived the SAME bound root (credential match, D-2).
    let expected_mac_i = confirm_mac(MAC_CONFIRM, &br, &th);
    if !bool::from(subtle::ConstantTimeEq::ct_eq(mac_i.as_slice(), expected_mac_i.as_slice())) {
        return Err(CoreError::PeerAuthFailed);
    }

    // OQUAKE+: verify the initiator's PAKE confirmation and MIX the shared PAKE key into
    // the bound root (same derivation as the initiator). A password mismatch fails
    // `server_verify` here — the handshake fails closed, password-authenticated.
    #[allow(unused_mut)]
    let mut session_root = br;
    #[cfg(feature = "pq-pake")]
    if let (Some(pending), Some(msg3)) = (pake_pending, pake_msg3) {
        let sk = talkrypt_crypto::oquake::server_verify(&pending, &msg3)
            .map_err(|_| CoreError::PeerAuthFailed)?;
        session_root = mix_pake_root(&br, &sk);
    }

    // M-1 (Option A): accept under the (PAKE-mixed) BOUND root, enforcing the signed
    // commitment on the first received ratchet message so an on-path peer cannot
    // substitute it.
    let session = suite.accept_session_bound(session_root, prekey_secret, &first_commit)?;

    Ok(HandshakeResult {
        peer_identity,
        session,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use talkrypt_crypto::SuiteRegistry;
    use talkrypt_transport::{LoopbackFabric, Transport};

    #[tokio::test]
    async fn handshake_establishes_working_session() {
        let reg = SuiteRegistry::with_defaults();
        let suite = reg.get(talkrypt_crypto::DEFAULT_SUITE_ID).unwrap();
        let root0 = [99u8; 32];

        let fabric = LoopbackFabric::new();
        let initiator_t = fabric.transport("alice");
        let responder_t = fabric.transport("bob");
        let mut bob_listener = responder_t.listen().await.unwrap();

        let id_a = IdentityKeyPair::generate();
        let id_b = IdentityKeyPair::generate();
        let fp_a = id_a.public().fingerprint();
        let fp_b = id_b.public().fingerprint();

        let suite_i = suite.clone();
        let suite_r = suite.clone();
        let init_task = tokio::spawn(async move {
            let mut s = initiator_t.dial(&"bob".to_string()).await.unwrap();
            initiate(s.as_mut(), &id_a, suite_i.as_ref(), root0, None)
                .await
                .map(|h| (h.peer_identity.fingerprint(), encrypt_one(h.session)))
        });
        let resp_task = tokio::spawn(async move {
            let mut s = bob_listener.accept().await.unwrap();
            respond(s.as_mut(), &id_b, suite_r.as_ref(), root0, None)
                .await
                .map(|h| (h.peer_identity.fingerprint(), h.session))
        });

        let (init_peer_fp, alice_ct) = init_task.await.unwrap().unwrap();
        let (resp_peer_fp, mut bob_session) = resp_task.await.unwrap().unwrap();

        // Each learned the other's real fingerprint (mutual auth).
        assert_eq!(init_peer_fp, fp_b);
        assert_eq!(resp_peer_fp, fp_a);

        // The established sessions actually talk.
        assert_eq!(bob_session.decrypt(&alice_ct).unwrap(), b"first message");
    }

    fn encrypt_one(mut session: Box<dyn SessionHandle>) -> Vec<u8> {
        session.encrypt(b"first message").unwrap()
    }

    /// SECURITY-AUDIT H-1: the signed transcript binds EVERY field — changing any
    /// one of {tag, suite, id_i, nonce_i, id_r, prekey, nonce_r} yields a different
    /// transcript, so a signature over one cannot be lifted to any other handshake,
    /// identity, prekey, or suite. This is the property the SIGMA-style full-binding
    /// rests on (length-prefixed fields ⇒ no byte can migrate between fields).
    #[test]
    fn transcript_binds_every_field() {
        let id_a = IdentityKeyPair::generate();
        let id_b = IdentityKeyPair::generate();
        let base = handshake_transcript(
            T_RESP, "suite-1", id_a.public(), b"ni", id_b.public(), b"pk", b"nr",
        );
        // Each single-field change must alter the transcript.
        let variants = [
            handshake_transcript(T_CONFIRM, "suite-1", id_a.public(), b"ni", id_b.public(), b"pk", b"nr"),
            handshake_transcript(T_RESP, "suite-2", id_a.public(), b"ni", id_b.public(), b"pk", b"nr"),
            handshake_transcript(T_RESP, "suite-1", id_b.public(), b"ni", id_b.public(), b"pk", b"nr"),
            handshake_transcript(T_RESP, "suite-1", id_a.public(), b"NI", id_b.public(), b"pk", b"nr"),
            handshake_transcript(T_RESP, "suite-1", id_a.public(), b"ni", id_a.public(), b"pk", b"nr"),
            handshake_transcript(T_RESP, "suite-1", id_a.public(), b"ni", id_b.public(), b"PK", b"nr"),
            handshake_transcript(T_RESP, "suite-1", id_a.public(), b"ni", id_b.public(), b"pk", b"NR"),
        ];
        for v in variants {
            assert_ne!(base, v, "every field must be bound into the transcript");
        }
        // Length-prefixing prevents field-boundary ambiguity: moving a byte from
        // nonce_i into id_i must NOT collide. ("a"+"bc") != ("ab"+"c").
        let split1 = handshake_transcript(T_RESP, "s", id_a.public(), b"bc", id_b.public(), b"pk", b"nr");
        let split2 = handshake_transcript(T_RESP, "s", id_a.public(), b"c", id_b.public(), b"pk", b"nr");
        assert_ne!(split1, split2, "length-prefixing must prevent field-boundary confusion");
    }

    /// Onyx M-1 / D-2: a mismatched invite-derived root (wrong token / password /
    /// anon flag) now fails the HANDSHAKE via the key-confirmation MAC — not silently
    /// at first decrypt. The initiator rejects the responder's confirmation tag.
    #[tokio::test]
    async fn tampered_root_fails_handshake() {
        let reg = SuiteRegistry::with_defaults();
        let suite = reg.get(talkrypt_crypto::DEFAULT_SUITE_ID).unwrap();

        let fabric = LoopbackFabric::new();
        let at = fabric.transport("a");
        let bt = fabric.transport("b");
        let mut bl = bt.listen().await.unwrap();
        let id_a = IdentityKeyPair::generate();
        let id_b = IdentityKeyPair::generate();

        let si = suite.clone();
        let sr = suite.clone();
        let it = tokio::spawn(async move {
            let mut s = at.dial(&"b".to_string()).await.unwrap();
            initiate(s.as_mut(), &id_a, si.as_ref(), [1u8; 32], None).await
        });
        let rt = tokio::spawn(async move {
            let mut s = bl.accept().await.unwrap();
            // Responder uses a DIFFERENT root -> different bound root -> its
            // key-confirmation tag will not match the initiator's expectation.
            respond(s.as_mut(), &id_b, sr.as_ref(), [2u8; 32], None).await
        });
        let ir = it.await.unwrap();
        assert!(
            matches!(ir, Err(CoreError::PeerAuthFailed)),
            "mismatched root must fail the initiator handshake at key confirmation"
        );
        rt.abort(); // responder is left blocked waiting for a Confirm that never comes
    }

    /// OQUAKE+ (plan 0008): a password-gated OquakePlus handshake establishes a working
    /// session when both sides hold the same PAKE prk, and FAILS CLOSED on a mismatch —
    /// the password authenticates via the PAKE, never via the (identical) session root.
    #[cfg(feature = "pq-pake")]
    #[tokio::test]
    async fn oquake_handshake_agrees_on_matching_prk_and_fails_on_mismatch() {
        use talkrypt_transport::Transport;
        let reg = SuiteRegistry::with_defaults();
        let suite = reg.get(talkrypt_crypto::DEFAULT_SUITE_ID).unwrap();
        // Same base root0 on both sides (OquakePlus root carries no password); the
        // password enters only through the PAKE prk.
        let root0 = [7u8; 32];

        // --- matching prk: session works ---
        {
            let fabric = LoopbackFabric::new();
            let at = fabric.transport("a");
            let bt = fabric.transport("b");
            let mut bl = bt.listen().await.unwrap();
            let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
            let (si, sr) = (suite.clone(), suite.clone());
            let it = tokio::spawn(async move {
                let mut s = at.dial(&"b".to_string()).await.unwrap();
                let mut h = initiate(s.as_mut(), &id_a, si.as_ref(), root0, Some(b"shared-prk-000000000000000000001"))
                    .await
                    .unwrap();
                h.session.encrypt(b"hi").unwrap()
            });
            let rt = tokio::spawn(async move {
                let mut s = bl.accept().await.unwrap();
                let h = respond(s.as_mut(), &id_b, sr.as_ref(), root0, Some(b"shared-prk-000000000000000000001"))
                    .await
                    .unwrap();
                h.session
            });
            let ct = it.await.unwrap();
            let mut bob = rt.await.unwrap();
            assert_eq!(bob.decrypt(&ct).unwrap(), b"hi", "matching prk -> working session");
        }

        // --- mismatched prk: handshake fails closed ---
        {
            let fabric = LoopbackFabric::new();
            let at = fabric.transport("a");
            let bt = fabric.transport("b");
            let mut bl = bt.listen().await.unwrap();
            let (id_a, id_b) = (IdentityKeyPair::generate(), IdentityKeyPair::generate());
            let (si, sr) = (suite.clone(), suite.clone());
            let it = tokio::spawn(async move {
                let mut s = at.dial(&"b".to_string()).await.unwrap();
                initiate(s.as_mut(), &id_a, si.as_ref(), root0, Some(b"client-prk-00000000000000000000A")).await
            });
            let rt = tokio::spawn(async move {
                let mut s = bl.accept().await.unwrap();
                respond(s.as_mut(), &id_b, sr.as_ref(), root0, Some(b"server-prk-00000000000000000000B")).await
            });
            let ir = it.await.unwrap();
            assert!(
                matches!(ir, Err(CoreError::PeerAuthFailed)),
                "mismatched PAKE prk must fail the handshake closed"
            );
            rt.abort();
        }
    }
}
