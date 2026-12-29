//! OQUAKE+ host-verifier store (plan 0009 increment E2): an **optional, sealed at-rest**
//! store for the augmented-PAKE verifier the host keeps in place of a password.
//!
//! In the augmented modes (`OquakePlusStd`, later `CpaceOquakePlus`) the host is the server:
//! it stores a verifier `(v, pk, kem_blind)` plus the registration `salt`/ids, NOT the
//! password (draft-vos-cfrg-pqpake §8.1). That verifier is password-derived and lets anyone
//! holding it run the server side, so it is sensitive and must be protected at rest — but it
//! is NOT a long-term key, so this store is an OPTIONAL layer (like the other custody
//! backends), off by default. It reuses the project [`crate::seal`] primitive, so the
//! verifier is sealed with the SAME custody factors (passphrase and/or hardware wrapper, and
//! thus the same QROM/L5 baseline) the device already uses for its ML-DSA identity.
//!
//! Zero keys in the repo: nothing here embeds a key; the sealed blob lives on the host's
//! disk, keyed by the host's own custody factors. The chat fingerprint is sealed INTO the
//! record and re-checked on load, so a sealed file copied to another chat's path fails to
//! open as that chat (the `seal` envelope has no external-AAD hook, hence the in-record bind).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use talkrypt_crypto::oquake_plus::{KsfProfile, PcKem, Verifier};
use talkrypt_wire::{Reader, Writer};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::seal::{seal, unseal, KeyWrapper, SealOptions};

const REC_MAGIC: &[u8] = b"TKVFY2"; // v2: adds the PC-KEM tag (v1 was ML-KEM-1024-only)
const SALT_LEN: usize = 32;
const V_LEN: usize = 32;
const KEM_BLIND_LEN: usize = 32;
const VERIFIERS_SUBDIR: &str = "verifiers";

fn profile_tag(p: KsfProfile) -> u8 {
    match p {
        KsfProfile::Draft => 1,
        KsfProfile::Talkrypt => 2,
    }
}
fn profile_from_tag(t: u8) -> Result<KsfProfile> {
    match t {
        1 => Ok(KsfProfile::Draft),
        2 => Ok(KsfProfile::Talkrypt),
        _ => Err(CoreError::Seal("host-verifier: unknown KSF profile tag")),
    }
}

fn kem_tag(k: PcKem) -> u8 {
    match k {
        PcKem::MlKem1024 => 1,
        PcKem::XWing => 2,
    }
}
fn kem_from_tag(t: u8) -> Result<PcKem> {
    match t {
        1 => Ok(PcKem::MlKem1024),
        2 => Ok(PcKem::XWing),
        _ => Err(CoreError::Seal("host-verifier: unknown PC-KEM tag")),
    }
}
/// Expected verifier public-key length for a PC-KEM (ML-KEM-1024 = 1568, X-Wing = 1216).
fn npk(k: PcKem) -> usize {
    match k {
        PcKem::MlKem1024 => 1568,
        PcKem::XWing => 1216,
    }
}

/// A host-side OQUAKE+ registration record: the verifier the host stores in place of the
/// password, plus the registration metadata needed to run the server side (and to re-send
/// the client its `salt`). `chat_fp` binds the record to its chat.
#[derive(Clone)]
pub struct HostVerifierRecord {
    /// Fingerprint of the chat this verifier belongs to (binds the sealed record to a chat).
    pub chat_fp: [u8; 32],
    /// Registration salt (public; the client needs it before its first protocol message).
    pub salt: [u8; SALT_LEN],
    /// Client identifier `U` used at registration.
    pub u: Vec<u8>,
    /// Server identifier `S` used at registration.
    pub s: Vec<u8>,
    /// Verifier-deriving KSF profile (recorded so the host could re-provision if needed).
    pub profile: KsfProfile,
    /// The verifier `(v, pk, kem_blind)` the host feeds to `oquake_plus::respond`.
    pub verifier: Verifier,
}

impl HostVerifierRecord {
    /// Serialize to the plaintext that gets sealed. `v` and `kem_blind` are sensitive, so the
    /// returned buffer is `Zeroizing` and the caller seals it immediately.
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new();
        w.put_bytes(REC_MAGIC);
        w.put_u8(profile_tag(self.profile));
        w.put_u8(kem_tag(self.verifier.kem));
        w.put_bytes(&self.chat_fp);
        w.put_bytes(&self.salt);
        w.put_bytes(&self.u);
        w.put_bytes(&self.s);
        w.put_bytes(&self.verifier.v[..]);
        w.put_bytes(&self.verifier.pk);
        w.put_bytes(&self.verifier.kem_blind);
        Zeroizing::new(w.into_vec())
    }

    /// Parse the unsealed plaintext. Validates magic and every fixed-length field, returning
    /// a typed error (never a panic) on any malformed input.
    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let magic = r.get_bytes().map_err(|_| CoreError::Seal("host-verifier: truncated"))?;
        if magic != REC_MAGIC {
            return Err(CoreError::Seal("host-verifier: bad record magic"));
        }
        let profile = profile_from_tag(
            r.get_u8().map_err(|_| CoreError::Seal("host-verifier: truncated profile"))?,
        )?;
        let kem = kem_from_tag(
            r.get_u8().map_err(|_| CoreError::Seal("host-verifier: truncated kem"))?,
        )?;
        let fixed = |r: &mut Reader, n: usize, what| -> Result<Vec<u8>> {
            let b = r.get_bytes().map_err(|_| CoreError::Seal(what))?;
            if b.len() != n {
                return Err(CoreError::Seal(what));
            }
            Ok(b.to_vec())
        };
        let chat_fp: [u8; 32] =
            fixed(&mut r, 32, "host-verifier: chat_fp")?.try_into().unwrap();
        let salt: [u8; SALT_LEN] =
            fixed(&mut r, SALT_LEN, "host-verifier: salt")?.try_into().unwrap();
        let u = r.get_bytes().map_err(|_| CoreError::Seal("host-verifier: U"))?.to_vec();
        let s = r.get_bytes().map_err(|_| CoreError::Seal("host-verifier: S"))?.to_vec();
        let v: [u8; V_LEN] = fixed(&mut r, V_LEN, "host-verifier: v")?.try_into().unwrap();
        let pk = fixed(&mut r, npk(kem), "host-verifier: pk")?;
        let kem_blind: [u8; KEM_BLIND_LEN] =
            fixed(&mut r, KEM_BLIND_LEN, "host-verifier: kem_blind")?.try_into().unwrap();
        Ok(HostVerifierRecord {
            chat_fp,
            salt,
            u,
            s,
            profile,
            verifier: Verifier { v: Zeroizing::new(v), pk, kem_blind, kem },
        })
    }
}

/// Seal a host-verifier record at rest with the given custody factors (passphrase and/or
/// hardware wrapper — the same `seal` primitive and QROM/L5 baseline as the identity seal).
pub fn seal_record(record: &HostVerifierRecord, opts: SealOptions) -> Result<Vec<u8>> {
    let pt = record.encode();
    seal(&pt, opts)
}

/// Open a sealed host-verifier record. Fails closed on wrong custody, tampering, or a
/// malformed record.
pub fn open_record(
    blob: &[u8],
    passphrase: Option<&[u8]>,
    wrapper: Option<&dyn KeyWrapper>,
) -> Result<HostVerifierRecord> {
    let pt = Zeroizing::new(unseal(blob, passphrase, wrapper)?);
    HostVerifierRecord::decode(&pt)
}

/// An optional file-backed store of sealed host verifiers, one per chat, rooted at a
/// directory. Each verifier is sealed independently with the host's custody factors (the
/// per-chat cost of the passphrase KDF is paid only at registration / first load, not per
/// message). Chat names are hashed (never written in the clear).
pub struct HostVerifierStore {
    root: PathBuf,
    write_lock: Mutex<()>,
}

impl HostVerifierStore {
    /// A store rooted at `dir` (created lazily on first `put`).
    pub fn new(dir: &Path) -> Self {
        HostVerifierStore { root: dir.to_path_buf(), write_lock: Mutex::new(()) }
    }

    /// Project hash of the chat name (SHA3-384/SHA-384 truncated to 32), used as the file name
    /// and the record's `chat_fp` bind — never the raw chat string on disk.
    pub fn chat_fp(chat: &str) -> [u8; 32] {
        talkrypt_crypto::hash::fingerprint::<32>(&[chat.as_bytes()])
    }

    fn path_for(&self, chat_fp: &[u8; 32]) -> PathBuf {
        let mut hexs = String::with_capacity(64);
        for b in chat_fp {
            hexs.push_str(&format!("{b:02x}"));
        }
        self.root.join(VERIFIERS_SUBDIR).join(hexs)
    }

    /// Seal and persist the verifier for `chat`. The record's `chat_fp` is overwritten to
    /// match `chat`, so the stored bind is authoritative. Atomic (temp file + rename).
    pub fn put(&self, chat: &str, mut record: HostVerifierRecord, opts: SealOptions) -> Result<()> {
        record.chat_fp = Self::chat_fp(chat);
        let blob = seal_record(&record, opts)?;
        let path = self.path_for(&record.chat_fp);
        let dir = path.parent().expect("verifier path has a parent");
        fs::create_dir_all(dir).map_err(|_| CoreError::Seal("host-verifier: mkdir failed"))?;
        let _g = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, &blob).map_err(|_| CoreError::Seal("host-verifier: write failed"))?;
        fs::rename(&tmp, &path).map_err(|_| CoreError::Seal("host-verifier: rename failed"))?;
        Ok(())
    }

    /// Load and open the verifier for `chat`, or `None` if none is stored. Fails closed on
    /// wrong custody, tampering, a malformed record, or a chat-fingerprint mismatch (a sealed
    /// file moved to another chat's path).
    pub fn get(
        &self,
        chat: &str,
        passphrase: Option<&[u8]>,
        wrapper: Option<&dyn KeyWrapper>,
    ) -> Result<Option<HostVerifierRecord>> {
        let fp = Self::chat_fp(chat);
        let path = self.path_for(&fp);
        let blob = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(CoreError::Seal("host-verifier: read failed")),
        };
        let record = open_record(&blob, passphrase, wrapper)?;
        if record.chat_fp != fp {
            return Err(CoreError::Seal("host-verifier: chat fingerprint mismatch"));
        }
        Ok(Some(record))
    }

    /// Remove the stored verifier for `chat` (no error if absent).
    pub fn remove(&self, chat: &str) -> Result<()> {
        let path = self.path_for(&Self::chat_fp(chat));
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(CoreError::Seal("host-verifier: remove failed")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use talkrypt_crypto::oquake_plus;

    fn record_kem(chat: &str, kem: PcKem) -> HostVerifierRecord {
        let verifier = oquake_plus::gen_verifier(
            KsfProfile::Talkrypt,
            kem,
            b"host-knows-this-at-registration",
            &[3u8; 32],
            b"client",
            b"server",
        )
        .unwrap();
        HostVerifierRecord {
            chat_fp: HostVerifierStore::chat_fp(chat),
            salt: [3u8; 32],
            u: b"client".to_vec(),
            s: b"server".to_vec(),
            profile: KsfProfile::Talkrypt,
            verifier,
        }
    }
    fn record(chat: &str) -> HostVerifierRecord {
        record_kem(chat, PcKem::MlKem1024)
    }

    #[test]
    fn seal_open_round_trip() {
        let rec = record("chat-A");
        let blob = seal_record(&rec, SealOptions { passphrase: Some(b"pw"), ..Default::default() })
            .unwrap();
        let back = open_record(&blob, Some(b"pw"), None).unwrap();
        assert_eq!(back.verifier.v[..], rec.verifier.v[..]);
        assert_eq!(back.verifier.pk, rec.verifier.pk);
        assert_eq!(back.verifier.kem_blind, rec.verifier.kem_blind);
        assert_eq!(back.salt, rec.salt);
        assert_eq!(back.u, rec.u);
        assert_eq!(back.profile, rec.profile);
        assert_eq!(back.verifier.kem, rec.verifier.kem);
    }

    /// A record whose verifier uses the X-Wing PC-KEM (shorter 1216-byte pk) round-trips —
    /// the KEM tag and variable pk length survive sealing.
    #[test]
    fn seal_open_round_trip_xwing() {
        let rec = record_kem("chat-xw", PcKem::XWing);
        assert_eq!(rec.verifier.pk.len(), 1216);
        let blob = seal_record(&rec, SealOptions { passphrase: Some(b"pw"), ..Default::default() })
            .unwrap();
        let back = open_record(&blob, Some(b"pw"), None).unwrap();
        assert_eq!(back.verifier.kem, PcKem::XWing);
        assert_eq!(back.verifier.pk, rec.verifier.pk);
        assert_eq!(back.verifier.v[..], rec.verifier.v[..]);
    }

    #[test]
    fn wrong_passphrase_fails_closed() {
        let rec = record("chat-A");
        let blob = seal_record(&rec, SealOptions { passphrase: Some(b"right"), ..Default::default() })
            .unwrap();
        assert!(open_record(&blob, Some(b"wrong"), None).is_err());
    }

    #[test]
    fn tamper_fails_closed() {
        let rec = record("chat-A");
        let mut blob =
            seal_record(&rec, SealOptions { passphrase: Some(b"pw"), ..Default::default() }).unwrap();
        let n = blob.len();
        blob[n - 1] ^= 0x01;
        assert!(open_record(&blob, Some(b"pw"), None).is_err());
    }

    #[test]
    fn store_put_get_remove() {
        let dir = std::env::temp_dir().join(format!("tkvfy-{}", std::process::id()));
        let store = HostVerifierStore::new(&dir);
        let pw: &[u8] = b"custody-pw";

        assert!(store.get("chat-X", Some(pw), None).unwrap().is_none());
        store.put("chat-X", record("chat-X"), SealOptions { passphrase: Some(pw), ..Default::default() }).unwrap();
        let got = store.get("chat-X", Some(pw), None).unwrap().expect("stored");
        assert_eq!(got.chat_fp, HostVerifierStore::chat_fp("chat-X"));
        store.remove("chat-X").unwrap();
        assert!(store.get("chat-X", Some(pw), None).unwrap().is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A sealed verifier moved to a DIFFERENT chat's path fails to open as that chat: the
    /// in-record `chat_fp` no longer matches the path fingerprint.
    #[test]
    fn cross_chat_move_rejected() {
        let dir = std::env::temp_dir().join(format!("tkvfy-move-{}", std::process::id()));
        let store = HostVerifierStore::new(&dir);
        let pw: &[u8] = b"pw";
        store.put("chat-A", record("chat-A"), SealOptions { passphrase: Some(pw), ..Default::default() }).unwrap();
        // Copy chat-A's sealed file to chat-B's path.
        let a = store.path_for(&HostVerifierStore::chat_fp("chat-A"));
        let b = store.path_for(&HostVerifierStore::chat_fp("chat-B"));
        fs::copy(&a, &b).unwrap();
        // Opens cryptographically (same custody) but is rejected on the chat bind.
        assert!(store.get("chat-B", Some(pw), None).is_err(), "moved verifier must be rejected");
        let _ = fs::remove_dir_all(&dir);
    }
}
