//! talkrypt-ffi — uniffi bindings exposing the core engine to other languages.
//!
//! This is the **single shared binding** consumed by the Android app (Kotlin)
//! and a desktop shell (Swift/Kotlin/Python), so the security-critical core is
//! implemented once and never reimplemented per platform. Generate bindings
//! with `uniffi-bindgen` against the built library; see `docs/PLATFORMS.md`.
//!
//! The async `Core` is wrapped behind a blocking facade: a multi-threaded
//! tokio runtime is owned by the client object, background tasks run on it, and
//! the exported methods are synchronous (mobile/desktop UIs poll `poll_event`).
//!
//! Transport is TCP here for portability; an Arti onion build is a feature swap.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};

use tokio::runtime::Runtime;
use tokio::sync::mpsc::UnboundedReceiver;
use zeroize::Zeroize;

use talkrypt_core::{
    resolve_across, ChatDescriptor, Core, Event, LinkClient, LinkHost, Persistence, RegistryClient,
    RegistryServer, TopologyKind,
};
use talkrypt_crypto::{
    dr_suite_id, IdentityChain, IdentityKeyPair, IdentityPublic, KemProfile, Revocation,
    SignedClaim, SuiteRegistry, DEFAULT_SUITE_ID,
};
use talkrypt_topology::for_kind;
use talkrypt_transport::TcpTransport;

/// Build an Arti onion-state persistence rooted at a caller-supplied writable
/// directory (created if missing) — required on Android, where the temp dir is
/// not usable and the onion service keys + dir cache need a real path under the
/// app's storage.
#[cfg(feature = "tor")]
fn tor_persistence(state_dir: &str) -> talkrypt_transport::OnionPersistence {
    let path = std::path::PathBuf::from(state_dir);
    let _ = std::fs::create_dir_all(&path);
    talkrypt_transport::OnionPersistence::Persistent { state_dir: path }
}

/// One process-global Tokio runtime shared by every client. It outlives any
/// single client (it's `static`), so background tasks spawned by the shared Tor
/// client — circuit/dir managers, the onion rendezvous pump — keep running for
/// the life of the process instead of dying when one client is dropped.
///
/// We floor the worker-thread count at 4. `Runtime::new()` sizes the pool from
/// `available_parallelism()`, which Android can clamp to 1–2 for a constrained
/// or backgrounded app regardless of physical cores — too few to service the
/// inbound reader, the dial's circuit tasks, AND a joiner's onion publish at
/// once, which starved host→joiner delivery on-device while desktop (always
/// plenty of threads) worked fine. Hosting is preserved; we just guarantee the
/// threads to run everything concurrently.
fn rt() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .max(4);
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(threads)
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

/// One shared, bootstrapped Arti client reused by every Tor host/join. Avoids
/// the per-chat (and per-launch) cold directory bootstrap that made Tor "very
/// slow": the first onion action bootstraps once on the persistent [`rt`] using
/// the first `state_dir`; later chats reuse the warm client. Onion services get
/// unique nicknames (handled in `ArtiTransport::listen`) so one client can host
/// several chats. A rare race may bootstrap twice; the `OnceLock` keeps one.
#[cfg(feature = "tor")]
fn shared_tor(state_dir: &str) -> Result<Arc<talkrypt_transport::ArtiTransport>, FfiError> {
    static TOR: OnceLock<Arc<talkrypt_transport::ArtiTransport>> = OnceLock::new();
    if let Some(t) = TOR.get() {
        return Ok(t.clone());
    }
    install_tor_panic_logger(state_dir);
    // Feed the live bootstrap fraction into the global percent so the UI can poll
    // tor_bootstrap_percent() and show how far along the (slow) first connect is.
    let progress: Box<dyn Fn(f32) + Send> =
        Box::new(|frac| TOR_BOOT_PCT.store((frac * 100.0).round() as u8, Ordering::Relaxed));
    let built = Arc::new(
        rt().block_on(talkrypt_transport::ArtiTransport::bootstrap_with_progress(
            tor_persistence(state_dir),
            "talkrypt",
            None,
            Some(progress),
        ))
        .map_err(FfiError::from)?,
    );
    TOR_BOOT_PCT.store(100, Ordering::Relaxed);
    Ok(TOR.get_or_init(|| built).clone())
}

/// Latest Tor bootstrap progress, 0..=100. 100 once the shared client is up (or
/// before any Tor use, since the cell starts at 0 and a warm client returns
/// instantly). The connecting UI polls this to show "Bootstrapping Tor X%".
static TOR_BOOT_PCT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[uniffi::export]
pub fn tor_bootstrap_percent() -> u8 {
    TOR_BOOT_PCT.load(Ordering::Relaxed)
}

/// One shared, connected Nym mixnet client, reused for every mixnet chat — the
/// gateway handshake is the slow part (like a Tor bootstrap), so connect once.
/// A rare race may connect twice; the `OnceLock` keeps one.
///
/// `mnemonic` empty → free ephemeral mode (`connect`). Non-empty → paid mode:
/// acquire a zk-nym bandwidth credential paying with that NYM wallet mnemonic,
/// persisting state under `<state_dir>/nym`. The mode is fixed at first connect
/// (the singleton client), so a paid mnemonic must be supplied on the first
/// Nym host/join of the process.
#[cfg(feature = "nym")]
fn shared_nym(
    state_dir: &str,
    mnemonic: &str,
) -> Result<Arc<talkrypt_transport::NymTransport>, FfiError> {
    static NYM: OnceLock<Arc<talkrypt_transport::NymTransport>> = OnceLock::new();
    if let Some(n) = NYM.get() {
        return Ok(n.clone());
    }
    let nym_dir = std::path::Path::new(state_dir).join("nym");
    let built = Arc::new(if !mnemonic.is_empty() {
        // Explicit mnemonic → acquire bandwidth on-chain (advanced path).
        rt().block_on(talkrypt_transport::NymTransport::connect_paid(
            &nym_dir, mnemonic,
        ))
        .map_err(|e| FfiError::Failed(format!("nym paid connect failed: {e}")))?
    } else if nym_dir.exists() {
        // A ticketbook was imported (no mnemonic) → connect on the stored
        // credential. This is the preferred paid path.
        rt().block_on(talkrypt_transport::NymTransport::connect_credentials(
            &nym_dir,
        ))
        .map_err(|e| FfiError::Failed(format!("nym credential connect failed: {e}")))?
    } else {
        // Nothing supplied → free ephemeral mixnet.
        rt().block_on(talkrypt_transport::NymTransport::connect())
            .map_err(|e| FfiError::Failed(format!("nym connect failed: {e}")))?
    });
    Ok(NYM.get_or_init(|| built).clone())
}

/// Import a Nym **ticketbook** (a spend-limited bandwidth credential the user
/// minted with Nym's own tooling — the wallet seed never enters talkrypt) into
/// the persistent credential store under `<state_dir>/nym`. After this, a Nym
/// host/join with an empty mnemonic connects on the stored credential. Requires
/// the FFI built with `--features nym`. `ticketbook` is the raw bytes of an
/// `ImportableTicketBook` export.
#[uniffi::export]
pub fn nym_import_ticketbook(state_dir: String, ticketbook: Vec<u8>) -> Result<(), FfiError> {
    #[cfg(not(feature = "nym"))]
    {
        let _ = (state_dir, ticketbook);
        Err(FfiError::Failed(
            "this build has Nym disabled; rebuild the FFI with --features nym".into(),
        ))
    }
    #[cfg(feature = "nym")]
    {
        let nym_dir = std::path::Path::new(&state_dir).join("nym");
        rt().block_on(talkrypt_transport::NymTransport::import_ticketbook(
            &nym_dir,
            &ticketbook,
        ))
        .map_err(|e| FfiError::Failed(format!("nym ticketbook import failed: {e}")))
    }
}

/// JNI entry point: initialize `rustls-platform-verifier` with the Android app's
/// JNI context. nym-sdk's HTTP client (reqwest) verifies TLS through this crate,
/// which on Android aborts ("Expect rustls-platform-verifier to be initialized")
/// unless set up with the JVM + Context before the first HTTPS call. The app must
/// call this once at startup, before any Nym host/join. Idempotent.
///
/// Kotlin side (com.talkrypt.app):
///   object NymNative { init { System.loadLibrary("talkrypt_ffi") }
///     external fun initTlsVerifier(context: android.content.Context) }
/// then `NymNative.initTlsVerifier(applicationContext)` in Application.onCreate.
#[cfg(all(target_os = "android", feature = "nym"))]
#[no_mangle]
pub extern "system" fn Java_com_talkrypt_app_NymNative_initTlsVerifier<'local>(
    mut env: jni::EnvUnowned<'local>,
    _this: jni::objects::JObject<'local>,
    context: jni::objects::JObject<'local>,
) {
    let outcome = env.with_env(|env| -> Result<(), jni::errors::Error> {
        rustls_platform_verifier::android::init_with_env(env, context)?;
        Ok(())
    });
    // Don't unwind across FFI; a failure just leaves TLS uninitialized (the next
    // Nym call surfaces a normal error rather than crashing here).
    outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>();
}

/// Route panics (incl. on Arti's worker threads, which Android can't surface) to
/// `<state_dir>/panic.txt`, so a Tor-bootstrap failure is diagnosable on device.
/// Installed once before the first Tor bootstrap.
#[cfg(feature = "tor")]
fn install_tor_panic_logger(state_dir: &str) {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    let dir = state_dir.to_string();
    ONCE.call_once(move || {
        let _ = std::fs::create_dir_all(&dir);
        std::panic::set_hook(Box::new(move |info| {
            let _ = std::fs::write(format!("{dir}/panic.txt"), format!("{info}"));
        }));
    });
}

/// Current Unix time in seconds (registry claim timestamps).
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Validity window for a **self-presentation** certificate — an account
/// certifying its OWN device/segment key to present to peers. 30 days
/// (SECURITY-AUDIT L1): a `0` ("never") expiry meant a leaked presentation cert
/// stayed valid forever; bounding it means it self-expires and the app simply
/// re-presents (which it already does on reconnect). Distinct from the *link*
/// cert (handed to a remote device via a QR) which is far shorter-lived
/// (`LINK_CERT_TTL`, 24h). The clock-skew grace on `Cert::valid_at` still applies.
const SELF_PRESENT_CERT_TTL: u64 = 30 * 24 * 3600;

/// `now_secs()` plus the self-presentation validity window, saturating.
fn self_present_expiry() -> u64 {
    now_secs().saturating_add(SELF_PRESENT_CERT_TTL)
}

/// Lowercase hex of bytes.
fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Parse an even-length hex string into bytes.
fn parse_hex_bytes(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.is_empty() || s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok())
        .collect()
}

/// Parse 96 hex chars into a 48-byte fingerprint.
fn parse_fp_hex(s: &str) -> Option<[u8; 48]> {
    let s = s.trim();
    if s.len() != 96 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 48];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Parse a 64-hex-char string into a 32-byte id (D2 promote_id).
fn parse_id32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Parse 64 hex chars into a 32-byte seed.
fn parse_seed_hex(s: &str) -> Result<[u8; 32], String> {
    let s = s.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("account seed must be 64 hex characters".into());
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

/// One-time secure init run by every FFI entry point that may create or load a
/// secret: first harden the process against RAM capture (disable core dumps /
/// ptrace — SECURITY-AUDIT R-8), then run the FIPS power-on self-test and abort
/// if any primitive is broken (R-5). Both are `Once`-guarded, so this is cheap
/// to call on every constructor.
fn ffi_secure_init() {
    talkrypt_crypto::ensure_hardened();
    talkrypt_crypto::ensure_self_tested();
}

uniffi::setup_scaffolding!();

/// Errors surfaced across the FFI boundary.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    #[error("{0}")]
    Failed(String),
    /// The invite requires an anonymizing transport (SECURITY-AUDIT F-25): it was
    /// marked Tor/Nym-only and the plain clearnet `join` refuses it. A distinct
    /// variant so the app can detect this cause and route to `join_tor`/`join_nym`
    /// (and show the right prompt) rather than parsing an error string.
    #[error("this invite requires an anonymizing transport; use join_tor or join_nym")]
    RequiresAnonymizingTransport,
}

impl FfiError {
    fn from<E: std::fmt::Display>(e: E) -> Self {
        FfiError::Failed(e.to_string())
    }
}

/// The key-custody tier a platform achieves at runtime (mirrors
/// [`talkrypt_core::CustodyTier`]). The host detects this — e.g. the Android
/// app probes StrongBox/TEE availability — and reports it; talkrypt's crypto
/// never depends on the tier, only its at-rest protection does.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyTier {
    SoftwareSealed,
    OsKeystore,
    HardwareBacked,
}

impl From<CustodyTier> for talkrypt_core::CustodyTier {
    fn from(t: CustodyTier) -> Self {
        match t {
            CustodyTier::SoftwareSealed => talkrypt_core::CustodyTier::SoftwareSealed,
            CustodyTier::OsKeystore => talkrypt_core::CustodyTier::OsKeystore,
            CustodyTier::HardwareBacked => talkrypt_core::CustodyTier::HardwareBacked,
        }
    }
}

/// Build this platform's **PQ + custody-tier parity report** (an encoded
/// `Capabilities`) from the strongest tier the host achieved. Identities are
/// always post-quantum (ML-DSA-87). Tiers are cumulative up to `achieved` (a
/// device that reaches `HardwareBacked` can also do the weaker tiers), so the
/// #305 parity audit can compare it against the desktop helper's report.
#[uniffi::export]
pub fn custody_report(achieved: CustodyTier) -> Vec<u8> {
    let achieved: talkrypt_core::CustodyTier = achieved.into();
    let tiers: Vec<talkrypt_core::CustodyTier> = [
        talkrypt_core::CustodyTier::SoftwareSealed,
        talkrypt_core::CustodyTier::OsKeystore,
        talkrypt_core::CustodyTier::HardwareBacked,
    ]
    .into_iter()
    .filter(|t| *t <= achieved)
    .collect();
    talkrypt_core::Capabilities {
        pq_identity: true,
        tiers,
    }
    .encode()
}

/// An event delivered to the host UI via `poll_event`.
#[derive(uniffi::Enum)]
pub enum FfiEvent {
    Message {
        from: String,
        channel: String,
        text: String,
        /// Classification banner (e.g. "SECRET//NOFORN"), or empty if unmarked.
        marking: String,
    },
    Connected {
        fingerprint: String,
    },
    /// A peer resolved its device to an account identity (it presented a
    /// certificate chain inside the encrypted session). `contact` is true iff the
    /// account is a recognized contact (added via `add_contact`); `friend` iff
    /// you labeled it a friend. Neither implies access — both are unforgeable by
    /// anyone lacking that account's ML-DSA private key.
    Identity {
        from: String,
        account_fingerprint: String,
        username: String,
        contact: bool,
        friend: bool,
    },
    Disconnected {
        fingerprint: String,
    },
    /// D1 store-and-forward: an outbox frame was delivered (its ack arrived).
    /// `gossip_id` is the hex ciphertext id — a delivery receipt.
    Delivered {
        gossip_id: String,
    },
    /// D1 store-and-forward: `count` oldest un-acked outbox frames were evicted
    /// (cap or TTL) — surfaced so a capped drop is never silent.
    OutboxDropped {
        count: u32,
    },
    /// SUB-SPEC D2: a verified promotion was proposed — prompt the user to consent.
    PromoteProposed {
        by: String,
        promote_id: String,
        target_tier: u8,
        retention_mode: u8,
        picked: Vec<String>,
    },
    /// SUB-SPEC D2: the promotion committed — this chat is now persistent.
    Promoted {
        promote_id: String,
    },
    /// SUB-SPEC D2: the promotion was aborted; the chat stays ephemeral.
    PromoteAborted {
        promote_id: String,
    },
    /// SUB-SPEC A / #68: a nearby device is beaconing this chat over local radio and we
    /// decrypted it (pre-session discovery). `source` is a coarse backend handle or empty.
    BeaconSeen {
        channel: String,
        source: String,
    },
    /// A peer's resolved self-declared name (SUB-SPEC A). `label` is empty when the
    /// chat's trust policy suppressed it; `account_fingerprint` is empty unless the
    /// name is account-linked; `caveat` is a non-empty hint (e.g. a collision warning).
    Name {
        from: String,
        account_fingerprint: String,
        label: String,
        tier: String,
        seq: u64,
        caveat: String,
        /// Short safety number for this peer — always shown on tap and whenever the
        /// label is empty (suppressed). The honest fallback a spoofable name can't hide.
        safety_number: String,
    },
    /// SUB-SPEC B: a peer disclosed grouping linkage. `subject` is a leaf fp hex;
    /// `grouping` is a short id for the grouping (hosts aggregate subjects sharing it).
    Linkage {
        subject: String,
        grouping: String,
        verdict: bool,
    },
    /// SUB-SPEC C: a subject's vouch standing changed. `weightedScore` may be negative
    /// when inflation was rejected (antibody); `vouched` gates the tint. Display-only.
    Vouch {
        subject: String,
        weighted_score: i64,
        vouched: bool,
        inflation_rejected: bool,
    },
    Error {
        message: String,
    },
}

fn hex_fp(fp: &[u8; 48]) -> String {
    fp.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse a 64-char hex string into a 32-byte seed (SUB-SPEC B grouping root).
fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Parse a 96-char hex string into a 48-byte fingerprint (SUB-SPEC C vouch target).
fn parse_hex48(s: &str) -> Option<[u8; 48]> {
    let s = s.trim();
    if s.len() != 96 {
        return None;
    }
    let mut out = [0u8; 48];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// SUB-SPEC B: the honest distinct-people estimate surfaced to clients.
#[derive(uniffi::Record)]
pub struct FfiSybilCount {
    pub distinct_accounts: u32,
    pub distinct_groupings: u32,
    pub isolated: u32,
    pub min_distinct_people: u32,
}

/// A persisted contact (account public key + remembered name + friend label).
#[derive(uniffi::Record)]
pub struct ContactRecord {
    pub account_pubkey_hex: String,
    pub name: String,
    pub friend: bool,
}

/// A learned alternate route to a peer (SECURITY-AUDIT A-1): the peer's device
/// fingerprint (hex) and its advertised reachable endpoints.
#[derive(uniffi::Record)]
pub struct FfiRoute {
    pub fingerprint: String,
    pub endpoints: Vec<String>,
}

/// SUB-SPEC D at-rest: one retained chat message decoded from sealed history, for
/// redisplay after a restart (see [`TalkryptClient::load_history`]).
/// One saved name from the user's name book (SUB-SPEC A), for a picker UI.
#[derive(uniffi::Record)]
pub struct FfiNameEntry {
    /// Stable local handle used with `use_name` / `remove_name`.
    pub id: String,
    /// The callsign shown to peers.
    pub label: String,
    /// True if this name is account-linked (verified), false if bare.
    pub linked: bool,
}

#[derive(uniffi::Record)]
pub struct FfiHistoryRecord {
    /// Sender account/leaf fingerprint (hex).
    pub from_hex: String,
    /// Unix seconds when this node sent/received it (sort key).
    pub ts: u64,
    pub text: String,
    /// Classification banner if the message carried a marking, else `None`.
    pub marking: Option<String>,
}

/// The result of a successful device link (the new-device side). Persist
/// `chain_hex` (with this device's seed) and pass both to `join_linked` /
/// `host_linked` to chat as this account on this device.
#[derive(uniffi::Record)]
pub struct LinkResult {
    /// The account→device certificate chain, hex-encoded.
    pub chain_hex: String,
    /// The account's safety number — verify it against the primary out of band
    /// before trusting this link.
    pub account_safety_number: String,
    /// The account's self-asserted username (empty if none).
    pub username: String,
    /// This device's fingerprint (give it to the account holder so they can
    /// revoke this device later if it is lost).
    pub device_fingerprint_hex: String,
}

fn map_event(e: Event) -> FfiEvent {
    match e {
        Event::Message {
            from,
            channel,
            text,
            marking,
        } => FfiEvent::Message {
            from: hex_fp(&from),
            channel,
            text,
            marking: marking.map(|m| m.banner()).unwrap_or_default(),
        },
        Event::Connected { fingerprint } => FfiEvent::Connected {
            fingerprint: hex_fp(&fingerprint),
        },
        Event::Identity {
            from,
            account_fingerprint,
            username,
            contact,
            friend,
        } => FfiEvent::Identity {
            from: hex_fp(&from),
            account_fingerprint: hex_fp(&account_fingerprint),
            username: username.unwrap_or_default(),
            contact,
            friend,
        },
        Event::Disconnected { fingerprint } => FfiEvent::Disconnected {
            fingerprint: hex_fp(&fingerprint),
        },
        Event::Name {
            from,
            account_fingerprint,
            label,
            tier,
            seq,
            caveat,
            safety_number,
        } => FfiEvent::Name {
            from: hex_fp(&from),
            account_fingerprint: account_fingerprint.map(|f| hex_fp(&f)).unwrap_or_default(),
            label: label.unwrap_or_default(),
            tier: format!("{tier:?}"),
            seq,
            caveat: caveat.unwrap_or_default(),
            safety_number,
        },
        Event::Linkage {
            subject,
            grouping_pub,
            verdict,
        } => FfiEvent::Linkage {
            subject: hex_fp(&subject),
            // A short, stable id for the grouping (the full per-chat grouping pub is
            // large); clients aggregate subjects sharing this id.
            grouping: grouping_pub
                .iter()
                .take(8)
                .map(|b| format!("{b:02x}"))
                .collect(),
            verdict,
        },
        Event::Vouch {
            subject,
            weighted_score,
            vouched,
            inflation_rejected,
        } => FfiEvent::Vouch {
            subject: hex_fp(&subject),
            weighted_score,
            vouched,
            inflation_rejected,
        },
        Event::Delivered { gossip_id } => FfiEvent::Delivered {
            gossip_id: gossip_id.iter().map(|b| format!("{b:02x}")).collect(),
        },
        Event::OutboxDropped { count } => FfiEvent::OutboxDropped {
            count: count as u32,
        },
        Event::PromoteProposed {
            by,
            promote_id,
            target_tier,
            retention_mode,
            picked,
        } => FfiEvent::PromoteProposed {
            by: hex_fp(&by),
            promote_id: promote_id.iter().map(|b| format!("{b:02x}")).collect(),
            target_tier,
            retention_mode,
            picked: picked.iter().map(|fp| hex_fp(fp)).collect(),
        },
        Event::Promoted { promote_id } => FfiEvent::Promoted {
            promote_id: promote_id.iter().map(|b| format!("{b:02x}")).collect(),
        },
        Event::PromoteAborted { promote_id } => FfiEvent::PromoteAborted {
            promote_id: promote_id.iter().map(|b| format!("{b:02x}")).collect(),
        },
        Event::BeaconSeen { channel, source } => FfiEvent::BeaconSeen {
            channel,
            source: source.unwrap_or_default(),
        },
        Event::Error(message) => FfiEvent::Error { message },
    }
}

/// Parse a posture string into a KEM profile (mirrors the CLI/TUI).
fn posture_from(s: &str) -> Option<KemProfile> {
    match s.to_ascii_lowercase().as_str() {
        "pq-pure" | "pqpure" | "pure" | "" => Some(KemProfile::pq_pure()),
        "hybrid" => Some(KemProfile::hybrid()),
        "pq-pure-compact" | "compact" => Some(KemProfile::pq_pure_compact()),
        _ => None,
    }
}

/// Parse a host-baseline name-trust policy string (SUB-SPEC A §5). `None`/empty/
/// unknown falls back to the SignalStyle default. Set at chat creation, it travels
/// in the descriptor/invite so joiners inherit it (a viewer may still tighten it).
fn name_policy_from(s: Option<&str>) -> talkrypt_core::nametrust::NameTrustPolicy {
    use talkrypt_core::nametrust::NameTrustPolicy;
    match s.map(|v| v.to_ascii_lowercase()).as_deref() {
        Some("warn") => NameTrustPolicy::WarnOnCollision,
        Some("suppress") => NameTrustPolicy::SuppressColliding,
        _ => NameTrustPolicy::SignalStyle,
    }
}

/// A talkrypt chat client, exported to other languages.
#[derive(uniffi::Object)]
pub struct TalkryptClient {
    rt: &'static Runtime,
    core: Core,
    events: Mutex<UnboundedReceiver<Event>>,
    /// The shareable invite URI. For Tor hosts this carries the published
    /// `.onion`; otherwise it's the descriptor's URI.
    invite: String,
}

#[uniffi::export]
impl TalkryptClient {
    /// Create and host a new chat; returns a client whose `invite_uri` can be
    /// shared with peers. `posture` selects the KEM posture: `pq-pure`
    /// (default/zero-EC), `hybrid`, or `pq-pure-compact`; an empty/unknown
    /// value falls back to PQ-pure.
    #[uniffi::constructor]
    /// Host a plain-TCP chat. `listen` is the bind address (`host:port`).
    /// `endpoint`, if given, is advertised in the invite *instead of* `listen`
    /// — use it when the address peers must dial differs from the one you bind:
    /// bind `0.0.0.0` but hand out your LAN/public IP, or on an Android emulator
    /// hand out the host-loopback alias `10.0.2.2` (bridge the port with
    /// `adb forward`). Mirrors the CLI's `host --endpoint`. The session root is
    /// unaffected — it derives from the invite token, not the endpoint (the same
    /// reason `host_tor` can swap the published `.onion` into the invite).
    pub fn host(
        listen: String,
        channel: String,
        posture: String,
        endpoint: Option<String>,
        name_policy: Option<String>,
    ) -> Result<Arc<Self>, FfiError> {
        let rt = rt();
        let profile = posture_from(&posture).unwrap_or_else(KemProfile::pq_pure);
        let suite_id = dr_suite_id(profile);
        let suite = SuiteRegistry::with_defaults()
            .get(&suite_id)
            .map_err(FfiError::from)?;
        let mut desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            &suite_id,
            vec![listen.clone()],
            channel,
        );
        // Host-baseline name-trust policy (travels in the invite; joiners inherit it).
        desc.name_trust_policy = name_policy_from(name_policy.as_deref());
        let transport = Arc::new(TcpTransport::new(&listen));
        let (core, rx) = Core::new(IdentityKeyPair::generate(), suite, transport, desc);
        rt.block_on(core.host()).map_err(FfiError::from)?;
        // Advertise the dial address peers should use. Defaults to the bound
        // `listen` when no override is supplied.
        let mut d = core.descriptor().clone();
        if let Some(ep) = endpoint {
            d.endpoints = vec![ep];
        }
        let invite = d.to_uri();
        Ok(Arc::new(Self {
            rt,
            core,
            events: Mutex::new(rx),
            invite,
        }))
    }

    /// Host over real Tor (Arti): publishes an onion service; `invite_uri`
    /// carries the `.onion`. Requires the FFI built with `--features tor`,
    /// otherwise returns an error.
    #[uniffi::constructor]
    pub fn host_tor(
        channel: String,
        posture: String,
        state_dir: String,
        name_policy: Option<String>,
    ) -> Result<Arc<Self>, FfiError> {
        #[cfg(not(feature = "tor"))]
        {
            let _ = (channel, posture, state_dir, name_policy);
            Err(FfiError::Failed(
                "this build has Tor disabled; rebuild the FFI with --features tor".into(),
            ))
        }
        #[cfg(feature = "tor")]
        {
            let rt = rt();
            let profile = posture_from(&posture).unwrap_or_else(KemProfile::pq_pure);
            let suite_id = dr_suite_id(profile);
            let suite = SuiteRegistry::with_defaults()
                .get(&suite_id)
                .map_err(FfiError::from)?;
            // One shared, warm Arti client (bootstrapped once) hosts this chat as
            // a fresh onion service. Arti needs a writable state dir; on Android
            // the app passes a persistent path (its filesDir).
            let arti = shared_tor(&state_dir)?;
            let mut desc = ChatDescriptor::new(
                TopologyKind::P2P,
                Persistence::Ephemeral,
                &suite_id,
                vec![],
                channel,
            );
            desc.name_trust_policy = name_policy_from(name_policy.as_deref());
            // F-25: a Tor-hosted chat REQUIRES an anonymizing transport — bind that
            // into the invite's root so a MITM can't downgrade a joiner to clearnet.
            desc.require_anon = true;
            let (core, rx) = Core::new(IdentityKeyPair::generate(), suite, arti.clone(), desc);
            rt.block_on(core.host()).map_err(FfiError::from)?;
            // Put the published .onion into the invite so peers can dial it.
            let mut d = core.descriptor().clone();
            if let Some(onion) = arti.onion_address() {
                d.endpoints = vec![onion];
            }
            let invite = d.to_uri();
            Ok(Arc::new(Self {
                rt,
                core,
                events: Mutex::new(rx),
                invite,
            }))
        }
    }

    /// Join an existing chat from a `talkrypt://` invite URI.
    #[uniffi::constructor]
    pub fn join(uri: String) -> Result<Arc<Self>, FfiError> {
        let rt = rt();
        let desc = ChatDescriptor::from_uri(&uri).map_err(FfiError::from)?;
        // F-25: refuse to join an anonymity-required chat over the plain clearnet
        // TCP transport. The flag is bound into the invite's root, so this can't be
        // stripped by a MITM to force a downgrade; the caller must use
        // `join_tor`/`join_nym`. Prevents a real-IP leak from a downgraded invite.
        if desc.require_anon {
            return Err(FfiError::RequiresAnonymizingTransport);
        }
        // Resolve the chat's scheme by fingerprint (handles blank/optional
        // posture and custom schemes); must be registered in this build.
        let suite = SuiteRegistry::with_defaults()
            .get_by_scheme_hash(&desc.scheme_hash())
            .map_err(FfiError::from)?;
        let transport = Arc::new(TcpTransport::new("127.0.0.1:0"));
        // The invite descriptor declares group mode (mirrors the CLI/desktop):
        // a `--group` TreeKEM chat must be joined as a MEMBER (`new_group(..,
        // false)`), not pairwise — otherwise the client connects at the transport
        // layer but never performs the TreeKEM member-add, so no group messages
        // ever cross (surfaced by the emulator↔Mac-native group test).
        let id = IdentityKeyPair::generate();
        let (core, rx) = if desc.group {
            Core::new_group(id, suite, transport, desc.clone(), false)
        } else {
            Core::new(id, suite, transport, desc.clone())
        };
        rt.block_on(async {
            for_kind(desc.topology)
                .establish(&core, &desc.endpoints)
                .await
        })
        .map_err(FfiError::from)?;
        let invite = core.descriptor().to_uri();
        Ok(Arc::new(Self {
            rt,
            core,
            events: Mutex::new(rx),
            invite,
        }))
    }

    /// Join over real Tor (Arti) — for a `.onion` invite. Requires the FFI built
    /// with `--features tor`, otherwise returns an error. `state_dir` is a
    /// writable path for Arti's state (the app's filesDir).
    #[uniffi::constructor]
    pub fn join_tor(uri: String, state_dir: String) -> Result<Arc<Self>, FfiError> {
        #[cfg(not(feature = "tor"))]
        {
            let _ = (uri, state_dir);
            Err(FfiError::Failed(
                "this build has Tor disabled; rebuild the FFI with --features tor".into(),
            ))
        }
        #[cfg(feature = "tor")]
        {
            let rt = rt();
            let desc = ChatDescriptor::from_uri(&uri).map_err(FfiError::from)?;
            let suite = SuiteRegistry::with_defaults()
                .get_by_scheme_hash(&desc.scheme_hash())
                .map_err(FfiError::from)?;
            // Reuse the shared, warm Arti client (no per-chat cold bootstrap).
            let arti = shared_tor(&state_dir)?;
            // Group invites join as a TreeKEM member (see `join`).
            let id = IdentityKeyPair::generate();
            let (core, rx) = if desc.group {
                Core::new_group(id, suite, arti, desc.clone(), false)
            } else {
                Core::new(id, suite, arti, desc.clone())
            };
            rt.block_on(async {
                for_kind(desc.topology)
                    .establish(&core, &desc.endpoints)
                    .await
            })
            .map_err(FfiError::from)?;
            let invite = core.descriptor().to_uri();
            Ok(Arc::new(Self {
                rt,
                core,
                events: Mutex::new(rx),
                invite,
            }))
        }
    }

    /// Host a chat multi-homed over BOTH the Nym mixnet and (when this build has
    /// Tor) a Tor onion. The invite advertises every endpoint so a joiner reaches
    /// us on whichever network it prefers. Requires the FFI built with
    /// `--features nym` (otherwise returns an error, like `host_tor`). `state_dir`
    /// is Arti's writable state path (the app's filesDir), used for the Tor leg.
    #[uniffi::constructor]
    pub fn host_nym(
        channel: String,
        posture: String,
        state_dir: String,
        mnemonic: String,
        name_policy: Option<String>,
    ) -> Result<Arc<Self>, FfiError> {
        #[cfg(not(feature = "nym"))]
        {
            let _ = (channel, posture, state_dir, mnemonic, name_policy);
            Err(FfiError::Failed(
                "this build has Nym disabled; rebuild the FFI with --features nym".into(),
            ))
        }
        #[cfg(feature = "nym")]
        {
            use talkrypt_transport::{split_endpoints, MultiTransport, Scheme};
            let rt = rt();
            let profile = posture_from(&posture).unwrap_or_else(KemProfile::pq_pure);
            let suite_id = dr_suite_id(profile);
            let suite = SuiteRegistry::with_defaults()
                .get(&suite_id)
                .map_err(FfiError::from)?;
            // Multi-home: a Nym leg always, plus a Tor leg when available. The
            // MultiTransport fans both listeners in and routes dials by scheme.
            let mut multi = MultiTransport::new();
            #[cfg(feature = "tor")]
            {
                multi = multi.with(Scheme::Onion, shared_tor(&state_dir)?);
            }
            multi = multi.with(Scheme::Nym, shared_nym(&state_dir, &mnemonic)?);
            // A Nym host is a TreeKEM GROUP committer (Hub topology), not a
            // pairwise chat — even for two people. That's what lets a multi-homed
            // node bridge transports: as committer it fans out group ciphertext to
            // every member across Nym AND Tor, and gossip re-floods so several
            // interconnected bridges merge into one chat without duplicates.
            let mut desc = ChatDescriptor::new(
                TopologyKind::Hub,
                Persistence::Ephemeral,
                &suite_id,
                vec![],
                channel,
            );
            desc.name_trust_policy = name_policy_from(name_policy.as_deref());
            // F-25: a Nym/Tor-bridged chat requires an anonymizing transport.
            desc.require_anon = true;
            let (core, rx) = Core::new_group(
                IdentityKeyPair::generate(),
                suite,
                Arc::new(multi),
                desc,
                true,
            );
            core.enable_gossip();
            // `host()` returns the multi-homed listener endpoint (onion + nym
            // joined); expand it into the invite so a joiner can pick by preference.
            let bound = rt.block_on(core.host()).map_err(FfiError::from)?;
            let mut d = core.descriptor().clone();
            d.endpoints = split_endpoints(&bound);
            let invite = d.to_uri();
            Ok(Arc::new(Self {
                rt,
                core,
                events: Mutex::new(rx),
                invite,
            }))
        }
    }

    /// Join over the Nym mixnet from a multi-homed invite. Connects only to the
    /// networks the invite actually advertises (a `nym:`-only invite never
    /// bootstraps Tor), then dials the single best endpoint by preference
    /// (Nym → Tor → LAN). Requires the FFI built with `--features nym`.
    #[uniffi::constructor]
    pub fn join_nym(
        uri: String,
        state_dir: String,
        mnemonic: String,
    ) -> Result<Arc<Self>, FfiError> {
        #[cfg(not(feature = "nym"))]
        {
            let _ = (uri, state_dir, mnemonic);
            Err(FfiError::Failed(
                "this build has Nym disabled; rebuild the FFI with --features nym".into(),
            ))
        }
        #[cfg(feature = "nym")]
        {
            use talkrypt_transport::{endpoint_scheme, select_endpoint, MultiTransport, Scheme};
            let rt = rt();
            let desc = ChatDescriptor::from_uri(&uri).map_err(FfiError::from)?;
            let suite = SuiteRegistry::with_defaults()
                .get_by_scheme_hash(&desc.scheme_hash())
                .map_err(FfiError::from)?;
            // Build only the legs the invite needs.
            let mut multi = MultiTransport::new();
            #[cfg(feature = "tor")]
            if desc.endpoints.iter().any(|e| e.contains(".onion")) {
                multi = multi.with(Scheme::Onion, shared_tor(&state_dir)?);
            }
            if desc
                .endpoints
                .iter()
                .any(|e| endpoint_scheme(e) == Scheme::Nym)
            {
                multi = multi.with(Scheme::Nym, shared_nym(&state_dir, &mnemonic)?);
            }
            // Join as a TreeKEM group MEMBER (the host is the committer) — see
            // host_nym. `establish` connects to the host and sends our KeyPackage;
            // the host admits us and sends a Welcome. Gossip lets us re-flood too.
            let (core, rx) = Core::new_group(
                IdentityKeyPair::generate(),
                suite,
                Arc::new(multi),
                desc.clone(),
                false,
            );
            core.enable_gossip();
            // Dial one endpoint, preferring the mixnet; fall back so a peer is
            // never stranded by a scheme we don't prefer.
            let prefs: &[Scheme] = &[Scheme::Nym, Scheme::Onion, Scheme::Tcp];
            let chosen: Vec<String> = select_endpoint(&desc.endpoints, prefs)
                .map(|s| vec![s.to_string()])
                .unwrap_or_default();
            rt.block_on(async { for_kind(desc.topology).establish(&core, &chosen).await })
                .map_err(FfiError::from)?;
            let invite = core.descriptor().to_uri();
            Ok(Arc::new(Self {
                rt,
                core,
                events: Mutex::new(rx),
                invite,
            }))
        }
    }

    /// Join a chat as a **linked device**: use the persistent `device` key and
    /// present the stored account certificate `chain_hex` (from [`link_accept`]),
    /// so peers who pinned the account resolve you as that account. `username` is
    /// the self-asserted label. The account key is never on this device — only
    /// the certificate chain is.
    #[uniffi::constructor]
    pub fn join_linked(
        uri: String,
        device: Arc<DeviceKey>,
        chain_hex: String,
        username: Option<String>,
    ) -> Result<Arc<Self>, FfiError> {
        let rt = rt();
        let desc = ChatDescriptor::from_uri(&uri).map_err(FfiError::from)?;
        // L3-01 / F-25: this is a clearnet-only entry point; refuse a require_anon
        // invite up front with the typed error (the Core::connect guard is the
        // central backstop for every path, incl. desktop/TUI).
        if desc.require_anon {
            return Err(FfiError::RequiresAnonymizingTransport);
        }
        let suite = SuiteRegistry::with_defaults()
            .get_by_scheme_hash(&desc.scheme_hash())
            .map_err(FfiError::from)?;
        let chain_bytes = parse_hex_bytes(&chain_hex)
            .ok_or_else(|| FfiError::Failed("link chain hex is malformed".into()))?;
        let chain = IdentityChain::decode(&chain_bytes).map_err(FfiError::from)?;
        let transport = Arc::new(TcpTransport::new("127.0.0.1:0"));
        let (core, rx) = Core::new(
            IdentityKeyPair::from_secret_bytes(device.kp.export_secret()),
            suite,
            transport,
            desc.clone(),
        );
        // Set the presentation BEFORE establishing, so the initiator's eager
        // presentation (sent as it connects) already carries our chain — the
        // host resolves us as the account on first contact, with no separate
        // post-connect announce (which would deliver the identity a second time).
        core.present_identity(chain, username);
        rt.block_on(async {
            for_kind(desc.topology)
                .establish(&core, &desc.endpoints)
                .await
        })
        .map_err(FfiError::from)?;
        let invite = core.descriptor().to_uri();
        Ok(Arc::new(Self {
            rt,
            core,
            events: Mutex::new(rx),
            invite,
        }))
    }

    /// Host a chat as a **linked device**: like [`Self::host`], but use the
    /// persistent `device` key and announce the stored account certificate
    /// `chain_hex` to joiners (so they resolve this host as the account).
    #[uniffi::constructor]
    pub fn host_linked(
        listen: String,
        channel: String,
        posture: String,
        device: Arc<DeviceKey>,
        chain_hex: String,
        username: Option<String>,
    ) -> Result<Arc<Self>, FfiError> {
        let rt = rt();
        let profile = posture_from(&posture).unwrap_or_else(KemProfile::pq_pure);
        let suite_id = dr_suite_id(profile);
        let suite = SuiteRegistry::with_defaults()
            .get(&suite_id)
            .map_err(FfiError::from)?;
        let chain_bytes = parse_hex_bytes(&chain_hex)
            .ok_or_else(|| FfiError::Failed("link chain hex is malformed".into()))?;
        let chain = IdentityChain::decode(&chain_bytes).map_err(FfiError::from)?;
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            &suite_id,
            vec![listen.clone()],
            channel,
        );
        let transport = Arc::new(TcpTransport::new(&listen));
        let (core, rx) = Core::new(
            IdentityKeyPair::from_secret_bytes(device.kp.export_secret()),
            suite,
            transport,
            desc,
        );
        rt.block_on(core.host()).map_err(FfiError::from)?;
        // Set the identity to present; joiners receive it as they connect.
        core.present_identity(chain, username);
        let invite = core.descriptor().to_uri();
        Ok(Arc::new(Self {
            rt,
            core,
            events: Mutex::new(rx),
            invite,
        }))
    }

    /// Join a chat as a **segment** sub-identity: the session authenticates as
    /// `segment` (a per-context unlinkable leaf key) and presents the full
    /// `account → device → segment` chain `chain_hex` (build it with
    /// [`account_segment_chain`] or [`linked_segment_chain`]). Peers who pinned
    /// the account still resolve you as that account, but two segments are
    /// unlinkable to each other (distinct leaf keys).
    #[uniffi::constructor]
    pub fn join_segment(
        uri: String,
        segment: Arc<SegmentKey>,
        chain_hex: String,
        username: Option<String>,
    ) -> Result<Arc<Self>, FfiError> {
        let rt = rt();
        let desc = ChatDescriptor::from_uri(&uri).map_err(FfiError::from)?;
        // L3-01 / F-25: clearnet-only entry point — refuse a require_anon invite up
        // front (typed; the Core::connect guard is the central backstop).
        if desc.require_anon {
            return Err(FfiError::RequiresAnonymizingTransport);
        }
        let suite = SuiteRegistry::with_defaults()
            .get_by_scheme_hash(&desc.scheme_hash())
            .map_err(FfiError::from)?;
        let chain_bytes = parse_hex_bytes(&chain_hex)
            .ok_or_else(|| FfiError::Failed("segment chain hex is malformed".into()))?;
        let chain = IdentityChain::decode(&chain_bytes).map_err(FfiError::from)?;
        let transport = Arc::new(TcpTransport::new("127.0.0.1:0"));
        let (core, rx) = Core::new(
            IdentityKeyPair::from_secret_bytes(segment.kp.export_secret()),
            suite,
            transport,
            desc.clone(),
        );
        // Present before establishing so the eager presentation carries the chain.
        core.present_identity(chain, username);
        rt.block_on(async {
            for_kind(desc.topology)
                .establish(&core, &desc.endpoints)
                .await
        })
        .map_err(FfiError::from)?;
        let invite = core.descriptor().to_uri();
        Ok(Arc::new(Self {
            rt,
            core,
            events: Mutex::new(rx),
            invite,
        }))
    }

    /// Host a chat as a **segment** sub-identity (see [`Self::join_segment`]): the
    /// session authenticates as `segment` and announces the `account → device →
    /// segment` chain `chain_hex` to joiners.
    #[uniffi::constructor]
    pub fn host_segment(
        listen: String,
        channel: String,
        posture: String,
        segment: Arc<SegmentKey>,
        chain_hex: String,
        username: Option<String>,
    ) -> Result<Arc<Self>, FfiError> {
        let rt = rt();
        let profile = posture_from(&posture).unwrap_or_else(KemProfile::pq_pure);
        let suite_id = dr_suite_id(profile);
        let suite = SuiteRegistry::with_defaults()
            .get(&suite_id)
            .map_err(FfiError::from)?;
        let chain_bytes = parse_hex_bytes(&chain_hex)
            .ok_or_else(|| FfiError::Failed("segment chain hex is malformed".into()))?;
        let chain = IdentityChain::decode(&chain_bytes).map_err(FfiError::from)?;
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            &suite_id,
            vec![listen.clone()],
            channel,
        );
        let transport = Arc::new(TcpTransport::new(&listen));
        let (core, rx) = Core::new(
            IdentityKeyPair::from_secret_bytes(segment.kp.export_secret()),
            suite,
            transport,
            desc,
        );
        rt.block_on(core.host()).map_err(FfiError::from)?;
        core.present_identity(chain, username);
        let invite = core.descriptor().to_uri();
        Ok(Arc::new(Self {
            rt,
            core,
            events: Mutex::new(rx),
            invite,
        }))
    }

    /// Send a message to the channel. Returns the message's `gossip_id` as hex so
    /// the app can correlate a later `Delivered` event to this exact message and
    /// show per-message delivery state (empty string only if sending failed).
    pub fn send(&self, text: String) -> Result<String, FfiError> {
        self.rt
            .block_on(self.core.send(&text))
            .map(|gid| gid.iter().map(|b| format!("{b:02x}")).collect())
            .map_err(FfiError::from)
    }

    /// Rotate this node's group leaf key for **post-compromise security**
    /// (SECURITY-AUDIT T-2): fresh ML-KEM path secrets AND a fresh ML-DSA-87 leaf
    /// signing key are generated and the resulting commit is broadcast, so a prior
    /// key compromise no longer lets an adversary read new messages or forge as us
    /// once the group applies it. Host-driven today; a no-op off a group or for a
    /// non-host member (member-initiated update is a follow-up). Safe to call
    /// periodically (e.g. on a timer or after suspected exposure).
    pub fn self_update(&self) -> Result<(), FfiError> {
        self.rt
            .block_on(self.core.self_update())
            .map_err(FfiError::from)
    }

    /// SUB-SPEC D2: propose promoting this ephemeral chat to persistent. `picked` are hex
    /// account fingerprints to carry over; `consent_rule` 0=unanimous/1=opt-in/2=host-
    /// mandate; `retention_mode` 0=fresh/1=carry/2=carry-from-point. `carry_from_secs` is
    /// the D3 CarryFromPoint marker (unix seconds; 0 for fresh/carry). Returns the hex
    /// promote_id that consents reference.
    pub fn propose_promote(
        &self,
        target_tier: u8,
        retention_mode: u8,
        consent_rule: u8,
        picked: Vec<String>,
        onion: String,
        carry_from_secs: u64,
    ) -> Option<String> {
        let picked_fps: Vec<[u8; 48]> = picked.iter().filter_map(|s| parse_fp_hex(s)).collect();
        self.rt
            .block_on(self.core.propose_promote(
                target_tier,
                retention_mode,
                consent_rule,
                picked_fps,
                onion,
                carry_from_secs,
            ))
            .ok()
            .map(|id| id.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// SUB-SPEC D2: consent to (or decline) the pending promotion `promote_id` (hex).
    pub fn respond_promote(&self, promote_id: String, accept: bool) {
        if let Some(id) = parse_id32(&promote_id) {
            let _ = self.rt.block_on(self.core.respond_promote(id, accept));
        }
    }

    /// The account fingerprint (hex) cryptographically bound to a group `leaf`
    /// (SECURITY-AUDIT T-3), or `None` if that leaf is an unverified pseudonym. A
    /// `Some` value is unforgeable by the host, so the UI can show a "verified
    /// account" badge vs. a pseudonymous sender.
    pub fn group_leaf_account(&self, leaf: u32) -> Option<String> {
        self.core.group_leaf_account(leaf).map(|fp| hex_fp(&fp))
    }

    /// D1 store-and-forward: turn this chat's persistent outbox on/off. When on,
    /// outgoing group messages are queued until delivered (acked) and re-sent on
    /// reconnect, so a member that was offline catches up.
    pub fn set_persistence(&self, on: bool) {
        self.core.set_persistence(on);
    }

    /// SUB-SPEC D3: erase this chat's sealed history + drop the in-memory backlog. Backs
    /// the Delete affordance and return-to-ephemeral (D3 invariant 4, recoverable).
    pub fn purge_history(&self) {
        self.core.purge_history();
    }

    /// SUB-SPEC D at-rest (restart survival): back this chat's outbox AND sealed history
    /// with an on-disk [`talkrypt_core::SealedFileStore`] rooted at `dir`, so un-acked
    /// messages and consented history survive an app/phone restart. Custody REUSES the
    /// device's identity factors: a `passphrase` and/or a hardware `wrapper` (StrongBox /
    /// Secure Enclave / Keystore). A passphrase alone is allowed (fully PQ-safe). A hardware
    /// wrapper is device-binding; per the QROM/L5 at-rest rule a hardware-ONLY store is
    /// allowed only if the wrapper attests a symmetric ≥256-bit wrap (`HardwareKeyWrapper::
    /// qrom_safe`) — a classical (RSA/ECC) secure element must be PAIRED WITH A PASSPHRASE,
    /// whose Argon2id key keeps the stored AES-256-GCM contents L5/QROM-safe even if the
    /// hardware wrap is later broken. At least one factor is required. (This message-data
    /// store does not offer the classical weak-tier opt-out; use a passphrase or a symmetric
    /// wrapper.) Rehydrates the outbox for this chat immediately. Call
    /// once, right after opening the chat and before `set_persistence(true)`.
    pub fn enable_at_rest(
        &self,
        dir: String,
        passphrase: Option<String>,
        wrapper: Option<Box<dyn HardwareKeyWrapper>>,
    ) -> Result<(), FfiError> {
        let pass = passphrase.filter(|p| !p.is_empty());
        if pass.is_none() && wrapper.is_none() {
            return Err(FfiError::Failed(
                "at-rest custody requires a passphrase and/or a hardware wrapper".into(),
            ));
        }
        let bridge = wrapper.map(WrapperBridge);
        let store = talkrypt_core::SealedFileStore::open(
            std::path::Path::new(&dir),
            pass.as_deref().map(|s| s.as_bytes()),
            bridge.as_ref().map(|b| b as &dyn talkrypt_core::KeyWrapper),
        )
        .map_err(FfiError::from)?;
        let store = std::sync::Arc::new(store);
        self.core.set_outbox_store(store.clone());
        self.core.set_history_store(store);
        Ok(())
    }

    /// SUB-SPEC D at-rest: the sealed history retained for this chat, decoded for redisplay
    /// after a restart (empty unless a promotion carried history and `enable_at_rest` — or a
    /// sealed history store — is set). Not ordered; sort by `ts` for display.
    pub fn load_history(&self) -> Vec<FfiHistoryRecord> {
        self.core
            .load_history()
            .into_iter()
            .map(|r| FfiHistoryRecord {
                from_hex: hex_fp(&r.from),
                ts: r.ts,
                text: r.text,
                marking: r.marking.map(|m| m.banner()),
            })
            .collect()
    }

    /// SUB-SPEC A / #68: drive pre-session presence over a host radio `backend` (BLE /
    /// Wi-Fi / any custom link). Under `policy` we advertise this chat's sealed beacon and
    /// scan for nearby ones — decrypting only those matching our invite and surfacing them as
    /// `FfiEvent::BeaconSeen`. Returns the [`FfiBeacon`] handle: keep it, and call
    /// `deliver_beacon` on it from your radio's scan callback. Call once per chat.
    pub fn start_local_presence(
        &self,
        backend: Box<dyn LocalBeaconBackend>,
        policy: AdvertisePolicy,
    ) -> std::sync::Arc<FfiBeacon> {
        let bridge = std::sync::Arc::new(FfiBeacon {
            backend,
            feed: std::sync::Mutex::new(None),
        });
        let beacon: std::sync::Arc<dyn talkrypt_transport::LocalBeacon> = bridge.clone();
        self.rt
            .block_on(self.core.start_local_presence(beacon, policy.into()));
        bridge
    }

    /// Carry this group's chat messages over a LoRa mesh node (Meshtastic /
    /// Meshcore) reached through a host `backend` (BLE / USB-serial), in ADDITION
    /// to the primary transport. `channel` is the mesh channel index our
    /// encapsulated frames are transmitted on. Returns the [`FfiMeshNode`] handle:
    /// keep it, and call `deliver_packet` on it from your radio's receive callback
    /// so inbound frames reach the engine. Received group frames surface as the
    /// usual `FfiEvent::Message` (self-authenticating; no new trust). Call once per
    /// chat. Foreign-traffic classification and native "downgrade" send are not yet
    /// exposed here (see docs/mesh-lora-backend.md).
    pub fn start_mesh_messaging(
        &self,
        backend: Box<dyn MeshNodeBackend>,
        channel: u8,
    ) -> std::sync::Arc<FfiMeshNode> {
        let bridge = std::sync::Arc::new(FfiMeshNode {
            backend,
            feed: std::sync::Mutex::new(None),
        });
        let node: std::sync::Arc<dyn talkrypt_transport::mesh::MeshNode> = bridge.clone();
        let policy = talkrypt_transport::mesh::MeshPolicy {
            channel,
            ..Default::default()
        };
        self.rt
            .block_on(self.core.start_mesh_messaging(node, policy));
        bridge
    }

    /// Carry this group's chat messages over the INTERNET via an MQTT broker: connect
    /// to `broker_host:broker_port` and publish/subscribe talkrypt fragments on
    /// `channel_name`. `channel` is the mesh channel index. `meshcore` selects the
    /// carriage: `false` → **Meshtastic** `ServiceEnvelope`/`PRIVATE_APP` packets on the
    /// `…/2/e/…` topic (interoperates with the real Meshtastic MQTT ecosystem);
    /// `true` → **Meshcore** companion channel-text frames on a distinct `…/mc/…` topic
    /// (a talkrypt↔talkrypt bridge — Meshcore has no standard MQTT-gateway envelope).
    /// Either way the Rust side OWNS the MQTT connection — no host backend needed,
    /// unlike the BLE/serial `start_mesh_messaging` — and talkrypt's PQ seal is the real
    /// envelope; the broker sees only ciphertext. Call once per chat. Needs the `mesh`
    /// feature in the built `.so` (else this errors) — build with `TALKRYPT_MESH=1`.
    /// Always exported (stable uniffi interface); the body is feature-split like
    /// `host_nym` — real on a `mesh`-built `.so`, an error otherwise.
    pub fn start_mesh_mqtt(
        &self,
        broker_host: String,
        broker_port: u16,
        channel_name: String,
        channel: u8,
        meshcore: bool,
    ) -> Result<(), FfiError> {
        #[cfg(feature = "mesh")]
        {
            use talkrypt_transport::mesh::mqtt::{connect, MqttConfig, MqttMethod};
            // Unique-ish per connect so two nodes on one broker don't collide on MQTT id.
            let uniq = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            // `meshcore = true` carries fragments as Meshcore companion channel-text
            // frames on a distinct `…/mc/…` topic; otherwise Meshtastic ServiceEnvelope
            // (interoperates with the real Meshtastic MQTT ecosystem).
            let method = if meshcore {
                MqttMethod::EncapsulatedMeshcore
            } else {
                MqttMethod::EncapsulatedMeshtastic
            };
            let cfg = MqttConfig {
                root: "msh/US".into(),
                channel_name,
                gateway_id: format!("!{uniq:08x}"),
                method,
                ..Default::default()
            };
            let client_id = format!("talkrypt-{uniq:x}");
            let node = self
                .rt
                .block_on(connect(&broker_host, broker_port, &client_id, cfg))
                .map_err(|e| FfiError::Failed(format!("mesh-over-MQTT connect failed: {e}")))?;
            let policy = talkrypt_transport::mesh::MeshPolicy {
                channel,
                ..Default::default()
            };
            self.rt
                .block_on(self.core.start_mesh_messaging(node, policy));
            Ok(())
        }
        #[cfg(not(feature = "mesh"))]
        {
            let _ = (&broker_host, broker_port, &channel_name, channel, meshcore);
            Err(FfiError::Failed(
                "this build lacks mesh-over-internet support — rebuild the .so with TALKRYPT_MESH=1 (--features mesh)".into(),
            ))
        }
    }

    /// D1: opt in as a group keeper — buffer opaque (encrypted) frames for offline
    /// peers and replay them on reconnect. Holds ciphertext only, never a group key.
    pub fn keeper_mode(&self, on: bool) {
        self.core.keeper_mode(on);
    }

    /// D1: re-send any un-acked outbox backlog to connected peers (idempotent).
    pub fn flush_outbox(&self) {
        self.rt.block_on(self.core.flush_outbox());
    }

    /// D1 Layer-B: run this (always-on) node as an anchor mailbox — accept deposits for
    /// offline recipients and serve them on fetch. Holds opaque ciphertext only.
    pub fn anchor_mode(&self, on: bool) {
        self.core.anchor_mode(on);
    }

    /// D1 Layer-B: ask connected anchors for any mail buffered for us (call on wake).
    pub fn fetch_mailbox(&self) {
        self.rt.block_on(self.core.fetch_mailbox());
    }

    /// Advertise this node's reachable routes to the group (SECURITY-AUDIT A-1) —
    /// its multi-homed endpoint set (e.g. `[onion, nym, lan]`), signed and gossiped
    /// so peers can reach it directly and reconnect via it if the host drops.
    pub fn advertise_routes(&self, endpoints: Vec<String>) {
        self.rt.block_on(self.core.advertise_routes(endpoints));
    }

    /// Reconnect over learned alternate routes when partitioned (SECURITY-AUDIT
    /// A-1). Returns the fingerprint (hex) reconnected to, or `None` if still
    /// connected or no route worked. Safe to call on every disconnect / on a timer.
    pub fn reconnect(&self) -> Option<String> {
        self.rt
            .block_on(self.core.reconnect())
            .map(|fp| hex_fp(&fp))
    }

    /// Set (or clear) this node's leading self-declared **name** for the chat
    /// (SUB-SPEC A). An empty `label` clears it. This is a *bare* (unverified) name;
    /// peers see it over your messages, tinted per the chat's trust policy. Call
    /// [`announce_presence`](Self::announce_presence) (or set a cadence) to broadcast.
    pub fn set_leading_name(&self, label: String) {
        if label.is_empty() {
            self.core.set_leading_name(None);
        } else {
            self.core
                .set_leading_name(Some(talkrypt_core::presence::NameEntry {
                    id: label.clone(),
                    label,
                    backing: talkrypt_core::presence::NameBacking::Bare,
                }));
        }
    }

    /// Set an ACCOUNT-LINKED (verified) leading name (SUB-SPEC A). Builds an
    /// account→this-device certificate so peers resolve this callsign at the Linked
    /// tier — insider-unforgeable, unlike a bare name. Also saved to the name book
    /// (id = label). Call [`announce_presence`](Self::announce_presence) to broadcast.
    /// Mirrors [`present_account`](Self::present_account) but for the CQ name path.
    pub fn set_linked_leading_name(&self, account: Arc<Account>, label: String) {
        let chain = IdentityChain::device(
            &account.kp,
            self.core.identity_public(),
            "device:app",
            now_secs(),
            self_present_expiry(),
        );
        let entry = talkrypt_core::presence::NameEntry {
            id: label.clone(),
            label,
            backing: talkrypt_core::presence::NameBacking::Account { chain },
        };
        self.core.add_name(entry.clone());
        self.core.set_leading_name(Some(entry));
    }

    /// Broadcast a fresh CQ of the current leading name to the chat now.
    pub fn announce_presence(&self) {
        self.rt.block_on(async {
            let _ = self.core.announce_presence().await;
        });
    }

    // ----- SUB-SPEC A: name book (multiple callsigns; persistence is the host's job) --

    /// Save a bare name to the book WITHOUT switching to it (`id` is a stable local
    /// handle; reusing an id replaces that entry). Account-linked names are added via
    /// the link flow, not here.
    pub fn add_bare_name(&self, id: String, label: String) {
        self.core.add_name(talkrypt_core::presence::NameEntry {
            id,
            label,
            backing: talkrypt_core::presence::NameBacking::Bare,
        });
    }

    /// Switch the leading name to a saved book entry (by id) and announce it. Returns
    /// false if no entry with that id exists.
    pub fn use_name(&self, id: String) -> bool {
        self.rt
            .block_on(async { self.core.use_name(&id).await.is_ok() })
    }

    /// Remove a saved name from the book. If it was the active leading name, the
    /// leading name is also cleared. Returns whether an entry was removed.
    pub fn remove_name(&self, id: String) -> bool {
        self.core.remove_name(&id)
    }

    /// The id of the active leading name, or empty string if none is set.
    pub fn leading_name_id(&self) -> String {
        self.core.leading_name_id().unwrap_or_default()
    }

    /// List the saved names (id, label, whether account-linked) for a picker UI.
    pub fn list_names(&self) -> Vec<FfiNameEntry> {
        self.core
            .name_book()
            .entries
            .into_iter()
            .map(|e| FfiNameEntry {
                id: e.id,
                label: e.label,
                linked: matches!(
                    e.backing,
                    talkrypt_core::presence::NameBacking::Account { .. }
                ),
            })
            .collect()
    }

    /// Opaque, encoded snapshot of the name book for the host to persist. Pair with
    /// [`load_name_book`](Self::load_name_book) at startup.
    pub fn name_book_blob(&self) -> Vec<u8> {
        self.core.name_book().encode()
    }

    /// Restore a name book previously saved via [`name_book_blob`](Self::name_book_blob).
    /// Ignores a malformed blob (leaves the book unchanged). Does not switch the
    /// leading name; call [`use_name`](Self::use_name).
    pub fn load_name_book(&self, blob: Vec<u8>) {
        if let Ok(book) = talkrypt_core::presence::NameBook::decode(&blob) {
            self.core.load_name_book(book);
        }
    }

    /// Configure the CQ auto re-beacon (SUB-SPEC A): `periodic_secs == 0` disables the
    /// periodic timer (manual/on-join announcements still fire). Clamped to a floor.
    pub fn set_presence_cadence(&self, periodic_secs: u64, on_message_id: bool) {
        let periodic = if periodic_secs == 0 {
            None
        } else {
            Some(periodic_secs)
        };
        // A periodic cadence spawns a timer task, which needs a Tokio runtime in
        // context. uniffi calls arrive on arbitrary host threads, so enter the
        // runtime explicitly (else the spawn panics off-runtime).
        let _guard = self.rt.enter();
        self.core
            .set_presence_cadence(talkrypt_core::presence::PresenceCadence {
                periodic_secs: periodic,
                on_message_id,
            });
    }

    /// Current periodic CQ interval in seconds (0 = periodic off). Lets a UI toggle
    /// one cadence field without clobbering the other.
    pub fn presence_cadence_secs(&self) -> u64 {
        self.core.presence_cadence().periodic_secs.unwrap_or(0)
    }

    /// Whether the on-message name-id (mode 3) is enabled.
    pub fn presence_cadence_on_message_id(&self) -> bool {
        self.core.presence_cadence().on_message_id
    }

    /// Viewer-local name-trust policy override (SUB-SPEC A §5): "signal" | "warn" |
    /// "suppress" tightens how homoglyph/collision names render; "" (empty) drops the
    /// override and follows the chat baseline. A viewer can only TIGHTEN the chat
    /// policy, never loosen it. Unknown non-empty values are ignored.
    pub fn set_name_trust_policy(&self, policy: String) {
        use talkrypt_core::nametrust::NameTrustPolicy;
        let p = match policy.as_str() {
            "" => None,
            "signal" => Some(NameTrustPolicy::SignalStyle),
            "warn" => Some(NameTrustPolicy::WarnOnCollision),
            "suppress" => Some(NameTrustPolicy::SuppressColliding),
            _ => return,
        };
        self.core.set_name_trust_policy(p);
    }

    // ----- SUB-SPEC B: linkage disclosure + opsec (Task 11) -----

    /// Set the linkage-disclosure opsec mode: "clean" | "selective" | "transparent"
    /// | "transparent-hide". Unknown values are ignored (mode unchanged).
    pub fn set_opsec_mode(&self, mode: String) {
        use talkrypt_core::linkage::OpsecMode;
        let m = match mode.as_str() {
            "clean" => OpsecMode::Clean,
            "selective" => OpsecMode::Selective,
            "transparent" => OpsecMode::Transparent { hide: false },
            "transparent-hide" => OpsecMode::Transparent { hide: true },
            _ => return,
        };
        self.core.set_opsec_mode(m);
    }

    /// Set the persistent grouping root (32-byte hex), shared across the user's
    /// sessions so a viewer can aggregate their leaves into one grouping. No-op on
    /// a malformed seed.
    pub fn set_grouping_root(&self, seed_hex: String) {
        if let Some(seed) = parse_hex32(&seed_hex) {
            self.core.set_grouping_root(seed);
        }
    }

    /// Define a grouping of the user's name-entry ids; returns its stable id.
    pub fn define_grouping(&self, name_ids: Vec<String>) -> String {
        self.core.define_grouping(&name_ids)
    }

    /// Disclose a grouping to the chat now (account-hidden). No-op under opsec Clean.
    pub fn present_grouping(&self, id: String) {
        self.rt
            .block_on(async { self.core.present_grouping(&id).await });
    }

    /// Auto-disclose the grouping on join (vs just the leading name).
    pub fn show_all_identities(&self, on: bool) {
        self.core.show_all_identities(on);
    }

    // ---- SUB-SPEC C: vouching (display-only; never gates access) --------------

    /// Vouch for a peer's account (durable trust). `fp_hex` = 96-char account fp.
    pub fn vouch_for_account(&self, fp_hex: String) {
        if let Some(fp) = parse_hex48(&fp_hex) {
            self.rt.block_on(async {
                self.core
                    .vouch_for(talkrypt_core::vouch::VouchTarget::Account(fp))
                    .await
            });
        }
    }

    /// Vouch for a peer's bare per-chat leaf (minimal, opsec-clean). `fp_hex` = leaf fp.
    pub fn vouch_for_leaf(&self, fp_hex: String) {
        if let Some(fp) = parse_hex48(&fp_hex) {
            self.rt.block_on(async {
                self.core
                    .vouch_for(talkrypt_core::vouch::VouchTarget::Leaf(fp))
                    .await
            });
        }
    }

    /// Withdraw a vouch for an account (additive-only: only removes a positive hint).
    pub fn revoke_vouch_account(&self, fp_hex: String) {
        if let Some(fp) = parse_hex48(&fp_hex) {
            self.rt.block_on(async {
                self.core
                    .revoke_vouch(talkrypt_core::vouch::VouchTarget::Account(fp))
                    .await
            });
        }
    }

    /// User-scope vouch threshold (viewer's own bar, stricter-only vs the chat).
    pub fn set_vouch_threshold_count(&self, count: u32) {
        self.core
            .set_vouch_threshold(talkrypt_core::vouch::Threshold::Count(count));
    }

    /// The current weighted vouch score for a subject (may be negative when the
    /// antibody rejected inflation; display snaps to neutral).
    pub fn vouch_score(&self, fp_hex: String) -> i64 {
        parse_hex48(&fp_hex)
            .map(|fp| self.core.vouch_decision(fp).weighted_score)
            .unwrap_or(0)
    }

    /// The honest distinct-people estimate for the chat (SUB-SPEC B sybil-count).
    pub fn sybil_estimate(&self) -> FfiSybilCount {
        let s = self.core.sybil_estimate();
        FfiSybilCount {
            distinct_accounts: s.distinct_accounts as u32,
            distinct_groupings: s.distinct_groupings as u32,
            isolated: s.isolated as u32,
            min_distinct_people: s.min_distinct_people as u32,
        }
    }

    /// Learned alternate routes per peer (SECURITY-AUDIT A-1): pairs of
    /// (device-fingerprint hex, endpoints). A reconnect flow tries these when the
    /// original host endpoint is dead, so a member is no longer partitioned by the
    /// founding host going offline.
    pub fn known_routes(&self) -> Vec<FfiRoute> {
        self.core
            .known_routes()
            .into_iter()
            .map(|(fp, endpoints)| FfiRoute {
                fingerprint: hex_fp(&fp),
                endpoints,
            })
            .collect()
    }

    /// The shareable invite URI for this chat (carries the `.onion` for a Tor
    /// host).
    pub fn invite_uri(&self) -> String {
        self.invite.clone()
    }

    /// Our safety number, for out-of-band verification.
    pub fn safety_number(&self) -> String {
        self.core.identity_public().safety_number()
    }

    /// Number of connected peers.
    pub fn peer_count(&self) -> u32 {
        self.core.peer_count() as u32
    }

    /// Non-blocking poll for the next event; `None` if none pending.
    pub fn poll_event(&self) -> Option<FfiEvent> {
        let mut rx = self.events.lock().unwrap_or_else(|e| e.into_inner());
        rx.try_recv().ok().map(map_event)
    }

    /// Add a **contact** by their account public key (raw ML-DSA-87 verifying-key
    /// bytes, as exchanged out of band via an invite/QR). `friend` is your own
    /// elevated label. A peer whose presented chain roots at this account then
    /// arrives as an `Identity` event with `contact = true`; nobody without the
    /// account's private key can forge that. Recognition only — NOT access.
    pub fn add_contact(&self, account_pubkey: Vec<u8>, name: Option<String>, friend: bool) {
        let account = IdentityPublic {
            sig_vk: account_pubkey,
        };
        self.core.add_contact(account, name, friend);
    }

    /// Add a contact from a hex-encoded account public key (persistence-friendly).
    pub fn add_contact_hex(&self, account_pubkey_hex: String, name: Option<String>, friend: bool) {
        if let Some(pk) = parse_hex_bytes(&account_pubkey_hex) {
            self.core
                .add_contact(IdentityPublic { sig_vk: pk }, name, friend);
        }
    }

    /// Add a just-seen account (from an `Identity` event) as a contact by its
    /// fingerprint hex — the Core resolves the full key it saw. Returns false if
    /// no such account was seen this session. Verify the safety number out of
    /// band first (see `seen_account_safety_number`).
    pub fn add_seen_contact(
        &self,
        account_fingerprint_hex: String,
        name: Option<String>,
        friend: bool,
    ) -> bool {
        match parse_fp_hex(&account_fingerprint_hex) {
            Some(fp) => self.core.add_seen_contact(fp, name, friend),
            None => false,
        }
    }

    /// The safety number of a just-seen account (by fingerprint hex), for an
    /// out-of-band check before adding it. Empty if not seen.
    pub fn seen_account_safety_number(&self, account_fingerprint_hex: String) -> String {
        match parse_fp_hex(&account_fingerprint_hex) {
            Some(fp) => self
                .core
                .seen_account(fp)
                .map(|a| a.safety_number())
                .unwrap_or_default(),
            None => String::new(),
        }
    }

    /// Export contacts for the host to persist (reload with `add_contact_hex`).
    pub fn export_contacts(&self) -> Vec<ContactRecord> {
        self.core
            .export_contacts()
            .into_iter()
            .map(|(pk, name, friend)| ContactRecord {
                account_pubkey_hex: hex_bytes(&pk),
                name: name.unwrap_or_default(),
                friend,
            })
            .collect()
    }

    /// Grant one account access to this hosted channel by its fingerprint hex
    /// (48-byte SHA3-384, 96 hex chars). Unilateral — the account need not be a
    /// contact, a friend, or a mutual. No-op if the hex is malformed.
    pub fn allow_account(&self, account_fingerprint_hex: String) {
        if let Some(fp) = parse_fp_hex(&account_fingerprint_hex) {
            self.core.allow_account(fp);
        }
    }

    /// Set this hosted channel's access mode. `"open"` admits anyone with the
    /// invite; `"contacts"` admits recognized contacts; `"friends"` admits
    /// contacts you've labeled friends; anything else leaves it unchanged.
    /// (Registry-restriction is the separate `restrict_to_anchor`.)
    pub fn set_access_mode(&self, mode: String) {
        match mode.as_str() {
            "open" => self.core.open_access(),
            "contacts" => self.core.restrict_to_contacts(),
            "friends" => self.core.restrict_to_friends(),
            _ => {}
        }
    }

    /// Present an account identity to peers: `chain_bytes` is an encoded
    /// `IdentityChain` (account→…→this device) and `username` an optional
    /// self-asserted label. Sent as the first frame *inside* the encrypted
    /// session. Not calling this leaves the client a pseudonym.
    pub fn present_identity(
        &self,
        chain_bytes: Vec<u8>,
        username: Option<String>,
    ) -> Result<(), FfiError> {
        let chain = IdentityChain::decode(&chain_bytes).map_err(FfiError::from)?;
        self.core.present_identity(chain, username);
        Ok(())
    }

    /// Revoke a device by its 96-hex fingerprint: the account signs a revocation
    /// and broadcasts it to connected peers, who then refuse that device even if
    /// its key leaks. Requires the issuing `account`. Returns false on bad input.
    pub fn revoke_device(
        &self,
        account: Arc<Account>,
        device_fingerprint_hex: String,
    ) -> Result<bool, FfiError> {
        let fp = parse_fp_hex(&device_fingerprint_hex)
            .ok_or_else(|| FfiError::Failed("device fingerprint must be 96 hex chars".into()))?;
        let rev = Revocation::issue(&account.kp, fp, now_secs());
        Ok(self.rt.block_on(self.core.broadcast_revocation(rev)))
    }

    /// Present THIS device as the given account: builds an account→device
    /// certificate (the account certifies this session's device key) and presents
    /// it inside the encrypted session. Required for the peer (or a registry-
    /// restricted host) to resolve you as that account. Also announces to any
    /// already-connected peers.
    pub fn present_account(&self, account: Arc<Account>, username: Option<String>) {
        let chain = IdentityChain::device(
            &account.kp,
            self.core.identity_public(),
            "device:app",
            now_secs(),
            self_present_expiry(),
        );
        self.core.present_identity(chain, username);
        self.rt.block_on(self.core.announce_identity());
    }

    /// Restrict this hosted chat to the members of the anchor at `anchor_uri`:
    /// pulls the anchor's registered account fingerprints and admits only those
    /// (others are silenced + disconnected). Returns how many accounts are
    /// allowed. Use an anchor you are a member of, or you lock yourself out.
    pub fn restrict_to_anchor(&self, anchor_uri: String) -> Result<u32, FfiError> {
        self.rt.block_on(async {
            let (mut client, _desc) = anchor_client(&anchor_uri).await?;
            let claims = client.list().await.map_err(FfiError::from)?;
            let allowed: std::collections::HashSet<[u8; 48]> = claims
                .iter()
                .map(|c| c.claim.account.fingerprint())
                .collect();
            let n = allowed.len() as u32;
            self.core.restrict_to_accounts(allowed);
            Ok(n)
        })
    }
}

// ===== username accounts + registry "anchors" =====

// ===== hardware-backed at-rest sealing (SECURITY-AUDIT R-8) =====

/// A host-implemented secure-element key wrapper, the mobile half of the
/// multiplatform sealing seam (`talkrypt_core::KeyWrapper`). The **host**
/// implements this against its platform API — Android Keystore / StrongBox
/// (a non-exportable, user-presence-gated `Cipher`) or iOS Secure Enclave — and
/// passes it in when sealing/unsealing. The Rust core never sees the secure
/// element's key: it hands over a random KEK to `wrap` and gets back an opaque
/// blob only this device can `unwrap`.
///
/// Note: this protects the seed **at rest**, not in use — today's secure
/// elements are classical-only and cannot hold/sign the PQ identity key, so the
/// seed is still unwrapped into memory to sign (see `custody_report` and
/// `docs/SECURITY-AUDIT.md` §3b).
#[uniffi::export(callback_interface)]
pub trait HardwareKeyWrapper: Send + Sync {
    /// Wrap (encrypt) `kek` with the device's secure element; return an opaque
    /// blob unwrappable only on this device. Return an error if the user
    /// declines a presence check or the key is unavailable.
    fn wrap(&self, kek: Vec<u8>) -> Result<Vec<u8>, FfiError>;
    /// Unwrap a blob previously produced by [`HardwareKeyWrapper::wrap`].
    fn unwrap(&self, wrapped: Vec<u8>) -> Result<Vec<u8>, FfiError>;
    /// QROM/L5 attestation: return `true` ONLY if this secure element wraps with a symmetric
    /// ≥256-bit key (e.g. an AES-256 Keystore/StrongBox/SE key), so the stored wrapped-KEK is
    /// quantum-safe at rest and a hardware-ONLY seal is permitted. Return `false` (the safe
    /// default) for a classical RSA/ECC wrap — then a passphrase is required (or the caller
    /// must explicitly accept the weak tier).
    fn qrom_safe(&self) -> bool;
}

/// Bridges a host [`HardwareKeyWrapper`] to the core [`talkrypt_core::KeyWrapper`]
/// trait the seal codec consumes.
struct WrapperBridge(Box<dyn HardwareKeyWrapper>);

impl talkrypt_core::KeyWrapper for WrapperBridge {
    fn wrap(&self, kek: &[u8]) -> std::result::Result<Vec<u8>, talkrypt_core::WrapError> {
        self.0
            .wrap(kek.to_vec())
            .map_err(|e| talkrypt_core::WrapError(e.to_string()))
    }
    fn unwrap(&self, wrapped: &[u8]) -> std::result::Result<Vec<u8>, talkrypt_core::WrapError> {
        self.0
            .unwrap(wrapped.to_vec())
            .map_err(|e| talkrypt_core::WrapError(e.to_string()))
    }
    fn qrom_safe(&self) -> bool {
        self.0.qrom_safe()
    }
}

impl From<talkrypt_core::CustodyTier> for CustodyTier {
    fn from(t: talkrypt_core::CustodyTier) -> Self {
        match t {
            talkrypt_core::CustodyTier::SoftwareSealed => CustodyTier::SoftwareSealed,
            talkrypt_core::CustodyTier::OsKeystore => CustodyTier::OsKeystore,
            talkrypt_core::CustodyTier::HardwareBacked => CustodyTier::HardwareBacked,
        }
    }
}

// ---------------------------------------------------------------------------
// SUB-SPEC A / #68 — host-supplied local-radio beacon backend (BLE / Wi-Fi / etc.).
// ---------------------------------------------------------------------------

/// Granularity of the pre-session presence beacon (mirrors
/// [`talkrypt_core::advert::AdvertisePolicy`]). `Off` = do not advertise (scan only).
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdvertisePolicy {
    Off,
    Fingerprint,
    Full,
}

impl From<AdvertisePolicy> for talkrypt_core::advert::AdvertisePolicy {
    fn from(p: AdvertisePolicy) -> Self {
        match p {
            AdvertisePolicy::Off => talkrypt_core::advert::AdvertisePolicy::Off,
            AdvertisePolicy::Fingerprint => talkrypt_core::advert::AdvertisePolicy::Fingerprint,
            AdvertisePolicy::Full => talkrypt_core::advert::AdvertisePolicy::Full,
        }
    }
}

/// A host radio backend (Android/Apple BLE, Linux BlueZ, Wi-Fi Aware, a USB-C link,
/// anything). The host implements this; talkrypt drives it. It only ever moves OPAQUE,
/// pre-sealed beacon bytes — never keys or plaintext. `advertise` starts/replaces the
/// broadcast; `stop` goes dark. Observed nearby beacons are pushed back IN via
/// [`FfiBeacon::deliver_beacon`] (a push model, since a callback can't return a stream).
#[uniffi::export(callback_interface)]
pub trait LocalBeaconBackend: Send + Sync {
    fn advertise(&self, blob: Vec<u8>) -> Result<(), FfiError>;
    fn stop(&self) -> Result<(), FfiError>;
}

/// The engine-side handle for a host beacon backend, returned by
/// [`TalkryptClient::start_local_presence`]. Bridges the host [`LocalBeaconBackend`] to the
/// core [`talkrypt_transport::LocalBeacon`] seam, and gives the host `deliver_beacon` to feed
/// in what its radio observes.
#[derive(uniffi::Object)]
pub struct FfiBeacon {
    backend: Box<dyn LocalBeaconBackend>,
    feed: std::sync::Mutex<Option<tokio::sync::mpsc::UnboundedSender<talkrypt_transport::Seen>>>,
}

#[async_trait::async_trait]
impl talkrypt_transport::LocalBeacon for FfiBeacon {
    async fn advertise(&self, blob: Vec<u8>) -> talkrypt_transport::Result<()> {
        self.backend
            .advertise(blob)
            .map_err(|e| talkrypt_transport::TransportError::Io(e.to_string()))
    }
    async fn stop(&self) -> talkrypt_transport::Result<()> {
        self.backend
            .stop()
            .map_err(|e| talkrypt_transport::TransportError::Io(e.to_string()))
    }
    async fn scan(&self) -> talkrypt_transport::Result<talkrypt_transport::BeaconScan> {
        let (scan, tx) = talkrypt_transport::BeaconScan::channel();
        *self.feed.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        Ok(scan)
    }
}

#[uniffi::export]
impl FfiBeacon {
    /// The host calls this from its radio's scan callback with an observed OPAQUE beacon
    /// (and an optional coarse source handle). talkrypt tries to decrypt it with the chat
    /// invite and, on success, emits `Event::BeaconSeen`. No-op before scanning has started.
    pub fn deliver_beacon(&self, blob: Vec<u8>, source: Option<String>) {
        if let Some(tx) = self.feed.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let _ = tx.send(talkrypt_transport::Seen { blob, source });
        }
    }
}

/// A host LoRa-mesh node backend (a phone talking to a T-Deck / node over BLE, a
/// desktop over USB-serial, etc.). The host implements this; talkrypt drives it.
/// It only ever moves OPAQUE, already-sealed fragment bytes — never keys or
/// plaintext. `mtu` is the usable application-payload bytes per packet (talkrypt
/// sizes its fragments to fit); `send` transmits one packet on a channel. Inbound
/// packets are pushed back IN via [`FfiMeshNode::deliver_packet`] (a push model,
/// since a callback can't return a stream).
#[uniffi::export(callback_interface)]
pub trait MeshNodeBackend: Send + Sync {
    fn mtu(&self) -> u32;
    fn send(&self, channel: u8, payload: Vec<u8>) -> Result<(), FfiError>;
}

/// The engine-side handle for a host mesh backend, returned by
/// [`TalkryptClient::start_mesh_messaging`]. Bridges the host [`MeshNodeBackend`]
/// to the core [`talkrypt_transport::mesh::MeshNode`] seam, and gives the host
/// `deliver_packet` to feed in what its radio receives.
#[derive(uniffi::Object)]
pub struct FfiMeshNode {
    backend: Box<dyn MeshNodeBackend>,
    feed: std::sync::Mutex<
        Option<tokio::sync::mpsc::UnboundedSender<talkrypt_transport::mesh::MeshPacket>>,
    >,
}

#[async_trait::async_trait]
impl talkrypt_transport::mesh::MeshNode for FfiMeshNode {
    fn mtu(&self) -> usize {
        self.backend.mtu() as usize
    }
    async fn send(&self, channel: u8, payload: &[u8]) -> talkrypt_transport::Result<()> {
        self.backend
            .send(channel, payload.to_vec())
            .map_err(|e| talkrypt_transport::TransportError::Io(e.to_string()))
    }
    async fn subscribe(&self) -> talkrypt_transport::Result<talkrypt_transport::mesh::MeshInbox> {
        let (inbox, tx) = talkrypt_transport::mesh::MeshInbox::channel();
        *self.feed.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        Ok(inbox)
    }
}

#[uniffi::export]
impl FfiMeshNode {
    /// The host calls this from its radio's receive callback with one inbound mesh
    /// packet: the `channel` it arrived on, the OPAQUE `payload` bytes, and an
    /// optional coarse `from` node id (indicative only, never an identity).
    /// talkrypt reassembles talkrypt fragments and processes each recovered group
    /// frame through the self-authenticating path (surfacing `Event::Message`);
    /// non-talkrypt bytes are dropped. No-op before messaging has started.
    pub fn deliver_packet(&self, channel: u8, payload: Vec<u8>, from: Option<u32>) {
        if let Some(tx) = self.feed.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let _ = tx.send(talkrypt_transport::mesh::MeshPacket {
                channel,
                payload,
                from,
            });
        }
    }
}

/// A Meshtastic `PRIVATE_APP` payload recovered from a `FromRadio` frame.
#[derive(uniffi::Record)]
pub struct MeshtasticRxFfi {
    pub channel: u8,
    pub from: Option<u32>,
    pub payload: Vec<u8>,
}

/// Encode a talkrypt fragment as a Meshtastic `ToRadio` protobuf (`PRIVATE_APP`,
/// broadcast) on `channel` — the raw bytes a BLE host writes to the node's ToRadio
/// characteristic (BLE needs no Stream API framing; GATT frames each write). Lets a
/// host implement a Meshtastic `MeshNodeBackend` as a dumb BLE pipe, reusing the
/// verified Rust codec instead of a Kotlin/Swift protobuf.
#[uniffi::export]
pub fn meshtastic_encode_toradio(channel: u8, payload: Vec<u8>) -> Vec<u8> {
    talkrypt_transport::mesh::meshtastic::encode_toradio(channel, &payload)
}

/// Parse a Meshtastic `FromRadio` protobuf (one GATT read); return its `PRIVATE_APP`
/// payload with the channel + coarse sender if it carries one, else `None` (config /
/// text / other ports). Forward a returned payload to
/// [`FfiMeshNode::deliver_packet`]. Never panics on malformed bytes.
#[uniffi::export]
pub fn meshtastic_parse_fromradio(bytes: Vec<u8>) -> Option<MeshtasticRxFfi> {
    talkrypt_transport::mesh::meshtastic::parse_fromradio(&bytes).map(|rx| MeshtasticRxFfi {
        channel: rx.channel,
        from: rx.from,
        payload: rx.payload,
    })
}

/// A Meshcore channel message recovered from a companion frame — the opaque
/// talkrypt fragment already base64-decoded out of the UTF-8 text field.
#[derive(uniffi::Record)]
pub struct MeshcoreRxFfi {
    pub channel: u8,
    pub payload: Vec<u8>,
}

/// Build a Meshcore `CMD_APP_START` companion payload identifying `app_name` — a
/// BLE host writes this to the RX characteristic once on connect (the node replies
/// with its self-info). Reuses the verified Rust codec so the host does no protocol
/// byte-twiddling.
#[uniffi::export]
pub fn meshcore_encode_app_start(app_name: String) -> Vec<u8> {
    talkrypt_transport::mesh::meshcore::encode_app_start(app_name.as_bytes())
}

/// Build a Meshcore `CMD_SEND_CHANNEL_TXT_MSG` companion payload carrying a talkrypt
/// fragment (base64-wrapped for the UTF-8 text field) on `channel` — the raw bytes a
/// BLE host writes to the RX characteristic (over BLE each write is one frame; no
/// serial length prefix).
#[uniffi::export]
pub fn meshcore_encode_channel_text(channel: u8, payload: Vec<u8>) -> Vec<u8> {
    talkrypt_transport::mesh::meshcore::encode_channel_text_b64(channel, &payload)
}

/// Parse a Meshcore companion channel-message frame (one BLE notification) and
/// base64-decode its text back to the opaque talkrypt fragment; `None` for other
/// codes / truncated / non-base64. Forward a returned payload to
/// [`FfiMeshNode::deliver_packet`]. Never panics.
#[uniffi::export]
pub fn meshcore_parse_channel_recv(bytes: Vec<u8>) -> Option<MeshcoreRxFfi> {
    talkrypt_transport::mesh::meshcore::parse_channel_recv_b64(&bytes)
        .map(|(channel, payload)| MeshcoreRxFfi { channel, payload })
}

/// Seal `secret` bytes into a portable at-rest envelope. Supply a `passphrase` (fully
/// PQ-safe, `SoftwareSealed`), or a hardware `wrapper` for a `HardwareBacked`, device-bound
/// blob. Per the QROM/L5 baseline a CLASSICAL hardware wrapper alone is refused (its
/// wrapped-KEK is quantum-recoverable at rest) — pair it with a passphrase, unless the
/// wrapper attests a symmetric ≥256-bit wrap via `HardwareKeyWrapper::qrom_safe`, in which
/// case hardware-only is QROM-safe and allowed. `unseal_secret` stays permissive so a
/// pre-existing hardware-only blob can still be read and re-sealed with a passphrase.
#[uniffi::export]
pub fn seal_secret(
    secret: Vec<u8>,
    passphrase: Option<String>,
    wrapper: Option<Box<dyn HardwareKeyWrapper>>,
) -> Result<Vec<u8>, FfiError> {
    ffi_secure_init();
    let mut secret = secret;
    let out = seal_bytes(&secret, passphrase.as_deref(), wrapper);
    secret.zeroize();
    out
}

/// Open an envelope produced by [`seal_secret`] (or `Account::seal`). Supply the
/// same factors it was sealed with; a missing factor, wrong passphrase, wrong
/// device, or any tampering fails.
#[uniffi::export]
pub fn unseal_secret(
    blob: Vec<u8>,
    passphrase: Option<String>,
    wrapper: Option<Box<dyn HardwareKeyWrapper>>,
) -> Result<Vec<u8>, FfiError> {
    ffi_secure_init();
    unseal_bytes(&blob, passphrase.as_deref(), wrapper)
}

/// Report the [`CustodyTier`] a sealed blob was produced at, without opening it
/// (so a UI can show "hardware-backed" vs "software-sealed").
#[uniffi::export]
pub fn sealed_tier(blob: Vec<u8>) -> Result<CustodyTier, FfiError> {
    Ok(talkrypt_core::tier_of(&blob)
        .map_err(FfiError::from)?
        .into())
}

/// Seal `secret` with the given factors (shared by the free fn and key methods).
fn seal_bytes(
    secret: &[u8],
    passphrase: Option<&str>,
    wrapper: Option<Box<dyn HardwareKeyWrapper>>,
) -> Result<Vec<u8>, FfiError> {
    let bridge = wrapper.map(WrapperBridge);
    let opts = talkrypt_core::SealOptions {
        passphrase: passphrase.map(|p| p.as_bytes()),
        wrapper: bridge.as_ref().map(|b| b as &dyn talkrypt_core::KeyWrapper),
        // Baseline QROM-safe: no weak opt-out here. A host whose secure element does a
        // symmetric (QROM-safe) wrap attests it via HardwareKeyWrapper::qrom_safe, which
        // lets hardware-only sealing through; otherwise a passphrase is required.
        ..Default::default()
    };
    talkrypt_core::seal(secret, opts).map_err(FfiError::from)
}

/// Unseal with the given factors.
fn unseal_bytes(
    blob: &[u8],
    passphrase: Option<&str>,
    wrapper: Option<Box<dyn HardwareKeyWrapper>>,
) -> Result<Vec<u8>, FfiError> {
    let bridge = wrapper.map(WrapperBridge);
    talkrypt_core::unseal(
        blob,
        passphrase.map(|p| p.as_bytes()),
        bridge.as_ref().map(|b| b as &dyn talkrypt_core::KeyWrapper),
    )
    .map_err(FfiError::from)
}

/// Unseal a blob to exactly a 32-byte seed, zeroizing the transient buffer.
fn unseal_seed(
    blob: &[u8],
    passphrase: Option<&str>,
    wrapper: Option<Box<dyn HardwareKeyWrapper>>,
) -> Result<[u8; 32], FfiError> {
    let mut bytes = unseal_bytes(blob, passphrase, wrapper)?;
    if bytes.len() != 32 {
        bytes.zeroize();
        return Err(FfiError::Failed("sealed seed has wrong length".into()));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(seed)
}

/// A username account identity (ML-DSA-87). Holds the long-term account key that
/// signs registry claims and certifies devices. Persist `seed_hex()` securely
/// (it is the account secret) and reload with [`Account::from_seed_hex`].
#[derive(uniffi::Object)]
pub struct Account {
    kp: IdentityKeyPair,
}

#[uniffi::export]
impl Account {
    /// Generate a fresh account.
    #[uniffi::constructor]
    pub fn generate() -> Arc<Self> {
        ffi_secure_init(); // RAM-capture hardening (R-8) + FIPS POST (R-5)
        Arc::new(Self {
            kp: IdentityKeyPair::generate(),
        })
    }

    /// Reload an account from its 64-hex-char seed.
    #[uniffi::constructor]
    pub fn from_seed_hex(seed_hex: String) -> Result<Arc<Self>, FfiError> {
        ffi_secure_init(); // RAM-capture hardening (R-8) + FIPS POST (R-5)
        let seed = parse_seed_hex(&seed_hex).map_err(FfiError::Failed)?;
        Ok(Arc::new(Self {
            kp: IdentityKeyPair::from_secret_bytes(seed),
        }))
    }

    /// Reload an account from a sealed blob (see [`Account::seal`]). Supply the
    /// same factors used to seal: a `passphrase`, a hardware `wrapper`, or both.
    /// The seed is unsealed straight into the account's page-locked store and
    /// never leaves Rust as plaintext.
    #[uniffi::constructor]
    pub fn from_sealed(
        blob: Vec<u8>,
        passphrase: Option<String>,
        wrapper: Option<Box<dyn HardwareKeyWrapper>>,
    ) -> Result<Arc<Self>, FfiError> {
        ffi_secure_init(); // RAM-capture hardening (R-8) + FIPS POST (R-5)
        let mut seed = unseal_seed(&blob, passphrase.as_deref(), wrapper)?;
        let kp = IdentityKeyPair::from_secret_bytes(seed);
        seed.zeroize();
        Ok(Arc::new(Self { kp }))
    }

    /// The 32-byte account seed as hex — the secret; store it protected.
    pub fn seed_hex(&self) -> String {
        hex_bytes(&self.kp.export_secret())
    }

    /// Seal this account's seed at rest into a portable envelope, **without**
    /// exposing the seed to the host. Prefer this over persisting `seed_hex()`.
    /// Pass a `passphrase` (fully PQ-safe), optionally WITH a hardware `wrapper`
    /// (Android StrongBox / Secure Enclave) for a `HardwareBacked`, device-bound
    /// blob. Per the QROM/L5 rule a hardware wrapper ALONE is refused (a non-PQ
    /// secure element may wrap the seed with quantum-breakable classical crypto),
    /// so a passphrase is required whenever a wrapper is used. Reload with
    /// [`Account::from_sealed`].
    pub fn seal(
        &self,
        passphrase: Option<String>,
        wrapper: Option<Box<dyn HardwareKeyWrapper>>,
    ) -> Result<Vec<u8>, FfiError> {
        let mut seed = self.kp.export_secret();
        let out = seal_bytes(&seed, passphrase.as_deref(), wrapper);
        seed.zeroize();
        out
    }

    /// The account public key (ML-DSA-87 verifying key) as hex.
    pub fn public_hex(&self) -> String {
        hex_bytes(&self.kp.public().sig_vk)
    }

    /// The account's safety number, for out-of-band verification.
    pub fn safety_number(&self) -> String {
        self.kp.public().safety_number()
    }
}

// ===== device linking (primary certifies a secondary device) =====

/// A persistent **device identity** (ML-DSA-87) for a *linked* secondary device
/// — the device that does NOT hold the account key. Generate it once, persist
/// `seed_hex()`, and reuse it so a link certificate ([`link_accept`]) stays valid
/// across sessions (the certificate certifies *this* device key). Distinct from
/// [`Account`], which holds the account secret.
#[derive(uniffi::Object)]
pub struct DeviceKey {
    kp: IdentityKeyPair,
}

#[uniffi::export]
impl DeviceKey {
    /// Generate a fresh device key.
    #[uniffi::constructor]
    pub fn generate() -> Arc<Self> {
        ffi_secure_init(); // RAM-capture hardening (R-8) + FIPS POST (R-5)
        Arc::new(Self {
            kp: IdentityKeyPair::generate(),
        })
    }

    /// Reload a device key from its 64-hex-char seed.
    #[uniffi::constructor]
    pub fn from_seed_hex(seed_hex: String) -> Result<Arc<Self>, FfiError> {
        ffi_secure_init(); // RAM-capture hardening (R-8) + FIPS POST (R-5)
        let seed = parse_seed_hex(&seed_hex).map_err(FfiError::Failed)?;
        Ok(Arc::new(Self {
            kp: IdentityKeyPair::from_secret_bytes(seed),
        }))
    }

    /// Reload a device key from a sealed blob (see [`DeviceKey::seal`]).
    #[uniffi::constructor]
    pub fn from_sealed(
        blob: Vec<u8>,
        passphrase: Option<String>,
        wrapper: Option<Box<dyn HardwareKeyWrapper>>,
    ) -> Result<Arc<Self>, FfiError> {
        ffi_secure_init(); // RAM-capture hardening (R-8) + FIPS POST (R-5)
        let mut seed = unseal_seed(&blob, passphrase.as_deref(), wrapper)?;
        let kp = IdentityKeyPair::from_secret_bytes(seed);
        seed.zeroize();
        Ok(Arc::new(Self { kp }))
    }

    /// The 32-byte device seed as hex — the secret; store it protected.
    pub fn seed_hex(&self) -> String {
        hex_bytes(&self.kp.export_secret())
    }

    /// Seal this device seed at rest into a portable envelope without exposing it
    /// to the host (see [`Account::seal`]). Reload with [`DeviceKey::from_sealed`].
    pub fn seal(
        &self,
        passphrase: Option<String>,
        wrapper: Option<Box<dyn HardwareKeyWrapper>>,
    ) -> Result<Vec<u8>, FfiError> {
        let mut seed = self.kp.export_secret();
        let out = seal_bytes(&seed, passphrase.as_deref(), wrapper);
        seed.zeroize();
        out
    }

    /// This device's fingerprint (96 hex chars). Give it to the account holder so
    /// they can revoke this device later if it is lost.
    pub fn fingerprint_hex(&self) -> String {
        hex_bytes(&self.kp.public().fingerprint())
    }

    /// This device's safety number, for out-of-band verification.
    pub fn safety_number(&self) -> String {
        self.kp.public().safety_number()
    }
}

/// The **primary** side of device linking: hold the account key and certify new
/// devices that connect with the one-time linking URI. Spawn it, show `uri()`
/// (as a QR in person), and keep this object alive while pairing. The account
/// key never leaves this device — only a signed device certificate is sent.
#[derive(uniffi::Object)]
pub struct LinkOffer {
    // The runtime keeps the linking accept loop alive.
    _rt: &'static Runtime,
    uri: String,
    account_safety_number: String,
}

#[uniffi::export]
impl LinkOffer {
    /// Host a linking offer bound to `listen` (host:port — use the device's
    /// reachable LAN address). `username` is advertised with the account to the
    /// new device. Returns a node whose `uri()` the NEW device passes to
    /// [`link_accept`].
    #[uniffi::constructor]
    pub fn host(
        account: Arc<Account>,
        listen: String,
        username: Option<String>,
    ) -> Result<Arc<Self>, FfiError> {
        let rt = rt();
        let suite = SuiteRegistry::with_defaults()
            .get(DEFAULT_SUITE_ID)
            .map_err(FfiError::from)?;
        // A one-time linking descriptor: its random invite token is the in-person
        // secret carried by the QR. The account key never crosses the wire.
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![listen.clone()],
            "#link",
        );
        let transport = Arc::new(TcpTransport::new(&listen));
        // The user explicitly initiated this one-time, time-bounded offer from the
        // app UI, so the device that presents the token inside the window is
        // authorized. The issued cert is short-lived (24h) and single-use
        // (SECURITY-AUDIT L1). Per-request device confirmation UX is a follow-up.
        let host = LinkHost::new(
            IdentityKeyPair::from_secret_bytes(account.kp.export_secret()),
            IdentityKeyPair::generate(),
            suite,
            transport,
            &desc,
            username,
            now_secs(),
        )
        .auto_approve();
        rt.block_on(host.run()).map_err(FfiError::from)?;
        Ok(Arc::new(Self {
            _rt: rt,
            uri: desc.to_uri(),
            account_safety_number: account.safety_number(),
        }))
    }

    /// The shareable linking URI (show as a QR to the new device).
    pub fn uri(&self) -> String {
        self.uri.clone()
    }

    /// The offering account's safety number — the new device should verify the
    /// value it gets back from `link_accept` matches this, out of band.
    pub fn account_safety_number(&self) -> String {
        self.account_safety_number.clone()
    }
}

/// **New-device** side of linking: connect to a [`LinkOffer`] `uri`, get this
/// `device` certified under the offering account, and return the certificate to
/// persist. `label` is a human note recorded in the certificate (e.g. "phone").
/// Verify `account_safety_number` against the primary out of band before
/// trusting. Blocking (runs its own runtime).
#[uniffi::export]
pub fn link_accept(
    device: Arc<DeviceKey>,
    uri: String,
    label: String,
) -> Result<LinkResult, FfiError> {
    let rt = Runtime::new().map_err(FfiError::from)?;
    rt.block_on(async move {
        let desc = ChatDescriptor::from_uri(&uri).map_err(FfiError::from)?;
        let suite = SuiteRegistry::with_defaults()
            .get_by_scheme_hash(&desc.scheme_hash())
            .map_err(FfiError::from)?;
        let endpoint = desc
            .endpoints
            .first()
            .cloned()
            .ok_or_else(|| FfiError::Failed("link URI has no endpoint".into()))?;
        let transport = Arc::new(TcpTransport::new("127.0.0.1:0"));
        let linked = LinkClient::request(
            &device.kp,
            suite,
            transport,
            &desc,
            &endpoint,
            label,
            now_secs(),
        )
        .await
        .map_err(FfiError::from)?;
        Ok(LinkResult {
            chain_hex: hex_bytes(&linked.chain.encode()),
            account_safety_number: linked.account.safety_number(),
            username: linked.username.unwrap_or_default(),
            device_fingerprint_hex: hex_bytes(&device.kp.public().fingerprint()),
        })
    })
}

// ===== segment sub-identities (mutually-unlinkable contextual identities) =====

/// A **segment** key (ML-DSA-87): a contextual sub-identity certified by a device
/// key (a signature subtree `account → device → segment`). Different segments
/// authenticate different sessions with *different* leaf keys, so they are
/// mutually unlinkable at the session/transport layer, yet each still resolves to
/// the same account for a contact who pinned it (the chain roots at the account).
/// Generate one per context (e.g. "work", "activism"), persist `seed_hex()`.
#[derive(uniffi::Object)]
pub struct SegmentKey {
    kp: IdentityKeyPair,
}

#[uniffi::export]
impl SegmentKey {
    /// Generate a fresh segment key.
    #[uniffi::constructor]
    pub fn generate() -> Arc<Self> {
        ffi_secure_init(); // RAM-capture hardening (R-8) + FIPS POST (R-5)
        Arc::new(Self {
            kp: IdentityKeyPair::generate(),
        })
    }

    /// Reload a segment key from its 64-hex-char seed.
    #[uniffi::constructor]
    pub fn from_seed_hex(seed_hex: String) -> Result<Arc<Self>, FfiError> {
        ffi_secure_init(); // RAM-capture hardening (R-8) + FIPS POST (R-5)
        let seed = parse_seed_hex(&seed_hex).map_err(FfiError::Failed)?;
        Ok(Arc::new(Self {
            kp: IdentityKeyPair::from_secret_bytes(seed),
        }))
    }

    /// The 32-byte segment seed as hex — the secret; store it protected.
    pub fn seed_hex(&self) -> String {
        hex_bytes(&self.kp.export_secret())
    }

    /// This segment's fingerprint (96 hex chars) — the key that authenticates a
    /// session presented as this segment. Distinct per segment (unlinkability).
    pub fn fingerprint_hex(&self) -> String {
        hex_bytes(&self.kp.public().fingerprint())
    }

    /// This segment's safety number. Two segments of the same account have
    /// different safety numbers — that is the point (they are unlinkable).
    pub fn safety_number(&self) -> String {
        self.kp.public().safety_number()
    }
}

/// Build an `account → device → segment` chain when you **hold the account key**
/// (the primary-device path): the account certifies `device`, then `device`
/// certifies `segment`. Returns the encoded chain as hex; present it with
/// [`TalkryptClient::join_segment`] / [`TalkryptClient::host_segment`], whose
/// session authenticates as `segment`. `label` is recorded in the segment cert
/// (e.g. "segment:work").
#[uniffi::export]
pub fn account_segment_chain(
    account: Arc<Account>,
    device: Arc<DeviceKey>,
    segment: Arc<SegmentKey>,
    label: String,
) -> String {
    let now = now_secs();
    let expiry = now.saturating_add(SELF_PRESENT_CERT_TTL);
    let chain = IdentityChain::device(&account.kp, device.kp.public(), "device:app", now, expiry)
        .extend(
            &device.kp,
            segment.kp.public(),
            format!("segment:{label}"),
            now,
            expiry,
        );
    hex_bytes(&chain.encode())
}

/// Build an `account → device → segment` chain when this is a **linked device**
/// (you hold `device` and its `account → device` certificate `device_chain_hex`
/// from [`link_accept`], but NOT the account key): `device` certifies `segment`
/// and the link is appended. The account key is never needed — a linked device
/// mints its own segments. Returns the encoded chain as hex.
#[uniffi::export]
pub fn linked_segment_chain(
    device: Arc<DeviceKey>,
    device_chain_hex: String,
    segment: Arc<SegmentKey>,
    label: String,
) -> Result<String, FfiError> {
    let bytes = parse_hex_bytes(&device_chain_hex)
        .ok_or_else(|| FfiError::Failed("device chain hex is malformed".into()))?;
    let device_chain = IdentityChain::decode(&bytes).map_err(FfiError::from)?;
    let chain = device_chain.extend(
        &device.kp,
        segment.kp.public(),
        format!("segment:{label}"),
        now_secs(),
        self_present_expiry(),
    );
    Ok(hex_bytes(&chain.encode()))
}

/// A username **registry "anchor"** hosted on this device: a directory mapping
/// usernames to account keys. Spawn one and share its `uri()` so others can
/// register/resolve against it (e.g. via [`anchor_register`]/[`anchor_resolve`]).
#[derive(uniffi::Object)]
pub struct AnchorNode {
    // The runtime keeps the registry's background accept loop alive.
    _rt: &'static Runtime,
    uri: String,
    _server: RegistryServer,
}

#[uniffi::export]
impl AnchorNode {
    /// Spawn a registry anchor bound to `listen` (host:port — use the device's
    /// LAN/hotspot address so others can reach it) on `channel`. Returns a node
    /// whose `uri()` is the shareable anchor location.
    #[uniffi::constructor]
    pub fn host(listen: String, channel: String) -> Result<Arc<Self>, FfiError> {
        let rt = rt();
        let suite = SuiteRegistry::with_defaults()
            .get(DEFAULT_SUITE_ID)
            .map_err(FfiError::from)?;
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Persistent,
            DEFAULT_SUITE_ID,
            vec![listen.clone()],
            channel,
        );
        let transport = Arc::new(TcpTransport::new(&listen));
        let server = RegistryServer::new(IdentityKeyPair::generate(), suite, transport, &desc);
        rt.block_on(server.run()).map_err(FfiError::from)?;
        Ok(Arc::new(Self {
            _rt: rt,
            uri: desc.to_uri(),
            _server: server,
        }))
    }

    /// The shareable anchor URI (give this to others to register/resolve).
    pub fn uri(&self) -> String {
        self.uri.clone()
    }
}

/// Connect to an anchor at `uri` and return a client + parsed descriptor.
async fn anchor_client(uri: &str) -> Result<(RegistryClient, ChatDescriptor), FfiError> {
    let desc = ChatDescriptor::from_uri(uri).map_err(FfiError::from)?;
    let suite = SuiteRegistry::with_defaults()
        .get_by_scheme_hash(&desc.scheme_hash())
        .map_err(FfiError::from)?;
    let endpoint = desc
        .endpoints
        .first()
        .cloned()
        .ok_or_else(|| FfiError::Failed("anchor URI has no endpoint".into()))?;
    let id = IdentityKeyPair::generate();
    let client = RegistryClient::connect(
        &id,
        suite,
        Arc::new(TcpTransport::new("0.0.0.0:0")),
        &desc,
        &endpoint,
    )
    .await
    .map_err(FfiError::from)?;
    Ok((client, desc))
}

/// The channel a `talkrypt://` invite/link URI encodes (e.g. `#link` for a
/// device-linking offer, so the app can route it to `link_accept` instead of
/// joining it as a chat). Empty string if the URI can't be parsed.
#[uniffi::export]
pub fn invite_channel(uri: String) -> String {
    ChatDescriptor::from_uri(&uri)
        .map(|d| d.channel)
        .unwrap_or_default()
}

/// True if the invite's dial endpoint is a Tor onion address — so the joiner
/// must route over Tor (`join_tor`) rather than plain TCP (`join`). The `.onion`
/// lives inside the base32-encoded descriptor, not the literal URI text, so this
/// decodes the descriptor to check. False on a malformed URI or a LAN invite.
#[uniffi::export]
pub fn invite_is_onion(uri: String) -> bool {
    ChatDescriptor::from_uri(&uri)
        .map(|d| d.endpoints.iter().any(|e| e.contains(".onion")))
        .unwrap_or(false)
}

/// Whether an invite advertises a Nym mixnet endpoint (a `nym:` address in the
/// decoded descriptor). The app uses this to route a mixnet invite through
/// `join_nym`. False on a malformed URI or an invite with no Nym endpoint.
#[uniffi::export]
pub fn invite_has_nym(uri: String) -> bool {
    ChatDescriptor::from_uri(&uri)
        .map(|d| d.endpoints.iter().any(|e| e.starts_with("nym:")))
        .unwrap_or(false)
}

/// True if the invite REQUIRES an anonymizing transport (SECURITY-AUDIT F-25):
/// the host marked it Tor/Nym-only, and the flag is bound into the invite's root
/// so it can't be stripped by a man-in-the-middle to force a clearnet downgrade.
/// The plain `join` constructor refuses such an invite; the app must use
/// `join_tor`/`join_nym`. False on a malformed URI or a non-anon invite.
#[uniffi::export]
pub fn invite_requires_anon(uri: String) -> bool {
    ChatDescriptor::from_uri(&uri)
        .map(|d| d.require_anon)
        .unwrap_or(false)
}

/// Register `account` under `username` at the anchor at `uri` (you must hold the
/// account key). The binding is self-signed by the account, so the anchor can't
/// forge it. Blocking (runs its own runtime).
#[uniffi::export]
pub fn anchor_register(
    uri: String,
    account: Arc<Account>,
    username: String,
) -> Result<(), FfiError> {
    let rt = Runtime::new().map_err(FfiError::from)?;
    rt.block_on(async move {
        let (mut client, _desc) = anchor_client(&uri).await?;
        let claim = SignedClaim::issue(&account.kp, username, now_secs());
        client.register(&claim).await.map_err(FfiError::from)
    })
}

/// Resolve `username` at the anchor at `uri`. Returns the resolved account's
/// **safety number** (verify it out of band) or `None` if unbound/inconsistent.
#[uniffi::export]
pub fn anchor_resolve(uri: String, username: String) -> Result<Option<String>, FfiError> {
    let rt = Runtime::new().map_err(FfiError::from)?;
    rt.block_on(async move {
        let (mut client, _desc) = anchor_client(&uri).await?;
        let claims = client.resolve(&username).await.map_err(FfiError::from)?;
        Ok(resolve_across(&username, &claims).map(|acct| acct.safety_number()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// SECURITY-AUDIT F-25: an invite that requires an anonymizing transport must
    /// be refused by the plain (clearnet TCP) `join`, before any dial — the caller
    /// has to use `join_tor`/`join_nym`. The boolean helper exposes the same signal
    /// so the app can route correctly without relying on the error.
    #[test]
    fn f25_require_anon_invite_refuses_plain_join() {
        let uri = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            "",
            vec![],
            "#anon",
        )
        .with_require_anon(true)
        .to_uri();
        assert!(invite_requires_anon(uri.clone()));
        let err = TalkryptClient::join(uri)
            .err()
            .expect("plain join must refuse an anon-required invite");
        // Typed cause — the app can match this to route to join_tor/join_nym.
        assert!(matches!(err, FfiError::RequiresAnonymizingTransport));
    }

    /// L3-01: the previously-unguarded clearnet entry points — `join_linked` and
    /// `join_segment` — must ALSO refuse a require_anon invite (they built a plain
    /// TcpTransport with no check, leaking the real IP). Now typed, fail-fast.
    #[test]
    fn l3_01_require_anon_refused_on_linked_and_segment_join() {
        let uri = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            "",
            vec![],
            "#anon",
        )
        .with_require_anon(true)
        .to_uri();
        let e1 = TalkryptClient::join_linked(uri.clone(), DeviceKey::generate(), String::new(), None)
            .err()
            .expect("join_linked must refuse an anon-required invite");
        assert!(matches!(e1, FfiError::RequiresAnonymizingTransport));
        let e2 = TalkryptClient::join_segment(uri, SegmentKey::generate(), String::new(), None)
            .err()
            .expect("join_segment must refuse an anon-required invite");
        assert!(matches!(e2, FfiError::RequiresAnonymizingTransport));
    }

    /// The FFI beacon bridge forwards advertise/stop to the host backend and feeds
    /// `deliver_beacon` pushes into the scan stream the core drives.
    #[tokio::test]
    async fn ffi_beacon_bridge_forwards_and_feeds_scan() {
        use talkrypt_transport::LocalBeacon;
        struct Fake(std::sync::Arc<std::sync::Mutex<(Vec<Vec<u8>>, bool)>>);
        impl LocalBeaconBackend for Fake {
            fn advertise(&self, blob: Vec<u8>) -> Result<(), FfiError> {
                self.0.lock().unwrap_or_else(|e| e.into_inner()).0.push(blob);
                Ok(())
            }
            fn stop(&self) -> Result<(), FfiError> {
                self.0.lock().unwrap_or_else(|e| e.into_inner()).1 = true;
                Ok(())
            }
        }
        let state = std::sync::Arc::new(std::sync::Mutex::new((Vec::new(), false)));
        let bridge = FfiBeacon {
            backend: Box::new(Fake(state.clone())),
            feed: std::sync::Mutex::new(None),
        };
        // advertise + stop forward to the host backend.
        LocalBeacon::advertise(&bridge, b"blob".to_vec())
            .await
            .unwrap();
        LocalBeacon::stop(&bridge).await.unwrap();
        assert_eq!(state.lock().unwrap_or_else(|e| e.into_inner()).0, vec![b"blob".to_vec()]);
        assert!(state.lock().unwrap_or_else(|e| e.into_inner()).1);
        // scan opens a channel; deliver_beacon (host radio callback) feeds it.
        let mut scan = LocalBeacon::scan(&bridge).await.unwrap();
        bridge.deliver_beacon(b"seen".to_vec(), Some("mac:1".into()));
        let s = scan.next().await.unwrap();
        assert_eq!(s.blob, b"seen");
        assert_eq!(s.source.as_deref(), Some("mac:1"));
    }

    /// The FFI mesh bridge reports the backend MTU, forwards `send` to the host
    /// backend, and feeds `deliver_packet` pushes into the inbox the core drives.
    #[tokio::test]
    async fn ffi_mesh_node_bridge_forwards_and_feeds_inbox() {
        use talkrypt_transport::mesh::MeshNode;
        struct Fake(std::sync::Arc<std::sync::Mutex<Vec<(u8, Vec<u8>)>>>);
        impl MeshNodeBackend for Fake {
            fn mtu(&self) -> u32 {
                233
            }
            fn send(&self, channel: u8, payload: Vec<u8>) -> Result<(), FfiError> {
                self.0.lock().unwrap_or_else(|e| e.into_inner()).push((channel, payload));
                Ok(())
            }
        }
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let bridge = FfiMeshNode {
            backend: Box::new(Fake(sent.clone())),
            feed: std::sync::Mutex::new(None),
        };
        // mtu + send forward to the host backend.
        assert_eq!(MeshNode::mtu(&bridge), 233);
        MeshNode::send(&bridge, 2, b"frag".to_vec().as_slice())
            .await
            .unwrap();
        assert_eq!(sent.lock().unwrap_or_else(|e| e.into_inner()).as_slice(), &[(2u8, b"frag".to_vec())]);
        // subscribe opens the inbox; deliver_packet (host radio callback) feeds it.
        let mut inbox = MeshNode::subscribe(&bridge).await.unwrap();
        bridge.deliver_packet(2, b"inbound".to_vec(), Some(0xabcd));
        let p = inbox.next().await.unwrap();
        assert_eq!(p.channel, 2);
        assert_eq!(p.payload, b"inbound");
        assert_eq!(p.from, Some(0xabcd));
    }

    /// Two segments of one account both resolve to that account (a contact who
    /// pinned it recognizes both), yet they authenticate with distinct leaf keys
    /// — mutually unlinkable contextual identities. Exercises the exact surface
    /// the app's Segments screen calls.
    #[test]
    fn segments_belong_to_account_but_are_unlinkable() {
        let account = Account::generate();
        let device = DeviceKey::generate();
        let work = SegmentKey::generate();
        let play = SegmentKey::generate();

        // Distinct leaf keys → unlinkable at the session/transport layer.
        assert_ne!(work.fingerprint_hex(), play.fingerprint_hex());
        assert_ne!(work.safety_number(), play.safety_number());

        let work_chain =
            account_segment_chain(account.clone(), device.clone(), work.clone(), "work".into());
        assert!(!work_chain.is_empty());

        // A host pins the account; the "work" segment joins and resolves AS the
        // account (contact = true), proving the segment belongs to the account.
        let host = TalkryptClient::host(
            "127.0.0.1:19957".into(),
            "#seg".into(),
            "pq-pure".into(),
            None,
            None,
        )
        .expect("host");
        host.add_contact_hex(account.public_hex(), Some("alice".into()), false);
        let joiner = TalkryptClient::join_segment(host.invite_uri(), work, work_chain, None)
            .expect("join seg");

        let mut resolved_as_account = false;
        for _ in 0..50 {
            while let Some(ev) = host.poll_event() {
                if let FfiEvent::Identity { contact, .. } = ev {
                    if contact {
                        resolved_as_account = true;
                    }
                }
            }
            if resolved_as_account {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(
            resolved_as_account,
            "a segment must resolve as the account that roots its chain"
        );
        assert_eq!(joiner.peer_count(), 1);

        // The linked-device path (no account key): obtain a real account→device
        // chain via linking, then mint a segment under the device key alone.
        let offer =
            LinkOffer::host(account.clone(), "127.0.0.1:19958".into(), None).expect("offer");
        let res = link_accept(device.clone(), offer.uri(), "phone".into()).expect("link");
        let seg_chain =
            linked_segment_chain(device, res.chain_hex, play, "play".into()).expect("seg chain");
        // It decodes, has 2 links (account→device→segment), and roots at the
        // same account — a linked device minted a segment with no account key.
        let decoded = IdentityChain::decode(&parse_hex_bytes(&seg_chain).unwrap()).unwrap();
        assert_eq!(decoded.links.len(), 2);
        assert_eq!(
            decoded.links.first().unwrap().issuer.fingerprint(),
            account.kp.public().fingerprint()
        );
    }

    /// Spawn an anchor, register a username, and resolve it back — the exact
    /// surface the app's Anchors screen calls.
    #[test]
    fn anchor_host_register_resolve() {
        let anchor = AnchorNode::host("127.0.0.1:19944".into(), "#anchor".into()).expect("anchor");
        let uri = anchor.uri();
        assert!(uri.starts_with("talkrypt://"));

        let account = Account::generate();
        anchor_register(uri.clone(), account.clone(), "alice".into()).expect("register");

        // Resolves to the same account's safety number.
        let sn = anchor_resolve(uri.clone(), "alice".into()).expect("resolve call");
        assert_eq!(sn, Some(account.safety_number()));
        // Unknown name resolves to None.
        assert_eq!(
            anchor_resolve(uri, "nobody".into()).expect("resolve call"),
            None
        );

        // Seed round-trips so the app can persist + reload the account.
        let reloaded = Account::from_seed_hex(account.seed_hex()).expect("reload");
        assert_eq!(reloaded.safety_number(), account.safety_number());
    }

    /// Full device-linking flow over the FFI: a primary certifies a new device,
    /// then that linked device joins a chat and is resolved as the pinned
    /// account — the exact surface the app's linking screen calls.
    #[test]
    fn link_then_chat_as_linked_device() {
        // Primary holds the account and offers linking.
        let account = Account::generate();
        let offer = LinkOffer::host(
            account.clone(),
            "127.0.0.1:19955".into(),
            Some("alice".into()),
        )
        .expect("offer");
        assert_eq!(offer.account_safety_number(), account.safety_number());

        // A new device gets certified under the account.
        let device = DeviceKey::generate();
        let res = link_accept(device.clone(), offer.uri(), "phone".into()).expect("link");
        assert_eq!(res.account_safety_number, account.safety_number());
        assert_eq!(res.username, "alice");
        assert!(!res.chain_hex.is_empty());
        assert_eq!(res.device_fingerprint_hex, device.fingerprint_hex());

        // A separate host pins the account as a contact; the linked device joins
        // presenting its certificate → the host resolves it as that contact. The
        // host also presents ITS OWN account *before* the joiner connects, so the
        // host→joiner identity travels the reactive responder path (the exact
        // on-device scenario that surfaced "identity chain did not bind").
        let host = TalkryptClient::host(
            "127.0.0.1:19956".into(),
            "#linked".into(),
            "pq-pure".into(),
            None,
            None,
        )
        .expect("host");
        let host_account = Account::generate();
        host.present_account(host_account.clone(), Some("bob".into()));
        host.add_contact_hex(account.public_hex(), Some("alice".into()), false);
        let joiner = TalkryptClient::join_linked(
            host.invite_uri(),
            device,
            res.chain_hex,
            Some("alice".into()),
        )
        .expect("join linked");

        let mut saw_contact = false;
        for _ in 0..50 {
            while let Some(ev) = host.poll_event() {
                if let FfiEvent::Identity {
                    contact, username, ..
                } = ev
                {
                    if contact && username == "alice" {
                        saw_contact = true;
                    }
                }
            }
            if saw_contact {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(
            saw_contact,
            "linked device must resolve as the pinned account/contact"
        );
        assert_eq!(joiner.peer_count(), 1);

        // Reverse direction: the linked joiner must resolve the host's presented
        // account (NOT raise "identity chain did not bind to peer").
        let mut saw_host_identity = false;
        for _ in 0..50 {
            while let Some(ev) = joiner.poll_event() {
                match ev {
                    FfiEvent::Identity { username, .. } if username == "bob" => {
                        saw_host_identity = true;
                    }
                    FfiEvent::Error { message } => {
                        panic!("linked joiner rejected the host identity: {message}");
                    }
                    _ => {}
                }
            }
            if saw_host_identity {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(
            saw_host_identity,
            "linked joiner must resolve the host's presented account"
        );
    }

    /// Exercise the full FFI facade: host, join, send, receive — the exact
    /// surface other languages call.
    #[test]
    fn ffi_host_join_send_receive() {
        let addr = "127.0.0.1:19922".to_string();
        let host =
            TalkryptClient::host(addr, "#ffi".into(), "pq-pure".into(), None, None).expect("host");
        let uri = host.invite_uri();
        assert!(uri.starts_with("talkrypt://"));
        assert!(!host.safety_number().is_empty());

        let joiner = TalkryptClient::join(uri).expect("join");
        joiner.send("hello via ffi".into()).expect("send");

        // Poll the host for the decrypted message (background tasks are async).
        let mut got = None;
        for _ in 0..50 {
            while let Some(ev) = host.poll_event() {
                if let FfiEvent::Message { text, .. } = ev {
                    got = Some(text);
                }
            }
            if got.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(got.as_deref(), Some("hello via ffi"));
        assert_eq!(joiner.peer_count(), 1);
    }

    /// SUB-SPEC A (§6 FFI): the name book add/list/select/remove + persistence blob
    /// round-trip through the FFI, as an Android/iOS picker would drive it.
    #[test]
    fn ffi_name_book_add_list_select_and_persist() {
        let c = TalkryptClient::host(
            "127.0.0.1:19940".into(),
            "#nb".into(),
            "pq-pure".into(),
            None,
            None,
        )
        .expect("host");
        c.add_bare_name("home".into(), "Tango".into());
        c.add_bare_name("work".into(), "Foxtrot".into());
        let names = c.list_names();
        assert_eq!(names.len(), 2);
        assert!(names.iter().all(|e| !e.linked));
        assert_eq!(c.leading_name_id(), "", "nothing active until we pick one");

        // Select one → it becomes the active leading name.
        assert!(c.use_name("work".into()));
        assert_eq!(c.leading_name_id(), "work");
        assert!(!c.use_name("ghost".into()), "unknown id is a clean false");

        // Persist and restore into a fresh client.
        let blob = c.name_book_blob();
        let c2 = TalkryptClient::host(
            "127.0.0.1:19941".into(),
            "#nb2".into(),
            "pq-pure".into(),
            None,
            None,
        )
        .expect("host2");
        assert!(c2.list_names().is_empty());
        c2.load_name_book(blob);
        assert_eq!(c2.list_names().len(), 2);
        assert!(c2.use_name("home".into()));
        assert_eq!(c2.leading_name_id(), "home");

        // Removing the active name clears the leading pointer.
        assert!(c2.remove_name("home".into()));
        assert_eq!(c2.leading_name_id(), "");
        assert_eq!(c2.list_names().len(), 1);
    }

    /// SUB-SPEC A (§6 FFI): an account-linked leading name set over the FFI resolves
    /// at the verified Linked tier on the peer, and is saved to the name book.
    #[test]
    fn ffi_linked_leading_name_resolves_at_linked_tier() {
        let host = TalkryptClient::host(
            "127.0.0.1:19942".into(),
            "#lname".into(),
            "pq-pure".into(),
            None,
            None,
        )
        .expect("host");
        let joiner = TalkryptClient::join(host.invite_uri()).expect("join");
        let account = Account::generate();
        joiner.set_linked_leading_name(account, "Victor".into());
        joiner.announce_presence();
        // The host resolves the joiner's name at the verified Linked tier.
        let mut tier = None;
        for _ in 0..50 {
            while let Some(ev) = host.poll_event() {
                if let FfiEvent::Name { label, tier: t, .. } = ev {
                    if label == "Victor" {
                        tier = Some(t);
                    }
                }
            }
            if tier.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(
            tier.as_deref(),
            Some("Linked"),
            "an account-linked leading name resolves at the Linked tier"
        );
        // It is saved to the book, flagged as linked.
        assert!(joiner
            .list_names()
            .iter()
            .any(|e| e.label == "Victor" && e.linked));
    }

    /// SUB-SPEC A (§6 FFI): the CQ cadence getters let a UI toggle one field without
    /// clobbering the other (round-trips through set_presence_cadence).
    #[test]
    fn ffi_presence_cadence_getters_roundtrip() {
        let c = TalkryptClient::host(
            "127.0.0.1:19943".into(),
            "#cad".into(),
            "pq-pure".into(),
            None,
            None,
        )
        .expect("host");
        assert_eq!(c.presence_cadence_secs(), 0);
        assert!(!c.presence_cadence_on_message_id());
        // Turn on the on-message id while leaving periodic off.
        c.set_presence_cadence(0, true);
        assert_eq!(c.presence_cadence_secs(), 0);
        assert!(c.presence_cadence_on_message_id());
        // Turn on periodic (clamped to the 60s floor) while preserving on-message.
        c.set_presence_cadence(300, c.presence_cadence_on_message_id());
        assert_eq!(c.presence_cadence_secs(), 300);
        assert!(c.presence_cadence_on_message_id());
    }

    /// SUB-SPEC A (§5): a host-baseline name-trust policy set at creation travels in
    /// the invite/descriptor, so joiners inherit it (they may still tighten locally).
    #[test]
    fn ffi_host_baseline_name_policy_travels_in_invite() {
        use talkrypt_core::nametrust::NameTrustPolicy;
        let warn = TalkryptClient::host(
            "127.0.0.1:19945".into(),
            "#pol".into(),
            "pq-pure".into(),
            None,
            Some("warn".into()),
        )
        .expect("host");
        let d = ChatDescriptor::from_uri(&warn.invite_uri()).expect("decode invite");
        assert_eq!(d.name_trust_policy, NameTrustPolicy::WarnOnCollision);
        // Default (None) stays SignalStyle.
        let dflt = TalkryptClient::host(
            "127.0.0.1:19946".into(),
            "#pol2".into(),
            "pq-pure".into(),
            None,
            None,
        )
        .expect("host");
        let d2 = ChatDescriptor::from_uri(&dflt.invite_uri()).expect("decode invite");
        assert_eq!(d2.name_trust_policy, NameTrustPolicy::SignalStyle);
    }

    /// Multi-session foundation: two independent chats run at once and don't
    /// cross-talk — the assumption the Android session manager relies on.
    #[test]
    fn two_concurrent_chats_are_independent() {
        let a = TalkryptClient::host(
            "127.0.0.1:19931".into(),
            "#a".into(),
            "pq-pure".into(),
            None,
            None,
        )
        .expect("host a");
        let b = TalkryptClient::host(
            "127.0.0.1:19932".into(),
            "#b".into(),
            "pq-pure".into(),
            None,
            None,
        )
        .expect("host b");
        let ja = TalkryptClient::join(a.invite_uri()).expect("join a");
        let jb = TalkryptClient::join(b.invite_uri()).expect("join b");
        ja.send("alpha".into()).expect("send a");
        jb.send("beta".into()).expect("send b");

        let mut on_a: Vec<String> = Vec::new();
        let mut on_b: Vec<String> = Vec::new();
        for _ in 0..50 {
            while let Some(ev) = a.poll_event() {
                if let FfiEvent::Message { text, .. } = ev {
                    on_a.push(text);
                }
            }
            while let Some(ev) = b.poll_event() {
                if let FfiEvent::Message { text, .. } = ev {
                    on_b.push(text);
                }
            }
            if !on_a.is_empty() && !on_b.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(on_a.contains(&"alpha".to_string()), "chat A got: {on_a:?}");
        assert!(on_b.contains(&"beta".to_string()), "chat B got: {on_b:?}");
        // No cross-talk between the two rooms.
        assert!(!on_a.contains(&"beta".to_string()));
        assert!(!on_b.contains(&"alpha".to_string()));
    }

    /// `host` with an endpoint override advertises that address in the invite
    /// (not the bound one), yet a joiner dialing the advertised address still
    /// completes the handshake + exchanges a message. This is what lets a host
    /// bind 0.0.0.0 but hand out a reachable LAN/public IP (or, on an Android
    /// emulator, the host-loopback alias 10.0.2.2). It also proves the endpoint
    /// is a dial hint only — never part of the session root — the same property
    /// `host_tor`'s onion-swap depends on.
    #[test]
    fn host_endpoint_override_advertises_not_binds() {
        let host = TalkryptClient::host(
            "0.0.0.0:19933".into(),
            "#ep".into(),
            "pq-pure".into(),
            Some("127.0.0.1:19933".into()),
            None,
        )
        .expect("host");
        // The invite carries the advertised endpoint, not the 0.0.0.0 bind addr.
        let desc = ChatDescriptor::from_uri(&host.invite_uri()).expect("decode invite");
        assert_eq!(desc.endpoints, vec!["127.0.0.1:19933".to_string()]);

        // A joiner dialing the advertised address handshakes + delivers.
        let joiner = TalkryptClient::join(host.invite_uri()).expect("join");
        joiner.send("via advertised endpoint".into()).expect("send");
        let mut got = None;
        for _ in 0..50 {
            while let Some(ev) = host.poll_event() {
                if let FfiEvent::Message { text, .. } = ev {
                    got = Some(text);
                }
            }
            if got.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(got.as_deref(), Some("via advertised endpoint"));
        assert_eq!(joiner.peer_count(), 1);
    }

    /// A joiner must pick its transport from the INVITE, not a UI toggle: an
    /// onion invite needs Tor, a LAN invite needs plain TCP. `invite_is_onion`
    /// drives that — it decodes the descriptor (the `.onion` is inside the base32,
    /// never in the URI text, so a substring check on the URI always fails).
    #[test]
    fn invite_is_onion_detects_endpoint_kind() {
        let lan = TalkryptClient::host(
            "127.0.0.1:19934".into(),
            "#x".into(),
            "pq-pure".into(),
            None,
            None,
        )
        .expect("lan host");
        assert!(
            !invite_is_onion(lan.invite_uri()),
            "LAN invite is not onion"
        );
        // A naive substring check on the URI text wrongly reports false even for onions.
        assert!(!lan.invite_uri().contains(".onion"));

        let onionish = TalkryptClient::host(
            "127.0.0.1:19935".into(),
            "#x".into(),
            "pq-pure".into(),
            Some("abcdefghij234567.onion:9779".into()),
            None,
        )
        .expect("onion-advertised host");
        assert!(
            invite_is_onion(onionish.invite_uri()),
            "onion endpoint detected"
        );
        assert!(!onionish.invite_uri().contains(".onion")); // proves the substring check is insufficient

        assert!(!invite_is_onion("talkrypt://not-base32!!!".into()));
    }

    /// A Rust stand-in for a host's secure element, exercising the
    /// `HardwareKeyWrapper` callback seam the way Android/iOS will. "Wraps" by
    /// XOR-ing with a per-instance pad so a different instance (a different
    /// "device") cannot unwrap.
    struct FakeSecureElement {
        pad: u8,
    }
    impl HardwareKeyWrapper for FakeSecureElement {
        fn wrap(&self, kek: Vec<u8>) -> Result<Vec<u8>, FfiError> {
            Ok(kek.iter().map(|b| b ^ self.pad).collect())
        }
        fn unwrap(&self, wrapped: Vec<u8>) -> Result<Vec<u8>, FfiError> {
            Ok(wrapped.iter().map(|b| b ^ self.pad).collect())
        }
        fn qrom_safe(&self) -> bool {
            // Models a CLASSICAL secure element (the conservative default): hardware-only
            // sealing through it therefore requires a passphrase.
            false
        }
    }

    #[test]
    fn account_hardware_seal_via_callback_requires_passphrase_qrom_l5() {
        let account = Account::generate();
        let seed = account.seed_hex();

        // QROM/L5: a classical secure element alone is quantum-breakable at rest, so a
        // hardware-wrapper-ONLY seal is refused — a passphrase is required alongside it.
        assert!(
            account
                .seal(None, Some(Box::new(FakeSecureElement { pad: 0x5A })))
                .is_err(),
            "hardware-only account seal must be refused (QROM/L5)"
        );

        // Two-factor (passphrase + device wrapper) is HardwareBacked and round-trips.
        let blob = account
            .seal(
                Some("pass".into()),
                Some(Box::new(FakeSecureElement { pad: 0x5A })),
            )
            .expect("seal");
        assert_eq!(
            sealed_tier(blob.clone()).unwrap(),
            CustodyTier::HardwareBacked
        );

        // Reload on the same "device" with the passphrase → same seed, same identity.
        let reloaded = Account::from_sealed(
            blob.clone(),
            Some("pass".into()),
            Some(Box::new(FakeSecureElement { pad: 0x5A })),
        )
        .expect("from_sealed");
        assert_eq!(reloaded.seed_hex(), seed);
        assert_eq!(reloaded.public_hex(), account.public_hex());

        // A different "device" cannot open it, even with the right passphrase.
        assert!(Account::from_sealed(
            blob,
            Some("pass".into()),
            Some(Box::new(FakeSecureElement { pad: 0x11 }))
        )
        .is_err());
    }

    #[test]
    fn account_two_factor_seal_needs_passphrase_and_device() {
        let account = Account::generate();
        let seed = account.seed_hex();
        let blob = account
            .seal(
                Some("pass".into()),
                Some(Box::new(FakeSecureElement { pad: 0x42 })),
            )
            .expect("seal");
        assert_eq!(
            sealed_tier(blob.clone()).unwrap(),
            CustodyTier::HardwareBacked
        );

        // Both factors → ok.
        let ok = Account::from_sealed(
            blob.clone(),
            Some("pass".into()),
            Some(Box::new(FakeSecureElement { pad: 0x42 })),
        )
        .expect("both factors");
        assert_eq!(ok.seed_hex(), seed);

        // Missing passphrase, wrong passphrase, or missing device → all fail.
        assert!(Account::from_sealed(
            blob.clone(),
            None,
            Some(Box::new(FakeSecureElement { pad: 0x42 }))
        )
        .is_err());
        assert!(Account::from_sealed(
            blob.clone(),
            Some("WRONG".into()),
            Some(Box::new(FakeSecureElement { pad: 0x42 }))
        )
        .is_err());
        assert!(Account::from_sealed(blob, Some("pass".into()), None).is_err());
    }

    #[test]
    fn software_only_seal_secret_free_fns() {
        let secret = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f".to_vec();
        let blob = seal_secret(secret.clone(), Some("pw".into()), None).expect("seal");
        assert_eq!(
            sealed_tier(blob.clone()).unwrap(),
            CustodyTier::SoftwareSealed
        );
        assert_eq!(
            unseal_secret(blob, Some("pw".into()), None).unwrap(),
            secret
        );
    }
}
