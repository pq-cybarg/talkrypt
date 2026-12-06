//! Real Tor transport via Arti (`tor` feature).
//!
//! `dial` connects to a peer `.onion` through the Tor network; `listen`
//! launches an onion service and yields inbound connections. Both directions
//! exchange the same length-framed ciphertext as every other transport, so the
//! engine is unchanged — this is a drop-in [`Transport`].
//!
//! Persistence:
//!   * [`OnionPersistence::Ephemeral`] — a temp state dir, so the onion key
//!     (and thus the `.onion` address) lives only for this process.
//!   * [`OnionPersistence::Persistent`] — a caller-provided state dir; the
//!     same `.onion` returns across restarts. (Encrypted-at-rest sealing of
//!     that directory is handled by `talkrypt-server`, Phase 8.)
//!
//! Runtime verification of the onion path requires a live Tor bootstrap; see
//! the `#[ignore]` integration test at the bottom.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BridgeConfigBuilder, CfgPath};
use arti_client::{DataStream, TorClient, TorClientConfig};
use async_trait::async_trait;
use futures::StreamExt;
use safelog::DisplayRedacted;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::{handle_rend_requests, HsNickname};
use tor_rtcompat::PreferredRuntime;

use crate::framing::{read_frame, write_frame};
use crate::{
    Endpoint, FrameReader, FrameWriter, Listener, Result, Stream, Transport, TransportError,
    TransportStatus,
};

/// Virtual onion port the chat protocol uses.
const ONION_PORT: u16 = 9100;

/// Bounded backlog of accepted-but-not-yet-`accept()`ed inbound streams
/// (SECURITY-AUDIT F-27). An unbounded queue let an attacker who knows the onion
/// address flood inbound rendezvous faster than the app drains, growing memory
/// without backpressure; a bounded channel makes the accept loop wait instead.
const ACCEPT_BACKLOG: usize = 256;

/// A Tor dial target must be an onion service — its host (everything before the
/// final `:port`) must end in `.onion` (SECURITY-AUDIT F-23). Arti's `connect`
/// would otherwise treat a clearnet `host:port` as an **exit-circuit**
/// destination: an unauthenticated `talkrypt://` invite listing
/// `evil.clearnet.example:443` (alone or multi-homed alongside a real `.onion`)
/// would make a "Tor" client open an exit connection to the attacker's server and
/// write the first handshake frame to it — an online-confirmation + handshake
/// fingerprint leak to a clearnet observer, breaking the onion-only posture a Tor
/// user assumes (message plaintext stays sealed, but the metadata break is real).
/// A malformed/non-canonical onion still goes to Tor's onion resolver (it fails to
/// resolve), never an exit, so the `.onion` suffix is the sufficient gate.
fn is_onion_target(target: &str) -> bool {
    let host = target.rsplit_once(':').map(|(h, _)| h).unwrap_or(target);
    host.ends_with(".onion")
}

fn io<E: std::fmt::Display>(e: E) -> TransportError {
    TransportError::Io(e.to_string())
}

/// Exponential-backoff delay schedule (seconds) BETWEEN the `max` onion-rendezvous
/// dial attempts: `base, base*2, …`, each capped at `cap`. Length is `max - 1`
/// (there is no wait after the final attempt). Pure + bounded so it is unit-tested
/// directly; the dial loop sleeps these between `TorClient::connect` retries.
/// Rationale: Arti's fresh-onion establishment + client rendezvous can take minutes
/// (a freshly published descriptor is still propagating; Arti is slower here than
/// C-tor), so a one-shot dial would abort a join on a transient first failure.
fn onion_retry_delays(max: usize, base: u64, cap: u64) -> Vec<u64> {
    let mut d = base.max(1);
    let mut out = Vec::new();
    for _ in 1..max {
        out.push(d.min(cap));
        d = d.saturating_mul(2);
    }
    out
}

/// Onion-service key persistence mode.
#[derive(Clone, Debug)]
pub enum OnionPersistence {
    /// Fresh onion key per process (temp state dir).
    Ephemeral,
    /// Stable onion key stored under this directory.
    Persistent { state_dir: PathBuf },
}

/// A pluggable transport binary (e.g. obfs4, snowflake) for anti-censorship.
#[derive(Clone, Debug)]
pub struct PluggableTransport {
    /// Protocol names this binary provides, e.g. `["obfs4"]` or `["snowflake"]`.
    pub protocols: Vec<String>,
    /// Path or name of the PT client binary (e.g. `/usr/bin/lyrebird`).
    pub binary_path: String,
}

/// Anti-censorship configuration: bridges + pluggable transports, for reaching
/// Tor where direct access is blocked.
#[derive(Clone, Debug, Default)]
pub struct AntiCensorship {
    /// Full bridge lines, e.g. `"Bridge obfs4 1.2.3.4:443 <FP> cert=... iat-mode=0"`.
    pub bridge_lines: Vec<String>,
    /// Pluggable transports to launch and use for those bridges.
    pub transports: Vec<PluggableTransport>,
}

/// A Tor transport backed by a bootstrapped Arti client. A single bootstrapped
/// client is designed to be SHARED across many sessions (it multiplexes streams
/// and can run several onion services), so callers should `Arc` it once and
/// reuse it rather than bootstrapping per chat.
pub struct ArtiTransport {
    // Arti 0.48: `create_unbootstrapped()` yields an `Arc<TorClient>` (was a bare
    // `TorClient` in 0.42). All `self.client.*` calls deref through the `Arc`.
    client: Arc<TorClient<PreferredRuntime>>,
    nickname: String,
    onion_addr: Mutex<Option<String>>,
    // Distinguishes onion services when one shared client hosts several chats:
    // the first keeps the base nickname (stable .onion), the rest are suffixed.
    svc_counter: std::sync::atomic::AtomicU64,
    // Kept alive so the ephemeral state dir is not deleted early.
    _tempdir: Option<tempfile::TempDir>,
}

impl ArtiTransport {
    /// Bootstrap a Tor client and prepare to host/dial onion services.
    pub async fn bootstrap(persistence: OnionPersistence, nickname: &str) -> Result<Self> {
        Self::bootstrap_with(persistence, nickname, None).await
    }

    /// Bootstrap with optional anti-censorship (bridges + pluggable transports).
    pub async fn bootstrap_with(
        persistence: OnionPersistence,
        nickname: &str,
        anti_censorship: Option<&AntiCensorship>,
    ) -> Result<Self> {
        Self::bootstrap_with_progress(persistence, nickname, anti_censorship, None).await
    }

    /// Like [`bootstrap_with`], but reports directory-bootstrap progress as a
    /// fraction in `0.0..=1.0` to `progress` as it runs — for a live
    /// "Bootstrapping Tor X%" UI. The first cold bootstrap is the slow part; this
    /// is what lets the user see how far along it is.
    ///
    /// [`bootstrap_with`]: Self::bootstrap_with
    pub async fn bootstrap_with_progress(
        persistence: OnionPersistence,
        nickname: &str,
        anti_censorship: Option<&AntiCensorship>,
        progress: Option<Box<dyn Fn(f32) + Send>>,
    ) -> Result<Self> {
        // rustls 0.23 panics if it can't auto-pick a CryptoProvider when more
        // than one (ring + aws-lc-rs) is compiled in — which happens via feature
        // unification in larger builds (e.g. Android). Install one explicitly,
        // process-wide, before any TLS is used. Idempotent; ignore "already set".
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (config, tempdir) = build_config(&persistence, anti_censorship)?;
        // Create the client unbootstrapped so we can watch its bootstrap status
        // stream while it bootstraps, then drive the bootstrap ourselves.
        let client = TorClient::builder()
            .config(config)
            .bootstrap_behavior(arti_client::BootstrapBehavior::Manual)
            .create_unbootstrapped()
            .map_err(|e| io(format!("tor client init failed: {e}")))?;
        if let Some(cb) = progress {
            let mut events = client.bootstrap_events();
            tokio::spawn(async move {
                while let Some(status) = events.next().await {
                    let frac = status.as_frac();
                    cb(frac);
                    if frac >= 1.0 {
                        break;
                    }
                }
            });
        }
        client
            .bootstrap()
            .await
            .map_err(|e| io(format!("tor bootstrap failed: {e}")))?;
        Ok(Self {
            client,
            nickname: nickname.to_string(),
            onion_addr: Mutex::new(None),
            svc_counter: std::sync::atomic::AtomicU64::new(0),
            _tempdir: tempdir,
        })
    }

    /// The hosted onion address, once `listen` has been called.
    pub fn onion_address(&self) -> Option<String> {
        self.onion_addr.lock().unwrap().clone()
    }
}

fn build_config(
    p: &OnionPersistence,
    anti_censorship: Option<&AntiCensorship>,
) -> Result<(TorClientConfig, Option<tempfile::TempDir>)> {
    let mut builder = TorClientConfig::builder();
    let tempdir = match p {
        OnionPersistence::Ephemeral => {
            let td = tempfile::tempdir().map_err(io)?;
            // The onion-service KEY (identity) stays in the per-run temp `state` dir,
            // so it is fresh every process (unlinkable). But the Tor DIRECTORY cache
            // (consensus + microdescriptors) is PUBLIC network data — identical for
            // every Tor user and carrying no activity — so we persist it in a stable
            // shared location. A warm directory cache cuts Arti bootstrap from ~10s
            // (cold: re-download the whole consensus) to ~2-3s, without weakening the
            // ephemeral-identity property. (Set TALKRYPT_TOR_NO_CACHE=1 for a fully
            // trace-free run at the cost of a cold bootstrap each time.)
            let cache_dir = if std::env::var_os("TALKRYPT_TOR_NO_CACHE").is_some() {
                td.path().join("cache")
            } else {
                std::env::temp_dir().join("talkrypt-tor-dircache")
            };
            builder
                .storage()
                .state_dir(CfgPath::new_literal(td.path().join("state")))
                .cache_dir(CfgPath::new_literal(cache_dir));
            Some(td)
        }
        OnionPersistence::Persistent { state_dir } => {
            builder
                .storage()
                .state_dir(CfgPath::new_literal(state_dir.join("state")))
                .cache_dir(CfgPath::new_literal(state_dir.join("cache")));
            None
        }
    };

    if let Some(ac) = anti_censorship {
        for line in &ac.bridge_lines {
            let bridge: BridgeConfigBuilder = line
                .parse()
                .map_err(|e| io(format!("bad bridge line: {e}")))?;
            builder.bridges().bridges().push(bridge);
        }
        for pt in &ac.transports {
            let mut transport = TransportConfigBuilder::default();
            let protocols = pt
                .protocols
                .iter()
                .map(|p| {
                    p.parse()
                        .map_err(|e| io(format!("bad PT protocol '{p}': {e}")))
                })
                .collect::<Result<Vec<_>>>()?;
            transport
                .protocols(protocols)
                .path(CfgPath::new(pt.binary_path.clone()))
                .run_on_startup(true);
            builder.bridges().transports().push(transport);
        }
    }

    let config = builder.build().map_err(io)?;
    Ok((config, tempdir))
}

/// A framed Arti stream, pre-split into read/write halves (always `Unpin`).
pub struct ArtiStream {
    w: WriteHalf<DataStream>,
    r: ReadHalf<DataStream>,
}

impl ArtiStream {
    fn new(ds: DataStream) -> Self {
        let (r, w) = tokio::io::split(ds);
        Self { w, r }
    }
}

pub struct ArtiWriter(WriteHalf<DataStream>);
pub struct ArtiReader(ReadHalf<DataStream>);

#[async_trait]
impl FrameWriter for ArtiWriter {
    async fn send_frame(&mut self, frame: &[u8]) -> Result<()> {
        write_frame(&mut self.0, frame).await
    }
}

#[async_trait]
impl FrameReader for ArtiReader {
    async fn recv_frame(&mut self) -> Result<Vec<u8>> {
        read_frame(&mut self.0).await
    }
}

#[async_trait]
impl Stream for ArtiStream {
    async fn send_frame(&mut self, frame: &[u8]) -> Result<()> {
        write_frame(&mut self.w, frame).await
    }
    async fn recv_frame(&mut self) -> Result<Vec<u8>> {
        read_frame(&mut self.r).await
    }
    fn into_split(self: Box<Self>) -> (Box<dyn FrameWriter>, Box<dyn FrameReader>) {
        (Box::new(ArtiWriter(self.w)), Box::new(ArtiReader(self.r)))
    }
}

/// Listener that yields accepted onion-service connections.
pub struct ArtiListener {
    endpoint: Endpoint,
    rx: mpsc::Receiver<DataStream>,
}

#[async_trait]
impl Listener for ArtiListener {
    async fn accept(&mut self) -> Result<Box<dyn Stream>> {
        let ds = self.rx.recv().await.ok_or(TransportError::Closed)?;
        Ok(Box::new(ArtiStream::new(ds)))
    }
    fn endpoint(&self) -> Endpoint {
        self.endpoint.clone()
    }
}

#[async_trait]
impl Transport for ArtiTransport {
    async fn listen(&self) -> Result<Box<dyn Listener>> {
        // First service on this client keeps the base nickname; additional ones
        // (a shared client hosting several chats) get a `_N` suffix so Arti
        // doesn't reject the duplicate nickname.
        let n = self.svc_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nick = if n == 0 { self.nickname.clone() } else { format!("{}_{n}", self.nickname) };
        let nickname = HsNickname::new(nick).map_err(|e| io(format!("nickname: {e}")))?;
        // Arti 0.48 enforces num_intro_points in 3..=20 (0.42 allowed fewer), so
        // it is NOT a speed lever here — leave it at the default 3. Onion
        // establishment latency (the dominant join cost) is handled by the dial
        // retry/backoff above, not by trimming intro points.
        let svc_config = OnionServiceConfigBuilder::default()
            .nickname(nickname)
            .build()
            .map_err(io)?;

        let (service, rend_requests) = self
            .client
            .launch_onion_service(svc_config)
            .map_err(io)?
            .ok_or_else(|| TransportError::Io("onion service disabled in config".into()))?;

        // The HsId (and thus the .onion address) is available shortly after
        // launch, before the descriptor is even published.
        let mut onion = None;
        for _ in 0..50 {
            if let Some(addr) = service.onion_address() {
                // HsId's plain Display is redacted for safety; we need the real
                // .onion to advertise to invited peers.
                onion = Some(addr.display_unredacted().to_string());
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let onion = onion.ok_or_else(|| TransportError::Io("onion address unavailable".into()))?;
        *self.onion_addr.lock().unwrap() = Some(onion.clone());

        // Pump inbound rendezvous → stream requests → accepted DataStreams.
        // Bounded (F-27): a full backlog back-pressures the accept loop.
        let (tx, rx) = mpsc::channel(ACCEPT_BACKLOG);
        tokio::spawn(async move {
            // Hold the service alive for as long as we are accepting.
            let _service = service;
            let mut streams = Box::pin(handle_rend_requests(rend_requests));
            while let Some(stream_request) = streams.next().await {
                match stream_request.accept(Connected::new_empty()).await {
                    Ok(ds) => {
                        if tx.send(ds).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => continue,
                }
            }
        });

        Ok(Box::new(ArtiListener {
            endpoint: format!("{onion}:{ONION_PORT}"),
            rx,
        }))
    }

    async fn dial(&self, endpoint: &Endpoint) -> Result<Box<dyn Stream>> {
        let target = if endpoint.contains(':') {
            endpoint.clone()
        } else {
            format!("{endpoint}:{ONION_PORT}")
        };
        // SECURITY-AUDIT F-23: onion-only. Refuse any non-`.onion` target so an
        // attacker-supplied invite can never make Arti open a clearnet exit circuit.
        if !is_onion_target(&target) {
            return Err(io(format!(
                "refusing non-onion Tor dial target {target:?}: Arti dials onion services only"
            )));
        }
        // Onion rendezvous frequently fails on the FIRST attempt even when the
        // service is fine: a freshly published descriptor is still propagating to
        // the HSDir ring, intro points are still settling, or — under a degraded /
        // DoS'd Tor network — rendezvous-circuit construction fails transiently
        // ("Failed to obtain hidden service circuit"). A one-shot dial would abort
        // the whole join on such a transient. So retry with bounded exponential
        // backoff; a genuinely-unreachable onion still errors out after the budget.
        // (The F-23 onion-only guard above runs ONCE, before any retry — never
        // retried, so a non-onion target still fails fast.)
        const MAX_ATTEMPTS: usize = 6;
        let delays = onion_retry_delays(MAX_ATTEMPTS, 2, 30);
        let mut last = String::new();
        for attempt in 1..=MAX_ATTEMPTS {
            match self.client.connect(target.as_str()).await {
                Ok(ds) => return Ok(Box::new(ArtiStream::new(ds))),
                Err(e) => {
                    last = e.to_string();
                    if let Some(&secs) = delays.get(attempt - 1) {
                        eprintln!(
                            "tor: onion {target} not reachable yet (attempt {attempt}/{MAX_ATTEMPTS}: {last}); \
                             retrying in {secs}s (descriptor may still be propagating)…"
                        );
                        tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
                    }
                }
            }
        }
        Err(io(format!(
            "connect {target}: {last} (after {MAX_ATTEMPTS} onion-rendezvous attempts)"
        )))
    }

    fn status(&self) -> TransportStatus {
        match self.onion_address() {
            Some(endpoint) => TransportStatus::Online { endpoint },
            None => TransportStatus::Bootstrapping {
                percent: 100,
                phase: "bootstrapped; onion not yet launched".into(),
            },
        }
    }

    fn local_endpoint(&self) -> Endpoint {
        self.onion_address().unwrap_or_default()
    }

    /// Tor onion routing conceals the dialer's IP (L3-01 / F-25).
    fn is_anonymizing(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onion_only_dial_guard_rejects_clearnet_targets() {
        // SECURITY-AUDIT F-23: only `.onion` hosts may be dialed over Tor.
        assert!(is_onion_target(
            "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:9100"
        ));
        assert!(is_onion_target("short.onion")); // suffix is the gate; Arti validates the rest
        // Clearnet / IP / IPv6 targets must be refused — these would be exit dials.
        assert!(!is_onion_target("evil.clearnet.example:443"));
        assert!(!is_onion_target("1.2.3.4:443"));
        assert!(!is_onion_target("[::1]:443"));
        assert!(!is_onion_target("localhost:9100"));
        // A clearnet host merely CONTAINING "onion" as a label is still clearnet.
        assert!(!is_onion_target("onion.example.com:443"));
    }

    #[test]
    fn onion_retry_backoff_is_exponential_bounded_and_capped() {
        // 6 attempts → 5 waits, doubling from 2s, capped at 30s.
        assert_eq!(onion_retry_delays(6, 2, 30), vec![2, 4, 8, 16, 30]);
        // A single attempt means no waits at all.
        assert_eq!(onion_retry_delays(1, 2, 30), Vec::<u64>::new());
        // Every delay stays within the cap, and the schedule has max-1 entries.
        let d = onion_retry_delays(10, 2, 30);
        assert_eq!(d.len(), 9);
        assert!(d.iter().all(|&s| s <= 30), "no delay exceeds the cap");
        // Monotonic non-decreasing (exponential until the cap pins it).
        assert!(d.windows(2).all(|w| w[0] <= w[1]));
    }

    /// Live end-to-end onion test. Requires network + several minutes for Tor
    /// bootstrap and descriptor publication. Run explicitly:
    ///   cargo test -p talkrypt-transport --features tor -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "requires live Tor network"]
    async fn onion_self_connect_roundtrip() {
        let server = ArtiTransport::bootstrap(OnionPersistence::Ephemeral, "tk-test")
            .await
            .expect("bootstrap server");
        let mut listener = server.listen().await.expect("launch onion");
        let onion = listener.endpoint();
        eprintln!("onion endpoint: {onion}");

        let accept = tokio::spawn(async move {
            let mut s = listener.accept().await.unwrap();
            let got = s.recv_frame().await.unwrap();
            s.send_frame(b"pong").await.unwrap();
            got
        });

        // A second client dials the onion (descriptor must be published first).
        let client = ArtiTransport::bootstrap(OnionPersistence::Ephemeral, "tk-client")
            .await
            .expect("bootstrap client");
        let mut cs = client.dial(&onion).await.expect("dial onion");
        cs.send_frame(b"ping").await.unwrap();
        assert_eq!(cs.recv_frame().await.unwrap(), b"pong");
        assert_eq!(accept.await.unwrap(), b"ping");
    }
}
