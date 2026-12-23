//! Core error type.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("malformed data: {0}")]
    Malformed(&'static str),
    #[error("no saved name with id '{0}'")]
    NoSuchName(String),
    #[error("unsupported descriptor version: {0}")]
    UnsupportedVersion(u16),
    #[error("handshake failed: {0}")]
    Handshake(&'static str),
    #[error("peer identity verification failed")]
    PeerAuthFailed,
    /// F-25 / L3-01: the chat's invite requires an anonymizing transport (Tor/Nym)
    /// but the join was attempted over a clearnet transport. Refused before any dial
    /// so the joiner's real IP is never exposed to the endpoint.
    #[error("this chat requires an anonymizing transport (Tor/Nym); refusing to dial over clearnet")]
    RequiresAnonymizingTransport,
    #[error("not in the group yet (still joining)")]
    GroupNotReady,
    /// Plan 0009: the descriptor selected a PAKE password mode that this build has not
    /// wired yet (or that needs a feature it was not compiled with). Refused fail-closed
    /// before any dial/handshake rather than silently weakening to a password-unbound
    /// path. The string is the mode label.
    #[error("password mode '{0}' is not supported by this build (not yet implemented or feature disabled)")]
    UnsupportedPasswordMode(&'static str),
    #[error("unknown crypto suite '{0}'; enable this suite to join this chat")]
    UnknownSuite(String),
    #[error("registry rejected the request: {0}")]
    Registry(String),
    #[error("at-rest sealing: {0}")]
    Seal(&'static str),
    #[error("hardware key-wrap failed: {0}")]
    Wrap(String),
    #[error("crypto error: {0}")]
    Crypto(#[from] talkrypt_crypto::CryptoError),
    #[error("transport error: {0}")]
    Transport(#[from] talkrypt_transport::TransportError),
    #[error("wire error: {0}")]
    Wire(#[from] talkrypt_wire::WireError),
}

pub type Result<T> = core::result::Result<T, CoreError>;
