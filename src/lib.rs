//! WTP core: draft 01's wire and draft 02's version-2 additions.
//!
//! A synchronous state machine. The host owns time and I/O; this owns protocol
//! state. No async runtime, no sockets, no clock inside.
//!
//! One session — the identity, the token chain, the stream table and the
//! session-wide stream id space — is served by one or more carriers, each of
//! which owns its own `HELLO`, windows and lifetime (draft 02 §8). A v1 host sees
//! only the single-connection face, which is the primary carrier.
//!
//! ```no_run
//! use wtp::{Client, Config, ConnectOpts};
//!
//! # fn main() -> Result<(), wtp::Error> {
//! let mut c = Client::new(Config::default());
//! let id = c.open("example.com", 443, ConnectOpts::default())?;
//! c.write(id, b"GET / HTTP/1.1\r\n\r\n")?;
//! let out: Vec<u8> = c.take_output();           // send these bytes
//!
//! let received: &[u8] = &[];                    // whatever the carrier brought
//! c.on_bytes(received)?;                        // frames from the peer
//! let mut buf = [0u8; 4096];
//! let n = c.read(id, &mut buf)?;
//! # let _ = (out, n);
//! # Ok(())
//! # }
//! ```

#![deny(clippy::all)]

pub mod code {
    pub const PROTOCOL_VIOLATION: u16 = 0x0001;
    pub const UNSUPPORTED_VERSION: u16 = 0x0002;
    pub const FLOW_CONTROL_ERROR: u16 = 0x0003;
    pub const FRAME_TOO_LARGE: u16 = 0x0004;
    pub const STREAM_LIMIT: u16 = 0x0005;
    pub const INVALID_STREAM: u16 = 0x0006;
    pub const INTERNAL: u16 = 0x0007;
    pub const NO_COMMON_CAPABILITY: u16 = 0x0008;
    pub const UNAUTHORIZED: u16 = 0x0101;
    pub const QUOTA_EXCEEDED: u16 = 0x0102;
    pub const THROTTLED: u16 = 0x0103;
    pub const BLOCKED_BY_POLICY: u16 = 0x0104;
    pub const DEST_UNREACHABLE: u16 = 0x0201;
    pub const DEST_REFUSED: u16 = 0x0202;
    pub const DEST_TIMEOUT: u16 = 0x0203;
    pub const DEST_INVALID: u16 = 0x0204;
    pub const DNS_FAILURE: u16 = 0x0205;
}

pub mod abi;
pub mod carrier;
pub mod frame;
pub mod session;
pub mod wire;

mod client;

pub use carrier::CarrierId;
pub use client::{Client, Config, ConnectOpts, Output, PeerError, Resolved, StreamId};
pub use frame::{put_frame, put_string, put_varint};

/// The version every peer speaks, and the floor of the negotiation (draft 01 §5).
pub const VERSION: u16 = 1;

/// The highest version this implementation offers (draft 02 §2.2). A peer that
/// selects [`VERSION`] is a v1 peer in every respect.
pub const VERSION_MAX: u16 = wire::VERSION_V2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// A WTP code from [`code`], or 0 for a local error that has no wire code.
    pub code: u16,
    pub message: &'static str,
}

impl Error {
    pub fn new(code: u16, message: &'static str) -> Self {
        Self { code, message }
    }
    pub fn protocol(message: &'static str) -> Self {
        Self::new(code::PROTOCOL_VIOLATION, message)
    }
    pub fn would_block() -> Self {
        Self::new(0, "would block")
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (code {:#06x})", self.message, self.code)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
