//! The types a host names: configuration, what the peer said, and what the host
//! must do next.

use super::messages;
use super::StreamId;

#[derive(Debug, Clone)]
pub struct Config {
    /// Streams we will accept at once per carrier. Also caps how many we open.
    pub max_streams: u32,
    /// Bytes we let the peer send on one stream before it needs more credit.
    pub init_stream_window: u32,
    /// Same, for one carrier.
    pub init_session_window: u32,
    /// Largest frame payload we will accept.
    pub max_frame: u32,
    /// §8.4: the token chain entry another host was issued and handed over, so
    /// this client's first carrier presents it and joins *that* session instead
    /// of starting one. Empty for a session this host begins. It is not the
    /// credential: [`Config::token`] is what a relay authenticates, and a
    /// tokenless relay never reads it.
    pub session_token: Vec<u8>,
    /// Auth token, opaque to the protocol. v1 relays may ignore it.
    pub token: Vec<u8>,
    /// Highest version we offer in `HELLO` (draft 02 §2.2). `1` makes a v1-only
    /// client; the relay's answer decides what is selected.
    pub version: u16,
    /// Largest `DATAGRAM` payload we accept. Reserved and `0` in v1 (draft 01
    /// §4.1); the v2 default is 1200 (draft 02 §11).
    pub max_datagram: u16,
    /// §3.5: offer the datagram capabilities, attach carriers that carry them,
    /// and accept `DATAGRAM` frames. Off by default, so a host that never wants
    /// UDP keeps the HELLO it has always sent and every datagram stays refused.
    pub datagrams: bool,
    /// §3.5.1: offer carrier `3` (WebTransport) without carrier `4` and without
    /// a `datagram-reliability` entry. For a host that can carry WebTransport
    /// and implements no datagram send or receive: it advertises the carrier it
    /// has and promises nothing else. Off by default, and implied by
    /// [`Config::datagrams`], which still offers both.
    pub webtransport: bool,
    /// §3.5: offer `session-resume` and `stream-resume`, and send `RESUME` on a
    /// carrier attached with [`Client::attach_resume`]. Off by default, so a
    /// host that has nothing to resume keeps the `HELLO` it has always sent and
    /// every attach stays a capacity attach (§7.1, §7.5).
    pub resume: bool,
    /// §7.1: the *first* carrier this session opens is a recovery, so the
    /// `RESUME` it sends is the first frame after the relay's `HELLO` on the
    /// connection it was created with. This is the shape a host picking a
    /// session up has — it holds one transport, not two — and §7.1 asks nothing
    /// of a recovery carrier beyond its `RESUME` coming first. Implies
    /// [`Config::resume`].
    pub primary_resume: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_streams: 256,
            init_stream_window: 262_144,
            init_session_window: 8_388_608,
            max_frame: 65_536,
            token: Vec::new(),
            session_token: Vec::new(),
            version: crate::VERSION_MAX,
            max_datagram: crate::wire::MAX_DATAGRAM_V2,
            datagrams: false,
            webtransport: false,
            resume: false,
            primary_resume: false,
        }
    }
}

pub use crate::wire::connect::ConnectOpts;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub id: u32,
    pub status: u8,
    /// `(family, bytes)`: 4 bytes for IPv4, 16 for IPv6.
    pub addrs: Vec<(u8, Vec<u8>)>,
}

/// What the peer said when it ended a stream or the connection: the code, the
/// reason that travels with it (§4.4, §4.7, §4.8), and the retry hint §11 puts
/// in that reason as `retry-after=<seconds>`.
///
/// A code on its own cannot tell a host whether "blocked" means "forever" or
/// "in 30 s", which is the difference between backing off and hammering the
/// relay.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerError {
    pub code: u16,
    /// At most §12's 128 bytes. Empty when the peer sent none.
    pub reason: String,
    /// Seconds the peer asked us to wait, when its reason carried the hint.
    pub retry_after: Option<u32>,
}

impl PeerError {
    pub fn new(code: u16, reason: &str) -> Self {
        Self {
            code,
            reason: reason.to_string(),
            retry_after: retry_after(reason),
        }
    }

    /// Reads a code's `reason:string` the way §12 bounds it: at most 128 bytes,
    /// cut on a character boundary, and not UTF-8 means lossy rather than an
    /// error — the code is the part a host acts on.
    pub fn parse(code: u16, reason: &[u8]) -> Self {
        let mut text: String = String::from_utf8_lossy(reason).into_owned();
        if text.len() > messages::MAX_REASON {
            let mut end = messages::MAX_REASON;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
        }
        Self::new(code, &text)
    }
}

/// §11: `THROTTLED` and `QUOTA_EXCEEDED` carry `retry-after=<seconds>` in the
/// reason. A hint that is not a number is not a hint.
fn retry_after(reason: &str) -> Option<u32> {
    let at = reason.find("retry-after=")? + "retry-after=".len();
    let digits: String = reason[at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

/// What the host must do next. Every field is drained by `poll`.
#[derive(Debug, Default)]
pub struct Output {
    /// Frames for the primary carrier.
    pub to_send: Vec<u8>,
    pub readable: Vec<StreamId>,
    pub closed: Vec<(StreamId, u16)>,
    pub resolved: Vec<Resolved>,
}

impl Output {
    pub fn is_empty(&self) -> bool {
        self.to_send.is_empty()
            && self.readable.is_empty()
            && self.closed.is_empty()
            && self.resolved.is_empty()
    }
}
