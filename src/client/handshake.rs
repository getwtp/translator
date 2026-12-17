//! `HELLO` on one carrier: the offer, the version it settles, the capabilities
//! each side may rely on, and the token the next carrier attaches with.
//!
//! Draft 02 §2.2 keeps version selection entirely in `HELLO`, and §3.4 keys the
//! caps *encoding* on the version that settled: a version-offering `HELLO` is
//! always v1-encoded, so no v1 peer ever parses the v2 encoding. A client that
//! finds itself on version 1 is then an ordinary v1 client and sends nothing
//! that exists only in v2 (§2.3).

use crate::frame;
use crate::session::Session;
use crate::wire::caps::{self, Cap, Encoding};
use crate::wire::hello;
use crate::wire::VERSION_V2;
use crate::{code, Client, Config, Error, PeerError, Result, VERSION};

use crate::carrier::{CarrierId, Peer};

/// The carriers this half will attach or serve (§3.5.1). A WebSocket carrier
/// always; a `webtransport` one when the host can carry WebTransport, and value
/// `4` with it only when the host asked for datagrams, because a carrier that
/// claims the datagram channel is a carrier that must be able to lose one.
///
/// §3.5.1's dependency runs one way (row `4`: "Advertising `4` without `3` is
/// ignored"), so `3` alone is the offer of a host that carries WebTransport and
/// no datagram channel: a relay reads it as reliable carriage and nothing else.
///
/// §3.5 says `carrier`'s value list "may repeat. Repeat the entry once per
/// value", and a relay reads one value per entry: each carrier value is its own
/// entry here, never a packed list a reader would see as only its first value.
fn client_caps(webtransport: bool, datagrams: bool, resume: bool) -> Vec<Cap> {
    let mut caps = vec![Cap::new(caps::CARRIER, false, &[caps::CARRIER_WS])];
    if webtransport {
        caps.push(Cap::new(
            caps::CARRIER,
            false,
            &[caps::CARRIER_WEBTRANSPORT],
        ));
    }
    if datagrams {
        caps.push(Cap::new(
            caps::CARRIER,
            false,
            &[caps::CARRIER_WEBTRANSPORT_DATAGRAM],
        ));
    }
    // §3.5.2: weights are declared advisory by `0` and honoured by `1`. The
    // client sets weights on `CONNECT` either way; the relay is the side that
    // schedules by them, and this is the offer the pinned
    // `caps-v1-downgrade` vector describes.
    caps.push(Cap::new(caps::PRIORITY, false, &[1]));
    if resume {
        // §3.5: both are session-scoped and both are empty-valued. §3.5.2 makes
        // `stream-resume` meaningless without `session-resume`, so a host that
        // can resume streams advertises both or neither.
        caps.push(Cap::new(caps::SESSION_RESUME, false, &[]));
        caps.push(Cap::new(caps::STREAM_RESUME, false, &[]));
    }
    if datagrams {
        // §3.5.2: `0` is best effort, which is what a carrier that can drop
        // allows. Required, because an association whose datagrams the peer will
        // not let itself lose is an association the host cannot rely on.
        caps.push(Cap::new(caps::DATAGRAM_RELIABILITY, false, &[0]));
    }
    caps
}

/// The `HELLO` this half sends on one carrier.
///
/// A first carrier offers the version in [`Config::version`] and says nothing
/// about a session unless it was handed one ([`Config::session_token`]); a later
/// one presents the single-use token the last `HELLO` response issued. Either way
/// a carrier that presents a token writes the version-2 caps encoding, because
/// the token is what settles the version (§3.4, §8.4).
pub(crate) fn offer(cfg: &Config, session: &mut Session, datagrams: bool) -> Result<Vec<u8>> {
    let settled_v2 = session.version() == Some(VERSION_V2);
    // §3.5: a carrier that carries datagrams is a WebTransport carrier, so the
    // datagram flag implies `3`; the config's own bit is what offers `3` on its
    // own. The two together are the offer `datagrams` alone has always made.
    let webtransport = cfg.webtransport || datagrams;
    // draft 01 §4.1: reserved and zero in v1. Draft 02 §4.1 defines `0` as
    // "largest `DATAGRAM` payload the sender will accept, 0 = none", which is
    // exactly a host offering the carrier without the datagram channel — so it
    // says so instead of promising a size it would refuse. Flags `0` and `1`
    // keep the field they have always sent.
    let max_datagram = if cfg.version >= VERSION_V2 && (datagrams || !webtransport) {
        cfg.max_datagram
    } else {
        0
    };
    let h = hello::Hello {
        version: cfg.version,
        session: session.take_token(),
        // §4.1 bounds the credential at 256 bytes, and the session cuts it there
        // rather than wrapping it into a length byte that disagrees with the
        // bytes behind it.
        token: session.token().to_vec(),
        max_streams: cfg.max_streams,
        init_stream_window: cfg.init_stream_window,
        init_session_window: cfg.init_session_window,
        max_frame: cfg.max_frame,
        max_datagram,
        // A v1-only client advertises nothing: draft 01's `HELLO` round-trip
        // vector carries an empty list, and a v2 client's offer is the pinned
        // `caps-v1-downgrade` one.
        caps: if cfg.version >= VERSION_V2 {
            client_caps(webtransport, datagrams, cfg.resume)
        } else {
            Vec::new()
        },
    };
    // §3.4: the caps encoding is keyed on what the frame *settles*, and a
    // session token settles version 2 by itself — a token only exists on a v2
    // `HELLO`. So an offer that presents one is written in the v2 encoding even
    // though this session has not settled yet, which is exactly the case a host
    // picking a session up is in. Without the token, the first carrier still
    // writes v1, so no v1 relay ever parses a v2 list.
    let encoding = if settled_v2 || !h.session.is_empty() {
        Encoding::V2
    } else {
        Encoding::V1
    };
    // Every field above is inside the encoder's limits by construction — the
    // credential is cut to §4.1's 256, the caps values are one byte each, and a
    // version below 2 sends no datagrams — except the session token, which a
    // host can now supply and the encoder bounds at §8.4's 16. A refusal is
    // returned, never swallowed: an empty `HELLO` says "nothing happened" and
    // looks exactly like a session that is merely quiet, which is how a bad
    // handoff token passed a test that only looked at capabilities.
    hello::encode(&h, encoding)
}

impl Client {
    /// The peer's `HELLO` on one carrier: settle the version, check what has to
    /// be understood, and adopt this carrier's limits.
    pub(crate) fn on_hello(&mut self, cid: CarrierId, payload: &[u8]) -> Result<()> {
        if self.carrier(cid)?.hello_recv {
            // §8.2: a carrier has one HELLO. A second one would silently re-base
            // limits the streams already bound to it were sized from.
            return Err(Error::protocol("second HELLO on one carrier"));
        }

        // §3.4: the encoding follows the version the frame settles, and the
        // version field is the first two bytes, so it is read before the caps
        // list is parsed either way.
        let mut o = 0usize;
        let version = frame::get_u16(payload, &mut o)?;
        let encoding = if version >= VERSION_V2 {
            Encoding::V2
        } else {
            Encoding::V1
        };
        let peer = hello::decode(payload, encoding)?;

        // §2.2: the server answers with the highest version it supports that is
        // not above ours, so this is the selection.
        let selected = peer.version.min(self.cfg.version);
        if selected < VERSION {
            self.abandon(cid, code::UNSUPPORTED_VERSION, "no version in common");
            return Ok(());
        }
        // §8.2: carriers of one session settle the same version, so a later
        // carrier that settles differently never joins it.
        if self.session.version().is_some_and(|v| v != selected) {
            self.abandon(
                cid,
                code::PROTOCOL_VIOLATION,
                "carrier settled a different version",
            );
            return Ok(());
        }
        // §3.3: an unknown capability that is *required* is fatal, and the id
        // goes in the reason so the peer can see what it asked for.
        if let Some(id) = caps::unknown_required(&peer.caps, caps::KNOWN) {
            let reason = format!("unknown required capability {id:#04x}");
            self.abandon(cid, code::NO_COMMON_CAPABILITY, &reason);
            return Ok(());
        }
        // §3.5: a session-scoped capability that contradicts the session fails
        // this carrier's handshake and leaves the existing carriers untouched.
        if !self.session.agree_caps(&peer.caps) {
            self.abandon(
                cid,
                code::PROTOCOL_VIOLATION,
                "session capabilities changed",
            );
            return Ok(());
        }

        let limits = Peer {
            max_streams: peer.max_streams,
            max_frame: peer.max_frame,
            init_stream_window: peer.init_stream_window,
            init_session_window: peer.init_session_window,
            max_datagram: peer.max_datagram,
            caps: peer.caps,
        };
        let carrier = self.carrier_mut(cid)?;
        carrier.version = Some(selected);
        carrier.hello_recv = true;
        carrier.windows.peer_window(limits.init_session_window);
        carrier.peer = Some(limits);

        self.session.settle_version(selected);
        // §8.4: the response rotates the token. A version-1 connection has no
        // chain, and §2.3 forbids attaching a second carrier to one anyway.
        if selected >= VERSION_V2 {
            self.session.rotate_token(peer.session);
        }
        // §7.1: `RESUME` is the first frame after the relay's `HELLO`, and only
        // that frame tells this side `stream-resume` was negotiated. A carrier
        // the host attached for capacity never gets here with the flag set and
        // sends nothing extra (§7.5).
        if self.carrier(cid)?.resume_wanted {
            return self.start_resume(cid);
        }
        Ok(())
    }

    /// Ends one carrier's handshake the way draft 01 §5 and draft 02 §3.3 ask:
    /// `ERROR` with the code, the carrier closed, and the session ended if that
    /// was its last one.
    fn abandon(&mut self, cid: CarrierId, code: u16, reason: &str) {
        let payload = crate::client::messages::error_payload(code, reason);
        if let Some(c) = self.carriers.get_mut(&cid) {
            c.queue(frame::ERROR, 0, 0, &payload);
            c.close();
        }
        if self.open_carriers() == 0 {
            self.session.fail(PeerError::new(code, reason));
        }
    }
}
