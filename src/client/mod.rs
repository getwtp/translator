//! The host's view of one WTP endpoint: a session and the carriers attached to
//! it.
//!
//! `Client` is a state machine: the host feeds it bytes from each carrier, it
//! tells the host what to send and which streams are readable. No async runtime,
//! no sockets, no clock. See `docs/guide/using-the-crate.md`.
//!
//! The functions that take no carrier — `open`, `on_bytes`, `take_output` and
//! friends — are the single-connection view a v1 host has, and they drive the
//! primary carrier. A v2 host that wants more than one carrier uses `attach`,
//! `open_on`, `on_carrier_bytes` and `take_carrier_output`; every frame keeps its
//! carrier (draft 02 §8.3).

mod carriers;
mod handoff;
mod handshake;
mod inbound;
mod messages;
mod outbound;
mod resume;
#[cfg(test)]
mod tests;
mod types;

use std::collections::BTreeMap;

use crate::carrier::{Carrier, CarrierId};
use crate::session::Session;
use crate::{Error, Result};

pub use types::{Config, ConnectOpts, Output, PeerError, Resolved};

pub type StreamId = u32;

/// The carrier the single-connection calls use. Every session starts with it.
pub const PRIMARY: CarrierId = 1;

pub struct Client {
    pub(crate) cfg: Config,
    pub(crate) session: Session,
    pub(crate) carriers: BTreeMap<CarrierId, Carrier>,
    pub(crate) primary: CarrierId,
    pub(crate) next_carrier: CarrierId,
}

impl Client {
    pub fn new(cfg: Config) -> Self {
        let mut session = Session::new(cfg.max_streams, cfg.token.clone());
        // The host's first carrier is the transport it opened the session on, so
        // it is the one that says whether a datagram can be lost: a host that
        // created this client for datagrams is on a carrier that carries them.
        // §8.4: a session picked up on another host starts its chain with the
        // token it was handed, so the first `HELLO` presents it and joins that
        // session. Seeded before the offer, because the offer is what carries it.
        if !cfg.session_token.is_empty() {
            session.seed_token(cfg.session_token.clone());
        }
        let offer = handshake::offer(&cfg, &mut session, cfg.datagrams);

        let mut primary = Carrier::new(cfg.init_session_window);
        primary.datagrams = cfg.datagrams;
        primary.resume_wanted = cfg.primary_resume;
        primary.preface();
        match offer {
            Ok(hello) => {
                primary.queue(crate::frame::HELLO, 0, 0, &hello);
                primary.hello_sent = true;
            }
            Err(e) => {
                // The session is over before it started, and it says why: a
                // `HELLO` that could not be built must not become a quiet one.
                // `is_ready` stays false and `connection_error` names the bound.
                session.fail(crate::client::PeerError::new(e.code, e.message));
            }
        }
        let mut carriers = BTreeMap::new();
        carriers.insert(PRIMARY, primary);
        Self {
            cfg,
            session,
            carriers,
            primary: PRIMARY,
            next_carrier: PRIMARY + 1,
        }
    }

    /// True once both `HELLO`s have been exchanged on the primary carrier;
    /// streams may be opened.
    pub fn is_ready(&self) -> bool {
        self.carriers
            .get(&self.primary)
            .map(|c| c.hello_sent && c.hello_recv)
            .unwrap_or(false)
    }

    /// §2.2: the version this session settled on, once the primary carrier's
    /// `HELLO` arrived. `None` before that.
    pub fn selected_version(&self) -> Option<u16> {
        self.session.version()
    }

    /// Set when the session ended: its last carrier sent `GOAWAY` or `ERROR`, or
    /// we failed it locally.
    pub fn connection_error(&self) -> Option<u16> {
        self.session.error().map(|e| e.code)
    }

    /// The `ERROR` or `GOAWAY` that ended the session, with the peer's reason and
    /// retry hint. `None` while the session is still usable.
    pub fn connection_error_detail(&self) -> Option<&PeerError> {
        self.session.error()
    }

    /// What the peer said when it ended this stream. `None` for a stream that
    /// closed cleanly, and for one the peer never reset.
    pub fn stream_error(&self, id: StreamId) -> Option<&PeerError> {
        self.session.stream_error(id)
    }

    /// The carrier the single-connection calls drive.
    pub fn primary_carrier(&self) -> CarrierId {
        self.primary
    }

    pub fn take_output(&mut self) -> Vec<u8> {
        self.take_carrier_output(self.primary)
    }

    /// Copies queued frames into `dst`, stopping at a frame boundary: §2 says a
    /// frame must not span two carrier messages, so a buffer too small for the
    /// next whole frame copies nothing and that frame stays queued. Size `dst`
    /// from [`Client::pending_output_len`], which the ABI exports as
    /// `waf_pending_output_len`.
    pub fn drain_output(&mut self, dst: &mut [u8]) -> usize {
        self.drain_carrier_output(self.primary, dst)
    }

    /// Frames waiting to be sent on the primary carrier. Lets a host size its
    /// buffer.
    pub fn pending_output_len(&self) -> usize {
        self.carrier_output_len(self.primary)
    }

    pub fn poll(&mut self) -> Output {
        let to_send = self.take_output();
        Output {
            to_send,
            readable: self.take_readable(usize::MAX),
            closed: self.take_closed(usize::MAX),
            resolved: self.take_resolved(usize::MAX),
        }
    }

    /// Takes at most `max` ready stream ids, ascending, leaving the rest for the
    /// next poll. A host with a small buffer loses nothing.
    pub fn take_readable(&mut self, max: usize) -> Vec<StreamId> {
        self.session.take_readable(max)
    }

    /// How many streams are waiting to be reported ready.
    pub fn pending_readable(&self) -> usize {
        self.session.pending_readable()
    }

    /// How many closed streams are waiting to be reported.
    pub fn pending_closed(&self) -> usize {
        self.session.pending_closed()
    }

    /// The resolution results waiting to be reported.
    pub fn pending_resolved(&self) -> &[Resolved] {
        self.session.pending_resolved()
    }

    /// Takes at most `max` closed streams, oldest first, leaving the rest queued.
    pub fn take_closed(&mut self, max: usize) -> Vec<(StreamId, u16)> {
        self.session.take_closed(max)
    }

    /// Takes at most `max` resolution results, oldest first, leaving the rest
    /// queued.
    pub fn take_resolved(&mut self, max: usize) -> Vec<Resolved> {
        self.session.take_resolved(max)
    }

    pub(crate) fn carrier(&self, id: CarrierId) -> Result<&Carrier> {
        self.carriers
            .get(&id)
            .ok_or_else(|| Error::protocol("no such carrier"))
    }

    pub(crate) fn carrier_mut(&mut self, id: CarrierId) -> Result<&mut Carrier> {
        self.carriers
            .get_mut(&id)
            .ok_or_else(|| Error::protocol("no such carrier"))
    }

    /// Queues a frame on one carrier. A carrier the session no longer has takes
    /// nothing, which is how a frame for a dead carrier is dropped rather than
    /// sent somewhere it does not belong.
    pub(crate) fn queue(
        &mut self,
        id: CarrierId,
        kind: u8,
        flags: u8,
        stream: u32,
        payload: &[u8],
    ) {
        if let Some(c) = self.carriers.get_mut(&id) {
            c.queue(kind, flags, stream, payload);
        }
    }

    /// §7.4: a `WINDOW` for one stream, queued on the carrier that carries it
    /// and recorded there, so a transport that dies before the host has the
    /// frame gives the credit back instead of taking it.
    pub(crate) fn queue_grant(&mut self, id: CarrierId, stream: u32, delta: u32) {
        if let Some(c) = self.carriers.get_mut(&id) {
            c.queue_window(stream, delta);
        }
    }

    /// Whether a carrier still takes frames at all: §4.8/§8.6 make a closed one
    /// write nothing, so credit handed to it would be spent on nothing.
    pub(crate) fn carrier_takes_frames(&self, id: CarrierId) -> bool {
        self.carriers
            .get(&id)
            .is_some_and(|c| c.life != crate::carrier::Life::Closed)
    }

    /// How many carriers are still taking new work — open, not draining and not
    /// closed. §8.6 ends the session with the last one.
    pub(crate) fn open_carriers(&self) -> usize {
        self.carriers
            .values()
            .filter(|c| c.life == crate::carrier::Life::Open)
            .count()
    }

    /// §9.3: a carrier-level fault is answered with `ERROR` and the carrier
    /// closes; the session survives on its other carriers.
    pub(crate) fn fail_carrier(&mut self, id: CarrierId, code: u16, reason: &str) {
        let payload = messages::error_payload(code, reason);
        if let Some(c) = self.carriers.get_mut(&id) {
            c.queue(crate::frame::ERROR, 0, 0, &payload);
            c.close();
        }
        if self.open_carriers() == 0 {
            self.session.fail(PeerError::new(code, reason));
        }
    }
}

/// §4.1 bounds the credential at 256 bytes.
pub(crate) const MAX_TOKEN: usize = 256;

/// §8.4: the chain token is exactly sixteen bytes on the wire, and the
/// `HELLO` encoder refuses a longer one rather than truncating it.
pub(crate) const SESSION_TOKEN_MAX: usize = 16;
