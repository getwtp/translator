//! Attaching, feeding and draining a carrier that is not the primary one.
//!
//! A v1 host never needs any of this: one connection is one session. A v2 host
//! attaches a second carrier to the same session, presents the token the last
//! `HELLO` response issued, and keeps every frame on the carrier its stream is
//! pinned to (draft 02 §8.2–§8.4).

use crate::carrier::{Carrier, CarrierId, Life};
use crate::frame;
use crate::{Client, Error, Result};

use super::handshake;

impl Client {
    /// Attaches another carrier to this session and returns its id. The host
    /// feeds it with [`Client::on_carrier_bytes`] and sends what
    /// [`Client::take_carrier_output`] returns.
    ///
    /// Its `HELLO` offers the carriers this host can serve (§3.5.1): the
    /// WebSocket one always, and `3` when [`Config::webtransport`] says this
    /// host carries WebTransport — without `4` and without
    /// `datagram-reliability` unless the host asked for datagrams, which is
    /// [`Client::attach_datagram`]'s carrier.
    ///
    /// Only a version-2 session with a token chain can hold one: §2.3 forbids
    /// attaching a second carrier to a version-1 connection, and §8.4 makes the
    /// token single-use, so there has to be one to present.
    pub fn attach(&mut self) -> Result<CarrierId> {
        self.attach_offering(false, false)
    }

    /// Attaches a carrier as a **recovery**: the token is presented exactly as
    /// [`Client::attach`] presents it, and once the relay's `HELLO` confirms
    /// `stream-resume` this carrier sends `RESUME` as its first frame (§7.1).
    ///
    /// That frame is what fences the carrier the resumed streams came off
    /// (§7.5), so this is only for a carrier the host has already lost. A host
    /// that wants *capacity* calls [`Client::attach`]: same `HELLO`, same token,
    /// no `RESUME`, nothing fenced.
    ///
    /// Refused unless [`Config::resume`] was set, because a client that never
    /// offered the capability cannot send the frame.
    pub fn attach_resume(&mut self) -> Result<CarrierId> {
        if !self.cfg.resume {
            return Err(Error::new(
                crate::code::BLOCKED_BY_POLICY,
                "resume not enabled",
            ));
        }
        self.attach_offering(false, true)
    }

    /// Attaches the carrier that carries datagrams: its `HELLO` offers
    /// `webtransport` and its datagram value, so the relay may put `DATAGRAM`
    /// frames on it. Refused unless the host asked for datagrams at all, because
    /// an offer the host will never use is a carrier we would have to keep alive
    /// for nothing.
    pub fn attach_datagram(&mut self) -> Result<CarrierId> {
        if !self.cfg.datagrams {
            return Err(Error::new(
                crate::code::BLOCKED_BY_POLICY,
                "datagrams not enabled",
            ));
        }
        self.attach_offering(true, false)
    }

    fn attach_offering(&mut self, datagrams: bool, resume: bool) -> Result<CarrierId> {
        if let Some(c) = self.session.error() {
            return Err(Error::new(c.code, "session ended"));
        }
        match self.session.version() {
            Some(crate::wire::VERSION_V2) => {}
            Some(_) => return Err(Error::protocol("version 1 is one carrier")),
            None => return Err(Error::protocol("attach before HELLO")),
        }
        if self.session.next_token_is_empty() {
            // A local condition, not a peer's refusal: there is no token yet, and
            // code 0 is what this crate uses for that (AGENTS.md rule 3).
            return Err(Error::new(0, "no session token to attach with"));
        }
        let hello = handshake::offer(&self.cfg, &mut self.session, datagrams)?;
        let mut carrier = Carrier::new(self.cfg.init_session_window);
        carrier.datagrams = datagrams;
        carrier.resume_wanted = resume;
        carrier.preface();
        carrier.queue(frame::HELLO, 0, 0, &hello);
        carrier.hello_sent = true;
        let id = self.next_carrier;
        self.next_carrier += 1;
        self.carriers.insert(id, carrier);
        Ok(id)
    }

    /// True once this carrier has exchanged its `HELLO` **and** the session
    /// still holds it: `open_on` needs both.
    ///
    /// Readiness is not liveness. A closed carrier keeps the `hello_recv` its
    /// handshake set, so a host that asked only "has this carrier said `HELLO`"
    /// would be told its dead transport is open — the same silence as a close
    /// that answers success and closes nothing. A carrier the host retired, or
    /// one the session never had, is not ready.
    pub fn carrier_ready(&self, carrier: CarrierId) -> bool {
        self.carriers
            .get(&carrier)
            .map(|c| c.life != Life::Closed && c.hello_sent && c.hello_recv)
            .unwrap_or(false)
    }

    /// True while this carrier is one the session holds: present, and not
    /// closed. `waf_open_on` and `waf_close_carrier` refuse anything else with
    /// `WAF_INVALID`, so a spent id is a code rather than a queue into a
    /// carrier nobody reads (§002, "The error a host sees").
    pub fn holds_carrier(&self, carrier: CarrierId) -> bool {
        self.carriers
            .get(&carrier)
            .map(|c| c.life != Life::Closed)
            .unwrap_or(false)
    }

    /// The version this carrier settled, which is the session's for every carrier
    /// that joined (§8.2).
    pub fn carrier_version(&self, carrier: CarrierId) -> Option<u16> {
        self.carriers.get(&carrier).and_then(|c| c.version)
    }

    /// Takes everything queued for one carrier. What leaves this way is what the
    /// host will put on its transport, so a `FIN` among those bytes is *written*
    /// from here on (§7.2, translator#60).
    pub fn take_carrier_output(&mut self, carrier: CarrierId) -> Vec<u8> {
        let out = match self.carriers.get_mut(&carrier) {
            Some(c) => c.take_out(),
            None => return Vec::new(),
        };
        self.fins_written(carrier);
        out
    }

    /// Frames queued for one carrier, so a host can size the buffer it hands to
    /// [`Client::drain_carrier_output`].
    pub fn carrier_output_len(&self, carrier: CarrierId) -> usize {
        self.carriers
            .get(&carrier)
            .map(|c| c.out.len())
            .unwrap_or(0)
    }

    /// Copies queued frames into `dst` for one carrier, stopping at a frame
    /// boundary: half a frame is not a frame (§2).
    pub fn drain_carrier_output(&mut self, carrier: CarrierId, dst: &mut [u8]) -> usize {
        let Some(c) = self.carriers.get_mut(&carrier) else {
            return 0;
        };
        let mut from = 0;
        if c.out.starts_with(frame::PREFACE) {
            // The preface is not a frame, but it is one unit: half of it is not
            // a preface either.
            if dst.len() < frame::PREFACE.len() {
                return 0;
            }
            dst[..frame::PREFACE.len()].copy_from_slice(frame::PREFACE);
            from = frame::PREFACE.len();
        }
        let mut written = from;
        while from < c.out.len() {
            let Ok(Some((_, used))) = frame::parse_frame(&c.out[from..], usize::MAX) else {
                break;
            };
            if written + used > dst.len() {
                break;
            }
            dst[written..written + used].copy_from_slice(&c.out[from..from + used]);
            written += used;
            from += used;
        }
        c.out.drain(..from);
        c.drained(from);
        self.fins_written(carrier);
        written
    }

    /// What this carrier's `HELLO` said the peer accepts, once it arrived.
    pub fn carrier_max_datagram(&self, carrier: CarrierId) -> u16 {
        self.carriers
            .get(&carrier)
            .and_then(|c| c.peer.as_ref())
            .map(|p| p.max_datagram)
            .unwrap_or(0)
    }

    /// True when the carrier is still serving streams: open, or draining but not
    /// closed (§8.6).
    pub fn carrier_alive(&self, carrier: CarrierId) -> bool {
        self.carriers
            .get(&carrier)
            .map(|c| c.life != Life::Closed)
            .unwrap_or(false)
    }

    /// The host's transport for this carrier is gone. Nothing more is sent or
    /// accepted there; the session continues on its other carriers, and ends when
    /// this was the last one.
    ///
    /// §7.4: the `WINDOW`s it had not been handed died with it, so the credit
    /// they carried goes back to the streams that owed it. The peer never saw
    /// those bytes released, and a resume issues them on the carrier that
    /// replaces this one.
    pub fn close_carrier(&mut self, carrier: CarrierId) {
        let Some(c) = self.carriers.get_mut(&carrier) else {
            return;
        };
        c.close();
        let lost = c.discard_out();
        for (id, delta) in lost {
            if let Some(s) = self.session.stream_mut(id) {
                s.un_grant(delta);
            }
        }
    }

    /// Queues a `PING` on one carrier and answers nothing else with it. The
    /// payload is eight opaque bytes the peer echoes in `PONG` (§4.6).
    pub fn ping(&mut self, carrier: CarrierId) -> Result<()> {
        let Some(c) = self.carriers.get_mut(&carrier) else {
            return Err(Error::protocol("no such carrier"));
        };
        let probe = c.ping.probe();
        c.queue(frame::PING, 0, 0, &probe);
        Ok(())
    }

    /// Whether a probe is still unanswered on this carrier.
    pub fn ping_outstanding(&self, carrier: CarrierId) -> bool {
        self.carriers
            .get(&carrier)
            .map(|c| c.ping.outstanding())
            .unwrap_or(false)
    }
}
