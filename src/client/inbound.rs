//! Frames from the peer, per carrier.
//!
//! The binding rules of draft 02 §8.3 are enforced here and nowhere else: a
//! stream-scoped frame is only processed on the carrier its stream is pinned to,
//! `WINDOW` included, and stream-0 frames act on the carrier they arrived on.
//! Nothing a misbound frame does may end the session.

use crate::carrier::{CarrierId, Inbound, Life};
use crate::frame;
use crate::session::Kind;
use crate::{code, Client, Error, PeerError, Result, StreamId};

use super::messages::{parse_reason, parse_resolved};

impl Client {
    /// Feeds bytes from the primary carrier.
    pub fn on_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.on_carrier_bytes(self.primary, bytes)
    }

    /// Feeds bytes from one carrier. Partial frames are buffered there; complete
    /// ones are handled in order.
    pub fn on_carrier_bytes(&mut self, carrier: CarrierId, bytes: &[u8]) -> Result<()> {
        self.carrier_mut(carrier)?.feed(bytes)?;
        // Frame limits are negotiated in HELLO, so the peer's HELLO itself must
        // be allowed to exceed them.
        let limit = if self.carrier(carrier)?.hello_recv {
            self.cfg.max_frame as usize
        } else {
            1 << 16
        };
        loop {
            let Some(next) = self.carrier_mut(carrier)?.take_frame(limit)? else {
                return Ok(());
            };
            self.handle(carrier, next)?;
        }
    }

    fn handle(&mut self, carrier: CarrierId, f: Inbound) -> Result<()> {
        match f.kind {
            frame::HELLO => self.on_hello(carrier, &f.payload),
            frame::DATA => self.on_data(carrier, f.stream, f.flags, &f.payload),
            frame::FIN => self.on_fin(carrier, f.stream),
            frame::WINDOW => self.on_window(carrier, f.stream, &f.payload),
            frame::RESET => self.on_reset(carrier, f.stream, &f.payload),
            frame::PING => {
                self.queue(carrier, frame::PONG, 0, 0, &f.payload);
                Ok(())
            }
            frame::PONG => {
                if let Some(c) = self.carriers.get_mut(&carrier) {
                    c.ping.answered(&f.payload);
                }
                Ok(())
            }
            frame::GOAWAY => self.on_goaway(carrier, &f.payload),
            frame::ERROR => self.on_error(carrier, &f.payload),
            frame::RESOLVED => {
                let resolved = parse_resolved(&f.payload)?;
                self.session.push_resolved(resolved);
                Ok(())
            }
            frame::DATAGRAM => self.on_datagram(carrier, f.stream, &f.payload),
            frame::RESUMED => self.on_resumed(carrier, &f.payload),
            // §7.4: `RESUME` is the client's half of the handshake. A relay that
            // sends it has the roles backwards, and the carrier that carried it
            // is not one this side can trust.
            frame::RESUME => {
                super::resume::relay_may_not_resume(self, carrier);
                Ok(())
            }
            frame::CONNECT => Err(Error::protocol("the relay may not open streams")),
            _ => Ok(()), // unknown frame types are ignored by design
        }
    }

    /// §8.3: which carrier owns a live stream, or `None` when the id is not in
    /// the table. The caller decides between "not here" and "not anywhere".
    fn owner(&self, id: StreamId) -> Option<CarrierId> {
        self.session.stream_carrier(id)
    }

    /// One datagram for an association. Called when the frame arrived, which is
    /// when §5.2's loss rule applies: a datagram that does not fit what the host
    /// has queued is dropped, and no frame is owed to the peer for it.
    fn on_datagram(&mut self, carrier: CarrierId, id: StreamId, payload: &[u8]) -> Result<()> {
        // §5.3: the carrier check comes first, and a datagram where the transport
        // cannot lose one is refused exactly as v1 refuses every datagram:
        // `BLOCKED_BY_POLICY` on the named stream, session alive. A WebSocket
        // carrier never offered the datagram capability, so it always lands here.
        if !self.cfg.datagrams || !self.carrier(carrier)?.datagrams {
            self.refuse_stream(id, code::BLOCKED_BY_POLICY);
            return Ok(());
        }
        // §8.3: an association is pinned to one carrier for life, `DATAGRAM`
        // included. A capable carrier that does not own the association is
        // refused exactly where the frame arrived — not dropped, so the peer can
        // tell "not delivered" from "sent on the wrong carrier" — and the
        // session survives, as it does for a misbound `DATA` (translator#65).
        match self.owner(id) {
            Some(owner) if owner != carrier => {
                self.refuse_misbound(carrier, id, code::PROTOCOL_VIOLATION);
                return Ok(());
            }
            Some(_) => {}
            // An unknown id has no carrier to be misbound to; the stream-table
            // check below answers it `INVALID_STREAM`.
            None => {}
        }
        match self.session.stream_kind(id) {
            Some(Kind::Udp) => {}
            // A datagram for a byte stream is a peer that cannot keep its own
            // `CONNECT` apart from its frames: the association is not what it
            // said it was, so it goes.
            Some(Kind::Tcp) => {
                self.refuse_stream(id, code::PROTOCOL_VIOLATION);
                return Ok(());
            }
            None => {
                self.refuse_stream(id, code::INVALID_STREAM);
                return Ok(());
            }
        }
        if let Some(s) = self.session.stream_mut(id) {
            s.push_datagram(payload.to_vec());
        }
        self.session.mark_readable(id);
        Ok(())
    }

    fn on_data(
        &mut self,
        carrier: CarrierId,
        id: StreamId,
        flags: u8,
        payload: &[u8],
    ) -> Result<()> {
        // Connection-level credit is spent on arrival, exactly like the stream
        // window: the remaining budget is what the peer may still send. It is
        // this carrier's budget (§9.1).
        let len = payload.len() as u32;
        self.carrier(carrier)?.windows.fits(len)?;

        match self.owner(id) {
            Some(owner) if owner != carrier => {
                self.refuse_misbound(carrier, id, code::PROTOCOL_VIOLATION);
                return Ok(());
            }
            Some(_) => {}
            None => {
                if self.session.has_ended(id) {
                    return self.discard_for_ended_stream(carrier, len);
                }
                return Err(Error::new(code::INVALID_STREAM, "data on unknown stream"));
            }
        }

        let fin = flags & frame::FIN_FLAG != 0;
        let done = {
            let Some(s) = self.session.stream_mut(id) else {
                return Err(Error::new(code::INVALID_STREAM, "data on unknown stream"));
            };
            // `accept` is atomic: it charges the stream window only once its
            // checks pass, so a rejected frame leaves both windows untouched.
            s.accept(payload, fin)?;
            s.is_done()
        };
        // Charged only once the frame is accepted, so a refused one leaves the
        // ledger exactly as it found it.
        if let Some(c) = self.carriers.get_mut(&carrier) {
            c.windows.spend_recv(len);
        }

        if !payload.is_empty() || fin {
            self.session.mark_readable(id);
        }
        if done {
            self.finish(id, None);
        }
        Ok(())
    }

    fn on_fin(&mut self, carrier: CarrierId, id: StreamId) -> Result<()> {
        match self.owner(id) {
            Some(owner) if owner != carrier => {
                self.refuse_misbound(carrier, id, code::PROTOCOL_VIOLATION);
                return Ok(());
            }
            Some(_) => {}
            None => {
                if self.session.has_ended(id) {
                    return self.discard_for_ended_stream(carrier, 0);
                }
                return Err(Error::new(code::INVALID_STREAM, "fin on unknown stream"));
            }
        }
        let done = {
            let Some(s) = self.session.stream_mut(id) else {
                return Err(Error::new(code::INVALID_STREAM, "fin on unknown stream"));
            };
            s.fin_recv = true;
            s.is_done()
        };
        self.session.mark_readable(id);
        if done {
            self.finish(id, None);
        }
        Ok(())
    }

    fn on_window(&mut self, carrier: CarrierId, id: StreamId, payload: &[u8]) -> Result<()> {
        let mut o = 0usize;
        let inc = frame::get_u32(payload, &mut o)? as i64;

        if id == 0 {
            // Draft 02 §9.3: the carrier ledger carries the same 2^31-1 ceiling
            // as a stream's draft 01 §7 window, and the increment that would
            // pass it is refused the same way `Stream::grant` refuses it. The
            // remedy cannot be a reset — stream 0 is not a stream — so the fault
            // is carrier scoped: `ERROR` and this carrier closes.
            let granted = self.carrier_mut(carrier)?.windows.grant(inc as u32);
            if !granted {
                self.fail_carrier(
                    carrier,
                    code::FLOW_CONTROL_ERROR,
                    "session window past 2^31-1",
                );
                return Ok(());
            }
            for sid in self.session.live_streams_on(carrier) {
                if self.session.stream(sid).is_some_and(|s| s.has_pending()) {
                    self.flush(sid);
                }
            }
            return Ok(());
        }

        if let Some(owner) = self.owner(id) {
            if owner != carrier {
                // §8.3: `WINDOW` included, so a stream's flow control cannot be
                // driven from a carrier that is not carrying it.
                self.refuse_misbound(carrier, id, code::PROTOCOL_VIOLATION);
                return Ok(());
            }
        } else {
            // A window for a closed or unknown stream is ignored, not an error.
            return Ok(());
        }

        let overflowed = match self.session.stream_mut(id) {
            Some(s) => !s.grant(inc),
            None => return Ok(()),
        };
        if overflowed {
            // §7: a window past 2^31-1 means the peer lost track of what it
            // granted, so the stream is reset rather than given a larger
            // allowance than the protocol has.
            self.refuse_stream(id, code::FLOW_CONTROL_ERROR);
            return Ok(());
        }
        self.flush(id);
        Ok(())
    }

    /// §10.2: `DATA` or `FIN` for a stream that has already ended is a stream
    /// fault, never a session one. A side may reset a stream while the peer's
    /// `DATA` is still in flight, so an ordinary cancel reaches this path with no
    /// fault on either side.
    ///
    /// The bytes are discarded and the credit they took on arrival goes back to
    /// the ledger, or the peer's window never refills and a stream that keeps
    /// writing into a dead one shrinks the carrier for good. Nothing answers
    /// them: §4.4 forbids a second `RESET` on that id as much for the receiver as
    /// for the sender, and §6 leaves a closed stream silent.
    fn discard_for_ended_stream(&mut self, carrier: CarrierId, len: u32) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let Some(c) = self.carriers.get_mut(&carrier) else {
            return Ok(());
        };
        // Charged on arrival, then released, exactly as a live stream's bytes
        // are: the ledger invariant counts both sides of the pair.
        c.windows.spend_recv(len);
        if let Some(delta) = c.windows.release(len as usize) {
            c.queue(frame::WINDOW, 0, 0, &delta.to_le_bytes());
        }
        Ok(())
    }

    fn on_reset(&mut self, carrier: CarrierId, id: StreamId, payload: &[u8]) -> Result<()> {
        if let Some(owner) = self.owner(id) {
            if owner != carrier {
                self.refuse_misbound(carrier, id, code::PROTOCOL_VIOLATION);
                return Ok(());
            }
        }
        let mut o = 0usize;
        let c = frame::get_u16(payload, &mut o)?;
        // §4.4's reason is the only place a code explains itself, and §11 puts
        // the retry hint in it: keep both for the host, not just the number.
        let why = PeerError::parse(c, parse_reason(payload, o));
        // §4.4 discards whatever the stream buffered; the credit for it goes back
        // to its carrier's ledger here rather than never.
        self.finish(id, Some(c));
        self.session.push_closed(id, c);
        self.session.record_stream_error(id, why);
        Ok(())
    }

    /// §8.6: `GOAWAY` drains the carrier it arrives on and nothing else. The
    /// session ends when its last carrier is done.
    fn on_goaway(&mut self, carrier: CarrierId, payload: &[u8]) -> Result<()> {
        let mut o = 0usize;
        let (last_stream, used) = frame::get_varint(payload)?;
        o += used;
        let c = frame::get_u16(payload, &mut o)?;
        let why = PeerError::parse(c, parse_reason(payload, o));

        if let Some(c) = self.carriers.get_mut(&carrier) {
            c.life = Life::Draining { last_stream };
        }
        self.retire_above(carrier, last_stream, &why);
        // v1 has one carrier, so a drained carrier *is* the session (draft 01
        // §4.7); in v2 the session outlives it while another carrier remains.
        if self.open_carriers() == 0 {
            self.session.fail(why);
        }
        Ok(())
    }

    /// §4.8: `ERROR` is terminal for the connection, and in v2 the connection is
    /// the carrier (§9.3). The session ends when it was the last one.
    fn on_error(&mut self, carrier: CarrierId, payload: &[u8]) -> Result<()> {
        let mut o = 0usize;
        let c = frame::get_u16(payload, &mut o)?;
        let why = PeerError::parse(c, parse_reason(payload, o));
        if let Some(c) = self.carriers.get_mut(&carrier) {
            c.close();
        }
        if self.open_carriers() == 0 {
            self.session.fail(why);
        }
        Ok(())
    }
}
