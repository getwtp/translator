use crate::frame;
use crate::{code, Error, Result, VERSION};

use super::messages::{parse_hello, parse_reason, parse_resolved, PeerHello};
use super::{Client, PeerError, StreamId};

/// A decoded frame, owned so the caller can mutate the client while handling it.
struct Inbound {
    kind: u8,
    flags: u8,
    stream: StreamId,
    payload: Vec<u8>,
    used: usize,
}

impl Client {
    /// Feeds bytes from the carrier. Partial frames are buffered; complete ones
    /// are handled in order.
    pub fn on_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.inbuf.extend_from_slice(bytes);

        if !self.preface_done {
            if self.inbuf.len() < frame::PREFACE.len() {
                return Ok(());
            }
            if &self.inbuf[..frame::PREFACE.len()] != frame::PREFACE {
                return Err(Error::protocol("bad preface"));
            }
            self.inbuf.drain(..frame::PREFACE.len());
            self.preface_done = true;
        }

        // Frame limits are negotiated in HELLO, so the peer's HELLO itself must
        // be allowed to exceed them.
        let limit = if self.hello_recv {
            self.cfg.max_frame as usize
        } else {
            1 << 16
        };

        let mut offset = 0usize;
        let outcome = loop {
            let next = match self.parse_one(offset, limit) {
                Ok(Some(next)) => next,
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            };
            // Consumed whether or not `handle` accepts it. A frame that was
            // refused must not come back out of a later call — a host that
            // retries could never get past it — and the frames before it were
            // already applied, so leaving them behind applies them twice: the
            // same 40 bytes charged twice is a window overrun the peer never
            // committed.
            offset += next.used;
            if let Err(e) = self.handle(next.kind, next.flags, next.stream, &next.payload) {
                break Err(e);
            }
        };
        if offset > 0 {
            self.inbuf.drain(..offset);
        }
        outcome
    }

    fn parse_one(&self, offset: usize, limit: usize) -> Result<Option<Inbound>> {
        let Some((f, used)) = frame::parse_frame(&self.inbuf[offset..], limit)? else {
            return Ok(None);
        };
        Ok(Some(Inbound {
            kind: f.kind,
            flags: f.flags,
            stream: f.stream,
            payload: f.payload.to_vec(),
            used,
        }))
    }

    fn handle(&mut self, kind: u8, flags: u8, stream: StreamId, payload: &[u8]) -> Result<()> {
        match kind {
            frame::HELLO => self.on_hello(payload),
            frame::DATA => self.on_data(stream, flags, payload),
            frame::FIN => self.on_fin(stream),
            frame::WINDOW => self.on_window(stream, payload),
            frame::RESET => self.on_reset(stream, payload),
            frame::PING => {
                frame::put_frame(&mut self.out, frame::PONG, 0, 0, payload);
                Ok(())
            }
            frame::PONG => Ok(()),
            frame::GOAWAY => {
                let (last_stream, mut o) = frame::get_varint(payload)?;
                let c = frame::get_u16(payload, &mut o)?;
                let why = PeerError::parse(c, parse_reason(payload, o));
                self.conn_error = Some(why.clone());
                // Streams above `last_stream` were never processed by the peer.
                // The spec makes them implicitly reset here, so an application
                // holding one learns through read or write rather than waiting.
                let gone: Vec<StreamId> = self
                    .streams
                    .iter()
                    .filter(|(id, _)| **id > last_stream)
                    .map(|(id, _)| *id)
                    .collect();
                for id in gone {
                    // Same discard as a RESET: the bytes in the buffer will never
                    // be read, so the session window gets them back.
                    self.finish(id, Some(c));
                    self.push_closed(id, c);
                    // The GOAWAY *is* the reset these streams got, reason included.
                    self.record_stream_error(id, why.clone());
                }
                Ok(())
            }
            frame::ERROR => {
                let mut o = 0usize;
                let c = frame::get_u16(payload, &mut o)?;
                self.conn_error = Some(PeerError::parse(c, parse_reason(payload, o)));
                Ok(())
            }
            frame::RESOLVED => {
                let resolved = parse_resolved(payload)?;
                self.push_resolved(resolved);
                Ok(())
            }
            frame::DATAGRAM => {
                // §2.2: v1 has no datagrams, so a peer sending one is newer than
                // us. The stream is refused with RESET/BLOCKED_BY_POLICY and the
                // connection survives, which §16 makes a required vector: a
                // reserved feature must never kill a session.
                self.refuse_stream(stream, code::BLOCKED_BY_POLICY);
                Ok(())
            }
            frame::CONNECT => Err(Error::protocol("the relay may not open streams")),
            _ => Ok(()), // unknown frame types are ignored by design
        }
    }

    fn on_hello(&mut self, payload: &[u8]) -> Result<()> {
        let peer: PeerHello = parse_hello(payload)?;
        if peer.version < VERSION {
            self.conn_error = Some(PeerError::new(code::UNSUPPORTED_VERSION, ""));
            return Err(Error::new(
                code::UNSUPPORTED_VERSION,
                "the relay speaks an older version",
            ));
        }
        self.peer_init_stream_window = peer.init_stream_window;
        self.session_send_window = peer.session_window as i64;
        self.peer_max_frame = peer.max_frame;
        self.peer_max_streams = peer.max_streams.min(self.cfg.max_streams);
        self.hello_recv = true;
        Ok(())
    }

    fn on_data(&mut self, id: StreamId, flags: u8, payload: &[u8]) -> Result<()> {
        // Connection-level credit is spent on arrival, exactly like the stream
        // window: the remaining budget is what the peer may still send.
        let len = payload.len() as u32;
        if len > self.session_recv_window {
            return Err(Error::new(
                code::FLOW_CONTROL_ERROR,
                "peer exceeded the connection window",
            ));
        }

        let fin = flags & frame::FIN_FLAG != 0;
        let done = {
            let Some(s) = self.streams.get_mut(&id) else {
                if self.discard_for_ended_stream(id, len) {
                    return Ok(());
                }
                return Err(Error::new(code::INVALID_STREAM, "data on unknown stream"));
            };
            // `accept` is atomic: it charges the stream window only once its
            // checks pass, so a rejected frame leaves both windows untouched.
            s.accept(payload, fin)?;
            s.is_done()
        };
        self.session_recv_window -= len;

        if !payload.is_empty() || fin {
            self.readable.insert(id);
        }
        if done {
            self.finish(id, None);
        }
        Ok(())
    }

    fn on_fin(&mut self, id: StreamId) -> Result<()> {
        let done = {
            let Some(s) = self.streams.get_mut(&id) else {
                if self.discard_for_ended_stream(id, 0) {
                    return Ok(());
                }
                return Err(Error::new(code::INVALID_STREAM, "fin on unknown stream"));
            };
            s.fin_recv = true;
            s.is_done()
        };
        self.readable.insert(id);
        if done {
            self.finish(id, None);
        }
        Ok(())
    }

    fn on_window(&mut self, id: StreamId, payload: &[u8]) -> Result<()> {
        let mut o = 0usize;
        let inc = frame::get_u32(payload, &mut o)? as i64;

        if id == 0 {
            // Draft 02 §9.3: the session ledger carries the same 2^31-1 ceiling
            // as a stream's draft 01 §7 window, and the increment that would
            // pass it is refused the same way `Stream::grant` refuses it. The
            // remedy cannot be a reset — stream 0 is not a stream — so the
            // fault is connection scoped. Landing exactly on the limit is
            // legal, because the rule is about the sum.
            if self.session_send_window.saturating_add(inc) > i32::MAX as i64 {
                self.fail_connection(code::FLOW_CONTROL_ERROR, "session window past 2^31-1");
                return Ok(());
            }
            self.session_send_window += inc;
            let ids: Vec<StreamId> = self
                .streams
                .iter()
                .filter(|(_, s)| s.has_pending())
                .map(|(id, _)| *id)
                .collect();
            for sid in ids {
                self.flush(sid);
            }
            return Ok(());
        }

        // A window for a closed stream is ignored, not an error.
        let overflowed = match self.streams.get_mut(&id) {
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
    /// fault, never a connection one. A side may reset a stream while the
    /// peer's `DATA` is still in flight, so an ordinary cancel reaches this
    /// path with no fault on either side.
    ///
    /// The bytes are discarded and the credit they took on arrival goes back to
    /// the ledger, or the peer's window never refills and a stream that keeps
    /// writing into a dead one shrinks the connection for good. Nothing answers
    /// them: §4.4 forbids a second `RESET` on that id as much for the receiver
    /// as for the sender, and §6 leaves a closed stream silent.
    ///
    /// False when the id never existed at all, which is a different fault and
    /// still the caller's `INVALID_STREAM`.
    fn discard_for_ended_stream(&mut self, id: StreamId, len: u32) -> bool {
        if !self.finished.contains_key(&id) {
            return false;
        }
        // Charged on arrival, then released, exactly as a live stream's bytes
        // are: the ledger invariant counts both sides of the pair.
        self.session_recv_window -= len;
        self.release_credit(len as usize);
        true
    }

    fn on_reset(&mut self, id: StreamId, payload: &[u8]) -> Result<()> {
        let mut o = 0usize;
        let c = frame::get_u16(payload, &mut o)?;
        // §4.4's reason is the only place a code explains itself, and §11 puts
        // the retry hint in it: keep both for the host, not just the number.
        let why = PeerError::parse(c, parse_reason(payload, o));
        // §4.4 discards whatever the stream buffered; the credit for it goes back
        // to the session window here rather than never.
        self.finish(id, Some(c));
        self.push_closed(id, c);
        self.record_stream_error(id, why);
        Ok(())
    }
}
