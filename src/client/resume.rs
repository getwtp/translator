//! The client's half of `RESUME` / `RESUMED` (draft 02 §7).
//!
//! This is the discriminator, not the session's whole recovery: a carrier
//! attached with [`Client::attach_resume`] presents the session token in its
//! `HELLO` exactly like a capacity attach, and only then, once the relay's
//! `HELLO` confirms `stream-resume` was negotiated, sends `RESUME` as its first
//! frame. A carrier attached with [`Client::attach`] sends none, which is what
//! keeps a second carrier from fencing the first (§7.1, §7.5).
//!
//! The answer is taken as final: a stream it names is re-pinned here, a stream
//! it omits is over, and the carrier the moved streams came off is closed. What
//! is not here is a replay buffer: bytes this side already handed to the carrier
//! it lost cannot be produced again, so a relay that asks for them gets `RESET`
//! with `INTERNAL` rather than a resume with a hole (§7.4).

use crate::carrier::CarrierId;
use crate::frame;
use crate::session::Stream;
use crate::wire::caps;
use crate::wire::resume::{self, StreamState};
use crate::{code, Client, PeerError, Result, StreamId};

use super::messages;

impl Client {
    /// §7.1: send `RESUME` on a carrier the host attached as a recovery.
    ///
    /// Every stream this side still knows goes in the frame, with the offsets it
    /// counted itself (§7.2, §7.6) and the `FIN` bits it has exchanged. A
    /// carrier whose `HELLO` did not negotiate `stream-resume` is a downgrade
    /// the retained streams cannot survive: no frame goes out and they are reset
    /// `INVALID_STREAM` locally, as if each were absent from `RESUMED`.
    pub(crate) fn start_resume(&mut self, carrier: CarrierId) -> Result<()> {
        let ruled = self.carrier(carrier)?;
        let negotiated = self.cfg.resume
            && ruled.peer.as_ref().is_some_and(|p| {
                p.caps.iter().any(|c| c.id == caps::STREAM_RESUME)
                    && p.caps.iter().any(|c| c.id == caps::SESSION_RESUME)
            });
        if !negotiated {
            // §7.1: no `RESUME` there, and the streams it would have named are
            // over rather than quietly left behind.
            for id in self.live_stream_ids() {
                self.end_locally(id, code::INVALID_STREAM);
            }
            return Ok(());
        }
        let payload = resume::encode(&self.resume_entries())?;
        let carrier = self.carrier_mut(carrier)?;
        carrier.queue(frame::RESUME, 0, 0, &payload);
        carrier.resume_sent = true;
        carrier.awaiting_resumed = true;
        Ok(())
    }

    /// §7.2: one entry per stream this side still knows. A stream whose terminal
    /// `RESET` was observed has left the table and is not listed (§7.4).
    fn resume_entries(&self) -> Vec<StreamState> {
        self.session
            .streams
            .iter()
            .map(|(id, s)| StreamState {
                stream: *id,
                recv_offset: s.recv_offset,
                sent_offset: s.sent_offset,
                // §7.2: `FIN_SENT` is what this side *put on a carrier*. A `FIN`
                // still queued on one that died was never sent, and claiming it
                // here is how the relay came to believe the origin had its end
                // (translator#60).
                flags: (if s.fin_recv { resume::FIN_RECEIVED } else { 0 })
                    | (if s.fin_written { resume::FIN_SENT } else { 0 }),
                // Only `RESUMED` names a code: a stream still in the table has
                // not been reset, on either side.
                code: 0,
            })
            .collect()
    }

    /// §7.3, §7.4, §7.5: the relay's answer. Surviving streams move here, the
    /// ones it omits are reset locally, and the carriers they came off are
    /// closed once every one of them has a home.
    pub(crate) fn on_resumed(&mut self, carrier: CarrierId, payload: &[u8]) -> Result<()> {
        if !self.carrier(carrier)?.awaiting_resumed {
            // §7.4: only the client sends `RESUME`, so only the client's own
            // carrier can be waiting for the answer to one.
            self.fail_carrier(carrier, code::PROTOCOL_VIOLATION, "RESUMED without RESUME");
            return Ok(());
        }
        let carrier_state = self.carrier_mut(carrier)?;
        carrier_state.awaiting_resumed = false;
        let peer_window = carrier_state.peer_init_stream_window();
        // §7.4: the relay's send window on a resumed stream is the window this
        // side advertised, which is the fresh receive window the stream adopts.
        let our_stream_window = self.cfg.init_stream_window;

        let entries = resume::decode(payload)?;
        let duplicate = resume::duplicate_stream(&entries);
        let asked: Vec<StreamId> = self.session.streams.keys().copied().collect();
        let mut left: Vec<CarrierId> = Vec::new();
        // `entries` is the decoded answer, already bounded by its payload.
        let mut answered: Vec<StreamId> = Vec::with_capacity(entries.len());

        for entry in &entries {
            let Some(stream) = self.session.stream(entry.stream) else {
                // An id this side never listed: the answer names a stream that
                // was not asked about. Nothing to resume, and §7.4 confines the
                // fault to the stream rather than the carrier.
                self.answer(carrier, entry.stream, code::PROTOCOL_VIOLATION);
                continue;
            };
            if Some(entry.stream) == duplicate {
                self.answer(carrier, entry.stream, code::PROTOCOL_VIOLATION);
                self.end_locally(entry.stream, code::PROTOCOL_VIOLATION);
                continue;
            }
            // §7.4: impossible offsets are a stream fault. The relay cannot have
            // received more than this side sent, and it cannot have sent less
            // than this side received.
            if entry.recv_offset > stream.sent_offset {
                self.answer(carrier, entry.stream, code::PROTOCOL_VIOLATION);
                self.end_locally(entry.stream, code::PROTOCOL_VIOLATION);
                continue;
            }
            if entry.sent_offset < stream.recv_offset {
                self.answer(carrier, entry.stream, code::PROTOCOL_VIOLATION);
                self.end_locally(entry.stream, code::PROTOCOL_VIOLATION);
                continue;
            }
            let old = stream.carrier;
            if old != carrier && !left.contains(&old) {
                left.push(old);
            }
            let Some(stream) = self.session.stream_mut(entry.stream) else {
                continue;
            };
            // §7.4: everything above the offset the relay reported is owed
            // again, from the replay buffer. A gap below what this side kept is
            // this side's limit, not the peer's fault, and the code says so.
            let Some(owed) = stream.rewind_for_resume(entry.recv_offset) else {
                self.answer(carrier, entry.stream, code::INTERNAL);
                self.end_locally(entry.stream, code::INTERNAL);
                continue;
            };
            // §7.4, ratified: the window `RESUMED` reports is the stream's
            // *total*, so a recovery that would not fit inside it is refused
            // rather than accumulated — this side's limit again, hence
            // `INTERNAL`, and the stream's rather than the session's fault.
            if !stream.rebind(carrier, peer_window, our_stream_window, owed) {
                self.answer(carrier, entry.stream, code::INTERNAL);
                self.end_locally(entry.stream, code::INTERNAL);
                continue;
            }
            // §7.4: an end state that happened during the gap is applied here
            // rather than lost with the carrier it happened on.
            if entry.flags & resume::RESET != 0 {
                let why = entry.code;
                self.end_locally(entry.stream, why);
                self.answer(carrier, entry.stream, why);
                continue;
            }
            // §7.3, §7.2: the flags are the reporter's own view. bit1 is the
            // relay's `FIN` — the end that reaches this side's reads — and bit0 is
            // the relay *receiving* this side's, which never ended a read here.
            if entry.flags & resume::FIN_SENT != 0 {
                stream.fin_recv = true;
            }
            // §7.4, translator#60: whether this side's `FIN` arrived is the
            // relay's to answer, so its bit0 is the authority and this side's
            // belief is not. Clearing `fin_written` where it says otherwise is
            // what makes `flush` re-derive the end below, behind the bytes the
            // stream still owes, instead of assuming the dead carrier wrote it.
            stream.fin_written = entry.flags & resume::FIN_RECEIVED != 0;
            // §7.4: the credit this side owes for bytes the application consumed
            // has to be issued on the carrier that resumes the stream. What it
            // retains is charged to the window it resumes into, so a client that
            // stays silent here holds a window it cannot spend: the relay opens
            // the stream at what is left after those bytes and waits for the
            // `WINDOW` that releases them.
            let owed_grant = self
                .session
                .stream_mut(entry.stream)
                .map(Stream::take_grant)
                .unwrap_or(0);
            if owed_grant > 0 {
                self.queue_grant(carrier, entry.stream, owed_grant);
            }
            answered.push(entry.stream);
        }

        // §7.4: absent means dead, and the id is not reused. A stream the client
        // listed and the relay did not answer is reset here, once, so the host
        // sees it end instead of waiting for bytes that have no carrier.
        for id in asked {
            if !answered.contains(&id) && !entries.iter().any(|e| e.stream == id) {
                self.end_locally(id, code::INVALID_STREAM);
            }
        }

        // §7.5: the carrier the streams came off is closed once they have a
        // home. Keeping it would let it write a stream that has moved.
        for old in left {
            self.close_carrier(old);
        }
        for id in answered {
            // Flushes what is owed, and writes the `FIN` behind it when this side
            // ended the stream and the relay has not seen that end.
            self.flush(id);
            if self.session.stream(id).is_some_and(|s| s.is_done()) {
                self.finish(id, None);
            }
        }
        Ok(())
    }

    /// Every stream this side still knows, ascending.
    fn live_stream_ids(&self) -> Vec<StreamId> {
        self.session.streams.keys().copied().collect()
    }

    /// Ends a stream on this side alone: no frame goes anywhere, because the
    /// carrier that would carry one is exactly what is gone. A `RESET` the
    /// client is owed for the peer is sent by [`Client::answer`], on the carrier
    /// the answer has to arrive on.
    fn end_locally(&mut self, id: StreamId, why: u16) {
        self.finish(id, Some(why));
        self.session.push_closed(id, why);
        self.session
            .record_stream_error(id, PeerError::new(why, "resume"));
    }

    /// §7.4: `RESET` for one stream, on the carrier whose answer the peer reads.
    fn answer(&mut self, carrier: CarrierId, id: StreamId, why: u16) {
        self.queue(carrier, frame::RESET, 0, id, &messages::reset_payload(why));
    }
}

impl Client {
    /// True while a recovery carrier is waiting for `RESUMED`: §7.1 lets nothing
    /// but `RESUME` go out there, and §7.4 refuses a `CONNECT` that arrives
    /// before the answer.
    pub fn carrier_awaiting_resumed(&self, carrier: CarrierId) -> bool {
        self.carriers
            .get(&carrier)
            .map(|c| c.awaiting_resumed)
            .unwrap_or(false)
    }

    /// The entries the next `RESUME` will carry, which is what a host can log to
    /// see the two offsets §7.6 says are the whole of a resume.
    pub fn pending_resume_entries(&self) -> Vec<StreamState> {
        self.resume_entries()
    }

    /// §7.4, §7.6: how many bytes this side still holds for one stream's
    /// retransmission. It never exceeds the stream's window, because the bytes
    /// held are spent against it — a resume hands the stream a total, not a
    /// second allowance (translator#63). `None` for an id this side does not have.
    pub fn retained_bytes(&self, id: StreamId) -> Option<usize> {
        self.session.stream(id).map(|s| s.retained())
    }

    /// §7.4, translator#60: whether this side still owes the peer the end of a
    /// stream — the application half-closed it and no carrier has been handed
    /// the `FIN` since. This is the state that outlives a carrier, so it is what
    /// a host can log to see the end re-derived after `RESUMED` rather than
    /// assumed sent. `None` for an id this session does not hold.
    pub fn fin_owed(&self, id: StreamId) -> Option<bool> {
        self.session
            .stream(id)
            .map(|s| s.origin_ended && !s.fin_written)
    }
}

/// A `RESUME` this relay has no business sending: §7.4 makes the client its only
/// sender, so the answer is `ERROR` and the carrier closes.
pub(crate) fn relay_may_not_resume(client: &mut Client, carrier: CarrierId) {
    client.fail_carrier(
        carrier,
        code::PROTOCOL_VIOLATION,
        "the relay may not send RESUME",
    );
}
