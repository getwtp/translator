//! The session half of WTP 2 (draft 02 §8.1).
//!
//! One authenticated identity: its credential and its single-use token chain,
//! what it may use (the session-scoped capabilities, `quota` included), its
//! stream id space and its stream table. A session outlives the carriers that
//! serve it; the [`carrier`](crate::carrier) module owns everything per
//! connection, and this one owns which carrier a stream is pinned to (§8.3).
//!
//! Nothing here touches a socket or a clock, and nothing here frames anything:
//! it produces state and the queue entries a host drains.

mod events;
mod stream;
#[cfg(test)]
mod tests;

pub(crate) use events::Events;
pub use stream::Kind;
pub(crate) use stream::Stream;

use std::collections::BTreeMap;

use crate::carrier::CarrierId;
use crate::client::{PeerError, Resolved, StreamId};
use crate::wire::caps::{self, Cap};
use crate::{code, Error, Result};

/// §12: client streams are `1..2^31-1`, and the relay allocates none of them.
pub const MAX_STREAM_ID: StreamId = 0x7fff_ffff;

pub(crate) struct Session {
    /// The credential every carrier's `HELLO` presents (§8.1).
    token: Vec<u8>,
    /// §8.4: the token the next carrier attaches with, issued by the last
    /// `HELLO` response and single-use. Empty when there is no chain.
    next_token: Vec<u8>,
    /// §2.2: the version this session settled on, taken from its first carrier.
    version: Option<u16>,
    /// §3.5: the session-scoped capabilities, which must be the same on every
    /// carrier of this session.
    caps: Vec<Cap>,
    /// §8.5: one monotonic sequence for the whole session, never reused.
    pub(crate) next_stream: StreamId,
    next_resolve: u32,
    /// Live streams, by id. Every one knows the carrier it is pinned to.
    pub(crate) streams: BTreeMap<StreamId, Stream>,
    /// Streams that have ended and are no longer in the table, with how they
    /// ended: `None` for a clean close, `Some(code)` for a reset. A read is
    /// answered from here once, for the end of a stream the host has not seen
    /// yet, and then the entry is dropped.
    pub(crate) finished: BTreeMap<StreamId, Option<u16>>,
    /// The `ERROR` or `GOAWAY` that ended the session, reason included.
    error: Option<PeerError>,
    /// How many undelivered events may pile up: the concurrent stream limit.
    cap: usize,
    pub(crate) events: Events,
}

impl Session {
    pub fn new(max_streams: u32, token: Vec<u8>) -> Self {
        Self {
            token,
            next_token: Vec::new(),
            version: None,
            caps: Vec::new(),
            next_stream: 1,
            next_resolve: 1,
            streams: BTreeMap::new(),
            finished: BTreeMap::new(),
            error: None,
            cap: max_streams.max(1) as usize,
            events: Events::new(max_streams),
        }
    }

    /// §8.4: starts the chain with a token this session was handed rather than
    /// issued. Only the first carrier can be seeded, and only once: a chain that
    /// already holds a token has one the relay issued, and a second seed would
    /// be a fork of it. `false` means the seed was refused and nothing changed.
    pub fn seed_token(&mut self, token: Vec<u8>) -> bool {
        if !self.next_token.is_empty() || token.is_empty() || token.len() > crate::client::MAX_TOKEN
        {
            return false;
        }
        self.next_token = token;
        true
    }

    /// The credential every carrier's `HELLO` presents (§8.1), bounded by §4.1.
    pub fn token(&self) -> &[u8] {
        &self.token[..self.token.len().min(crate::client::MAX_TOKEN)]
    }

    /// §8.4: what the next carrier attaches with. Taken, not copied — the token
    /// is single-use, so the only way to have one again is another `HELLO`.
    pub fn take_token(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.next_token)
    }

    pub fn rotate_token(&mut self, token: Vec<u8>) {
        self.next_token = token;
    }

    pub fn next_token_is_empty(&self) -> bool {
        self.next_token.is_empty()
    }

    /// §8.4: the chain's current token, copied and not spent. What a host reads
    /// when it hands the session to another host; [`Session::take_token`] stays
    /// the one an attach uses, so a host cannot fork the chain by accident.
    pub fn next_token(&self) -> &[u8] {
        &self.next_token
    }

    pub fn version(&self) -> Option<u16> {
        self.version
    }

    pub fn settle_version(&mut self, version: u16) {
        self.version = Some(version);
    }

    /// §3.5: a session-scoped capability must be the same on every carrier. The
    /// first `HELLO` sets them; a later carrier that disagrees does not join.
    pub fn agree_caps(&mut self, caps: &[Cap]) -> bool {
        if self.caps.is_empty() {
            self.caps = caps.to_vec();
            return true;
        }
        session_scoped(&self.caps) == session_scoped(caps)
    }

    /// §8.5: ids are allocated monotonically for the session and never reused.
    pub fn allocate(&mut self) -> Result<StreamId> {
        let id = self.next_stream;
        if id > MAX_STREAM_ID {
            // §15 of draft 02 leaves id exhaustion open; there is no code for it,
            // and it is not reachable in practice.
            return Err(Error::new(code::INTERNAL, "stream ids exhausted"));
        }
        self.next_stream += 1;
        Ok(id)
    }

    /// The id a `RESOLVE` will carry. Spent by [`Session::spend_resolve`] only
    /// once the frame is really going out, so a name the encoder refuses costs
    /// no id.
    pub fn peek_resolve(&self) -> u32 {
        self.next_resolve
    }

    pub fn spend_resolve(&mut self) {
        self.next_resolve += 1;
    }

    pub fn insert(&mut self, id: StreamId, stream: Stream) {
        self.streams.insert(id, stream);
    }

    pub fn remove(&mut self, id: StreamId) -> Option<Stream> {
        self.streams.remove(&id)
    }

    pub fn stream(&self, id: StreamId) -> Option<&Stream> {
        self.streams.get(&id)
    }

    pub fn stream_mut(&mut self, id: StreamId) -> Option<&mut Stream> {
        self.streams.get_mut(&id)
    }

    /// §8.3: the carrier a live stream is pinned to.
    pub fn stream_carrier(&self, id: StreamId) -> Option<CarrierId> {
        self.streams.get(&id).map(|s| s.carrier)
    }

    /// §6.5: what a stream carries, once its `CONNECT` has fixed it.
    pub fn stream_kind(&self, id: StreamId) -> Option<Kind> {
        self.streams.get(&id).map(|s| s.kind)
    }

    pub fn live_on(&self, carrier: CarrierId) -> usize {
        self.streams
            .values()
            .filter(|s| s.carrier == carrier)
            .count()
    }

    pub fn live_streams_on(&self, carrier: CarrierId) -> Vec<StreamId> {
        self.streams
            .iter()
            .filter(|(_, s)| s.carrier == carrier)
            .map(|(id, _)| *id)
            .collect()
    }

    pub fn has_ended(&self, id: StreamId) -> bool {
        self.finished.contains_key(&id)
    }

    /// The end of a stream a read still has to be answered for, once.
    pub fn take_finished(&mut self, id: StreamId) -> Option<Option<u16>> {
        self.finished.remove(&id)
    }

    /// Why a stream is no longer writable: the code it was reset with, or a
    /// plain close, or nothing at all if the id was never opened. Every call
    /// that would reference the id goes through here, `fin` included: §4.4
    /// says no frame may reference a stream after `RESET`.
    pub fn ended_error(&self, id: StreamId) -> Error {
        match self.finished.get(&id) {
            Some(Some(c)) => Error::new(*c, "stream reset"),
            Some(None) => Error::protocol("write after fin"),
            None => Error::new(code::INVALID_STREAM, "unknown stream"),
        }
    }

    /// Records that a stream left the table, keeping the id answerable once.
    pub fn retire(&mut self, id: StreamId, code: Option<u16>) {
        self.events.unmark_readable(id);
        if self.finished.len() >= self.cap {
            // Oldest first: the answer a host is about to ask for is the one for
            // the stream that just ended. The evicted id loses its readiness with
            // its answer, so a poll never names a stream a read cannot answer.
            if let Some((stale, _)) = self.finished.pop_first() {
                self.events.unmark_readable(stale);
            }
        }
        self.finished.insert(id, code);
    }

    pub fn error(&self) -> Option<&PeerError> {
        self.error.as_ref()
    }

    /// The session is over: its last carrier went away, or it was ended with
    /// `ERROR`. One error is kept; a second reason does not replace the first.
    pub fn fail(&mut self, error: PeerError) {
        if self.error.is_none() {
            self.error = Some(error);
        }
    }

    pub fn mark_readable(&mut self, id: StreamId) {
        self.events.mark_readable(id);
    }

    pub fn unmark_readable(&mut self, id: StreamId) {
        self.events.unmark_readable(id);
    }

    pub fn take_readable(&mut self, max: usize) -> Vec<StreamId> {
        self.events.take_readable(max)
    }

    pub fn pending_readable(&self) -> usize {
        self.events.pending_readable()
    }

    pub fn take_closed(&mut self, max: usize) -> Vec<(StreamId, u16)> {
        self.events.take_closed(max)
    }

    pub fn pending_closed(&self) -> usize {
        self.events.pending_closed()
    }

    pub fn push_closed(&mut self, id: StreamId, code: u16) {
        self.events.push_closed(id, code);
    }

    pub fn take_resolved(&mut self, max: usize) -> Vec<Resolved> {
        self.events.take_resolved(max)
    }

    pub fn pending_resolved(&self) -> &[Resolved] {
        self.events.pending_resolved()
    }

    pub fn push_resolved(&mut self, resolved: Resolved) {
        self.events.push_resolved(resolved);
    }

    pub fn stream_error(&self, id: StreamId) -> Option<&PeerError> {
        self.events.stream_error(id)
    }

    pub fn record_stream_error(&mut self, id: StreamId, error: PeerError) {
        self.events.record_stream_error(id, error);
    }
}

/// §3.5's `scope` column, as a comparison: the session-scoped subset of a caps
/// list, in a form two carriers can be compared by. Repeats are a union, so the
/// list is sorted; ids this implementation does not know have no scope to
/// compare and are left out.
fn session_scoped(caps: &[Cap]) -> Vec<(u8, bool, Vec<u8>)> {
    let mut out: Vec<(u8, bool, Vec<u8>)> = caps
        .iter()
        .filter(|c| caps::KNOWN.contains(&c.id) && !caps::CARRIER_SCOPED.contains(&c.id))
        .map(|c| (c.id, c.required, c.value.clone()))
        .collect();
    out.sort();
    out
}
