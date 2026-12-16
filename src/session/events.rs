//! The queues a host drains, and the reasons attached to them.
//!
//! Every one of these is something the peer or the host can add to without the
//! host ever draining it, so none of them may grow with traffic: each is capped
//! at the concurrent stream limit, which is how far behind a draining host can be.

use std::collections::{BTreeMap, BTreeSet};

use crate::client::{PeerError, Resolved, StreamId};

pub(crate) struct Events {
    /// Streams a read would not block on. A set, so a frame can only ever make a
    /// stream readable once however many times it arrives.
    readable: BTreeSet<StreamId>,
    closed: Vec<(StreamId, u16)>,
    resolved: Vec<Resolved>,
    /// What the peer said when it ended a stream, by id, for the host to read
    /// once it has the close from `poll`.
    stream_errors: BTreeMap<StreamId, PeerError>,
    /// How many undelivered events may pile up.
    cap: usize,
}

impl Events {
    pub fn new(max_streams: u32) -> Self {
        Self {
            readable: BTreeSet::new(),
            closed: Vec::new(),
            resolved: Vec::new(),
            stream_errors: BTreeMap::new(),
            cap: max_streams.max(1) as usize,
        }
    }

    pub fn mark_readable(&mut self, id: StreamId) {
        self.readable.insert(id);
    }

    pub fn unmark_readable(&mut self, id: StreamId) {
        self.readable.remove(&id);
    }

    pub fn take_readable(&mut self, max: usize) -> Vec<StreamId> {
        let ids: Vec<StreamId> = self.readable.iter().copied().take(max).collect();
        for id in &ids {
            self.readable.remove(id);
        }
        ids
    }

    pub fn pending_readable(&self) -> usize {
        self.readable.len()
    }

    pub fn take_closed(&mut self, max: usize) -> Vec<(StreamId, u16)> {
        let n = self.closed.len().min(max);
        self.closed.drain(..n).collect()
    }

    pub fn pending_closed(&self) -> usize {
        self.closed.len()
    }

    /// Queues a closed stream for the host, dropping the oldest past the cap.
    pub fn push_closed(&mut self, id: StreamId, code: u16) {
        if self.closed.len() >= self.cap {
            self.closed.remove(0);
        }
        self.closed.push((id, code));
    }

    pub fn take_resolved(&mut self, max: usize) -> Vec<Resolved> {
        let n = self.resolved.len().min(max);
        self.resolved.drain(..n).collect()
    }

    pub fn pending_resolved(&self) -> &[Resolved] {
        &self.resolved
    }

    /// Queues a resolution result for the host, dropping the oldest past the cap.
    pub fn push_resolved(&mut self, resolved: Resolved) {
        if self.resolved.len() >= self.cap {
            self.resolved.remove(0);
        }
        self.resolved.push(resolved);
    }

    pub fn stream_error(&self, id: StreamId) -> Option<&PeerError> {
        self.stream_errors.get(&id)
    }

    /// Keeps the peer's word on a stream it ended, dropping the oldest past the
    /// cap the other queues share.
    pub fn record_stream_error(&mut self, id: StreamId, error: PeerError) {
        if self.stream_errors.len() >= self.cap {
            self.stream_errors.pop_first();
        }
        self.stream_errors.insert(id, error);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code;

    #[test]
    fn the_queues_keep_the_newest_within_the_stream_limit() {
        let mut e = Events::new(2);
        for id in 1..=5 {
            e.push_closed(id, code::INTERNAL);
        }
        assert_eq!(
            e.take_closed(10),
            vec![(4, code::INTERNAL), (5, code::INTERNAL)]
        );
    }

    #[test]
    fn readiness_is_a_set_not_a_log() {
        let mut e = Events::new(4);
        for _ in 0..64 {
            e.mark_readable(7);
        }
        assert_eq!(e.pending_readable(), 1);
        assert_eq!(e.take_readable(4), vec![7]);
        assert_eq!(e.pending_readable(), 0);
    }
}
