//! The carrier-level flow-control ledger (draft 01 §7, draft 02 §9.1).
//!
//! Two windows per carrier: what we may still send, and the credit the peer still
//! has with us. Stream windows live with the stream, because a stream is pinned
//! to one carrier for life (draft 02 §8.3); this is the ledger every stream on
//! the carrier shares, and it belongs to the carrier rather than the session
//! because draft 02 §11 makes both windows per carrier.

use crate::{code, Error, Result};

pub struct Windows {
    /// Bytes we may still send: the peer's session window for this carrier.
    send: i64,
    /// Credit the peer still has with us.
    recv: u32,
    /// Bytes consumed across all streams since the last grant.
    consumed: u32,
}

impl Windows {
    pub fn new(init: u32) -> Self {
        Self {
            send: 0,
            recv: init,
            consumed: 0,
        }
    }

    /// The peer's `HELLO` says what we may send on this carrier (§4.1).
    pub fn peer_window(&mut self, peer_session_window: u32) {
        self.send = peer_session_window as i64;
    }

    pub fn send_credit(&self) -> i64 {
        self.send
    }

    pub fn spend(&mut self, n: usize) {
        self.send -= n as i64;
    }

    /// Draft 01 §7's `2^31-1` ceiling, with draft 02 §9.3's remedy left to the
    /// caller: stream 0 cannot be reset, so `false` becomes
    /// `ERROR`/`FLOW_CONTROL_ERROR` and the carrier closes. Landing exactly on
    /// the limit is legal, because the rule is about the sum.
    pub fn grant(&mut self, increment: u32) -> bool {
        if self.send.saturating_add(increment as i64) > i32::MAX as i64 {
            return false;
        }
        self.send += increment as i64;
        true
    }

    /// A `DATA` frame arrives: it must fit the credit we granted. Checked before
    /// the frame is charged, so a refused frame leaves the ledger untouched.
    pub fn fits(&self, len: u32) -> Result<()> {
        if len > self.recv {
            return Err(Error::new(
                code::FLOW_CONTROL_ERROR,
                "peer exceeded the connection window",
            ));
        }
        Ok(())
    }

    /// Charged on arrival, and never before the frame is accepted.
    pub fn spend_recv(&mut self, len: u32) {
        self.recv = self.recv.saturating_sub(len);
    }

    /// The receiver's side of draft 01 §7: once half of what remains has been
    /// consumed, hand the peer an increment equal to what was consumed.
    ///
    /// The threshold is half the *remaining* window, never half of everything
    /// ever granted: a cumulative threshold outgrows the sender's budget and both
    /// ends end up waiting.
    pub fn release(&mut self, n: usize) -> Option<u32> {
        if n == 0 {
            return None;
        }
        self.consumed += n as u32;
        let half = (self.recv / 2).max(1);
        if self.consumed >= half {
            let delta = self.consumed;
            self.consumed = 0;
            self.recv += delta;
            return Some(delta);
        }
        None
    }

    /// Test-only view of the ledger: credit, and bytes released but not granted.
    #[cfg(test)]
    pub fn ledger(&self) -> (u32, u32) {
        (self.recv, self.consumed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_grant_past_the_ceiling_is_refused_and_leaves_the_window_alone() {
        let mut w = Windows::new(0);
        w.peer_window(16);
        assert!(!w.grant(u32::MAX), "the sum past 2^31-1 is refused");
        assert_eq!(w.send_credit(), 16, "a refused grant changes nothing");
        assert!(
            w.grant(i32::MAX as u32 - 16),
            "landing on the limit is legal"
        );
        assert_eq!(w.send_credit(), i32::MAX as i64);
    }

    #[test]
    fn credit_is_returned_at_half_of_what_is_left() {
        let mut w = Windows::new(64);
        assert_eq!(w.release(20), None, "20 is under half of the 64 left");
        assert_eq!(
            w.release(13),
            Some(33),
            "crossing the threshold grants everything consumed since the last one"
        );
        assert_eq!(w.ledger(), (97, 0));
    }

    #[test]
    fn a_frame_past_the_window_is_a_flow_control_error_and_is_not_charged() {
        let w = Windows::new(16);
        assert_eq!(w.fits(17).unwrap_err().code, code::FLOW_CONTROL_ERROR);
        assert_eq!(w.ledger(), (16, 0), "the check spends nothing");
    }
}
