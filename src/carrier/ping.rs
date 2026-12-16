//! Liveness state for one carrier (draft 01 §4.6, draft 02 §8.2).
//!
//! `PING` is eight opaque bytes and the peer echoes them in `PONG`. The core has
//! no clock, so a carrier keeps only what it can know without one: whether a
//! probe is outstanding and how many have been answered. A host that wants RTT
//! already knows when it asked.

#[derive(Default)]
pub struct Ping {
    nonce: u64,
    outstanding: Option<u64>,
    answers: u32,
}

impl Ping {
    /// The payload of a fresh probe: eight bytes the peer must echo unchanged.
    pub fn probe(&mut self) -> [u8; 8] {
        self.nonce += 1;
        self.outstanding = Some(self.nonce);
        self.nonce.to_le_bytes()
    }

    /// A `PONG` arrived. Only the probe we are waiting on clears it: a stray,
    /// duplicated or truncated echo says nothing about liveness.
    pub fn answered(&mut self, payload: &[u8]) {
        let Ok(bytes) = <[u8; 8]>::try_from(payload) else {
            return;
        };
        if self.outstanding == Some(u64::from_le_bytes(bytes)) {
            self.outstanding = None;
            self.answers += 1;
        }
    }

    pub fn outstanding(&self) -> bool {
        self.outstanding.is_some()
    }

    pub fn answers(&self) -> u32 {
        self.answers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_probe_we_sent_answers_it() {
        let mut ping = Ping::default();
        let probe = ping.probe();
        assert!(ping.outstanding());
        ping.answered(b"not mine");
        assert!(ping.outstanding(), "a stray pong is not an answer");
        ping.answered(&probe);
        assert!(!ping.outstanding());
        assert_eq!(ping.answers(), 1);
    }
}
