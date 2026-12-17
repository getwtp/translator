//! §7.6 as a *host* does it: a session picked up where another host left it.
//!
//! Resumption inside one host belongs to the core — it holds the streams, loses
//! a carrier and moves them. Across hosts nothing carries that memory. A second
//! tab, a second browser or a second machine that is handed a token starts with
//! an empty stream table, so its `RESUME` could name nothing, and the relay would
//! end every stream the departed host had (§7.4: an id absent from `RESUME` is
//! not retained). That is the whole reason this module exists: the departing
//! host reads out the token its next carrier would present and the offsets it
//! counted, and the arriving host adopts those ids before its recovery carrier
//! sends `RESUME`.
//!
//! Adoption seeds what we *ask* for, never what we believe. `RESUMED` remains
//! the authority on what survived (§7.3): an id it omits is a stream that is
//! gone, and one it answers with impossible offsets is a fault on that stream
//! rather than a reason to guess. And because an adopted stream has no replay
//! buffer here, this side's `RESUME` claims exactly the bytes it says it sent: a
//! relay that asks for anything below that gets `RESET` with `INTERNAL`, not a
//! resume with a hole (§7.4).

use crate::carrier::CarrierId;
use crate::session::{Stream, MAX_STREAM_ID};
use crate::wire::resume;
use crate::{code, Client, Error, Result, StreamId};

impl Client {
    /// §8.4: the token the next carrier of this session would present, copied
    /// rather than spent. This is the value a host shows to whoever is picking
    /// the session up.
    ///
    /// Presenting it from another source address is a different identity to the
    /// relay (§13), which is the caller's arrangement to make; the token does not
    /// carry an address of its own.
    pub fn handoff_token(&self) -> &[u8] {
        self.session.next_token()
    }

    /// §7.2: the two offsets of one live stream, as this side counted them —
    /// `(sent, received)`. `None` for an id this session does not hold, which
    /// after a carrier loss is every stream that was never opened here.
    pub fn stream_offsets(&self, id: StreamId) -> Option<(u32, u32)> {
        self.session
            .stream(id)
            .map(|s| (s.sent_offset, s.recv_offset))
    }

    /// §7.1: adopt a stream another host began, so the `RESUME` this side's next
    /// recovery carrier sends names it.
    ///
    /// `carrier` is the recovery carrier the stream is adopted for and has to be
    /// one this session already holds. `RESUME` is composed when that carrier's
    /// `HELLO` arrives (§7.1), so the call belongs between
    /// [`Client::attach_resume`] and feeding that carrier its first bytes.
    ///
    /// `recv_offset` is what the other host received in order and `sent_offset`
    /// what it sent; they travel unverified because only `RESUMED` can confirm
    /// them (§7.3). `flags` carries the end state that host saw, as `RESUME`
    /// entries do (§7.2): [`resume::FIN_RECEIVED`] and [`resume::FIN_SENT`]. A
    /// stream that was reset is not resumable and is refused, as is an id this
    /// session already holds — adoption is for a stream this handle has never
    /// had, and a second adopt must not silently replace the first.
    pub fn adopt_retained(
        &mut self,
        carrier: CarrierId,
        id: StreamId,
        recv_offset: u32,
        sent_offset: u32,
        flags: u8,
    ) -> Result<()> {
        if !self.cfg.resume {
            return Err(Error::new(code::BLOCKED_BY_POLICY, "resume not enabled"));
        }
        match self.session.version() {
            Some(crate::wire::VERSION_V2) | None => {}
            Some(_) => {
                // §2.3: resumption is a version-2 session's, and a v1 connection
                // has no second carrier for a `RESUME` to travel on. The same
                // code the attach uses for a client that never offered it:
                // either way this client is one that will never send the frame.
                //
                // `None` is allowed because a session that has not settled yet is
                // one whose relay `HELLO` is still in flight — the only window a
                // host has to adopt on the carrier it created the client with
                // ([`crate::abi::FLAG_PRIMARY_RESUME`]). If that answer turns out
                // to be version 1, `start_resume` ends the adopted stream with
                // `INVALID_STREAM` and the host hears it by name.
                return Err(Error::new(
                    code::BLOCKED_BY_POLICY,
                    "resume is a version-2 session",
                ));
            }
        }
        if id == 0 || id > MAX_STREAM_ID {
            return Err(Error::new(0, "stream id out of range"));
        }
        if flags & resume::RESET != 0 {
            return Err(Error::new(0, "a reset stream is not resumable"));
        }
        if flags & !(resume::FIN_RECEIVED | resume::FIN_SENT) != 0 {
            return Err(Error::new(0, "unknown resume flags"));
        }
        if !self.holds_carrier(carrier) {
            return Err(Error::new(0, "no such carrier"));
        }
        if self.session.stream(id).is_some() {
            return Err(Error::new(0, "stream already in this session"));
        }
        let peer_window = self.carrier(carrier)?.peer_init_stream_window();
        let stream = Stream::adopt(
            carrier,
            peer_window,
            self.cfg.init_stream_window,
            sent_offset,
            recv_offset,
            flags,
        );
        self.session.insert(id, stream);
        Ok(())
    }
}
