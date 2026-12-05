// SPDX-License-Identifier: GPL-2.0-only
//! Split userspace SME transport progress. Cryptographic verification is
//! supplied only by the authorized association request, never by RX status.

use super::{
    Error, Ticket, Timing,
    policy::{self, Algorithm, Authentication, Exchange},
    wire::Auth,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Transmission {
    pub(super) ticket: Ticket,
    pub(super) transaction: u16,
    status: u16,
    tries: u8,
    pending: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeerProgress {
    Initial,
    Commit,
    Confirmed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct State {
    pub(super) exchange: Ticket,
    pub(super) deadline: u64,
    pub(super) last: Option<Transmission>,
    expected: Option<u16>,
    peer: PeerProgress,
    local_ready: bool,
    waiting: bool,
    pub(super) rejected: Option<u16>,
}

impl State {
    pub(super) const fn new(exchange: Ticket, deadline: u64) -> Self {
        Self {
            exchange,
            deadline,
            last: None,
            expected: None,
            peer: PeerProgress::Initial,
            local_ready: false,
            waiting: false,
            rejected: None,
        }
    }

    pub(super) const fn timer(self) -> Ticket {
        if let Some(last) = self.last
            && !self.waiting
        {
            last.ticket
        } else {
            self.exchange
        }
    }

    pub(super) const fn ready(self) -> bool {
        matches!(self.peer, PeerProgress::Confirmed) && self.local_ready && self.rejected.is_none()
    }

    pub(super) fn validate(self, auth: Auth<'_>) -> Result<(), Error> {
        if self.rejected.is_some() {
            return Err(Error::Phase);
        }
        let valid = match auth.algorithm {
            Algorithm::SAE => match auth.transaction {
                1 => matches!(auth.status, 0 | 126 | 127),
                2 => self.peer != PeerProgress::Initial && auth.status == 0,
                _ => false,
            },
            Algorithm::EPPKE => match auth.transaction {
                1 => auth.status == 0,
                3 => self.peer == PeerProgress::Confirmed && auth.status == 0,
                _ => false,
            },
            Algorithm::IEEE8021X => {
                let previous = self.last.map_or(0, |last| last.transaction);
                auth.transaction != 0
                    && auth.transaction < u16::MAX
                    && auth.transaction % 2 == 1
                    && (auth.transaction == 1
                        || auth.transaction == previous
                        || (self.waiting && previous.checked_add(2) == Some(auth.transaction)))
            }
            _ => auth.transaction == 1 && auth.status == 0,
        };
        if !valid {
            return Err(Error::Request);
        }
        auth.encapsulated()?;
        Ok(())
    }

    pub(super) fn send(&mut self, ticket: Ticket, auth: Auth<'_>, timing: Timing, now: u64) {
        if auth.transaction == 1 {
            // A new local commit cannot itself verify a peer confirmation.
            // Preserve a peer-first SAE confirmation across continuation.
            self.local_ready = false;
            if auth.algorithm != Algorithm::SAE || self.peer != PeerProgress::Confirmed {
                self.peer = PeerProgress::Initial;
            }
        }
        // Each newly supplied terminal local transaction needs its own
        // physical evidence, even if an earlier attempt already succeeded.
        if (auth.algorithm == Algorithm::SAE && auth.transaction == 2)
            || (auth.algorithm == Algorithm::EPPKE && auth.transaction == 3)
        {
            self.local_ready = false;
        }
        if auth.algorithm == Algorithm::IEEE8021X {
            self.peer = PeerProgress::Initial;
            self.local_ready = false;
        }
        self.expected = match auth.algorithm {
            Algorithm::SAE => Some(auth.transaction),
            Algorithm::EPPKE if auth.transaction == 3 => None,
            Algorithm::IEEE8021X => auth.transaction.checked_add(1),
            _ => Some(2),
        };
        self.last = Some(Transmission {
            ticket,
            transaction: auth.transaction,
            status: auth.status,
            tries: 1,
            pending: true,
        });
        self.waiting = false;
        self.deadline = now.wrapping_add(
            Exchange::Authentication(auth.algorithm).initial_timeout(timing.reports_ack),
        );
    }

    pub(super) fn receive(
        &mut self,
        algorithm: Algorithm,
        auth: Auth<'_>,
        now: u64,
    ) -> Result<bool, Error> {
        if self.rejected.is_some() {
            return Ok(false);
        }
        let Some(expected) = self.expected else {
            return Ok(false);
        };
        let disposition = policy::authentication(
            algorithm,
            expected,
            auth.algorithm,
            auth.transaction,
            auth.status,
            auth.encapsulated()?,
        );
        if disposition == Authentication::Ignore {
            return Ok(false);
        }
        if let Authentication::Rejected(status) = disposition {
            // Deliver the original denial before the timer retires owners.
            self.rejected = Some(status);
            self.deadline = now;
            self.waiting = true;
            if let Some(last) = self.last.as_mut() {
                last.pending = false;
            }
            return Ok(true);
        }
        if let Some(last) = self.last.as_mut() {
            // A peer may send SAE Confirm before receiving ours. Only
            // actual local terminal TX evidence can finish our confirm.
            if algorithm != Algorithm::SAE || last.transaction != 2 || auth.status == 76 {
                last.pending = false;
            }
            match algorithm {
                Algorithm::SAE if auth.status == 76 => {
                    self.peer = PeerProgress::Initial;
                    self.local_ready = false;
                }
                Algorithm::SAE if auth.transaction == 1 => {
                    if self.peer != PeerProgress::Confirmed {
                        self.peer = PeerProgress::Commit;
                    }
                }
                Algorithm::SAE if auth.transaction == 2 && auth.status == 0 => {
                    self.peer = PeerProgress::Confirmed;
                }
                Algorithm::EPPKE if disposition == Authentication::Accepted => {
                    self.peer = PeerProgress::Confirmed;
                }
                _ if disposition == Authentication::Accepted => {
                    self.peer = PeerProgress::Confirmed;
                    self.local_ready = true;
                }
                _ => {}
            }
        }
        // Do not replace the exact local-confirm TX timer while waiting
        // for its terminal evidence. A failed ACK must still retry.
        if algorithm == Algorithm::SAE
            && self
                .last
                .is_some_and(|last| last.transaction == 2 && last.pending)
        {
            return Ok(true);
        }
        self.waiting = true;
        self.deadline = now.wrapping_add(if self.ready() {
            policy::AUTH_WAIT_ASSOC_MS
        } else {
            policy::AUTH_WAIT_SAE_MS
        });
        Ok(true)
    }

    pub(super) fn transmitted(
        &mut self,
        ticket: Ticket,
        algorithm: Algorithm,
        success: bool,
        now: u64,
    ) -> Result<(), Error> {
        let last = self.last.as_mut().ok_or(Error::Stale)?;
        if last.ticket != ticket {
            return Err(Error::Stale);
        }
        if !last.pending {
            return Err(Error::Phase);
        }
        last.pending = false;
        if !success {
            self.deadline = now;
            return Ok(());
        }
        if last.status == 0 {
            self.local_ready |= (algorithm == Algorithm::SAE && last.transaction == 2)
                || (algorithm == Algorithm::EPPKE && last.transaction == 3);
        }
        if self.ready() {
            self.waiting = true;
            self.deadline = now.wrapping_add(policy::AUTH_WAIT_ASSOC_MS);
        } else {
            self.deadline =
                now.wrapping_add(Exchange::Authentication(algorithm).acknowledged_timeout());
        }
        Ok(())
    }

    pub(super) const fn retry(
        &mut self,
        ticket: Ticket,
        algorithm: Algorithm,
        timing: Timing,
        now: u64,
    ) -> bool {
        let Some(last) = self.last.as_mut() else {
            return false;
        };
        if self.waiting || last.tries >= policy::MAX_TRIES || self.rejected.is_some() {
            return false;
        }
        last.ticket = ticket;
        last.tries += 1;
        last.pending = true;
        self.deadline = now
            .wrapping_add(Exchange::Authentication(algorithm).initial_timeout(timing.reports_ack));
        true
    }
}
