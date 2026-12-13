// SPDX-License-Identifier: GPL-2.0-only
//! Station-wide Block Ack and complete MPDU ownership for MT7925 RX.
//!
//! The firmware WCID is link-specific. The software sequence window belongs
//! to the station incarnation/TID and never accepts stale key/link evidence.

use crate::rx_admission::{Binding, DataPolicy, Domain, Error as AdmissionError, Link};
use core::{
    num::{NonZeroU32, NonZeroU64},
    ops::DerefMut,
};
use wireless_ieee80211::{block_ack::TidRequest, sequence::Sequence};
use wireless_mac80211::{
    reorder::{Event, Slot},
    rx_ba::{Agreement, SessionError, SoftwareSession},
    rx_security::KeyTables,
};

pub mod peer;

/// Complete, already assembled original MPDU owner.
pub trait Mpdu {
    /// Capture made before assembly and deferral.
    fn binding(&self) -> Binding;
}

/// Failure before a receive owner can modify a reorder window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Packet or BAR belongs to another station/TID.
    Domain,
    /// Association or BA admission is closed.
    Closed,
    /// Negotiated agreement does not permit A-MSDUs.
    Aggregate,
    /// Current link/key incarnation disagrees with the captured packet.
    Admission(AdmissionError),
}

/// Rejected receive owner; no sequence or timer state changed.
#[derive(Debug)]
pub struct Rejected<P> {
    /// Original packet for explicit reclamation.
    pub owner: P,
    /// Exact rejection reason.
    pub reason: Error,
}

/// One negotiated station/TID lane using the shared MAC reorder engine.
#[derive(Debug)]
pub struct Software<P, S> {
    domain: Domain,
    session: SoftwareSession<P, S>,
}

impl<P: Mpdu, S: DerefMut<Target = [Slot<P>]>> Software<P, S> {
    /// Create a station-wide receive window after firmware BA setup.
    ///
    /// # Errors
    /// Invalid negotiated storage or monotonic clock geometry.
    pub fn new(
        peer: NonZeroU64,
        agreement: Agreement,
        storage: S,
        ticks_per_second: NonZeroU32,
        now: u64,
    ) -> Result<Self, SessionError> {
        Ok(Self {
            domain: Domain {
                peer,
                tid: agreement.tid(),
            },
            session: SoftwareSession::new(agreement, storage, ticks_per_second, now)?,
        })
    }

    /// Exact station/TID domain owned by this session.
    #[must_use = "route callbacks to the original station incarnation"]
    pub const fn domain(&self) -> Domain {
        self.domain
    }

    /// Negotiated receive agreement.
    #[must_use = "use the installed agreement for repeated negotiations"]
    pub const fn agreement(&self) -> Agreement {
        self.session.agreement()
    }

    /// Next independent gap-release deadline.
    #[must_use = "schedule only a live buffered gap"]
    pub fn reorder_deadline(&self) -> Option<u64> {
        self.session.reorder_deadline()
    }

    /// Negotiated inactivity deadline, independent of buffered gaps.
    #[must_use = "schedule station agreement expiration separately"]
    pub fn inactivity_deadline(&self) -> Option<u64> {
        self.session.inactivity_deadline()
    }

    /// Check if inactivity actually expired under the station lock.
    #[must_use = "retire the agreement only after a current deadline check"]
    pub fn inactivity_expired(&self, now: u64) -> bool {
        self.session.inactivity_expired(now)
    }

    /// Transfer one complete MPDU into the negotiated station window.
    ///
    /// # Errors
    /// Wrong lane, disallowed aggregate or stale link/key; returns the
    /// original owner without mutating reorder or inactivity state.
    pub fn receive<K>(
        &mut self,
        owner: P,
        link: Link,
        policy: DataPolicy,
        tables: &KeyTables<'_, K>,
        now: u64,
        emit: impl FnMut(Event<P>),
    ) -> Result<(), Rejected<P>> {
        let binding = owner.binding();
        if let Err(reason) = self.check(binding, link, policy, tables) {
            return Err(Rejected { owner, reason });
        }
        self.session
            .receive_complete(binding.sequence(), owner, now, emit);
        Ok(())
    }

    fn check<K>(
        &self,
        binding: Binding,
        link: Link,
        policy: DataPolicy,
        tables: &KeyTables<'_, K>,
    ) -> Result<(), Error> {
        if binding.block_ack_domain() != Some(self.domain) {
            return Err(Error::Domain);
        }
        if binding.aggregate() && !self.session.agreement().amsdu() {
            return Err(Error::Aggregate);
        }
        binding
            .check_current(link, policy, tables)
            .map_err(Error::Admission)
    }

    /// Release a timed-out sequence gap through the shared engine.
    pub fn release(&mut self, now: u64, emit: impl FnMut(Event<P>)) {
        self.session.release(now, emit);
    }

    /// Process a BAR from a resolved current link of this station.
    ///
    /// # Errors
    /// Wrong station or TID. The platform resolves the live link and
    /// validates the BAR transmitter before invoking this operation.
    pub fn bar(
        &mut self,
        link: Link,
        request: TidRequest,
        now: u64,
        emit: impl FnMut(Event<P>),
    ) -> Result<(), Error> {
        if link.peer != self.domain.peer || !self.session.bar(request, now, emit) {
            return Err(Error::Domain);
        }
        Ok(())
    }

    /// Apply firmware filtering to the original station/TID lane.
    pub fn mark_filtered(
        &mut self,
        start: Sequence,
        received_mpdus: u32,
        bitmap: &[u64],
        now: u64,
        emit: impl FnMut(Event<P>),
    ) {
        self.session
            .mark_filtered(start, received_mpdus, bitmap, now, emit);
    }

    /// Close admission, synchronize callbacks, and reclaim every queued owner.
    #[must_use = "return the empty negotiated reorder storage"]
    pub fn teardown(self, emit: impl FnMut(Event<P>)) -> S {
        self.session.teardown(emit)
    }
}
