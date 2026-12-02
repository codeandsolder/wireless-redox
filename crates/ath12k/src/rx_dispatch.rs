// SPDX-License-Identifier: GPL-2.0-only
//! Ownership of complete native receive MPDUs in a negotiated software
//! Block Ack lane.
//!
//! The original captured identity survives reorder and is checked before
//! modifying the window and again at final admission.
//! Hardware-offloaded agreements do not instantiate this owner.

use core::{num::NonZeroU32, ops::DerefMut};
use wireless_ieee80211::{block_ack::TidRequest, sequence::Sequence};
use wireless_mac80211::{
    reorder::{Event, Slot},
    rx_ba::{Agreement, SessionError, SoftwareSession},
};

use crate::{
    peer::{Registry, Resolved, StationId},
    rx_admission::{self, Binding, BlockAckDomain, KeyTables},
};

/// A complete MPDU with its original arrival-time admission identity.
///
/// The adapter must assemble hardware-split parts before implementing this
/// interface; individual MSDUs must never mutate a BA window.
pub trait Mpdu {
    /// Borrow the original arrival-time binding of the complete MPDU.
    fn binding(&self) -> &Binding;
}

/// Rejection before modifying a software Block Ack lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Packet or indication belongs to another station or TID domain.
    WrongDomain,
    /// Received aggregate is not allowed by the negotiated agreement.
    Aggregation,
    /// Captured peer or key admission identity is stale.
    Admission(rx_admission::Error),
    /// Live peer registry validation failed.
    Peer(crate::peer::Error),
}

/// Rejected complete MPDU retaining the original packet owner.
#[derive(Debug)]
pub struct Rejected<P> {
    /// Unconsumed complete MPDU for retirement.
    pub owner: P,
    /// Reason the packet was rejected before reorder mutation.
    pub reason: Error,
}

/// One negotiated station/TID lane.
///
/// The outer station owner serializes receive, BAR, filtered indications,
/// timers and teardown. Callbacks transfer owners to a delivery queue,
/// not the network stack under lock.
#[derive(Debug)]
pub struct Software<P, S> {
    domain: BlockAckDomain,
    session: SoftwareSession<P, S>,
}

impl<P: Mpdu, S: DerefMut<Target = [Slot<P>]>> Software<P, S> {
    /// Prepare a session for this station incarnation, never a firmware ID.
    ///
    /// # Errors
    /// Rejects mismatched/occupied storage and invalid clock configuration.
    pub fn new(
        station: StationId,
        agreement: Agreement,
        storage: S,
        ticks_per_second: NonZeroU32,
        now: u64,
    ) -> Result<Self, SessionError> {
        Ok(Self {
            domain: BlockAckDomain {
                station,
                tid: agreement.tid(),
            },
            session: SoftwareSession::new(agreement, storage, ticks_per_second, now)?,
        })
    }

    /// Exact station-incarnation and TID domain of this lane.
    #[must_use = "retain the station and TID incarnation with timer work"]
    pub const fn domain(&self) -> BlockAckDomain {
        self.domain
    }

    /// Deadline for releasing a gap in the receive sequence window.
    #[must_use = "schedule the gap timer independently of inactivity"]
    pub fn reorder_deadline(&self) -> Option<u64> {
        self.session.reorder_deadline()
    }

    /// Deadline for inactivity of the negotiated agreement.
    #[must_use = "schedule the inactivity timeout for the negotiated agreement"]
    pub fn inactivity_deadline(&self) -> Option<u64> {
        self.session.inactivity_deadline()
    }

    /// Whether the inactivity deadline has expired at this time.
    #[must_use = "remove an expired agreement through its station owner"]
    pub fn inactivity_expired(&self, now: u64) -> bool {
        self.session.inactivity_expired(now)
    }

    fn validate<K>(
        &self,
        binding: &Binding,
        registry: &Registry<'_>,
        tables: &KeyTables<'_, K>,
    ) -> Result<(), Error> {
        if binding.block_ack_domain() != Some(self.domain) {
            return Err(Error::WrongDomain);
        }
        if binding.aggregate() && !self.session.agreement().amsdu() {
            return Err(Error::Aggregation);
        }
        binding
            .check_current(registry, tables)
            .map_err(Error::Admission)
    }

    /// Accept a complete MPDU from any live link of this station.
    ///
    /// Reject stale or wrong-domain owners without advancing the window,
    /// extending its timers or touching the replay floor.
    ///
    /// # Errors
    /// Returns the original owner when its peer, key or domain is stale.
    pub fn receive<K>(
        &mut self,
        owner: P,
        registry: &Registry<'_>,
        tables: &KeyTables<'_, K>,
        now: u64,
        emit: impl FnMut(Event<P>),
    ) -> Result<(), Rejected<P>> {
        let binding = owner.binding();
        if let Err(reason) = self.validate(binding, registry, tables) {
            return Err(Rejected { owner, reason });
        }
        let sequence = binding.sequence();
        self.session.receive_complete(sequence, owner, now, emit);
        Ok(())
    }

    fn check_peer(&self, registry: &Registry<'_>, peer: Resolved) -> Result<(), Error> {
        if peer.station != self.domain.station {
            return Err(Error::WrongDomain);
        }
        if registry.live_link(peer.link).map_err(Error::Peer)? != peer {
            return Err(Error::WrongDomain);
        }
        Ok(())
    }

    /// Process a BAR from the exact live transmitting station/link.
    ///
    /// # Errors
    /// Rejects other stations, stale links and different TIDs.
    pub fn bar(
        &mut self,
        registry: &Registry<'_>,
        peer: Resolved,
        request: TidRequest,
        now: u64,
        emit: impl FnMut(Event<P>),
    ) -> Result<(), Error> {
        self.check_peer(registry, peer)?;
        if self.session.bar(request, now, emit) {
            Ok(())
        } else {
            Err(Error::WrongDomain)
        }
    }

    /// Process a filtered-sequence report resolved to the original live
    /// station/TID by the firmware event dispatcher.
    ///
    /// # Errors
    /// Rejects wrong/stale stations and TIDs before changing the window.
    pub fn mark_filtered(
        &mut self,
        registry: &Registry<'_>,
        peer: Resolved,
        domain: BlockAckDomain,
        report: Filtered<'_>,
        now: u64,
        emit: impl FnMut(Event<P>),
    ) -> Result<(), Error> {
        self.check_peer(registry, peer)?;
        if domain != self.domain {
            return Err(Error::WrongDomain);
        }
        self.session.mark_filtered(
            report.start,
            report.received_mpdus,
            report.bitmap,
            now,
            emit,
        );
        Ok(())
    }

    /// Release expired reorder entries through the supplied owner-transfer callback.
    pub fn release(&mut self, now: u64, emit: impl FnMut(Event<P>)) {
        self.session.release(now, emit);
    }

    /// The caller must stop admission and join both timer callbacks first.
    #[must_use = "recover the cleared reorder storage after teardown"]
    pub fn teardown(self, emit: impl FnMut(Event<P>)) -> S {
        self.session.teardown(emit)
    }
}

/// Filtered sequence report resolved by the firmware event dispatcher.
#[derive(Clone, Copy, Debug)]
pub struct Filtered<'a> {
    /// Starting wireless sequence number of the report.
    pub start: Sequence,
    /// Number of received MPDUs reported by firmware.
    pub received_mpdus: u32,
    /// Borrowed bitmap of filtered sequence positions.
    pub bitmap: &'a [u64],
}
