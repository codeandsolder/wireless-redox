// SPDX-License-Identifier: GPL-2.0-only
//! AP-local removal ownership. A firmware VDEV announces on behalf of the
//! entire local AP link, independently of associated client stations.

use super::{Countdown, Error, MgmtCountdowns, RemovalTarget, encode_removal};
use crate::{
    transport::{Radio, VifTarget},
    vdev::{self, Snapshot},
    wmi_vdev,
};
use core::{marker::PhantomData, num::NonZeroU64};
use wireless_cfg80211::inventory::{
    Activation, LinkId, LinkNumber, Namespace, ProfileSource, Registry, Selector, capability,
};
use wireless_mac80211::{
    ap::{
        BeaconIdentity, BeaconOwner,
        lifecycle::{ApLink, Phase, Role},
    },
    mlme::topology::Address,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity {
    activation: Activation,
    link: LinkId,
    beacon: BeaconIdentity,
    target: VifTarget,
    wire: RemovalTarget,
}

/// Checked original local AP inventory and active beacon producer.
///
/// The frontend retains its physical-radio-to-VDEV binding and serializes
/// this inventory, the AP owner, and its qualified feature/RF grant through
/// submission. No individual station or client association is required.
#[derive(Clone, Copy, Debug)]
pub struct ApRemovalRoute<'a> {
    identity: Identity,
    snapshot: &'a Snapshot,
    _owners: PhantomData<&'a ()>,
}

impl<'a> ApRemovalRoute<'a> {
    /// Join the original running MLD AP link and committed firmware VDEV.
    ///
    /// # Errors
    /// Foreign or closed inventory, legacy/non-AP link, uncommitted VDEV,
    /// wrong local addresses or a host-owned beacon producer.
    pub fn resolve<P: ProfileSource, C, T>(
        registry: &'a Registry<'_, P>,
        namespace: Namespace,
        link: LinkId,
        ap: &'a ApLink<C, T>,
        snapshot: &'a Snapshot,
    ) -> Result<Self, Error> {
        let interface = link.interface();
        let view = registry
            .resolve(
                namespace,
                Selector {
                    wdev: Some(interface.wire().get()),
                    ..Selector::default()
                },
            )
            .map_err(|_| Error::Identity)?;
        let activation = registry.running(interface).map_err(|_| Error::Identity)?;
        let spec = registry.live_link(link).map_err(|_| Error::Identity)?;
        let LinkNumber::Mld(number) = link.number() else {
            return Err(Error::Identity);
        };
        let beacon = ap.beacon_identity().ok_or(Error::State)?;
        if view.id != interface
            || view.spec.role != capability::Role::Ap
            || view.valid_links & (1 << number) == 0
            || ap.identity().interface() != interface.wire()
            || ap.identity().link().get() != Some(number)
            || ap.role() != Role::Ap
            || snapshot.kind != Some(wmi_vdev::Kind::Ap)
            || snapshot.address != spec.address
            || snapshot.mld != Some(view.spec.address)
            || snapshot.bssid != Some(spec.address)
        {
            return Err(Error::Identity);
        }
        if ap.phase() != Phase::Running
            || ap
                .active()
                .is_none_or(|active| active.beacon_owner != BeaconOwner::Firmware)
            || snapshot.state.phase != vdev::Phase::Up
            || snapshot.state.busy
        {
            return Err(Error::State);
        }
        Ok(Self {
            identity: Identity {
                activation,
                link,
                beacon,
                target: snapshot.target,
                wire: RemovalTarget {
                    vdev: snapshot.target.vdev,
                    number,
                    local: Address::new(spec.address).ok_or(Error::Identity)?,
                    mld: Address::new(view.spec.address).ok_or(Error::Identity)?,
                },
            },
            snapshot,
            _owners: PhantomData,
        })
    }

    /// Exact firmware VDEV incarnation, not a station or a bare wire ID.
    #[must_use]
    pub const fn target(self) -> VifTarget {
        self.identity.target
    }

    pub(crate) const fn snapshot(self) -> &'a Snapshot {
        self.snapshot
    }

    pub(crate) fn encode(self, ie: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        encode_removal(self.identity.wire, ie, out)
    }
}

/// Original AP-wide command reservation for one physical VDEV incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApRemovalTicket {
    target: VifTarget,
    serial: NonZeroU64,
}

impl ApRemovalTicket {
    /// Original physical VDEV; the host serial is not echoed by firmware.
    #[must_use]
    pub const fn target(self) -> VifTarget {
        self.target
    }
}

/// Countdown stamped by the original serialized WMI ingress owner.
/// It is not a command acknowledgement, clock calibration or producer fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApRemovalStamp {
    ticket: ApRemovalTicket,
    countdown: Countdown,
}

impl ApRemovalStamp {
    /// Exact AP command whose original VDEV owns this observation.
    #[must_use]
    pub const fn ticket(self) -> ApRemovalTicket {
        self.ticket
    }

    /// Raw count and timestamp samples, without inferred clock semantics.
    #[must_use]
    pub const fn countdown(self) -> Countdown {
        self.countdown
    }
}

/// AP-local probe-response countdowns captured at original WMI ingress.
///
/// The publication epoch distinguishes commands published after ingress,
/// including previously reserved commands and replacement VDEVs. The
/// retained transport resolves the original ticket before consumption.
/// Unqualified partner-radio entries remain in the original WMI payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApProbeCountdowns {
    source: Radio,
    epoch: u64,
    mask: u32,
    counts: [u16; vdev::CAPACITY],
}

#[derive(Clone, Copy, Debug)]
struct Record {
    ticket: ApRemovalTicket,
    identity: Identity,
    published: u64,
    fenced: bool,
}

/// One original operation per boot-local VDEV, retained until its countdown
/// producer is physically fenced and the VDEV is retired.
#[derive(Debug)]
pub(crate) struct ApRemovals {
    slots: [Option<Record>; vdev::CAPACITY],
    serial: u64,
}

impl ApRemovals {
    pub(crate) const EMPTY: Self = Self {
        slots: [None; vdev::CAPACITY],
        serial: 0,
    };

    fn index(vdev: u32) -> Result<usize, Error> {
        let index = usize::try_from(vdev).map_err(|_| Error::Identity)?;
        if index >= vdev::CAPACITY {
            return Err(Error::Identity);
        }
        Ok(index)
    }

    fn record(&self, ticket: ApRemovalTicket) -> Result<&Record, Error> {
        self.slots[Self::index(ticket.target.vdev)?]
            .as_ref()
            .filter(|record| record.ticket == ticket)
            .ok_or(Error::Identity)
    }

    pub(crate) fn reserve(&mut self, route: ApRemovalRoute<'_>) -> Result<ApRemovalTicket, Error> {
        let target = route.target();
        let index = Self::index(target.vdev)?;
        if self.slots[index].is_some() {
            return Err(Error::Busy);
        }
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let ticket = ApRemovalTicket { target, serial };
        self.slots[index] = Some(Record {
            ticket,
            identity: route.identity,
            published: 0,
            fenced: false,
        });
        self.serial = serial.get();
        Ok(ticket)
    }

    pub(crate) fn reserved(&self, ticket: ApRemovalTicket) -> Result<(), Error> {
        if self.record(ticket)?.published != 0 {
            return Err(Error::State);
        }
        Ok(())
    }

    pub(crate) fn check_publication(
        &self,
        ticket: ApRemovalTicket,
        route: ApRemovalRoute<'_>,
    ) -> Result<(), Error> {
        self.reserved(ticket)?;
        if self.record(ticket)?.identity != route.identity {
            return Err(Error::Identity);
        }
        Ok(())
    }

    pub(crate) fn validate_publish(&self, ticket: ApRemovalTicket) -> Result<(), Error> {
        self.reserved(ticket)?;
        self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(())
    }

    // Only the prevalidated CE transaction invokes this. The same lock
    // excludes further reservations and publication until commitment.
    pub(crate) const fn commit_prevalidated(&mut self, ticket: ApRemovalTicket) {
        if let Some(record) = &mut self.slots[ticket.target.vdev as usize] {
            self.serial += 1;
            record.published = self.serial;
        }
    }

    pub(crate) const fn cancel_prevalidated(&mut self, ticket: ApRemovalTicket) {
        self.slots[ticket.target.vdev as usize] = None;
    }

    pub(crate) fn observe(&self, source: Radio, count: Countdown) -> Result<ApRemovalStamp, Error> {
        let record = self.slots[Self::index(count.vdev)?]
            .as_ref()
            .ok_or(Error::State)?;
        if source != record.ticket.target.radio {
            return Err(Error::Identity);
        }
        if record.published == 0 || record.fenced {
            return Err(Error::State);
        }
        Ok(ApRemovalStamp {
            ticket: record.ticket,
            countdown: count,
        })
    }

    // Bind only records in this exact firmware's acknowledged hardware-link
    // namespace. Partner entries must not alias a local same-numbered VDEV.
    pub(crate) fn capture_probe(
        &self,
        source: Radio,
        hardware_link: u16,
        records: MgmtCountdowns<'_>,
    ) -> Result<Option<ApProbeCountdowns>, Error> {
        let mut captured = ApProbeCountdowns {
            source,
            epoch: self.serial,
            mask: 0,
            counts: [0; vdev::CAPACITY],
        };
        for entry in records.entries() {
            if u16::from(entry.hardware_link) != hardware_link {
                continue;
            }
            let Ok(index) = Self::index(u32::from(entry.vdev)) else {
                continue;
            };
            if !self.slots[index].is_some_and(|record| {
                record.published != 0 && !record.fenced && record.ticket.target.radio == source
            }) {
                continue;
            }
            let bit = 1u32 << index;
            if captured.mask & bit != 0 {
                return Err(Error::Wire);
            }
            captured.mask |= bit;
            captured.counts[index] = entry.count;
        }
        Ok((captured.mask != 0).then_some(captured))
    }

    pub(crate) fn probe_count(
        &self,
        captured: &ApProbeCountdowns,
        ticket: ApRemovalTicket,
    ) -> Option<u16> {
        let record = self.record(ticket).ok()?;
        let index = Self::index(ticket.target.vdev).ok()?;
        (captured.source == ticket.target.radio
            && record.published != 0
            && !record.fenced
            && record.published <= captured.epoch
            && captured.mask & (1u32 << index) != 0)
            .then_some(captured.counts[index])
    }

    pub(crate) fn published(&self, target: VifTarget) -> bool {
        Self::index(target.vdev)
            .ok()
            .and_then(|index| self.slots[index])
            .is_some_and(|record| record.ticket.target == target && record.published != 0)
    }

    pub(crate) fn ingress_fenced(&mut self, ticket: ApRemovalTicket) -> Result<(), Error> {
        let index = Self::index(ticket.target.vdev)?;
        let record = self.slots[index].as_mut().ok_or(Error::Identity)?;
        if record.ticket != ticket {
            return Err(Error::Identity);
        }
        if record.published == 0 || record.fenced {
            return Err(Error::State);
        }
        record.fenced = true;
        Ok(())
    }

    pub(crate) fn check_release(&self, target: VifTarget) -> Result<(), Error> {
        if self.slots[Self::index(target.vdev)?]
            .is_some_and(|record| record.ticket.target != target || !record.fenced)
        {
            return Err(Error::Busy);
        }
        Ok(())
    }

    // Called after the original VDEV and its countdown producer have been
    // independently fenced and its registry release has succeeded.
    pub(crate) const fn release_drained(&mut self, target: VifTarget) {
        self.slots[target.vdev as usize] = None;
    }
}
