// SPDX-License-Identifier: GPL-2.0-only
//! Bounded station dequeue driven by the original radio scheduler.
//!
//! The physical producer selects a ring only after shared queue selection.
//! No second station FIFO, deficit, airtime credit or packet owner exists.

use super::super::{
    genl, host_skb::HostSkb, htc, native_station_tx, netdev, tx_skb, wireless_core,
};
use super::{Authorities, Failure, Pending, Staged, StationLink, mac, status};
use core::{num::NonZeroU64, ops::DerefMut};
use kernel::prelude::*;
use wireless_ath12k::cookie_pool::Identity;
use wireless_cfg80211::{
    dispatch,
    endpoint::Activation,
    inventory::{self, ProfileSource},
    regulatory::PolicyProvider,
};
use wireless_mac80211::{
    runtime::tx::queues::LinkQueues,
    tx_scheduler::{Ac, Cancel, QosMap, QueueId, Selection, Wmm},
};

/// Called with the original control gate and exact endpoint activation.
/// Normalize the Linux skb before this call, outside the control lock.
/// Acceptance transfers ownership to the shared scheduler; a retry
/// leaves the original (never mapped/published) skb with the endpoint.
pub(crate) fn enqueue<
    I: ProfileSource,
    R: PolicyProvider,
    K,
    S: DerefMut<Target = [Option<mac::Route>]>,
>(
    authorities: &mut Authorities<'_, '_, '_, I, R>,
    link: &StationLink<'_, K>,
    activation: (
        Activation<inventory::Activation>,
        Activation<inventory::Activation>,
    ),
    queues: &LinkQueues<S>,
    wmm: Wmm,
    qos_map: Option<QosMap<'_>>,
    packet: HostSkb,
) -> netdev::Submission {
    let (observed, expected) = activation;
    if observed != expected
        || observed.endpoint() != link.vdev.activation().interface().wire()
        || observed.route() != link.vdev.activation()
        || observed.route() != link.shared.binding.activation()
    {
        return netdev::Submission::Dropped;
    }
    let Some(header) = packet.header() else {
        return netdev::Submission::Dropped;
    };
    let control = header.protocol == link.shared.peer.policy().ethertype;
    let route = match queues.select(control, packet.priority(), wmm, qos_map) {
        Ok(route) => route,
        Err(mac::Error::Admission) => return netdev::Submission::Retry(packet),
        Err(_) => return netdev::Submission::Dropped,
    };
    match link.identity(route) {
        Ok(_) => (),
        Err(Failure::Kernel(error)) if error == EBUSY => return netdev::Submission::Retry(packet),
        Err(_) => return netdev::Submission::Dropped,
    }
    match native_station_tx::enqueue(&mut authorities.gate(), &link.shared, route, packet) {
        Ok(()) => netdev::Submission::Accepted,
        Err(rejected)
            if matches!(
                rejected.reason,
                dispatch::Error::NO_SPACE | dispatch::Error::BUSY | dispatch::Error::NO_MEMORY
            ) =>
        {
            netdev::Submission::Retry(rejected.packet)
        }
        Err(_) => netdev::Submission::Dropped,
    }
}

/// Admit the original accepted netlink control-port request. Its cookie
/// is committed by the shared gate, never by the physical ring number.
pub(crate) fn enqueue_control<I: ProfileSource, R: PolicyProvider, K>(
    authorities: &mut Authorities<'_, '_, '_, I, R>,
    link: &StationLink<'_, K>,
    target: dispatch::Target,
    original: wireless_cfg80211::dispatch::operations::ControlFrame<'_>,
    request: &wireless_cfg80211::runtime::control_port::Transmit<'_>,
    packet: HostSkb,
    statuses: &mut status::Queue,
    binding: wireless_cfg80211::runtime::control_port::Binding,
    namespace: &genl::Net,
) -> core::result::Result<Option<NonZeroU64>, wireless_cfg80211::runtime::station::Rejected<HostSkb>>
{
    if let Err(failure) = link.identity(request.route()) {
        let reason = match failure {
            Failure::Kernel(error) => dispatch::Error::platform(error.to_errno()),
            Failure::Shared(error) => error,
            _ => dispatch::Error::STALE,
        };
        return Err(wireless_cfg80211::runtime::station::Rejected { reason, packet });
    }
    let native = wireless_cfg80211::runtime::control_port::Link {
        station: link.shared.station,
        peer: link.shared.peer,
        source: request.route().source(),
    };
    match binding.transmit(
        authorities.registry,
        &native,
        request.route(),
        target,
        original,
    ) {
        Ok(current) if current == *request => (),
        Ok(_) => {
            return Err(wireless_cfg80211::runtime::station::Rejected {
                reason: dispatch::Error::STALE,
                packet,
            });
        }
        Err(reason) => {
            return Err(wireless_cfg80211::runtime::station::Rejected { reason, packet });
        }
    }
    let bytes = match tx_skb::linear_bytes(&packet) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Err(wireless_cfg80211::runtime::station::Rejected {
                reason: dispatch::Error::platform(error.to_errno()),
                packet,
            });
        }
    };
    if bytes.get(..14) != Some(request.header().to_wire().as_slice())
        || bytes.get(14..) != Some(request.payload())
    {
        return Err(wireless_cfg80211::runtime::station::Rejected {
            reason: dispatch::Error::INVALID,
            packet,
        });
    }
    let credit = if request.status_requested() {
        if bytes.len() > usize::from(u16::MAX) - 4 {
            return Err(wireless_cfg80211::runtime::station::Rejected {
                reason: dispatch::Error::MESSAGE_SIZE,
                packet,
            });
        }
        match statuses.reserve(binding, request, namespace.id(), namespace.clone()) {
            Ok(credit) => Some(credit),
            Err(reason) => {
                return Err(wireless_cfg80211::runtime::station::Rejected { reason, packet });
            }
        }
    } else {
        None
    };
    let cookie = credit.as_ref().map(|credit| credit.cookie());
    native_station_tx::enqueue_control(
        &mut authorities.gate(),
        &link.shared,
        request,
        packet,
        cookie,
    )?;
    if let Some(credit) = credit {
        credit.commit();
    }
    Ok(cookie)
}

#[derive(Debug)]
pub(crate) enum Step {
    Published(Identity),
    /// No eligible queue at present. Wait for producer/completion wakeup.
    Idle,
    /// Bounded deficit advance. Continue the same round in another pass.
    Retry,
    /// Wait for ring, control or resource progress rather than spin.
    Backpressure(Failure),
    /// Route/control admission changed; synchronize actual owner before retry.
    Deferred(Failure),
    /// A returned packet/status owner awaits processing outside the lock.
    Retired(Failure),
}

/// Persistent cursor per shared radio, not per physical link or TID.
/// All fields are bounded; allocate once alongside the radio owner.
/// The selected queue and any private skb remain here on invariant errors.
pub(crate) struct Cursor {
    rounds: [bool; 4],
    progressed: [bool; 4],
    selected: Option<QueueId>,
    pending: Option<Pending>,
    retired: Option<mac::Packet<HostSkb>>,
}

impl Cursor {
    pub(crate) const fn new() -> Self {
        Self {
            rounds: [false; 4],
            progressed: [false; 4],
            selected: None,
            pending: None,
            retired: None,
        }
    }

    pub(crate) fn take_retired(
        &mut self,
        statuses: &status::Queue,
    ) -> core::result::Result<Option<mac::Packet<HostSkb>>, Failure> {
        if let Some(packet) = self.retired.as_ref() {
            statuses.awaiting(packet.route(), packet.status_cookie())?;
        }
        Ok(self.retired.take())
    }

    fn release(
        &mut self,
        radio: &mut wireless_core::Radio<HostSkb>,
        now: u64,
    ) -> core::result::Result<(), Failure> {
        if let Some(queue) = self.selected {
            radio.return_queue(queue, now)?;
            self.selected = None;
        }
        Ok(())
    }

    fn cancel(
        &mut self,
        radio: &mut wireless_core::Radio<HostSkb>,
        how: Cancel,
        now: u64,
    ) -> core::result::Result<(), Failure> {
        if self.retired.is_some() {
            return Err(Failure::Ownership);
        }
        let pending = self.pending.as_mut().ok_or(Failure::Ownership)?;
        self.retired = pending.cancel(radio, how, now)?;
        self.pending = None;
        self.release(radio, now)
    }

    /// Retire the private selected owner during close or recovery. A
    /// successfully published owner remains exclusively with the cookie
    /// pool and is retired by WBM or fenced drain.
    pub(crate) fn close<P: htc::Protocol>(
        &mut self,
        staged: &mut Staged<'_, P>,
        radio: &mut wireless_core::Radio<HostSkb>,
        now: u64,
    ) -> core::result::Result<(), Failure>
    where
        P::Metadata: From<super::StationCharge>,
    {
        self.rounds.fill(false);
        self.progressed.fill(false);
        if !staged.idle() {
            staged.return_unpublished(radio, &mut self.pending)?;
        }
        if self.pending.is_some() {
            self.cancel(radio, Cancel::Return, now)?;
        }
        self.release(radio, now)
    }

    /// One bounded scheduling step under the original MAC/RF/control gate.
    /// Caller chooses the AC and real available TCL rings, and supplies
    /// the actual live link for the selected immutable route. On an
    /// invariant failure retain the cursor and staging allocation and
    /// initiate group recovery; do not silently drop either owner.
    #[inline(never)]
    pub(crate) fn step<'a, P, I, R, K: 'a>(
        &mut self,
        staged: &mut Staged<'_, P>,
        controller: &htc::Controller<P>,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        ac: Ac,
        rings: &[u8],
        estimate: fn(&HostSkb) -> u32,
        resolve: impl FnOnce(mac::Route) -> core::result::Result<StationLink<'a, K>, Failure>,
    ) -> core::result::Result<Step, Failure>
    where
        P: htc::Protocol,
        P::Metadata: From<super::StationCharge>,
        I: ProfileSource,
        R: PolicyProvider,
    {
        if self.selected.is_some()
            || self.pending.is_some()
            || self.retired.is_some()
            || !staged.idle()
        {
            return Err(Failure::Ownership);
        }
        let now = authorities.clock.1;
        if !self.rounds[ac.index()] {
            self.progressed[ac.index()] = false;
            self.rounds[ac.index()] = authorities.radio.start_round(ac);
            if !self.rounds[ac.index()] {
                return Ok(Step::Idle);
            }
        }
        let queue = match authorities.radio.next_queue(ac)? {
            Selection::Ready(queue) => queue,
            Selection::Blocked => {
                self.rounds[ac.index()] = false;
                // A round with progress can have more work even without a
                // physical completion (e.g. canceled stale packets). Give
                // it another bounded pass, but don't spin on a blocked AC.
                return Ok(if core::mem::take(&mut self.progressed[ac.index()]) {
                    Step::Retry
                } else {
                    Step::Idle
                });
            }
            Selection::Retry => return Ok(Step::Retry),
        };
        self.selected = Some(queue);
        let route = authorities.radio.route(queue)?;
        let link = match resolve(route) {
            Ok(link) => link,
            Err(error) => {
                self.release(authorities.radio, now)?;
                return Ok(Step::Deferred(error));
            }
        };
        if let Err(error) = self.reserve(authorities, &link, queue, estimate) {
            self.release(authorities.radio, now)?;
            return Ok(Step::Deferred(error));
        }
        let result = staged
            .prepare(controller, authorities, &link, &mut self.pending)
            .and_then(|()| staged.publish(controller, authorities, &link, rings));
        match result {
            Ok(identity) => {
                self.release(authorities.radio, now)?;
                self.progressed[ac.index()] = true;
                Ok(Step::Published(identity))
            }
            Err(Failure::RecoveryRequired) => {
                self.release(authorities.radio, now)?;
                Err(Failure::RecoveryRequired)
            }
            Err(error) => {
                // A failed prepare leaves pending intact. A failed
                // publication must first return its private mapped owner.
                if self.pending.is_none() {
                    staged.return_unpublished(authorities.radio, &mut self.pending)?;
                } else if !staged.idle() {
                    return Err(Failure::RecoveryRequired);
                }
                let retry = matches!(&error, Failure::Kernel(e) if *e == EBUSY || *e == ENOMEM)
                    || matches!(
                        &error,
                        Failure::Shared(
                            dispatch::Error::BUSY
                                | dispatch::Error::NO_MEMORY
                                | dispatch::Error::NO_SPACE
                        )
                    );
                self.cancel(
                    authorities.radio,
                    if retry {
                        Cancel::Requeue
                    } else {
                        Cancel::Return
                    },
                    now,
                )?;
                if matches!(&error, Failure::Kernel(e) if *e == EIO)
                    || matches!(&error, Failure::Ownership)
                {
                    return Err(Failure::RecoveryRequired);
                }
                if self.retired.is_some() {
                    self.progressed[ac.index()] = true;
                    Ok(Step::Retired(error))
                } else {
                    Ok(Step::Backpressure(error))
                }
            }
        }
    }

    #[inline(never)]
    fn reserve<I: ProfileSource, R: PolicyProvider, K>(
        &mut self,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        link: &StationLink<'_, K>,
        queue: QueueId,
        estimate: fn(&HostSkb) -> u32,
    ) -> core::result::Result<(), Failure> {
        let mut reserved = None;
        let _reservation =
            authorities
                .gate()
                .reserve(&link.shared, queue, estimate, &mut reserved)?;
        self.pending = Some(Pending::new(reserved.ok_or(Failure::Ownership)?));
        Ok(())
    }
}
