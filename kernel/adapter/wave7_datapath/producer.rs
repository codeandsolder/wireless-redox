// SPDX-License-Identifier: GPL-2.0-only
//! Bounded AP and station dequeue driven by the original radio scheduler.
//!
//! The physical producer selects a ring only after shared queue selection.
//! No second station FIFO, deficit, airtime credit or packet owner exists.

use super::super::{genl, host_skb::HostSkb, htc, native_station_tx, tx_skb, wireless_core};
use super::{Authorities, Failure, Link, Pending, Staged, mac, status};
use core::{borrow::Borrow, num::NonZeroU64};
use kernel::prelude::*;
use wireless_ath12k::cookie_pool::Identity;
use wireless_cfg80211::{
    dispatch,
    endpoint::Activation,
    inventory::{self, ProfileSource},
    regulatory::{Grant, PolicyProvider},
};
use wireless_mac80211::{
    runtime::tx::{key::KeyAuthority, queues::LinkQueues},
    tx_scheduler::{Ac, Cancel, QosMap, QueueId, Selection, Wmm},
};

/// The queue index belongs to the exact selected AP or station peer.
/// Both use the same common classification algorithm.
pub(crate) enum Queues<'a> {
    Station(&'a LinkQueues<wireless_core::Arena<Option<mac::Route>>>),
    Ap(&'a LinkQueues<wireless_core::Arena<Option<mac::Route<mac::ApSource>>>, mac::ApSource>),
    Group,
}

/// Admit the original normalized Ethernet skb into the common scheduler.
/// The frontend resolves the actual destination peer before calling this
/// function. Rejection retains the original CPU packet for endpoint retry.
pub(crate) fn enqueue<
    I: ProfileSource,
    R: PolicyProvider,
    S: KeyAuthority,
    A: KeyAuthority,
    C: Borrow<Grant>,
    T,
>(
    authorities: &mut Authorities<'_, '_, '_, I, R>,
    link: &Link<'_, S, A, C, T>,
    activation: (
        Activation<inventory::Activation>,
        Activation<inventory::Activation>,
    ),
    queues: Queues<'_>,
    wmm: Wmm,
    qos_map: Option<QosMap<'_>>,
    packet: HostSkb,
) -> core::result::Result<(), wireless_cfg80211::runtime::station::Rejected<HostSkb>> {
    use wireless_cfg80211::runtime::station::{Rejected, mac_error};
    let (observed, expected) = activation;
    let vdev = link.vdev();
    let qualify = (|| {
        if observed != expected
            || observed.endpoint() != vdev.activation().interface().wire()
            || observed.route() != vdev.activation()
        {
            return Err(dispatch::Error::STALE);
        }
        let header = packet.header().ok_or(dispatch::Error::PROTOCOL)?;
        let route = match (link, &queues) {
            (Link::Station(link), Queues::Station(queues)) => {
                if observed.route() != link.shared.binding.activation() {
                    return Err(dispatch::Error::STALE);
                }
                queues
                    .select(
                        header.protocol == link.shared.peer.policy().ethertype,
                        packet.priority(),
                        wmm,
                        qos_map,
                    )
                    .map_err(mac_error)?
                    .erase()
            }
            (Link::Ap(link), Queues::Ap(queues)) => queues
                .select(
                    header.protocol == link.shared.peer.policy().ethertype,
                    packet.priority(),
                    wmm,
                    qos_map,
                )
                .map_err(mac_error)?
                .erase(),
            (Link::Group(link), Queues::Group) => link
                .shared
                .group
                .route()
                .ok_or(dispatch::Error::STALE)?
                .erase(),
            _ => return Err(dispatch::Error::STALE),
        };
        link.identity(route).map_err(Failure::dispatch)?;
        Ok(route)
    })();
    let route = match qualify {
        Ok(route) => route,
        Err(reason) => return Err(Rejected { reason, packet }),
    };
    match link {
        Link::Station(link) => {
            let route = match route.station() {
                Ok(route) => route,
                Err(error) => {
                    return Err(Rejected {
                        reason: mac_error(error),
                        packet,
                    });
                }
            };
            native_station_tx::enqueue(&mut authorities.gate(), &link.shared, route, packet)
        }
        Link::Ap(link) => {
            let route = match route.ap() {
                Ok(route) => route,
                Err(error) => {
                    return Err(Rejected {
                        reason: mac_error(error),
                        packet,
                    });
                }
            };
            if let Err(failure) = link.grant(authorities) {
                return Err(Rejected {
                    reason: failure.dispatch(),
                    packet,
                });
            }
            authorities
                .radio
                .enqueue_ap(
                    &link.shared,
                    route,
                    packet,
                    HostSkb::header,
                    authorities.clock.1,
                )
                .map_err(Into::into)
        }
        Link::Group(link) => {
            if let Err(failure) = link.grant(authorities) {
                return Err(Rejected {
                    reason: failure.dispatch(),
                    packet,
                });
            }
            authorities
                .radio
                .enqueue_group(&link.shared, packet, HostSkb::header, authorities.clock.1)
                .map_err(Into::into)
        }
    }
}

/// Retained original control-port transport for the actual association role.
#[derive(Clone, Copy)]
pub(crate) enum ControlBinding {
    Station(wireless_cfg80211::runtime::control_port::Binding),
    Ap(wireless_cfg80211::runtime::control_port::ap::Binding),
}

impl ControlBinding {
    fn status(self) -> wireless_cfg80211::runtime::control_port::StatusTarget {
        match self {
            Self::Station(binding) => binding.into(),
            Self::Ap(binding) => binding.into(),
        }
    }

    /// Qualify the exact accepted request using the resolved original peer.
    pub(crate) fn transmit<
        'a,
        I: ProfileSource,
        S: KeyAuthority,
        A: KeyAuthority,
        C: Borrow<Grant>,
        T,
    >(
        self,
        registry: &wireless_cfg80211::inventory::Registry<'_, I>,
        link: &Link<'_, S, A, C, T>,
        route: mac::Route<mac::Source>,
        target: dispatch::Target,
        original: wireless_cfg80211::dispatch::operations::ControlFrame<'a>,
    ) -> dispatch::Result<wireless_cfg80211::runtime::control_port::Transmit<'a, mac::Source>> {
        use wireless_cfg80211::runtime::{control_port, station::mac_error};
        match (self, link) {
            (Self::Station(binding), Link::Station(link)) => {
                let route = route.station().map_err(mac_error)?;
                let native = control_port::Link {
                    station: link.shared.station,
                    peer: link.shared.peer,
                    source: route.source(),
                };
                Ok(binding
                    .transmit(registry, &native, route, target, original)?
                    .erase())
            }
            (Self::Ap(binding), Link::Ap(link)) => {
                if binding.link() != link.binding {
                    return Err(dispatch::Error::STALE);
                }
                Ok(binding
                    .transmit(
                        registry,
                        &link.shared,
                        route.ap().map_err(mac_error)?,
                        target,
                        original,
                    )?
                    .erase())
            }
            _ => Err(dispatch::Error::STALE),
        }
    }
}

/// Admit the original accepted netlink control-port request. Its cookie
/// is committed by the shared gate, never by the physical ring number.
pub(crate) fn enqueue_control<
    I: ProfileSource,
    R: PolicyProvider,
    S: KeyAuthority,
    A: KeyAuthority,
    C: Borrow<Grant>,
    T,
>(
    authorities: &mut Authorities<'_, '_, '_, I, R>,
    link: &Link<'_, S, A, C, T>,
    target: dispatch::Target,
    original: wireless_cfg80211::dispatch::operations::ControlFrame<'_>,
    request: &wireless_cfg80211::runtime::control_port::Transmit<'_, mac::Source>,
    packet: HostSkb,
    statuses: &mut status::Queue,
    binding: ControlBinding,
    namespace: &genl::Net,
) -> core::result::Result<Option<NonZeroU64>, wireless_cfg80211::runtime::station::Rejected<HostSkb>>
{
    use wireless_cfg80211::runtime::station::Rejected;
    if let Err(failure) = link.identity(request.route()) {
        return Err(Rejected {
            reason: failure.dispatch(),
            packet,
        });
    }
    match binding.transmit(
        authorities.registry,
        link,
        request.route(),
        target,
        original,
    ) {
        Ok(current) if current == *request => (),
        Ok(_) => {
            return Err(Rejected {
                reason: dispatch::Error::STALE,
                packet,
            });
        }
        Err(reason) => return Err(Rejected { reason, packet }),
    }
    let bytes = match tx_skb::linear_bytes(&packet) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Err(Rejected {
                reason: dispatch::Error::platform(error.to_errno()),
                packet,
            });
        }
    };
    if bytes.get(..14) != Some(request.header().to_wire().as_slice())
        || bytes.get(14..) != Some(request.payload())
    {
        return Err(Rejected {
            reason: dispatch::Error::INVALID,
            packet,
        });
    }
    let credit = if request.status_requested() {
        if bytes.len() > usize::from(u16::MAX) - 4 {
            return Err(Rejected {
                reason: dispatch::Error::MESSAGE_SIZE,
                packet,
            });
        }
        match statuses.reserve(binding.status(), request, namespace.id(), namespace.clone()) {
            Ok(credit) => Some(credit),
            Err(reason) => return Err(Rejected { reason, packet }),
        }
    } else {
        None
    };
    let cookie = credit.as_ref().map(|credit| credit.cookie());
    match link {
        Link::Station(link) => {
            let request = match request.station() {
                Ok(request) => request,
                Err(reason) => return Err(Rejected { reason, packet }),
            };
            native_station_tx::enqueue_control(
                &mut authorities.gate(),
                &link.shared,
                &request,
                packet,
                cookie,
            )?;
        }
        Link::Ap(link) => {
            let request = match request.ap() {
                Ok(request) => request,
                Err(reason) => return Err(Rejected { reason, packet }),
            };
            if let Err(failure) = link.grant(authorities) {
                return Err(Rejected {
                    reason: failure.dispatch(),
                    packet,
                });
            }
            authorities
                .radio
                .enqueue_ap_control(
                    &link.shared,
                    request.route(),
                    packet,
                    |skb| skb.header().filter(|header| *header == request.header()),
                    mac::ControlOptions {
                        no_encrypt: request.no_encrypt(),
                        cookie,
                        now_us: authorities.clock.1,
                    },
                )
                .map_err(Rejected::from)?;
        }
        Link::Group(_) => {
            return Err(Rejected {
                reason: dispatch::Error::INVALID,
                packet,
            });
        }
    }
    if let Some(credit) = credit {
        credit.commit();
    }
    Ok(cookie)
}

#[derive(Debug)]
pub(crate) enum Step {
    /// Original reservation and immutable physical plan are retained.
    Ready,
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
    joined: Option<(HostSkb, mac::Terminal, bool)>,
}

impl Cursor {
    pub(crate) const fn new() -> Self {
        Self {
            rounds: [false; 4],
            progressed: [false; 4],
            selected: None,
            pending: None,
            retired: None,
            joined: None,
        }
    }

    fn take_retired(
        &mut self,
        statuses: &status::Queue,
    ) -> core::result::Result<Option<mac::Packet<HostSkb>>, Failure> {
        if let Some(packet) = self.retired.as_ref() {
            statuses.awaiting(packet.route(), packet.status_cookie())?;
        }
        Ok(self.retired.take())
    }

    pub(crate) fn idle(&self) -> bool {
        self.selected.is_none()
            && self.pending.is_none()
            && self.retired.is_none()
            && self.joined.is_none()
    }

    /// Retire the software packet exactly once. A failed status join retains
    /// the already retired original skb, never another scheduler receipt.
    pub(crate) fn finish_retired(
        &mut self,
        statuses: &mut status::Queue,
        accounting: &dyn status::Accounting,
    ) -> core::result::Result<Option<HostSkb>, Failure> {
        if self.joined.is_none() {
            if let Some(packet) = self.take_retired(statuses)? {
                let (skb, terminal) = packet.retire();
                self.joined = Some((skb, terminal, false));
            }
        }
        let Some((skb, terminal, acked)) = self.joined.take() else {
            return Ok(None);
        };
        match status::complete(statuses, accounting, skb, terminal, acked) {
            Ok(returned) => Ok(returned),
            Err(retained) => {
                self.joined = Some(retained);
                Err(Failure::Ownership)
            }
        }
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
        if self.retired.is_some() || self.joined.is_some() {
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
    pub(crate) fn join_private<P: htc::Protocol>(
        &mut self,
        staged: &mut Staged<P>,
        radio: &mut wireless_core::Radio<HostSkb>,
        how: Cancel,
        now: u64,
    ) -> core::result::Result<(), Failure>
    where
        P::Metadata: From<super::DataCharge>,
    {
        self.rounds.fill(false);
        self.progressed.fill(false);
        if let Some(pending) = self.pending.as_ref() {
            staged.cancel_plan(pending)?;
        } else if !staged.idle() {
            staged.return_unpublished(radio, &mut self.pending)?;
        }
        if self.pending.is_some() {
            self.cancel(radio, how, now)?;
        }
        self.release(radio, now)
    }

    /// Select and prepare one original packet under Core. Release the
    /// exact selected queue before returning to the unlocked DMA phase.
    #[inline(never)]
    pub(crate) fn pick<
        'a,
        P,
        I,
        R,
        S: KeyAuthority + 'a,
        A: KeyAuthority + 'a,
        C: Borrow<Grant> + 'a,
        T: 'a,
    >(
        &mut self,
        staged: &mut Staged<P>,
        controller: &htc::Controller<P>,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        ac: Ac,
        estimate: fn(&HostSkb) -> u32,
        resolve: impl FnOnce(
            mac::Route<mac::Source>,
        ) -> core::result::Result<Link<'a, S, A, C, T>, Failure>,
    ) -> core::result::Result<Step, Failure>
    where
        P: htc::Protocol,
        P::Metadata: From<super::DataCharge>,
        I: ProfileSource,
        R: PolicyProvider,
    {
        if !self.idle() || !staged.idle() {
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
                return Ok(if core::mem::take(&mut self.progressed[ac.index()]) {
                    Step::Retry
                } else {
                    Step::Idle
                });
            }
            Selection::Retry => return Ok(Step::Retry),
        };
        self.selected = Some(queue);
        let route = match authorities.radio.selected_route(queue) {
            Ok(route) => route,
            Err(error) => {
                self.release(authorities.radio, now)?;
                return Ok(Step::Deferred(error.into()));
            }
        };
        let link = match resolve(route) {
            Ok(link) => link,
            Err(error) => {
                self.release(authorities.radio, now)?;
                return Ok(Step::Deferred(error));
            }
        };
        self.pending = match link.reserve(authorities, queue, estimate) {
            Ok(pending) => Some(pending),
            Err(error) => {
                self.release(authorities.radio, now)?;
                return Ok(Step::Deferred(error));
            }
        };
        let result = staged.plan(
            controller,
            authorities,
            &link,
            self.pending.as_ref().ok_or(Failure::Ownership)?,
        );
        self.release(authorities.radio, now)?;
        match result {
            Ok(()) => Ok(Step::Ready),
            Err(error) => self.reject(staged, authorities.radio, ac, error, now),
        }
    }

    /// Perform only the physical mapping phase, outside Core.
    pub(crate) fn stage<P: htc::Protocol>(
        &mut self,
        staged: &mut Staged<P>,
    ) -> core::result::Result<(), Failure>
    where
        P::Metadata: From<super::DataCharge>,
    {
        staged.stage(&mut self.pending)
    }

    /// Reborrow the actual live link after DMA mapping, then arm the exact
    /// original shared receipt through the physical doorbell.
    #[inline(never)]
    pub(crate) fn publish<
        'a,
        P,
        I,
        R,
        S: KeyAuthority + 'a,
        A: KeyAuthority + 'a,
        C: Borrow<Grant> + 'a,
        T: 'a,
    >(
        &mut self,
        staged: &mut Staged<P>,
        controller: &htc::Controller<P>,
        authorities: &mut Authorities<'_, '_, '_, I, R>,
        ac: Ac,
        rings: &[u8],
        resolve: impl FnOnce(
            mac::Route<mac::Source>,
        ) -> core::result::Result<Link<'a, S, A, C, T>, Failure>,
    ) -> core::result::Result<Step, Failure>
    where
        P: htc::Protocol,
        P::Metadata: From<super::DataCharge>,
        I: ProfileSource,
        R: PolicyProvider,
    {
        let result = resolve(staged.route()?)
            .and_then(|link| staged.publish(controller, authorities, &link, rings));
        match result {
            Ok(identity) => {
                self.progressed[ac.index()] = true;
                Ok(Step::Published(identity))
            }
            Err(error) => Err(error),
        }
    }

    /// A failed mapping or publication is either definitely private or
    /// the physical pool retains the original owner. Never manufacture a
    /// replacement receipt, or retire ambiguous physical ownership.
    pub(crate) fn reject<P: htc::Protocol>(
        &mut self,
        staged: &mut Staged<P>,
        radio: &mut wireless_core::Radio<HostSkb>,
        ac: Ac,
        error: Failure,
        now: u64,
    ) -> core::result::Result<Step, Failure>
    where
        P::Metadata: From<super::DataCharge>,
    {
        if matches!(error, Failure::RecoveryRequired) {
            return Err(error);
        }
        if let Some(pending) = self.pending.as_ref() {
            staged.cancel_plan(pending)?;
        } else {
            staged.return_unpublished(radio, &mut self.pending)?;
        }
        let replan = matches!(
            &error,
            Failure::Shared(dispatch::Error::AGAIN) | Failure::Mac(mac::Error::PublicationChanged)
        );
        let retry = replan
            || matches!(&error, Failure::Kernel(e) if *e == EBUSY || *e == ENOMEM)
            || matches!(
                &error,
                Failure::Shared(
                    dispatch::Error::BUSY | dispatch::Error::NO_MEMORY | dispatch::Error::NO_SPACE
                )
            );
        self.cancel(
            radio,
            if retry {
                Cancel::Requeue
            } else {
                Cancel::Return
            },
            now,
        )?;
        if matches!(&error, Failure::Kernel(e) if *e == EIO) || matches!(&error, Failure::Ownership)
        {
            return Err(Failure::RecoveryRequired);
        }
        if self.retired.is_some() {
            self.progressed[ac.index()] = true;
            Ok(Step::Retired(error))
        } else if replan {
            self.progressed[ac.index()] = true;
            Ok(Step::Retry)
        } else {
            Ok(Step::Backpressure(error))
        }
    }
}
