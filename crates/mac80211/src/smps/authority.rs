// SPDX-License-Identifier: GPL-2.0-only
//! Transactional operating-mode changes. A lost ACK is not proof that the
//! peer did not receive a notification; retain the union until real fencing.

use super::{
    Capabilities, ChainProfiles, Demand, Error, Features, Mode, Request, Result, Role, Smps,
    Streams, TxLimit, Uplink, Width,
    wire::{He, Notification, Vht, VhtNss},
};
use crate::{
    pmf::Admitted,
    telemetry::{Scope, Stamp},
};
use core::num::{NonZeroU32, NonZeroU64};

/// Exact association/link and channel-context incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Original device/radio/interface/link/peer scope.
    pub scope: Scope,
    /// Original RF owner revision; a retune invalidates pending publication.
    pub channel: NonZeroU64,
}

/// Original local and peer management addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Addresses {
    /// Local link address.
    pub local: [u8; 6],
    /// Peer link address.
    pub peer: [u8; 6],
    /// Original BSS address.
    pub bssid: [u8; 6],
}

/// Fresh admission snapshot from the original topology, RF, TWT/DTIM,
/// shared-radio residency and service owners. Predictions alone never
/// qualify Awake; a pending transition is not an RF reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// Actual awake/resident, RF-qualified, and existing scheduler/service
    /// owner permits publication without violating its constraints.
    Awake,
    /// Asleep, dormant, retuning, regulatory closure, or incompatible
    /// simultaneous activity/unknown resource state.
    Blocked,
}

/// Live evidence sampled under the same serialization as publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    /// Exact live binding.
    pub binding: Binding,
    /// Actual admission, not a predicted service window.
    pub admission: Admission,
    /// Other live users' receive/transmit demands on this RF resource.
    pub siblings: Demand,
    /// Qualified available shared RF/chain resource envelope.
    pub capacity: Demand,
    /// This logical link's own qualified width, possibly narrower than the
    /// shared physical channel context.
    pub link_width: Width,
    /// Managed station power and coexistence evidence.
    pub managed: Managed,
}

/// Existing managed-power/coexistence owner snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Managed {
    /// Managed power-save enabled.
    pub power_save: bool,
    /// Authorized TDLS peer requiring full RX capability.
    pub tdls: bool,
    /// EML is active; independent SMPS signaling must not compete.
    pub eml_active: bool,
}

/// One requested signaling operation. Changes of different protocols are
/// serialized as separate transactions; no mixed frame is fabricated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    /// Managed station SMPS request, possibly automatic.
    Smps(Request),
    /// VHT receive stream and width change.
    Vht {
        /// New receive stream count.
        rx: Streams,
        /// New operating width.
        width: Width,
    },
    /// HE operating-mode indication.
    He(He),
}

/// One exact stage of an operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Widen resource demand to cover both modes.
    Prepare,
    /// Publish and join the actual management/OMI transmission.
    Notify,
    /// Narrow/commit the new resource demand after acknowledgement.
    Finalize,
    /// Restore the previous demand after definite non-publication.
    Rollback,
    /// Join original producers before retiring/requalifying the binding.
    Fence,
}

/// Exact operation and stage identity, non-reusable within the binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    incarnation: NonZeroU64,
    binding: Binding,
    generation: u64,
    step: Step,
}

impl Ticket {
    /// Original operating-mode owner incarnation.
    #[must_use = "retain the original owner incarnation"]
    pub const fn incarnation(self) -> NonZeroU64 {
        self.incarnation
    }
    /// Original live binding.
    #[must_use = "retain the original link incarnation"]
    pub const fn binding(self) -> Binding {
        self.binding
    }
    /// Operation generation.
    #[must_use = "match the original operation generation"]
    pub const fn generation(self) -> u64 {
        self.generation
    }
    /// Exact outstanding stage.
    #[must_use = "match the original stage before accepting completion"]
    pub const fn step(self) -> Step {
        self.step
    }
}

/// Work for the original driver/management owner. Chain demand is not
/// physical programming authority; authorize returns the joined demand.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Effect {
    /// No outstanding work.
    None,
    /// Program this link's contribution through the existing RF owner.
    Chains(Ticket, Demand),
    /// Submit the exact notification through the existing TX owner.
    Notify(Ticket, Notification),
    /// Close admission and join original operation/packet owners.
    Fence(Ticket),
}

/// Actual terminal completion of the original armed work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    /// Exact chain demand was accepted/applied by the actual RF owner.
    ChainsApplied,
    /// Definite rejection without changing the prior resource state.
    ChainsUnchanged,
    /// Actual peer ACK and, for HE OM, the enclosing TXOP has ended.
    Acknowledged,
    /// Notification definitely never reached the air.
    NotSent,
    /// Possibly changed hardware or possibly received by peer (lost ACK).
    Uncertain,
}

/// Observable authority state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// No pending work.
    Idle,
    /// Exact next stage; bool indicates original publication was armed.
    Pending(Step, bool),
    /// Recovery/retirement fence outstanding.
    Fencing,
    /// Retired; cannot accept new work or traffic.
    Closed,
}

/// Value and original operation generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Versioned<T> {
    /// Generation of the value.
    pub generation: u64,
    /// Qualified value.
    pub value: T,
}

/// Requested, over-air acknowledged, and physically applied state are
/// deliberately distinct. None indicates uncertain state, not a default.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct View {
    /// Most recent requested concrete mode.
    pub requested: Versioned<Mode>,
    /// Last confirmed advertised mode, if still known.
    pub advertised: Option<Versioned<Mode>>,
    /// Last confirmed applied demand, if still known.
    pub applied: Option<Versioned<Demand>>,
    /// Latest admitted peer operating mode.
    pub peer: Versioned<Mode>,
    /// Current transition state.
    pub phase: Phase,
}

/// Advisory TX constraint snapshot for the existing scheduler. Revalidate
/// before staging/publication; this never grants physical TX permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selection {
    /// Exact operating-mode owner incarnation.
    pub incarnation: NonZeroU64,
    /// Original link and channel.
    pub binding: Binding,
    /// Exact current state revision.
    pub revision: u64,
    /// Qualified transmit constraints.
    pub limit: TxLimit,
}

/// Admitted peer update. Resound is an event for the sounding owner,
/// not a persistent beamforming capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerUpdate {
    /// Whether a rate/stream/UL policy limit changed.
    pub changed: bool,
    /// Actual HE resounding recommendation.
    pub resound: bool,
    /// Current peer mode generation.
    pub generation: u64,
}

#[derive(Clone, Copy, Debug)]
struct Pending {
    ticket: Ticket,
    old: Versioned<Mode>,
    old_demand: Demand,
    target_demand: Demand,
    signal: Notification,
    start: Stamp,
    last: Stamp,
    policy: Option<Request>,
    armed: bool,
}

impl Pending {
    fn effect(self) -> Effect {
        let old = self.old_demand;
        let target = self.target_demand;
        match self.ticket.step {
            Step::Prepare => Effect::Chains(self.ticket, old.join(target)),
            Step::Notify => Effect::Notify(self.ticket, self.signal),
            Step::Finalize => Effect::Chains(self.ticket, target),
            Step::Rollback => Effect::Chains(self.ticket, old),
            Step::Fence => Effect::Fence(self.ticket),
        }
    }

    const fn stage(mut self, step: Step) -> Self {
        self.ticket.step = step;
        self.armed = false;
        self
    }
}

/// Qualified original association and chain profile, supplied once by the
/// actual link owner when constructing its operating-mode authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Initial {
    /// Non-reused owner incarnation allocated by the original link owner.
    /// Allocate a new value even when recovering on the same binding.
    pub incarnation: NonZeroU64,
    /// Exact link and channel context.
    pub binding: Binding,
    /// Exact associated management addresses.
    pub addresses: Addresses,
    /// Local role.
    pub role: Role,
    /// Local capabilities.
    pub local_caps: Capabilities,
    /// Peer capabilities.
    pub peer_caps: Capabilities,
    /// Actual PHY chain requirements per width.
    pub chains: ChainProfiles,
    /// Last acknowledged local mode.
    pub local: Mode,
    /// Last qualified peer mode.
    pub peer: Mode,
    /// Entire transaction deadline in milliseconds.
    pub timeout_ms: NonZeroU32,
}

/// One authority embedded in the original associated link owner. There
/// is no global registry, packet allocation, or shadow channel owner.
#[derive(Debug)]
pub struct Authority {
    incarnation: NonZeroU64,
    binding: Binding,
    addresses: Addresses,
    role: Role,
    local_caps: Capabilities,
    peer_caps: Capabilities,
    chains: ChainProfiles,
    timeout_ms: NonZeroU32,
    requested: Versioned<Mode>,
    advertised: Option<Versioned<Mode>>,
    applied: Option<Versioned<Demand>>,
    peer: Versioned<Mode>,
    revision: u64,
    pending: Option<Pending>,
    closed: bool,
}

impl Authority {
    /// Initialize from the original acknowledged association and physical
    /// demand, not from capability maxima or firmware strings.
    /// # Errors
    /// Missing exact link/peer identity, invalid addresses or modes.
    pub fn new(initial: Initial) -> Result<Self> {
        let Initial {
            incarnation,
            binding,
            addresses,
            role,
            local_caps,
            peer_caps,
            chains,
            local,
            peer,
            timeout_ms,
        } = initial;
        if binding.scope.interface.is_none()
            || binding.scope.link.is_none()
            || binding.scope.peer.is_none()
            || [addresses.local, addresses.peer, addresses.bssid]
                .iter()
                .any(|a| a[0] & 1 != 0 || *a == [0; 6])
            || addresses.local == addresses.peer
            || !local_caps.supports(local)
            || !peer_caps.supports(peer)
            || (role == Role::Ap && local.uplink != Uplink::Enabled)
            || (role == Role::Station && peer.uplink != Uplink::Enabled)
            || (local.uplink == Uplink::NonDataOnly
                && !peer_caps.features.contains(Features::UL_DATA_DISABLE_RX))
            || (peer.uplink == Uplink::NonDataOnly
                && !local_caps.features.contains(Features::UL_DATA_DISABLE_RX))
        {
            return Err(Error::Invalid);
        }
        let requested = Versioned {
            generation: 1,
            value: local,
        };
        Ok(Self {
            incarnation,
            binding,
            addresses,
            role,
            local_caps,
            peer_caps,
            chains,
            timeout_ms,
            requested,
            advertised: Some(requested),
            applied: Some(Versioned {
                generation: 1,
                value: chains.demand(local),
            }),
            peer: Versioned {
                generation: 1,
                value: peer,
            },
            revision: 1,
            pending: None,
            closed: false,
        })
    }

    fn next(&mut self) -> Result<u64> {
        self.revision = self.revision.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(self.revision)
    }

    /// Original association identity, including retired authorities.
    #[must_use = "compare against the original link before handing off controller ownership"]
    pub const fn binding(&self) -> Binding {
        self.binding
    }

    /// Original management addresses, including the exact link peer.
    #[must_use = "compare with the actual peer owner before publishing a control"]
    pub const fn addresses(&self) -> Addresses {
        self.addresses
    }

    /// Local role of the original association.
    #[must_use = "keep station and AP controller ownership distinct"]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// Current distinct requested/advertised/applied generations.
    #[must_use = "do not collapse requested, advertised and applied state"]
    pub fn view(&self) -> View {
        let phase = match self.pending {
            Some(p) if p.ticket.step == Step::Fence => Phase::Fencing,
            Some(p) => Phase::Pending(p.ticket.step, p.armed),
            None if self.closed => Phase::Closed,
            None => Phase::Idle,
        };
        View {
            requested: self.requested,
            advertised: self.advertised,
            applied: self.applied,
            peer: self.peer,
            phase,
        }
    }

    fn context(&self, ctx: Context) -> Result<()> {
        if ctx.binding != self.binding {
            return Err(Error::Stale);
        }
        if self.closed {
            return Err(Error::Closed);
        }
        if ctx.admission != Admission::Awake || !ctx.siblings.valid() || !ctx.capacity.valid() {
            return Err(Error::Blocked);
        }
        Ok(())
    }

    fn qualify(&self, change: Change, ctx: Context, old: Mode) -> Result<(Mode, Notification)> {
        let (target, signal) = match change {
            Change::Smps(request) => {
                if self.role != Role::Station
                    || !self.local_caps.features.contains(Features::HT_SMPS)
                    || !self.peer_caps.features.contains(Features::HT_SMPS)
                    || ctx.managed.eml_active
                {
                    return Err(Error::Unsupported);
                }
                let smps = request.resolve(ctx.managed.power_save, ctx.managed.tdls);
                if ctx.managed.tdls && smps != Smps::Off {
                    return Err(Error::Blocked);
                }
                (Mode { smps, ..old }, Notification::Smps(smps))
            }
            Change::Vht { rx, width } => {
                if !self.local_caps.features.contains(Features::VHT)
                    || !self.peer_caps.features.contains(Features::VHT)
                    || width == Width::Mhz320
                {
                    return Err(Error::Unsupported);
                }
                (
                    Mode { rx, width, ..old },
                    Notification::Vht(Vht {
                        width,
                        nss: VhtNss::Receive(rx),
                    }),
                )
            }
            Change::He(he) => {
                if !self.local_caps.features.contains(Features::HE)
                    || !self.peer_caps.features.contains(Features::HE)
                    || he.width == Width::Mhz320
                    || (self.role == Role::Ap && he.uplink != Uplink::Enabled)
                    || (he.uplink == Uplink::NonDataOnly
                        && !self
                            .peer_caps
                            .features
                            .contains(Features::UL_DATA_DISABLE_RX))
                {
                    return Err(Error::Unsupported);
                }
                (
                    Mode {
                        rx: he.rx,
                        tx: he.tx,
                        width: he.width,
                        uplink: he.uplink,
                        er_su_disabled: he.er_su_disabled,
                        ..old
                    },
                    Notification::He(he),
                )
            }
        };
        if !self.local_caps.supports(target) {
            return Err(Error::Unsupported);
        }
        Ok((target, signal))
    }

    fn plan(&self, change: Change, ctx: Context) -> Result<(Mode, Notification, Demand, Demand)> {
        self.context(ctx)?;
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        let old = self.advertised.ok_or(Error::Closed)?;
        let (target, signal) = self.qualify(change, ctx, old.value)?;
        let target_demand = self.chains.demand(target);
        let old_demand = self.chains.demand(old.value);
        let bridge = old_demand.join(target_demand);
        if old.value.width > ctx.link_width
            || target.width > ctx.link_width
            || !ctx.capacity.covers(bridge.join(ctx.siblings))
        {
            return Err(Error::Blocked);
        }
        Ok((target, signal, old_demand, target_demand))
    }

    /// Capture the exact settled local and peer operating point for measurement.
    ///
    /// The producer must check this same point and context throughout its
    /// complete observation window. A pending bridge is not a settled point.
    ///
    /// # Errors
    /// Stale, blocked, closed, uncertain or transitional owner.
    pub fn power_point(&self, ctx: Context) -> Result<super::power::Point> {
        self.context(ctx)?;
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        let advertised = self.advertised.ok_or(Error::Closed)?;
        let applied = self.applied.ok_or(Error::Closed)?;
        if applied.value != self.chains.demand(advertised.value)
            || advertised.value.width > ctx.link_width
            || !ctx.capacity.covers(applied.value.join(ctx.siblings))
        {
            return Err(Error::Blocked);
        }
        Ok(super::power::Point {
            incarnation: self.incarnation,
            context: ctx,
            revision: self.revision,
            advertised,
            applied,
            peer: self.peer,
        })
    }

    pub(super) fn power_target(&self, change: Change, ctx: Context) -> Result<(Mode, Demand)> {
        let (target, signal, _, demand) = self.plan(change, ctx)?;
        if matches!(signal, Notification::He(He { resound: true, .. })) {
            return Err(Error::Unsupported);
        }
        Ok((target, demand))
    }

    /// Plan a concrete transition, without publishing any physical work.
    /// # Errors
    /// Stale/unavailable link, unsupported change, unsafe shared resource
    /// demand, pending work or generation exhaustion.
    pub fn begin(&mut self, change: Change, ctx: Context, now: Stamp) -> Result<Effect> {
        let (target, signal, old_demand, target_demand) = self.plan(change, ctx)?;
        let old = self.advertised.ok_or(Error::Closed)?;
        let applied = self.applied.ok_or(Error::Closed)?;
        let bridge = old_demand.join(target_demand);
        let resound = matches!(signal, Notification::He(He { resound: true, .. }));
        if target == old.value && !resound && applied.value == target_demand {
            return Ok(Effect::None);
        }
        let generation = self.next()?;
        self.requested = Versioned {
            generation,
            value: target,
        };
        let step = if applied.value != bridge {
            Step::Prepare
        } else if target == old.value && !resound {
            Step::Finalize
        } else {
            Step::Notify
        };
        let p = Pending {
            ticket: Ticket {
                incarnation: self.incarnation,
                binding: self.binding,
                generation,
                step,
            },
            old,
            old_demand,
            target_demand,
            signal,
            start: now,
            last: now,
            policy: if let Change::Smps(policy) = change {
                Some(policy)
            } else {
                None
            },
            armed: false,
        };
        self.pending = Some(p);
        Ok(p.effect())
    }

    fn current(&self, ticket: Ticket) -> Result<Pending> {
        self.pending
            .filter(|p| p.ticket == ticket)
            .ok_or(Error::Stale)
    }

    fn expired(&self, p: Pending, now: Stamp) -> Result<bool> {
        now.elapsed_ns(p.last).ok_or(Error::Clock)?;
        let elapsed = now.elapsed_ns(p.start).ok_or(Error::Clock)?;
        Ok(elapsed >= u64::from(self.timeout_ms.get()) * 1_000_000)
    }

    /// Immediately before publication, revalidate the original live
    /// topology/RF/service snapshot and arm exactly one operation. For
    /// chain commands returns the joined sibling demand to the RF owner;
    /// notification publication returns None. Hold original serialization
    /// through physical publication. Fence work requires no live RF permit.
    /// # Errors
    /// Stale ticket, already armed, blocked, expired or foreign clock.
    pub fn authorize(
        &mut self,
        ticket: Ticket,
        ctx: Context,
        now: Stamp,
    ) -> Result<Option<Demand>> {
        let mut p = self.current(ticket)?;
        if p.armed || ticket.step == Step::Fence {
            return Err(Error::Busy);
        }
        self.context(ctx)?;
        if self.expired(p, now)? {
            return Err(Error::Timeout);
        }
        if ticket.step == Step::Notify
            && let Notification::Smps(mode) = p.signal
            && (ctx.managed.eml_active
                || (ctx.managed.tdls && mode != Smps::Off)
                || p.policy.is_some_and(|policy| {
                    policy.resolve(ctx.managed.power_save, ctx.managed.tdls) != mode
                }))
        {
            return Err(Error::Blocked);
        }
        let demand = match p.effect() {
            Effect::Chains(_, demand) => Some(demand.join(ctx.siblings)),
            Effect::Notify(..) => None,
            _ => return Err(Error::Stale),
        };
        let needed =
            demand.unwrap_or_else(|| p.old_demand.join(p.target_demand).join(ctx.siblings));
        if p.old_demand.width > ctx.link_width
            || p.target_demand.width > ctx.link_width
            || !ctx.capacity.covers(needed)
        {
            return Err(Error::Blocked);
        }
        p.armed = true;
        p.last = now;
        self.pending = Some(p);
        Ok(demand)
    }

    fn set_stage(&mut self, p: Pending, step: Step) -> Effect {
        let next = p.stage(step);
        self.pending = Some(next);
        next.effect()
    }

    const fn idle(&mut self) -> Effect {
        self.pending = None;
        Effect::None
    }

    fn fence(&mut self, p: Pending, uncertain: bool) -> Effect {
        if uncertain && p.armed {
            match p.ticket.step {
                Step::Notify => self.advertised = None,
                Step::Prepare | Step::Finalize | Step::Rollback => self.applied = None,
                Step::Fence => {}
            }
        }
        self.closed = true;
        self.set_stage(p, Step::Fence)
    }

    /// Accept only the actual terminal result of the original armed stage.
    /// A lost ACK never rolls back an advertised widening. Definite
    /// non-publication rolls back through the same RF owner.
    /// # Errors
    /// Stale/unarmed ticket, incompatible receipt, expired or foreign clock.
    pub fn complete(&mut self, ticket: Ticket, result: Completion, now: Stamp) -> Result<Effect> {
        let mut p = self.current(ticket)?;
        if !p.armed || ticket.step == Step::Fence {
            return Err(Error::Stale);
        }
        if self.expired(p, now)? {
            return Err(Error::Timeout);
        }
        let valid = match ticket.step {
            Step::Notify => matches!(
                result,
                Completion::Acknowledged | Completion::NotSent | Completion::Uncertain
            ),
            Step::Prepare | Step::Finalize | Step::Rollback => matches!(
                result,
                Completion::ChainsApplied | Completion::ChainsUnchanged | Completion::Uncertain
            ),
            Step::Fence => false,
        };
        if !valid {
            return Err(Error::Invalid);
        }
        self.next()?;
        p.last = now;
        if result == Completion::Uncertain {
            return Ok(self.fence(p, true));
        }
        let old = p.old_demand;
        let target = p.target_demand;
        let version = |value| Versioned {
            generation: ticket.generation,
            value,
        };
        let effect = match (ticket.step, result) {
            (Step::Prepare, Completion::ChainsApplied) => {
                self.applied = Some(version(old.join(target)));
                self.set_stage(p, Step::Notify)
            }
            (Step::Prepare, Completion::ChainsUnchanged) => {
                self.requested = p.old;
                self.idle()
            }
            (Step::Notify, Completion::Acknowledged) => {
                self.advertised = Some(self.requested);
                if self.applied.is_some_and(|a| a.value == target) {
                    self.applied = Some(version(target));
                    self.idle()
                } else {
                    self.set_stage(p, Step::Finalize)
                }
            }
            (Step::Notify, Completion::NotSent) => {
                self.requested = p.old;
                if self.applied.is_some_and(|a| a.value == old) {
                    self.idle()
                } else {
                    self.set_stage(p, Step::Rollback)
                }
            }
            (Step::Finalize, Completion::ChainsApplied) => {
                self.applied = Some(version(target));
                self.idle()
            }
            (Step::Rollback, Completion::ChainsApplied) => {
                self.applied = Some(version(old));
                self.idle()
            }
            (Step::Finalize | Step::Rollback, Completion::ChainsUnchanged) => self.fence(p, false),
            _ => return Err(Error::Invalid),
        };
        Ok(effect)
    }

    /// Cancel an unarmed pre-notification stage. If widening was already
    /// applied, restore the original demand through an acknowledged rollback.
    /// Once the peer acknowledged the new mode, cancellation is not a
    /// substitute for an opposite negotiation.
    /// # Errors
    /// Stale, armed, post-ACK, expired or foreign-clock transaction.
    pub fn cancel(&mut self, ticket: Ticket, now: Stamp) -> Result<Effect> {
        let mut p = self.current(ticket)?;
        if p.armed || !matches!(ticket.step, Step::Prepare | Step::Notify) {
            return Err(Error::Busy);
        }
        if self.expired(p, now)? {
            return Err(Error::Timeout);
        }
        self.next()?;
        p.last = now;
        self.requested = p.old;
        if self.applied.is_some_and(|a| a.value == p.old_demand) {
            Ok(self.idle())
        } else {
            Ok(self.set_stage(p, Step::Rollback))
        }
    }

    /// Retain the union while any original transition or retirement fence
    /// remains outstanding, including when actual applied state is unknown.
    /// A closed authority's resource membership is released only by the
    /// existing RF/peer retirement owner after real fencing.
    #[must_use = "do not remove uncertain or still advertised resource demand"]
    pub fn retained_demand(&self) -> Option<Demand> {
        self.pending.map_or_else(
            || self.applied.map(|a| a.value),
            |p| Some(p.old_demand.join(p.target_demand)),
        )
    }

    /// Expire an original transaction and close admission. No deadline
    /// implies hardware completion; the returned fence must actually join it.
    /// # Errors
    /// Foreign clock or no expirable transaction.
    pub fn timeout(&mut self, now: Stamp) -> Result<Effect> {
        let p = self.pending.ok_or(Error::Stale)?;
        if p.ticket.step == Step::Fence {
            return Ok(p.effect());
        }
        if !self.expired(p, now)? {
            return Err(Error::Busy);
        }
        self.next()?;
        Ok(self.fence(p, true))
    }

    /// Retune, link removal, peer replacement or device teardown invalidates
    /// the binding. Join any original pending physical work before freeing.
    /// # Errors
    /// Generation exhausted.
    pub fn close(&mut self) -> Result<Effect> {
        if self.closed {
            return Ok(self.pending.map_or(Effect::None, Pending::effect));
        }
        self.next()?;
        self.closed = true;
        Ok(self.pending.map_or(Effect::None, |p| self.fence(p, true)))
    }

    /// Original fence has really joined the old producers. This owner is
    /// permanently retired; construct a fresh qualified binding afterwards.
    /// # Errors
    /// Wrong original fence ticket.
    pub fn fenced(&mut self, ticket: Ticket) -> Result<()> {
        self.current(ticket)?;
        if ticket.step != Step::Fence {
            return Err(Error::Invalid);
        }
        self.pending = None;
        Ok(())
    }

    /// Consume an admitted HT/VHT action on the original associated link.
    /// # Errors
    /// Foreign binding/address, invalid action or unsupported capability.
    pub fn observe_action(&mut self, binding: Binding, frame: &Admitted<'_>) -> Result<PeerUpdate> {
        let address = frame.header.addresses;
        if frame.header.control.subtype() != 13
            || address.receiver != self.addresses.local
            || address.transmitter != self.addresses.peer
            || address.bssid != Some(self.addresses.bssid)
        {
            return Err(Error::Stale);
        }
        self.observe(binding, Notification::action(frame.body)?)
    }

    /// Consume already qualified peer notification evidence, including HE
    /// A-Control extracted after actual RX authentication/admission.
    /// # Errors
    /// Foreign/retired binding, unsupported mode or exhausted revision.
    pub fn observe(&mut self, binding: Binding, signal: Notification) -> Result<PeerUpdate> {
        if binding != self.binding {
            return Err(Error::Stale);
        }
        if self.closed {
            return Err(Error::Closed);
        }
        let old = self.peer.value;
        let (new, resound) = match signal {
            Notification::Smps(smps) => {
                if self.role != Role::Ap
                    || !self.peer_caps.features.contains(Features::HT_SMPS)
                    || !self.local_caps.features.contains(Features::HT_SMPS)
                {
                    return Err(Error::Unsupported);
                }
                (Mode { smps, ..old }, false)
            }
            Notification::Vht(vht) => {
                if vht.width == Width::Mhz320
                    || !self.peer_caps.features.contains(Features::VHT)
                    || !self.local_caps.features.contains(Features::VHT)
                {
                    return Err(Error::Unsupported);
                }
                match vht.nss {
                    VhtNss::Beamforming(_) => (old, false),
                    VhtNss::Receive(nss) => (
                        Mode {
                            rx: if nss <= self.peer_caps.rx {
                                nss
                            } else {
                                old.rx
                            },
                            width: vht.width.min(self.peer_caps.width),
                            ..old
                        },
                        false,
                    ),
                }
            }
            Notification::He(he) => {
                if !self.peer_caps.features.contains(Features::HE)
                    || !self.local_caps.features.contains(Features::HE)
                    || he.width == Width::Mhz320
                    || (self.role == Role::Station && he.uplink != Uplink::Enabled)
                    || (he.uplink == Uplink::NonDataOnly
                        && !self
                            .local_caps
                            .features
                            .contains(Features::UL_DATA_DISABLE_RX))
                {
                    return Err(Error::Unsupported);
                }
                (
                    Mode {
                        rx: he.rx,
                        tx: he.tx,
                        width: he.width,
                        uplink: he.uplink,
                        er_su_disabled: he.er_su_disabled,
                        ..old
                    },
                    he.resound,
                )
            }
        };
        if !self.peer_caps.supports(new) {
            return Err(Error::Unsupported);
        }
        let changed = new != old;
        if changed {
            self.peer = Versioned {
                generation: self.next()?,
                value: new,
            };
        }
        Ok(PeerUpdate {
            changed,
            resound,
            generation: self.peer.generation,
        })
    }

    /// Derive the current scheduler constraint using the qualified actual
    /// local TX NSS (distinct from advertised TX NSTS). During transitions
    /// use the intersection of old/new local limits; peer narrowing is
    /// effective immediately. Existing RF/TWT/TTLM and packet owners still
    /// gate publication.
    /// # Errors
    /// Uncertain/retired owner, stale context, unavailable RF or service.
    pub fn selection(&self, ctx: Context, local_tx_nss: Streams) -> Result<Selection> {
        self.context(ctx)?;
        let advertised = self.advertised.ok_or(Error::Closed)?.value;
        let applied = self.applied.ok_or(Error::Closed)?.value;
        if !ctx.capacity.covers(applied.join(ctx.siblings)) {
            return Err(Error::Blocked);
        }
        let requested = self.requested.value;
        let peer = self.peer.value;
        let streams = local_tx_nss
            .min(advertised.tx)
            .min(requested.tx)
            .min(peer.rx);
        let uplink = match self.role {
            Role::Ap => peer.uplink,
            Role::Station => restrict_uplink(advertised.uplink, requested.uplink),
        };
        Ok(Selection {
            incarnation: self.incarnation,
            binding: self.binding,
            revision: self.revision,
            limit: TxLimit {
                streams: if peer.smps == Smps::Static {
                    Streams::ONE
                } else {
                    streams
                },
                width: advertised
                    .width
                    .min(requested.width)
                    .min(applied.width)
                    .min(peer.width)
                    .min(ctx.capacity.width)
                    .min(ctx.link_width),
                rts_for_multiple: peer.smps == Smps::Dynamic && streams > Streams::ONE,
                peer_tx_nsts: peer.tx,
                uplink,
                er_su_disabled: peer.er_su_disabled,
            },
        })
    }

    /// Revalidate the exact advisory selection before actual TX publication.
    /// # Errors
    /// Changed generation, scope, physical capacity or admission.
    pub fn validate(
        &self,
        selection: Selection,
        ctx: Context,
        local_tx_nss: Streams,
    ) -> Result<()> {
        if self.selection(ctx, local_tx_nss)? != selection {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

const fn restrict_uplink(a: Uplink, b: Uplink) -> Uplink {
    match (a, b) {
        (Uplink::Disabled, _) | (_, Uplink::Disabled) => Uplink::Disabled,
        (Uplink::NonDataOnly, _) | (_, Uplink::NonDataOnly) => Uplink::NonDataOnly,
        _ => Uplink::Enabled,
    }
}
