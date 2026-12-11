// SPDX-License-Identifier: GPL-2.0-only
//! Native SoC-wide SAWF class authority. Retain the original upper policy
//! contracts and the actual mapped transport packet through backpressure.
//! One instance per qualified boot, never one per VIF or TID.

use core::{num::NonZeroU64, ops::DerefMut};
use kernel::{error::Error as KernelError, prelude::*};
use wireless_ath12k::{
    htc_ingress,
    platform_lifecycle::DevicesDrained,
    sawf::{self, class_owner, dynamic_owner, peer_owner, queue_owner},
    transport::{self, RetirementError},
};
use wireless_mac80211::service_policy::{
    Authority, EntryView, Operation, Slot, Ticket as PolicyTicket,
};

use super::super::{hif_start::Runtime, htc, peer_group};

type Table = class_owner::Table<KVVec<class_owner::ClassSlot>, KVVec<class_owner::ConsumerSlot>>;

pub(crate) enum Error {
    Kernel(KernelError),
    Class(class_owner::Error),
    Latency(peer_owner::Error),
    Queue(queue_owner::Error),
    Ingress(htc_ingress::Error),
    Publish(htc::PublishError),
    Retirement(transport::Error),
}

impl core::fmt::Debug for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Kernel(e) => f.debug_tuple("Kernel").field(e).finish(),
            Self::Class(e) => f.debug_tuple("Class").field(e).finish(),
            Self::Latency(e) => f.debug_tuple("Latency").field(e).finish(),
            Self::Queue(e) => f.debug_tuple("Queue").field(e).finish(),
            Self::Ingress(e) => f.debug_tuple("Ingress").field(e).finish(),
            Self::Publish(e) => f.debug_tuple("Publish").field(e).finish(),
            Self::Retirement(e) => f.debug_tuple("Retirement").field(e).finish(),
        }
    }
}

type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Progress {
    Idle,
    Closed,
    Credits,
    Ring,
    Cancelled,
    Submitted(sawf::ClassId),
}

/// The actual boot-wide owner, serialized by the existing upper policy
/// owner. Construction requires independent, positive image qualification.
#[must_use = "retain through terminal class and transport retirement"]
pub(crate) struct Owner {
    peers: peer_group::Group,
    table: Table,
    pending: Option<htc::Pending>,
    unmapped: Option<RetirementError>,
}

fn slots<T: Default>(count: usize) -> Result<KVVec<T>> {
    let mut slots = KVVec::with_capacity(count, GFP_KERNEL).map_err(|_| Error::Kernel(ENOMEM))?;
    for _ in 0..count {
        slots
            .push(T::default(), GFP_KERNEL)
            .map_err(|_| Error::Kernel(ENOMEM))?;
    }
    Ok(slots)
}

impl Owner {
    #[inline(never)]
    pub(crate) fn new<P: htc::Protocol>(
        runtime: &Runtime<'_, P>,
        identity: NonZeroU64,
        qualification: sawf::Qualification,
        consumers: usize,
    ) -> Result<Self> {
        let controller = runtime.controller;
        let peers = controller.peers().clone();
        let radio = controller
            .radio_ready()
            .map_err(Error::Ingress)?
            .ok_or(Error::Class(class_owner::Error::Identity))?
            .radio();
        if radio.boot != qualification.boot
            || controller.boot() != qualification.boot
            || !peers.contains(qualification.boot)
        {
            return Err(Error::Class(class_owner::Error::Identity));
        }
        let table = Table::new(
            identity,
            qualification,
            peers.inventory(),
            slots(class_owner::CLASS_COUNT)?,
            slots(consumers)?,
        )
        .map_err(Error::Class)?;
        Ok(Self {
            peers,
            table,
            pending: None,
            unmapped: None,
        })
    }

    /// Attach only an actual shared installing entry. Upper serialization
    /// must keep the original contract and peer ownership through removal.
    pub(crate) fn attach(
        &mut self,
        binding: sawf::Binding,
        entry: EntryView,
        extras: sawf::Extras,
    ) -> Result<class_owner::Consumer> {
        self.peers.with_peers(|peers| {
            self.table
                .attach(
                    peers.ok_or(Error::Class(class_owner::Error::Identity))?,
                    binding,
                    entry,
                    extras,
                )
                .map_err(Error::Class)
        })
    }

    /// Transport submission is not actual service acceptance.
    pub(crate) fn submitted(&self, consumer: class_owner::Consumer) -> Result<bool> {
        self.table.submitted(consumer).map_err(Error::Class)
    }

    /// Only the upper owner which joined queue-map and relative-latency
    /// retirement may release its original class consumer.
    pub(crate) fn retire_consumer(&mut self, consumer: class_owner::Consumer) -> Result<()> {
        self.table.retire_consumer(consumer).map_err(Error::Class)
    }

    pub(crate) fn close(&mut self) {
        self.table.close();
    }

    /// Advance the original pending operation or next dirty class on real
    /// policy, credit or ring-space events. No worker or polling loop.
    #[inline(never)]
    pub(crate) fn advance<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> Result<Progress> {
        let controller = runtime.controller;
        if controller.boot() != self.table.boot() || !self.peers.same_group(controller.peers()) {
            return Err(Error::Class(class_owner::Error::Identity));
        }
        if let Some(retirement) = self.unmapped.take() {
            if let Err(failed) =
                controller.cancel_sawf_class_unmapped(&mut self.table, retirement.reservation)
            {
                let reason = failed.reason;
                self.unmapped = Some(failed);
                return Err(Error::Retirement(reason));
            }
            return Ok(Progress::Cancelled);
        }
        if self.pending.is_none() {
            let class = match self.table.next_dirty() {
                Ok(Some(class)) => class,
                Ok(None) => return Ok(Progress::Idle),
                Err(class_owner::Error::Closed) => return Ok(Progress::Closed),
                Err(error) => return Err(Error::Class(error)),
            };
            match controller.prepare_sawf_class(&mut self.table, class) {
                Ok(Some(pending)) => self.pending = Some(pending),
                Ok(None) => return Ok(Progress::Idle),
                Err(htc::PrepareError::Ingress(htc_ingress::Error::Transport(
                    transport::Error::NoCredits { .. },
                ))) => return Ok(Progress::Credits),
                Err(htc::PrepareError::Ingress(error)) => return Err(Error::Ingress(error)),
                Err(htc::PrepareError::Mapping {
                    reason, retirement, ..
                }) => {
                    self.unmapped = retirement;
                    return Err(Error::Kernel(reason));
                }
            }
        }
        self.publish(runtime)
    }

    #[inline(never)]
    fn publish<P: htc::Protocol>(&mut self, runtime: &Runtime<'_, P>) -> Result<Progress> {
        let pending = self
            .pending
            .as_mut()
            .ok_or(Error::Class(class_owner::Error::Identity))?;
        let Some(htc::Ticket::SawfClass(ticket)) = pending.ticket() else {
            return Err(Error::Class(class_owner::Error::Identity));
        };
        match self.table.validate(ticket) {
            Ok(()) => (),
            Err(class_owner::Error::Busy | class_owner::Error::Closed) => {
                runtime
                    .controller
                    .cancel_sawf_class(pending, &mut self.table)
                    .map_err(Error::Publish)?;
                self.pending = None;
                return Ok(Progress::Cancelled);
            }
            Err(error) => return Err(Error::Class(error)),
        }
        if !runtime
            .controller
            .publish_sawf_class(runtime.hif, pending, &mut self.table)
            .map_err(Error::Publish)?
        {
            return Ok(Progress::Ring);
        }
        self.pending = None;
        Ok(Progress::Submitted(ticket.class()))
    }

    /// Retire the entire table only after the actual group-wide producer
    /// and per-device command fence, including any unpublished mapping.
    pub(crate) fn retire_fenced(&mut self, proof: &DevicesDrained<'_>) -> Result<()> {
        self.table.retire_fenced(proof).map_err(Error::Class)?;
        self.pending = None;
        self.unmapped = None;
        Ok(())
    }
}

type LatencyTable = peer_owner::Table<KVVec<peer_owner::LatencySlot>>;

/// Boot-owned relative contribution storage. The upper policy owner
/// serializes all access and retains outstanding effect evidence through
/// class/queue programming, removal and the original group fence.
#[must_use = "retain through the original relative effect and producer fence"]
pub(crate) struct LatencyOwner {
    peers: peer_group::Group,
    table: LatencyTable,
    pending: Option<htc::Pending>,
    unmapped: Option<RetirementError>,
}

impl LatencyOwner {
    #[inline(never)]
    pub(crate) fn new<P: htc::Protocol>(
        runtime: &Runtime<'_, P>,
        identity: NonZeroU64,
        qualification: sawf::Qualification,
        contributions: usize,
    ) -> Result<Self> {
        let controller = runtime.controller;
        let peers = controller.peers().clone();
        let radio = controller
            .radio_ready()
            .map_err(Error::Ingress)?
            .ok_or(Error::Latency(peer_owner::Error::Identity))?
            .radio();
        if radio.boot != qualification.boot
            || controller.boot() != qualification.boot
            || !peers.contains(qualification.boot)
        {
            return Err(Error::Latency(peer_owner::Error::Identity));
        }
        let table = LatencyTable::new(
            identity,
            qualification,
            peers.inventory(),
            slots(contributions)?,
        )
        .map_err(Error::Latency)?;
        Ok(Self {
            peers,
            table,
            pending: None,
            unmapped: None,
        })
    }

    fn check_runtime<P: htc::Protocol>(&self, runtime: &Runtime<'_, P>) -> Result<()> {
        if runtime.controller.boot() != self.table.boot()
            || !self.peers.same_group(runtime.controller.peers())
        {
            return Err(Error::Latency(peer_owner::Error::Identity));
        }
        Ok(())
    }

    /// Retain the exact shared attempt and mapped command. None indicates
    /// credit backpressure, with no pending command or changed contribution.
    #[inline(never)]
    pub(crate) fn prepare<P, A>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &Authority<A>,
        binding: sawf::Binding,
        operation: Operation,
    ) -> Result<Option<peer_owner::Ticket>>
    where
        P: htc::Protocol,
        A: DerefMut<Target = [Slot]>,
    {
        self.check_runtime(runtime)?;
        if self.pending.is_some() || self.unmapped.is_some() {
            return Err(Error::Latency(peer_owner::Error::Busy));
        }
        match runtime.controller.prepare_sawf_latency(
            &mut self.table,
            authority,
            binding,
            operation,
        ) {
            Ok(pending) => {
                let ticket = pending.ticket();
                self.pending = Some(pending);
                let Some(htc::Ticket::SawfLatency(ticket)) = ticket else {
                    return Err(Error::Latency(peer_owner::Error::Identity));
                };
                Ok(Some(ticket))
            }
            Err(htc::PrepareError::Ingress(htc_ingress::Error::Transport(
                transport::Error::NoCredits { .. },
            ))) => Ok(None),
            Err(htc::PrepareError::Ingress(error)) => Err(Error::Ingress(error)),
            Err(htc::PrepareError::Mapping {
                reason, retirement, ..
            }) => {
                self.unmapped = retirement;
                Err(Error::Kernel(reason))
            }
        }
    }

    /// Retry the original mapped packet on ring backpressure. Only a
    /// successful CE publication changes the contribution to awaiting.
    #[inline(never)]
    pub(crate) fn publish<P, A>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &Authority<A>,
    ) -> Result<bool>
    where
        P: htc::Protocol,
        A: DerefMut<Target = [Slot]>,
    {
        self.check_runtime(runtime)?;
        let pending = self
            .pending
            .as_mut()
            .ok_or(Error::Latency(peer_owner::Error::Identity))?;
        let published = runtime
            .controller
            .publish_sawf_latency(runtime.hif, pending, &mut self.table, authority)
            .map_err(Error::Publish)?;
        if published {
            self.pending = None;
        }
        Ok(published)
    }

    /// Retire a definitely unpublished original reservation, whether DMA
    /// mapping failed or the exact mapped command is no longer authorized.
    #[inline(never)]
    pub(crate) fn cancel<P: htc::Protocol>(&mut self, runtime: &Runtime<'_, P>) -> Result<()> {
        self.check_runtime(runtime)?;
        if let Some(retirement) = self.unmapped.take() {
            if let Err(failed) = runtime
                .controller
                .cancel_sawf_latency_unmapped(&mut self.table, retirement.reservation)
            {
                let reason = failed.reason;
                self.unmapped = Some(failed);
                return Err(Error::Retirement(reason));
            }
        }
        if let Some(pending) = self.pending.as_mut() {
            runtime
                .controller
                .cancel_sawf_latency(pending, &mut self.table)
                .map_err(Error::Publish)?;
            self.pending = None;
        }
        Ok(())
    }

    pub(crate) fn state(&self, policy: PolicyTicket) -> peer_owner::State {
        self.table.state(policy)
    }

    /// Supply only independently qualified effect evidence. Shared admission
    /// remains with the upper authority; no DMA or credit event implies it.
    pub(crate) fn complete<A: DerefMut<Target = [Slot]>>(
        &mut self,
        authority: &Authority<A>,
        ticket: peer_owner::Ticket,
        effect: peer_owner::Effect,
    ) -> Result<()> {
        self.peers.with_peers(|peers| {
            self.table
                .complete(
                    authority,
                    peers.ok_or(Error::Latency(peer_owner::Error::Identity))?,
                    ticket,
                    effect,
                )
                .map_err(Error::Latency)
        })
    }

    pub(crate) fn uncertain(&mut self, ticket: peer_owner::Ticket) -> Result<()> {
        self.table.uncertain(ticket).map_err(Error::Latency)
    }

    pub(crate) fn close(&mut self) {
        self.table.close();
    }

    pub(crate) fn retire_fenced(&mut self, proof: &DevicesDrained<'_>) -> Result<()> {
        self.table.retire_fenced(proof).map_err(Error::Latency)?;
        self.pending = None;
        self.unmapped = None;
        Ok(())
    }
}

type QueueTable = queue_owner::Table<KVVec<queue_owner::PeerSlot>>;

/// Boot-owned peer-wide default queue programming. Original class and
/// registry dependencies remain retained until a complete correlated report.
#[must_use = "retain through the original queue effects and producer fence"]
pub(crate) struct QueueOwner {
    peers: peer_group::Group,
    table: QueueTable,
    pending: Option<htc::Pending>,
    unmapped: Option<RetirementError>,
}

/// The exact service selection is retained beside the original DMA owner.
/// Only the corresponding SAWF publication path can access that owner.
pub(crate) struct ServicePacket<S, T> {
    selection: S,
    packet: T,
}

pub(crate) type DefaultPacket<T> = ServicePacket<(sawf::Binding, queue_owner::DefaultTx), T>;
pub(crate) type DynamicPacket<T> = ServicePacket<dynamic_owner::Selection, T>;

impl<'a, S, M> ServicePacket<S, super::super::tx_skb::Prepared<'a, M>> {
    pub(crate) fn cancel(
        self,
    ) -> Option<(super::super::tx_skb::Skb, super::super::tx_skb::Charge<M>)> {
        self.packet.cancel()
    }
}

impl<'a, S, M: Copy> ServicePacket<S, super::super::tx_skb::PreparedTso<'a, M>> {
    pub(crate) fn cancel(
        self,
    ) -> Option<(super::super::tx_skb::Skb, super::super::tx_skb::Charge<M>)> {
        self.packet.cancel()
    }
}

impl QueueOwner {
    #[inline(never)]
    pub(crate) fn new<P: htc::Protocol>(
        runtime: &Runtime<'_, P>,
        identity: NonZeroU64,
        profile: queue_owner::Profile,
        peer_count: usize,
    ) -> Result<Self> {
        let controller = runtime.controller;
        let peers = controller.peers().clone();
        let radio = controller
            .radio_ready()
            .map_err(Error::Ingress)?
            .ok_or(Error::Queue(queue_owner::Error::Identity))?
            .radio();
        if radio.boot != profile.qualification.boot
            || controller.boot() != profile.qualification.boot
            || !peers.contains(profile.qualification.boot)
        {
            return Err(Error::Queue(queue_owner::Error::Identity));
        }
        let table = QueueTable::new(identity, profile, peers.inventory(), slots(peer_count)?)
            .map_err(Error::Queue)?;
        Ok(Self {
            peers,
            table,
            pending: None,
            unmapped: None,
        })
    }

    fn check_runtime<P: htc::Protocol>(&self, runtime: &Runtime<'_, P>) -> Result<()> {
        if runtime.controller.boot() != self.table.boot()
            || !self.peers.same_group(runtime.controller.peers())
        {
            return Err(Error::Queue(queue_owner::Error::Identity));
        }
        Ok(())
    }

    fn check_classes(&self, classes: &Owner) -> Result<()> {
        if classes.table.boot() != self.table.boot() || !self.peers.same_group(&classes.peers) {
            return Err(Error::Queue(queue_owner::Error::Identity));
        }
        Ok(())
    }

    #[inline(never)]
    pub(crate) fn begin<A: DerefMut<Target = [Slot]>>(
        &mut self,
        classes: &mut Owner,
        authority: &Authority<A>,
        binding: sawf::Binding,
        operation: Operation,
        consumer: class_owner::Consumer,
    ) -> Result<queue_owner::State> {
        self.check_classes(classes)?;
        self.peers.with_peers(|peers| {
            self.table
                .begin(
                    authority,
                    &mut classes.table,
                    peers.ok_or(Error::Queue(queue_owner::Error::Identity))?,
                    binding,
                    operation,
                    consumer,
                )
                .map_err(Error::Queue)
        })
    }

    #[inline(never)]
    pub(crate) fn prepare<P, A>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &Authority<A>,
        binding: sawf::Binding,
    ) -> Result<queue_owner::Ticket>
    where
        P: htc::Protocol,
        A: DerefMut<Target = [Slot]>,
    {
        self.check_runtime(runtime)?;
        if self.pending.is_some() || self.unmapped.is_some() {
            return Err(Error::Queue(queue_owner::Error::Busy));
        }
        match runtime
            .controller
            .prepare_sawf_queue(&mut self.table, authority, binding)
        {
            Ok(pending) => {
                let ticket = pending.ticket();
                self.pending = Some(pending);
                let Some(htc::Ticket::SawfQueue(ticket)) = ticket else {
                    return Err(Error::Queue(queue_owner::Error::Identity));
                };
                Ok(ticket)
            }
            Err(htc::PrepareError::Ingress(error)) => Err(Error::Ingress(error)),
            Err(htc::PrepareError::Mapping {
                reason, retirement, ..
            }) => {
                self.unmapped = retirement;
                Err(Error::Kernel(reason))
            }
        }
    }

    #[inline(never)]
    pub(crate) fn publish<P, A>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &Authority<A>,
    ) -> Result<bool>
    where
        P: htc::Protocol,
        A: DerefMut<Target = [Slot]>,
    {
        self.check_runtime(runtime)?;
        let pending = self
            .pending
            .as_mut()
            .ok_or(Error::Queue(queue_owner::Error::Identity))?;
        let published = runtime
            .controller
            .publish_sawf_queue(runtime.hif, pending, &mut self.table, authority)
            .map_err(Error::Publish)?;
        if published {
            self.pending = None;
        }
        Ok(published)
    }

    #[inline(never)]
    pub(crate) fn cancel<P: htc::Protocol>(&mut self, runtime: &Runtime<'_, P>) -> Result<()> {
        self.check_runtime(runtime)?;
        if let Some(retirement) = self.unmapped.take() {
            if let Err(failed) = runtime
                .controller
                .cancel_sawf_queue_unmapped(&mut self.table, retirement.reservation)
            {
                let reason = failed.reason;
                self.unmapped = Some(failed);
                return Err(Error::Retirement(reason));
            }
        }
        if let Some(pending) = self.pending.as_mut() {
            runtime
                .controller
                .cancel_sawf_queue(pending, &mut self.table)
                .map_err(Error::Publish)?;
            self.pending = None;
        }
        Ok(())
    }

    /// Consume only the original ingress-stamped Event::SawfQueue value
    /// through the upper serialized policy owner.
    #[inline(never)]
    pub(crate) fn observe<A: DerefMut<Target = [Slot]>>(
        &mut self,
        classes: &mut Owner,
        authority: &Authority<A>,
        observation: queue_owner::Observation,
    ) -> Result<queue_owner::State> {
        self.check_classes(classes)?;
        self.peers.with_peers(|peers| {
            self.table
                .observe(
                    authority,
                    &mut classes.table,
                    peers.ok_or(Error::Queue(queue_owner::Error::Identity))?,
                    observation,
                )
                .map_err(Error::Queue)
        })
    }

    pub(crate) fn state(&self, binding: sawf::Binding) -> queue_owner::State {
        self.table.state(binding)
    }

    pub(crate) fn mapped(
        &self,
        binding: sawf::Binding,
        tid: wireless_ieee80211::qos::Tid,
        policy: PolicyTicket,
    ) -> Option<sawf::ClassId> {
        self.peers
            .with_peers(|peers| self.table.mapped(peers?, binding, tid, policy))
    }

    fn select_default<A: DerefMut<Target = [Slot]>>(
        &self,
        authority: &Authority<A>,
        binding: sawf::Binding,
        policy: PolicyTicket,
        metadata: wireless_ath12k::tx_bank::Packet,
    ) -> Result<queue_owner::DefaultTx> {
        let selection = self.peers.with_peers(|peers| {
            self.table
                .select_tx(
                    authority,
                    peers.ok_or(Error::Queue(queue_owner::Error::Identity))?,
                    binding,
                    policy,
                )
                .map_err(Error::Queue)
        })?;
        if metadata.tid != selection.tid().get() {
            return Err(Error::Queue(queue_owner::Error::Identity));
        }
        Ok(selection)
    }

    /// Stock default queue uses the original TID and baseline VDEV metadata.
    /// No dynamic queue or TCL class override is inferred from this report.
    #[inline(never)]
    pub(crate) fn prepare_default<'a, P, A>(
        &self,
        runtime: &'a Runtime<'_, P>,
        authority: &Authority<A>,
        binding: sawf::Binding,
        policy: PolicyTicket,
        input: &mut Option<super::super::tx_skb::Skb>,
        context: P::Metadata,
        metadata: wireless_ath12k::tx_bank::Packet,
    ) -> Result<DefaultPacket<super::super::tx_skb::Prepared<'a, P::Metadata>>>
    where
        P: htc::Protocol,
        A: DerefMut<Target = [Slot]>,
    {
        self.check_runtime(runtime)?;
        let selection = self.select_default(authority, binding, policy, metadata)?;
        let packet = runtime
            .prepare_data(
                binding.route.spec.vif,
                binding.route.link,
                input,
                context,
                metadata,
            )
            .map_err(Error::Kernel)?;
        Ok(ServicePacket {
            selection: (binding, selection),
            packet,
        })
    }

    /// The upper packet owner retains the non-clonable service receipt beside
    /// its existing accounting identity until terminal WBM/fenced retirement.
    /// Failed ring publication cannot generate a receipt.
    #[inline(never)]
    pub(crate) fn submit_default<P, A>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &Authority<A>,
        ring: u8,
        prepared: &mut DefaultPacket<super::super::tx_skb::Prepared<'_, P::Metadata>>,
        account: impl FnOnce(
            super::super::tx_skb::Charge<P::Metadata>,
            wireless_ath12k::cookie_pool::Identity,
            queue_owner::TxReceipt,
        ),
    ) -> Result<wireless_ath12k::cookie_pool::Identity>
    where
        P: htc::Protocol,
        A: DerefMut<Target = [Slot]>,
    {
        self.check_runtime(runtime)?;
        runtime
            .controller
            .with_tx_route(prepared.packet.route(), |peers| {
                let publication = self
                    .table
                    .authorize_tx(authority, peers, prepared.selection.0, prepared.selection.1)
                    .map_err(|_| EBUSY)?;
                runtime
                    .radio
                    .submit(ring, &mut prepared.packet, |charge, identity| {
                        account(charge, identity, publication.commit());
                    })
            })
            .map_err(Error::Kernel)
    }

    /// Same default-queue evidence for the entire original GSO aggregate.
    #[inline(never)]
    pub(crate) fn prepare_default_tso<'a, P, A>(
        &self,
        runtime: &'a Runtime<'_, P>,
        authority: &Authority<A>,
        binding: sawf::Binding,
        policy: PolicyTicket,
        input: &mut Option<super::super::tx_skb::Skb>,
        context: P::Metadata,
        metadata: wireless_ath12k::tx_bank::Packet,
    ) -> Result<DefaultPacket<super::super::tx_skb::PreparedTso<'a, P::Metadata>>>
    where
        P: htc::Protocol,
        A: DerefMut<Target = [Slot]>,
    {
        self.check_runtime(runtime)?;
        let selection = self.select_default(authority, binding, policy, metadata)?;
        let packet = runtime
            .prepare_data_tso(
                binding.route.spec.vif,
                binding.route.link,
                input,
                context,
                metadata,
            )
            .map_err(Error::Kernel)?;
        Ok(ServicePacket {
            selection: (binding, selection),
            packet,
        })
    }

    /// A complete TSO publication contributes one original packet receipt,
    /// not one receipt per segment. Retire only on the final aggregate.
    #[inline(never)]
    pub(crate) fn submit_default_tso<P, A>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &Authority<A>,
        ring: u8,
        prepared: &mut DefaultPacket<super::super::tx_skb::PreparedTso<'_, P::Metadata>>,
        account: impl FnOnce(
            super::super::tx_skb::Charge<P::Metadata>,
            &[wireless_ath12k::tx_owner::Submission<super::super::tx_skb::Owner<P::Metadata>>],
            queue_owner::TxReceipt,
        ),
    ) -> Result<u32>
    where
        P: htc::Protocol,
        A: DerefMut<Target = [Slot]>,
    {
        self.check_runtime(runtime)?;
        runtime
            .controller
            .with_tx_route(prepared.packet.route(), |peers| {
                let publication = self
                    .table
                    .authorize_tx(authority, peers, prepared.selection.0, prepared.selection.1)
                    .map_err(|_| EBUSY)?;
                runtime
                    .radio
                    .submit_tso(ring, &mut prepared.packet, |charge, segments| {
                        account(charge, segments, publication.commit());
                    })
            })
            .map_err(Error::Kernel)
    }

    pub(crate) fn retire_tx(
        &mut self,
        receipt: queue_owner::TxReceipt,
    ) -> core::result::Result<(), queue_owner::TxRetirementError> {
        self.table.retire_tx(receipt)
    }

    pub(crate) fn abandon_unmapped(
        &mut self,
        classes: &mut Owner,
        binding: sawf::Binding,
    ) -> Result<()> {
        self.check_classes(classes)?;
        self.peers.with_peers(|peers| {
            self.table
                .abandon_unmapped(
                    &mut classes.table,
                    peers.ok_or(Error::Queue(queue_owner::Error::Identity))?,
                    binding,
                )
                .map_err(Error::Queue)
        })
    }

    pub(crate) fn uncertain(&mut self, binding: sawf::Binding) -> Result<()> {
        self.table.uncertain(binding).map_err(Error::Queue)
    }

    pub(crate) fn close(&mut self) {
        self.table.close();
    }

    pub(crate) fn retire_fenced(&mut self, proof: &DevicesDrained<'_>) -> Result<()> {
        self.table.retire_fenced(proof).map_err(Error::Queue)?;
        self.pending = None;
        self.unmapped = None;
        Ok(())
    }
}

type DynamicTable = dynamic_owner::Table<KVVec<dynamic_owner::AssignmentSlot>>;

/// Host-owned dynamic queue slots tied to the same original peer registry,
/// firmware boot and global service-class consumer as the default path.
#[must_use = "retain through the original queue effects and producer fence"]
pub(crate) struct DynamicOwner {
    peers: peer_group::Group,
    table: DynamicTable,
}

impl DynamicOwner {
    /// Configure geometry capture before peer creation and allocate bounded
    /// assignment storage. No class association exists until assign.
    #[inline(never)]
    pub(crate) fn new<P: htc::Protocol>(
        runtime: &Runtime<'_, P>,
        identity: NonZeroU64,
        profile: dynamic_owner::Profile,
        assignments: usize,
    ) -> Result<Self> {
        let peers = runtime.controller.peers().clone();
        if runtime.controller.boot() != profile.qualification.boot
            || !peers.contains(profile.qualification.boot)
        {
            return Err(Error::Queue(queue_owner::Error::Identity));
        }
        let table = DynamicTable::new(identity, profile, peers.inventory(), slots(assignments)?)
            .map_err(Error::Queue)?;
        runtime
            .controller
            .configure_sawf_dynamic(profile)
            .map_err(|error| match error {
                htc::PrepareError::Ingress(error) => Error::Ingress(error),
                htc::PrepareError::Mapping { reason, .. } => Error::Kernel(reason),
            })?;
        Ok(Self { peers, table })
    }

    fn check_runtime<P: htc::Protocol>(&self, runtime: &Runtime<'_, P>) -> Result<()> {
        if runtime.controller.boot() != self.table.boot()
            || !self.peers.same_group(runtime.controller.peers())
        {
            return Err(Error::Queue(queue_owner::Error::Identity));
        }
        Ok(())
    }

    fn check_classes(&self, classes: &Owner) -> Result<()> {
        if classes.table.boot() != self.table.boot() || !self.peers.same_group(&classes.peers) {
            return Err(Error::Queue(queue_owner::Error::Identity));
        }
        Ok(())
    }

    #[inline(never)]
    pub(crate) fn assign<A: DerefMut<Target = [Slot]>>(
        &mut self,
        classes: &mut Owner,
        authority: &Authority<A>,
        binding: sawf::Binding,
        operation: Operation,
        consumer: class_owner::Consumer,
    ) -> Result<dynamic_owner::Assignment> {
        self.check_classes(classes)?;
        self.peers.with_peers(|peers| {
            self.table
                .assign(
                    authority,
                    &mut classes.table,
                    peers.ok_or(Error::Queue(queue_owner::Error::Identity))?,
                    binding,
                    operation,
                    consumer,
                )
                .map_err(Error::Queue)
        })
    }

    #[inline(never)]
    pub(crate) fn release<A: DerefMut<Target = [Slot]>>(
        &mut self,
        classes: &mut Owner,
        authority: &Authority<A>,
        operation: Operation,
        assignment: dynamic_owner::Assignment,
    ) -> Result<()> {
        self.check_classes(classes)?;
        self.peers.with_peers(|peers| {
            self.table
                .release(
                    authority,
                    &mut classes.table,
                    peers.ok_or(Error::Queue(queue_owner::Error::Identity))?,
                    operation,
                    assignment,
                )
                .map_err(Error::Queue)
        })
    }

    fn select<A: DerefMut<Target = [Slot]>>(
        &self,
        authority: &Authority<A>,
        assignment: dynamic_owner::Assignment,
        metadata: wireless_ath12k::tx_bank::Packet,
    ) -> Result<dynamic_owner::Selection> {
        let selection = self.peers.with_peers(|peers| {
            self.table
                .select(
                    authority,
                    peers.ok_or(Error::Queue(queue_owner::Error::Identity))?,
                    assignment,
                )
                .map_err(Error::Queue)
        })?;
        if metadata.tid != selection.tid().get() {
            return Err(Error::Queue(queue_owner::Error::Identity));
        }
        Ok(selection)
    }

    #[inline(never)]
    pub(crate) fn prepare<'a, P, A>(
        &self,
        runtime: &'a Runtime<'_, P>,
        authority: &Authority<A>,
        assignment: dynamic_owner::Assignment,
        target: transport::VifTarget,
        input: &mut Option<super::super::tx_skb::Skb>,
        context: P::Metadata,
        metadata: wireless_ath12k::tx_bank::Packet,
    ) -> Result<DynamicPacket<super::super::tx_skb::Prepared<'a, P::Metadata>>>
    where
        P: htc::Protocol,
        A: DerefMut<Target = [Slot]>,
    {
        self.check_runtime(runtime)?;
        let selection = self.select(authority, assignment, metadata)?;
        let (_, link, _) = selection.route();
        let route = runtime
            .controller
            .tx_route(target, link)
            .map_err(Error::Kernel)?;
        let packet = runtime
            .radio
            .prepare(input, context, route, metadata, Some(selection))
            .map_err(Error::Kernel)?;
        Ok(ServicePacket { selection, packet })
    }

    #[inline(never)]
    pub(crate) fn submit<P, A>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &Authority<A>,
        ring: u8,
        prepared: &mut DynamicPacket<super::super::tx_skb::Prepared<'_, P::Metadata>>,
        account: impl FnOnce(
            super::super::tx_skb::Charge<P::Metadata>,
            wireless_ath12k::cookie_pool::Identity,
            dynamic_owner::TxReceipt,
        ),
    ) -> Result<wireless_ath12k::cookie_pool::Identity>
    where
        P: htc::Protocol,
        A: DerefMut<Target = [Slot]>,
    {
        self.check_runtime(runtime)?;
        runtime
            .controller
            .with_tx_route(prepared.packet.route(), |peers| {
                let publication = self
                    .table
                    .authorize_tx(authority, peers, prepared.selection)
                    .map_err(|_| EBUSY)?;
                runtime
                    .radio
                    .submit(ring, &mut prepared.packet, |charge, identity| {
                        account(charge, identity, publication.commit())
                    })
            })
            .map_err(Error::Kernel)
    }

    #[inline(never)]
    pub(crate) fn prepare_tso<'a, P, A>(
        &self,
        runtime: &'a Runtime<'_, P>,
        authority: &Authority<A>,
        assignment: dynamic_owner::Assignment,
        target: transport::VifTarget,
        input: &mut Option<super::super::tx_skb::Skb>,
        context: P::Metadata,
        metadata: wireless_ath12k::tx_bank::Packet,
    ) -> Result<DynamicPacket<super::super::tx_skb::PreparedTso<'a, P::Metadata>>>
    where
        P: htc::Protocol,
        A: DerefMut<Target = [Slot]>,
    {
        self.check_runtime(runtime)?;
        let selection = self.select(authority, assignment, metadata)?;
        let (_, link, _) = selection.route();
        let route = runtime
            .controller
            .tx_route(target, link)
            .map_err(Error::Kernel)?;
        let packet = runtime
            .radio
            .prepare_tso(input, context, route, metadata, Some(selection))
            .map_err(Error::Kernel)?;
        Ok(ServicePacket { selection, packet })
    }

    #[inline(never)]
    pub(crate) fn submit_tso<P, A>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &Authority<A>,
        ring: u8,
        prepared: &mut DynamicPacket<super::super::tx_skb::PreparedTso<'_, P::Metadata>>,
        account: impl FnOnce(
            super::super::tx_skb::Charge<P::Metadata>,
            &[wireless_ath12k::tx_owner::Submission<super::super::tx_skb::Owner<P::Metadata>>],
            dynamic_owner::TxReceipt,
        ),
    ) -> Result<u32>
    where
        P: htc::Protocol,
        A: DerefMut<Target = [Slot]>,
    {
        self.check_runtime(runtime)?;
        runtime
            .controller
            .with_tx_route(prepared.packet.route(), |peers| {
                let publication = self
                    .table
                    .authorize_tx(authority, peers, prepared.selection)
                    .map_err(|_| EBUSY)?;
                runtime
                    .radio
                    .submit_tso(ring, &mut prepared.packet, |charge, segments| {
                        account(charge, segments, publication.commit())
                    })
            })
            .map_err(Error::Kernel)
    }

    pub(crate) fn retire_tx(
        &mut self,
        receipt: dynamic_owner::TxReceipt,
    ) -> core::result::Result<(), dynamic_owner::TxRetirementError> {
        self.table.retire_tx(receipt)
    }

    pub(crate) fn close(&mut self) {
        self.table.close();
    }

    pub(crate) fn retire_fenced(&mut self, proof: &DevicesDrained<'_>) -> Result<()> {
        self.table.retire_fenced(proof).map_err(Error::Queue)
    }
}
