// SPDX-License-Identifier: GPL-2.0-only
//! Process-context single-link peer ownership over the actual WMI/HTT lane.
//! The frontend holds its original shared MAC peer and VDEV serialization.
//! Do not wait for firmware, or acquire a process lock, inside group ingress.

#[path = "data_peer/ba.rs"]
pub(crate) mod ba;
#[path = "data_peer/disassociation.rs"]
mod disassociation;
#[path = "data_peer/recovery.rs"]
mod recovery;

use kernel::prelude::*;
use wireless_ath12k::{
    peer::{self, Command, Phase, Resolved, Single, Snapshot, Ticket},
    reo,
    transport::{self, BootIdentity, RetirementError},
    wmi_assoc::Association,
    wmi_peer::Kind,
};
use wireless_cfg80211::inventory::{ProfileSource, Registry, capability::Role};

use super::{ce, data_vdev::Binding, hif_start::Runtime, htc, monitor_control::now_ms};

const RESPONSE_MS: u64 = 5_000;
const RETRY_MS: u64 = 10;

/// An AP's firmware self peer does not undergo a remote association.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Purpose {
    ApSelf,
    Remote,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Progress {
    Again,
    Wait { retry_ms: u64 },
    Response { deadline_ms: u64 },
    Mapped,
    Associated,
    Disassociated,
    Live,
    Drain,
    Retire,
    Retired,
}

fn retry() -> Progress {
    Progress::Wait {
        retry_ms: now_ms().saturating_add(RETRY_MS),
    }
}

/// The AP's exact local firmware self-peer reservation. AP channel
/// activation must wait for its original HTT map, not just CE completion.
#[derive(Clone, Copy)]
pub(crate) struct ApSelf {
    binding: Binding,
    single: Single,
    queues: wireless_ath12k::reo_peer::Ready,
}

impl ApSelf {
    pub(crate) const fn identity(self) -> Single {
        self.single
    }

    pub(crate) fn matches(self, binding: Binding) -> bool {
        self.binding == binding
    }

    pub(crate) fn validate<P: htc::Protocol>(&self, runtime: &Runtime<'_, P>) -> Result {
        if runtime.controller.boot() != self.binding.target().radio.boot {
            return Err(EINVAL);
        }
        runtime.controller.peers().with_peers(|peers| {
            let peers = peers.ok_or(ENODEV)?;
            let peer = peers.mapped_link(self.single.link()).map_err(|_| EBUSY)?;
            if peer.station != self.single.station()
                || peer.spec.vif != self.binding.target()
                || peer.spec.address != self.binding.address()
                || peers.snapshot(self.single.link()).map_err(|_| EIO)?.busy
            {
                return Err(EINVAL);
            }
            runtime.lookup.validate_peer(peers, self.queues)
        })
    }
}

/// Retain the exact shared VDEV and physical peer until retirement.
/// Association parameters are borrowed only during encoding; the original
/// MAC owner must retain the association intent through terminal evidence.
#[must_use = "retain through peer deletion or original fenced recovery"]
pub(crate) struct Owner {
    binding: Binding,
    single: Single,
    delivered: peer::DeletionReceipts,
    boot: BootIdentity,
    purpose: Purpose,
    scratch: KVVec<u8>,
    mapped: Option<htc::Pending>,
    unmapped: Option<RetirementError>,
    awaiting: Option<(Ticket, u64)>,
    queues: Option<KBox<ce::ReoArena>>,
    key: Option<KBox<super::data_key::Owner>>,
    ba: Option<ba::Pending>,
    closing: bool,
    disassociating: bool,
    drained: bool,
    retired: bool,
}

impl Owner {
    #[inline(never)]
    pub(crate) fn reserve<P: htc::Protocol, I: ProfileSource>(
        runtime: &Runtime<'_, P>,
        registry: &Registry<'_, I>,
        binding: Binding,
        address: [u8; 6],
        purpose: Purpose,
    ) -> Result<KBox<Self>> {
        binding.configured(runtime, registry)?;
        if (purpose == Purpose::ApSelf)
            != (binding.role() == Role::Ap && address == binding.address())
            || address[0] & 1 != 0
            || address == [0; 6]
            || (purpose == Purpose::Remote && address == binding.address())
        {
            return Err(EINVAL);
        }
        let ready = runtime
            .controller
            .radio_ready()
            .map_err(|_| EIO)?
            .ok_or(ENODEV)?;
        let boot = ready.radio().boot;
        if ready.radio() != binding.target().radio {
            return Err(EINVAL);
        }
        let hardware_link = u8::try_from(ready.plan().radio().hw_link()).map_err(|_| EINVAL)?;
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let mut scratch = KVVec::with_capacity(wireless_ath12k::wmi_assoc::MAX_BYTES, GFP_KERNEL)?;
        scratch.resize(wireless_ath12k::wmi_assoc::MAX_BYTES, 0, GFP_KERNEL)?;
        let single = runtime.controller.peers().with_peers(|peers| {
            let peers = peers.ok_or(ENODEV)?;
            let device = peers.device_for_boot(boot).map_err(|_| ENODEV)?;
            peers
                .reserve_single(peer::LinkSpec {
                    device,
                    // One host-local pdev per Wave 7 physical device.
                    pdev: 0,
                    hardware_link,
                    logical_link: 0,
                    ieee_link: 0,
                    vif: binding.target(),
                    address,
                })
                .map_err(|error| match error {
                    peer::Error::Full => ENOSPC,
                    peer::Error::Duplicate => EEXIST,
                    _ => EINVAL,
                })
        })?;
        Ok(storage.write(Self {
            binding,
            single,
            delivered: peer::DeletionReceipts::new(single.link()),
            boot,
            purpose,
            scratch,
            mapped: None,
            unmapped: None,
            awaiting: None,
            queues: None,
            key: None,
            ba: None,
            closing: false,
            disassociating: false,
            drained: false,
            retired: false,
        }))
    }

    pub(crate) const fn identity(&self) -> Single {
        self.single
    }

    pub(crate) fn delivered_deletion(&mut self, receipt: peer::Receipt) -> Result {
        self.delivered.record(receipt).map_err(|_| EINVAL)
    }

    /// The original physical peer is not undergoing a control/key change.
    /// The caller retains the shared control serialization until the
    /// producer update; tx_route additionally checks the actual live map.
    pub(crate) fn tx_identity(&self, binding: Binding) -> Result<Single> {
        self.tx_identity_for(binding, Purpose::Remote)
    }

    pub(crate) fn group_tx_identity(&self, binding: Binding) -> Result<Single> {
        self.tx_identity_for(binding, Purpose::ApSelf)
    }

    fn tx_identity_for(&self, binding: Binding, purpose: Purpose) -> Result<Single> {
        if self.binding != binding || self.purpose != purpose {
            return Err(EINVAL);
        }
        if self.closing
            || self.disassociating
            || self.drained
            || self.retired
            || self.key.is_some()
            || self.mapped.is_some()
            || self.unmapped.is_some()
            || self.awaiting.is_some()
        {
            return Err(EBUSY);
        }
        Ok(self.single)
    }

    pub(crate) fn ap_self(&self) -> Result<ApSelf> {
        if self.purpose != Purpose::ApSelf || self.closing || self.retired {
            return Err(EINVAL);
        }
        Ok(ApSelf {
            binding: self.binding,
            single: self.single,
            queues: self
                .queues
                .as_deref()
                .ok_or(EBUSY)?
                .witness()
                .map_err(|_| EBUSY)?,
        })
    }

    fn check_boot<P: htc::Protocol>(&self, runtime: &Runtime<'_, P>) -> Result {
        if runtime.controller.boot() != self.boot {
            return Err(EINVAL);
        }
        Ok(())
    }

    fn with_peer<P: htc::Protocol, T>(
        &self,
        runtime: &Runtime<'_, P>,
        action: impl FnOnce(&mut peer::Registry<'_>) -> core::result::Result<T, peer::Error>,
    ) -> Result<T> {
        self.check_boot(runtime)?;
        runtime.controller.peers().with_peers(|peers| {
            let peers = peers.ok_or(ENODEV)?;
            if peers.target(self.single.link()).map_err(|_| ENODEV)?.vif != self.binding.target() {
                return Err(EINVAL);
            }
            action(peers).map_err(|error| match error {
                peer::Error::Busy | peer::Error::WrongPhase => EBUSY,
                _ => EIO,
            })
        })
    }

    fn snapshot<P: htc::Protocol>(&self, runtime: &Runtime<'_, P>) -> Result<Snapshot> {
        self.with_peer(runtime, |peers| peers.snapshot_after(self.delivered))
    }

    /// Access the actual firmware map before admitting data. The caller
    /// installs and retains the original REO/packet owners using this map.
    pub(crate) fn mapped<P: htc::Protocol>(&self, runtime: &Runtime<'_, P>) -> Result<Resolved> {
        if self.closing {
            return Err(EBUSY);
        }
        self.with_peer(runtime, |peers| peers.mapped_link(self.single.link()))
    }

    /// Close upper admission before calling; subsequent advance cancels
    /// unpublished opening work. Retain the firmware peer lookup while
    /// the original key-removal commands and dependent queues drain.
    pub(crate) fn close(&mut self) {
        self.closing = true;
        self.disassociating = false;
    }

    fn cancel_unmapped<P: htc::Protocol>(&mut self, runtime: &Runtime<'_, P>) -> Result {
        if let Some(retirement) = self.unmapped.take()
            && let Err(failed) = runtime.controller.cancel_unmapped(retirement.reservation)
        {
            self.unmapped = Some(failed);
            return Err(EIO);
        }
        Ok(())
    }

    fn publish<P: htc::Protocol>(&mut self, runtime: &Runtime<'_, P>) -> Result<Progress> {
        let pending = self.mapped.as_mut().ok_or(EINVAL)?;
        let Some(htc::Ticket::Peer(ticket)) = pending.ticket() else {
            return Err(EINVAL);
        };
        // Closing cancels opening work but must continue a deletion.
        // DeletePending is committed before the deletion command is prepared.
        let deleting = ticket.operation() == peer::Operation::Delete;
        if self.closing && !deleting {
            runtime.controller.cancel(pending).map_err(|_| EIO)?;
            self.mapped = None;
            return Ok(Progress::Again);
        }
        if !runtime
            .controller
            .publish(runtime.hif, pending)
            .map_err(|_| EIO)?
        {
            return Ok(retry());
        }
        self.mapped = None;
        if ticket.operation() != peer::Operation::DefaultRouting {
            self.awaiting = Some((ticket, now_ms().saturating_add(RESPONSE_MS)));
        }
        Ok(Progress::Again)
    }

    fn prepare<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        command: Command<'_>,
    ) -> Result<Progress> {
        match runtime.controller.prepare_peer(command, &mut self.scratch) {
            Ok(pending) => {
                self.mapped = Some(pending);
                Ok(Progress::Again)
            }
            Err(htc::PrepareError::Mapping {
                reason, retirement, ..
            }) => {
                self.unmapped = retirement;
                Err(reason)
            }
            Err(htc::PrepareError::Ingress(wireless_ath12k::htc_ingress::Error::Transport(
                transport::Error::NoCredits { .. }
                | transport::Error::Peer(peer::Error::Busy)
                | transport::Error::Key(wireless_ath12k::key_program::Error::Wmi(
                    wireless_ath12k::wmi_key::Error::Busy,
                )),
            ))) => Ok(retry()),
            Err(_) => Err(EIO),
        }
    }

    /// Advance the original operation, never infer acknowledgement from CE
    /// completion. Supply association intent only for a remote mapped peer.
    pub(crate) fn advance<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &mut Runtime<'_, P>,
        registry: &Registry<'_, I>,
        association: Option<&Association<'_>>,
    ) -> Result<Progress> {
        self.check_boot(runtime)?;
        if self.retired {
            return Ok(Progress::Retired);
        }
        if !self.closing {
            self.binding.configured(runtime, registry)?;
        }
        if self.unmapped.is_some() {
            self.cancel_unmapped(runtime)?;
            return Ok(Progress::Again);
        }
        if self.mapped.is_some() {
            return self.publish(runtime);
        }
        let state = self.snapshot(runtime)?;
        if let Some((ticket, deadline_ms)) = self.awaiting {
            if state.awaiting == Some(ticket) {
                if now_ms() < deadline_ms {
                    return Ok(Progress::Response { deadline_ms });
                }
                if runtime
                    .controller
                    .peer_timeout_if_pending(ticket)
                    .map_err(|_| EIO)?
                {
                    return Err(ETIMEDOUT);
                }
                return Ok(Progress::Again);
            }
            self.awaiting = None;
        }
        if state.phase == Phase::Faulted {
            return Err(EIO);
        }
        if state.busy {
            return Ok(retry());
        }
        if self.key.is_some() || self.ba.is_some() {
            return Ok(retry());
        }
        if self.closing {
            return self.advance_close(runtime, state);
        }
        if self.disassociating {
            return self.advance_disassociation(runtime, state);
        }
        match state.phase {
            Phase::Reserved => self.prepare(
                runtime,
                Command::Create {
                    link: self.single.link(),
                    kind: Kind::Default,
                },
            ),
            Phase::Mapped => {
                if self.purpose == Purpose::Remote
                    && state.default_routing == peer::ReceiveRoute::Unconfigured
                {
                    return self.prepare(runtime, Command::DefaultRouting(self.single.link()));
                }
                if self.queues.is_none() {
                    self.queues = Some(runtime.prepare_reo(self.single.link())?);
                    return Ok(Progress::Again);
                }
                if runtime.install_reo(self.queues.as_deref_mut().ok_or(EIO)?)? {
                    return Ok(Progress::Again);
                }
                if self.purpose == Purpose::ApSelf {
                    return Ok(Progress::Mapped);
                }
                if state.associated {
                    return Ok(Progress::Associated);
                }
                if let Some(parameters) = association {
                    self.prepare(
                        runtime,
                        Command::Associate {
                            link: self.single.link(),
                            parameters,
                        },
                    )
                } else {
                    Ok(Progress::Mapped)
                }
            }
            Phase::Live => Ok(Progress::Live),
            Phase::Creating => Ok(retry()),
            _ => Err(EIO),
        }
    }

    fn advance_close<P: htc::Protocol>(
        &mut self,
        runtime: &mut Runtime<'_, P>,
        state: Snapshot,
    ) -> Result<Progress> {
        match state.phase {
            Phase::Reserved | Phase::Unmapped if state.retirable => {
                if self.queues.is_some() {
                    return Err(EIO);
                }
                Ok(Progress::Retire)
            }
            Phase::Mapped | Phase::Live if !self.drained => Ok(Progress::Drain),
            Phase::Mapped | Phase::Live => {
                if let Some(progress) = self.retire_queues(runtime)? {
                    return Ok(progress);
                }
                runtime
                    .controller
                    .begin_peer_delete(self.single.link(), self.binding.target())?;
                Ok(Progress::Again)
            }
            Phase::DeletePending if self.drained => {
                self.prepare(runtime, Command::Delete(self.single.link()))
            }
            Phase::DeletePending => Err(EIO),
            Phase::Creating | Phase::Deleting | Phase::Unmapped => Ok(retry()),
            _ => Err(EIO),
        }
    }

    /// Enable datapath resolution only after the actual hardware queues and
    /// original upper MAC peer have been prepared.
    ///
    /// # Safety
    /// The caller holds the original shared peer and RF/key/queue ownership;
    /// all necessary RX mappings are published and retained through drain.
    pub(crate) unsafe fn activate<P: htc::Protocol, I: ProfileSource>(
        &self,
        runtime: &Runtime<'_, P>,
        registry: &Registry<'_, I>,
        expected: Resolved,
    ) -> Result {
        if self.closing || self.disassociating {
            return Err(EBUSY);
        }
        self.binding.configured(runtime, registry)?;
        self.with_peer(runtime, |peers| {
            if peers.mapped_link(self.single.link())? != expected
                || (self.purpose == Purpose::Remote && !peers.associated(self.single.link())?)
            {
                return Err(peer::Error::WrongPhase);
            }
            runtime
                .lookup
                .ready_peer(
                    peers,
                    self.queues.as_deref().ok_or(peer::Error::WrongPhase)?,
                )
                .map_err(|_| peer::Error::WrongPhase)?;
            peers.activate(self.single.link())
        })
    }

    /// Publish the self-peer map once its original BSS/group owner exists.
    ///
    /// # Safety
    /// The caller retains the original group scheduler, keys, and RX
    /// mappings until the complete physical producer fence.
    pub(crate) unsafe fn activate_ap_self<P: htc::Protocol, I: ProfileSource>(
        &self,
        runtime: &Runtime<'_, P>,
        registry: &Registry<'_, I>,
    ) -> Result {
        if self.purpose != Purpose::ApSelf {
            return Err(EINVAL);
        }
        let expected = self.mapped(runtime)?;
        if self.snapshot(runtime)?.phase == Phase::Live {
            self.binding.configured(runtime, registry)?;
            return self.ap_self()?.validate(runtime);
        }
        // SAFETY: the original self-peer upper owners are retained by caller.
        unsafe { self.activate(runtime, registry, expected) }
    }

    /// Acknowledge actual queue, key and packet producer drainage. Key
    /// removal still requires the live firmware map, so this precedes
    /// begin_delete rather than attempting key commands after invalidation.
    ///
    /// # Safety
    /// Upper admission is closed and all dependent producers have joined.
    /// No new dependent owners may appear after this proof.
    pub(crate) unsafe fn drained<P: htc::Protocol>(&mut self, runtime: &Runtime<'_, P>) -> Result {
        if !(self.closing || self.disassociating)
            || self.key.is_some()
            || self.ba.is_some()
            || !matches!(self.snapshot(runtime)?.phase, Phase::Mapped | Phase::Live)
            || self.mapped.is_some()
            || self.unmapped.is_some()
            || self.awaiting.is_some()
        {
            return Err(EBUSY);
        }
        // A retained TWT result still needs the original live peer. Do
        // not close the hardware queue owners before that join.
        runtime
            .controller
            .check_peer_twt_drained(self.single.link(), self.binding.target())?;
        if self.disassociating && !self.drained {
            self.with_peer(runtime, |peers| peers.disassociate_drained(self.single))?;
        }
        if let Some(queues) = self.queues.as_deref_mut() {
            queues.close();
        }
        self.drained = true;
        Ok(())
    }

    /// Claim one original MAC key operation against the actual installed
    /// queue inventory. No new traffic may enter until finalization.
    ///
    /// # Safety
    /// The caller holds the shared MAC gate closed and all dependent
    /// TX, RX, key and queue users are drained for the entire operation.
    pub(crate) unsafe fn begin_key<P: htc::Protocol, K>(
        &mut self,
        runtime: &Runtime<'_, P>,
        keys: &mut wireless_mac80211::rx_security::Keys<K>,
        operation: wireless_mac80211::rx_security::Operation,
    ) -> Result {
        use wireless_mac80211::rx_security::{Phase, Scope};
        self.check_boot(runtime)?;
        if self.key.is_some()
            || self.ba.is_some()
            || self.drained
            || self.retired
            || self.mapped.is_some()
            || self.unmapped.is_some()
            || self.awaiting.is_some()
            || self.snapshot(runtime)?.phase != peer::Phase::Live
            || ((self.closing || self.disassociating)
                && keys.programming(operation).map_err(|_| EINVAL)?.0 != Phase::Removing)
            || (self.purpose == Purpose::ApSelf
                && matches!(operation.identity().scope, Scope::Pairwise { .. }))
        {
            return Err(EBUSY);
        }
        self.key = Some(super::data_key::Owner::begin(
            runtime,
            self.single,
            self.queues.as_deref().ok_or(ENODEV)?,
            keys,
            operation,
        )?);
        Ok(())
    }

    /// Drive the same key owner through the real firmware and REO rings.
    pub(crate) fn advance_key<P: htc::Protocol, K: AsRef<[u8]>>(
        &mut self,
        runtime: &Runtime<'_, P>,
        keys: &mut wireless_mac80211::rx_security::Keys<K>,
    ) -> Result<super::data_key::Progress> {
        self.check_boot(runtime)?;
        let result = self.key.as_deref_mut().ok_or(ENODEV)?.advance(
            runtime,
            self.queues.as_deref_mut().ok_or(ENODEV)?,
            keys,
        )?;
        if let super::data_key::Progress::Finished(outcome) = result {
            self.key = None;
            if outcome == wireless_mac80211::rx_security::Outcome::Unknown {
                self.closing = true;
            }
        }
        Ok(result)
    }

    pub(crate) fn abort_key(&mut self) -> Result {
        self.key.as_deref_mut().ok_or(ENODEV)?.abort();
        Ok(())
    }

    /// Route an exact WMI receipt to the retained key transaction. A
    /// firmware peer number or MAC address is not a transaction identity.
    pub(crate) fn expects_key(&self, receipt: wireless_ath12k::wmi_key::Receipt) -> bool {
        self.key
            .as_deref()
            .is_some_and(|key| key.expects_wmi(receipt))
    }

    pub(crate) fn key_complete(&mut self, receipt: wireless_ath12k::wmi_key::Receipt) -> Result {
        self.key.as_deref_mut().ok_or(ENODEV)?.wmi_complete(receipt)
    }

    pub(crate) fn fail_key_fenced<K>(
        &mut self,
        proof: &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
        keys: &mut wireless_mac80211::rx_security::Keys<K>,
    ) -> Result {
        if !proof.quiesced().contains(self.boot) {
            return Err(EINVAL);
        }
        if let Some(key) = self.key.as_deref_mut() {
            key.fail_fenced(proof.quiesced(), keys)?;
            self.key = None;
        }
        self.closing = true;
        Ok(())
    }

    /// Original installed queue for the shared receive owner.
    pub(crate) fn queue(&self, tid: reo::Tid) -> Option<&reo::Queue<()>> {
        if self.closing || self.disassociating || self.key.is_some() {
            return None;
        }
        self.queues
            .as_deref()?
            .queue(tid)
            .filter(|queue| queue.state() == reo::State::Live)
    }

    pub(crate) fn owns_reo(&self, allocation: reo::AllocationId) -> bool {
        allocation.boot == self.boot
            && self
                .queues
                .as_ref()
                .is_some_and(|arena| arena.allocation_tid(allocation).is_some())
    }

    /// Process an original retirement status after the NAPI callback
    /// transferred it to the process owner. Key transitions use their
    /// separate correlated key transaction.
    pub(crate) fn reo_complete(&mut self, completion: &reo::Completion<reo::Ticket>) -> Result {
        if matches!(
            completion.owner.operation(),
            reo::Operation::ConfigureReplay { .. }
        ) {
            return self
                .key
                .as_deref_mut()
                .ok_or(ENODEV)?
                .reo_complete(self.queues.as_deref_mut().ok_or(ENODEV)?, completion);
        }
        if matches!(
            completion.owner.operation(),
            reo::Operation::ConfigureBlockAck { .. } | reo::Operation::ObserveBlockAck { .. }
        ) {
            return self.ba_complete(completion);
        }
        if !self.drained {
            return Err(EBUSY);
        }
        self.queues
            .as_deref_mut()
            .ok_or(ENODEV)?
            .complete(completion, now_ms())
            .map_err(|_| EINVAL)
    }

    /// Both firmware deletion acknowledgements and ordered drainage precede
    /// release of the station/link IDs.
    ///
    /// # Safety
    /// All attached queues, packets, readers and non-deletion events are
    /// drained. Detached cache flushes retain their own allocations. The
    /// registry checks deferred deletion receipts at the point of release.
    pub(crate) unsafe fn release_drained<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> Result {
        if self.retired {
            return Ok(());
        }
        if !self.closing
            || self.mapped.is_some()
            || self.unmapped.is_some()
            || self.awaiting.is_some()
            || self.queues.is_some()
        {
            return Err(EBUSY);
        }
        self.with_peer(runtime, |peers| {
            if !peers.snapshot_after(self.delivered)?.retirable {
                return Err(peer::Error::Busy);
            }
            peers.retire_single_drained(self.single)
        })?;
        self.retired = true;
        Ok(())
    }

    /// Retire the frontend token after exact device drainage. Group recovery
    /// owns physical peer registry retirement and retained DMA allocations.
    pub(crate) fn retire_fenced(
        &mut self,
        proof: &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    ) -> Result {
        if !proof.quiesced().contains(self.boot) || self.key.is_some() {
            return Err(EINVAL);
        }
        self.mapped = None;
        self.unmapped = None;
        self.awaiting = None;
        self.ba = None;
        if let Some(queues) = self.queues.as_deref_mut() {
            drop(
                queues
                    .reclaim_quiesced(proof.quiesced())
                    .map_err(|_| EINVAL)?,
            );
            self.queues = None;
        }
        self.retired = true;
        Ok(())
    }
}
