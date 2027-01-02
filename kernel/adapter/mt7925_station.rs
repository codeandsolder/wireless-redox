// SPDX-License-Identifier: GPL-2.0-only
//! Device-wide station control owner; status storage uses the same identities.
//!
//! The registry lock is never held across an MCU transaction or callback.
//! Caller serializes control operations and quiesces packet ownership before
//! beginning update/removal. RX resolves only active records.

use core::num::NonZeroU64;
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_mt7925::{
    boot, cnm_residency, control, dma_link, filter, key, regulatory,
    session::Epoch,
    station::{self, Operation, Outcome, Phase, Record, Registry, Ticket},
    status::{self, Station},
    transport::Observation,
};

use wireless_mac80211::rx_security::{self, Keys};

use super::{
    mt7925::ReceiveSink,
    mt7925_cqm::{self, EventsFor},
    mt7925_inbox::{Events, Mailbox},
    mt7925_service::Engine,
    mt7925_setup::Context,
    mt7925_status::{Delivery, StationFence, StatusService},
    streaming,
};

#[derive(Debug)]
pub(crate) enum Failure {
    Registry(station::Error),
    Status(status::Error),
    Kernel(Error),
    Control(control::Error),
    Filter(filter::Error),
    ReceiveFilter(super::mt7925_setup::Failure),
    Regulatory(regulatory::Error),
    Hardware(boot::Error<Error>),
    Firmware(control::Failure<dma_link::Error<Error, Error>>),
    Key(key::Error),
    KeyFirmware(key::Failure<dma_link::Error<Error, Error>>),
}

impl From<station::Error> for Failure {
    fn from(error: station::Error) -> Self {
        Self::Registry(error)
    }
}
impl From<status::Error> for Failure {
    fn from(error: status::Error) -> Self {
        Self::Status(error)
    }
}

#[pin_data]
pub(crate) struct Stations<T: Send + 'static, C: Delivery<T>> {
    status: Arc<StatusService<T, C>>,
    #[pin]
    registry: Mutex<KBox<Registry>>,
    #[pin]
    cnm: Mutex<KBox<cnm_residency::Owner>>,
    #[pin]
    operation: Mutex<()>,
}

impl<T: Send + 'static, C: Delivery<T>> Stations<T, C> {
    #[inline(never)]
    pub(crate) fn allocate(epoch: Epoch, status: Arc<StatusService<T, C>>) -> Result<Arc<Self>> {
        if status.epoch() != epoch {
            return Err(EINVAL);
        }
        let registry = KBox::new_uninit(GFP_KERNEL)?.write(Registry::new(epoch));
        let cnm = KBox::new_uninit(GFP_KERNEL)?
            .write(cnm_residency::Owner::new(epoch, Mailbox::clock(epoch)));
        Arc::pin_init(
            pin_init!(Self {
                status,
                operation <- kernel::new_mutex!((), "mt7925-station-operation"),
                registry <- kernel::new_mutex!(registry, "mt7925-stations"),
                cnm <- kernel::new_mutex!(cnm, "mt7925-cnm"),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) fn reserve_global(&self) -> core::result::Result<Station, Failure> {
        let _operation = self.operation.lock();
        Ok(self.registry.lock().reserve_global()?)
    }

    pub(crate) fn reserve_interface(&self) -> core::result::Result<Station, Failure> {
        let _operation = self.operation.lock();
        Ok(self.registry.lock().reserve_interface()?)
    }

    pub(crate) fn reserve_broadcast(
        &self,
        interface: Station,
    ) -> core::result::Result<Station, Failure> {
        let _operation = self.operation.lock();
        Ok(self.registry.lock().reserve_broadcast(interface)?)
    }

    pub(crate) fn reserve_peer(
        &self,
        interface: Station,
        peer: NonZeroU64,
        link: u8,
        lifetime: NonZeroU64,
    ) -> core::result::Result<Station, Failure> {
        let _operation = self.operation.lock();
        Ok(self
            .registry
            .lock()
            .reserve_peer(interface, peer, link, lifetime)?)
    }

    pub(crate) fn cancel(&self, station: Station) -> core::result::Result<(), Failure> {
        let _operation = self.operation.lock();
        Ok(self.registry.lock().cancel(station)?)
    }

    pub(crate) fn active(&self, epoch: Epoch, wlan: u16) -> Option<Record> {
        self.registry.lock().active(epoch, wlan)
    }

    pub(crate) fn close(&self, station: Station) -> core::result::Result<(), Failure> {
        let _operation = self.operation.lock();
        let mut registry = self.registry.lock();
        registry.close(station)?;
        // Both admission gates are now closed under registry -> status lock
        // order. Existing tokens/status callbacks can still retire.
        self.status.close_station(station)?;
        Ok(())
    }

    /// All original TX status owners of this closed WCID have returned.
    /// This does not qualify late physical RX/TXS producer exclusion.
    pub(crate) fn check_retirement_idle(
        &self,
        station: Station,
    ) -> core::result::Result<(), Failure> {
        let _operation = self.operation.lock();
        self.status.quiesced(station)?;
        Ok(())
    }

    /// Reserve a firmware operation; the returned ticket does not borrow
    /// the registry. Never hold this lock while waiting for firmware.
    pub(crate) fn begin(
        &self,
        station: Station,
        operation: Operation,
    ) -> core::result::Result<Ticket, Failure> {
        let _operation = self.operation.lock();
        let mut registry = self.registry.lock();
        match operation {
            Operation::Install => {}
            Operation::Update => self.status.quiesced(station)?,
            Operation::Remove => {
                for member in registry.removal_dependencies(station)? {
                    self.status.quiesced(member)?;
                }
            }
        }
        Ok(registry.begin(station, operation)?)
    }

    /// Reserve a disconnected BASIC restoration after the caller has
    /// excluded and joined every original physical event producer.
    pub(crate) fn begin_restore_client(
        &self,
        interface: Station,
    ) -> core::result::Result<Ticket, Failure> {
        let _operation = self.operation.lock();
        let mut registry = self.registry.lock();
        let broadcast = registry
            .tx_bss_ref(interface)?
            .ok_or(station::Error::Phase)?
            .broadcast;
        self.status.quiesced(interface)?;
        if broadcast != interface {
            self.status.quiesced(broadcast)?;
        }
        Ok(registry.begin_restore_client(interface)?)
    }

    /// Reserve the original active pre-key peer without recycling its
    /// status or link owner. All physical publication remains serialized
    /// by the Port and station-operation gate.
    #[inline(never)]
    pub(crate) fn begin_advance(
        &self,
        station: Station,
        next: control::StationState,
    ) -> core::result::Result<Ticket, Failure> {
        let _operation = self.operation.lock();
        if !self.status.all_idle() {
            return Err(Failure::Kernel(EBUSY));
        }
        Ok(self.registry.lock().begin_advance(station, next)?)
    }

    pub(super) fn begin_interface(
        &self,
        station: Station,
        operation: Operation,
        alias: Option<Station>,
    ) -> core::result::Result<Ticket, Failure> {
        let _operation = self.operation.lock();
        if operation != Operation::Install {
            self.status.quiesced(station)?;
            if let Some(alias) = alias {
                self.status.quiesced(alias)?;
            }
        }
        Ok(self
            .registry
            .lock()
            .begin_interface(station, operation, alias)?)
    }

    /// Serialize TX against station and key programming. Acquire before
    /// association state, never while an RX callback is holding that state.
    pub(super) fn serialize_tx<R>(&self, operation: impl FnOnce() -> R) -> R {
        let _operation = self.operation.lock();
        operation()
    }

    /// Construct immutable command payloads under the registry lock. The
    /// callback must not perform blocking firmware operations or reenter us.
    pub(crate) fn encode<R>(&self, encode: impl FnOnce(&Registry) -> R) -> R {
        encode(&self.registry.lock())
    }

    /// The command consumer already owns its original serialized event.
    /// Registry -> CNM lock order is shared with lifecycle admission.
    pub(super) fn observe_cnm(
        &self,
        observation: Observation<'_>,
    ) -> core::result::Result<cnm_residency::Ingest, cnm_residency::Error> {
        let registry = self.registry.lock();
        self.cnm.lock().ingest(&registry, observation)
    }

    /// Bind an original active BSS after genuine old BSS/link producer
    /// exclusion. The external lifecycle owns the original logical link
    /// identity; a station removal receipt alone is not a BSS fence.
    ///
    /// # Safety
    /// The caller retains the original device/Port operation and has
    /// excluded and joined every old BSS/link event producer.
    pub(super) unsafe fn bind_cnm_after_fence(
        &self,
        mailbox: &Mailbox,
        peer: Station,
        link: cnm_residency::Link,
    ) -> Result<cnm_residency::Binding> {
        let _operation = self.operation.lock();
        let registry = self.registry.lock();
        if registry.epoch() != mailbox.epoch() {
            return Err(EINVAL);
        }
        let boundary = mailbox.boundary()?;
        self.cnm
            .lock()
            .bind_after_fence(&registry, peer, link, boundary)
            .map_err(|_| EINVAL)
    }

    /// Close the original logical link before releasing its upper lifetime.
    /// No physical fence is needed to stop attribution.
    pub(crate) fn close_cnm(&self, binding: cnm_residency::Binding) -> Result {
        let _registry = self.registry.lock();
        self.cnm.lock().close(binding).map_err(|_| EINVAL)
    }

    /// Permanently retire exact original CNM peer identities. The caller
    /// holds the original Port operation and retained association gate,
    /// and has validated the identities against the station registry.
    /// No registry or operation lock is acquired under the CNM lock.
    pub(super) fn retire_cnm_peers(&self, peers: impl IntoIterator<Item = Station>) {
        let mut cnm = self.cnm.lock();
        for peer in peers {
            cnm.retire_peer(peer);
        }
    }

    /// Latest qualified observation for the original still-active lifetime.
    pub(crate) fn cnm_latest(
        &self,
        binding: cnm_residency::Binding,
    ) -> Option<cnm_residency::Receipt> {
        let registry = self.registry.lock();
        self.cnm.lock().latest(&registry, binding)
    }

    /// Called within the original station operation gate. Drop the
    /// registry/CNM locks before waiting for firmware or event dispatch.
    pub(super) fn begin_station_probe(
        &self,
        mailbox: &Mailbox,
        admission: wireless_mt7925::rx_admission::Link,
    ) -> core::result::Result<cnm_residency::StationRequest, super::mt7925_setup::DiagnosticFailure>
    {
        use super::mt7925_setup::DiagnosticFailure;
        let registry = self.registry.lock();
        let boundary = mailbox.boundary().map_err(DiagnosticFailure::Kernel)?;
        self.cnm
            .lock()
            .begin_station_probe(&registry, admission, boundary)
            .map_err(DiagnosticFailure::Association)
    }

    /// Join the actual solicited exchange to its still-current association.
    pub(super) fn finish_station_probe<'a>(
        &self,
        admission: Option<wireless_mt7925::rx_admission::Link>,
        reply: cnm_residency::StationReply<'a>,
    ) -> core::result::Result<
        cnm_residency::StationDiagnostic<'a>,
        super::mt7925_setup::DiagnosticFailure,
    > {
        let registry = self.registry.lock();
        self.cnm
            .lock()
            .finish_station_probe(&registry, admission, reply)
            .map_err(super::mt7925_setup::DiagnosticFailure::Association)
    }

    /// Historical raw diagnostic observation. No RF or lifetime authority.
    pub(crate) fn cnm_raw(&self, bss: u8) -> Option<cnm_residency::Raw> {
        self.cnm.lock().latest_raw(bss)
    }

    /// Abort a reservation which has never been submitted.
    pub(crate) fn abort(&self, ticket: Ticket) -> core::result::Result<(), Failure> {
        let _operation = self.operation.lock();
        Ok(self
            .registry
            .lock()
            .complete(ticket, Outcome::Unpublished)?)
    }

    /// Compose receive-filter demands under the same station operation
    /// gate as BSS mutation. Monitor/discovery users request other beacons;
    /// autonomous beacon dropping additionally requires the offchannel
    /// lane to be fully idle, including terminal event fencing.
    pub(crate) fn set_receive_filter<E: mt7925_cqm::Observer, S: ReceiveSink, D, F>(
        stations: &Arc<Self>,
        context: &mut Context,
        engine: &Engine<EventsFor<E, T, C>, S, D, F>,
        receive: filter::Receive,
        other_beacons: bool,
        beacon: Option<Station>,
    ) -> core::result::Result<(), Failure> {
        let _operation = stations.operation.lock();
        let plan = filter::Plan::new(
            &stations.registry.lock(),
            receive,
            other_beacons || !context.offchannel_idle(),
            beacon,
        )
        .map_err(Failure::Filter)?;
        let offchannel = context.offchannel.clone();
        let cqm = context.cqm.clone();
        context
            .apply_receive_filter(
                engine,
                |router| {
                    router.matches_controller(&offchannel)
                        && router.other().matches_owners(&cqm, stations)
                },
                plan,
            )
            .map_err(Failure::ReceiveFilter)
    }

    /// Execute a whole validated batch under the device's MCU command owner.
    /// RX/status callbacks can use the registry during firmware waits.
    #[inline(never)]
    pub(crate) fn program<EV: Events, S: ReceiveSink, D, F>(
        &self,
        context: &Context,
        engine: &Engine<EV, S, D, F>,
        ticket: Ticket,
        requests: &[control::Request<'_>],
        permit: Option<regulatory::Permit>,
    ) -> core::result::Result<(), Failure> {
        let _operation = self.operation.lock();
        let (plan, alias) = {
            let registry = self.registry.lock();
            let target = registry.target(ticket)?;
            let alias = registry.grouped_broadcast(ticket)?;
            if ticket.operation() == Operation::Remove {
                for member in Iterator::chain(registry.removal_members(ticket.station())?, alias) {
                    if context.offchannel.references(member) || context.cqm.references(member) {
                        return Err(Failure::Kernel(EBUSY));
                    }
                }
                for owner in
                    Iterator::chain(registry.removal_dependencies(ticket.station())?, alias)
                {
                    self.status.quiesced(owner)?;
                }
            }
            if let station::Kind::Broadcast { interface } = target.kind() {
                self.status.quiesced(interface)?;
                for dependent in registry.records().filter(|record| {
                    record.kind.parent() == Some(interface)
                        && record.station != ticket.station()
                        && record.phase != Phase::Retired
                }) {
                    self.status.quiesced(dependent.station)?;
                }
            }
            let plan = control::Plan::new(&registry, ticket, requests).map_err(Failure::Control)?;
            // Firmware may steer packets from another WCID through this BSS.
            if (plan.changes_bss() || plan.changes_mld() || ticket.advance().is_some())
                && (!self.status.all_idle() || context.offchannel.immediate_scan_retained())
            {
                return Err(Failure::Kernel(EBUSY));
            }
            (plan, alias)
        };
        if plan.requires_rf_admission() && !context.rf_allowed() {
            return Err(Failure::Regulatory(regulatory::Error::Denied));
        }
        plan.qualify_channel(context.regulatory(), permit)
            .map_err(Failure::Regulatory)?;
        if !context.ready_for(ticket.station().epoch) || !engine.matches_mailbox(&context.mailbox) {
            return Err(Failure::Hardware(boot::Error::WrongEpoch));
        }
        context
            .allow_other_beacons(engine)
            .map_err(Failure::ReceiveFilter)?;
        if ticket.operation() == Operation::Install
            && let Err(error) = context
                .clear_station_counters(ticket.station())
                .and_then(|()| {
                    alias.map_or(Ok(()), |station| context.clear_station_counters(station))
                })
        {
            self.complete_program(&plan, Outcome::Failed)?;
            return Err(Failure::Hardware(error));
        }
        let result = engine.command(|transport| plan.execute(transport));
        let outcome = match &result {
            Ok(Ok(())) => Outcome::Accepted,
            Ok(Err(failure)) => {
                pr_warn!(
                    "MT7925 {:?} command {} failed: {:?}\n",
                    ticket.operation(),
                    failure.index,
                    failure.reason
                );
                failure.outcome
            }
            Err(error) => {
                pr_warn!(
                    "MT7925 {:?} command submission failed: {:?}\n",
                    ticket.operation(),
                    error
                );
                Outcome::Unpublished
            }
        };
        if outcome == Outcome::Accepted
            && ticket.operation() == Operation::Remove
            && let Err(error) = self.finish_removed_stations(context, engine, ticket, alias)
        {
            self.complete_program(&plan, Outcome::Failed)?;
            return Err(error);
        }
        self.complete_program(&plan, outcome)?;
        result.map_err(Failure::Kernel)?.map_err(Failure::Firmware)
    }

    #[inline(never)]
    fn complete_program(
        &self,
        plan: &control::Plan<'_>,
        outcome: Outcome,
    ) -> core::result::Result<(), Failure> {
        let mut registry = self.registry.lock();
        let mut status_result = Ok(());
        if outcome == Outcome::Failed {
            let ticket = plan.ticket();
            for record in registry.records().filter(|record| {
                record.phase == Phase::Active
                    && (plan.affects_mld(record)
                        || ticket.advance().is_some() && record.station == ticket.station())
            }) {
                // Invalidate every admission owner even if one status pool
                // is inconsistent. Do not lose the firmware outcome.
                if let Err(error) = self.status.close_station(record.station) {
                    status_result = Err(error);
                }
            }
        }
        plan.complete(&mut registry, outcome)
            .map_err(Failure::Control)?;
        status_result.map_err(Failure::Status)
    }

    #[inline(never)]
    fn finish_removed_stations<EV: Events, S: ReceiveSink, D, F>(
        &self,
        context: &Context,
        engine: &Engine<EV, S, D, F>,
        ticket: Ticket,
        alias: Option<Station>,
    ) -> core::result::Result<(), Failure> {
        // Retain identities while the operation gate excludes group changes.
        // Neither the cleanup observation nor WTBL polling may sleep under
        // the registry lock.
        let mut members = [None; status::STATION_COUNT];
        {
            let registry = self.registry.lock();
            for member in Iterator::chain(registry.removal_members(ticket.station())?, alias) {
                let peer = matches!(registry.record(member)?.kind, station::Kind::Peer { .. });
                members[usize::from(member.wlan)] = Some((member, peer));
            }
        }
        for (member, peer) in members.iter().flatten() {
            if *peer {
                context
                    .observe_peer_removal(engine, *member)
                    .map_err(Failure::Kernel)?;
            }
        }
        for (member, _) in members.iter().flatten() {
            context
                .clear_station_counters(*member)
                .map_err(Failure::Hardware)?;
        }
        Ok(())
    }

    /// Execute the exact active peer inventory without changing unrelated
    /// station admission. The association has already closed this BA lane.
    #[inline(never)]
    pub(crate) fn program_ba<EV: Events, S: ReceiveSink, D, F>(
        &self,
        context: &Context,
        engine: &Engine<EV, S, D, F>,
        peer: NonZeroU64,
        agreement: control::BlockAck,
        links: &[control::BaLink],
    ) -> core::result::Result<(), Failure> {
        let _operation = self.operation.lock();
        if agreement.enabled && !context.rf_allowed() {
            return Err(Failure::Regulatory(regulatory::Error::Denied));
        }
        if !context.ready_for(self.status.epoch()) || !engine.matches_mailbox(&context.mailbox) {
            return Err(Failure::Hardware(boot::Error::WrongEpoch));
        }
        let batch = control::BaBatch::new(&self.registry.lock(), peer, agreement, links)
            .map_err(Failure::Control)?;
        engine
            .command(|transport| batch.execute(transport))
            .map_err(Failure::Kernel)?
            .map_err(Failure::Firmware)
    }

    /// Program the complete key scope after closing every affected
    /// station and draining its packet owners. The association owner
    /// supplies exclusive key-table ownership without holding an RX
    /// callback lock across MCU waits; it must also fence old RX frames.
    /// On partial or uncertain programming all affected WCIDs stay closed
    /// until device recovery, including unprotected data admission.
    #[inline(never)]
    pub(crate) fn program_key<K: AsRef<[u8]>, EV: Events, S: ReceiveSink, D, F>(
        &self,
        context: &Context,
        engine: &Engine<EV, S, D, F>,
        keys: &mut Keys<K>,
        operation: rx_security::Operation,
        bindings: &[key::Binding],
        admission: key::Admission,
    ) -> core::result::Result<(), Failure> {
        let _operation = self.operation.lock();
        let (phase, _) = keys
            .programming(operation)
            .map_err(|error| Failure::Key(key::Error::Key(error)))?;
        if phase != rx_security::Phase::Removing && !context.rf_allowed() {
            return Err(Failure::Regulatory(regulatory::Error::Denied));
        }
        let mut inventory = KBox::new_uninit(GFP_KERNEL)
            .map_err(|_| Failure::Kernel(ENOMEM))?
            .write(const { key::Inventory::new() });
        let batch = {
            let registry = self.registry.lock();
            key::Batch::build(&registry, keys, operation, bindings, &mut inventory, admission)
        }
        .map_err(Failure::Key)?;
        if !context.ready_for(self.status.epoch()) {
            return Err(Failure::Hardware(boot::Error::WrongEpoch));
        }
        for station in batch.affected() {
            if !admission.active() && self.registry.lock().record(station)?.phase != Phase::Prepared {
                self.status.quiesced(station)?;
            }
        }
        let mut scratch = [0; key::PAYLOAD_LEN];
        let result = engine.command(|transport| batch.execute(keys, transport, &mut scratch));
        streaming::erase(&mut scratch);
        let result = result.map_err(Failure::Kernel)?;
        let mut registry = self.registry.lock();
        match result {
            Ok(receipt) => {
                if let Err(error) = receipt.commit(&mut registry) {
                    for station in batch.affected() {
                        self.fault_key_station(&mut registry, station)?;
                    }
                    return Err(Failure::Key(error));
                }
                Ok(())
            }
            Err(error) => {
                if matches!(
                    &error,
                    key::Failure::Command {
                        outcome: rx_security::Outcome::Unknown,
                        ..
                    }
                ) {
                    for station in batch.affected() {
                        self.fault_key_station(&mut registry, station)?;
                    }
                }
                Err(Failure::KeyFirmware(error))
            }
        }
    }

    fn fault_key_station(
        &self,
        registry: &mut Registry,
        station: Station,
    ) -> core::result::Result<(), Failure> {
        match registry.record(station)?.phase {
            Phase::Prepared => registry.fail_prepared(station)?,
            Phase::Active => {
                registry.fail_active_key(station)?;
                self.status.close_station(station)?;
            }
            _ => registry.fail_closed(station)?,
        }
        Ok(())
    }

    /// The global station is reserved by firmware startup, not STA_REC.
    pub(crate) fn prepare_global(
        &self,
        context: &Context,
        station: Station,
    ) -> core::result::Result<(), Failure> {
        let _operation = self.operation.lock();
        let mut registry = self.registry.lock();
        if registry.record(station)?.kind != station::Kind::Global
            || !context.ready_for(station.epoch)
        {
            return Err(station::Error::Phase.into());
        }
        let ticket = registry.begin(station, Operation::Install)?;
        Ok(registry.complete(ticket, Outcome::Accepted)?)
    }

    pub(crate) fn cancel_close(&self, station: Station) -> core::result::Result<(), Failure> {
        let _operation = self.operation.lock();
        Ok(self.registry.lock().cancel_close(station)?)
    }

    /// The caller has installed all link/key/queue state before opening the
    /// status and RX admission gates. The status pool is never replaced
    /// during reconfiguration of the same incarnation.
    pub(crate) fn activate(&self, station: Station) -> core::result::Result<(), Failure> {
        let _operation = self.operation.lock();
        let mut registry = self.registry.lock();
        registry.check_activation(station)?;
        let phase = registry.record(station)?.phase;
        let result = match phase {
            Phase::Prepared if registry.inherits_client_pool(station) => self
                .status
                .reassign_client(station)
                .map_err(Failure::Status),
            Phase::Prepared => self.status.register(station).map_err(Failure::Kernel),
            Phase::Reconfigured => self.status.reopen_station(station).map_err(Failure::Status),
            _ => return Err(station::Error::Phase.into()),
        };
        if let Err(error) = result {
            if !matches!(error, Failure::Status(status::Error::Busy)) {
                registry.fail_prepared(station)?;
            }
            return Err(error);
        }
        if let Err(error) = registry.activate(station) {
            self.status.close_station(station)?;
            registry.fail_prepared(station)?;
            return Err(error.into());
        }
        Ok(())
    }

    /// Reopen both original status pools before publishing either
    /// restored registry activation. The upper owner retains Port and
    /// has already joined the old producer epoch.
    #[inline(never)]
    pub(crate) fn activate_restored_client(
        &self,
        ticket: Ticket,
    ) -> core::result::Result<(), Failure> {
        let _operation = self.operation.lock();
        let mut registry = self.registry.lock();
        let interface = ticket.station();
        let alias = registry.restored_client_members(ticket)?;
        self.status.quiesced(interface)?;
        if let Some(alias) = alias {
            self.status.quiesced(alias)?;
        }
        self.status.reopen_station(interface)?;
        if let Some(alias) = alias
            && let Err(error) = self.status.reopen_station(alias)
        {
            self.status.close_station(interface)?;
            return Err(error.into());
        }
        if let Err(error) = registry.activate_restored_client(ticket) {
            self.status.close_station(interface)?;
            if let Some(alias) = alias {
                self.status.close_station(alias)?;
            }
            return Err(error.into());
        }
        Ok(())
    }

    /// Preserve the original pool, including all unresolved wire IDs, for
    /// a subsequent single-client association on this exact interface.
    pub(crate) fn retire_drained_client(
        &self,
        receipt: station::RemovedPeer,
        station: Station,
    ) -> core::result::Result<(), Failure> {
        let _operation = self.operation.lock();
        self.status.quiesced(station)?;
        self.registry
            .lock()
            .retire_drained_client(receipt, station)?;
        Ok(())
    }

    /// Release a member of the exact acknowledged peer removal only
    /// after the physical RX service joined its original event prefixes.
    /// Caller holds Port and has detached the closed association link.
    pub(crate) fn release_removed(
        &self,
        joined: super::mt7925_service::StationEventsJoined,
        station: Station,
    ) -> core::result::Result<(), Failure> {
        self.release_after_event_join(station, |registry| {
            let removed = joined.removal();
            registry.check_removed(removed, station)?;
            Ok(removed)
        })
    }

    /// Release one original member of a joined complete association.
    /// Port validates the entire retained scope before the first release.
    pub(crate) fn release_peer_member(
        &self,
        joined: super::mt7925_service::PeerEventsJoined,
        station: Station,
    ) -> core::result::Result<(), Failure> {
        self.release_after_event_join(station, |registry| {
            registry.check_removed_peer_member(joined.removal(), station)
        })
    }

    fn release_after_event_join(
        &self,
        station: Station,
        check: impl FnOnce(&station::Registry) -> core::result::Result<station::Removed, station::Error>,
    ) -> core::result::Result<(), Failure> {
        let _operation = self.operation.lock();
        let removed = {
            let registry = self.registry.lock();
            let removed = check(&registry)?;
            registry.check_release(station)?;
            removed
        };
        // SAFETY: the joined receipt is minted only after original
        // physical producer exclusion and both host RX/mailbox joins.
        // Removal programming required every physical TX owner quiesced.
        let fence = unsafe { StationFence::after_platform_fence(station) };
        self.status.remove_station(fence)?;
        self.registry
            .lock()
            .release_removed_after_fence(removed, station)?;
        Ok(())
    }
}
