// SPDX-License-Identifier: GPL-2.0-only
//! Actual CE/HIF startup and recovery of the original coherent allocation set.
//!
//! The platform acquires the complete inventory while its Device<Bound>
//! is available. The process worker publishes it only after mode-on ACK.
//! Every transfer of an armed allocation is recorded before another
//! fallible operation. Even incomplete startup uses the group drain fence.

use kernel::{
    device::{Bound, Device},
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_ath12k::{
    ce_hw::{self, DeviceSetup, Initialized, Kind, Memory, PIPE_COUNT},
    ce_owner::Identity,
    ce_profile::HOST,
    dp_resources::READ_POINTER_BYTES,
    firmware_boot::{Boot, Phase},
    htc_startup::{self, Clock, Due},
    platform_lifecycle::{GroupDrained, Quiesced},
    transport::{BootIdentity, ControlPhase, ControlTicket},
};

use super::{
    ce, htc, peer_group, platform_irq, platform_resources,
    service::{self, Hif, Owners, Retired},
    streaming,
};

const RINGS: [Kind; 3] = [Kind::Source, Kind::Destination, Kind::Status];
const SLOTS: usize = 1 + PIPE_COUNT * RINGS.len();

fn ring_slot(pipe: usize, kind: Kind) -> usize {
    1 + pipe * RINGS.len()
        + match kind {
            Kind::Source => 0,
            Kind::Destination => 1,
            Kind::Status => 2,
        }
}

struct PipeSlots {
    tx: Option<ce::Slots<streaming::Tx>>,
    rx: Option<ce::Slots<streaming::Rx>>,
}

fn storage<T>(count: usize, mut item: impl FnMut(usize) -> Result<T>) -> Result<KVec<T>> {
    let mut result = KVec::with_capacity(count, GFP_KERNEL)?;
    for index in 0..count {
        result.push(item(index)?, GFP_KERNEL)?;
    }
    Ok(result)
}

#[derive(Debug)]
pub(crate) enum Failure {
    Resource(Error),
    Initialize(ce::InitFailure),
    Hardware(ce_hw::Error),
    Service(service::Fault),
    Firmware(wireless_ath12k::firmware_boot::Error),
    Ingress(wireless_ath12k::htc_ingress::Error),
    Clock(htc_startup::Error),
    Prepare(htc::PrepareError),
    Publish(htc::PublishError),
    ReadyTimeout,
    PublicationTimeout(ControlTicket),
    ResponseTimeout(ControlTicket),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Resource(error)
    }
}

impl From<htc_startup::Error> for Failure {
    fn from(error: htc_startup::Error) -> Self {
        Self::Clock(error)
    }
}

/// Progress of the mandatory HIF/HTC handoff. Upper-layer runtime
/// cannot run until every required connection and Setup Complete.
pub(super) enum Progress {
    Wait,
    Advanced,
    Runtime,
}

/// Entire original CE inventory, including unpublished and partially
/// initialized slots. Allocation occurs before the first hardware write.
struct Storage {
    boot: BootIdentity,
    prepared: KVec<Option<ce::Prepared>>,
    armed: KVec<Option<ce::Armed>>,
    slots: KVec<PipeSlots>,
    witnesses: KVec<Option<Initialized>>,
    owners: KVec<Owners>,
    retired: KVec<Retired>,
    read: Option<Arc<ce::ReadPointers>>,
    attempted: bool,
}

impl Storage {
    fn allocate(device: &Device<Bound>, boot: BootIdentity) -> Result<Self> {
        let prepared = storage(SLOTS, |index| {
            let bytes = if index == 0 {
                Some(READ_POINTER_BYTES)
            } else {
                let pipe = (index - 1) / RINGS.len();
                let kind = RINGS[(index - 1) % RINGS.len()];
                kind.allocation_bytes(HOST[pipe]).map_err(|_| EINVAL)?
            };
            bytes
                .map(|bytes| ce::Prepared::allocate(device, boot, bytes))
                .transpose()
        })?;
        let slots = storage(PIPE_COUNT, |index| {
            let profile = HOST[index];
            Ok(PipeSlots {
                tx: (profile.source_entries != 0)
                    .then(|| ce::Slots::allocate(profile.source_entries))
                    .transpose()?,
                rx: (profile.destination_entries != 0)
                    .then(|| ce::Slots::allocate(profile.destination_entries))
                    .transpose()?,
            })
        })?;
        Ok(Self {
            boot,
            prepared,
            armed: storage(SLOTS, |_| Ok(None))?,
            slots,
            witnesses: storage(PIPE_COUNT, |_| Ok(None))?,
            owners: storage(PIPE_COUNT, |_| Ok(Owners::default()))?,
            retired: storage(PIPE_COUNT, |pipe| {
                Ok(Retired::new(Identity {
                    boot,
                    pipe: u8::try_from(pipe).map_err(|_| EINVAL)?,
                }))
            })?,
            read: None,
            attempted: false,
        })
    }

    fn setup(&self, interrupts: &platform_irq::Armed) -> Result<DeviceSetup> {
        if self.attempted || interrupts.boot() != self.boot {
            return Err(EINVAL);
        }
        let region = |index: usize| self.prepared[index].as_ref().map(ce::Prepared::region);
        Ok(DeviceSetup {
            chip: interrupts.chip(),
            boot: self.boot,
            profiles: HOST,
            memory: core::array::from_fn(|pipe| Memory {
                source: region(ring_slot(pipe, Kind::Source)),
                destination: region(ring_slot(pipe, Kind::Destination)),
                status: region(ring_slot(pipe, Kind::Status)),
            }),
            read_pointers: region(0).ok_or(EINVAL)?,
            msi: *interrupts.routing().ce_messages(),
        })
    }

    /// Retain the source storage even if the native owner constructor rejects
    /// its input. The destination/status pair must be transferred together.
    fn tx(
        boot: BootIdentity,
        witness: ce_hw::InitializedTx,
        ring: &mut Option<ce::Armed>,
        slots: &mut Option<ce::Slots<streaming::Tx>>,
        read: &Arc<ce::ReadPointers>,
        mapping: &ce::Mapping,
    ) -> Result<ce::Tx> {
        if slots.is_none() {
            return Err(EINVAL);
        }
        let source = ce::ce_source(boot, &witness.parameters(), ring, read, mapping)?;
        let mut input = slots.take().map(|slots| (witness, source, slots));
        match ce::Tx::new(&mut input) {
            Ok(tx) => Ok(tx),
            Err(_) => {
                if let Some((_, backend, owner_slots)) = input {
                    *ring = Some(backend.into_parts().0.into_storage());
                    *slots = Some(owner_slots);
                }
                Err(EINVAL)
            }
        }
    }

    fn rx(
        boot: BootIdentity,
        witness: ce_hw::InitializedRx,
        rings: &mut [Option<ce::Armed>; 2],
        slots: &mut Option<ce::Slots<streaming::Rx>>,
        read: &Arc<ce::ReadPointers>,
        mapping: &ce::Mapping,
    ) -> Result<ce::Rx> {
        if slots.is_none() {
            return Err(EINVAL);
        }
        let [destination_ring, status_ring] = rings;
        let (destination, status) = witness.parameters();
        let source = ce::ce_source(boot, &destination, destination_ring, read, mapping)?;
        let status = match ce::ce_destination(boot, &status, status_ring, read, mapping) {
            Ok(status) => status,
            Err(error) => {
                *destination_ring = Some(source.into_parts().0.into_storage());
                return Err(error);
            }
        };
        let mut input = slots.take().map(|slots| (witness, source, status, slots));
        match ce::Rx::new(&mut input) {
            Ok(rx) => Ok(rx),
            Err(_) => {
                if let Some((_, destination, status, owner_slots)) = input {
                    *destination_ring = Some(destination.into_parts().0.into_storage());
                    *status_ring = Some(status.into_parts().0.into_storage());
                    *slots = Some(owner_slots);
                }
                Err(EINVAL)
            }
        }
    }

    fn initialize<P: htc::Protocol>(
        &mut self,
        interrupts: &platform_irq::Armed,
        mapping: &ce::Mapping,
        controller: &htc::Controller<P>,
        hif: &mut Option<Hif<htc::Controller<P>>>,
    ) -> core::result::Result<ce_hw::Ready, Failure> {
        let setup = self.setup(interrupts)?;
        ce_hw::DevicePlan::new(&setup).map_err(Failure::Hardware)?;
        if hif.is_some() {
            return Err(EBUSY.into());
        }
        self.attempted = true;
        for (prepared, armed) in self.prepared.iter_mut().zip(self.armed.iter_mut()) {
            *armed = prepared.take().map(ce::Prepared::arm);
        }
        let witnesses = self
            .witnesses
            .as_mut_slice()
            .try_into()
            .map_err(|_| EINVAL)?;
        let mut device = ce::initialize(&setup, interrupts, mapping, &self.armed, witnesses)
            .map_err(Failure::Initialize)?;
        self.read = Some(ce::ReadPointers::share(&mut self.armed[0], self.boot)?);
        let read = self.read.as_ref().ok_or(EINVAL)?;
        for (index, (owners, slots)) in self
            .owners
            .iter_mut()
            .zip(self.slots.iter_mut())
            .enumerate()
        {
            let Some(witness) = device
                .take(u8::try_from(index).map_err(|_| EINVAL)?)
                .map_err(Failure::Hardware)?
            else {
                continue;
            };
            if let Some(tx) = witness.tx {
                owners.tx = Some(Self::tx(
                    self.boot,
                    tx,
                    &mut self.armed[ring_slot(index, Kind::Source)],
                    &mut slots.tx,
                    read,
                    mapping,
                )?);
            }
            if let Some(rx) = witness.rx {
                let start = ring_slot(index, Kind::Destination);
                let rings = (&mut self.armed[start..start + 2])
                    .try_into()
                    .map_err(|_| EINVAL)?;
                owners.rx = Some(Self::rx(
                    self.boot,
                    rx,
                    rings,
                    &mut slots.rx,
                    read,
                    mapping,
                )?);
            }
        }
        // SAFETY: this is the exact retained exclusive IRQ domain and
        // physical MMIO owner. Recovery joins registrations before release.
        *hif = Some(unsafe {
            Hif::register(
                interrupts,
                controller.clone(),
                self.owners.as_mut_slice().try_into().map_err(|_| EINVAL)?,
            )?
        });
        hif.as_mut()
            .ok_or(EINVAL)?
            .start(&mut device)
            .map_err(Failure::Service)
    }

    fn close(&mut self) -> Result {
        for (index, owners) in self.owners.iter_mut().enumerate() {
            owners
                .stop(Identity {
                    boot: self.boot,
                    pipe: u8::try_from(index).map_err(|_| EINVAL)?,
                })
                .map_err(|_| EINVAL)?;
        }
        Ok(())
    }

    fn drain(&mut self, proof: &Quiesced) -> Result {
        if !proof.contains(self.boot) {
            return Err(EINVAL);
        }
        for (owners, retired) in self.owners.iter_mut().zip(self.retired.iter_mut()) {
            retired.drain(owners, proof).map_err(|_| EIO)?;
        }
        Ok(())
    }

    fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !proof.quiesced().contains(self.boot) {
            return Err(EINVAL);
        }
        for retired in self.retired.iter_mut() {
            retired.release(proof)?;
        }
        ce::release_slots(&mut self.armed, proof)?;
        if let Some(read) = &self.read {
            read.retire(proof)?;
        }
        drop(self.read.take());
        // Unpublished allocations can be normally dropped.
        self.prepared.clear();
        Ok(())
    }
}

struct State<P: htc::Protocol> {
    storage: Storage,
    interrupts: Option<platform_irq::Armed>,
    controller: htc::Controller<P>,
    hif: Option<Hif<htc::Controller<P>>>,
    active: bool,
    connected: bool,
    clock: Clock,
    pending: Option<htc::Pending>,
    closed: bool,
    joined: bool,
    drained: bool,
    released: bool,
}

#[pin_data]
struct Shared<P: htc::Protocol> {
    resources: platform_resources::Owner,
    #[pin]
    state: Mutex<State<P>>,
}

/// Shared serialized startup and recovery owner. The QRTR process worker
/// and group recovery retain the same Arc; no stack-local HIF handoff.
/// Protocol callbacks must only enqueue work, never acquire this mutex or
/// synchronously join a worker.
pub(crate) struct Owner<P: htc::Protocol>(Arc<Shared<P>>);

impl<P: htc::Protocol> Clone for Owner<P> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<P: htc::Protocol> Owner<P> {
    /// Acquire before starting firmware, using the original bound device.
    pub(crate) fn prepare(
        bound: &Device<Bound>,
        resources: &platform_resources::Owner,
        peers: &peer_group::Group,
        protocol: P,
    ) -> Result<Self> {
        let device = resources.with(|armed| {
            if armed.device().raw().cast_const().cast::<Device<Bound>>()
                != core::ptr::from_ref(bound)
            {
                return Err(EINVAL);
            }
            Ok(armed.device().clone())
        })?;
        let boot = resources.boot();
        let storage = Storage::allocate(bound, boot)?;
        let controller = htc::Controller::new(boot, device, peers, protocol)?;
        let state = State {
            storage,
            controller,
            interrupts: None,
            hif: None,
            active: false,
            connected: false,
            clock: Clock::new(),
            pending: None,
            closed: false,
            joined: false,
            drained: false,
            released: false,
        };
        let owner = Self(Arc::pin_init(
            pin_init!(Shared {
                resources: resources.clone(),
                state <- kernel::new_mutex!(state, "ath12k-hif-start"),
            }),
            GFP_KERNEL,
        )?);
        resources.with(platform_resources::Armed::claim_hif)?;
        Ok(owner)
    }

    pub(crate) fn boot(&self) -> BootIdentity {
        self.0.resources.boot()
    }

    pub(super) fn same_owner(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(super) fn uses_resources(&self, resources: &platform_resources::Owner) -> bool {
        self.0.resources.same_owner(resources)
    }

    pub(super) fn attach_wake(&self, worker: Arc<dyn super::wlfw_group::Kick>) -> Result {
        self.0.state.lock().controller.attach_wake(worker)
    }

    pub(super) fn detach_wake(&self) {
        self.0.state.lock().controller.detach_wake();
    }

    pub(super) fn uses(
        &self,
        resources: &platform_resources::Owner,
        peers: &peer_group::Group,
    ) -> bool {
        self.0.resources.same_owner(resources) && self.0.state.lock().controller.uses_peers(peers)
    }

    fn interrupts(&self, state: &mut State<P>) -> Result {
        if state.closed || state.released {
            return Err(ENODEV);
        }
        if state.interrupts.is_none() {
            let device = self.0.resources.with(|armed| Ok(armed.device().clone()))?;
            // SAFETY: original exclusive bound platform resources. This
            // sole owner retains the domain until all users are retired.
            state.interrupts = Some(
                unsafe {
                    platform_irq::Prepared::allocate(device, self.boot(), self.0.resources.chip())?
                }
                .arm(),
            );
        }
        Ok(())
    }

    pub(super) fn confirm_msi(
        &self,
        boot: &mut Boot<impl AsRef<[u8]>>,
    ) -> core::result::Result<(), Failure> {
        if boot.phase() != Phase::AwaitMsi || boot.identity().boot != self.boot() {
            return Err(EINVAL.into());
        }
        let mut state = self.0.state.lock();
        self.interrupts(&mut state)?;
        state
            .interrupts
            .as_ref()
            .ok_or(EINVAL)?
            .confirm_firmware_msi(boot)
            .map_err(Failure::Firmware)
    }

    pub(super) fn start(
        &self,
        boot: &mut Boot<impl AsRef<[u8]>>,
        now: impl FnOnce() -> u64,
    ) -> core::result::Result<(), Failure> {
        if boot.phase() != Phase::AwaitHif || boot.identity().boot != self.boot() {
            return Err(EINVAL.into());
        }
        let mut state = self.0.state.lock();
        self.interrupts(&mut state)?;
        let State {
            storage,
            interrupts,
            controller,
            hif,
            ..
        } = &mut *state;
        let interrupts = interrupts.as_ref().ok_or(EINVAL)?;
        // Hold the original platform mapping only for the actual ring
        // initialization and worker registration. Preserve typed failures.
        let ready = self.0.resources.with(|armed| {
            Ok(storage.initialize(interrupts, armed.mapping()?, controller, hif))
        })??;
        boot.confirm_hif(boot.identity(), ready)
            .map_err(Failure::Firmware)?;
        state.clock.start(now())?;
        Ok(())
    }

    /// Drive the reference Ready wait and mandatory service connections
    /// through the original HIF. The caller serializes the whole pass with
    /// the group's firmware admission. CE callbacks only enqueue this worker.
    pub(super) fn progress(
        &self,
        boot: &mut Boot<impl AsRef<[u8]>>,
        now: impl Fn() -> u64,
    ) -> core::result::Result<Progress, Failure> {
        let mut state = self.0.state.lock();
        if state.closed || state.hif.is_none() || boot.running_identity().is_none() {
            return Err(EINVAL.into());
        }
        if !state.active {
            if state
                .controller
                .activate(boot, boot.identity())
                .map_err(Failure::Ingress)?
            {
                state.clock.ready()?;
                state.active = true;
                return Ok(Progress::Advanced);
            }
            return match state.clock.due(now()) {
                Due::Wait => Ok(Progress::Wait),
                Due::PollReady => {
                    state.hif.as_ref().ok_or(EINVAL)?.poll_ready()?;
                    state.clock.polled(now())?;
                    Ok(Progress::Wait)
                }
                Due::ReadyTimeout => Err(Failure::ReadyTimeout),
                _ => Err(EINVAL.into()),
            };
        }
        let (phase, awaiting) = state.controller.startup_state().map_err(Failure::Ingress)?;
        if state.connected {
            return Ok(Progress::Runtime);
        }
        if let Some(ticket) = state.clock.response() {
            if awaiting == Some(ticket) {
                if state.clock.due(now()) == Due::ResponseTimeout(ticket) {
                    if state
                        .controller
                        .expire_startup(ticket)
                        .map_err(Failure::Ingress)?
                    {
                        return Err(Failure::ResponseTimeout(ticket));
                    }
                    // The exact completion won the race with this timeout.
                    state.clock.completed(ticket)?;
                    return Ok(Progress::Advanced);
                }
                return Ok(Progress::Wait);
            }
            if awaiting.is_some() {
                return Err(EINVAL.into());
            }
            state.clock.completed(ticket)?;
        } else if awaiting.is_some() {
            return Err(EINVAL.into());
        }

        if state.pending.is_none() {
            match phase {
                ControlPhase::Running => {
                    state.connected = true;
                    return Ok(Progress::Runtime);
                }
                ControlPhase::Connecting => {
                    state.pending = state
                        .controller
                        .prepare_control()
                        .map_err(Failure::Prepare)?;
                    let Some(htc::Ticket::Startup(ticket)) =
                        state.pending.as_ref().and_then(htc::Pending::ticket)
                    else {
                        return Err(EINVAL.into());
                    };
                    state.clock.prepared(ticket, now())?;
                }
                _ => return Err(EINVAL.into()),
            }
        }

        let State {
            controller,
            hif,
            pending,
            clock,
            ..
        } = &mut *state;
        match clock.due(now()) {
            Due::Wait => Ok(Progress::Wait),
            Due::PublicationTimeout(ticket) => Err(Failure::PublicationTimeout(ticket)),
            Due::Publish(ticket) => {
                let frame = pending.as_mut().ok_or(EINVAL)?;
                if frame.ticket() != Some(htc::Ticket::Startup(ticket)) {
                    return Err(EINVAL.into());
                }
                if !controller
                    .publish(hif.as_ref().ok_or(EINVAL)?, frame)
                    .map_err(Failure::Publish)?
                {
                    clock.retry(ticket, now())?;
                    return Ok(Progress::Wait);
                }
                let published = now();
                drop(pending.take());
                // The completion may already have reached the ingress owner.
                let (_, awaiting) = controller.startup_state().map_err(Failure::Ingress)?;
                if awaiting.is_some_and(|current| current != ticket) {
                    return Err(EINVAL.into());
                }
                clock.published(ticket, published, awaiting.is_some())?;
                Ok(Progress::Advanced)
            }
            _ => Err(EINVAL.into()),
        }
    }

    pub(super) fn deadline(&self) -> Option<u64> {
        let state = self.0.state.lock();
        if state.closed {
            None
        } else {
            state.clock.deadline()
        }
    }

    /// Borrow live runtime owners without moving them to a separate driver
    /// stack. Callers must never join callbacks under this lock.
    pub(crate) fn with_runtime<R>(
        &self,
        f: impl FnOnce(
            &htc::Controller<P>,
            &Hif<htc::Controller<P>>,
            &Arc<ce::ReadPointers>,
            &platform_irq::Armed,
        ) -> Result<R>,
    ) -> Result<R> {
        let state = self.0.state.lock();
        if !state.connected || state.closed {
            return Err(ENODEV);
        }
        f(
            &state.controller,
            state.hif.as_ref().ok_or(EINVAL)?,
            state.storage.read.as_ref().ok_or(EINVAL)?,
            state.interrupts.as_ref().ok_or(EINVAL)?,
        )
    }

    pub(super) fn with_interrupts<R>(
        &self,
        f: impl FnOnce(&platform_irq::Armed) -> R,
    ) -> Option<R> {
        self.0.state.lock().interrupts.as_ref().map(f)
    }

    pub(super) fn close(&self) -> Result {
        let mut state = self.0.state.lock();
        state.closed = true;
        state.controller.close();
        if let Some(hif) = &mut state.hif {
            hif.close_admission().map_err(|_| EIO)?;
        }
        state.storage.close()
    }

    pub(super) fn mask(&self) -> Result {
        let mut state = self.0.state.lock();
        if !state.closed {
            return Err(EBUSY);
        }
        if let Some(hif) = &mut state.hif {
            hif.mask_interrupts()?;
        }
        Ok(())
    }

    pub(super) fn join(&self) -> Result {
        let mut state = self.0.state.lock();
        if !state.closed {
            return Err(EBUSY);
        }
        if let Some(hif) = &mut state.hif {
            hif.join()?;
        }
        state.joined = true;
        Ok(())
    }

    pub(super) fn drain(&self, proof: &Quiesced) -> Result {
        let mut state = self.0.state.lock();
        if !state.joined || !proof.contains(self.boot()) {
            return Err(EBUSY);
        }
        if let Some(hif) = &mut state.hif {
            hif.drain(proof).map_err(|_| EIO)?;
        }
        state.storage.drain(proof)?;
        // This frame never reached a CE doorbell. Try normal credit
        // cancellation first; if the transport is already faulted, its
        // dead epoch is retained with the controller until group release.
        let State {
            controller,
            pending,
            ..
        } = &mut *state;
        if let Some(frame) = pending {
            let _ = controller.cancel(frame);
        }
        drop(pending.take());
        state.drained = true;
        Ok(())
    }

    /// # Safety
    /// All DP and NAPI users of the interrupt domain must have been
    /// drained and their IRQ registrations destroyed.
    pub(super) unsafe fn release(&self, proof: &GroupDrained<'_>) -> Result {
        let mut state = self.0.state.lock();
        if state.released {
            return Ok(());
        }
        if !state.drained || !proof.quiesced().contains(self.boot()) {
            return Err(EBUSY);
        }
        if let Some(hif) = &mut state.hif {
            hif.release(proof)?;
        }
        drop(state.hif.take());
        state.storage.release(proof)?;
        if let Some(interrupts) = state.interrupts.take() {
            // SAFETY: original CE registration destroyed above; recovery
            // destroyed all NAPI registrations before this operation.
            if let Err(interrupts) = unsafe { interrupts.release(proof) } {
                state.interrupts = Some(interrupts);
                return Err(EINVAL);
            }
        }
        state.released = true;
        Ok(())
    }
}
