// SPDX-License-Identifier: GPL-2.0-only
//! Actual CE/HIF startup and recovery of the original coherent allocation set.
//!
//! The platform acquires the complete inventory while its Device<Bound>
//! is available. The process worker publishes it only after mode-on ACK.
//! Every transfer of an armed allocation is recorded before another
//! fallible operation. Even incomplete startup uses the group drain fence.

use core::num::NonZeroU32;
use kernel::{
    device::{Bound, Device},
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_ath12k::{
    ce_hw::{self, DeviceSetup, Initialized, Kind, Memory, PIPE_COUNT},
    ce_owner::Identity,
    ce_profile::HOST,
    dp_hw, dp_lmac,
    dp_resources::READ_POINTER_BYTES,
    dp_service::Pending,
    firmware_boot::{Boot, Phase},
    htc_startup::{self, Clock, Due, Response},
    htt::MetadataVersion,
    platform_lifecycle::{GroupDrained, Quiesced},
    runtime_start::Stage as GroupStage,
    startup_wait::{self, Wait, Waiting},
    transport::{BootIdentity, ControlPhase, ControlTicket},
    wmi_init::{self, Decap, MemoryProfile},
};

use super::{
    ce, datapath, datapath_group, exception, htc, packets, peer_group, platform_irq,
    platform_resources,
    service::{self, Hif, Owners, Retired},
    spt, streaming,
};

#[path = "hif_start/tx_monitor.rs"]
pub(crate) mod tx_monitor;
#[path = "hif_start/umac.rs"]
mod umac;
#[path = "hif_start/umac_pair.rs"]
pub(super) mod umac_pair;

const RINGS: [Kind; 3] = [Kind::Source, Kind::Destination, Kind::Status];
const SLOTS: usize = 1 + PIPE_COUNT * RINGS.len();
pub(crate) const REO_TIMEOUT_MS: u64 = 5_000;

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
    DiscoveryTimeout,
    RefillTimeout,
    GroupWait(startup_wait::Expired),
    Wmi(wmi_init::Error),
    Datapath(ce::DatapathFailure),
    Cmem(dp_hw::Error),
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
    regions: KVec<wireless_ath12k::srng_hw::DmaRegion>,
}

impl Storage {
    #[inline(never)]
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
        let mut regions = KVec::with_capacity(SLOTS, GFP_KERNEL)?;
        for allocation in prepared.iter().flatten() {
            regions.push(allocation.region(), GFP_KERNEL)?;
        }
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
            regions,
        })
    }

    #[inline(never)]
    fn setup(&self, interrupts: &platform_irq::Armed) -> Result<KBox<DeviceSetup>> {
        if self.attempted || interrupts.boot() != self.boot {
            return Err(EINVAL);
        }
        let region = |index: usize| self.prepared[index].as_ref().map(ce::Prepared::region);
        let read_pointers = region(0).ok_or(EINVAL)?;
        let setup = KBox::try_init(
            try_init!(DeviceSetup {
                chip: interrupts.chip(),
                boot: self.boot,
                profiles: HOST,
                memory: core::array::from_fn(|pipe| Memory {
                    source: region(ring_slot(pipe, Kind::Source)),
                    destination: region(ring_slot(pipe, Kind::Destination)),
                    status: region(ring_slot(pipe, Kind::Status)),
                }),
                read_pointers,
                msi: *interrupts.routing().ce_messages(),
            }),
            GFP_KERNEL,
        )?;
        Ok(setup)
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

    #[inline(never)]
    fn initialize<P: htc::Protocol>(
        &mut self,
        interrupts: &platform_irq::Armed,
        mapping: &ce::Mapping,
        controller: &htc::Controller<P>,
        hif: &mut Option<Hif<htc::Controller<P>>>,
    ) -> core::result::Result<ce_hw::Ready, Failure> {
        let setup = self.setup(interrupts)?;
        ce_hw::DevicePlan::new(&setup).map_err(Failure::Hardware)?;
        if hif.is_some() || controller.group_admission().crashed() {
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
                mapping,
                controller.clone(),
                controller.group_admission().clone(),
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

// Keep the fallible geometry constructor and its result copy outside
// the original HIF lock/ownership transfer's stack frame.
#[inline(never)]
fn allocate_host_stop<const N: usize>(
    initialized: &dp_hw::Initialized,
    construct: fn(
        &dp_hw::Initialized,
    ) -> core::result::Result<dp_hw::HostRingStop<N>, dp_hw::Error>,
) -> Result<KBox<dp_hw::HostRingStop<N>>> {
    let storage = KBox::new_uninit(GFP_KERNEL)?;
    let plan = construct(initialized).map_err(|_| EINVAL)?;
    Ok(storage.write(plan))
}

/// The original armed datapath allocation set is recorded before the
/// first hardware write, even if initialization fails partway through.
struct Datapath<P: htc::Protocol> {
    storage: Option<KBox<ce::DatapathStorage>>,
    hardware: Option<KBox<ce::DatapathHardware>>,
    umac: Option<ce::UmacInventory>,
    lmac: Option<ce::LmacBindings>,
    runtime: Option<KBox<datapath::Runtime<P>>>,
    host_stop_taken: u8,
    tx_monitor: Option<KBox<tx_monitor::Session>>,
    cookie_regions: KVVec<wireless_ath12k::srng_hw::DmaRegion>,
}

impl<P: htc::Protocol> Datapath<P> {
    const fn new() -> Self {
        Self {
            storage: None,
            hardware: None,
            umac: None,
            lmac: None,
            runtime: None,
            host_stop_taken: 0,
            tx_monitor: None,
            cookie_regions: KVVec::new(),
        }
    }

    fn initialize(
        &mut self,
        resources: &platform_resources::Owner,
        plan: wmi_init::Plan,
        cmem: dp_hw::Cmem,
        index: u8,
        read: &ce::ReadPointers,
        interrupts: &platform_irq::Armed,
    ) -> core::result::Result<spt::Input, Failure> {
        if self.storage.is_some() || self.hardware.is_some() {
            return Err(EBUSY.into());
        }
        self.hardware = Some(ce::DatapathHardware::allocate()?);
        resources
            .with(|armed| {
                let prepared = ce::PreparedDatapath::allocate(armed.bound(), plan, read)?;
                self.storage = Some(prepared.arm()?);
                Ok(self.storage.as_mut().ok_or(EINVAL)?.initialize(
                    self.hardware.as_mut().ok_or(EINVAL)?,
                    cmem,
                    index,
                    armed.fixed_mapping()?,
                    read,
                    interrupts,
                ))
            })?
            .map_err(Failure::Datapath)?;
        let hardware = self
            .hardware
            .as_ref()
            .and_then(|hardware| hardware.umac.as_ref())
            .ok_or(EINVAL)?;
        Ok(spt::Input::new(resources, hardware)?)
    }

    /// Transfer the refill and link-return cursors directly into the
    /// group's retained partial origin slot. WRP ownership remains here.
    #[inline(never)]
    fn bind_origin(
        &mut self,
        resources: &platform_resources::Owner,
        read: &Arc<ce::ReadPointers>,
        group: &mut datapath_group::Group,
    ) -> Result {
        if self.umac.is_some() || self.lmac.is_some() {
            return Err(EBUSY);
        }
        let storage = self.storage.as_mut().ok_or(EINVAL)?;
        let hardware = self.hardware.as_mut().ok_or(EINVAL)?;
        let (cookies, origin) = group.origin(resources.boot())?;
        resources.with(|armed| {
            self.umac = Some(ce::UmacInventory::new(
                &mut hardware.umac,
                read,
                armed.fixed_mapping()?,
            )?);
            self.lmac = Some(ce::LmacBindings::new(
                &mut hardware.lmac,
                read,
                storage.write_pointers()?,
            )?);
            let mut umac = self
                .umac
                .as_mut()
                .ok_or(EINVAL)?
                .bind(armed.fixed_mapping()?)?;
            let lmac = self.lmac.as_mut().ok_or(EINVAL)?;
            // SAFETY: the retained platform binding supplies this exact DMA
            // configuration and survives group retirement.
            origin.rx = Some(datapath::boxed(|| unsafe {
                packets::Rx::new(
                    armed.bound(),
                    lmac,
                    storage.lmac_slot(dp_lmac::Kind::Refill)?,
                    cookies,
                )
            })?);
            origin.returns = Some(datapath::boxed(|| {
                exception::LinkReturnRing::bind(
                    &mut umac,
                    storage.umac_slot(dp_hw::Role::LinkRelease)?,
                )
            })?);
            origin.idle = hardware.idle.take();
            if !origin.complete() {
                return Err(EINVAL);
            }
            Ok(())
        })?;
        group.finish_origin()
    }

    #[inline(never)]
    fn assemble(
        &mut self,
        resources: &platform_resources::Owner,
        group: &datapath_group::Group,
    ) -> Result {
        if self.runtime.is_some() {
            return Err(EBUSY);
        }
        self.runtime = Some(KBox::new(datapath::Runtime::new()?, GFP_KERNEL)?);
        let runtime = self.runtime.as_mut().ok_or(EINVAL)?;
        let umac = self.umac.as_mut().ok_or(EINVAL)?;
        let lmac = self.lmac.as_mut().ok_or(EINVAL)?;
        let storage = self.storage.as_mut().ok_or(EINVAL)?;
        let cookies = group.cookies().ok_or(EINVAL)?;
        let pools = group.pools().ok_or(EINVAL)?;
        cookies.append_regions(resources.boot(), &mut self.cookie_regions)?;
        resources.with(|armed| {
            let mut bindings = umac.bind(armed.fixed_mapping()?)?;
            // SAFETY: the retained original platform binding and ring
            // claim inventory outlive every runtime worker.
            unsafe { runtime.bind(armed.bound(), &mut bindings, lmac, storage, cookies, pools) }
        })
    }

    fn runtime_mut(&mut self) -> Result<&mut datapath::Runtime<P>> {
        self.runtime.as_deref_mut().ok_or(EINVAL)
    }

    fn register(
        &mut self,
        group: &datapath_group::Group,
        interrupts: &platform_irq::Armed,
        controller: &htc::Controller<P>,
    ) -> Result {
        let runtime = self.runtime.as_mut().ok_or(EINVAL)?;
        let initialized = self.umac.as_ref().ok_or(EINVAL)?.initialized();
        // SAFETY: the original HIF owns and retains this IRQ domain.
        unsafe {
            runtime.register(
                initialized,
                group.pools().ok_or(EINVAL)?,
                interrupts,
                controller,
            )
        }
    }

    fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if let Some(monitor) = &mut self.tx_monitor {
            monitor.release(proof)?;
        }
        self.tx_monitor = None;
        if let Some(runtime) = &mut self.runtime {
            runtime.release(proof)?;
        }
        self.runtime = None;
        if let Some(hardware) = &mut self.hardware {
            hardware.release(proof)?;
        }
        if let Some(storage) = &mut self.storage {
            storage.release(proof)?;
        }
        if let Some(lmac) = &self.lmac {
            lmac.retire(proof)?;
        }
        self.lmac = None;
        self.umac = None;
        self.hardware = None;
        self.storage = None;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    Connect,
    Discovery { expires: u64 },
    Cookies,
    Htt,
    Group,
    WaitGroup,
    MloSetup,
    WaitMloSetup,
    MloReady,
    WaitMloReady,
    WaitPools,
    Refill { expires: u64, next: u64 },
    Assemble,
    MonitorRefill { expires: u64, next: u64 },
    Register,
    WaitBound,
    Lmac,
    CalibrationVersion,
    WaitPublished,
    WaitEnabled,
    Runtime,
}

impl Stage {
    const fn waiting(self) -> Option<Waiting> {
        match self {
            Self::Cookies => Some(Waiting::CookieTables),
            Self::WaitGroup => Some(Waiting::PeerRegistry),
            Self::WaitMloSetup => Some(Waiting::MloSetup),
            Self::WaitMloReady => Some(Waiting::MloReady),
            Self::WaitPools => Some(Waiting::SharedPools),
            Self::WaitBound => Some(Waiting::RuntimeBound),
            Self::WaitPublished => Some(Waiting::RuntimePublished),
            Self::WaitEnabled => Some(Waiting::RuntimeEnabled),
            _ => None,
        }
    }
}

struct State<P: htc::Protocol> {
    storage: KBox<Storage>,
    interrupts: Option<platform_irq::Armed>,
    controller: htc::Controller<P>,
    hif: Option<Hif<htc::Controller<P>>>,
    active: bool,
    stage: Stage,
    reported_stage: Option<core::mem::Discriminant<Stage>>,
    datapath: Option<KBox<Datapath<P>>>,
    response: Option<Response>,
    clock: Clock,
    group_wait: Wait,
    pending: Option<htc::Pending>,
    recovery: Option<KBox<umac::Member>>,
    closed: bool,
    joined: bool,
    drained: bool,
    released: bool,
}

#[pin_data]
struct Shared<P: htc::Protocol> {
    resources: platform_resources::Owner,
    #[pin]
    state: Mutex<KBox<State<P>>>,
}

/// Shared serialized startup and recovery owner. The QRTR process worker
/// and group recovery retain the same Arc; no stack-local HIF handoff.
/// Protocol callbacks must only enqueue work, never acquire this mutex or
/// synchronously join a worker.
pub(crate) struct Owner<P: htc::Protocol>(Arc<Shared<P>>);

/// Live original device-local resources, exposed only after the entire
/// group has bound its workers, published LMAC and enabled NAPI.
pub(crate) struct Runtime<'a, P: htc::Protocol> {
    pub controller: &'a htc::Controller<P>,
    pub hif: &'a Hif<htc::Controller<P>>,
    pub radio: &'a Arc<datapath::RadioOf<P>>,
    pub lookup: &'a mut ce::LookupStorage,
    resources: &'a platform_resources::Owner,
}

impl<P: htc::Protocol> Runtime<'_, P> {
    /// Read the original powered TQM reference while this runtime borrow
    /// excludes close and resource release. Return only copied evidence;
    /// estimator allocation and fitting belong outside both mutexes.
    pub(crate) fn sample_tqm_reference(
        &self,
        host: wireless_mac80211::clock_correlation::Domain,
    ) -> Result<wireless_ath12k::clock_telemetry::TqmReferenceRead> {
        self.resources
            .with(|armed| armed.fixed_mapping()?.sample_tqm_reference(host))
    }

    /// Prepare the original mapped peer's contiguous REO storage before
    /// advertising any queue address. The HIF process mutex excludes
    /// close/unbind throughout this borrow.
    #[inline(never)]
    pub(crate) fn prepare_reo(
        &mut self,
        link: wireless_ath12k::peer::LinkId,
    ) -> Result<KBox<ce::ReoArena>> {
        let output = KBox::new_uninit(GFP_KERNEL)?;
        let mut input = Some(self.resources.with(|armed| {
            let device = armed.device().device();
            // SAFETY: the live HIF runtime holds its original bound
            // resource domain; unbind closes this runtime before release.
            self.lookup
                .prepare_peer_memory(unsafe { device.as_bound() })
        })?);
        let arena = self.controller.peers().with_peers(|peers| {
            self.lookup
                .bind_peer(peers.ok_or(ENODEV)?, link, &mut input)
        })?;
        Ok(output.write(arena))
    }

    /// Publish one checked reference while the actual group peer mapping
    /// is serialized. Acquire the process resource lease before ingress.
    pub(crate) fn install_reo(&mut self, arena: &mut ce::ReoArena) -> Result<bool> {
        self.resources.with(|armed| {
            let mapping = armed.fixed_mapping()?;
            self.controller.peers().with_peers(|peers| {
                self.lookup
                    .install_peer(peers.ok_or(ENODEV)?, arena, mapping)
            })
        })
    }

    /// Detach one reference after the frontend drained upper users.
    pub(crate) fn detach_reo(&mut self, arena: &mut ce::ReoArena, now_ms: u64) -> Result<bool> {
        self.resources.with(|armed| {
            self.lookup
                .detach_peer(arena, now_ms, armed.fixed_mapping()?)
        })
    }

    /// Expire a genuinely outstanding command, not one already delivered
    /// to the process queue. Never retire memory on a timeout.
    /// Return false if the status worker still holds the command owner.
    pub(crate) fn check_reo_deadline(&self, arena: &ce::ReoArena, now_ms: u64) -> Result<bool> {
        let Some(expired) = self.radio.try_command(|command| {
            let ring = command.ring()?;
            Ok(arena.expired(now_ms, REO_TIMEOUT_MS, |ticket| ring.published_owner(ticket)))
        })?
        else {
            return Ok(false);
        };
        self.check_reo_expiry(expired)?;
        Ok(true)
    }

    fn check_reo_expiry(&self, expired: Option<wireless_ath12k::reo::Ticket>) -> Result {
        if let Some(ticket) = expired {
            self.controller.reo_timeout(ticket);
            return Err(ETIMEDOUT);
        }
        Ok(())
    }

    /// Submit one eligible retirement command on the real REO ring.
    pub(crate) fn advance_reo(&self, arena: &mut ce::ReoArena, now_ms: u64) -> Result<bool> {
        let mut expired = None;
        let advanced = self.radio.try_command(|command| {
            let ring = command.ring()?;
            expired = arena.expired(now_ms, REO_TIMEOUT_MS, |ticket| ring.published_owner(ticket));
            if expired.is_some() {
                return Ok(false);
            }
            match arena.advance(ring, now_ms.saturating_mul(1_000_000), |io, slot, bytes| {
                io.write(slot, 0, bytes)
            }) {
                Ok(advanced) => Ok(advanced),
                Err(wireless_ath12k::reo::QueueStageError::Submit(error))
                    if matches!(
                        error.reason,
                        wireless_ath12k::reo::StageFailure::State(
                            wireless_ath12k::reo::Error::RingFull
                                | wireless_ath12k::reo::Error::SlotBusy
                        )
                    ) =>
                {
                    Ok(false)
                }
                Err(_) => Err(EIO),
            }
        })?;
        // Status polling may be using the same command owner. The caller
        // will retry while queues remain, within its existing deadline.
        self.check_reo_expiry(expired)?;
        Ok(advanced.unwrap_or(false))
    }

    /// Prepare an original skb against the live firmware VDEV and immutable
    /// boot-scoped TCL bank. The caller has reserved its shared MAC receipt
    /// and retains its exact RF/key/sequence ownership through publication.
    pub(crate) fn prepare_data(
        &self,
        target: wireless_ath12k::transport::VifTarget,
        link: wireless_ath12k::peer::LinkId,
        input: &mut Option<super::tx_skb::Skb>,
        context: P::Metadata,
        packet: wireless_ath12k::tx_bank::Packet,
    ) -> Result<super::tx_skb::Prepared<P::Metadata>> {
        let route = self.controller.tx_route(target, link)?;
        self.radio.prepare(input, context, route, packet, None)
    }

    /// The caller revalidates and arms its actual shared MAC publication
    /// under the same serialization. A definite failure leaves the
    /// original prepared owner for retry or rollback.
    pub(crate) fn submit_data(
        &self,
        ring: u8,
        packet: &mut super::tx_skb::Prepared<P::Metadata>,
        account: impl FnOnce(super::tx_skb::Charge<P::Metadata>, wireless_ath12k::cookie_pool::Identity),
    ) -> Result<wireless_ath12k::cookie_pool::Identity> {
        self.controller
            .with_tx_route(packet.route(), |_| self.radio.submit(ring, packet, account))
    }

    /// Prepare one original Ethernet GSO skb as a retained aggregate.
    pub(crate) fn prepare_data_tso(
        &self,
        target: wireless_ath12k::transport::VifTarget,
        link: wireless_ath12k::peer::LinkId,
        input: &mut Option<super::tx_skb::Skb>,
        context: P::Metadata,
        packet: wireless_ath12k::tx_bank::Packet,
    ) -> Result<super::tx_skb::PreparedTso<P::Metadata>> {
        let route = self.controller.tx_route(target, link)?;
        self.radio.prepare_tso(input, context, route, packet, None)
    }

    /// Publish all original TSO segments under the same VDEV and shared
    /// MAC/RF serialization; no partial aggregate is accepted.
    pub(crate) fn submit_data_tso(
        &self,
        ring: u8,
        packet: &mut super::tx_skb::PreparedTso<P::Metadata>,
        account: impl FnOnce(
            super::tx_skb::Charge<P::Metadata>,
            &[wireless_ath12k::tx_owner::Submission<super::tx_skb::Owner<P::Metadata>>],
        ),
    ) -> Result<u32> {
        self.controller.with_tx_route(packet.route(), |_| {
            self.radio.submit_tso(ring, packet, account)
        })
    }
}

/// Exact original HIF has joined its callbacks and drained its
/// device-local packet/command owners under the producer fence.
pub(super) struct Drained<'a, P: htc::Protocol> {
    owner: &'a Owner<P>,
    proof: &'a Quiesced,
}

impl<P: htc::Protocol> Drained<'_, P> {
    pub(super) fn boot(&self) -> BootIdentity {
        self.owner.boot()
    }

    pub(super) const fn quiesced(&self) -> &Quiesced {
        self.proof
    }

    pub(super) fn matches(&self, owner: &Owner<P>) -> bool {
        self.owner.same(owner) && self.proof.contains(owner.boot())
    }
}

impl<P: htc::Protocol> Clone for Owner<P> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<P: htc::Protocol> Owner<P> {
    /// Acquire before starting firmware, using the original bound device.
    #[inline(never)]
    pub(crate) fn prepare(
        bound: &Device<Bound>,
        resources: &platform_resources::Owner,
        peers: &peer_group::Group,
        group_admission: Arc<wireless_ath12k::platform_lifecycle::Admission>,
        wait_ms: NonZeroU32,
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
        let storage = KBox::new(Storage::allocate(bound, boot)?, GFP_KERNEL)?;
        let controller = htc::Controller::new(boot, device, peers, group_admission, protocol)?;
        Self::from_prepared(resources, storage, controller, wait_ms)
    }

    // Keep allocation of the pinned startup owner separate from preparation
    // of its CE inventory and controller. Neither needs the other's temporaries.
    #[inline(never)]
    fn from_prepared(
        resources: &platform_resources::Owner,
        storage: KBox<Storage>,
        controller: htc::Controller<P>,
        wait_ms: NonZeroU32,
    ) -> Result<Self> {
        // Initialize the large startup state directly in its final heap
        // allocation. The mutex initializer then moves only a box pointer,
        // never the entire state (including optional runtime owners) through
        // the kernel stack. All allocations still precede hardware exposure.
        let state = KBox::try_init(
            try_init!(State {
                storage,
                controller,
                interrupts: None,
                hif: None,
                active: false,
                stage: Stage::Connect,
                reported_stage: None,
                datapath: None,
                response: None,
                clock: Clock::new(),
                group_wait: Wait::new(wait_ms),
                pending: None,
                recovery: None,
                closed: false,
                joined: false,
                drained: false,
                released: false,
            }),
            GFP_KERNEL,
        )?;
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

    pub(super) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(super) fn parent(&self) -> Result<super::streaming::DeviceRef> {
        self.0
            .resources
            .with(|resources| Ok(resources.device().clone()))
    }

    pub(crate) fn boot(&self) -> BootIdentity {
        self.0.resources.boot()
    }

    pub(super) fn same_owner(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(super) fn uses_group(&self, group: &super::wlfw_group::Group) -> bool {
        let (peers, radio) = {
            let state = self.0.state.lock();
            if !state.controller.uses_group_admission(group.admission()) {
                return false;
            }
            (
                state.controller.peers().clone(),
                state
                    .datapath
                    .as_ref()
                    .and_then(|dp| dp.runtime.as_ref())
                    .and_then(|runtime| runtime.installed_radio())
                    .cloned(),
            )
        };
        group.uses_peers(&peers)
            && radio.is_none_or(|radio| group.uses_pools(&|pools| radio.uses_pools(pools)))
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
        } = &mut **state;
        let interrupts = interrupts.as_ref().ok_or(EINVAL)?;
        // Hold the original platform mapping only for the actual ring
        // initialization and worker registration. Preserve typed failures.
        let ready = self.0.resources.with(|armed| {
            Ok(storage.initialize(interrupts, armed.fixed_mapping()?, controller, hif))
        })??;
        boot.confirm_hif(boot.identity(), ready)
            .map_err(Failure::Firmware)?;
        state.clock.start(now())?;
        Ok(())
    }

    /// Advance the single command clock for every HTC/WMI/HTT startup
    /// operation. Pending DMA ownership survives ring-full and errors.
    #[inline(never)]
    fn advance_command(
        state: &mut State<P>,
        now: &impl Fn() -> u64,
    ) -> core::result::Result<Option<Progress>, Failure> {
        let (_, awaiting) = state.controller.startup_state().map_err(Failure::Ingress)?;
        if let Some(ticket) = state.clock.response() {
            if awaiting == Some(ticket) {
                if state.clock.due(now()) != Due::ResponseTimeout(ticket) {
                    return Ok(Some(Progress::Wait));
                }
                if state
                    .controller
                    .expire_startup(ticket)
                    .map_err(Failure::Ingress)?
                {
                    return Err(Failure::ResponseTimeout(ticket));
                }
            } else if awaiting.is_some() {
                return Err(EINVAL.into());
            }
            state.clock.completed(ticket)?;
            return Ok(Some(Progress::Advanced));
        }
        if awaiting.is_some() {
            return Err(EINVAL.into());
        }
        if state.pending.is_none() {
            return Ok(None);
        }
        let State {
            controller,
            hif,
            pending,
            clock,
            response,
            ..
        } = state;
        match clock.due(now()) {
            Due::Wait => Ok(Some(Progress::Wait)),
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
                    return Ok(Some(Progress::Wait));
                }
                let published = now();
                drop(pending.take());
                let (_, awaiting) = controller.startup_state().map_err(Failure::Ingress)?;
                if awaiting.is_some_and(|current| current != ticket)
                    || awaiting.is_some() && response.is_none()
                {
                    return Err(EINVAL.into());
                }
                let interval = response.take().filter(|_| awaiting.is_some());
                clock.published(ticket, published, interval)?;
                Ok(Some(Progress::Advanced))
            }
            _ => Err(EINVAL.into()),
        }
    }

    fn stage_command(
        state: &mut State<P>,
        pending: htc::Pending,
        response: Option<Response>,
        now: u64,
    ) -> core::result::Result<Progress, Failure> {
        state.pending = Some(pending);
        let Some(htc::Ticket::Startup(ticket)) =
            state.pending.as_ref().and_then(htc::Pending::ticket)
        else {
            return Err(EINVAL.into());
        };
        state.response = response;
        state.clock.prepared(ticket, now)?;
        Ok(Progress::Advanced)
    }

    #[inline(never)]
    fn discover(
        &self,
        state: &mut State<P>,
        boot: &Boot<impl AsRef<[u8]>>,
        group: &mut datapath_group::Group,
        decap: Decap,
        expires: u64,
        now: u64,
    ) -> core::result::Result<Progress, Failure> {
        let mode = self.0.resources.with(|armed| Ok(armed.fixed().mode))?;
        let profile = MemoryProfile::from_mode(mode).map_err(Failure::Wmi)?;
        let Some(plan) = state
            .controller
            .wmi_plan(self.0.resources.chip(), profile, decap)
            .map_err(Failure::Ingress)?
        else {
            return if now >= expires {
                Err(Failure::DiscoveryTimeout)
            } else {
                Ok(Progress::Wait)
            };
        };
        let cmem = boot.cmem().map_err(Failure::Cmem)?;
        let read = state.storage.read.as_ref().ok_or(EINVAL)?;
        let interrupts = state.interrupts.as_ref().ok_or(EINVAL)?;
        state.datapath = Some(
            KBox::new_uninit(GFP_KERNEL)
                .map_err(Error::from)?
                .write(Datapath::new()),
        );
        let input = state.datapath.as_mut().ok_or(EINVAL)?.initialize(
            &self.0.resources,
            plan,
            cmem,
            group.index(self.boot())?,
            read,
            interrupts,
        )?;
        // Never hold the current platform mutex during cross-radio PPT setup.
        group.observe(input)?;
        state.stage = Stage::Cookies;
        Ok(Progress::Advanced)
    }

    // Keep diagnostic formatting and its borrowed firmware report out of
    // the already large startup state-machine frame.
    #[inline(never)]
    fn retain_calibration_version(
        state: &State<P>,
        boot: &mut Boot<impl AsRef<[u8]>>,
    ) -> core::result::Result<(), Failure> {
        if let Some(snapshot) = state
            .controller
            .calibration_version()
            .map_err(Failure::Ingress)?
            && boot
                .observe_calibration_query(snapshot)
                .map_err(Failure::Firmware)?
            && let wireless_ath12k::wmi_calibration::State::Reported(observation) = snapshot.state()
        {
            kernel::pr_info!(
                "Wave7 calibration-version boot={:?} report={:?}\n",
                observation.boot(),
                observation.report(),
            );
        }
        Ok(())
    }

    // Emit one boot-bound query disposition, even if firmware never replies.
    // Keep diagnostic formatting separate from command preparation.
    #[inline(never)]
    fn log_calibration_query(
        state: &State<P>,
        boot: &mut Boot<impl AsRef<[u8]>>,
    ) -> core::result::Result<(), Failure> {
        let query = state
            .controller
            .calibration_version()
            .map_err(Failure::Ingress)?
            .ok_or(EINVAL)?;
        boot.observe_calibration_query(query)
            .map_err(Failure::Firmware)?;
        kernel::pr_info!(
            "Wave7 calibration-version boot={:?} query={:?}\n",
            query.boot(),
            query.state()
        );
        Ok(())
    }

    #[inline(never)]
    fn progress_calibration_version(
        &self,
        state: &mut State<P>,
        group: &mut datapath_group::Group,
        boot: &mut Boot<impl AsRef<[u8]>>,
        now: u64,
    ) -> core::result::Result<Progress, Failure> {
        if let Some(pending) = state
            .controller
            .prepare_calibration_version()
            .map_err(Failure::Prepare)?
        {
            // Optional telemetry: do not wait for an unsequenced reply.
            return Self::stage_command(state, pending, None, now);
        }
        Self::log_calibration_query(state, boot)?;
        group.observe_runtime(self.boot(), GroupStage::Published)?;
        state.stage = Stage::WaitPublished;
        Ok(Progress::Advanced)
    }

    #[inline(never)]
    fn trace_startup_timeout(&self, state: &State<P>, reason: &Failure) {
        pr_info!(
            "Wave7 HIF startup timeout {:?}: {:?}\n",
            self.boot(),
            reason
        );
        if state.controller.group_admission().crashed() {
            return;
        }
        // Keep the original failure even if its powered readback is
        // unavailable. Do not retry commands or claim hardware completion.
        let result = self.0.resources.with(|armed| {
            let mapping = armed.fixed_mapping()?;
            let hif = state.hif.as_ref().ok_or(EINVAL)?;
            let table = state.storage.read.as_ref().ok_or(EINVAL)?;
            hif.trace_startup_timeout(mapping, table);
            Ok(())
        });
        if let Err(error) = result {
            pr_info!(
                "Wave7 HIF timeout {:?}: CE observation unavailable {:?}\n",
                self.boot(),
                error
            );
        }
    }

    /// Drive all mandatory pre-runtime control messages under the same
    /// publication gate. No peer worker is synchronously joined or waited on.
    #[inline(never)]
    pub(super) fn progress(
        &self,
        boot: &mut Boot<impl AsRef<[u8]>>,
        group: &mut datapath_group::Group,
        test_mode: bool,
        decap: Decap,
        now: impl Fn() -> u64,
    ) -> core::result::Result<Progress, Failure> {
        let mut state = self.0.state.lock();
        let progress = self.progress_locked(&mut state, boot, group, test_mode, decap, &now)?;
        // A group barrier that is already satisfied wins over a stale
        // timer invocation. Only an actually unsatisfied wait is timed.
        let waiting = match progress {
            Progress::Wait if state.active && state.clock.deadline().is_none() => {
                state.stage.waiting()
            }
            _ => None,
        };
        state
            .group_wait
            .observe(waiting, now())
            .map_err(Failure::GroupWait)?;
        Ok(progress)
    }

    #[inline(never)]
    fn progress_locked(
        &self,
        state: &mut State<P>,
        boot: &mut Boot<impl AsRef<[u8]>>,
        group: &mut datapath_group::Group,
        test_mode: bool,
        decap: Decap,
        now: &impl Fn() -> u64,
    ) -> core::result::Result<Progress, Failure> {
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
                pr_info!(
                    "Wave7 HTC ready: boot={:?} elapsed_ms={}\n",
                    self.boot(),
                    now()
                );
                return Ok(Progress::Advanced);
            }
            return match state.clock.due(now()) {
                Due::Wait => Ok(Progress::Wait),
                Due::PollReady => {
                    state.hif.as_ref().ok_or(EINVAL)?.poll_ready()?;
                    state.clock.polled(now())?;
                    Ok(Progress::Wait)
                }
                Due::ReadyTimeout => {
                    let failure = Failure::ReadyTimeout;
                    self.trace_startup_timeout(state, &failure);
                    Err(failure)
                }
                _ => Err(EINVAL.into()),
            };
        }
        // Report only a new stage, not each changed refill deadline.
        // The serialized owner observes this directly, before attempting
        // the next command or group transition.
        let stage = core::mem::discriminant(&state.stage);
        if state.reported_stage != Some(stage) {
            state.reported_stage = Some(stage);
            pr_info!(
                "Wave7 HIF stage: boot={:?} stage={:?} elapsed_ms={}\n",
                self.boot(),
                state.stage,
                now()
            );
        }
        Self::retain_calibration_version(&state, boot)?;
        if state.stage == Stage::Runtime {
            state.controller.startup_state().map_err(Failure::Ingress)?;
            return Ok(Progress::Runtime);
        }
        match Self::advance_command(state, now) {
            Ok(Some(progress)) => return Ok(progress),
            Ok(None) => {}
            Err(failure) => {
                if matches!(
                    failure,
                    Failure::ResponseTimeout(_) | Failure::PublicationTimeout(_)
                ) {
                    self.trace_startup_timeout(state, &failure);
                }
                return Err(failure);
            }
        }
        match state.stage {
            Stage::Connect => {
                let (phase, _) = state.controller.startup_state().map_err(Failure::Ingress)?;
                match phase {
                    ControlPhase::Running => {
                        state.stage = Stage::Discovery {
                            expires: now()
                                .checked_add(htc_startup::WMI_READY_MS)
                                .ok_or(EOVERFLOW)?,
                        };
                        Ok(Progress::Advanced)
                    }
                    ControlPhase::Connecting => {
                        let pending = state
                            .controller
                            .prepare_control()
                            .map_err(Failure::Prepare)?
                            .ok_or(EINVAL)?;
                        Self::stage_command(state, pending, Some(Response::Connect), now())
                    }
                    _ => Err(EINVAL.into()),
                }
            }
            Stage::Discovery { expires } => {
                self.discover(state, boot, group, decap, expires, now())
            }
            Stage::Cookies => Self::progress_cookies(state, group, now()),
            Stage::Htt => Self::progress_htt(state, test_mode, now()),
            Stage::Group => Self::progress_group(state, group),
            Stage::WaitGroup => {
                if !group.installed() {
                    return Ok(Progress::Wait);
                }
                state.stage = if group.mlo().is_some() {
                    Stage::MloSetup
                } else {
                    Stage::WaitMloReady
                };
                Ok(Progress::Advanced)
            }
            Stage::MloSetup => self.progress_mlo_setup(state, group, now()),
            Stage::WaitMloSetup => {
                use wireless_ath12k::wmi_mlo_setup::Phase;
                if group.mlo().ok_or(EINVAL)?.phase() != Phase::Ready {
                    return Ok(Progress::Wait);
                }
                state.stage = Stage::MloReady;
                Ok(Progress::Advanced)
            }
            Stage::MloReady => self.progress_mlo_ready(state, group, now()),
            Stage::WaitMloReady => {
                if !group.mlo_complete() {
                    return Ok(Progress::Wait);
                }
                let State {
                    storage, datapath, ..
                } = state;
                datapath.as_mut().ok_or(EINVAL)?.bind_origin(
                    &self.0.resources,
                    storage.read.as_ref().ok_or(EINVAL)?,
                    group,
                )?;
                state.stage = Stage::WaitPools;
                Ok(Progress::Advanced)
            }
            Stage::WaitPools => {
                if group.pools().is_none() {
                    return Ok(Progress::Wait);
                }
                let next = now();
                // Native startup allocation retry budget, not a wire timeout.
                state.stage = Stage::Refill {
                    expires: next.checked_add(5_000).ok_or(EOVERFLOW)?,
                    next,
                };
                Ok(Progress::Advanced)
            }
            Stage::Refill { expires, next } => {
                if group.primed() {
                    state.stage = Stage::Assemble;
                    return Ok(Progress::Advanced);
                }
                let current = now();
                if current >= expires {
                    return Err(Failure::RefillTimeout);
                }
                if current < next {
                    return Ok(Progress::Wait);
                }
                let progress = group.prime(128)?;
                if group.primed() {
                    return Ok(Progress::Advanced);
                }
                let next = if progress == Pending::Immediate {
                    current
                } else {
                    current.checked_add(1).ok_or(EOVERFLOW)?
                };
                state.stage = Stage::Refill { expires, next };
                Ok(if progress == Pending::Immediate {
                    Progress::Advanced
                } else {
                    Progress::Wait
                })
            }
            Stage::Assemble => {
                state
                    .datapath
                    .as_mut()
                    .ok_or(EINVAL)?
                    .assemble(&self.0.resources, group)?;
                let next = now();
                state.stage = Stage::MonitorRefill {
                    expires: next.checked_add(5_000).ok_or(EOVERFLOW)?,
                    next,
                };
                Ok(Progress::Advanced)
            }
            Stage::MonitorRefill { expires, next } => {
                let current = now();
                let runtime = state.datapath.as_mut().ok_or(EINVAL)?.runtime_mut()?;
                if runtime.primed() {
                    state.stage = Stage::Register;
                    return Ok(Progress::Advanced);
                }
                if current >= expires {
                    return Err(Failure::RefillTimeout);
                }
                if current < next {
                    return Ok(Progress::Wait);
                }
                let pending = runtime.prime(128)?;
                if runtime.primed() {
                    state.stage = Stage::Register;
                    return Ok(Progress::Advanced);
                }
                let next = if pending == Pending::Immediate {
                    current
                } else {
                    current.checked_add(1).ok_or(EOVERFLOW)?
                };
                state.stage = Stage::MonitorRefill { expires, next };
                Ok(if pending == Pending::Immediate {
                    Progress::Advanced
                } else {
                    Progress::Wait
                })
            }
            Stage::Register => {
                let State {
                    datapath,
                    interrupts,
                    controller,
                    ..
                } = state;
                datapath.as_mut().ok_or(EINVAL)?.register(
                    group,
                    interrupts.as_ref().ok_or(EINVAL)?,
                    controller,
                )?;
                group.observe_runtime(self.boot(), GroupStage::Bound)?;
                state.stage = Stage::WaitBound;
                Ok(Progress::Advanced)
            }
            Stage::WaitBound => {
                if group.runtime_stage() < GroupStage::Bound {
                    return Ok(Progress::Wait);
                }
                let rings = state
                    .datapath
                    .as_ref()
                    .and_then(|dp| dp.lmac.as_ref())
                    .ok_or(EINVAL)?
                    .initialized();
                state
                    .controller
                    .begin_lmac(rings, group.cookies().ok_or(EINVAL)?)
                    .map_err(Failure::Prepare)?;
                state.stage = Stage::Lmac;
                Ok(Progress::Advanced)
            }
            Stage::Lmac => {
                if let Some(pending) = state.controller.prepare_lmac().map_err(Failure::Prepare)? {
                    // These commands complete on CE publication, not a firmware ACK.
                    return Self::stage_command(state, pending, None, now());
                }
                if !state
                    .controller
                    .lmac_published()
                    .map_err(Failure::Ingress)?
                {
                    return Err(EINVAL.into());
                }
                // DFS belongs to the qualified RF owner. Optional
                // calibration telemetry is independent of detector setup.
                state.stage = Stage::CalibrationVersion;
                Ok(Progress::Advanced)
            }
            Stage::CalibrationVersion => {
                self.progress_calibration_version(state, group, boot, now())
            }
            Stage::WaitPublished => {
                if group.runtime_stage() < GroupStage::Published {
                    return Ok(Progress::Wait);
                }
                state
                    .datapath
                    .as_mut()
                    .ok_or(EINVAL)?
                    .runtime_mut()?
                    .start()?;
                group.observe_runtime(self.boot(), GroupStage::Enabled)?;
                state.stage = Stage::WaitEnabled;
                Ok(Progress::Advanced)
            }
            Stage::WaitEnabled => {
                if group.runtime_stage() < GroupStage::Enabled {
                    return Ok(Progress::Wait);
                }
                state.stage = Stage::Runtime;
                Ok(Progress::Runtime)
            }
            Stage::Runtime => Ok(Progress::Runtime),
        }
    }

    #[inline(never)]
    fn progress_cookies(
        state: &mut State<P>,
        group: &mut datapath_group::Group,
        now: u64,
    ) -> core::result::Result<Progress, Failure> {
        let Some(cookies) = group.cookies() else {
            return Ok(Progress::Wait);
        };
        let hardware = state
            .datapath
            .as_ref()
            .and_then(|dp| dp.hardware.as_ref())
            .ok_or(EINVAL)?;
        let pending = state
            .controller
            .prepare_init(
                hardware.umac.as_ref().ok_or(EINVAL)?,
                hardware.idle.as_ref().ok_or(EINVAL)?,
                hardware.lookup.as_ref().ok_or(EINVAL)?,
                cookies,
            )
            .map_err(Failure::Prepare)?;
        state.stage = Stage::Htt;
        Self::stage_command(state, pending, Some(Response::WmiInit), now)
    }

    #[inline(never)]
    fn progress_htt(
        state: &mut State<P>,
        test_mode: bool,
        now: u64,
    ) -> core::result::Result<Progress, Failure> {
        if state
            .controller
            .radio_ready()
            .map_err(Failure::Ingress)?
            .is_none()
        {
            return Err(EINVAL.into());
        }
        let metadata = if test_mode {
            MetadataVersion::V1
        } else {
            MetadataVersion::V2
        };
        let pending = state
            .controller
            .prepare_htt_version(metadata)
            .map_err(Failure::Prepare)?;
        state.stage = Stage::Group;
        Self::stage_command(state, pending, Some(Response::HttVersion), now)
    }

    #[inline(never)]
    fn progress_mlo_setup(
        &self,
        state: &mut State<P>,
        group: &mut datapath_group::Group,
        now: u64,
    ) -> core::result::Result<Progress, Failure> {
        let group = group.mlo().ok_or(EINVAL)?;
        if let Some(receipt) = state.controller.mlo_setup().map_err(Failure::Ingress)? {
            group.complete_setup(receipt).map_err(|_| EINVAL)?;
            pr_info!(
                "Wave7 MLO setup accepted: boot={:?} max_ml_peer_ids={}\n",
                self.boot(),
                receipt.max_ml_peer_ids()
            );
            state.stage = Stage::WaitMloSetup;
            return Ok(Progress::Advanced);
        }
        let setup = group.command(self.boot()).map_err(|_| EINVAL)?;
        pr_info!("Wave7 MLO setup: {:?}\n", setup);
        let pending = state
            .controller
            .prepare_mlo_setup(setup)
            .map_err(Failure::Prepare)?;
        Self::stage_command(state, pending, Some(Response::MloSetup), now)
    }

    #[inline(never)]
    fn progress_mlo_ready(
        &self,
        state: &mut State<P>,
        group: &mut datapath_group::Group,
        now: u64,
    ) -> core::result::Result<Progress, Failure> {
        let group = group.mlo().ok_or(EINVAL)?;
        if let Some(permit) = state.controller.mlo_ready().map_err(Failure::Ingress)? {
            group.published(permit).map_err(|_| EINVAL)?;
            pr_info!("Wave7 MLO READY published: boot={:?}\n", self.boot());
            state.stage = Stage::WaitMloReady;
            return Ok(Progress::Advanced);
        }
        let permit = group.ready(self.boot()).map_err(|_| EINVAL)?;
        let pending = state
            .controller
            .prepare_mlo_ready(permit)
            .map_err(Failure::Prepare)?;
        Self::stage_command(state, pending, None, now)
    }

    #[inline(never)]
    fn progress_group(
        state: &mut State<P>,
        group: &mut datapath_group::Group,
    ) -> core::result::Result<Progress, Failure> {
        let radio = state
            .controller
            .radio_ready()
            .map_err(Failure::Ingress)?
            .ok_or(EINVAL)?;
        let version = state
            .controller
            .htt_version()
            .map_err(Failure::Ingress)?
            .ok_or(EINVAL)?;
        group.ready(radio, version)?;
        state.stage = Stage::WaitGroup;
        Ok(Progress::Advanced)
    }

    pub(super) fn deadline(&self) -> Option<u64> {
        let state = self.0.state.lock();
        if state.closed {
            None
        } else {
            let local = match state.stage {
                Stage::Discovery { expires } => Some(expires),
                Stage::Refill { expires, next } | Stage::MonitorRefill { expires, next } => {
                    Some(expires.min(next))
                }
                _ => state.clock.deadline(),
            };
            [local, state.group_wait.deadline()]
                .into_iter()
                .flatten()
                .min()
        }
    }

    /// Reborrow the original runtime in process context only. Callbacks
    /// must never acquire this mutex or synchronously join the HIF.
    pub(crate) fn with_runtime<R>(&self, f: impl FnOnce(Runtime<'_, P>) -> Result<R>) -> Result<R> {
        let mut state = self.0.state.lock();
        if state.stage != Stage::Runtime || state.closed || !state.controller.group_open() {
            return Err(ENODEV);
        }
        let State {
            controller,
            hif,
            datapath,
            ..
        } = &mut **state;
        let dp = datapath.as_deref_mut().ok_or(EINVAL)?;
        f(Runtime {
            resources: &self.0.resources,
            controller,
            hif: hif.as_ref().ok_or(EINVAL)?,
            radio: dp
                .runtime
                .as_ref()
                .and_then(|runtime| runtime.radio())
                .ok_or(EINVAL)?,
            lookup: dp
                .hardware
                .as_mut()
                .and_then(|hardware| hardware.lookup.as_deref_mut())
                .ok_or(EINVAL)?,
        })
    }

    /// Reserve the original terminal control after the upper producers
    /// join, retaining the mapped packet in the existing HIF owner.
    #[cfg(wireless_redox_powered_idle_trial)]
    pub(super) fn prepare_terminal_control(
        &self,
        action: htc::TerminalAction,
    ) -> Result<ControlTicket> {
        let controller = {
            let state = self.0.state.lock();
            if state.stage != Stage::Runtime || state.closed || state.pending.is_some() {
                return Err(EBUSY);
            }
            state.controller.clone()
        };
        // No HIF mutex across the original process-delivery join.
        controller.join_delivery()?;
        let mut state = self.0.state.lock();
        if state.stage != Stage::Runtime || state.closed || state.pending.is_some() {
            return Err(EBUSY);
        }
        let pending = controller
            .prepare_terminal_control(action)
            .map_err(|error| {
                pr_err!(
                    "Wave7 terminal control preparation failed: action={:?} boot={:?} error={:?}\n",
                    action,
                    self.boot(),
                    error
                );
                EIO
            })?;
        let ticket = pending.ticket();
        state.pending = Some(pending);
        let Some(htc::Ticket::Terminal(actual, ticket)) = ticket else {
            return Err(EINVAL);
        };
        if actual != action {
            return Err(EINVAL);
        }
        Ok(ticket)
    }

    /// The original mapped frame remains retained on publication failure.
    #[cfg(wireless_redox_powered_idle_trial)]
    pub(super) fn publish_terminal_control(
        &self,
        action: htc::TerminalAction,
        ticket: ControlTicket,
    ) -> Result {
        let mut state = self.0.state.lock();
        if state.stage != Stage::Runtime || state.closed || ticket.boot() != self.boot() {
            return Err(EBUSY);
        }
        let State {
            controller,
            hif,
            pending,
            ..
        } = &mut **state;
        let frame = pending.as_mut().ok_or(EINVAL)?;
        if frame.ticket() != Some(htc::Ticket::Terminal(action, ticket)) {
            return Err(EINVAL);
        }
        if !controller
            .publish(hif.as_ref().ok_or(EINVAL)?, frame)
            .map_err(|error| {
                pr_err!(
                    "Wave7 terminal control publication failed: action={:?} boot={:?} error={:?}\n",
                    action,
                    self.boot(),
                    error
                );
                EIO
            })?
        {
            return Err(EBUSY);
        }
        drop(pending.take());
        pr_info!(
            "Wave7 terminal control published: action={:?} boot={:?} ticket={:?}\n",
            action,
            self.boot(),
            ticket
        );
        Ok(())
    }

    /// Wait without holding the HIF mutex. The original CE receive worker
    /// commits the actual HTC control acknowledgement and wakes this owner.
    #[cfg(wireless_redox_powered_idle_trial)]
    pub(super) fn wait_terminal_control(
        &self,
        action: htc::TerminalAction,
        ticket: ControlTicket,
    ) -> Result {
        let controller = {
            let state = self.0.state.lock();
            if state.stage != Stage::Runtime || state.closed || ticket.boot() != self.boot() {
                return Err(EBUSY);
            }
            state.controller.clone()
        };
        // Same bounded firmware response budget as WMI startup.
        controller.wait_terminal_control(action, ticket, htc_startup::WMI_READY_MS as u32)?;
        pr_info!(
            "Wave7 terminal control acknowledged: action={:?} boot={:?} ticket={:?}\n",
            action,
            self.boot(),
            ticket
        );
        Ok(())
    }

    pub(super) fn close(&self) -> Result {
        let mut state = self.0.state.lock();
        state.closed = true;
        if let Some(recovery) = &mut state.recovery {
            recovery.close();
        }
        state.controller.close();
        if let Some(runtime) = state.datapath.as_ref().and_then(|dp| dp.runtime.as_ref()) {
            runtime.close();
        }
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
        if let Some(runtime) = state.datapath.as_ref().and_then(|dp| dp.runtime.as_ref()) {
            runtime.mask();
        }
        if let Some(hif) = &mut state.hif {
            hif.mask_interrupts()?;
        }
        Ok(())
    }

    pub(super) fn join(&self) -> Result {
        let controller = {
            let mut state = self.0.state.lock();
            if !state.closed {
                return Err(EBUSY);
            }
            if let Some(recovery) = &mut state.recovery {
                recovery.join()?;
            }
            if let Some(hif) = &mut state.hif {
                hif.join()?;
            }
            if let Some(runtime) = state.datapath.as_mut().and_then(|dp| dp.runtime.as_mut()) {
                runtime.join()?;
            }
            state.controller.clone()
        };
        // CE producers have joined. The original process dispatcher may
        // join upper-layer receipts, so never flush it under the HIF mutex.
        controller.join_delivery()?;
        self.0.state.lock().joined = true;
        Ok(())
    }

    /// Borrow the original installed radio only after all normal HIF
    /// producers join. No runtime or upper callback authority is returned.
    fn joined_cache_radio(&self) -> Result<Arc<datapath::RadioOf<P>>> {
        let radio = {
            let state = self.0.state.lock();
            if !state.closed || !state.joined || state.drained || state.released {
                return Err(EBUSY);
            }
            state
                .datapath
                .as_ref()
                .and_then(|dp| dp.runtime.as_ref())
                .and_then(|runtime| runtime.installed_radio())
                .cloned()
                .ok_or(ENODEV)?
        };
        if radio.boot() != self.boot() {
            return Err(EINVAL);
        }
        Ok(radio)
    }

    fn cache_readback(&self) -> Result<dp_hw::observation::ReoCacheBlock> {
        self.0
            .resources
            .with(|armed| armed.fixed_mapping()?.observe_reo_cache_block())
    }

    #[inline(never)]
    pub(crate) fn cache_prepare_step(&self, deadline_ns: u64) -> Result<bool> {
        self.joined_cache_radio()?.cache_prepare_step(deadline_ns)
    }

    #[inline(never)]
    pub(crate) fn cache_flush_step(
        &self,
        original: dp_hw::observation::ReoCacheBlock,
        address: u64,
        deadline_ns: u64,
    ) -> Result<wireless_ath12k::reo::CacheProgress> {
        self.joined_cache_radio()?
            .cache_flush_step(original, address, deadline_ns, || self.cache_readback())
    }

    #[inline(never)]
    pub(crate) fn cache_revalidate(&self) -> Result<wireless_ath12k::reo::CacheRestore> {
        self.joined_cache_radio()?
            .cache_revalidate(|| self.cache_readback())
    }

    #[inline(never)]
    pub(crate) fn cache_unblock_step(
        &self,
        deadline_ns: u64,
    ) -> Result<wireless_ath12k::reo::RestoreProgress> {
        self.joined_cache_radio()?
            .cache_unblock_step(deadline_ns, || self.cache_readback())
    }

    /// Transfer the single retained stop plan derived from the exact
    /// initialized UMAC inventory, including initialization that completed
    /// before runtime/cursor binding. Only the joined recovery owner may
    /// acquire it. The caller retains the original plan across all failed
    /// physical operations; it must never rebaseline the source cursors.
    /// Missing full initialization is not evidence that DMA is absent.
    #[inline(never)]
    pub(crate) fn take_host_source_stop(&self) -> Result<KBox<dp_hw::HostSourceStop>> {
        self.take_host_stop(1, dp_hw::Initialized::host_source_stop)
    }

    pub(crate) fn take_host_destination_stop(&self) -> Result<KBox<dp_hw::HostDestinationStop>> {
        self.take_host_stop(2, dp_hw::Initialized::host_destination_stop)
    }

    #[inline(never)]
    fn take_host_stop<const N: usize>(
        &self,
        flag: u8,
        construct: fn(
            &dp_hw::Initialized,
        ) -> core::result::Result<dp_hw::HostRingStop<N>, dp_hw::Error>,
    ) -> Result<KBox<dp_hw::HostRingStop<N>>> {
        let mut state = self.0.state.lock();
        if !state.closed || !state.joined || state.drained || state.released {
            return Err(EBUSY);
        }
        let dp = state.datapath.as_deref_mut().ok_or(ENODEV)?;
        if dp.host_stop_taken & flag != 0 {
            return Err(EBUSY);
        }
        let initialized = match (
            dp.umac.as_ref(),
            dp.hardware
                .as_ref()
                .and_then(|hardware| hardware.umac.as_ref()),
        ) {
            (Some(inventory), None) => inventory.initialized(),
            (None, Some(initialized)) => initialized,
            (None, None) => return Err(ENODEV),
            (Some(_), Some(_)) => return Err(EINVAL),
        };
        if initialized.init().boot() != self.boot() {
            return Err(EINVAL);
        }
        let plan = allocate_host_stop(initialized, construct)?;
        dp.host_stop_taken |= flag;
        Ok(plan)
    }

    pub(super) fn drain<'a>(&'a self, proof: &'a Quiesced) -> Result<Drained<'a, P>> {
        let controller = {
            let mut state = self.0.state.lock();
            if !state.joined || !proof.contains(self.boot()) {
                return Err(EBUSY);
            }
            if let Some(hif) = &mut state.hif {
                hif.drain(proof).map_err(|_| EIO)?;
            }
            state.storage.drain(proof)?;
            state.controller.clone()
        };
        // Fenced management retirement delivers original CPU owners to
        // the upper protocol. The single recovery cursor owns this phase.
        controller.drain_management(proof)?;
        let mut state = self.0.state.lock();
        let State {
            controller,
            datapath,
            ..
        } = &mut **state;
        if let Some(monitor) = datapath.as_mut().and_then(|dp| dp.tx_monitor.as_mut()) {
            monitor.drain(controller, proof)?;
        }
        if let Some(runtime) = state.datapath.as_mut().and_then(|dp| dp.runtime.as_mut()) {
            runtime.drain(proof)?;
        }
        // This frame never reached a CE doorbell. Try normal credit
        // cancellation first; if the transport is already faulted, its
        // dead epoch is retained with the controller until group release.
        let State {
            controller,
            pending,
            recovery,
            ..
        } = &mut **state;
        if let Some(frame) = pending {
            let _ = controller.cancel(frame);
        }
        drop(pending.take());
        if let Some(recovery) = recovery {
            recovery.drain(controller);
        }
        state.drained = true;
        Ok(Drained { owner: self, proof })
    }

    /// # Safety
    /// All external register users must have been joined and fenced.
    /// The original DP/NAPI registrations are retired by this owner.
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
        // Datapath owns the same device-wide RDP and IRQ domain.
        if let Some(dp) = &mut state.datapath {
            dp.release(proof)?;
        }
        state.datapath = None;
        state.storage.release(proof)?;
        if let Some(recovery) = &mut state.recovery {
            recovery.release(proof)?;
        }
        drop(state.recovery.take());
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
