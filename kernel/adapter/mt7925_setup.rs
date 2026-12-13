// SPDX-License-Identifier: GPL-2.0-only
//! Compose the native boot, PCI, mailbox and five WFDMA ring owners.
//!
//! Allocate before exposing descriptor addresses. Once addresses may be
//! visible, failure returns the still-owned setup for explicit fenced
//! retirement instead of implicitly freeing a hardware-owned mapping.

use core::num::{NonZeroU16, NonZeroUsize};
use kernel::{
    alloc::KVBox,
    device::{Bound, Core, Device},
    pci,
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_mt7925::{
    boot::{self, Boot, Time},
    device_config, dma, dma_link, filter,
    firmware::PatchOutcome,
    hif, offchannel,
    pci::RingKind,
    plane, pm, regulatory, regulatory_gate, ring, roc, rx, scan, scheduled,
    session::Epoch,
};

use super::{
    mt7925::ReceiveSink,
    mt7925::{
        Bar, CommandRing, Fence, FragmentSlots, HardwareRing, LinuxTime, Prepared, ReceiveError,
        ReceiveQueue, Slots,
    },
    mt7925_cqm,
    mt7925_inbox::{Events, Mailbox},
    mt7925_irq::ControlPlane,
    mt7925_offchannel::{self, Controller, EventRouter, Observer},
    mt7925_pci::{CloseReport, ImageFailure, Images, Registered, Resources},
    mt7925_scan,
    mt7925_service::{DataTx, Engine, PowerFailure, Recovery},
};

pub(crate) type DataRing<T> = ring::Ring<HardwareRing, Slots<T>>;

fn allocate_ring<T>(device: &Device<Bound>, bar: &Bar, kind: RingKind) -> Result<DataRing<T>> {
    let prepared = Prepared::allocate(device, bar.epoch(), kind)?;
    let memory = prepared.memory();
    let slots = Slots::allocate(kind)?;
    let backend = prepared.bind(bar).map_err(|_| EINVAL)?;
    // No address has been published. The initial CPU-only ring is empty;
    // configure below verifies hardware is stopped and sets both indices.
    ring::Ring::new_after_reset(memory, slots, 0, backend).map_err(|_| EINVAL)
}

#[derive(Clone, Copy)]
pub(crate) struct ReceiveLimits {
    pub(crate) fragments: NonZeroUsize,
    pub(crate) bytes: NonZeroUsize,
    pub(crate) extent: NonZeroU16,
}

fn allocate_receive(
    device: &Device<Bound>,
    bar: &Bar,
    kind: RingKind,
    limits: ReceiveLimits,
) -> Result<ReceiveQueue> {
    let ring = allocate_ring(device, bar, kind)?;
    let assembly = rx::Assembler::new(FragmentSlots::allocate(limits.fragments)?, limits.bytes)
        .map_err(|_| EINVAL)?;
    ReceiveQueue::new(ring, assembly).map_err(|_| EINVAL)
}

/// Heap-resident inventory of private, unarmed rings. Individual transfers
/// avoid putting the full ring aggregate on a kernel call stack.
pub(super) struct RingSet<T> {
    pub(super) data: Option<DataRing<T>>,
    pub(super) mcu: Option<CommandRing>,
    pub(super) firmware: Option<CommandRing>,
    pub(super) rx_mcu: Option<ReceiveQueue>,
    pub(super) rx_data: Option<ReceiveQueue>,
}

impl<T> RingSet<T> {
    #[inline(never)]
    fn allocate(device: &Device<Bound>, bar: &Bar, limits: ReceiveLimits) -> Result<KBox<Self>> {
        let mut rings = KBox::new_uninit(GFP_KERNEL)?.write(
            const {
                Self {
                    data: None,
                    mcu: None,
                    firmware: None,
                    rx_mcu: None,
                    rx_data: None,
                }
            },
        );
        rings.data = Some(allocate_ring(device, bar, RingKind::TxData)?);
        rings.mcu = Some(allocate_ring(device, bar, RingKind::TxMcu)?);
        rings.firmware = Some(allocate_ring(device, bar, RingKind::TxFirmware)?);
        rings.rx_mcu = Some(allocate_receive(device, bar, RingKind::RxMcu, limits)?);
        rings.rx_data = Some(allocate_receive(device, bar, RingKind::RxData, limits)?);
        Ok(rings)
    }
}

#[derive(Debug)]
pub(crate) enum Failure {
    Kernel(Error),
    Image(ImageFailure),
    Boot(boot::Error<Error>),
    Plane(plane::Error<Error>),
    StopTimeout,
    Refill { kind: RingKind, error: ReceiveError },
    Download(boot::DownloadError<Error, dma_link::Error<Error, Error>>),
    Configuration(device_config::Error<dma_link::Error<Error, Error>>),
    Regulatory(regulatory::Failure<dma_link::Error<Error, Error>>),
    Offchannel(mt7925_offchannel::Failure),
    ReceiveFilter(filter::Failure<dma_link::Error<Error, Error>>),
    Start(super::mt7925_pci::StartFailure),
    Power(PowerFailure),
    Pause(CloseReport),
}

/// Explicit laboratory diagnostic result. This is not a production
/// capability or an adaptive RF policy input.
#[derive(Debug)]
pub(crate) enum DiagnosticFailure {
    Kernel(Error),
    Association(wireless_mt7925::cnm_residency::Error),
    Exchange(wireless_mt7925::transport::CheckedFailure<
        dma_link::Error<Error, Error>, wireless_mt7925::hminfo::Error,
    >),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PowerState {
    Awake,
    // Qualified HIF gate, with original PCI/DMA and IRQ owners retained.
    HifHeld,
    Sleeping,
    // HIF resume is possible over the still-running (or restored) DMA,
    // but no qualified event-only join is admitted during rollback.
    HifResumePending,
    Faulted,
}

#[derive(Clone, Copy)]
enum HifObservation {
    NonWowIdle,
    RxFilterIdle,
    GeneratedTxIdle,
    ResultSource,
    TaskWait { suspended: bool },
    Gate { suspended: bool },
}

struct RetirementLayouts {
    station: wireless_mt7925::station::retirement::Layout,
    hif: hif::PcieGateLayout,
}

/// PCI/firmware and control owner independent of the installed ring workers.
pub(crate) struct Context {
    pub(crate) resources: Resources,
    pub(crate) control: Arc<ControlPlane>,
    pub(crate) mailbox: Arc<Mailbox>,
    receive_extent: NonZeroU16,
    boot: Boot,
    hif: hif::Owner,
    sleep_policy: pm::Owner,
    power: PowerState,
    images: Images,
    inventory: Option<device_config::Inventory>,
    retirement_layouts: Option<RetirementLayouts>,
    radio: regulatory::Regulatory,
    host_gate: Arc<regulatory_gate::Gate>,
    scan_routes: Arc<mt7925_scan::Routes>,
    interfaces: Arc<super::mt7925_interface::Interfaces>,
    pub(crate) offchannel: Arc<Controller>,
    pub(crate) cqm: Arc<mt7925_cqm::Controller>,
    receive_filter: Arc<Mutex<filter::Owner>>,
    channels: KVBox<regulatory::Table>,
    policy_scratch: KVVec<u8>,
}

impl Context {
    /// Compose both native event owners with the original station registry.
    pub(crate) fn event_router<
        E: mt7925_cqm::Observer,
        T: Send + 'static,
        C: super::mt7925_status::Delivery<T>,
    >(
        &self,
        stations: &Arc<super::mt7925_station::Stations<T, C>>,
        other: E,
    ) -> mt7925_cqm::EventsFor<E, T, C> {
        Controller::router(
            &self.offchannel,
            self.scan_routes.clone(),
            mt7925_cqm::Controller::router(&self.cqm, stations, other),
        )
    }

    pub(crate) const fn receive_extent(&self) -> NonZeroU16 {
        self.receive_extent
    }

    /// Download using the exact installed command engine after IRQ and DMA
    /// start. Ordinary MAC commands remain the caller's responsibility until
    /// this operation reaches the firmware-ready state.
    pub(crate) fn download<EV: Events, S: ReceiveSink, T, F>(
        &mut self,
        engine: &Engine<EV, S, T, F>,
    ) -> core::result::Result<PatchOutcome, Failure> {
        let images = self.images.parsed().map_err(Failure::Image)?;
        let mut port = ControlPlane::port(&self.control);
        let aspm = self.resources.aspm();
        let outcome = engine
            .command(|transport| {
                self.boot
                    .download(&mut port, &mut LinuxTime, transport, images, aspm)
            })
            .map_err(Failure::Kernel)?;
        outcome.map_err(Failure::Download)
    }

    pub(crate) fn ready_for(&self, epoch: Epoch) -> bool {
        !self.mailbox.is_closed()
            && self.power == PowerState::Awake
            && self.hif.state() == hif::State::Active
            && self.sleep_policy.state() == pm::State::Runtime
            && self.boot.state() == boot::State::Ready
            && self.boot.epoch() == Some(epoch)
    }

    /// Event consumers may join the original prefixes during a confirmed
    /// HIF hold, while DMA and PCI ownership are still live. The caller
    /// retains the Context/Port operation across the complete join.
    pub(super) fn event_window(&self, epoch: Epoch) -> Option<pm::EventWindow<'_>> {
        if self.mailbox.is_closed()
            || self.resources.epoch() != epoch
            || self.boot.state() != boot::State::Ready
            || self.boot.epoch() != Some(epoch)
            || self.control.dma_state() != dma::State::Running
        {
            return None;
        }
        let window = self.sleep_policy.event_window(&self.hif, epoch)?;
        match (self.power, window.ordinary()) {
            (PowerState::Awake, true) | (PowerState::HifHeld, false) => Some(window),
            _ => None,
        }
    }

    /// Run a single fixed diagnostic through the original command engine
    /// on the exact retained qualified firmware image pair.
    ///
    /// The caller holds the exclusive native Port operation and has
    /// qualified the physical target. No ordinary-operation caller is
    /// installed until the live diagnostic exchange has been measured.
    ///
    /// # Safety
    /// Prior response producers that could alias this wire sequence have
    /// been excluded. The mailbox boundary proves host ordering only.
    #[inline(never)]
    pub(crate) unsafe fn qualify_hminfo<'a, EV: Events, S: ReceiveSink, D, F>(
        &self,
        engine: &Engine<EV, S, D, F>,
        probe: wireless_mt7925::hminfo::Probe,
        output: &'a mut wireless_mt7925::hminfo::Capture<'_>,
    ) -> core::result::Result<wireless_mt7925::hminfo::Exchange<'a>, DiagnosticFailure> {
        self.diagnostic_preflight(engine, output)?;
        engine
            .command(|transport| {
                probe.exchange(transport, output).map_err(DiagnosticFailure::Exchange)
            })
            .map_err(DiagnosticFailure::Kernel)?
    }

    fn diagnostic_preflight<EV: Events, S: ReceiveSink, D, F>(
        &self,
        engine: &Engine<EV, S, D, F>,
        output: &mut wireless_mt7925::hminfo::Capture<'_>,
    ) -> core::result::Result<(), DiagnosticFailure> {
        output.clear();
        if !self.ready_for(self.resources.epoch()) || !engine.matches_mailbox(&self.mailbox) {
            return Err(DiagnosticFailure::Kernel(EBUSY));
        }
        if self.images.digests() != wireless_mt7925::board_policy::Digests::WYSE {
            return Err(DiagnosticFailure::Kernel(ENOTSUPP));
        }
        Ok(())
    }

    /// The same checked laboratory command path, consuming the original
    /// association request rather than accepting an unrelated reply.
    ///
    /// # Safety
    /// Same exclusive operation, exact firmware and producer exclusion
    /// contract as qualify_hminfo.
    #[inline(never)]
    pub(crate) unsafe fn qualify_station_hminfo<'a, EV: Events, S: ReceiveSink, D, F>(
        &self,
        engine: &Engine<EV, S, D, F>,
        request: wireless_mt7925::cnm_residency::StationRequest,
        output: &'a mut wireless_mt7925::hminfo::Capture<'_>,
    ) -> core::result::Result<wireless_mt7925::cnm_residency::StationReply<'a>, DiagnosticFailure> {
        self.diagnostic_preflight(engine, output)?;
        engine
            .command(|transport| request.exchange(transport, output).map_err(DiagnosticFailure::Exchange))
            .map_err(DiagnosticFailure::Kernel)?
    }

    /// Clear the global other-beacon drop bit before admitting a station or radio
    /// transition. No per-BSS power service is disabled by this operation.
    /// Event callbacks must not reenter the receive-filter owner.
    pub(crate) fn allow_other_beacons<EV: Events, S: ReceiveSink, D, F>(
        &self,
        engine: &Engine<EV, S, D, F>,
    ) -> core::result::Result<(), Failure> {
        if !self.ready_for(self.resources.epoch()) || !engine.matches_mailbox(&self.mailbox) {
            return Err(Failure::Kernel(EBUSY));
        }
        let mut filter = self.receive_filter.lock();
        engine
            .command(|transport| filter.allow_other_beacons(transport))
            .map_err(Failure::Kernel)?
            .map_err(Failure::ReceiveFilter)
    }

    /// The station owner holds its operation gate while the checked plan
    /// executes. The mutable Context excludes off-channel admission.
    pub(crate) fn apply_receive_filter<EV: Events, S: ReceiveSink, D, F>(
        &mut self,
        engine: &Engine<EV, S, D, F>,
        matches: impl FnOnce(&EV) -> bool,
        plan: filter::Plan,
    ) -> core::result::Result<(), Failure> {
        if !self.ready_for(self.resources.epoch()) || !engine.matches_mailbox(&self.mailbox) {
            return Err(Failure::Kernel(EBUSY));
        }
        let mut filter = self.receive_filter.lock();
        engine
            .command_checked(matches, |transport| filter.apply(transport, plan))
            .map_err(Failure::Kernel)?
            .map_err(Failure::ReceiveFilter)
    }

    pub(crate) fn offchannel_idle(&self) -> bool {
        self.offchannel.progress(&self.radio) == offchannel::Progress::Idle
    }

    pub(crate) fn home_tx_allowed(&self) -> bool {
        self.host_gate.allowed()
            && matches!(
                self.offchannel.progress(&self.radio),
                offchannel::Progress::Idle | offchannel::Progress::Configured(_)
            )
    }

    pub(crate) fn receive_filter(&self) -> Option<filter::Applied> {
        self.receive_filter.lock().applied()
    }

    /// Submit the normal device-wide sleep preference through the same
    /// exclusive command path. The command has no solicited result.
    pub(crate) fn set_deep_sleep<EV: Events, S: ReceiveSink, T, F>(
        &mut self,
        engine: &Engine<EV, S, T, F>,
        policy: pm::Policy,
    ) -> core::result::Result<(), Failure> {
        if !self.ready_for(self.resources.epoch()) || !engine.matches_mailbox(&self.mailbox) {
            return Err(Failure::Kernel(EBUSY));
        }
        engine
            .command(|transport| self.sleep_policy.set(transport, policy))
            .map_err(Failure::Kernel)?
            .map_err(|error| Failure::Power(PowerFailure::Protocol(error)))
    }

    /// Hold firmware HIF with the original running PCI/DMA and IRQ owners.
    /// The accepted event and qualified idle observations do not constitute
    /// old-producer exclusion. No new ordinary MCU or TX publication is
    /// admitted; an independently fenced retirement can join its events.
    ///
    /// # Safety
    /// The caller serializes the whole device against other lifecycle and
    /// station operations, stops host queues and fences any old HIF result.
    /// No new data owners may be constructed outside the gated TX service.
    /// PCI configuration and bus power must remain accessible until resume.
    pub(super) unsafe fn hold_hif<EV, S, T, F>(
        &mut self,
        engine: &Arc<Engine<EV, S, T, F>>,
        registered: &Registered<Engine<EV, S, T, F>>,
    ) -> core::result::Result<(), Failure>
    where
        EV: Events + Send + 'static,
        S: ReceiveSink + Send + 'static,
        T: DataTx,
        F: Recovery,
    {
        if !self.ready_for(self.resources.epoch())
            || !registered.matches(&self.control, engine)
            || !engine.matches_mailbox(&self.mailbox)
            || self.control.dma_state() != dma::State::Running
            || self.offchannel.progress(&self.radio) != offchannel::Progress::Idle
        {
            return Err(Failure::Kernel(EBUSY));
        }
        let layout = self
            .retirement_layouts
            .as_ref()
            .ok_or(Failure::Kernel(ENODEV))?
            .hif;
        // Native system sleep does not own the independent WoW packet
        // retention path. Check it before altering ordinary HIF state.
        Self::observe_hif(&self.control, layout, HifObservation::NonWowIdle)
            .map_err(Failure::Kernel)?;
        Self::observe_hif(&self.control, layout, HifObservation::RxFilterIdle)
            .map_err(Failure::Kernel)?;
        Self::observe_hif(&self.control, layout, HifObservation::ResultSource)
            .map_err(Failure::Kernel)?;
        if let Err(error) = engine.suspend_hif(&mut self.hif, &mut self.sleep_policy) {
            if !engine.ordinary_admitted() {
                self.power = PowerState::Faulted;
            }
            return Err(Failure::Power(error));
        }
        // The HIF event is confirmed, but IRQ and DMA ownership are still
        // intact. If physical qualification fails here, resume can undo
        // the HIF override on the original transport. Keep admission closed.
        self.power = PowerState::HifResumePending;
        Self::observe_hif(&self.control, layout, HifObservation::GeneratedTxIdle)
            .map_err(Failure::Kernel)?;
        Self::observe_hif(
            &self.control,
            layout,
            HifObservation::Gate { suspended: true },
        )
        .map_err(Failure::Kernel)?;
        Self::observe_hif(&self.control, layout, HifObservation::NonWowIdle)
            .map_err(Failure::Kernel)?;
        Self::observe_hif(&self.control, layout, HifObservation::RxFilterIdle)
            .map_err(Failure::Kernel)?;
        Self::observe_hif(&self.control, layout, HifObservation::GeneratedTxIdle)
            .map_err(Failure::Kernel)?;
        // The accepted result may precede the enclosing WIFI dispatcher
        // return. Require an actual top-level receive wait under the
        // still-closed host admission before touching IRQ/DMA ownership.
        Self::observe_hif(
            &self.control,
            layout,
            HifObservation::TaskWait { suspended: true },
        )
        .map_err(Failure::Kernel)?;
        self.power = PowerState::HifHeld;
        Ok(())
    }

    /// Suspend a retained, firmware-ready device. Keep every DMA owner
    /// allocated; the HIF event and idle WFDMA are not retirement fences.
    ///
    /// # Safety
    /// The caller retains the original device, stops/joins upper producers,
    /// fences old HIF results and preserves PCI access until return.
    pub(crate) unsafe fn suspend<EV, S, T, F>(
        &mut self,
        engine: &Arc<Engine<EV, S, T, F>>,
        registered: &Registered<Engine<EV, S, T, F>>,
    ) -> core::result::Result<(), Failure>
    where
        EV: Events + Send + 'static,
        S: ReceiveSink + Send + 'static,
        T: DataTx,
        F: Recovery,
    {
        // SAFETY: the caller holds the complete original power operation.
        unsafe { self.hold_hif(engine, registered) }?;
        // Once IRQ/DMA mutation starts, a partial failure is not known to
        // be reversible without independently qualifying the hardware.
        self.power = PowerState::Faulted;
        let pause = registered.pause_and_join();
        if !pause.succeeded() {
            return Err(Failure::Pause(pause));
        }
        self.control.begin_suspend().map_err(Failure::Plane)?;
        let mut time = LinuxTime;
        let deadline = time.now_ms().saturating_add(100);
        loop {
            if self.control.poll_suspended().map_err(Failure::Plane)? {
                break;
            }
            if time.now_ms() >= deadline {
                return Err(Failure::StopTimeout);
            }
            time.sleep_ms(1);
        }
        self.boot
            .release_to_firmware(&mut ControlPlane::port(&self.control), &mut time)
            .map_err(Failure::Boot)?;
        self.power = PowerState::Sleeping;
        Ok(())
    }

    /// Resume the same firmware epoch only if all retained ring configuration
    /// survives. Also rolls back a confirmed HIF suspend whose physical gate
    /// failed qualification before IRQ/DMA mutation began. Missing retention
    /// requires a real recovery/new epoch.
    ///
    /// # Safety
    /// The caller retains the original device serialization and IRQ/ring
    /// owners, restores PCI access and fences old HIF results. Keep host
    /// network queues stopped until this operation succeeds.
    pub(crate) unsafe fn resume<EV, S, T, F>(
        &mut self,
        engine: &Arc<Engine<EV, S, T, F>>,
        registered: &Registered<Engine<EV, S, T, F>>,
    ) -> core::result::Result<(), Failure>
    where
        EV: Events + Send + 'static,
        S: ReceiveSink + Send + 'static,
        T: DataTx,
        F: Recovery,
    {
        if !registered.matches(&self.control, engine)
            || !engine.matches_mailbox(&self.mailbox)
            || !matches!(
                self.power,
                PowerState::Sleeping | PowerState::HifResumePending | PowerState::HifHeld
            )
            || !self.sleep_policy.resume_pending(&self.hif)
        {
            return Err(Failure::Kernel(EBUSY));
        }
        let layout = self
            .retirement_layouts
            .as_ref()
            .ok_or(Failure::Kernel(ENODEV))?
            .hif;
        if self.power == PowerState::Sleeping {
            self.power = PowerState::Faulted;
            let mut port = ControlPlane::port(&self.control);
            self.boot
                .regain_from_firmware(&mut port, &mut LinuxTime, self.resources.aspm())
                .map_err(Failure::Boot)?;
            registered.resume_retained().map_err(Failure::Plane)?;
            self.boot
                .resume_after_dma(&mut port)
                .map_err(Failure::Boot)?;
            self.power = PowerState::HifResumePending;
        }
        // Resume is no longer an event-only retirement window, even
        // if the next HIF request turns out to be definitely unpublished.
        self.power = PowerState::HifResumePending;
        if self.hif.state() == hif::State::Suspended {
            Self::observe_hif(&self.control, layout, HifObservation::ResultSource)
                .map_err(Failure::Kernel)?;
        }
        let result = engine.resume_hif(
            &mut self.hif,
            &mut self.sleep_policy,
            &mut self.receive_filter.lock(),
            || {
                Self::observe_hif(
                    &self.control,
                    layout,
                    HifObservation::Gate { suspended: false },
                )?;
                // Reopen ordinary publication only after the distinct
                // retained RX owner is still unconfigured and idle.
                Self::observe_hif(&self.control, layout, HifObservation::NonWowIdle)?;
                Self::observe_hif(&self.control, layout, HifObservation::RxFilterIdle)?;
                Self::observe_hif(
                    &self.control,
                    layout,
                    HifObservation::TaskWait { suspended: false },
                )
            },
        );
        match result {
            Ok(()) => {
                self.power = PowerState::Awake;
                Ok(())
            }
            Err(error) => {
                // A definite pre-publication failure can leave either
                // HIF resume or policy restoration pending. Do not retry
                // kernel identity/ownership failures or ambiguous results.
                if !self.sleep_policy.resume_pending(&self.hif)
                    || !matches!(&error,PowerFailure::Protocol(failure) if failure.resume_retryable())
                {
                    self.power = PowerState::Faulted;
                }
                Err(Failure::Power(error))
            }
        }
    }

    /// Bind the independently verified board firmware layout to this
    /// boot epoch. The caller derived it from the retained image bytes.
    pub(crate) fn qualify_retirement_layouts(
        &mut self,
        station: wireless_mt7925::station::retirement::Layout,
        hif: hif::PcieGateLayout,
    ) -> Result {
        if !self.ready_for(self.resources.epoch()) || self.retirement_layouts.is_some() {
            return Err(EBUSY);
        }
        self.retirement_layouts = Some(RetirementLayouts { station, hif });
        Ok(())
    }

    /// Check the firmware-owned PCIe HIF gate while publication is closed.
    /// The suspend flag is stored after event publication; a transient
    /// incomplete observation must not qualify the hardware transition.
    fn observe_hif(
        control: &Arc<ControlPlane>,
        layout: hif::PcieGateLayout,
        kind: HifObservation,
    ) -> Result {
        use wireless_mt7925::{boot::Control, mmio::Address};
        let mut time = LinuxTime;
        let deadline = time.now_ms().saturating_add(100);
        let mut port = ControlPlane::port(control);
        loop {
            let observation = port
                .observe_runtime(|regs| {
                    let read = |address| {
                        regs.read(Address::Physical(address))
                            .map_err(boot::Error::Register)
                    };
                    match kind {
                        HifObservation::NonWowIdle => layout.observe_non_wow_idle(read),
                        HifObservation::RxFilterIdle => layout.observe_rx_filter_idle(read),
                        HifObservation::GeneratedTxIdle => layout.observe_generated_tx_idle(read),
                        HifObservation::ResultSource => layout.observe_result_source(read),
                        HifObservation::TaskWait { suspended } => {
                            layout.observe_wifi_receive_wait(suspended, read)
                        }
                        HifObservation::Gate { suspended: true } => {
                            layout.observe_suspended_idle(read)
                        }
                        HifObservation::Gate { suspended: false } => layout.observe(false, read),
                    }
                })
                .map_err(|_| EIO)?;
            match observation {
                hif::GateObservation::Confirmed => return Ok(()),
                hif::GateObservation::Pending => {}
                hif::GateObservation::LayoutMismatch => return Err(ENODEV),
                hif::GateObservation::Unavailable | hif::GateObservation::Recovery => {
                    return Err(EIO);
                }
            }
            if time.now_ms() >= deadline {
                return Err(ETIMEDOUT);
            }
            time.sleep_ms(1);
        }
    }

    /// Require actual firmware and PLE retirement before completing the
    /// peer's removal transaction, including the physical hardware table.
    /// This is only an autonomous cleanup
    /// observation; old host RX/TXS publication still needs its own fence.
    #[inline(never)]
    pub(crate) fn observe_peer_removal<EV: Events, S: ReceiveSink, D, F>(
        &self,
        engine: &Engine<EV, S, D, F>,
        station: wireless_mt7925::status::Station,
    ) -> Result {
        use wireless_mt7925::{boot::Control, mmio::Address, station::retirement::{Observation, PeerCleanup}};
        if !self.ready_for(station.epoch) || !engine.matches_mailbox(&self.mailbox) {
            return Err(ENODEV);
        }
        let layout = self.retirement_layouts.as_ref().ok_or(ENODEV)?.station;
        let mut cleanup = PeerCleanup::new(layout, station);
        let wtbl = layout.wtbl(station).ok_or(EINVAL)?;
        let mut time = LinuxTime;
        let deadline = time.now_ms().saturating_add(100);
        let mut port = ControlPlane::port(&self.control);
        loop {
            let observation = port
                .observe_runtime(|regs| {
                    cleanup.observe(|address| {
                        regs.read(Address::Physical(address))
                            .map_err(boot::Error::Register)
                    })
                })
                .map_err(|_| EIO)?;
            match observation {
                Observation::Clean => {
                    match self.observe_peer_wtbl(engine, layout, wtbl)? {
                        Observation::Clean => return Ok(()),
                        Observation::Pending => cleanup = PeerCleanup::new(layout, station),
                        Observation::LayoutMismatch => return Err(ENODEV),
                        Observation::InvalidStation => return Err(EINVAL),
                        Observation::Unavailable | Observation::Recovery => return Err(EIO),
                    }
                }
                Observation::Pending => {}
                Observation::LayoutMismatch => return Err(ENODEV),
                Observation::InvalidStation => return Err(EINVAL),
                Observation::Unavailable | Observation::Recovery => return Err(EIO),
            }
            if time.now_ms() >= deadline {
                return Err(ETIMEDOUT);
            }
            time.sleep_ms(1);
        }
    }

    // One exclusive command owner covers the live dispatch check, the
    // bank-qualified hardware reads and the subsequent SRAM/PLE recheck.
    // No physical register lock is retained while waiting for firmware.
    #[inline(never)]
    fn observe_peer_wtbl<EV: Events, S: ReceiveSink, D, F>(
        &self,
        engine: &Engine<EV, S, D, F>,
        layout: wireless_mt7925::station::retirement::Layout,
        wtbl: wireless_mt7925::station::retirement::Wtbl,
    ) -> Result<wireless_mt7925::station::retirement::Observation> {
        use wireless_mt7925::{boot::Control, mmio::Address, station::retirement::Observation};
        engine.command(|transport| {
            if transport.epoch() != wtbl.station().epoch {
                return Err(ENODEV);
            }
            let mut port = ControlPlane::port(&self.control);
            let before = port.observe_runtime(|regs| {
                wtbl.guard(|address| regs.read(Address::Physical(address)).map_err(boot::Error::Register))
            }).map_err(|_| EIO)?;
            if before != Observation::Clean {
                return Ok(before);
            }
            let observed = wtbl.observe(transport).map_err(|_| EIO)?;
            let after = port.observe_runtime(|regs| {
                let mut read = |address| regs.read(Address::Physical(address)).map_err(boot::Error::Register);
                let guard = wtbl.guard(&mut read)?;
                if guard != Observation::Clean {
                    return Ok(guard);
                }
                layout.observe(wtbl.station(), read)
            }).map_err(|_| EIO)?;
            Ok(if after == Observation::Clean { observed } else { after })
        })?
    }

    /// Confirm firmware-local BSS, MLD, PM timer and CNM scheduler cleanup.
    /// None of these observations substitutes for the physical event fence.
    pub(crate) fn observe_bss_removal(
        &self,
        station: wireless_mt7925::status::Station,
        bss: u8,
    ) -> Result {
        use wireless_mt7925::{boot::Control, mmio::Address, station::retirement::BssObservation};
        if self.event_window(station.epoch).is_none() {
            return Err(ENODEV);
        }
        let layout = self.retirement_layouts.as_ref().ok_or(ENODEV)?.station;
        let mut time = LinuxTime;
        let deadline = time.now_ms().saturating_add(100);
        let mut port = ControlPlane::port(&self.control);
        loop {
            let observation = port
                .observe_runtime(|regs| {
                    let mut read = |address| {
                        regs.read(Address::Physical(address))
                            .map_err(boot::Error::Register)
                    };
                    let local = layout.observe_bss(bss, &mut read)?;
                    if local != BssObservation::Clean {
                        return Ok(local);
                    }
                    let power = layout.observe_bss_power(bss, &mut read)?;
                    if power != BssObservation::Clean {
                        return Ok(power);
                    }
                    layout.observe_cnm_scheduler(bss, &mut read)
                })
                .map_err(|_| EIO)?;
            match observation {
                BssObservation::Clean => return Ok(()),
                BssObservation::Pending => {}
                BssObservation::LayoutMismatch => return Err(ENODEV),
                BssObservation::InvalidBss => return Err(EINVAL),
                BssObservation::Unavailable | BssObservation::Recovery => return Err(EIO),
            }
            if time.now_ms() >= deadline {
                return Err(ETIMEDOUT);
            }
            time.sleep_ms(1);
        }
    }

    pub(crate) fn clear_station_counters(
        &self,
        station: wireless_mt7925::status::Station,
    ) -> core::result::Result<(), boot::Error<Error>> {
        self.boot.clear_station_counters(
            &mut ControlPlane::port(&self.control),
            &mut LinuxTime,
            station,
        )
    }

    /// Discover the boot-ready device under the serialized command owner.
    /// The selected vendor tables borrow the retained firmware image.
    pub(crate) fn configure<EV: Events, S: ReceiveSink, T, F>(
        &mut self,
        engine: &Engine<EV, S, T, F>,
    ) -> core::result::Result<device_config::Inventory, Failure> {
        if self.inventory.is_some() {
            return Err(Failure::Kernel(EBUSY));
        }
        // Submit the selected runtime preference explicitly rather than
        // inheriting an unknown firmware boot default.
        self.boot
            .initialize_basic_rates(&mut ControlPlane::port(&self.control))
            .map_err(Failure::Boot)?;
        self.set_deep_sleep(engine, self.sleep_policy.desired())?;
        let (_, ram) = self.images.parsed().map_err(Failure::Image)?;
        let config = engine
            .command(|transport| device_config::Config::configure(&self.boot, transport, ram))
            .map_err(Failure::Kernel)?
            .map_err(Failure::Configuration)?;
        let inventory = config.inventory();
        self.allow_other_beacons(engine)?;
        self.inventory = Some(inventory);
        Ok(inventory)
    }

    pub(super) const fn inventory(&self) -> Option<device_config::Inventory> {
        self.inventory
    }

    /// Borrow the original current-epoch board inventory and the exact
    /// images that supplied it. Do not query or reprogram the radio.
    pub(crate) fn firmware_inputs(&self) -> Result<(device_config::Config<'_>, &Images)> {
        let inventory = self.inventory.ok_or(ENODEV)?;
        let (_, ram) = self.images.parsed().map_err(|_| EINVAL)?;
        let config = inventory.configuration(ram).map_err(|_| EINVAL)?;
        Ok((config, &self.images))
    }

    /// Revoke all policy permits before the platform closes/drains TX,
    /// firmware scans and off-channel activity. Terminal epoch retirement
    /// seals the host gate permanently; policy changes use begin_regulatory.
    pub(crate) fn close_radio(&mut self) {
        self.host_gate.seal();
        self.scan_routes.close();
        self.interfaces.seal();
        self.radio.close();
    }

    /// The immutable, epoch-owned notifier admission gate. Clones do not
    /// grant access to native device resources or the Port mutex.
    pub(crate) fn host_gate(&self) -> Arc<regulatory_gate::Gate> {
        self.host_gate.clone()
    }

    /// CPU-only observation route shared by both original RX rings and
    /// the original event router. This clone grants no hardware access.
    pub(super) fn scan_routes(&self) -> Arc<mt7925_scan::Routes> {
        self.scan_routes.clone()
    }

    pub(super) fn interfaces(&self) -> Arc<super::mt7925_interface::Interfaces> {
        self.interfaces.clone()
    }

    pub(crate) fn rf_allowed(&self) -> bool {
        self.host_gate.allowed()
    }

    /// Join the original operation through the Port, then close the old
    /// firmware generation. The notifier already revoked new admission.
    pub(crate) fn begin_regulatory(&mut self, ticket: regulatory_gate::Ticket) -> Result {
        if !self.host_gate.pending(ticket) {
            return Err(EAGAIN);
        }
        self.radio.close();
        Ok(())
    }

    pub(crate) const fn regulatory(&self) -> &regulatory::Regulatory {
        &self.radio
    }

    /// Discovery view of the committed native channel table. No operation
    /// may use this in place of its original RF grant.
    pub(super) fn channel_advertisement(
        &self,
        channel: wireless_ieee80211::channel::Channel,
    ) -> Option<regulatory::ChannelAdvertisement> {
        if !self.rf_allowed() || !self.ready_for(self.resources.epoch()) {
            return None;
        }
        self.radio.advertisement(&self.channels, channel)
    }

    pub(crate) fn permit(
        &self,
        channel: wireless_mt7925::control::ChannelContext,
        usage: regulatory::Usage,
        phy: regulatory::Phy,
    ) -> core::result::Result<regulatory::Permit, regulatory::Error> {
        if !self.rf_allowed() || !self.ready_for(self.resources.epoch()) {
            return Err(regulatory::Error::State);
        }
        self.radio.permit(&self.channels, channel, usage, phy)
    }

    /// Reserve an immediate scan using the same radio and event owner
    /// as the installed command rings. The registry callback runs only
    /// during preparation, before the MCU command can sleep.
    pub(crate) fn start_scan<E: Observer, S: ReceiveSink, D: DataTx, F, T, C, A>(
        &mut self,
        engine: &Engine<EventRouter<E>, S, D, F>,
        stations: &super::mt7925_station::Stations<T, C>,
        target: offchannel::ScanTarget,
        request: &scan::Request<'_>,
        before_stage: impl FnOnce(offchannel::Ticket) -> Result<A>,
        publish: impl FnOnce(A, &mut wireless_mt7925::transport::Doorbell<'_>) -> Result,
    ) -> core::result::Result<offchannel::Ticket, Failure>
    where
        T: Send + 'static,
        C: super::mt7925_status::Delivery<T>,
    {
        if !self.rf_allowed() || !self.ready_for(target.station.epoch) {
            return Err(Failure::Kernel(ENODEV));
        }
        engine.check_data_idle().map_err(Failure::Kernel)?;
        self.allow_other_beacons(engine)?;
        let radio = &self.radio;
        Controller::start(
            &self.offchannel,
            engine,
            self.policy_scratch.as_mut_slice(),
            before_stage,
            publish,
            |owner, scratch| {
                stations.encode(|registry| {
                    owner.lock().prepare_scan(
                        registry,
                        radio,
                        target,
                        request,
                        super::mt7925::monotonic_ms(),
                        scratch,
                    )
                })
            },
        )
        .map_err(Failure::Offchannel)
    }

    /// Configure an autonomous scheduled scan without enabling it.
    /// The caller retains the ticket for the independent enable/stop.
    pub(crate) fn configure_scheduled<E: Observer, S: ReceiveSink, D, F, T, C>(
        &mut self,
        engine: &Engine<EventRouter<E>, S, D, F>,
        stations: &super::mt7925_station::Stations<T, C>,
        target: offchannel::ScheduledTarget,
        request: &scheduled::Request<'_>,
    ) -> core::result::Result<offchannel::Ticket, Failure>
    where
        T: Send + 'static,
        C: super::mt7925_status::Delivery<T>,
    {
        if !self.rf_allowed() || !self.ready_for(target.station.epoch) {
            return Err(Failure::Kernel(ENODEV));
        }
        self.allow_other_beacons(engine)?;
        let radio = &self.radio;
        Controller::start(
            &self.offchannel,
            engine,
            self.policy_scratch.as_mut_slice(),
            |_| Ok(()),
            |(), doorbell| super::mt7925_offchannel::unconditional(doorbell),
            |owner, scratch| {
                stations.encode(|registry| {
                    owner
                        .lock()
                        .prepare_scheduled(registry, radio, target, request, scratch)
                })
            },
        )
        .map_err(Failure::Offchannel)
    }

    /// Enable the already configured scan. A failed unpublished enable
    /// leaves the original ticket available for retry or explicit stop.
    pub(crate) fn enable_scheduled<E: Observer, S: ReceiveSink, D: DataTx, F, T, C>(
        &mut self,
        engine: &Engine<EventRouter<E>, S, D, F>,
        stations: &super::mt7925_station::Stations<T, C>,
        ticket: offchannel::Ticket,
    ) -> core::result::Result<(), Failure>
    where
        T: Send + 'static,
        C: super::mt7925_status::Delivery<T>,
    {
        if !self.rf_allowed() || !self.ready_for(ticket.epoch()) {
            return Err(Failure::Kernel(ENODEV));
        }
        engine.check_data_idle().map_err(Failure::Kernel)?;
        self.allow_other_beacons(engine)?;
        Controller::enable(&self.offchannel, engine, |owner, scratch| {
            stations.encode(|registry| {
                owner
                    .lock()
                    .prepare_enable(ticket, registry, &self.radio, scratch)
            })
        })
        .map_err(Failure::Offchannel)
    }

    /// Pull a coalesced result only after the enable ACK, under the
    /// currently installed policy and registry. Also call after enable
    /// to handle results that arrived in the synchronous command wait.
    pub(crate) fn take_scheduled<T, C>(
        &self,
        stations: &super::mt7925_station::Stations<T, C>,
        ticket: offchannel::Ticket,
    ) -> bool
    where
        T: Send + 'static,
        C: super::mt7925_status::Delivery<T>,
    {
        self.rf_allowed()
            && self.ready_for(ticket.epoch())
            && stations.encode(|registry| {
                self.offchannel
                    .take_scheduled(registry, &self.radio, ticket)
            })
    }

    /// Request channel privilege for the exact primary and optional
    /// subordinate interface incarnations.
    pub(crate) fn start_roc<E: Observer, S: ReceiveSink, D: DataTx, F, T, C>(
        &mut self,
        engine: &Engine<EventRouter<E>, S, D, F>,
        stations: &super::mt7925_station::Stations<T, C>,
        request: &roc::Request<'_>,
    ) -> core::result::Result<offchannel::Ticket, Failure>
    where
        T: Send + 'static,
        C: super::mt7925_status::Delivery<T>,
    {
        if !self.rf_allowed() || !self.ready_for(self.resources.epoch()) {
            return Err(Failure::Kernel(ENODEV));
        }
        let caps = self.inventory.ok_or(Failure::Kernel(ENODEV))?.capabilities;
        engine.check_data_idle().map_err(Failure::Kernel)?;
        self.allow_other_beacons(engine)?;
        let radio = &self.radio;
        Controller::start(
            &self.offchannel,
            engine,
            self.policy_scratch.as_mut_slice(),
            |_| Ok(()),
            |(), doorbell| super::mt7925_offchannel::unconditional(doorbell),
            |owner, scratch| {
                stations.encode(|registry| {
                    owner.lock().prepare_roc(
                        registry,
                        radio,
                        caps,
                        request,
                        super::mt7925::monotonic_ms(),
                        scratch,
                    )
                })
            },
        )
        .map_err(Failure::Offchannel)
    }

    /// Apply the selected client's additional SKU ceilings while every
    /// physical RF producer is absent. Live owns the station proof and
    /// Port excludes new offchannel or TX publication.
    #[inline(never)]
    pub(crate) fn apply_client_power<EV: Events, S: ReceiveSink, T: DataTx, F>(
        &mut self,
        engine: &Engine<EV, S, T, F>,
        plan: &regulatory::ClientPowerPlan,
    ) -> core::result::Result<(), Failure> {
        if !self.rf_allowed() || !self.ready_for(self.resources.epoch()) || !self.offchannel_idle()
        {
            return Err(Failure::Kernel(EBUSY));
        }
        engine.check_data_idle().map_err(Failure::Kernel)?;
        engine
            .command(|transport| {
                self.radio.apply_client_power(
                    &mut self.channels,
                    plan,
                    transport,
                    self.policy_scratch.as_mut_slice(),
                )
            })
            .map_err(Failure::Kernel)?
            .map_err(Failure::Regulatory)?;
        if !self.rf_allowed() {
            self.radio.close();
            return Err(Failure::Kernel(EAGAIN));
        }
        Ok(())
    }

    /// Program the complete country, channel and power configuration
    /// using the retained original firmware and preallocated workspace.
    pub(crate) fn apply_regulatory<EV: Events, S: ReceiveSink, T: DataTx, F>(
        &mut self,
        engine: &Engine<EV, S, T, F>,
        ticket: regulatory_gate::Ticket,
        policy: regulatory::Policy<'_>,
    ) -> core::result::Result<regulatory::Generation, Failure> {
        self.begin_regulatory(ticket).map_err(Failure::Kernel)?;
        if !self.ready_for(self.resources.epoch()) {
            return Err(Failure::Kernel(ENODEV));
        }
        if self.offchannel.progress(&self.radio) != offchannel::Progress::Idle {
            return Err(Failure::Kernel(EBUSY));
        }
        engine.check_data_idle().map_err(Failure::Kernel)?;
        self.allow_other_beacons(engine)?;
        let inventory = self.inventory.ok_or(Failure::Kernel(ENODEV))?;
        let (_, ram) = self.images.parsed().map_err(Failure::Image)?;
        let config = inventory.configuration(ram).map_err(|error| {
            Failure::Regulatory(regulatory::Failure::Policy(regulatory::Error::Clc(error)))
        })?;
        let generation = engine
            .command(|transport| {
                self.radio.apply(
                    config,
                    policy,
                    &mut self.channels,
                    transport,
                    self.policy_scratch.as_mut_slice(),
                )
            })
            .map_err(Failure::Kernel)?
            .map_err(Failure::Regulatory)?;
        if !self.host_gate.publish(ticket) {
            self.radio.close();
            return Err(Failure::Kernel(EAGAIN));
        }
        Ok(generation)
    }
}

// Separate heap construction from the wider preparation graph; the table
// has a large inline channel and rule inventory.
#[inline(never)]
fn allocate_channels() -> Result<KVBox<regulatory::Table>> {
    let output = KVBox::new_uninit(GFP_KERNEL)?;
    Ok(output.write(const { regulatory::Table::new() }))
}

impl Context {
    /// Allocate the unarmed ring inventory and the device-wide control owners.
    ///
    /// # Safety
    /// The caller holds the PCI device lock and has exclusive ownership of
    /// the device, with no unfenced DMA from a previous generation.
    #[inline(never)]
    pub(super) unsafe fn prepare(
        pdev: &pci::Device<Core>,
        epoch: Epoch,
        limits: ReceiveLimits,
        records: NonZeroUsize,
        scan_limits: mt7925_scan::Limits,
    ) -> core::result::Result<(KBox<Self>, KBox<RingSet<wireless_mt7925::token::Ticket>>), Failure>
    {
        if limits.extent.get() > wireless_mt7925::descriptor::DMA_LEN_MAX {
            return Err(Failure::Kernel(EINVAL));
        }
        // SAFETY: the caller holds the device lock and exclusive ownership.
        let mut resources = unsafe { Resources::acquire(pdev, epoch) }.map_err(Failure::Kernel)?;
        let images = Images::request(pdev).map_err(Failure::Image)?;
        let mailbox =
            Mailbox::allocate(epoch, records, limits.fragments).map_err(Failure::Kernel)?;
        let bar = resources.take_bar().map_err(Failure::Kernel)?;
        let device: &Device<Core> = pdev.as_ref();
        let rings = RingSet::allocate(device, &bar, limits).map_err(Failure::Kernel)?;
        let control = ControlPlane::new(bar, mailbox.clone()).map_err(Failure::Kernel)?;
        let channels = allocate_channels().map_err(Failure::Kernel)?;
        let extent = u16::MAX as usize - wireless_mt7925::mcu::UNIFIED_HEADER_LEN;
        let mut policy_scratch =
            KVVec::with_capacity(extent, GFP_KERNEL).map_err(|_| Failure::Kernel(ENOMEM))?;
        for _ in 0..extent {
            policy_scratch
                .push(0, GFP_KERNEL)
                .map_err(|_| Failure::Kernel(ENOMEM))?;
        }
        let offchannel = Controller::allocate(epoch).map_err(Failure::Kernel)?;
        let cqm = mt7925_cqm::Controller::allocate(epoch).map_err(Failure::Kernel)?;
        let receive_filter = Arc::pin_init(
            kernel::new_mutex!(filter::Owner::new(epoch), "mt7925-receive-filter"),
            GFP_KERNEL,
        )
        .map_err(Failure::Kernel)?;
        let host_gate = Arc::new(regulatory_gate::Gate::new(epoch), GFP_KERNEL)
            .map_err(|_| Failure::Kernel(ENOMEM))?;
        let scan_routes =
            mt7925_scan::Routes::allocate(epoch, scan_limits).map_err(Failure::Kernel)?;
        let interfaces =
            super::mt7925_interface::Interfaces::allocate(epoch).map_err(Failure::Kernel)?;
        let context = KBox::new_uninit(GFP_KERNEL)
            .map_err(|_| Failure::Kernel(ENOMEM))?
            .write_init(try_init!(Self {
                resources,
                control,
                mailbox,
                receive_extent: limits.extent,
                boot: Boot::new(epoch.device),
                hif: hif::Owner::new(epoch, hif::Interface::Pcie),
                sleep_policy: pm::Owner::new(epoch, pm::Policy::FullPower),
                power: PowerState::Awake,
                images,
                inventory: None,
                retirement_layouts: None,
                radio: regulatory::Regulatory::new(epoch),
                host_gate,
                scan_routes,
                interfaces,
                offchannel,
                cqm,
                receive_filter,
                channels,
                policy_scratch,
            } ? Failure))?;
        Ok((context, rings))
    }

    /// # Safety
    /// Probe/remove serialization is held, any previous generation has
    /// been fenced, and no workers or command producers access these
    /// rings. New DMA addresses must remain private throughout reset.
    pub(crate) unsafe fn reset(&mut self) -> core::result::Result<boot::Chip, Failure> {
        let context = self;
        if context.boot.state() != boot::State::Cold {
            return Err(Failure::Kernel(EBUSY));
        }
        let mut time = LinuxTime;
        let mut port = ControlPlane::port(&context.control);
        let chip = context
            .boot
            .reset_after_fence(
                &mut port,
                &mut time,
                context.resources.epoch(),
                context.resources.aspm(),
            )
            .map_err(Failure::Boot)?;
        context.control.begin_stop().map_err(Failure::Plane)?;
        let deadline = time.now_ms().saturating_add(100);
        loop {
            if context.control.poll_stopped().map_err(Failure::Plane)? {
                break;
            }
            if time.now_ms() >= deadline {
                return Err(Failure::StopTimeout);
            }
            time.sleep_ms(1);
        }
        Ok(chip)
    }
}

/// A failed retirement retains the ring or its coherent backend.
pub(crate) enum RetireFailure<R> {
    Ring(R),
    Backend(HardwareRing),
}

/// Consume streaming owners before the matching coherent allocation.
/// A DMA idle observation alone cannot authorize this operation.
pub(crate) fn retire<T>(
    mut ring: DataRing<T>,
    fence: &Fence,
) -> core::result::Result<(), RetireFailure<DataRing<T>>> {
    if ring.backend().epoch() != fence.epoch() {
        return Err(RetireFailure::Ring(ring));
    }
    ring.begin_drain_after_fence();
    loop {
        match ring.drain_next() {
            Ok(Some(owner)) => drop(owner),
            Ok(None) => break,
            Err(_) => return Err(RetireFailure::Ring(ring)),
        }
    }
    let (backend, _) = ring.into_parts_after_drain().map_err(RetireFailure::Ring)?;
    backend.release(fence).map_err(RetireFailure::Backend)
}

pub(crate) fn retire_receive(
    queue: ReceiveQueue,
    fence: &Fence,
) -> core::result::Result<(), RetireFailure<ReceiveQueue>> {
    queue
        .drain_after_fence(fence)
        .map_err(RetireFailure::Ring)?
        .release(fence)
        .map_err(RetireFailure::Backend)
}
