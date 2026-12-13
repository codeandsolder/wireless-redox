// SPDX-License-Identifier: GPL-2.0-only
//! Concrete Wave7 firmware discovery frontend. It publishes only the
//! original firmware-qualified wiphy, with no interface roles or RF grants.
//! Later MAC operations must use these same original physical routes.

use core::{
    marker::PhantomData,
    num::{NonZeroU32, NonZeroU64},
};
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    htt::umac_recovery::{CommandAdmission, Completed, StagePermit},
    platform_lifecycle::{Admission, DevicesDrained, Inventory, MAX_DEVICES},
    qmi_target::TargetResponse,
    transport::BootIdentity,
    wmi_init::Decap,
};
use wireless_cfg80211::{
    dispatch::{
        self, ApState, DiscoveryNetdev, InterfaceState, Limits, ScanChannel, Target,
        operations::ControlFrame, replies,
    },
    endpoint::Activation as EndpointActivation,
    inventory::{
        Activation, InterfaceId, InterfaceView, Namespace, Registry, WiphyId,
        capability::{Combination, Common},
    },
    nl80211::uapi as u,
    runtime::{
        control_port,
        production::{
            Accepted, Control, Frontend, Phase, PrivateRegulatory, Reservation, Response,
            WiphyReport,
        },
        regulatory::{Change, CountryCompletion, CountryWork, RadioPolicy},
        station::Rejected,
    },
};

use super::{
    ath12k_platform::{BootGroup, ReadyGroup},
    ath12k_production::{self, FaultSignal},
    genl::{self, RequestBuffer},
    hif_start,
    host_skb::HostSkb,
    htc,
    production_core::{Capacities, Execute},
    recovery::{self, GroupUpper, Platform},
    regdb::{Global, Loader, Snapshot},
    wave7_datapath::{
        self as tx, Staged,
        producer::{Cursor, Step},
        pump::{self, Clock},
    },
    wave7_module::{
        self, BootControl, Family, GroupRecovery, Published, RadioRegistration, RuntimeUpper,
    },
    wave7_protocol::{Member, Protocol, TxControl},
    wave7_services::{PhysicalRadios, Services},
};

#[path = "wave7_native/ap.rs"]
mod ap;
#[path = "wave7_native/data.rs"]
mod data;
#[path = "wave7_native/interfaces.rs"]
mod interfaces;
pub(crate) use ap::Host;
pub(crate) use data::Producer;
pub(super) use interfaces::HostWorker;

pub(super) fn join_hosts(worker: &Arc<HostWorker>) -> Result {
    HostWorker::close_join(worker).map_err(|error| Error::from_errno(error.linux()))
}
pub(super) fn retire_hosts(worker: &HostWorker, proof: &DevicesDrained<'_>) -> Result {
    worker
        .retire_fenced(proof)
        .map_err(|error| Error::from_errno(error.linux()))
}
use wireless_mac80211::{runtime::tx as mac, tx_scheduler::Ac};

type DResult<T> = dispatch::Result<T>;
pub(crate) enum Work {
    Country(CountryWork<Loader>),
    ControlPort(TxControl),
    Create(interfaces::CreateWork),
    Remove(interfaces::RemoveWork),
}
pub(crate) enum Completion {
    Country(CountryCompletion<Snapshot>),
    ControlPort(DResult<Response>),
    Created(InterfaceId, DResult<()>),
    Removed(DResult<Response>),
}

impl From<CountryWork<Loader>> for Work {
    fn from(work: CountryWork<Loader>) -> Self {
        Self::Country(work)
    }
}
impl TryFrom<Completion> for CountryCompletion<Snapshot> {
    type Error = dispatch::Error;
    fn try_from(completion: Completion) -> DResult<Self> {
        match completion {
            Completion::Country(completion) => Ok(completion),
            Completion::ControlPort(_) | Completion::Created(..) | Completion::Removed(_) => {
                Err(dispatch::Error::STALE)
            }
        }
    }
}
impl Execute for Work {
    type Completion = Completion;
    fn execute(self, publisher: genl::Publisher) -> Completion {
        match self {
            Self::Country(work) => Completion::Country(work.run()),
            Self::ControlPort(work) => Completion::ControlPort(work.execute()),
            Self::Create(work) => {
                let (id, result) = work.execute(publisher);
                Completion::Created(id, result)
            }
            Self::Remove(work) => Completion::Removed(work.execute()),
        }
    }
}

/// The actual shared native frontend. The initial registration has no
/// wireless interface or admitted RF context; closed channel reporting
/// is derived from the exact boot profile, not a synthetic radio.
pub(crate) struct Device {
    profile: Published,
    // Same boot-local ingress authority as the HIF. Read-only discovery
    // must not acquire the HIF mutex while the common Core is locked.
    controller: htc::Controller<Protocol>,
    member: Arc<Member>,
    id: Option<WiphyId>,
    data: Option<KBox<data::Data>>,
    interfaces: Option<KBox<interfaces::Interfaces>>,
    commands: CommandAdmission,
    closed: bool,
}

impl Device {
    pub(super) fn pause_commands(&mut self, permit: &StagePermit) -> Result<()> {
        if self.closed || !self.member.open() {
            return Err(ENODEV);
        }
        self.commands.pause(permit).map_err(|_| EINVAL)
    }

    pub(super) fn resume_commands(&mut self, receipt: Completed) -> Result<()> {
        if self.closed || !self.member.open() || !self.commands.completed(receipt) {
            return Err(ENODEV);
        }
        // Linux admin/socket closure is never lost. Its original logical
        // close is already recorded; only physical owner mutation waits
        // until paired recovery is complete. Keep the gate closed if
        // any deferred close fails.
        self.close_pending_bsses()
            .map_err(|error| Error::from_errno(error.linux()))?;
        self.commands.resume(receipt).map_err(|_| EINVAL)
    }

    fn command_open(&self) -> bool {
        !self.closed && self.member.open() && self.commands.open()
    }

    fn rf_authority(
        &self,
    ) -> DResult<Option<&super::wireless_core::Rf<super::regulatory_control::NativePolicy>>> {
        self.data
            .as_deref()
            .map(data::Data::rf_authority)
            .transpose()
            .map(Option::flatten)
    }

    fn interfaces(&self) -> DResult<&interfaces::Interfaces> {
        self.interfaces.as_deref().ok_or(dispatch::Error::NO_DEVICE)
    }

    fn interfaces_mut(&mut self) -> DResult<&mut interfaces::Interfaces> {
        self.interfaces
            .as_deref_mut()
            .ok_or(dispatch::Error::NO_DEVICE)
    }

    pub(super) fn host_worker(&self) -> Option<Arc<HostWorker>> {
        self.interfaces
            .as_deref()
            .map(interfaces::Interfaces::worker)
    }

    fn has_bss(&self, id: InterfaceId) -> bool {
        self.data.as_deref().is_some_and(|data| data.has_bss(id))
    }

    /// Resolve the original registered host and published legacy link at
    /// the same Core transaction as the first physical VDEV reservation.
    #[inline(never)]
    fn reserve_bss(
        &mut self,
        runtime: &hif_start::Runtime<'_, Protocol>,
        registry: &Registry<'_, Published>,
        socket: dispatch::Socket,
        target: Target,
        rts_threshold: u32,
    ) -> core::result::Result<(), super::ap_control::Failure> {
        use super::ap_control::Failure;
        use wireless_cfg80211::inventory::LinkNumber;
        if self.closed || !self.member.open() || self.id != Some(target.id().wiphy()) {
            return Err(Failure::Dispatch(dispatch::Error::NO_DEVICE));
        }
        if !self.commands.open() {
            return Err(Failure::Dispatch(dispatch::Error::BUSY));
        }
        let host = self
            .interfaces()
            .and_then(|interfaces| interfaces.host(target.id()))
            .map_err(Failure::Dispatch)?;
        let link = registry
            .resolve_link(target.id(), LinkNumber::Legacy)
            .map_err(dispatch::Error::from)
            .map_err(Failure::Dispatch)?;
        self.data
            .as_deref_mut()
            .ok_or(Failure::Kernel(ENODEV))?
            .reserve_bss(
                runtime,
                registry,
                socket,
                target,
                link,
                self.profile.radio_id(),
                host,
                rts_threshold,
            )
    }

    fn host_up(&mut self, registry: &mut Registry<'_, Published>, id: InterfaceId) -> DResult<()> {
        if !self.command_open() || self.has_bss(id) {
            return Err(dispatch::Error::BUSY);
        }
        self.interfaces_mut()?.up(registry, id)
    }

    fn host_down(
        &mut self,
        registry: &mut Registry<'_, Published>,
        id: InterfaceId,
    ) -> DResult<()> {
        self.interfaces_mut()?.down(registry, id)?;
        self.close_requested_bsses()
    }

    fn host_drained(
        &mut self,
        registry: &mut Registry<'_, Published>,
        id: InterfaceId,
    ) -> DResult<()> {
        let physical_gone = !self.has_bss(id);
        self.interfaces_mut()?
            .host_drained(registry, id, physical_gone)
    }

    fn host_renamed(
        &mut self,
        registry: &mut Registry<'_, Published>,
        id: InterfaceId,
        name: [u8; 16],
    ) -> DResult<()> {
        self.interfaces_mut()?.renamed(registry, id, name)
    }

    fn wake_host(core: &super::production_core::Core<Published, Device, Global>, id: WiphyId) {
        let _ = core.inspect_retained(id, |device, phase| {
            if !phase.is_private()
                && let Some(worker) = device.host_worker()
            {
                interfaces::HostWorker::kick(&worker);
            }
        });
    }

    fn close_requested_bsses(&mut self) -> DResult<()> {
        if !self.commands.open() {
            return Ok(());
        }
        self.close_pending_bsses()
    }

    fn close_pending_bsses(&mut self) -> DResult<()> {
        if let (Some(data), Some(interfaces)) =
            (self.data.as_deref_mut(), self.interfaces.as_deref())
        {
            data.close_requested(|id| interfaces.bss_close_requested(id))
                .map_err(data::projection_failure)
                .map_err(tx::Failure::dispatch)?;
        }
        Ok(())
    }

    pub(super) fn bind_producer(&mut self, producer: Arc<dyn Producer>) -> DResult<()> {
        self.data
            .as_deref_mut()
            .ok_or(dispatch::Error::STALE)?
            .bind_producer(producer)
    }

    pub(super) fn producer(&self) -> Option<Arc<dyn Producer>> {
        self.data.as_deref().and_then(data::Data::producer)
    }

    pub(super) fn take_producer(&mut self) -> Option<Arc<dyn Producer>> {
        self.data.as_deref_mut().and_then(data::Data::take_producer)
    }

    pub(super) fn next_host(&mut self) -> Option<Host> {
        self.data.as_deref().and_then(data::Data::next_host)
    }

    pub(super) fn join_host(&mut self, host: &Host) -> DResult<Host> {
        self.data
            .as_deref_mut()
            .ok_or(dispatch::Error::STALE)?
            .join_host(host)
    }

    pub(super) fn tx_owners(
        &mut self,
    ) -> DResult<super::wave7_datapath::core_sink::Projection<'_>> {
        Ok(self
            .data
            .as_deref_mut()
            .ok_or(dispatch::Error::STALE)?
            .project())
    }

    pub(super) fn control_receipt(
        &mut self,
        event: wireless_ath12k::htc_ingress::Event,
    ) -> core::result::Result<(), super::ap_control::Failure> {
        self.data
            .as_deref_mut()
            .ok_or(super::ap_control::Failure::Kernel(ENODEV))?
            .receipt(event)?;
        self.credit();
        Ok(())
    }

    pub(super) fn reo_complete(
        &mut self,
        completion: &wireless_ath12k::reo::Completion<wireless_ath12k::reo::Ticket>,
    ) -> core::result::Result<(), super::ap_control::Failure> {
        self.data
            .as_deref_mut()
            .ok_or(super::ap_control::Failure::Kernel(ENODEV))?
            .reo_complete(completion)?;
        self.credit();
        Ok(())
    }

    pub(super) fn reo_recovery_abort(
        &mut self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        receipt: &wireless_ath12k::reo::RecoveryAbort<wireless_ath12k::reo::Ticket>,
    ) -> Result {
        if self.closed || !self.commands.holds(permit) {
            return Err(ENODEV);
        }
        self.data
            .as_deref_mut()
            .ok_or(ENODEV)?
            .reo_recovery_abort(permit, receipt)
    }

    /// # Safety
    /// The original paired physical exclusion and command admission
    /// remain held. All original REO abort receipts have joined.
    pub(super) unsafe fn restore_reo_for_recovery(
        &mut self,
        runtime: &hif_start::Runtime<'_, Protocol>,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result<bool> {
        if self.closed || !self.commands.holds(permit) {
            return Err(ENODEV);
        }
        // SAFETY: the caller holds the original physical and upper
        // serialization requirements of the retained Data owner.
        unsafe {
            self.data
                .as_deref_mut()
                .ok_or(ENODEV)?
                .restore_reo_for_recovery(runtime, permit)
        }
    }

    pub(super) fn close_data(&mut self) -> core::result::Result<(), super::ap_control::Failure> {
        if !self.closed {
            return Err(super::ap_control::Failure::Kernel(EBUSY));
        }
        if let Some(data) = self.data.as_deref_mut() {
            data.close()?;
        }
        Ok(())
    }

    pub(super) fn drain_software(
        &mut self,
    ) -> core::result::Result<
        Option<Option<super::host_skb::HostSkb>>,
        super::wave7_datapath::Failure,
    > {
        if let Some(data) = self.data.as_deref_mut() {
            return data.drain_software();
        }
        Ok(None)
    }

    pub(super) fn retire_data(
        &mut self,
        proof: &DevicesDrained<'_>,
    ) -> core::result::Result<
        Option<KBox<super::wave7_services::ActiveRf<super::regulatory_control::NativePolicy>>>,
        super::ap_control::Failure,
    > {
        if !self.closed {
            return Err(super::ap_control::Failure::Kernel(EBUSY));
        }
        if let Some(data) = self.data.as_deref_mut() {
            data.retire_fenced(proof)?;
            return Ok(data.take_rf());
        }
        Ok(None)
    }

    pub(super) fn data_drained(&self) -> bool {
        self.closed
            && self.data.as_ref().is_none_or(|data| data.drained())
            && self
                .interfaces
                .as_ref()
                .is_none_or(|interfaces| interfaces.drained())
    }

    pub(super) fn credit(&mut self) {
        if !self.closed
            && self.member.open()
            && let Some(data) = self.data.as_ref()
        {
            data.credit();
        }
    }
}

// The actual process producer reuses the same boot-qualified Core, RF,
// scheduler and per-AP attachment graph. It cannot reenter the HIF mutex.
impl pump::Owner<Protocol, Published> for Device {
    fn boot(&self) -> BootIdentity {
        self.member.boot()
    }

    fn tx_owners(&mut self) -> DResult<tx::core_sink::Projection<'_>> {
        Self::tx_owners(self)
    }

    fn enqueue(
        &mut self,
        registry: &mut Registry<'_, Published>,
        activation: EndpointActivation<Activation>,
        packet: HostSkb,
        clock: Clock,
    ) -> core::result::Result<(), Rejected<HostSkb>> {
        let Some(data) = self.data.as_deref_mut() else {
            return Err(Rejected {
                reason: dispatch::Error::STALE,
                packet,
            });
        };
        data.enqueue(registry, activation, packet, clock)
    }

    fn qualify_control<'a>(
        &self,
        registry: &Registry<'_, Published>,
        target: Target,
        frame: ControlFrame<'a>,
    ) -> DResult<control_port::Transmit<'a, mac::Source>> {
        if !self.command_open() {
            return Err(dispatch::Error::BUSY);
        }
        self.data
            .as_deref()
            .ok_or(dispatch::Error::STALE)?
            .qualify_control(registry, target, frame)
    }

    fn enqueue_control(
        &mut self,
        registry: &mut Registry<'_, Published>,
        target: Target,
        frame: ControlFrame<'_>,
        request: control_port::Transmit<'_, mac::Source>,
        packet: HostSkb,
        clock: Clock,
    ) -> core::result::Result<Option<NonZeroU64>, Rejected<HostSkb>> {
        if !self.command_open() {
            return Err(Rejected {
                reason: dispatch::Error::BUSY,
                packet,
            });
        }
        let Some(data) = self.data.as_deref_mut() else {
            return Err(Rejected {
                reason: dispatch::Error::STALE,
                packet,
            });
        };
        data.enqueue_control(registry, target, frame, request, packet, clock)
    }

    fn pick(
        &mut self,
        registry: &mut Registry<'_, Published>,
        controller: &htc::Controller<Protocol>,
        cursor: &mut Cursor,
        staged: &mut Staged<Protocol>,
        ac: Ac,
        clock: Clock,
    ) -> core::result::Result<Step, tx::Failure> {
        self.data
            .as_deref_mut()
            .ok_or(dispatch::Error::STALE)?
            .pick(registry, controller, cursor, staged, ac, clock)
    }

    fn publish(
        &mut self,
        registry: &mut Registry<'_, Published>,
        controller: &htc::Controller<Protocol>,
        cursor: &mut Cursor,
        staged: &mut Staged<Protocol>,
        ac: Ac,
        rings: &[u8],
        clock: Clock,
    ) -> core::result::Result<Step, tx::Failure> {
        self.data
            .as_deref_mut()
            .ok_or(dispatch::Error::STALE)?
            .publish(registry, controller, cursor, staged, ac, rings, clock)
    }
}

impl dispatch::Policy for Device {
    fn discovery_netdev(&self, namespace: Namespace, index: NonZeroU32) -> DiscoveryNetdev {
        self.interfaces
            .as_deref()
            .map_or(DiscoveryNetdev::Missing, |interfaces| {
                interfaces.discovery(namespace, index)
            })
    }
    fn supports(&self, id: Option<WiphyId>, command: u8) -> bool {
        !self.closed
            && self.member.open()
            && id.is_some()
            && self.id == id
            && matches!(
                command,
                u::NL80211_CMD_GET_WIPHY | u::NL80211_CMD_GET_INTERFACE
            )
    }
    fn limits(&self, _: WiphyId) -> Limits<'_> {
        Limits::default()
    }
    fn interface_state(&self, _: InterfaceId) -> InterfaceState {
        InterfaceState::default()
    }
    fn ap_state(&self, _: Target, _: dispatch::LinkTarget) -> ApState {
        ApState::Idle
    }
    fn scan_busy(&self, _: WiphyId) -> bool {
        false
    }
    fn scan_channel(&self, _: InterfaceId, _: u32) -> ScanChannel {
        ScanChannel::Disabled
    }
    fn scan_frequencies(&self, _: WiphyId) -> impl Iterator<Item = u32> + '_ {
        // These are actual physical frequencies, not available RF channels.
        self.profile.bands().flat_map(|band| {
            band.channels()
                .filter_map(|channel| channel.frequency_khz())
        })
    }
}

impl Control<Published, RequestBuffer> for Device {
    type Work = Work;
    type Completion = Completion;
    fn reserve(
        &mut self,
        registry: &mut Registry<'_, Published>,
        request: Reservation<'_, '_, RequestBuffer>,
    ) -> DResult<Accepted<Work>> {
        if self.closed || !self.member.open() {
            return Err(dispatch::Error::NO_DEVICE);
        }
        if !self.commands.open() {
            return Err(dispatch::Error::BUSY);
        }
        match request.command().operation {
            dispatch::Operation::NewInterface(id, config) => {
                if self.id != Some(id) {
                    return Err(dispatch::Error::STALE);
                }
                let tx = data::HostTx(self.producer().ok_or(dispatch::Error::NO_DEVICE)?);
                let profile = self.profile.clone();
                let work = self.interfaces_mut()?.reserve(
                    registry,
                    &profile,
                    id,
                    request.transport().context.socket,
                    config,
                    tx,
                )?;
                Ok(Accepted::Execute(Work::Create(work)))
            }
            dispatch::Operation::DeleteInterface(target) => {
                let work = self.interfaces_mut()?.remove(registry, target.id())?;
                if let Err(error) = self.close_requested_bsses() {
                    if let Some(worker) = self.host_worker() {
                        interfaces::HostWorker::kick(&worker);
                    }
                    self.member.fail();
                    return Err(error);
                }
                Ok(Accepted::Execute(Work::Remove(work)))
            }
            dispatch::Operation::ControlPort(..) => {
                let producer = self.producer().ok_or(dispatch::Error::NO_DEVICE)?;
                producer
                    .reserve_control(self, registry, request)
                    .map(|work| Accepted::Execute(Work::ControlPort(work)))
            }
            _ => Err(dispatch::Error::UNSUPPORTED),
        }
    }
    fn complete(
        &mut self,
        registry: &mut Registry<'_, Published>,
        completion: Completion,
        output: replies::Encoding<'_>,
    ) -> DResult<Response> {
        match completion {
            Completion::ControlPort(response) | Completion::Removed(response) => response,
            Completion::Created(id, result) => {
                result?;
                let interfaces = self.interfaces()?;
                let view = registry.terminal_interface(interfaces.net().id(), id)?;
                Ok(Response::Reply(
                    interfaces
                        .report(view, interfaces::generation(registry))?
                        .encode(output)?,
                ))
            }
            // Country completions belong exclusively to the real Global owner.
            Completion::Country(_) => Err(dispatch::Error::STALE),
        }
    }
    fn socket_closed(&mut self, registry: &mut Registry<'_, Published>, socket: dispatch::Socket) {
        let result = self
            .interfaces_mut()
            .and_then(|interfaces| interfaces.close_socket(registry, socket))
            .and_then(|()| self.close_requested_bsses());
        if let Err(error) = result {
            pr_err!("Wave7 socket closure failed: {:?}\n", error);
            self.member.fail();
        }
        if let Some(worker) = self.host_worker() {
            interfaces::HostWorker::kick(&worker);
        }
    }
}

impl Frontend<Published, RequestBuffer> for Device {
    fn with_wiphy_report<R>(
        &self,
        consume: impl FnOnce(WiphyReport<'_>) -> DResult<R>,
    ) -> DResult<R> {
        if self.closed || !self.member.open() {
            return Err(dispatch::Error::NO_DEVICE);
        }
        self.profile
            .with_report(self.rf_authority()?, &self.controller, consume)
    }
    fn interface_report(
        &self,
        view: InterfaceView,
        generation: u32,
    ) -> DResult<replies::Interface<'_>> {
        self.interfaces()?.report(view, generation)
    }
    fn scan_generation(&self) -> Option<u32> {
        None
    }
    fn next_bss(
        &self,
        _: InterfaceView,
        _: Option<dispatch::bss::Id>,
        _: u64,
    ) -> DResult<Option<replies::ScanResult<'_>>> {
        Err(dispatch::Error::UNSUPPORTED)
    }
    fn private_regulatory_domain(&self) -> DResult<PrivateRegulatory<'_>> {
        if self.closed || !self.member.open() {
            return Err(dispatch::Error::NO_DEVICE);
        }
        let id = self.id.ok_or(dispatch::Error::NO_DEVICE)?;
        self.profile
            .private_regulatory(self.rf_authority()?, &self.controller, id)
    }
    fn close(&mut self, registry: &mut Registry<'_, Published>, _: WiphyId) {
        self.closed = true;
        if let Some(interfaces) = self.interfaces.as_deref_mut()
            && let Err(error) = interfaces.close_all(registry)
        {
            pr_err!("Wave7 interface closure failed: {:?}\n", error);
        }
        if let Some(data) = self.data.as_deref_mut() {
            data.begin_close();
        }
    }
    fn drained(&self) -> bool {
        self.member.retired() && self.data_drained()
    }
}

impl RadioPolicy<Published, Snapshot> for Device {
    fn cellular_hints(&self) -> bool {
        false
    }
    fn regulatory_changed(
        &mut self,
        _: &mut Registry<'_, Published>,
        _: WiphyId,
        _: Phase,
        _: &Change<'_, Snapshot>,
    ) {
        // No firmware RF program, grant or producer exists yet. The
        // verified global report remains owned by regdb::Global.
    }
}

pub(crate) struct Upper {
    member: Arc<Member>,
    group: super::wlfw_group::Group,
    target_seen: bool,
}

impl RuntimeUpper for Upper {
    type Protocol = Protocol;
    type Frontend = Device;

    fn target(&mut self, target: TargetResponse<'_>) -> Result {
        if self.target_seen || target.result.result != 0 {
            return Err(EIO);
        }
        self.target_seen = true;
        Ok(())
    }

    fn radio_id(&self) -> core::num::NonZeroU64 {
        self.member.radio()
    }

    fn capabilities(&self) -> (Common, &[Combination]) {
        (
            Common {
                roles: 0,
                features: 0,
                extended: [0; 4],
                mlo_roles: 0,
                max_links: 1,
                netns: false,
            },
            &[],
        )
    }
    fn allow_eht(&self) -> bool {
        false
    }
    fn frontend(
        &mut self,
        profile: &Published,
        controller: htc::Controller<Protocol>,
    ) -> Result<Device> {
        if !self.target_seen
            || !self.member.open()
            || profile.boot() != self.member.boot()
            || profile.radio_id() != self.member.radio()
            || controller.boot() != self.member.boot()
        {
            return Err(ENODEV);
        }
        Ok(Device {
            profile: profile.clone(),
            controller,
            member: self.member.clone(),
            id: None,
            data: None,
            interfaces: None,
            commands: CommandAdmission::new(self.member.boot()),
            closed: false,
        })
    }

    fn bind(
        &mut self,
        family: &Family<Device>,
        registration: &RadioRegistration<Device, Global>,
        hif: &hif_start::Owner<Protocol>,
    ) -> DResult<()> {
        if hif.boot() != self.member.boot() || !self.member.open() {
            return Err(dispatch::Error::STALE);
        }
        // Allocate before entering Core, using the actual acknowledged INIT.
        let ready = hif
            .with_runtime(|runtime| {
                runtime
                    .controller
                    .radio_ready()
                    .map_err(|_| EIO)?
                    .ok_or(ENODEV)
            })
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        if ready.radio().boot != self.member.boot() {
            return Err(dispatch::Error::STALE);
        }
        let data = data::Data::allocate(registration.id(), &ready)
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        let interfaces = interfaces::Interfaces::allocate(
            family.clone(),
            registration.net().clone(),
            data.interface_capacity(),
            registration.id(),
            self.member.clone(),
        )
        .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        registration.preparing(|device| {
            if !Arc::ptr_eq(&device.member, &self.member) || device.id.is_some() {
                return Err(dispatch::Error::STALE);
            }
            device.id = Some(registration.id());
            device.data = Some(data);
            device.interfaces = Some(interfaces);
            Ok(())
        })??;
        self.member.bind(
            family.core.clone(),
            registration.id(),
            family.publisher,
            hif.clone(),
            self.group.clone(),
        )
    }

    fn runtime(
        &mut self,
        hif: &hif_start::Owner<Protocol>,
        boot: &wireless_ath12k::firmware_boot::Boot<super::wlfw_files::File>,
        _: WiphyId,
    ) -> Result<bool> {
        if hif.boot() != self.member.boot()
            || boot.identity().boot != self.member.boot()
            || !self.member.open()
        {
            return Err(ENODEV);
        }
        // The HIF startup owner has already captured all discovery state.
        // No polling, second firmware command or active role is required.
        Ok(false)
    }

    fn decap(&self) -> Decap {
        Decap::NativeWifi
    }
    fn logging(&self) -> bool {
        false
    }
}

/// Complete the original closed RF history outside Core, including a
/// dirty journal caused by uncertain physical retirement. Failed storage
/// or return preserves the entire checked-out original authority.
#[inline(never)]
pub(super) fn finish_rf(
    active: &mut super::wave7_services::ActiveRf<super::regulatory_control::NativePolicy>,
) -> Result {
    {
        let (journal, mut owner) = active.owner()?;
        if !owner.drained() {
            return Err(EBUSY);
        }
        if let Some(journal) = journal
            && owner.dfs_checkpoint_needed()
        {
            let bytes = super::dfs_store::Journal::buffer(owner.dfs_checkpoint_capacity())?;
            let snapshot = journal.begin(&mut owner, None, bytes)?;
            snapshot.write().complete(&mut owner)?;
        }
    }
    active.finish().map(drop)
}

/// The concrete discovery group owns the original member callback routes.
/// No separate worker, interface or RF grant is fabricated. A logical
/// retirement marker follows the exact original DevicesDrained proof.
pub(crate) struct Group {
    inventory: Inventory,
    admission: Arc<Admission>,
    members: [Option<Arc<Member>>; MAX_DEVICES],
}

impl Group {
    fn new(
        group: &ReadyGroup,
        persistent: &PhysicalRadios,
        fault: &Arc<dyn FaultSignal>,
    ) -> Result<Self> {
        let inventory = *group.inventory();
        let admission = group.admission();
        let radios = persistent.bind(&inventory, group.bindings(), admission.clone())?;
        let mut members = core::array::from_fn(|_| None);
        for (radio, member) in radios.into_iter().zip(&mut members) {
            if let Some(radio) = radio {
                *member = Some(Member::new(radio, fault.clone())?);
            }
        }
        if members
            .iter()
            .zip(inventory.boots())
            .any(|(member, boot)| member.is_some() != boot.is_some())
        {
            return Err(EINVAL);
        }
        Ok(Self {
            inventory,
            admission,
            members,
        })
    }
}

impl GroupUpper for Group {
    fn close(&mut self) -> Result {
        self.admission.close();
        Ok(())
    }
    fn join_producers(&mut self) -> Result {
        if self.admission.is_open() {
            return Err(EBUSY);
        }
        for member in self.members.iter().flatten() {
            member.join_software()?;
        }
        Ok(())
    }
    fn join(&mut self) -> Result {
        if !self.admission.drained() {
            return Err(EBUSY);
        }
        Ok(())
    }
    fn drain(&mut self, proof: &DevicesDrained<'_>) -> Result {
        if proof.quiesced().inventory() != &self.inventory || !self.admission.drained() {
            return Err(EINVAL);
        }
        for member in self.members.iter().flatten() {
            member.retire(proof)?;
        }
        Ok(())
    }
}

pub(crate) type NativeUpper = GroupRecovery<Device, Global, Group>;
pub(crate) type NativeBoot = BootGroup<BootControl<Upper>>;
pub(crate) type NativeGroup<B> = recovery::Group<B, Protocol, NativeUpper>;

/// Assemble the actual native discovery frontend, original HIF and WLFW.
/// This private graph is independent of the platform-specific fence.
#[inline(never)]
pub(crate) fn prepare_boot(
    group: ReadyGroup,
    persistent: &Persistent,
    fault: Arc<dyn FaultSignal>,
) -> Result<(NativeBoot, NativeUpper)> {
    let upper = Group::new(&group, &persistent.radios, &fault)?;
    let family = persistent.shared.family.clone();
    let members = upper.members.clone();
    let inventory = upper.inventory;
    let runtime_group = group.wlfw();
    // SAFETY: this exact group upper retains all member routes. There are
    // no independent frontend producers or RF owners in discovery mode.
    unsafe {
        wave7_module::prepare_boot(
            group,
            family,
            fault,
            |binding, _| {
                let slot = inventory.device_index(binding.boot).ok_or(EINVAL)?;
                let member = members[usize::from(slot)].clone().ok_or(EINVAL)?;
                Ok((
                    Protocol(member.clone()),
                    Upper {
                        member,
                        group: runtime_group.clone(),
                        target_seen: false,
                    },
                ))
            },
            upper,
        )
    }
}

/// The only remaining device-specific construction hook.
///
/// # Safety
/// The implementation must provide the original private platform owner
/// and establish independently qualified real physical quiescence in
/// every successful group fence. Firmware OFF alone is not that proof.
pub(crate) unsafe trait Backend: Platform + Send + 'static {
    const COLD_BOOT_ONLY: bool;
    fn validate_module() -> Result;

    fn acquire(boot: BootIdentity, resources: &super::platform_resources::Owner) -> Result<Self>
    where
        Self: Sized;
}

#[derive(Clone)]
struct ModuleHandles {
    family: Family<Device>,
    services: Arc<Services>,
}

/// Exact physical history is owned once per group, not copied from the
/// module-wide handle slot or reallocated on a firmware successor.
pub(crate) struct Persistent {
    shared: ModuleHandles,
    radios: PhysicalRadios,
}

impl Persistent {
    #[inline(never)]
    pub(crate) fn recover(group: &ReadyGroup) -> Result<Self> {
        // Release the module slot before the sleepable journal transport.
        let shared = FAMILY.lock().as_ref().cloned().ok_or(ENODEV)?;
        let radios = PhysicalRadios::new(&shared.services, group.inventory(), group.bindings())?;
        Ok(Self { shared, radios })
    }
}

kernel::sync::global_lock! {
    // SAFETY: initialized once before the platform driver is registered;
    // bus removal joins every original binding before slot revocation.
    unsafe(uninit) static FAMILY: Mutex<Option<ModuleHandles>> = None;
}

pub(crate) struct FamilySlot;

impl FamilySlot {
    fn install(family: Family<Device>, services: Arc<Services>) -> Result<Self> {
        let mut slot = FAMILY.lock();
        if slot.is_some() {
            return Err(EBUSY);
        }
        *slot = Some(ModuleHandles { family, services });
        Ok(Self)
    }
}

impl Drop for FamilySlot {
    fn drop(&mut self) {
        let old = FAMILY.lock().take();
        drop(old);
    }
}

pub(crate) struct Native<B>(PhantomData<B>);

// SAFETY: the exact private discovery graph retains all callback routes;
// no role, RF or journal mutation is admitted. B supplies the real
// independently qualified physical backend before any publication.
unsafe impl<B: Backend> ath12k_production::Frontend for Native<B> {
    type Control = BootControl<Upper>;
    type Platform = B;
    type Upper = NativeUpper;
    type Persistent = Persistent;
    type Live = recovery::LivePair<Protocol>;
    const LIVE_RECOVERY: bool = cfg!(wireless_redox_live_umac_recovery);
    const COLD_BOOT_ONLY: bool = B::COLD_BOOT_ONLY;

    fn prepare_live(
        group: &mut NativeGroup<B>,
        wake: Arc<dyn super::wlfw_group::Kick>,
    ) -> Result<Option<Self::Live>> {
        recovery::LivePair::prepare(group, wake)
    }

    fn activate_live(group: &mut NativeGroup<B>, live: &mut Self::Live) -> Result {
        live.activate(group)
    }

    fn advance_live(group: &mut NativeGroup<B>, live: &mut Self::Live) -> Result<Option<u64>> {
        live.advance(group)
    }

    fn qualify_topology(topology: &wireless_ath12k::platform_group::Topology) -> Result {
        if topology.wave7_pair() {
            Ok(())
        } else {
            Err(ENODEV)
        }
    }

    fn persistent(group: &ReadyGroup) -> Result<Persistent> {
        Persistent::recover(group)
    }

    fn prepare(
        group: ReadyGroup,
        fault: Arc<dyn FaultSignal>,
        persistent: &mut Persistent,
    ) -> Result<NativeGroup<B>> {
        let (boot, upper) = prepare_boot(group, persistent, fault.clone())?;
        boot.bind(B::acquire, upper, fault)
    }
}

/// Actual module entry owner, parameterized only by the original physical
/// backend and its lifetime contract. Both builds use the original native graph.
pub(crate) struct Module<B: Backend> {
    _owner: wave7_module::ModuleRegistration<Native<B>, Device, FamilySlot>,
}

impl<B: Backend> kernel::Module for Module<B> {
    fn init(module: &'static ThisModule) -> Result<Self> {
        B::validate_module()?;
        super::platform_resources::startup_wait_ms()?;
        // SAFETY: once per module lifetime, before any platform callback.
        unsafe { FAMILY.init() };
        // SAFETY: this is the original module lifetime, with the real
        // physical backend required by Backend's contract.
        let owner = unsafe {
            wave7_module::ModuleRegistration::register(
                module,
                Capacities {
                    inventory: (MAX_DEVICES, MAX_DEVICES, MAX_DEVICES),
                    devices: MAX_DEVICES,
                    work: 64,
                    reply_bytes: 64 * 1024,
                },
                FamilySlot::install,
            )
        }?;
        Ok(Self { _owner: owner })
    }
}

// Compile the actual retained AP reservation/provision/attachment routes
// against the native production module ABI. This is not a hardware fence
// or a publication of AP capability.
#[cfg(wireless_redox_composition_check)]
mod ap_composition {
    use super::*;
    use wireless_ath12k::peer::Single;

    type Failure = super::super::ap_control::Failure;
    type Outcome<T> = core::result::Result<T, Failure>;
    type Runtime<'a> = hif_start::Runtime<'a, Protocol>;

    #[used]
    static RESERVE_BSS: fn(
        &mut Device,
        &Runtime<'_>,
        &Registry<'_, Published>,
        dispatch::Socket,
        Target,
        u32,
    ) -> Outcome<()> = Device::reserve_bss;

    #[used]
    static PROVISION_BSS: fn(
        &mut data::Data,
        &mut Runtime<'_>,
        &Registry<'_, Published>,
        InterfaceId,
    ) -> Outcome<ap::Progress> = data::Data::provision_bss::<Protocol, Published>;

    #[used]
    static START_AP: fn(
        &mut data::Data,
        &Runtime<'_>,
        &mut Registry<'_, Published>,
        &super::super::regulatory_control::Owner,
        dispatch::Socket,
        &dispatch::ap::Start<'_>,
        wireless_cfg80211::regulatory::Phy,
    ) -> Outcome<()> = data::Data::start_ap::<Protocol, Published>;

    #[used]
    static ATTACH_GROUP: fn(&mut data::Data, InterfaceId) -> Outcome<()> = data::Data::attach_group;

    #[used]
    static ATTACH_PEER: fn(&mut data::Data, Single) -> Outcome<()> = data::Data::attach_peer;

    use crate::wave7_datapath::{
        Failure as TxFailure, Staged,
        producer::{Cursor, Step},
        pump::Clock,
    };
    use wireless_mac80211::tx_scheduler::Ac;

    #[used]
    static PICK: fn(
        &mut data::Data,
        &Registry<'_, Published>,
        &htc::Controller<Protocol>,
        &mut Cursor,
        &mut Staged<Protocol>,
        Ac,
        Clock,
    ) -> core::result::Result<Step, TxFailure> = data::Data::pick::<Protocol, Published>;

    #[used]
    static PUBLISH: fn(
        &mut data::Data,
        &Registry<'_, Published>,
        &htc::Controller<Protocol>,
        &mut Cursor,
        &mut Staged<Protocol>,
        Ac,
        &[u8],
        Clock,
    ) -> core::result::Result<Step, TxFailure> = data::Data::publish::<Protocol, Published>;
}
