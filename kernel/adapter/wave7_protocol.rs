// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave7 boot ingress before any wireless interface is installed.
//! The HIF retains negotiated service, regulatory and PHY events. There is
//! no data publication authority until an actual interface owner exists.

use core::{
    num::{NonZeroU64, NonZeroUsize},
    sync::atomic::{AtomicBool, Ordering},
};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex, lock::Lock},
};
use wireless_ath12k::{
    cookie, dp_service, htc_ingress, monitor_output, monitor_status,
    platform_lifecycle::{DevicesDrained, Quiesced},
    reo, rx_compact, rx_fragment, rx_link, rx_msdu, rx_poll,
    transport::{BootIdentity, VifTarget},
    wbm,
};

use super::{
    ath12k_production::FaultSignal,
    completions, datapath, genl, hif_start, htc,
    irq_lock::IrqSave,
    napi,
    packets::RxPacket,
    production_core::Core,
    regdb::Global,
    regulatory_control::NativePolicy,
    streaming::CpuPacket,
    tx_skb,
    wave7_datapath::{self as data, core_sink, pump, terminal},
    wave7_module::Published,
    wave7_native::{Device, Producer, management, rx},
    wave7_services::{ActiveRf, BootRadio},
};

pub(crate) struct Signals {
    boot: BootIdentity,
    fault: Arc<dyn FaultSignal>,
}

impl core_sink::Signals for Signals {
    fn fault(&self, reason: data::Failure) {
        pr_err!("Wave7 shared TX fault: {:?} {:?}\n", self.boot, reason);
        self.fault.failed(self.boot);
    }

    fn lost(&self, reason: wireless_cfg80211::dispatch::Error) {
        pr_warn!("Wave7 TX notification lost: {:?} {:?}\n", self.boot, reason);
    }
}

pub(crate) type Sink = Arc<core_sink::CoreSink<Published, Device, Global, Signals>>;
type Inbox = terminal::Deferred<data::DataCharge, Sink>;
type Packet = tx_skb::Owner<data::DataCharge>;
type Pump = pump::Pump<Protocol, Published, Device, Global, Sink>;
type Tx = pump::EndpointTx<Protocol, Published, Device, Global, Sink>;
pub(crate) type TxControl = pump::ControlWork<Protocol, Published, Device, Global, Sink>;

/// Erase only the Arc's recursive type. No second queue or work item.
struct TxProducer(Arc<Pump>);

impl Producer for TxProducer {
    fn submit(
        &self,
        activation: wireless_cfg80211::endpoint::Activation<
            wireless_cfg80211::inventory::Activation,
        >,
        packet: super::host_skb::HostSkb,
    ) -> super::netdev::Submission {
        use super::netdev::Transmit;
        let endpoint: Tx = pump::EndpointTx(self.0.clone());
        endpoint.submit(activation, packet)
    }
    fn kick(&self) {
        Pump::kick(&self.0);
    }
    fn close_join(&self) -> core::result::Result<(), data::Failure> {
        Pump::close_join(&self.0)
    }
    fn pause(
        &self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        wake: &Arc<dyn super::wlfw_group::Kick>,
    ) -> core::result::Result<bool, data::Failure> {
        Pump::pause_recovery(&self.0, permit, wake)
    }
    fn resume(
        &self,
        completed: wireless_ath12k::htt::umac_recovery::Completed,
    ) -> core::result::Result<(), data::Failure> {
        Pump::resume_recovery(&self.0, completed)
    }
    fn reserve_control(
        &self,
        owner: &Device,
        registry: &wireless_cfg80211::inventory::Registry<'_, Published>,
        request: wireless_cfg80211::runtime::production::Reservation<'_, '_, genl::RequestBuffer>,
    ) -> wireless_cfg80211::dispatch::Result<TxControl> {
        Pump::reserve_control(&self.0, owner, registry, request)
    }
}

/// One original boot's shared admission and final logical retirement.
/// No boot-local reference is retained by a successor's persistent owner.
#[pin_data]
pub(crate) struct Member {
    physical: BootRadio,
    fault: Arc<dyn FaultSignal>,
    retired: AtomicBool,
    rx_guard: Arc<super::wave7_native::rx::Guard>,
    #[pin]
    rx_worker: Lock<Option<Arc<rx::Worker<Arc<dyn rx::Sink>>>>, IrqSave>,
    sink: Sink,
    terminal: Arc<Inbox>,
    #[pin]
    management: Mutex<Option<Arc<management::Route>>>,
    #[pin]
    rf_retirement: Mutex<Option<KBox<ActiveRf<NativePolicy>>>>,
}

impl Member {
    pub(crate) fn new(physical: BootRadio, fault: Arc<dyn FaultSignal>) -> Result<Arc<Self>> {
        let boot = physical.boot();
        let rx_guard = Arc::new(super::wave7_native::rx::Guard::new(), GFP_KERNEL)?;
        let sink = core_sink::CoreSink::allocate(
            boot,
            Signals {
                boot,
                fault: fault.clone(),
            },
        )?;
        let terminal = Inbox::allocate(boot, sink.clone())?;
        Ok(Arc::pin_init(
            pin_init!(Self {
                physical,
                fault,
                retired: AtomicBool::new(false),
                rx_guard,
                rx_worker <- Lock::new(None, kernel::c_str!("wave7-raw-rx-owner"), kernel::static_lock_class!()),
                sink,
                terminal,
                management <- kernel::new_mutex!(None, "wave7-management-route"),
                rf_retirement <- kernel::new_mutex!(None, "wave7-rf-retirement"),
            }),
            GFP_KERNEL,
        )?)
    }

    pub(crate) fn rx_guard(&self) -> Arc<super::wave7_native::rx::Guard> {
        self.rx_guard.clone()
    }

    pub(crate) fn install_rx_worker(&self, worker: Arc<rx::Worker<Arc<dyn rx::Sink>>>) -> Result {
        let mut slot = self.rx_worker.lock();
        if slot.is_some() || !self.open() {
            return Err(EBUSY);
        }
        *slot = Some(worker);
        Ok(())
    }

    fn raw_worker(&self) -> Option<Arc<rx::Worker<Arc<dyn rx::Sink>>>> {
        self.rx_worker.lock().as_ref().cloned()
    }

    #[inline(never)]
    pub(super) fn bind(
        &self,
        core: Core<Published, Device, Global>,
        id: wireless_cfg80211::inventory::WiphyId,
        publisher: genl::Publisher,
        hif: hif_start::Owner<Protocol>,
        group: super::wlfw_group::Group,
        observe_ap: bool,
    ) -> wireless_cfg80211::dispatch::Result<()> {
        use wireless_cfg80211::dispatch;
        self.sink.bind(
            core.clone(),
            id,
            publisher,
            Device::tx_owners,
            Device::credit,
            Device::data_drained,
        )?;
        let management = management::Route::allocate(
            core.clone(),
            id,
            publisher,
            hif.clone(),
            group.clone(),
            observe_ap,
        )
        .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        // RadioOwners::matches requires all four exact original TCL
        // indices. No separate physical queue or ring is allocated.
        let pump = Pump::allocate(
            core.clone(),
            id,
            hif,
            group,
            self.terminal.clone(),
            NonZeroUsize::MIN.saturating_add(31),
            &[0, 1, 2, 3],
        )
        .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        let producer: Arc<dyn Producer> = Arc::new(TxProducer(pump), GFP_KERNEL)
            .map_err(|error| dispatch::Error::platform(Error::from(error).to_errno()))?;
        core.preparing(id, |owner| owner.bind_producer(producer))??;
        *self.management.lock() = Some(management);
        Ok(())
    }

    pub(super) fn management(&self) -> Option<Arc<management::Route>> {
        self.management.lock().clone()
    }

    /// Same-boot paired recovery must join the private staged producer
    /// before the physical ring fence, without waiting under the HIF gate.
    pub(crate) fn pause_producer(
        &self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        wake: &Arc<dyn super::wlfw_group::Kick>,
    ) -> Result<bool> {
        if permit.setup().boot() != self.boot() {
            return Err(EINVAL);
        }
        let producer = self
            .sink
            .with_retained_owner(|device| {
                device.pause_commands(permit)?;
                Ok::<_, Error>(device.producer())
            })
            .map_err(|error| Error::from_errno(error.linux()))?
            .transpose()?
            .flatten();
        producer.map_or(Ok(true), |producer| {
            producer.pause(permit, wake).map_err(|reason| {
                pr_err!("Wave7 TX producer pause failed: {:?}\n", reason);
                EIO
            })
        })
    }

    pub(crate) fn resume_producer(
        &self,
        completed: wireless_ath12k::htt::umac_recovery::Completed,
    ) -> Result {
        let producer = self
            .sink
            .with_retained_owner(|device| device.producer())
            .map_err(|error| Error::from_errno(error.linux()))?
            .flatten();
        producer.map_or(Ok(()), |producer| {
            producer.resume(completed).map_err(|reason| {
                pr_err!("Wave7 TX producer resume failed: {:?}\n", reason);
                EIO
            })
        })?;
        self.sink
            .with_retained_owner(|device| device.resume_commands(completed))
            .map_err(|error| Error::from_errno(error.linux()))?
            .unwrap_or(Ok(()))
    }

    /// Reconcile an actual retained command against the original Core
    /// peer inventory, outside completion-ring locks. Missing ownership
    /// is an error, never a successful retirement.
    pub(crate) fn reo_recovery_abort(
        &self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        receipt: &reo::RecoveryAbort<reo::Ticket>,
    ) -> Result {
        if permit.setup().boot() != self.boot() || !self.open() {
            return Err(ENODEV);
        }
        self.sink
            .with_retained_owner(|device| device.reo_recovery_abort(permit, receipt))
            .map_err(|error| Error::from_errno(error.linux()))?
            .ok_or(ENODEV)?
    }

    /// Restore a bounded portion of the original Core peer inventory.
    /// Use the same HIF -> Core lock order as the ordinary TX pump.
    ///
    /// # Safety
    /// Both original members' powered mappings, physical exclusion,
    /// upper command admission and REO reconciliation remain held.
    /// Caller holds the original runtime borrow and must not hold Core.
    #[inline(never)]
    pub(crate) unsafe fn restore_reo_for_recovery(
        &self,
        runtime: &hif_start::Runtime<'_, Protocol>,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result<bool> {
        if permit.setup().boot() != self.boot()
            || runtime.controller.boot() != self.boot()
            || !self.open()
        {
            return Err(ENODEV);
        }
        self.sink
            .with_retained_owner(|device| {
                // SAFETY: paired physical/upper exclusion is retained
                // by the original host stage; HIF and Core are locked.
                unsafe { device.restore_reo_for_recovery(runtime, permit) }
            })
            .map_err(|error| Error::from_errno(error.linux()))?
            .ok_or(ENODEV)?
    }

    pub(crate) const fn boot(&self) -> BootIdentity {
        self.physical.boot()
    }

    pub(crate) const fn radio(&self) -> NonZeroU64 {
        self.physical.radio()
    }

    /// The original boot-local RF history checkout route. The discovery
    /// frontend does not open it; qualified control code uses this owner.
    pub(crate) fn physical(&self) -> &BootRadio {
        &self.physical
    }

    pub(crate) fn open(&self) -> bool {
        self.physical.admission().is_open()
    }

    pub(crate) fn retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    /// Shared command admission is closed before this group callback.
    /// Drain CPU-only packets; the physical pools still own published TX.
    pub(crate) fn join_software(&self) -> Result {
        if self.open() {
            return Err(EBUSY);
        }
        if let Some(worker) = self
            .sink
            .with_retained_owner(|device| device.rf_worker())
            .map_err(|error| Error::from_errno(error.linux()))?
            .flatten()
        {
            super::wave7_native::rf::Worker::close_join(&worker)?;
        }
        if let Some(result) = self
            .sink
            .with_retained_owner(Device::close_data)
            .map_err(|error| Error::from_errno(error.linux()))?
        {
            result.map_err(|reason| {
                pr_err!("Wave7 AP close failed: {:?}\n", reason);
                EIO
            })?;
        }
        // Original host FIFO joins outside Core and the HIF gate.
        while let Some(host) = self
            .sink
            .with_retained_owner(Device::next_host)
            .map_err(|error| Error::from_errno(error.linux()))?
            .flatten()
        {
            host.endpoint
                .join_association_close(host.endpoint.active())
                .map_err(|error| Error::from_errno(error.linux()))?;
            let retired = self
                .sink
                .with_retained_owner(|device| device.join_host(&host))
                .map_err(|error| Error::from_errno(error.linux()))?
                .ok_or(ENODEV)?
                .map_err(|error| Error::from_errno(error.linux()))?;
            drop(retired);
        }
        if let Some(worker) = self
            .sink
            .with_retained_owner(|device| device.host_worker())
            .map_err(|error| Error::from_errno(error.linux()))?
            .flatten()
        {
            super::wave7_native::join_hosts(&worker)?;
        }
        let producer = self
            .sink
            .with_retained_owner(|device| device.producer())
            .map_err(|error| Error::from_errno(error.linux()))?
            .flatten();
        if let Some(producer) = producer {
            producer.close_join().map_err(|reason| {
                pr_err!("Wave7 TX producer join failed: {:?}\n", reason);
                EIO
            })?;
            let old = self
                .sink
                .with_retained_owner(Device::take_producer)
                .map_err(|error| Error::from_errno(error.linux()))?
                .flatten()
                .ok_or(EIO)?;
            if !Arc::ptr_eq(&old, &producer) {
                return Err(EIO);
            }
            drop(old);
        }
        loop {
            let result = self
                .sink
                .with_retained_owner(Device::drain_software)
                .map_err(|error| Error::from_errno(error.linux()))?;
            let Some(result) = result else { break };
            let Some(packet) = result.map_err(|reason| {
                pr_err!("Wave7 software terminal failed: {:?}\n", reason);
                EIO
            })?
            else {
                break;
            };
            drop(packet);
        }
        Inbox::kick(&self.terminal);
        Ok(())
    }

    #[inline(never)]
    pub(crate) fn retire(&self, proof: &DevicesDrained<'_>) -> Result {
        if self.open() || !proof.quiesced().contains(self.boot()) {
            return Err(EINVAL);
        }
        if self.retired() {
            return Ok(());
        }
        // Device DMA owners have already transferred their exact terminal
        // receipts. Only here, outside HIF and Core, join the last worker.
        Inbox::seal_join(&self.terminal)?;
        if let Some(route) = self.management() {
            management::Route::seal_join(&route)?;
            *self.management.lock() = None;
        }
        if let Some(worker) = self.raw_worker() {
            // flush_delayed_work may sleep. Keep the original route on
            // failure without retaining the IRQ-save slot lock over join.
            rx::Worker::close_join(&worker)?;
            *self.rx_worker.lock() = None;
        }
        let retry = self.rf_retirement.lock().take();
        let active = if let Some(active) = retry {
            Some(active)
        } else {
            self.sink
                .with_retained_owner(|device| device.retire_data(proof))
                .map_err(|error| Error::from_errno(error.linux()))?
                .transpose()
                .map_err(|reason| {
                    pr_err!("Wave7 fenced AP retirement failed: {:?}\n", reason);
                    EIO
                })?
                .flatten()
        };
        if let Some(mut active) = active {
            // The group cursor retains the checked-out history across failures,
            // independently of the frontend route. Do not lock during journal I/O.
            if let Err(error) = super::wave7_native::finish_rf(&mut active) {
                *self.rf_retirement.lock() = Some(active);
                return Err(error);
            }
        }
        if let Some(worker) = self
            .sink
            .with_retained_owner(|device| device.host_worker())
            .map_err(|error| Error::from_errno(error.linux()))?
            .flatten()
        {
            super::wave7_native::retire_hosts(&worker, proof)?;
        }
        self.physical.returned()?;
        self.sink
            .detach()
            .map_err(|error| Error::from_errno(error.linux()))?;
        self.retired.store(true, Ordering::Release);
        Ok(())
    }

    pub(super) fn fail(&self) {
        self.fault.failed(self.boot());
    }

    fn halt(&self) {
        self.fault.halt(self.boot());
    }
}

/// Original callback route. TX metadata is the actual shared publication
/// receipt. Discovery advertises no interface until its control producer
/// is installed; an unexpected owner is never treated as successful.
#[derive(Clone)]
pub(crate) struct Protocol(pub(crate) Arc<Member>);

impl hif_start::umac_pair::RecoveryProtocol for Protocol {
    fn reconcile_reo(
        &self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        receipt: &reo::RecoveryAbort<reo::Ticket>,
    ) -> Result {
        self.0.reo_recovery_abort(permit, receipt)
    }

    unsafe fn restore_peers(
        &self,
        runtime: &hif_start::Runtime<'_, Self>,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result<bool> {
        // SAFETY: inherited paired recovery and original runtime contract.
        unsafe { self.0.restore_reo_for_recovery(runtime, permit) }
    }
}

impl htc::Protocol for Protocol {
    type Metadata = data::DataCharge;
    type Sink = Self;

    fn datapath_sink(&self, boot: BootIdentity) -> Result<Self> {
        if boot != self.0.boot() || !self.0.open() {
            return Err(ENODEV);
        }
        Ok(self.clone())
    }

    fn receive(&self, boot: BootIdentity, delivery: htc_ingress::Delivery<CpuPacket>) {
        use htc_ingress::Event;
        if boot != self.0.boot() {
            self.0.halt();
            return;
        }
        let event = delivery.event();
        match event {
            // The original transport consumes these startup, service
            // and regulatory records before this callback. No second
            // firmware state or scan-list authority is created here.
            Event::ReadyRetained
            | Event::Credits
            | Event::Connected { .. }
            | Event::Control(_)
            | Event::Service { .. }
            | Event::RawHtt(_)
            // Raw observations do not establish an owned runtime
            // occurrence. Discovery has no consumer for them; release
            // the original packet without faulting or acknowledging a
            // transaction which was never published.
            // Beacon status has no operation serial. It cannot acknowledge
            // a START, template publication, VDEV stop or RF retirement.
            | Event::BeaconStatus { .. }
            | Event::Ppdu { .. }
            | Event::MloOffset { .. }
            | Event::ClockSnapshot { .. }
            | Event::PeerLinkObservation { .. }
            | Event::UlOfdmaRejected { .. }
            | Event::CalibrationVersion { .. }
            | Event::Echo { .. }
            | Event::Discard => (),
            Event::Regulatory { .. } => {
                // Ingress has already invalidated the original program.
                // Startup events can predate Core registration.
                if self.0.sink.with_retained_owner(|owner| owner.rules_changed()).is_err() {
                    self.0.halt();
                }
            }
            Event::ManagementRx { .. } => {
                let epoch = self.0.rx_guard.snapshot();
                if let Some(route) = self.0.management() {
                    management::Route::receive(&route, delivery, epoch);
                }
            }
            event @ (Event::Vdev { .. } | Event::Key { .. } | Event::Peer { .. }) => {
                match self.0.sink.with_terminal_owner(|owner| owner.control_receipt(event)) {
                    Ok(Ok(())) => (),
                    result => {
                        pr_err!("Wave7 control receipt failed: {:?} {:?} {:?}\n", boot, event, result);
                        self.0.halt();
                    }
                }
            }
            // No radar detector is enabled for the integrated AP.
            // Retire instead of acknowledging an unmatched observation
            // or retrying it on a fresh boot with no RF history update.
            Event::Radar { .. }
            | Event::Scan { .. }
            // The HTC worker owns normal management TX completion and
            // transfers its unmapped packet through management_retired.
            | Event::ManagementTx { .. }
            | Event::Twt { .. }
            | Event::UlOfdma { .. }
            | Event::SawfQueue { .. }
            | Event::SawfDynamic { .. }
            | Event::LinkQueryReport { .. }
            | Event::ApRemovalCountdown { .. }
            | Event::BroadcastTtlm { .. } => {
                pr_err!("Wave7 unowned runtime event: {:?} {:?}\n", boot, event);
                self.0.halt();
            }
        }
    }

    fn management_retired(&self, retired: htc::management::Retired) {
        let result = self
            .0
            .management()
            .ok_or(ENODEV)
            .and_then(|route| management::Route::retire(&route, retired));
        if let Err(error) = result {
            pr_err!(
                "Wave7 management retirement handoff failed: {:?} {:?}\n",
                self.0.boot(),
                error
            );
            self.0.halt();
        }
    }

    fn rejected(&self, boot: BootIdentity, reason: htc_ingress::Error) {
        if boot != self.0.boot() || reason == htc_ingress::Error::WrongBoot {
            self.0.halt();
        } else if cfg!(wireless_redox_wave7_ap) {
            use wireless_ath12k::transport::Error;
            let stage = match reason {
                htc_ingress::Error::Transport(Error::ManagementRx(_)) => {
                    management::Stage::ManagementRxRejected
                }
                htc_ingress::Error::Transport(Error::ManagementTx(_)) => {
                    management::Stage::ManagementTxCompletionRejected
                }
                _ => return,
            };
            if let Some(route) = self.0.management() {
                route.observe(stage);
            }
        }
    }

    fn fault(&self, boot: BootIdentity, reason: htc::Fault) {
        pr_err!("Wave7 HTC fault: {:?} {:?}\n", boot, reason);
        if boot == self.0.boot() {
            self.0.fail();
        } else {
            self.0.halt();
        }
    }

    fn monitor_drain(&self, target: VifTarget) {
        pr_err!("Wave7 unexpected monitor retirement: {:?}\n", target);
        self.0.halt();
    }
}

impl datapath::Sink<Packet> for Protocol {
    fn tx_eligible(&self, owner: &Packet) -> bool {
        !self.0.retired() && tx_skb::charge(owner).context.boot() == self.0.boot()
    }

    fn tx_retired(
        &self,
        result: completions::TxResult<Packet>,
    ) -> core::result::Result<(), wireless_ath12k::tx_owner::Retirement<Packet>> {
        match result {
            Ok(retired) if self.tx_eligible(&retired.owner) => {
                Inbox::terminal(&self.0.terminal, retired)
            }
            Ok(retired) => {
                self.0.halt();
                Err(retired)
            }
            Err(reason) => {
                pr_err!("Wave7 unowned TX completion: {:?}\n", reason);
                self.0.halt();
                Ok(())
            }
        }
    }

    fn tx_notification(&self, _: wbm::Completion) {}

    fn tx_invalid(&self, _: wbm::Completion, reason: cookie::Error) {
        pr_err!("Wave7 invalid TX cookie: {:?}\n", reason);
        self.0.halt();
    }

    fn tx_aborted(
        &self,
        owner: Packet,
        scope: wireless_ath12k::tx_aggregate::Abort<'_>,
    ) -> core::result::Result<(), Packet> {
        if !self.tx_eligible(&owner) || !scope.contains(self.0.boot()) {
            self.0.halt();
            return Err(owner);
        }
        Inbox::aborted(&self.0.terminal, owner, scope)
    }

    fn tx_pause(
        &self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        wake: &Arc<dyn super::wlfw_group::Kick>,
    ) -> Result<bool> {
        self.0.pause_producer(permit, wake)
    }

    fn tx_resume(&self, completed: wireless_ath12k::htt::umac_recovery::Completed) -> Result {
        self.0.resume_producer(completed)
    }

    fn tx_recovery_joined(
        &self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        wake: &Arc<dyn super::wlfw_group::Kick>,
    ) -> Result<bool> {
        if self.0.retired() {
            return Err(ENODEV);
        }
        Inbox::recovery_joined(&self.0.terminal, permit, wake)
    }

    // Discovery and closed members return the packet to its poll owner.
    // Only the original AP worker can detach a stable generation.
    fn rx(&self, packet: rx_msdu::Packet<'_, RxPacket>, metadata: rx_compact::Metadata) {
        let Some(epoch) = self.0.rx_guard.snapshot() else {
            return;
        };
        let Some(worker) = self.0.raw_worker() else {
            return;
        };
        let Ok(raw) = rx::Raw::capture(self.0.boot(), epoch, packet, metadata) else {
            return;
        };
        if let Err(rejected) = rx::Worker::push(&worker, raw) {
            drop(rejected);
        }
    }
    fn rx_rejected(&self, reason: rx_poll::Failure<Error>) {
        if matches!(
            reason,
            rx_poll::Failure::Claim(_)
                | rx_poll::Failure::Synchronize(_)
                | rx_poll::Failure::OccupiedAssembler
        ) {
            pr_err!("Wave7 RX ownership failure: {:?}\n", reason);
            self.0.fail();
        }
    }

    fn fragment(&self, input: rx_fragment::Input<RxPacket>) -> Option<rx_link::ReturnRequest> {
        // No collector can hold this fragment. Retire the CPU-owned buffer
        // before returning its exact coherent link to the original idle ring.
        drop(input.buffer);
        Some(input.link.return_idle())
    }

    fn exception_invalid(&self) {}

    fn reo(
        &self,
        result: core::result::Result<&reo::Completion<reo::Ticket>, completions::StatusFailure>,
    ) -> Result {
        let completion = match result {
            Ok(completion) => completion,
            Err(completions::StatusFailure::Wire(reason)) => {
                pr_err!("Wave7 invalid REO status: {:?}\n", reason);
                return Err(EIO);
            }
            Err(completions::StatusFailure::Owner(reason)) => {
                pr_err!("Wave7 invalid REO owner: {:?}\n", reason);
                return Err(EIO);
            }
        };
        if completion.owner.allocation().boot != self.0.boot() {
            return Err(EINVAL);
        }
        self.0
            .sink
            .with_terminal_owner(|device| device.reo_complete(completion))
            .map_err(|error| {
                pr_err!("Wave7 REO routing failed: {:?}\n", error);
                EIO
            })?
            .map_err(|reason| {
                pr_err!("Wave7 REO owner join failed: {:?}\n", reason);
                EIO
            })
    }

    fn reo_aborted(&self, aborted: reo::Aborted<reo::Ticket>, proof: &Quiesced) {
        // The complete group fence, not a synthetic command ACK, permits
        // the retained peer/key/queue owner to retire at DevicesDrained.
        if aborted.owner.allocation().boot != self.0.boot() || !proof.contains(self.0.boot()) {
            self.0.halt();
        }
    }

    fn monitor_policy(&self) -> monitor_output::Policy {
        monitor_output::Policy::default()
    }
    fn monitor(&self, _: monitor_status::Delivery<'_>) {}
    fn process(&self, _: dp_service::Group) -> napi::Process {
        napi::Process::Ready
    }

    fn ring_fault(&self, work: dp_service::Work, fault: completions::ReadFault) {
        pr_err!("Wave7 ring fault: {:?} {:?}\n", work, fault);
        self.0.fail();
    }

    fn fault(&self, group: u8, reason: datapath::Fault) {
        pr_err!(
            "Wave7 datapath fault: {:?} {:?} {:?}\n",
            self.0.boot(),
            group,
            reason
        );
        self.0.fail();
    }

    fn drain(&self, proof: &Quiesced) -> Result {
        // This sink retains no CPU buffers, REO commands or endpoints.
        // The group owner marks retirement only after all physical owners
        // (including this exact callback route) have joined and drained.
        if self.0.open() || !proof.contains(self.0.boot()) {
            return Err(EINVAL);
        }
        Ok(())
    }
}
