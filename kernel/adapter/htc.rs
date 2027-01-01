// SPDX-License-Identifier: GPL-2.0-only
//! Connect the native HTC ingress owner to the concrete CE service.
//!
//! Mapping and protocol dispatch occur outside IRQ-save locks. Publication
//! holds the group peer registry, transport lock, management table (when
//! needed), then CE pipe lock. A hard-IRQ
//! fault can close admission without acquiring these locks or calling into recovery
//! synchronously. The platform joins all admitted callers before teardown.

#[path = "ath12k_production/calibration_cache.rs"]
pub(crate) mod calibration_cache;

use core::{
    num::{NonZeroU16, NonZeroU64},
    ops::DerefMut,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
use kernel::{
    alloc::KVBox,
    prelude::*,
    sync::{Arc, lock::Lock},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_ath12k::{
    ce_owner::{self, CpuReceived, HtcSend, Identity},
    dp_hw, dp_lmac,
    firmware_boot::Boot,
    htc::{Endpoint, Service},
    htc_ingress::{self, Event, Ingress},
    htt, key_program, mgmt_tx, peer, qmi_session, regulatory, regulatory_policy, ring_io,
    sawf::{self, class_owner as sawf_class, peer_owner as sawf_peer, queue_owner as sawf_queue},
    scan,
    transport::{self, BootIdentity, ControlTicket, Reservation, RetirementError, VifTarget},
    twt_dialog::owner as twt_owner,
    ul_ofdma, vdev, wmi_echo, wmi_key, wmi_regulatory, wmi_vdev, wsi_load,
};

use wireless_mac80211::service_policy::{
    Authority as ServiceAuthority, Operation as ServiceOperation, Slot as ServiceSlot,
};

use super::{
    irq::IrqSave,
    service::{self, Hif},
    streaming::{self, CpuPacket, DeviceRef},
};

#[path = "ath12k_production/clock_telemetry.rs"]
pub(crate) mod clock_telemetry;
#[path = "management.rs"]
pub(crate) mod management;

#[path = "htc_broadcast_ttlm.rs"]
pub(crate) mod broadcast_mapping;
#[path = "htc/deferred.rs"]
mod deferred;

#[path = "htc/boot_evidence.rs"]
mod boot_evidence;

#[path = "htc/peer_link_priority.rs"]
pub(crate) mod peer_link_priority;

#[path = "htc/link_query.rs"]
mod link_query;

#[path = "htc/ap_removal.rs"]
mod ap_removal;
#[path = "htc/tpc.rs"]
mod tpc;
#[path = "htc/tx_monitor.rs"]
mod tx_monitor;
pub(crate) use ap_removal::ProbeRoute;

/// The protocol dispatcher owns WMI/HTT state and any asynchronous recovery
/// work. It must not synchronously join CE work or destroy the HIF from a
/// callback. Ordered ingress delivery and management retirement run in
/// process context outside HIF and may join shared upper-layer receipts.
/// They must not acquire HIF, WLFW group, RTNL, wiphy or monitor endpoint
/// locks or wait for another event on the same queue; enqueue work for
/// those operations. Fault notification may occur
/// in hard IRQ context and must be
/// nonblocking, including if publication still holds the transport lock.
pub(crate) trait Protocol: Send + Sync + 'static {
    /// Metadata retained by each original mapped TX skb.
    type Metadata: Copy + Send + Sync + 'static;
    /// Device-local packet, command and status consumer.
    type Sink: super::datapath::Sink<super::tx_skb::Owner<Self::Metadata>>;
    /// Construct the upper consumer for the same boot before NAPI starts.
    /// It must not acquire HIF, WLFW group, RTNL, wiphy or monitor locks,
    /// including in any callback or synchronous shutdown method.
    fn datapath_sink(&self, boot: BootIdentity) -> Result<Self::Sink>;
    /// Dispatch original ingress on the ordered process worker. For radar,
    /// transport admission is already gated; the RF owner must close affected
    /// producer admission and persist the exclusion before completing the receipt.
    /// No CAC credit follows from the observation.
    fn receive(&self, boot: BootIdentity, delivery: htc_ingress::Delivery<CpuPacket>);
    /// Original independent management MPDU after its terminal event or
    /// fenced recovery. The packet is CPU-owned; never reenter HIF.
    fn management_retired(&self, retired: management::Retired);
    fn rejected(&self, boot: BootIdentity, reason: htc_ingress::Error);
    fn fault(&self, boot: BootIdentity, reason: Fault);
    /// Request platform-ordered dependent ingress drain for the exact
    /// retired monitor incarnation. Only enqueue; never reenter HIF or
    /// the monitor endpoint, which may hold their process locks.
    fn monitor_drain(&self, target: VifTarget);
}

#[derive(Debug)]
pub(crate) enum Fault {
    Hif {
        pipe: Option<Identity>,
        reason: service::Fault,
    },
    Ingress(htc_ingress::Error),
    DeliveryOverflow,
    Timeout(ControlTicket),
    ScanTimeout(scan::Identity),
    KeyFailed(wmi_key::Ticket),
    ReoTimeout(wireless_ath12k::reo::Ticket),
    KeyProgramming(wireless_mac80211::rx_security::Operation),
    ManagementTimeout(mgmt_tx::Identity),
    VdevTimeout(vdev::Ticket),
    VdevFailed(vdev::Receipt),
    MonitorControl,
    PeerTimeout(peer::Ticket),
    LinkQueryAbandoned(wireless_ath12k::dynamic_link::Ticket),
    PeerLost(peer::Unmap),
}

#[derive(Debug)]
pub(crate) enum PrepareError {
    Ingress(htc_ingress::Error),
    /// On a failed mapping, cancellation normally succeeds. If the
    /// reservation cannot be cancelled, return its unique owner.
    Mapping {
        reason: Error,
        retirement: Option<RetirementError>,
        cancelled_key: Option<wmi_key::Receipt>,
    },
}

impl From<htc_ingress::Error> for PrepareError {
    fn from(reason: htc_ingress::Error) -> Self {
        Self::Ingress(reason)
    }
}

impl From<transport::Error> for PrepareError {
    fn from(reason: transport::Error) -> Self {
        Self::Ingress(htc_ingress::Error::Transport(reason))
    }
}

#[derive(Debug)]
pub(crate) enum PublishError {
    Ingress(htc_ingress::Error),
    Ring(ce_owner::IoError<ring_io::Error<Error>>),
    AlreadyPublished,
    WrongBoot,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Ticket {
    Startup(ControlTicket),
    Echo(wmi_echo::Ticket),
    Terminal(TerminalAction, ControlTicket),
    Monitor(ControlTicket),
    TxMonitor(ControlTicket),
    Ppdu(ControlTicket),
    Regulatory(ControlTicket),
    Recovery(ControlTicket),
    ScanStart(scan::Identity),
    ScanStop(scan::Identity),
    Key(wmi_key::Ticket),
    Vdev(vdev::Ticket),
    Peer(peer::Ticket),
    PpeRoute(ControlTicket),
    PeerLinkPriority(ControlTicket),

    LinkQuery(wireless_ath12k::dynamic_link::Ticket),
    ApRemoval(wireless_ath12k::dynamic_link::ap_removal::ApRemovalTicket),
    UlOfdma(ul_ofdma::Ticket),
    TwtRadio(ControlTicket),
    TwtDialog(ControlTicket),
    SawfClass(sawf_class::Ticket),
    SawfLatency(sawf_peer::Ticket),
    SawfQueue(sawf_queue::Ticket),
    WsiLoad(wsi_load::Ticket),
    Smps(ControlTicket),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TerminalAction {
    MloTeardown,
    Suspend,
}

/// A unique mapped but unpublished HTC packet, with the original credit
/// reservation. A failed submission leaves this owner intact for retry or
/// cancellation; a successful submission consumes only the mapped packet.
#[must_use = "publish or cancel the mapped packet before abandoning this boot"]
pub(crate) struct Pending {
    identity: Identity,
    send: Option<HtcSend<streaming::Tx>>,
    ticket: Option<Ticket>,
}

impl Pending {
    pub(crate) const fn ticket(&self) -> Option<Ticket> {
        self.ticket
    }

    pub(crate) const fn pending(&self) -> bool {
        self.send.is_some()
    }
}

struct MonitorWake {
    serial: u64,
    worker: Option<(core::num::NonZeroU64, Arc<dyn super::wlfw_group::Kick>)>,
}

#[pin_data]
struct Shared<P: Protocol> {
    boot: BootIdentity,
    device: DeviceRef,
    protocol: P,
    peers: super::peer_group::Group,
    group_admission: Arc<wireless_ath12k::platform_lifecycle::Admission>,
    closed: AtomicBool,
    boot_evidence_serial: AtomicU64,
    #[pin]
    ingress: Lock<Ingress<KVBox<transport::TransportSlot>>, IrqSave>,
    #[pin]
    suspend_changed: kernel::sync::CondVar,
    #[pin]
    management: Lock<management::State, IrqSave>,
    #[pin]
    delivery: Lock<deferred::Queue, IrqSave>,
    #[pin]
    delivery_work: DelayedWork<Self>,
    #[pin]
    tpc_work: DelayedWork<Self, 1>,
    #[pin]
    tpc_retained: Lock<Option<tpc::Retained>, IrqSave>,
    #[pin]
    wake: Lock<Option<Arc<dyn super::wlfw_group::Kick>>, IrqSave>,
    #[pin]
    monitor_wake: Lock<MonitorWake, IrqSave>,
    #[pin]
    recovery_wake: Lock<Option<Arc<dyn super::wlfw_group::Kick>>, IrqSave>,
}

kernel::impl_has_delayed_work! {
    impl{P: Protocol} HasDelayedWork<Shared<P>> for Shared<P> { self.delivery_work }
    impl{P: Protocol} HasDelayedWork<Shared<P>, 1> for Shared<P> { self.tpc_work }
}

impl<P: Protocol> WorkItem for Shared<P> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        Controller { shared: this }.drain_delivery();
    }
}

impl<P: Protocol> WorkItem<1> for Shared<P> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        Controller { shared: this }.finish_ap_tpc();
    }
}

/// One shared ingress controller per physical device boot. Clones refer
/// to the same lock, reservations and protocol dispatcher.
pub(crate) struct Controller<P: Protocol> {
    shared: Arc<Shared<P>>,
}

impl<P: Protocol> super::monitor_skb::Authority for Controller<P> {
    fn route(&self) -> Option<transport::CaptureRoute> {
        self.capture_route().ok().flatten()
    }
}

impl<P: Protocol> Clone for Controller<P> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
        }
    }
}

// Host-only state, including all retained dialog selectors. No physical
// contiguity is required. Initialize directly into its heap allocation.
#[inline(never)]
fn allocate_transport() -> Result<KVBox<transport::TransportSlot>> {
    Ok(KVBox::new_uninit(GFP_KERNEL)?.write(const { transport::TransportSlot::EMPTY }))
}

impl<P: Protocol> Controller<P> {
    // Keep controller allocations out of the HIF startup state frame.
    #[inline(never)]
    pub(crate) fn new(
        boot: BootIdentity,
        device: DeviceRef,
        peers: &super::peer_group::Group,
        group_admission: Arc<wireless_ath12k::platform_lifecycle::Admission>,
        protocol: P,
    ) -> Result<Self> {
        if !peers.contains(boot) {
            return Err(EINVAL);
        }
        let storage = allocate_transport()?;
        let ingress = Ingress::new(boot, storage).map_err(|_| EINVAL)?;
        let management = management::State::new()?;
        let delivery = deferred::allocate()?;
        let suspend_changed = kernel::new_condvar!("ath12k-htc-suspend-changed");
        let wake = Lock::new(
            None,
            kernel::c_str!("ath12k-htc-start-wake"),
            kernel::static_lock_class!(),
        );
        let monitor_wake = Lock::new(
            MonitorWake {
                serial: 0,
                worker: None,
            },
            kernel::c_str!("ath12k-htc-monitor-wake"),
            kernel::static_lock_class!(),
        );
        let recovery_wake = Lock::new(
            None,
            kernel::c_str!("ath12k-htc-recovery-wake"),
            kernel::static_lock_class!(),
        );
        let management = Lock::new(
            management,
            kernel::c_str!("wireless-redox-mgmt-tx"),
            kernel::static_lock_class!(),
        );
        let delivery = Lock::new(
            delivery,
            kernel::c_str!("wireless-redox-htc-delivery"),
            kernel::static_lock_class!(),
        );
        let delivery_work = kernel::new_delayed_work!("ath12k-htc-delivery");
        let tpc_work = kernel::new_delayed_work!("ath12k-ap-tpc");
        let tpc_retained = Lock::new(
            None,
            kernel::c_str!("ath12k-ap-tpc-retained"),
            kernel::static_lock_class!(),
        );
        let ingress = Lock::new(
            ingress,
            kernel::c_str!("wireless-redox-htc-ingress"),
            kernel::static_lock_class!(),
        );
        let shared = Arc::pin_init(
            pin_init!(Shared {
                boot,
                device,
                protocol,
                peers: peers.clone(),
                group_admission,
                closed: AtomicBool::new(false),
                boot_evidence_serial: AtomicU64::new(0),
                suspend_changed <- suspend_changed,
                wake <- wake,
                monitor_wake <- monitor_wake,
                recovery_wake <- recovery_wake,
                management <- management,
                delivery <- delivery,
                delivery_work <- delivery_work,
                tpc_work <- tpc_work,
                tpc_retained <- tpc_retained,
                ingress <- ingress,
            }),
            GFP_KERNEL,
        )?;
        Ok(Self { shared })
    }

    pub(super) fn attach_wake(&self, worker: Arc<dyn super::wlfw_group::Kick>) -> Result {
        let mut wake = self.shared.wake.lock();
        if wake.is_some() || self.shared.closed.load(Ordering::Acquire) {
            return Err(EBUSY);
        }
        *wake = Some(worker);
        Ok(())
    }

    pub(super) fn detach_wake(&self) {
        let worker = self.shared.wake.lock().take();
        drop(worker);
    }

    /// Register the sole process wake owner, independently of startup.
    pub(super) fn attach_monitor_wake(
        &self,
        worker: Arc<dyn super::wlfw_group::Kick>,
    ) -> Result<core::num::NonZeroU64> {
        let mut wake = self.shared.monitor_wake.lock();
        if wake.worker.is_some() || self.shared.closed.load(Ordering::Acquire) {
            return Err(EBUSY);
        }
        let ticket = wake
            .serial
            .checked_add(1)
            .and_then(core::num::NonZeroU64::new)
            .ok_or(EOVERFLOW)?;
        wake.serial = ticket.get();
        wake.worker = Some((ticket, worker));
        Ok(ticket)
    }

    pub(super) fn detach_monitor_wake(&self, ticket: core::num::NonZeroU64) {
        let worker = {
            let mut wake = self.shared.monitor_wake.lock();
            if wake
                .worker
                .as_ref()
                .is_some_and(|(current, _)| *current == ticket)
            {
                wake.worker.take()
            } else {
                None
            }
        };
        drop(worker);
    }

    /// Install the one paired recovery process wake owner. Registration
    /// and teardown are serialized by the original HIF owner.
    pub(super) fn attach_recovery_wake(&self, worker: Arc<dyn super::wlfw_group::Kick>) -> Result {
        let mut wake = self.shared.recovery_wake.lock();
        if wake.is_some() || self.shared.closed.load(Ordering::Acquire) {
            return Err(EBUSY);
        }
        *wake = Some(worker);
        Ok(())
    }

    fn kick_recovery(&self) {
        let worker = self.shared.recovery_wake.lock().as_ref().cloned();
        if let Some(worker) = worker {
            worker.kick();
        }
    }

    fn kick_monitor(&self) {
        let worker = self
            .shared
            .monitor_wake
            .lock()
            .worker
            .as_ref()
            .map(|(_, worker)| worker.clone());
        if let Some(worker) = worker {
            worker.kick();
        }
    }

    pub(super) fn monitor_retiring(&self, target: VifTarget) {
        self.shared.protocol.monitor_drain(target);
    }

    fn startup_event(event: Event, packet: &CpuPacket) -> bool {
        use wireless_ath12k::{wmi, wmi_startup};
        match event {
            Event::ReadyRetained | Event::Connected { .. } | Event::Credits => true,
            Event::Service {
                service, payload, ..
            } if service == Service::WMI => payload
                .bytes(packet.bytes())
                .and_then(|bytes| bytes.first_chunk::<4>())
                .is_some_and(|header| {
                    let id = wmi::Header::from_wire(*header).id;
                    wmi_startup::is_discovery(id)
                        || id == wmi::MessageId::READY
                        || id == wmi::MessageId::MLO_SETUP_COMPLETE
                }),
            Event::Service {
                service, payload, ..
            } if service == Service::HTT => {
                payload
                    .bytes(packet.bytes())
                    .and_then(|bytes| bytes.first())
                    == Some(&0)
            }
            Event::RawHtt(payload) => {
                payload
                    .bytes(packet.bytes())
                    .and_then(|bytes| bytes.first())
                    == Some(&0)
            }
            _ => false,
        }
    }

    fn kick(&self) {
        let worker = self.shared.wake.lock().as_ref().cloned();
        if let Some(worker) = worker {
            worker.kick();
        }
    }

    fn admission(&self) -> core::result::Result<(), htc_ingress::Error> {
        if self.shared.closed.load(Ordering::Acquire) || !self.shared.group_admission.is_open() {
            Err(htc_ingress::Error::Closed)
        } else {
            Ok(())
        }
    }

    /// The original shared producer gate is permanently closed and
    /// drained. Only the typed terminal command may use this route.
    fn suspend_admission(&self) -> core::result::Result<(), htc_ingress::Error> {
        if self.shared.closed.load(Ordering::Acquire)
            || self.shared.group_admission.crashed()
            || !self.shared.group_admission.drained()
        {
            Err(htc_ingress::Error::Closed)
        } else {
            Ok(())
        }
    }

    pub(super) fn uses_group_admission(
        &self,
        admission: &Arc<wireless_ath12k::platform_lifecycle::Admission>,
    ) -> bool {
        Arc::ptr_eq(&self.shared.group_admission, admission)
    }

    pub(super) fn group_admission(&self) -> &Arc<wireless_ath12k::platform_lifecycle::Admission> {
        &self.shared.group_admission
    }

    pub(super) fn group_open(&self) -> bool {
        self.shared.group_admission.is_open()
    }

    fn report_fault(&self, reason: Fault) {
        self.shared.group_admission.close();
        if !self.shared.closed.swap(true, Ordering::AcqRel) {
            self.shared.protocol.fault(self.shared.boot, reason);
            self.kick();
            self.kick_monitor();
        }
        self.shared.suspend_changed.notify_all();
    }

    /// A process-context monitor owner encountered an uncertain transition.
    /// The original protocol queues group recovery without reentering HIF.
    pub(super) fn monitor_failed(&self) {
        self.report_fault(Fault::MonitorControl);
    }

    /// The caller owns the firmware session and has confirmed HIF startup.
    /// No new Ready is needed if one arrived before that confirmation.
    // The full ingress/transport initialization is a separate stack frame
    // from the datapath startup state machine.
    #[inline(never)]
    pub(crate) fn activate(
        &self,
        boot: &mut Boot<impl AsRef<[u8]>>,
        origin: qmi_session::Identity,
    ) -> core::result::Result<bool, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        ingress.activate(boot, origin)
    }

    pub(super) fn startup_state(
        &self,
    ) -> core::result::Result<(transport::ControlPhase, Option<ControlTicket>), htc_ingress::Error>
    {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        let transport = ingress.transport_mut()?;
        Ok((transport.control_phase(), transport.awaiting_control()))
    }

    /// Recheck the exact published ticket and fault it under one lock.
    /// A response that won the race makes this timeout harmless.
    pub(super) fn expire_startup(
        &self,
        ticket: ControlTicket,
    ) -> core::result::Result<bool, htc_ingress::Error> {
        {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            if ingress.transport_mut()?.awaiting_control() != Some(ticket) {
                return Ok(false);
            }
            ingress.timeout(ticket)?;
        }
        self.report_fault(Fault::Timeout(ticket));
        Ok(true)
    }

    /// Reserve the next mandatory HTC command and map it outside the lock.
    /// The returned ticket identifies a connection timeout only after
    /// successful publication. Setup-complete has no firmware response.
    pub(crate) fn prepare_control(&self) -> core::result::Result<Option<Pending>, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let pipe = ingress
                .transport_mut()?
                .binding(Endpoint::CONTROL)
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            let Some(frame) = ingress.next_control()? else {
                return Ok(None);
            };
            (pipe, frame)
        };
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::Startup(ticket)),
            frame.into_reservation(),
            mapped,
        )
        .map(Some)
    }

    pub(super) fn wmi_plan(
        &self,
        chip: wireless_ath12k::ce_hw::Chip,
        profile: wireless_ath12k::wmi_init::MemoryProfile,
        decap: wireless_ath12k::wmi_init::Decap,
    ) -> core::result::Result<Option<wireless_ath12k::wmi_init::Plan>, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        ingress
            .transport_mut()?
            .wmi_plan(chip, profile, decap)
            .map_err(htc_ingress::Error::Transport)
    }

    /// Map the discovered WMI INIT after HAL and REO setup has completed.
    /// The same CE publication transaction advances its response barrier.
    // The WMI INIT encoding scratch belongs to this command, not the
    // whole startup state-machine dispatch frame.
    #[inline(never)]
    pub(crate) fn prepare_init(
        &self,
        hardware: &dp_hw::Initialized,
        idle: &super::ce::IdleBanks,
        lookup: &super::ce::LookupStorage,
        cookies: &super::spt::ArmedGroup,
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let pipe = transport
                .binding(hardware.init().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            (
                pipe,
                transport.prepare_init(
                    hardware,
                    idle.initialized(),
                    lookup.owner().ok_or(transport::Error::WrongReoLookup)?,
                    cookies.programmed().map_err(|_| {
                        transport::Error::CookieTables(wireless_ath12k::cookie_hw::Error::Inactive)
                    })?,
                )?,
            )
        };
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::Startup(ticket)),
            frame.into_reservation(),
            mapped,
        )
    }

    /// Observe the accepted radio only after Unified Ready, not INIT TX.
    pub(crate) fn radio_ready(
        &self,
    ) -> core::result::Result<Option<transport::RadioReady>, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.radio_ready())
    }

    /// Original boot's full PHY inventory, available after Unified Ready.
    pub(crate) fn phy_capabilities(
        &self,
    ) -> core::result::Result<Option<wireless_ath12k::wmi_init::Capabilities>, htc_ingress::Error>
    {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.phy_capabilities())
    }

    /// Keep a one-bit query out of the scan-list command's DMA frame.
    /// Both queries apply the same Unified Ready and boot checks.
    #[inline(never)]
    pub(crate) fn phy_service(
        &self,
        service: u16,
    ) -> core::result::Result<bool, htc_ingress::Error> {
        Ok(self
            .phy_capabilities()?
            .is_some_and(|caps| caps.services.contains(service)))
    }

    /// Negotiate the target HTT protocol after firmware accepted WMI INIT.
    /// Metadata is selected by the platform operating mode, not the WMI
    /// RX peer metadata version (these are independent wire formats).
    pub(crate) fn prepare_htt_version(
        &self,
        metadata: htt::MetadataVersion,
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let endpoint = transport
                .service_endpoint(Service::HTT)
                .ok_or(transport::Error::MissingService)?;
            let pipe = transport
                .binding(endpoint)
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            (pipe, transport.prepare_htt_version(metadata)?)
        };
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::Startup(ticket)),
            frame.into_reservation(),
            mapped,
        )
    }

    /// Stage a local MLO command using the original primary WMI owner.
    fn prepare_mlo_command<const N: usize>(
        &self,
        prepare: impl FnOnce(
            &mut transport::Transport,
        )
            -> core::result::Result<transport::CommandFrame<N>, transport::Error>,
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            (pipe, prepare(transport)?)
        };
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::Startup(ticket)),
            frame.into_reservation(),
            mapped,
        )
    }

    pub(super) fn prepare_mlo_setup(
        &self,
        setup: wireless_ath12k::wmi_mlo_setup::Setup,
    ) -> core::result::Result<Pending, PrepareError> {
        self.prepare_mlo_command(|transport| transport.prepare_mlo_setup(setup))
    }

    pub(super) fn mlo_setup(
        &self,
    ) -> core::result::Result<Option<wireless_ath12k::wmi_mlo_setup::Receipt>, htc_ingress::Error>
    {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.mlo_setup())
    }

    pub(super) fn prepare_mlo_ready(
        &self,
        permit: wireless_ath12k::wmi_mlo_setup::Ready,
    ) -> core::result::Result<Pending, PrepareError> {
        self.prepare_mlo_command(|transport| transport.prepare_mlo_ready(permit))
    }

    pub(super) fn mlo_ready(
        &self,
    ) -> core::result::Result<Option<wireless_ath12k::wmi_mlo_setup::Published>, htc_ingress::Error>
    {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.mlo_ready())
    }

    /// Expose the accepted version for firmware ring setup.
    pub(crate) fn htt_version(
        &self,
    ) -> core::result::Result<Option<transport::HttVersion>, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.htt_version())
    }

    /// Bind the initialized coherent RXDMA/monitor inventory.
    pub(crate) fn begin_lmac(
        &self,
        rings: &dp_lmac::Initialized,
        cookies: &super::spt::ArmedGroup,
    ) -> core::result::Result<(), PrepareError> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        // Wave7's AP sink consumes the compact RX ring and WMI management
        // events. It has no consumer for a second DMA record per PPDU.
        // Still post, own and drain both monitor rings for this entire boot.
        let status = if cfg!(wireless_redox_wave7_ap) {
            dp_lmac::PhyStatus::Disabled
        } else {
            dp_lmac::PhyStatus::Enabled
        };
        ingress.transport_mut()?.begin_lmac_with_status(
            rings,
            cookies.programmed().map_err(|_| {
                transport::Error::CookieTables(wireless_ath12k::cookie_hw::Error::Inactive)
            })?,
            status,
        )?;
        Ok(())
    }

    /// Map the next ring or RX filter command outside the transport lock.
    /// These commands complete on publication, not a firmware ACK.
    pub(crate) fn prepare_lmac(&self) -> core::result::Result<Option<Pending>, PrepareError> {
        self.prepare_htt_publication(Ticket::Startup, transport::Transport::prepare_lmac)
    }

    /// Map an explicit monitor filter transition outside the transport lock.
    /// Its unique publication token follows the same cancellation and CE
    /// ownership path as startup ring programming.
    pub(crate) fn prepare_monitor(
        &self,
        mode: dp_lmac::MonitorMode,
    ) -> core::result::Result<Option<Pending>, PrepareError> {
        let result = self
            .prepare_htt_publication(Ticket::Monitor, |transport| transport.prepare_monitor(mode));
        if matches!(
            result,
            Ok(Some(_))
                | Err(PrepareError::Mapping {
                    retirement: Some(_),
                    ..
                })
        ) {
            self.kick_monitor();
        }
        result
    }

    /// Do not restore status over another interface's capture ownership.
    pub(crate) fn prepare_monitor_restore(
        &self,
        target: VifTarget,
    ) -> core::result::Result<Option<Pending>, PrepareError> {
        let result = self.prepare_htt_publication(Ticket::Monitor, |transport| {
            transport.prepare_monitor_restore(target)
        });
        if matches!(
            result,
            Ok(Some(_))
                | Err(PrepareError::Mapping {
                    retirement: Some(_),
                    ..
                })
        ) {
            self.kick_monitor();
        }
        result
    }

    /// Map an explicit PPDU subscription update. Publication records only
    /// the original request, not a firmware response or TX owner.
    pub(crate) fn prepare_ppdu_stats(
        &self,
        radio: transport::Radio,
        tags: u16,
    ) -> core::result::Result<Option<Pending>, PrepareError> {
        self.prepare_htt_publication(Ticket::Ppdu, |transport| {
            transport.prepare_ppdu_stats(radio, tags)
        })
    }

    /// Observe the original committed report subscription under the same
    /// transport admission used for publication.
    pub(crate) fn ppdu_subscription(&self) -> Option<transport::PpduSubscription> {
        let mut ingress = self.shared.ingress.lock();
        self.admission().ok()?;
        ingress.transport_mut().ok()?.ppdu_subscription()
    }

    /// Inspect one WBE report user through the actual group and transport
    /// owners. Parse the wire outside IRQ-save locks, then copy current
    /// mapping evidence under the existing group-before-ingress order.
    /// Call only for an explicitly selected qualified WBE producer.
    pub(crate) fn inspect_wbe_ppdu_user(
        &self,
        boot: BootIdentity,
        payload: &[u8],
        user: wireless_ath12k::ppdu_telemetry::PeerTid,
    ) -> core::result::Result<
        Option<wireless_ath12k::ppdu_telemetry::local::CurrentUser>,
        wireless_ath12k::ppdu_telemetry::local::Error,
    > {
        use wireless_ath12k::ppdu_telemetry::{Profile, Report, local::Error};
        let report = Report::parse(Profile::Wave7Wbe, payload)?;
        self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(Error::Unavailable)?;
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(|_| Error::Unavailable)?;
            ingress
                .transport_mut()
                .map_err(|_| Error::Unavailable)?
                .inspect_wbe_ppdu_user(boot, report, user, peers)
        })
    }

    /// Reserve an HTT frame on the exact negotiated CE pipe. Mapping is
    /// separate and must occur after dropping the ingress lock.
    fn reserve_htt<T>(
        &self,
        prepare: impl FnOnce(&mut transport::Transport) -> core::result::Result<T, transport::Error>,
    ) -> core::result::Result<(u8, T), PrepareError> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        let transport = ingress.transport_mut()?;
        let endpoint = transport
            .service_endpoint(Service::HTT)
            .ok_or(transport::Error::MissingService)?;
        let pipe = transport
            .binding(endpoint)
            .ok_or(transport::Error::UnboundEndpoint)?
            .tx_pipe;
        Ok((pipe, prepare(transport)?))
    }

    fn prepare_htt_publication<const N: usize>(
        &self,
        identify: fn(ControlTicket) -> Ticket,
        prepare: impl FnOnce(
            &mut transport::Transport,
        ) -> core::result::Result<
            Option<transport::CommandFrame<N>>,
            transport::Error,
        >,
    ) -> core::result::Result<Option<Pending>, PrepareError> {
        let (pipe, frame) = self.reserve_htt(prepare)?;
        let Some(frame) = frame else {
            return Ok(None);
        };
        self.map_htt_frame(pipe, identify, frame).map(Some)
    }

    fn map_htt_frame<const N: usize>(
        &self,
        pipe: u8,
        identify: fn(ControlTicket) -> Ticket,
        frame: transport::CommandFrame<N>,
    ) -> core::result::Result<Pending, PrepareError> {
        let mapped = self.map(frame.bytes());
        let ticket = frame.ticket();
        self.finish_mapping(
            pipe,
            Some(identify(ticket)),
            frame.into_reservation(),
            mapped,
        )
    }

    /// A recovery command waits for the actual shared control lane and
    /// endpoint credits, without reserving twice or busy polling.
    fn prepare_recovery_frame<const N: usize>(
        &self,
        prepare: impl FnOnce(
            &mut transport::Transport,
        )
            -> core::result::Result<transport::CommandFrame<N>, transport::Error>,
    ) -> core::result::Result<Option<Pending>, PrepareError> {
        use transport::{ControlPhase, Error};
        let (pipe, frame) = self.reserve_htt(|transport| {
            match transport.control_phase() {
                ControlPhase::Prepared | ControlPhase::Awaiting => return Ok(None),
                ControlPhase::Running => (),
                _ => return Err(Error::ControlState),
            }
            match prepare(transport) {
                Ok(frame) => Ok(Some(frame)),
                Err(Error::NoCredits { .. }) => Ok(None),
                Err(error) => Err(error),
            }
        })?;
        frame
            .map(|frame| self.map_htt_frame(pipe, Ticket::Recovery, frame))
            .transpose()
    }

    /// The actual original service advertisement, not a copied synthetic
    /// profile. Both physical members must support recovery before setup.
    #[inline(never)]
    pub(crate) fn supports_umac_recovery(&self) -> core::result::Result<bool, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        let caps =
            ingress
                .transport_mut()?
                .phy_capabilities()
                .ok_or(htc_ingress::Error::Transport(
                    transport::Error::RadioNotReady,
                ))?;
        Ok(caps.services.contains(htt::umac_recovery::SERVICE))
    }

    /// The caller retains the original armed coherent mailbox and actual
    /// notification registration before obtaining this Setup. Publish
    /// through the ordinary CE owner; setup is not a firmware ACK.
    pub(crate) fn prepare_umac_recovery_setup(
        &self,
        setup: htt::umac_recovery::Setup,
    ) -> core::result::Result<Option<Pending>, PrepareError> {
        self.prepare_recovery_frame(|transport| transport.prepare_umac_recovery_setup(setup))
    }

    /// Map only a typed start generated by the paired recovery owner.
    /// No generic HTT service request can publish the recovery command.
    pub(crate) fn prepare_umac_recovery_start(
        &self,
        start: htt::umac_recovery::Start,
    ) -> core::result::Result<Option<Pending>, PrepareError> {
        self.prepare_recovery_frame(|transport| transport.prepare_umac_recovery_start(start))
    }

    /// Map the explicit one-shot recovery trial on the negotiated WMI
    /// service, preserving the original reservation on mapping failure.
    pub(crate) fn prepare_umac_recovery_test(
        &self,
        target: VifTarget,
    ) -> core::result::Result<Option<Pending>, PrepareError> {
        let (pipe, payload, reservation) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let (payload, reservation) = match transport.prepare_umac_recovery_test(target) {
                Ok(Some(frame)) => frame,
                Ok(None) | Err(transport::Error::NoCredits { .. }) => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            let pipe = transport
                .binding(reservation.header().endpoint)
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            (pipe, payload, reservation)
        };
        let header = reservation.header().to_wire();
        let mapped = self.map_parts(&header, &payload);
        self.finish_mapping(pipe, None, reservation, mapped)
            .map(Some)
    }

    /// Read the exact CE-published setup while the original transport
    /// remains live. A fault never permits the mailbox to be released.
    pub(crate) fn published_umac_recovery_setup(
        &self,
    ) -> core::result::Result<Option<htt::umac_recovery::Setup>, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.published_umac_recovery_setup())
    }

    /// Correlate actual CE publication of the exact paired start serial.
    pub(crate) fn published_umac_recovery_start(
        &self,
    ) -> core::result::Result<Option<htt::umac_recovery::Start>, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.published_umac_recovery_start())
    }

    /// Publish the original PDEV DFS offload command via the normal WMI
    /// control lane. Mapping and CE publication remain separately owned.
    pub(crate) fn prepare_dfs_offload(
        &self,
    ) -> core::result::Result<Option<Pending>, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            let Some(frame) = transport.prepare_dfs_offload()? else {
                return Ok(None);
            };
            (pipe, frame)
        };
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::Startup(ticket)),
            frame.into_reservation(),
            mapped,
        )
        .map(Some)
    }

    /// Map terminal WMI commands, on the original primary
    /// endpoint, after the shared upper admission has closed and drained.
    #[cfg(wireless_redox_powered_idle_trial)]
    pub(super) fn prepare_terminal_control(
        &self,
        action: TerminalAction,
    ) -> core::result::Result<Pending, PrepareError> {
        match action {
            TerminalAction::MloTeardown => {
                self.prepare_terminal_frame(action, transport::Transport::prepare_mlo_teardown)
            }
            TerminalAction::Suspend => {
                self.prepare_terminal_frame(action, transport::Transport::prepare_pdev_suspend)
            }
        }
    }

    #[cfg(wireless_redox_powered_idle_trial)]
    fn prepare_terminal_frame<const N: usize>(
        &self,
        action: TerminalAction,
        prepare: impl FnOnce(
            &mut transport::Transport,
        )
            -> core::result::Result<transport::CommandFrame<N>, transport::Error>,
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.suspend_admission()?;
            let transport = ingress.transport_mut()?;
            let endpoint = transport
                .terminal_endpoint()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(endpoint)
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            (pipe, prepare(transport)?)
        };
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::Terminal(action, ticket)),
            frame.into_reservation(),
            mapped,
        )
    }

    /// Wait on the original receive owner, not a second socket or an
    /// uncorrelated notification. A timeout never permits reissue.
    #[cfg(wireless_redox_powered_idle_trial)]
    pub(super) fn wait_terminal_control(
        &self,
        action: TerminalAction,
        ticket: ControlTicket,
        timeout_ms: u32,
    ) -> Result {
        use kernel::{sync::CondVarTimeoutResult, time::msecs_to_jiffies};
        let mut ingress = self.shared.ingress.lock();
        let mut remaining = msecs_to_jiffies(timeout_ms);
        let mut interrupted = false;
        loop {
            self.suspend_admission().map_err(|_| EBUSY)?;
            let transport = ingress.transport_mut().map_err(|_| EBUSY)?;
            if match action {
                TerminalAction::MloTeardown => transport.mlo_teardown_acknowledged(ticket),
                TerminalAction::Suspend => transport.suspend_acknowledged(ticket),
            } {
                return Ok(());
            }
            if transport.awaiting_control() != Some(ticket) {
                return Err(EBUSY);
            }
            if remaining == 0 || interrupted {
                ingress.timeout(ticket).map_err(|_| EIO)?;
                drop(ingress);
                self.report_fault(Fault::Timeout(ticket));
                return Err(if interrupted { EINTR } else { ETIMEDOUT });
            }
            match self
                .shared
                .suspend_changed
                .wait_interruptible_timeout(&mut ingress, remaining)
            {
                CondVarTimeoutResult::Woken { jiffies } => remaining = jiffies,
                CondVarTimeoutResult::Timeout => remaining = 0,
                CondVarTimeoutResult::Signal { .. } => interrupted = true,
            }
        }
    }

    /// Map an original read-only WMI echo request outside ingress locking.
    pub(crate) fn prepare_echo(&self) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            (pipe, transport.prepare_echo()?)
        };
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::Echo(ticket)),
            frame.into_reservation(),
            mapped,
        )
    }

    /// Observe the original reply through the same receive owner.
    pub(crate) fn echo_state(
        &self,
        ticket: wmi_echo::Ticket,
    ) -> core::result::Result<wmi_echo::State, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.echo_state(ticket))
    }

    /// Collect the exact firmware reply, releasing the original echo lane.
    pub(crate) fn take_echo_receipt(
        &self,
        ticket: wmi_echo::Ticket,
    ) -> core::result::Result<Option<wmi_echo::Receipt>, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.take_echo_receipt(ticket))
    }

    /// Expire only the original published echo if still pending.
    pub(crate) fn echo_timeout_if_pending(
        &self,
        ticket: wmi_echo::Ticket,
    ) -> core::result::Result<bool, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.echo_timeout_if_pending(ticket))
    }

    /// Map an original radio-wide TWT configuration transaction. The
    /// transport owns its result selector at the actual CE doorbell.
    pub(crate) fn prepare_twt_radio(
        &self,
        command: wireless_ath12k::twt_dialog::RadioCommand,
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            (pipe, transport.prepare_twt_radio(command)?)
        };
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::TwtRadio(ticket)),
            frame.into_reservation(),
            mapped,
        )
    }

    /// Inspect the radio-wide result under the original ingress lock.
    pub(crate) fn twt_radio_phase(
        &self,
    ) -> core::result::Result<transport::TwtRadioPhase, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.twt_radio_phase())
    }

    /// Expire only the exact published operation. An observed result that
    /// won the race leaves its committed state intact.
    pub(crate) fn twt_radio_timeout(
        &self,
        ticket: ControlTicket,
    ) -> core::result::Result<bool, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        let transport = ingress.transport_mut()?;
        if !matches!(transport.twt_radio_phase(), transport::TwtRadioPhase::Awaiting { ticket: current, .. } if current == ticket)
        {
            return Ok(false);
        }
        transport
            .twt_radio_timeout(ticket)
            .map_err(htc_ingress::Error::Transport)?;
        Ok(true)
    }

    /// Map an original dialog reservation from its shared action owner.
    /// The caller serializes the original authority outside IRQ locks.
    pub(crate) fn prepare_twt_dialog<S, A>(
        &self,
        dialogs: &twt_owner::Dialogs<S>,
        authority: &wireless_mac80211::twt::Authority<A>,
        submission: &twt_owner::Submission,
    ) -> core::result::Result<Pending, PrepareError>
    where
        S: AsRef<[twt_owner::DialogSlot]> + AsMut<[twt_owner::DialogSlot]>,
        A: AsRef<[wireless_mac80211::twt::Slot]> + AsMut<[wireless_mac80211::twt::Slot]>,
    {
        let (pipe, frame) = self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(transport::Error::PeerRegistryRequired)?;
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            Ok::<_, PrepareError>((
                pipe,
                transport.prepare_twt_dialog(dialogs, authority, peers, submission)?,
            ))
        })?;
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::TwtDialog(ticket)),
            frame.into_reservation(),
            mapped,
        )
    }

    /// Hold the original upper authority borrow, group peer registry and
    /// ingress through CE commit. Generic publication cannot consume a
    /// mapped TWT dialog command without this scoped authorization.
    pub(crate) fn publish_twt_dialog<S, A>(
        &self,
        hif: &Hif<Self>,
        pending: &mut Pending,
        dialogs: &mut twt_owner::Dialogs<S>,
        authority: &wireless_mac80211::twt::Authority<A>,
    ) -> core::result::Result<bool, PublishError>
    where
        S: AsRef<[twt_owner::DialogSlot]> + AsMut<[twt_owner::DialogSlot]>,
        A: AsRef<[wireless_mac80211::twt::Slot]> + AsMut<[wireless_mac80211::twt::Slot]>,
    {
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        if pending.send.is_none() {
            return Err(PublishError::AlreadyPublished);
        }
        let Some(Ticket::TwtDialog(ticket)) = pending.ticket else {
            return Err(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::InvalidReservation,
            )));
        };
        self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::PeerRegistryRequired,
            )))?;
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(PublishError::Ingress)?;
            let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
            transport
                .publish_twt_dialog(dialogs, authority, peers, ticket, |transport, peers| {
                    hif.submit(
                        pending.identity,
                        transport,
                        core::slice::from_mut(&mut pending.send),
                        Some(peers),
                    )
                    .map(|count| count != 0)
                    .map_err(PublishError::Ring)
                })
                .map_err(|error| PublishError::Ingress(htc_ingress::Error::Transport(error)))?
        })
    }

    /// Map the exact armed firmware-policy command. The caller retains
    /// the original controller ticket and RF reservation through cancel,
    /// scoped publication and subsequent physical reconciliation.
    pub(crate) fn prepare_smps_policy(
        &self,
        command: wireless_ath12k::smps_control::Command,
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            (pipe, transport.prepare_smps_policy(command)?)
        };
        self.map_smps(pipe, frame)
    }

    /// Map a live shared peer restriction without inferring an association
    /// from a recycled firmware VDEV or peer identifier.
    pub(crate) fn prepare_smps_peer(
        &self,
        projection: &wireless_ath12k::smps_control::PeerProjection,
        authority: &wireless_mac80211::smps::Authority,
        context: wireless_mac80211::smps::Context,
        local_tx_nss: wireless_mac80211::smps::Streams,
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(transport::Error::PeerRegistryRequired)?;
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            Ok::<_, PrepareError>((
                pipe,
                transport.prepare_smps_peer(projection, peers, authority, context, local_tx_nss)?,
            ))
        })?;
        self.map_smps(pipe, frame)
    }

    fn map_smps<const N: usize>(
        &self,
        pipe: u8,
        frame: transport::CommandFrame<N>,
    ) -> core::result::Result<Pending, PrepareError> {
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::Smps(ticket)),
            frame.into_reservation(),
            mapped,
        )
    }

    /// Revalidate the original upper owner under group-peer and transport
    /// serialization and publish through the actual HIF CE ring. Ring-full
    /// and mapping/descriptor failures never acknowledge a policy.
    pub(crate) fn publish_smps(
        &self,
        hif: &Hif<Self>,
        pending: &mut Pending,
        authorization: wireless_ath12k::smps_control::Authorization<'_>,
    ) -> core::result::Result<bool, PublishError> {
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        if pending.send.is_none() {
            return Err(PublishError::AlreadyPublished);
        }
        let Some(Ticket::Smps(ticket)) = pending.ticket else {
            return Err(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::InvalidReservation,
            )));
        };
        self.shared.peers.with_peers(|peers| {
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(PublishError::Ingress)?;
            let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
            transport
                .publish_smps(ticket, authorization, peers, |transport, peers| {
                    hif.submit(
                        pending.identity,
                        transport,
                        core::slice::from_mut(&mut pending.send),
                        peers,
                    )
                    .map(|count| count != 0)
                    .map_err(PublishError::Ring)
                })
                .map_err(|error| PublishError::Ingress(htc_ingress::Error::Transport(error)))?
        })
    }

    /// Join an exact original ingress observation with independently
    /// qualified negotiation/installation evidence under the same owner.
    pub(crate) fn complete_twt_dialog<S, A>(
        &self,
        dialogs: &mut twt_owner::Dialogs<S>,
        authority: &mut wireless_mac80211::twt::Authority<A>,
        observation: twt_owner::Observation,
        outcome: wireless_mac80211::twt::Completion,
    ) -> core::result::Result<(), htc_ingress::Error>
    where
        S: AsRef<[twt_owner::DialogSlot]> + AsMut<[twt_owner::DialogSlot]>,
        A: AsRef<[wireless_mac80211::twt::Slot]> + AsMut<[wireless_mac80211::twt::Slot]>,
    {
        self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(htc_ingress::Error::Transport(
                transport::Error::PeerRegistryRequired,
            ))?;
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            ingress
                .transport_mut()?
                .complete_twt_dialog(dialogs, authority, peers, observation, outcome)
                .map_err(htc_ingress::Error::Transport)
        })
    }

    /// Optional one-shot calibration query on the original WMI transport.
    pub(super) fn prepare_calibration_version(
        &self,
    ) -> core::result::Result<Option<Pending>, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            let Some(frame) = transport.prepare_calibration_version()? else {
                return Ok(None);
            };
            (pipe, frame)
        };
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::Startup(ticket)),
            frame.into_reservation(),
            mapped,
        )
        .map(Some)
    }

    /// Read the original optional calibration-version observation.
    pub(crate) fn calibration_version(
        &self,
    ) -> core::result::Result<Option<wireless_ath12k::wmi_calibration::Snapshot>, htc_ingress::Error>
    {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.calibration_version())
    }

    /// Read the published monitor mode, without claiming firmware ACK.
    pub(crate) fn monitor_mode(
        &self,
    ) -> core::result::Result<Option<dp_lmac::MonitorMode>, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.monitor_mode())
    }

    /// Current exact published capture activation for netdev binding.
    pub(crate) fn capture_route(
        &self,
    ) -> core::result::Result<Option<transport::CaptureRoute>, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.capture_route())
    }

    /// Publication is not hardware readiness. Packet workers still need
    /// their actual initialized rings, cookie tables and buffer owners.
    pub(crate) fn lmac_published(&self) -> core::result::Result<bool, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.lmac_published())
    }

    /// Snapshot this member's acknowledged peer resource budget. The group
    /// owner installs storage only when every expected member has replied.
    pub(crate) fn peer_member(&self) -> core::result::Result<peer::Member, PrepareError> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        let ready = ingress
            .transport_mut()?
            .radio_ready()
            .ok_or(transport::Error::RadioNotReady)?;
        Ok(peer::Member::from_ready(&ready).map_err(transport::Error::Peer)?)
    }

    /// Allocate an incarnation under the initialized radio's VDEV limit.
    pub(crate) fn allocate_vdev(&self) -> core::result::Result<VifTarget, PrepareError> {
        self.shared.peers.with_peers(|peers| {
            peers
                .ok_or(transport::Error::PeerRegistryRequired)?
                .device_for_boot(self.shared.boot)
                .map_err(transport::Error::Peer)?;
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            Ok(ingress.transport_mut()?.allocate_vdev()?)
        })
    }

    pub(crate) fn allocate_monitor(&self) -> core::result::Result<VifTarget, PrepareError> {
        self.shared.peers.with_peers(|peers| {
            peers
                .ok_or(transport::Error::PeerRegistryRequired)?
                .device_for_boot(self.shared.boot)
                .map_err(transport::Error::Peer)?;
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            Ok(ingress.transport_mut()?.allocate_monitor()?)
        })
    }

    pub(crate) fn monitor_snapshot(
        &self,
        target: VifTarget,
    ) -> core::result::Result<wireless_ath12k::monitor_control::Snapshot, PrepareError> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.monitor_snapshot(target)?)
    }

    pub(crate) fn vdev_state(
        &self,
        target: VifTarget,
    ) -> core::result::Result<vdev::State, PrepareError> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.vdev_state(target)?)
    }

    pub(crate) fn vdev_snapshot(
        &self,
        target: VifTarget,
    ) -> core::result::Result<vdev::Snapshot, PrepareError> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.vdev_snapshot(target)?)
    }

    /// Bind the independently qualified queue profile to the original
    /// firmware transport before any peer creation.
    pub(crate) fn configure_sawf_dynamic(
        &self,
        profile: sawf::dynamic_owner::Profile,
    ) -> core::result::Result<(), PrepareError> {
        self.peers().with_peers(|peers| {
            let peers = peers.ok_or(transport::Error::PeerRegistryRequired)?;
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            Ok(ingress
                .transport_mut()?
                .configure_sawf_dynamic(peers, profile)?)
        })
    }

    /// Capture the exact peer and VDEV under the established group ->
    /// ingress lock order. DMA preparation runs outside these locks.
    pub(crate) fn tx_route(
        &self,
        target: VifTarget,
        link: peer::LinkId,
    ) -> Result<wireless_ath12k::tx_bank::Route> {
        self.peers().with_peers(|peers| {
            let peers = peers.ok_or(ENODEV)?;
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(|_| EBUSY)?;
            let config = ingress
                .transport_mut()
                .map_err(|_| EIO)?
                .tx_config(target)
                .map_err(|_| EBUSY)?;
            wireless_ath12k::tx_bank::Route::capture(peers, config, link).map_err(|_| EINVAL)
        })
    }

    /// Keep group peer and ingress ownership serialized through TCL
    /// publication. The caller also holds the original shared MAC/RF gate;
    /// the closure must not reenter either lock or take a process lock.
    pub(crate) fn with_tx_route<R>(
        &self,
        expected: wireless_ath12k::tx_bank::Route,
        publish: impl FnOnce(&peer::Registry<'_>) -> Result<R>,
    ) -> Result<R> {
        self.peers().with_peers(|peers| {
            let peers = peers.ok_or(ENODEV)?;
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(|_| EBUSY)?;
            let actual = ingress
                .transport_mut()
                .map_err(|_| EIO)?
                .tx_config(expected.config().target())
                .map_err(|_| EBUSY)?;
            expected.validate(peers, actual).map_err(|_| EINVAL)?;
            publish(peers)
        })
    }

    pub(crate) fn vdev_started(
        &self,
        target: VifTarget,
    ) -> core::result::Result<Option<wmi_vdev::StartProfile>, PrepareError> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.vdev_started(target)?)
    }

    /// Call only after dependent peers/packets, WMI events and deferred
    /// readers of this VIF have been drained by the owning platform.
    /// For an AP removal this includes its original firmware countdown
    /// producer; a host receive queue drain is not sufficient.
    pub(crate) fn release_vdev_drained(
        &self,
        target: VifTarget,
    ) -> core::result::Result<(), PrepareError> {
        self.shared.peers.with_peers(|peers| {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            if self.shared.management.lock().has_vif(target) {
                return Err(transport::Error::ManagementTx(mgmt_tx::Error::PendingVif).into());
            }
            Ok(ingress.transport_mut()?.release_vdev_drained(
                target,
                peers.ok_or(transport::Error::PeerRegistryRequired)?,
            )?)
        })
    }

    /// Immediately close admission for the previous host policy.
    pub(crate) fn revoke_regulatory(
        &self,
        country: Option<wmi_regulatory::Country>,
    ) -> core::result::Result<regulatory::HostRevision, PrepareError> {
        let revision = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            ingress.transport_mut()?.revoke_regulatory(country)?
        };
        self.kick_monitor();
        Ok(revision)
    }

    /// The callback must not allocate, sleep, or reenter the controller.
    /// The original firmware rules are borrowed under ingress serialization.
    pub(crate) fn regulatory_rules<R>(
        &self,
        project: impl FnOnce(Option<regulatory::Rules<'_>>) -> R,
    ) -> core::result::Result<R, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(project(ingress.transport_mut()?.regulatory_rules()))
    }

    pub(crate) fn programmed_rules<S, R>(
        &self,
        program: &regulatory::Program<S>,
        project: impl FnOnce(Option<regulatory::Rules<'_>>) -> R,
    ) -> core::result::Result<R, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(project(ingress.transport_mut()?.programmed_rules(program)))
    }

    /// Read the exact current programmed policy under the original ingress
    /// lock; a new rule event invalidates this before upper callbacks run.
    pub(crate) fn regulatory_current(&self, identity: regulatory::ProgramIdentity) -> bool {
        let mut ingress = self.shared.ingress.lock();
        self.admission().is_ok()
            && ingress
                .transport_mut()
                .is_ok_and(|transport| transport.regulatory_current(identity))
    }

    /// Query the exact programmed domain and ingress radar gate together.
    pub(crate) fn rf_current(&self, identity: regulatory::ProgramIdentity) -> bool {
        let mut ingress = self.shared.ingress.lock();
        self.admission().is_ok()
            && ingress.transport_mut().is_ok_and(|transport| {
                transport.regulatory_current(identity) && !transport.radar_pending()
            })
    }

    /// Acknowledge one original delivered radar event after the actual
    /// regulatory owner completed exclusion, producer stop and durability.
    pub(crate) fn complete_radar(
        &self,
        receipt: wireless_ath12k::wmi_dfs::Receipt,
    ) -> core::result::Result<(), htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        ingress
            .transport_mut()?
            .complete_radar(receipt)
            .map_err(htc_ingress::Error::Transport)
    }

    pub(crate) fn regulatory_programmed(&self) -> core::result::Result<bool, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.regulatory_programmed())
    }

    pub(crate) fn prepare_country(
        &self,
        host: regulatory::HostRevision,
    ) -> core::result::Result<Option<Pending>, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            let Some(frame) = transport.prepare_country(host)? else {
                return Ok(None);
            };
            (pipe, frame)
        };
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::Regulatory(ticket)),
            frame.into_reservation(),
            mapped,
        )
        .map(Some)
    }

    pub(crate) fn country_state(
        &self,
        ticket: ControlTicket,
    ) -> core::result::Result<regulatory::CountryState, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.country_state(ticket))
    }

    pub(crate) fn country_timeout(
        &self,
        ticket: ControlTicket,
    ) -> core::result::Result<bool, htc_ingress::Error> {
        {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            if ingress.transport_mut()?.country_state(ticket) != regulatory::CountryState::Awaiting
            {
                return Ok(false);
            }
            ingress.timeout(ticket)?;
        }
        self.report_fault(Fault::Timeout(ticket));
        Ok(true)
    }

    pub(crate) fn begin_scan_program<S: AsRef<[wmi_regulatory::ScanChannel]>>(
        &self,
        host: regulatory::HostRevision,
        revision: regulatory::Revision,
        policy: regulatory_policy::Policy,
        list: wmi_regulatory::ChannelList<S>,
    ) -> core::result::Result<regulatory::Program<S>, PrepareError> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress
            .transport_mut()?
            .begin_scan_program(host, revision, policy, list)?)
    }

    pub(crate) fn scan_progress<S>(
        &self,
        program: &regulatory::Program<S>,
    ) -> core::result::Result<regulatory::Progress, PrepareError> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.scan_progress(program)?)
    }

    /// The caller provides heap-backed encoding scratch; DMA mapping
    /// occurs after releasing the original ingress lock.
    pub(crate) fn prepare_scan_batch<S: AsRef<[wmi_regulatory::ScanChannel]>>(
        &self,
        program: &regulatory::Program<S>,
        scratch: &mut [u8],
    ) -> core::result::Result<Option<Pending>, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            let Some(frame) = transport.prepare_scan_batch(program, scratch)? else {
                return Ok(None);
            };
            (pipe, frame)
        };
        let ticket = frame.ticket();
        let bytes = frame.bytes();
        let reservation = frame.into_reservation();
        let mapped = self.map_parts(&reservation.header().to_wire(), &scratch[..bytes]);
        self.finish_mapping(pipe, Some(Ticket::Regulatory(ticket)), reservation, mapped)
            .map(Some)
    }

    /// Prepare a scan with caller-owned encoding scratch, then map outside
    /// the transport lock. The scan lane and credits commit with the CE doorbell.
    pub(crate) fn prepare_scan_start<S: AsRef<[wmi_regulatory::ScanChannel]>>(
        &self,
        target: VifTarget,
        program: &regulatory::Program<S>,
        request: scan::Request<'_>,
        scratch: &mut [u8],
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            (
                pipe,
                transport.prepare_scan_start(target, program, request, scratch)?,
            )
        };
        let identity = frame.ticket();
        let bytes = frame.bytes();
        let reservation = frame.into_reservation();
        let mapped = self.map_parts(&reservation.header().to_wire(), &scratch[..bytes]);
        self.finish_mapping(pipe, Some(Ticket::ScanStart(identity)), reservation, mapped)
    }

    /// Prepare an exact stop-one command without advancing the scan phase.
    pub(crate) fn prepare_scan_stop(
        &self,
        identity: scan::Identity,
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            (pipe, transport.prepare_scan_stop(identity)?)
        };
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::ScanStop(identity)),
            frame.into_reservation(),
            mapped,
        )
    }

    pub(crate) fn scan_state(
        &self,
    ) -> core::result::Result<Option<(scan::Identity, scan::State)>, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.scan_state())
    }

    /// Map one original AP power command. Its exact inactive VDEV and
    /// programmed country ticket are checked again at the CE doorbell.
    pub(crate) fn prepare_ap_power(
        &self,
        target: VifTarget,
        profile: wireless_ath12k::wmi_vdev::StartProfile,
        step: transport::ApPowerStep,
    ) -> core::result::Result<Pending, PrepareError> {
        self.prepare_ap_setup(|transport| transport.prepare_ap_power(target, profile, step))
    }

    /// Map the conditional signed-grant WMM command for this inactive AP.
    pub(crate) fn prepare_ap_wmm(
        &self,
        target: VifTarget,
        edca: wireless_ath12k::wmi_vdev::ApEdca,
    ) -> core::result::Result<Pending, PrepareError> {
        self.prepare_ap_setup(|transport| transport.prepare_ap_wmm(target, edca))
    }

    fn prepare_ap_setup<const N: usize, T: Copy>(
        &self,
        prepare: impl FnOnce(
            &mut transport::Transport,
        )
            -> core::result::Result<transport::CommandFrame<N, T>, transport::Error>,
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            (pipe, prepare(transport)?)
        };
        let mapped = self.map(frame.bytes());
        self.finish_mapping(pipe, None, frame.into_reservation(), mapped)
    }

    /// Map the typed VDEV frame outside the transport lock. Its lifecycle
    /// ticket and HTC credits retire in the same CE doorbell transaction.
    pub(crate) fn prepare_vdev(
        &self,
        command: vdev::Command<'_>,
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = self.shared.peers.with_peers(|peers| {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            if matches!(
                command,
                vdev::Command::Start(_)
                    | vdev::Command::Down(_)
                    | vdev::Command::Stop(_)
                    | vdev::Command::Delete(_)
            ) && self.shared.management.lock().has_vif(command.target())
            {
                return Err(transport::Error::ManagementTx(mgmt_tx::Error::PendingVif).into());
            }
            Ok::<_, PrepareError>((pipe, transport.prepare_vdev(command, peers.as_deref())?))
        })?;
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        let result = self.finish_mapping(
            pipe,
            Some(Ticket::Vdev(ticket)),
            frame.into_reservation(),
            mapped,
        );
        if matches!(
            result,
            Ok(_)
                | Err(PrepareError::Mapping {
                    retirement: Some(_),
                    ..
                })
        ) {
            self.kick_monitor();
        }
        result
    }

    /// Map the diagnostic snapshot request through the original WMI owner.
    /// The reservation revalidates the live VDEV and advertised service at
    /// CE publication. There is deliberately no response ticket or timeout:
    /// the firmware event is an independent observation, not an ACK.
    pub(crate) fn prepare_clock_snapshot(
        &self,
        target: VifTarget,
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            (pipe, transport.prepare_clock_snapshot(target)?)
        };
        let mapped = self.map(frame.bytes());
        self.finish_mapping(pipe, None, frame.into_reservation(), mapped)
    }

    /// Map a variable-length firmware beacon template outside ingress locking.
    /// The normal VDEV lane prevents AP UP or replacement from overtaking it.
    pub(crate) fn prepare_beacon(
        &self,
        template: wireless_ath12k::wmi_beacon::Template<'_>,
        scratch: &mut [u8],
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = self.shared.peers.with_peers(|_| {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            Ok::<_, PrepareError>((pipe, transport.prepare_beacon(template, scratch)?))
        })?;
        let ticket = frame.ticket();
        let bytes = frame.bytes();
        let reservation = frame.into_reservation();
        let mapped = self.map_parts(&reservation.header().to_wire(), &scratch[..bytes]);
        self.finish_mapping(pipe, Some(Ticket::Vdev(ticket)), reservation, mapped)
    }

    /// Reserve the exact claimed MAC key operation under the group and
    /// transport locks. Map outside them; erase every sensitive DMA copy
    /// and temporary encoding on rollback or terminal retirement.
    pub(crate) fn prepare_key<K: AsRef<[u8]>>(
        &self,
        transaction: &mut key_program::Transaction<
            impl key_program::Storage<Option<key_program::LinkStep>>,
            impl key_program::Storage<key_program::QueueStep>,
        >,
        keys: &wireless_mac80211::rx_security::Keys<K>,
        link: peer::LinkId,
    ) -> core::result::Result<Pending, PrepareError> {
        let mut scratch = [0; wmi_key::MAX_COMMAND_BYTES];
        let prepared = self.shared.peers.with_peers(|peers| {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            let peers = peers.ok_or(transport::Error::PeerRegistryRequired)?;
            Ok::<_, PrepareError>((
                pipe,
                transport.prepare_key(peers, transaction, keys, link, &mut scratch)?,
            ))
        });
        let result = prepared.and_then(|(pipe, frame)| {
            let ticket = frame.ticket();
            let bytes = frame.bytes();
            let reservation = frame.into_reservation();
            let header = reservation.header().to_wire();
            let mapped = self.map_parts_kind(&header, &scratch[..bytes], true);
            self.finish_mapping(pipe, Some(Ticket::Key(ticket)), reservation, mapped)
        });
        streaming::erase(&mut scratch);
        result
    }

    /// Join the original peer's TWT route before its upper owner closes
    /// physical queues. Upper admission remains closed through deletion.
    pub(crate) fn check_peer_twt_drained(&self, link: peer::LinkId, expected: VifTarget) -> Result {
        self.peer_twt_transition(link, expected, false)
    }

    /// Close the physical peer with the same peer/ingress lock order as
    /// TWT publication. A successful call cannot race another dialog.
    pub(crate) fn begin_peer_delete(&self, link: peer::LinkId, expected: VifTarget) -> Result {
        self.peer_twt_transition(link, expected, true)
    }

    fn peer_twt_transition(&self, link: peer::LinkId, expected: VifTarget, delete: bool) -> Result {
        self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(ENODEV)?;
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(|_| ENODEV)?;
            let transport = ingress.transport_mut().map_err(|_| ENODEV)?;
            let result = if delete {
                transport.begin_peer_delete(peers, link, expected)
            } else {
                transport.check_peer_twt_drained(peers, link, expected)
            };
            result.map_err(|error| match error {
                transport::Error::Twt(wireless_ath12k::twt_dialog::Error::Busy)
                | transport::Error::Peer(peer::Error::Busy | peer::Error::WrongPhase)
                | transport::Error::Vdev(vdev::Error::WrongPhase) => EBUSY,
                _ => EIO,
            })
        })
    }

    /// Reserve the exact group link transition and HTC credits, then map
    /// outside both group and device ingress locks.
    pub(crate) fn prepare_peer(
        &self,
        command: peer::Command<'_>,
        scratch: &mut [u8],
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = self.shared.peers.with_peers(|peers| {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            let peers = peers.ok_or(transport::Error::PeerRegistryRequired)?;
            Ok::<_, PrepareError>((pipe, transport.prepare_peer(peers, command, scratch)?))
        })?;
        let ticket = frame.ticket();
        let bytes = frame.bytes();
        let reservation = frame.into_reservation();
        let mapped = self.map_parts(&reservation.header().to_wire(), &scratch[..bytes]);
        self.finish_mapping(pipe, Some(Ticket::Peer(ticket)), reservation, mapped)
    }

    /// Prepare one absolute topology snapshot on its acknowledged radio.
    /// The caller serializes the original group topology owner.
    pub(crate) fn prepare_wsi_load(
        &self,
        owner: &mut wsi_load::Owner,
    ) -> core::result::Result<Option<Pending>, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            let Some(frame) = transport.prepare_wsi_load(owner)? else {
                return Ok(None);
            };
            (pipe, frame)
        };
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping_with(
            pipe,
            Some(Ticket::WsiLoad(ticket)),
            frame.into_reservation(),
            mapped,
            |reservation| {
                self.cancel_wsi_load_unmapped(owner, reservation)
                    .map(|()| None)
            },
        )
        .map(Some)
    }

    /// Publish under the original group owner's exclusive authority.
    /// Descriptor failure leaves the mapped packet and ticket available.
    pub(crate) fn publish_wsi_load(
        &self,
        hif: &Hif<Self>,
        pending: &mut Pending,
        owner: &mut wsi_load::Owner,
        topology: &[wsi_load::Peer],
    ) -> core::result::Result<bool, PublishError> {
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        if pending.send.is_none() {
            return Err(PublishError::AlreadyPublished);
        }
        let Some(Ticket::WsiLoad(ticket)) = pending.ticket() else {
            return Err(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::InvalidReservation,
            )));
        };
        self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::PeerRegistryRequired,
            )))?;
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(PublishError::Ingress)?;
            let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
            transport
                .publish_wsi_load(owner, peers, topology, ticket, |transport, peers| {
                    hif.submit(
                        pending.identity,
                        transport,
                        core::slice::from_mut(&mut pending.send),
                        Some(peers),
                    )
                    .map(|count| count != 0)
                    .map_err(PublishError::Ring)
                })
                .map_err(|error| PublishError::Ingress(htc_ingress::Error::Transport(error)))?
        })
    }

    /// Cancel an unpublished snapshot even after its revision is replaced.
    pub(crate) fn cancel_wsi_load(
        &self,
        pending: &mut Pending,
        owner: &mut wsi_load::Owner,
    ) -> core::result::Result<(), PublishError> {
        self.cancel_with(pending, |reservation| {
            self.cancel_wsi_load_unmapped(owner, reservation)
                .map(|()| None)
        })
        .map(|_| ())
    }

    /// Retire both original reservations after a mapping failure or after
    /// the device stopped accepting new commands.
    pub(crate) fn cancel_wsi_load_unmapped(
        &self,
        owner: &mut wsi_load::Owner,
        reservation: Reservation,
    ) -> core::result::Result<(), RetirementError> {
        self.shared
            .ingress
            .lock()
            .cancel_wsi_load(owner, reservation)
    }

    /// Map the original typed PPE route command under group/transport
    /// ownership. The original upper route exclusion remains held by
    /// the caller; mapping alone neither enables nor fences the route.
    #[inline(never)]
    pub(crate) fn prepare_ppe_route(
        &self,
        port: wireless_ath12k::ppe_direct_switch::peer_route::RoutePort<'_>,
        link: peer::LinkId,
        parameters: wireless_ath12k::ppe_direct_switch::peer_route::RouteParameters,
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(transport::Error::PeerRegistryRequired)?;
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            Ok::<_, PrepareError>((
                pipe,
                transport.prepare_ppe_route(port, peers, link, parameters)?,
            ))
        })?;
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::PpeRoute(ticket)),
            frame.into_reservation(),
            mapped,
        )
    }

    /// Keep the original route permit and upper exclusion through the
    /// exact CE commit. Successful publication is only firmware enqueue.
    #[inline(never)]
    pub(crate) fn publish_ppe_route(
        &self,
        hif: &Hif<Self>,
        pending: &mut Pending,
        port: wireless_ath12k::ppe_direct_switch::peer_route::RoutePort<'_>,
    ) -> core::result::Result<bool, PublishError> {
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        if pending.send.is_none() {
            return Err(PublishError::AlreadyPublished);
        }
        let Some(Ticket::PpeRoute(ticket)) = pending.ticket else {
            return Err(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::InvalidReservation,
            )));
        };
        self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::PeerRegistryRequired,
            )))?;
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(PublishError::Ingress)?;
            let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
            transport
                .publish_ppe_route(port, peers, ticket, |transport, peers| {
                    hif.submit(
                        pending.identity,
                        transport,
                        core::slice::from_mut(&mut pending.send),
                        Some(peers),
                    )
                    .map(|count| count != 0)
                    .map_err(PublishError::Ring)
                })
                .map_err(|error| PublishError::Ingress(htc_ingress::Error::Transport(error)))?
        })
    }

    /// Map the original experimental manual trigger outside the peer and
    /// ingress locks. Only the dedicated publish method may consume it.
    #[inline(never)]
    pub(crate) fn prepare_ul_ofdma(
        &self,
        request: ul_ofdma::Request<'_>,
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = self.shared.peers.with_peers(|peers| {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            let peers = peers.ok_or(transport::Error::PeerRegistryRequired)?;
            Ok::<_, PrepareError>((pipe, transport.prepare_ul_ofdma(request, peers)?))
        })?;
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping(
            pipe,
            Some(Ticket::UlOfdma(ticket)),
            frame.into_reservation(),
            mapped,
        )
    }

    // The host monotonic clock is used for both CE publication and original
    // receive observation. It is not a hardware PPDU or firmware clock.
    fn ul_stamp() -> wireless_mac80211::telemetry::Stamp {
        use kernel::time::{ClockSource, Monotonic};
        use wireless_mac80211::telemetry::{Clock, Stamp};
        Stamp {
            clock: Clock {
                domain: NonZeroU64::MIN,
                hz: NonZeroU64::MIN.saturating_add(999_999_999),
            },
            ticks: u64::try_from(Monotonic::ktime_get()).unwrap_or_default(),
        }
    }

    /// The original experimental scheduler must retain its live RF/queue
    /// owner across this call. Recheck all current admission at the actual
    /// CE doorbell; a full ring or write failure retains the mapped command.
    #[inline(never)]
    pub(crate) fn publish_ul_ofdma(
        &self,
        hif: &Hif<Self>,
        pending: &mut Pending,
        request: ul_ofdma::Request<'_>,
    ) -> core::result::Result<bool, PublishError> {
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        if pending.send.is_none() {
            return Err(PublishError::AlreadyPublished);
        }
        if !matches!(pending.ticket, Some(Ticket::UlOfdma(_))) {
            return Err(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::InvalidReservation,
            )));
        }
        self.shared.peers.with_peers(|peers| {
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(PublishError::Ingress)?;
            let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
            let peers = peers.ok_or(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::PeerRegistryRequired,
            )))?;
            hif.submit_ul_ofdma(
                pending.identity,
                transport,
                &mut pending.send,
                peers,
                request,
                &mut Self::ul_stamp,
            )
            .map(|count| count != 0)
            .map_err(PublishError::Ring)
        })
    }

    /// Expire or drain the retained original command. These are not physical
    /// producer fences and do not release its transaction slot.
    pub(crate) fn expire_ul_ofdma(
        &self,
        ticket: ul_ofdma::Ticket,
    ) -> core::result::Result<bool, htc_ingress::Error> {
        self.shared
            .ingress
            .lock()
            .transport_mut()?
            .expire_ul_ofdma(ticket, Self::ul_stamp())
            .map_err(htc_ingress::Error::Transport)
    }

    pub(crate) fn drain_ul_ofdma(
        &self,
        ticket: ul_ofdma::Ticket,
    ) -> core::result::Result<(), htc_ingress::Error> {
        self.shared
            .ingress
            .lock()
            .transport_mut()?
            .drain_ul_ofdma(ticket)
            .map_err(htc_ingress::Error::Transport)
    }

    /// Only call after the original physical producer and ordered ingress
    /// have actually fenced. No firmware ACK or CE completion substitutes.
    pub(crate) fn retire_ul_ofdma_fenced(
        &self,
        ticket: ul_ofdma::Ticket,
    ) -> core::result::Result<(), htc_ingress::Error> {
        self.shared
            .ingress
            .lock()
            .transport_mut()?
            .retire_ul_ofdma_fenced(ticket)
            .map_err(htc_ingress::Error::Transport)
    }

    /// Map an original SoC-wide class command after jointly reserving its
    /// class ticket and transport credits. The table remains serialized by
    /// the upper owner, outside the IRQ locks.
    pub(crate) fn prepare_sawf_class<S, C>(
        &self,
        owner: &mut sawf_class::Table<S, C>,
        class: sawf::ClassId,
    ) -> core::result::Result<Option<Pending>, PrepareError>
    where
        S: DerefMut<Target = [sawf_class::ClassSlot]>,
        C: DerefMut<Target = [sawf_class::ConsumerSlot]>,
    {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            let Some(frame) = transport.prepare_sawf_class(owner, class)? else {
                return Ok(None);
            };
            (pipe, frame)
        };
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping_with(
            pipe,
            Some(Ticket::SawfClass(ticket)),
            frame.into_reservation(),
            mapped,
            |reservation| {
                self.cancel_sawf_class_unmapped(owner, reservation)
                    .map(|()| None)
            },
        )
        .map(Some)
    }

    /// Keep the exact class table exclusively borrowed through CE commit.
    /// Generic publication cannot consume this packet.
    pub(crate) fn publish_sawf_class<S, C>(
        &self,
        hif: &Hif<Self>,
        pending: &mut Pending,
        owner: &mut sawf_class::Table<S, C>,
    ) -> core::result::Result<bool, PublishError>
    where
        S: DerefMut<Target = [sawf_class::ClassSlot]>,
        C: DerefMut<Target = [sawf_class::ConsumerSlot]>,
    {
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        if pending.send.is_none() {
            return Err(PublishError::AlreadyPublished);
        }
        let Some(Ticket::SawfClass(ticket)) = pending.ticket else {
            return Err(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::InvalidReservation,
            )));
        };
        let mut ingress = self.shared.ingress.lock();
        self.admission().map_err(PublishError::Ingress)?;
        let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
        transport
            .publish_sawf_class(owner, ticket, |transport| {
                hif.submit(
                    pending.identity,
                    transport,
                    core::slice::from_mut(&mut pending.send),
                    None,
                )
                .map(|count| count != 0)
                .map_err(PublishError::Ring)
            })
            .map_err(|error| PublishError::Ingress(htc_ingress::Error::Transport(error)))?
    }

    /// Cancel an unpublished mapped command with its original class table.
    pub(crate) fn cancel_sawf_class<S, C>(
        &self,
        pending: &mut Pending,
        owner: &mut sawf_class::Table<S, C>,
    ) -> core::result::Result<(), PublishError>
    where
        S: DerefMut<Target = [sawf_class::ClassSlot]>,
        C: DerefMut<Target = [sawf_class::ConsumerSlot]>,
    {
        self.cancel_with(pending, |reservation| {
            self.cancel_sawf_class_unmapped(owner, reservation)
                .map(|()| None)
        })
        .map(|_| ())
    }

    /// Retire the original class and transport reservation after mapping
    /// failure or after new command admission closed.
    pub(crate) fn cancel_sawf_class_unmapped<S, C>(
        &self,
        owner: &mut sawf_class::Table<S, C>,
        reservation: Reservation,
    ) -> core::result::Result<(), RetirementError>
    where
        S: DerefMut<Target = [sawf_class::ClassSlot]>,
        C: DerefMut<Target = [sawf_class::ConsumerSlot]>,
    {
        self.shared
            .ingress
            .lock()
            .cancel_sawf_class(owner, reservation)
    }

    /// Map a relative latency command from its exact shared attempt and
    /// retain the original registry dependency across DMA mapping.
    pub(crate) fn prepare_sawf_latency<S, A>(
        &self,
        owner: &mut sawf_peer::Table<S>,
        authority: &ServiceAuthority<A>,
        binding: sawf::Binding,
        operation: ServiceOperation,
    ) -> core::result::Result<Pending, PrepareError>
    where
        S: DerefMut<Target = [sawf_peer::LatencySlot]>,
        A: DerefMut<Target = [ServiceSlot]>,
    {
        let (pipe, frame) = self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(transport::Error::PeerRegistryRequired)?;
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            Ok::<_, PrepareError>((
                pipe,
                transport.prepare_sawf_latency(owner, authority, peers, binding, operation)?,
            ))
        })?;
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping_with(
            pipe,
            Some(Ticket::SawfLatency(ticket)),
            frame.into_reservation(),
            mapped,
            |reservation| {
                self.cancel_sawf_latency_unmapped(owner, reservation)
                    .map(|()| None)
            },
        )
    }

    /// Keep the exact relative contribution, shared policy attempt, peer
    /// registry and transport mutually serialized through real CE commit.
    pub(crate) fn publish_sawf_latency<S, A>(
        &self,
        hif: &Hif<Self>,
        pending: &mut Pending,
        owner: &mut sawf_peer::Table<S>,
        authority: &ServiceAuthority<A>,
    ) -> core::result::Result<bool, PublishError>
    where
        S: DerefMut<Target = [sawf_peer::LatencySlot]>,
        A: DerefMut<Target = [ServiceSlot]>,
    {
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        if pending.send.is_none() {
            return Err(PublishError::AlreadyPublished);
        }
        let Some(Ticket::SawfLatency(ticket)) = pending.ticket else {
            return Err(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::InvalidReservation,
            )));
        };
        self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::PeerRegistryRequired,
            )))?;
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(PublishError::Ingress)?;
            let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
            transport
                .publish_sawf_latency(owner, authority, peers, ticket, |transport, peers| {
                    hif.submit(
                        pending.identity,
                        transport,
                        core::slice::from_mut(&mut pending.send),
                        Some(peers),
                    )
                    .map(|count| count != 0)
                    .map_err(PublishError::Ring)
                })
                .map_err(|error| PublishError::Ingress(htc_ingress::Error::Transport(error)))?
        })
    }

    /// Cancel an unpublished mapped relative command without subtracting
    /// any previously established contribution.
    pub(crate) fn cancel_sawf_latency<S>(
        &self,
        pending: &mut Pending,
        owner: &mut sawf_peer::Table<S>,
    ) -> core::result::Result<(), PublishError>
    where
        S: DerefMut<Target = [sawf_peer::LatencySlot]>,
    {
        self.cancel_with(pending, |reservation| {
            self.cancel_sawf_latency_unmapped(owner, reservation)
                .map(|()| None)
        })
        .map(|_| ())
    }

    /// Retire the exact original registry, latency and credit reservations,
    /// including after transport admission closes.
    pub(crate) fn cancel_sawf_latency_unmapped<S>(
        &self,
        owner: &mut sawf_peer::Table<S>,
        reservation: Reservation,
    ) -> core::result::Result<(), RetirementError>
    where
        S: DerefMut<Target = [sawf_peer::LatencySlot]>,
    {
        self.shared.peers.with_peers(|peers| {
            let Some(peers) = peers else {
                return Err(RetirementError {
                    reason: transport::Error::PeerRegistryRequired,
                    reservation,
                });
            };
            self.shared
                .ingress
                .lock()
                .cancel_sawf_latency(owner, reservation, peers)
        })
    }

    /// Map an original peer-wide queue command or report request on the
    /// acknowledged HTT endpoint. The original owner retains the mapping
    /// dependency even on an allocation failure.
    pub(crate) fn prepare_sawf_queue<S, A>(
        &self,
        owner: &mut sawf_queue::Table<S>,
        authority: &ServiceAuthority<A>,
        binding: sawf::Binding,
    ) -> core::result::Result<Pending, PrepareError>
    where
        S: DerefMut<Target = [sawf_queue::PeerSlot]>,
        A: DerefMut<Target = [ServiceSlot]>,
    {
        let (pipe, frame) = self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(transport::Error::PeerRegistryRequired)?;
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let endpoint = transport
                .service_endpoint(Service::HTT)
                .ok_or(transport::Error::MissingService)?;
            let pipe = transport
                .binding(endpoint)
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            Ok::<_, PrepareError>((
                pipe,
                transport.prepare_sawf_queue(owner, authority, peers, binding)?,
            ))
        })?;
        let ticket = frame.ticket();
        let mapped = self.map(frame.bytes());
        self.finish_mapping_with(
            pipe,
            Some(Ticket::SawfQueue(ticket)),
            frame.into_reservation(),
            mapped,
            |reservation| {
                self.cancel_sawf_queue_unmapped(owner, reservation)
                    .map(|()| None)
            },
        )
    }

    /// Retain the original peer and shared attempt through the actual CE
    /// commit, including the receive-order boundary of a report request.
    pub(crate) fn publish_sawf_queue<S, A>(
        &self,
        hif: &Hif<Self>,
        pending: &mut Pending,
        owner: &mut sawf_queue::Table<S>,
        authority: &ServiceAuthority<A>,
    ) -> core::result::Result<bool, PublishError>
    where
        S: DerefMut<Target = [sawf_queue::PeerSlot]>,
        A: DerefMut<Target = [ServiceSlot]>,
    {
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        if pending.send.is_none() {
            return Err(PublishError::AlreadyPublished);
        }
        let Some(Ticket::SawfQueue(ticket)) = pending.ticket else {
            return Err(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::InvalidReservation,
            )));
        };
        self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::PeerRegistryRequired,
            )))?;
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(PublishError::Ingress)?;
            let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
            transport
                .publish_sawf_queue(owner, authority, peers, ticket, |transport, peers| {
                    hif.submit(
                        pending.identity,
                        transport,
                        core::slice::from_mut(&mut pending.send),
                        Some(peers),
                    )
                    .map(|count| count != 0)
                    .map_err(PublishError::Ring)
                })
                .map_err(|error| PublishError::Ingress(htc_ingress::Error::Transport(error)))?
        })
    }

    pub(crate) fn cancel_sawf_queue<S>(
        &self,
        pending: &mut Pending,
        owner: &mut sawf_queue::Table<S>,
    ) -> core::result::Result<(), PublishError>
    where
        S: DerefMut<Target = [sawf_queue::PeerSlot]>,
    {
        self.cancel_with(pending, |reservation| {
            self.cancel_sawf_queue_unmapped(owner, reservation)
                .map(|()| None)
        })
        .map(|_| ())
    }

    pub(crate) fn cancel_sawf_queue_unmapped<S>(
        &self,
        owner: &mut sawf_queue::Table<S>,
        reservation: Reservation,
    ) -> core::result::Result<(), RetirementError>
    where
        S: DerefMut<Target = [sawf_queue::PeerSlot]>,
    {
        self.shared
            .ingress
            .lock()
            .cancel_sawf_queue(owner, reservation)
    }

    /// Reserve service credits and map the full encoded HTC frame outside
    /// the transport lock. The pipe comes from the negotiated binding.
    pub(crate) fn prepare_service(
        &self,
        endpoint: Endpoint,
        payload: &[u8],
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, reservation) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            if transport.radio_ready().is_none() {
                return Err(transport::Error::RadioNotReady.into());
            }
            if transport.htt_version().is_none() {
                return Err(transport::Error::HttNotReady.into());
            }
            if !transport.lmac_published() {
                return Err(transport::Error::LmacNotReady.into());
            }
            let binding = transport
                .binding(endpoint)
                .ok_or(transport::Error::UnboundEndpoint)?;
            (binding.tx_pipe, transport.prepare(endpoint, payload)?)
        };
        let header = reservation.header().to_wire();
        let mapped = self.map_parts(&header, payload);
        self.finish_mapping(pipe, None, reservation, mapped)
    }

    fn map(&self, bytes: &[u8]) -> Result<ce_owner::Buffer<streaming::Tx>> {
        self.map_parts(bytes, &[])
    }

    fn map_parts(&self, first: &[u8], second: &[u8]) -> Result<ce_owner::Buffer<streaming::Tx>> {
        self.map_parts_kind(first, second, false)
    }

    fn map_parts_kind(
        &self,
        first: &[u8],
        second: &[u8],
        sensitive: bool,
    ) -> Result<ce_owner::Buffer<streaming::Tx>> {
        let extent = first.len().checked_add(second.len()).ok_or(EINVAL)?;
        let bytes = NonZeroU16::new(u16::try_from(extent).map_err(|_| EINVAL)?).ok_or(EINVAL)?;
        let encode = |target: &mut [u8]| {
            let (prefix, tail) = target.split_at_mut_checked(first.len()).ok_or(EINVAL)?;
            prefix.copy_from_slice(first);
            if tail.len() != second.len() {
                return Err(EINVAL);
            }
            tail.copy_from_slice(second);
            Ok(())
        };
        if sensitive {
            streaming::Tx::prepare_ce_sensitive(self.shared.device.clone(), bytes, encode)
        } else {
            streaming::Tx::prepare(self.shared.device.clone(), bytes, encode)
        }
    }

    fn finish_mapping(
        &self,
        pipe: u8,
        ticket: Option<Ticket>,
        reservation: Reservation,
        mapped: Result<ce_owner::Buffer<streaming::Tx>>,
    ) -> core::result::Result<Pending, PrepareError> {
        self.finish_mapping_with(pipe, ticket, reservation, mapped, |reservation| {
            self.shared
                .peers
                .with_peers(|peers| self.shared.ingress.lock().cancel(reservation, peers))
        })
    }

    fn finish_mapping_with(
        &self,
        pipe: u8,
        ticket: Option<Ticket>,
        reservation: Reservation,
        mapped: Result<ce_owner::Buffer<streaming::Tx>>,
        cancel: impl FnOnce(
            Reservation,
        ) -> core::result::Result<Option<wmi_key::Receipt>, RetirementError>,
    ) -> core::result::Result<Pending, PrepareError> {
        match mapped {
            Ok(buffer) => Ok(Pending {
                identity: Identity {
                    boot: self.shared.boot,
                    pipe,
                },
                send: Some(HtcSend {
                    buffer,
                    reservation,
                }),
                ticket,
            }),
            Err(reason) => {
                let (retirement, cancelled_key) = match cancel(reservation) {
                    Ok(receipt) => (None, receipt),
                    Err(retained) => (Some(retained), None),
                };
                Err(PrepareError::Mapping {
                    reason,
                    retirement,
                    cancelled_key,
                })
            }
        }
    }

    /// Publish at most one mapped packet. Ring-full and descriptor failures
    /// preserve the complete input, not just its reservation. The actual
    /// HIF doorbell consumes transport ownership before notifying the caller.
    pub(crate) fn publish(
        &self,
        hif: &Hif<Self>,
        pending: &mut Pending,
    ) -> core::result::Result<bool, PublishError> {
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        if pending.send.is_none() {
            return Err(PublishError::AlreadyPublished);
        }
        let result = self.shared.peers.with_peers(|peers| {
            let mut ingress = self.shared.ingress.lock();
            match pending.ticket {
                Some(Ticket::Terminal(_, _)) => self.suspend_admission(),
                _ => self.admission(),
            }
            .map_err(PublishError::Ingress)?;
            let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
            if pending
                .send
                .as_ref()
                .and_then(|send| send.reservation.management_drain_target())
                .is_some_and(|target| self.shared.management.lock().has_vif(target))
            {
                return Err(PublishError::Ingress(htc_ingress::Error::Transport(
                    transport::Error::ManagementTx(mgmt_tx::Error::PendingVif),
                )));
            }
            hif.submit(
                pending.identity,
                transport,
                core::slice::from_mut(&mut pending.send),
                peers,
            )
            .map(|count| count != 0)
            .map_err(PublishError::Ring)
        });
        if matches!(result, Ok(true)) {
            self.kick_recovery();
        }
        if matches!(
            pending.ticket,
            Some(Ticket::Vdev(_) | Ticket::Monitor(_) | Ticket::Regulatory(_))
        ) && matches!(result, Ok(true))
        {
            self.kick_monitor();
        }
        result
    }

    /// Cancel only an unpublished packet, including after closure. Drop
    /// its DMA mapping outside the transport lock. A rejected cancellation
    /// restores the whole pending packet so the caller may retire it later.
    pub(crate) fn cancel(
        &self,
        pending: &mut Pending,
    ) -> core::result::Result<Option<wmi_key::Receipt>, PublishError> {
        self.cancel_with(pending, |reservation| {
            self.shared
                .peers
                .with_peers(|peers| self.shared.ingress.lock().cancel(reservation, peers))
        })
    }

    fn cancel_with(
        &self,
        pending: &mut Pending,
        cancel: impl FnOnce(
            Reservation,
        ) -> core::result::Result<Option<wmi_key::Receipt>, RetirementError>,
    ) -> core::result::Result<Option<wmi_key::Receipt>, PublishError> {
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        let HtcSend {
            buffer,
            reservation,
        } = pending.send.take().ok_or(PublishError::AlreadyPublished)?;
        let cancelled = cancel(reservation);
        match cancelled {
            Ok(receipt) => {
                drop(buffer);
                self.kick_recovery();
                if matches!(
                    pending.ticket,
                    Some(Ticket::Vdev(_) | Ticket::Monitor(_) | Ticket::Regulatory(_))
                ) {
                    self.kick_monitor();
                }
                Ok(receipt)
            }
            Err(error) => {
                pending.send = Some(HtcSend {
                    buffer,
                    reservation: error.reservation,
                });
                Err(PublishError::Ingress(htc_ingress::Error::Transport(
                    error.reason,
                )))
            }
        }
    }

    /// Retry retirement of an unmapped reservation returned by a failed
    /// preparation. This remains available after admission closes.
    pub(crate) fn cancel_unmapped(
        &self,
        reservation: Reservation,
    ) -> core::result::Result<Option<wmi_key::Receipt>, RetirementError> {
        let result = self
            .shared
            .peers
            .with_peers(|peers| self.shared.ingress.lock().cancel(reservation, peers));
        if result.is_ok() {
            self.kick_monitor();
            self.kick_recovery();
        }
        result
    }

    /// Check the published response identity and expire it under the same
    /// ingress lock. A completion winning the timeout race is not a fault.
    pub(crate) fn vdev_timeout_if_pending(
        &self,
        ticket: vdev::Ticket,
    ) -> core::result::Result<bool, htc_ingress::Error> {
        let expired = self.shared.peers.with_peers(|_| {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            if ingress
                .transport_mut()?
                .vdev_awaiting(ticket.target())
                .map_err(htc_ingress::Error::Transport)?
                != Some(ticket)
            {
                return Ok(false);
            }
            ingress.vdev_timeout(ticket)?;
            Ok::<_, htc_ingress::Error>(true)
        })?;
        if expired {
            self.report_fault(Fault::VdevTimeout(ticket));
        }
        Ok(expired)
    }

    /// Fault only the exact published control operation that timed out.
    pub(crate) fn timeout(
        &self,
        ticket: ControlTicket,
    ) -> core::result::Result<(), htc_ingress::Error> {
        {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            ingress.timeout(ticket)?;
        }
        self.report_fault(Fault::Timeout(ticket));
        Ok(())
    }

    pub(crate) fn vdev_timeout(
        &self,
        ticket: vdev::Ticket,
    ) -> core::result::Result<(), htc_ingress::Error> {
        self.shared.peers.with_peers(|_| {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            ingress.vdev_timeout(ticket)
        })?;
        self.report_fault(Fault::VdevTimeout(ticket));
        Ok(())
    }

    pub(crate) fn reo_timeout(&self, ticket: wireless_ath12k::reo::Ticket) {
        if ticket.allocation().boot == self.shared.boot {
            self.report_fault(Fault::ReoTimeout(ticket));
        }
    }

    pub(crate) fn key_programming_fault(
        &self,
        operation: wireless_mac80211::rx_security::Operation,
    ) {
        self.report_fault(Fault::KeyProgramming(operation));
    }

    /// An actual key completion may already be queued for the process
    /// owner. Check the original ticket under ingress before expiring it.
    pub(crate) fn key_timeout_if_pending(
        &self,
        ticket: wmi_key::Ticket,
    ) -> core::result::Result<Option<wmi_key::Receipt>, htc_ingress::Error> {
        let receipt = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            if !ingress.transport_mut()?.key_published(ticket) {
                return Ok(None);
            }
            ingress.key_timeout(ticket)?
        };
        self.report_fault(Fault::KeyFailed(receipt.ticket()));
        Ok(Some(receipt))
    }

    /// Fence only the original published key operation on timeout.
    pub(crate) fn key_timeout(
        &self,
        ticket: wmi_key::Ticket,
    ) -> core::result::Result<wmi_key::Receipt, htc_ingress::Error> {
        let receipt = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            ingress.key_timeout(ticket)?
        };
        self.report_fault(Fault::KeyFailed(receipt.ticket()));
        Ok(receipt)
    }

    /// Fence this boot only for the exact unresolved published scan.
    pub(crate) fn scan_timeout(
        &self,
        identity: scan::Identity,
    ) -> core::result::Result<(), htc_ingress::Error> {
        {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            ingress.scan_timeout(identity)?;
        }
        self.report_fault(Fault::ScanTimeout(identity));
        Ok(())
    }

    /// An exact peer acknowledgement racing the timer is not a timeout.
    /// Preserve group -> ingress lock order through the fault transition.
    pub(crate) fn peer_timeout_if_pending(
        &self,
        ticket: peer::Ticket,
    ) -> core::result::Result<bool, htc_ingress::Error> {
        let expired = self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(htc_ingress::Error::Transport(
                transport::Error::PeerRegistryRequired,
            ))?;
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            if peers
                .snapshot(ticket.link())
                .map_err(transport::Error::Peer)
                .map_err(htc_ingress::Error::Transport)?
                .awaiting
                != Some(ticket)
            {
                return Ok(false);
            }
            ingress.peer_timeout(peers, ticket)?;
            Ok::<_, htc_ingress::Error>(true)
        })?;
        if expired {
            self.report_fault(Fault::PeerTimeout(ticket));
        }
        Ok(expired)
    }

    /// Fence this boot for an exact unresolved published peer operation.
    pub(crate) fn peer_timeout(
        &self,
        ticket: peer::Ticket,
    ) -> core::result::Result<(), htc_ingress::Error> {
        self.shared.peers.with_peers(|peers| {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            ingress.peer_timeout(
                peers.ok_or(htc_ingress::Error::Transport(
                    transport::Error::PeerRegistryRequired,
                ))?,
                ticket,
            )
        })?;
        self.report_fault(Fault::PeerTimeout(ticket));
        Ok(())
    }

    pub(crate) fn boot(&self) -> BootIdentity {
        self.shared.boot
    }

    /// Borrow the original bound protocol. Recovery uses this under the
    /// exact HIF runtime borrow, never a new packet sink or peer owner.
    pub(super) fn protocol(&self) -> &P {
        &self.shared.protocol
    }

    pub(super) fn datapath_sink(&self) -> Result<P::Sink> {
        self.shared.protocol.datapath_sink(self.shared.boot)
    }

    pub(super) fn peers(&self) -> &super::peer_group::Group {
        &self.shared.peers
    }

    pub(super) fn uses_peers(&self, peers: &super::peer_group::Group) -> bool {
        self.shared.peers.same_group(peers)
    }

    /// Close transport admission, then the platform closes and joins HIF
    /// and all protocol work before fencing/draining the hardware owners.
    pub(crate) fn close(&self) {
        self.shared.closed.store(true, Ordering::Release);
        self.shared.ingress.lock().close();
        self.shared.suspend_changed.notify_all();
        self.detach_wake();
        let monitor = self.shared.monitor_wake.lock().worker.take();
        drop(monitor);
        let recovery = self.shared.recovery_wake.lock().take();
        drop(recovery);
    }
}

impl<P: Protocol> service::Handler for Controller<P> {
    fn receive(&self, packet: CpuReceived<CpuPacket>) -> Option<u8> {
        self.enqueue_receive(packet)
    }

    fn tx_available(&self, identity: Identity) {
        if identity.boot == self.shared.boot {
            self.kick_recovery();
        }
    }

    fn fault(&self, pipe: Option<Identity>, reason: service::Fault) {
        self.report_fault(Fault::Hif { pipe, reason });
    }
}
