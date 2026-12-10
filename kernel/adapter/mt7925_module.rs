// SPDX-License-Identifier: GPL-2.0-only
//! Concrete Wyse MT7925 production module ownership. Initial discovery
//! exposes qualified passive discovery; RF transmit, connection and data
//! remain unavailable until their respective owners are qualified.

use core::num::{NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize};
use core::pin::Pin;
use kernel::{
    device::Core as DeviceCore,
    driver, pci,
    prelude::*,
    sync::{Arc, Mutex, lock::Lock},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_cfg80211::{
    dispatch::{
        self, ApState, DiscoveryNetdev, InterfaceState, Limits, ScanChannel, Target, replies,
    },
    inventory::{
        InterfaceId, InterfaceView, Namespace, Physical as RadioMember, Registry, WiphyId,
        capability,
    },
    nl80211::uapi as u,
    regulatory as rf,
    runtime::production::{Accepted, Control, Frontend, Reservation, Response, WiphyReport},
};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mac80211::{mlme, tx_scheduler};
use wireless_mt7925::{
    board_policy::{Board, Identity, Installation},
    clc::{Country, Environment},
    cqm, mac_rx, offchannel,
    pci::RingKind,
    profile,
    rx::{Frame, PacketKind},
    rx_normalize,
    scan::retirement::Layout,
    session::{Epoch, Event},
    status, txfree,
};

use crate::{
    genl::RequestBuffer,
    irq_lock::{IrqSave, flush, reschedule},
    mt7925::{ReceiveSink, monotonic_ms},
    mt7925_association::{self, Management},
    mt7925_cqm, mt7925_device,
    mt7925_driver::{self, DeviceRetirement, Live, Port},
    mt7925_inbox,
    mt7925_irq::Fault,
    mt7925_netdev::scheduled::{Account, terminal},
    mt7925_offchannel,
    mt7925_production::{
        self as prod, Configuration, Wake, board_policy,
        boot::Boot,
        physical::{self, Family, Host, Initial, NativeDevice, Physical},
        scan_service,
    },
    mt7925_rx, mt7925_service, mt7925_setup,
    mt7925_station::Stations,
    mt7925_wiphy::Published,
    native_netdev,
    production_core::{self, Core},
    production_rx,
    production_status::{CoreSink, Signals},
    streaming::CpuPacket,
    wireless_core::RfPolicy,
};

type DResult<T> = dispatch::Result<T>;
type Native = Physical<Wyse>;
type SharedCore = Core<Published, Composite, Global>;
type Sink = Arc<CoreSink<Published, Composite, Global, RfPolicy, Callbacks>>;
type Status = Arc<terminal::Deferred<Sink>>;
type Work = prod::Work<Native, Published, Composite, Global, Sink>;
type Device = NativeDevice<Wyse>;
type PciRegistration = Pin<KBox<driver::Registration<pci::Adapter<mt7925_driver::Driver<Native>>>>>;
type FamilyRegistration = production_core::Registration<Published, Composite, Global>;

struct Composite(KBox<Device>);
// SAFETY: the recursive reference is through the original serialized
// Core and Port handles, not another unsynchronized mutable Device.
unsafe impl Send for Composite {}
const _: fn() = || {
    fn check<T: Send>() {}
    check::<Device>();
};

impl dispatch::Policy for Composite {
    fn discovery_netdev(&self, namespace: Namespace, index: NonZeroU32) -> DiscoveryNetdev {
        self.0.discovery_netdev(namespace, index)
    }
    fn supports(&self, id: Option<WiphyId>, command: u8) -> bool {
        matches!(
            command,
            u::NL80211_CMD_GET_WIPHY
                | u::NL80211_CMD_GET_INTERFACE
                | u::NL80211_CMD_NEW_INTERFACE
                | u::NL80211_CMD_TRIGGER_SCAN
                | u::NL80211_CMD_ABORT_SCAN
                | u::NL80211_CMD_GET_SCAN
        ) && self.0.supports(id, command)
    }
    fn limits(&self, id: WiphyId) -> Limits<'_> {
        self.0.limits(id)
    }
    fn antenna_masks(&self, id: WiphyId) -> Option<replies::AntennaMasks> {
        self.0.antenna_masks(id)
    }
    fn radio_details(&self, id: WiphyId, member: RadioMember) -> replies::RadioDetails {
        self.0.radio_details(id, member)
    }
    fn interface_state(&self, id: InterfaceId) -> InterfaceState {
        self.0.interface_state(id)
    }
    fn ap_state(&self, target: Target, link: dispatch::LinkTarget) -> ApState {
        self.0.ap_state(target, link)
    }
    fn scan_busy(&self, id: WiphyId) -> bool {
        self.0.scan_busy(id)
    }
    fn scan_channel(&self, id: InterfaceId, frequency: u32) -> ScanChannel {
        self.0.scan_channel(id, frequency)
    }
    fn scan_frequencies(&self, id: WiphyId) -> impl Iterator<Item = u32> + '_ {
        self.0.scan_frequencies(id)
    }
}
impl Control<Published, RequestBuffer> for Composite {
    type Work = Work;
    type Completion = prod::Completion;
    fn reserve(
        &mut self,
        registry: &mut Registry<'_, Published>,
        request: Reservation<'_, '_, RequestBuffer>,
    ) -> DResult<Accepted<Work>> {
        match request.command().operation {
            dispatch::Operation::NewInterface(..)
            | dispatch::Operation::TriggerScan(..)
            | dispatch::Operation::AbortScan(..) => self.0.reserve(registry, request),
            _ => Err(dispatch::Error::UNSUPPORTED),
        }
    }
    fn complete(
        &mut self,
        registry: &mut Registry<'_, Published>,
        completion: prod::Completion,
        output: replies::Encoding<'_>,
    ) -> DResult<Response> {
        self.0.complete(registry, completion, output)
    }
    fn socket_closed(&mut self, registry: &mut Registry<'_, Published>, socket: dispatch::Socket) {
        self.0.socket_closed(registry, socket);
    }
}
impl Frontend<Published, RequestBuffer> for Composite {
    fn with_wiphy_report<R>(
        &self,
        consume: impl FnOnce(WiphyReport<'_>) -> DResult<R>,
    ) -> DResult<R> {
        self.0.with_wiphy_report(consume)
    }
    fn interface_report(
        &self,
        view: InterfaceView,
        generation: u32,
    ) -> DResult<replies::Interface<'_>> {
        self.0.interface_report(view, generation)
    }
    fn scan_generation(&self) -> Option<u32> {
        self.0.scan_generation()
    }
    fn next_bss(
        &self,
        interface: InterfaceView,
        after: Option<dispatch::bss::Id>,
        now_ms: u64,
    ) -> DResult<Option<replies::ScanResult<'_>>> {
        self.0.next_bss(interface, after, now_ms)
    }
    fn close(&mut self, registry: &mut Registry<'_, Published>, id: WiphyId) {
        self.0.close(registry, id);
    }
    fn drained(&self) -> bool {
        self.0.drained()
    }
}

/// No independent global regulatory owner: the acknowledged installation
/// belongs to the exact physical device, not a fictional global radio.
struct Global;
impl dispatch::Policy for Global {
    fn discovery_netdev(&self, _: Namespace, _: NonZeroU32) -> DiscoveryNetdev {
        DiscoveryNetdev::Missing
    }
    fn supports(&self, _: Option<WiphyId>, _: u8) -> bool {
        false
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
        core::iter::empty()
    }
}
impl Control<Published, RequestBuffer> for Global {
    type Work = Work;
    type Completion = prod::Completion;
    fn reserve(
        &mut self,
        _: &mut Registry<'_, Published>,
        _: Reservation<'_, '_, RequestBuffer>,
    ) -> DResult<Accepted<Work>> {
        Err(dispatch::Error::UNSUPPORTED)
    }
    fn complete(
        &mut self,
        _: &mut Registry<'_, Published>,
        _: prod::Completion,
        _: replies::Encoding<'_>,
    ) -> DResult<Response> {
        Err(dispatch::Error::STALE)
    }
    fn socket_closed(&mut self, _: &mut Registry<'_, Published>, _: dispatch::Socket) {
        // No global resource can be reserved by this owner.
    }
}

#[derive(Clone)]
struct Destination {
    core: SharedCore,
    id: WiphyId,
    port: Arc<Port<Native>>,
}

#[derive(Default)]
struct Gate {
    bound: bool,
    sealed: bool,
    armed: bool,
    requested: bool,
    faulted: bool,
    mcu: u64,
    rx: u64,
    rejected: u64,
    terminal: u64,
}

/// All asynchronous callbacks have a real per-epoch destination, an
/// IRQ-safe admission gate and one joined process-context work item.
/// Unsupported frames/events are counted and retired, never admitted to
/// a fake MLME or a fabricated successful connection.
#[pin_data]
struct CallbackState {
    epoch: Epoch,
    #[pin]
    gate: Lock<Gate, IrqSave>,
    #[pin]
    destination: Mutex<Option<Destination>>,
    #[pin]
    work: DelayedWork<Self>,
}
kernel::impl_has_delayed_work! { impl HasDelayedWork<CallbackState> for CallbackState { self.work } }

#[derive(Clone)]
struct Callbacks(Arc<CallbackState>);
impl Callbacks {
    fn allocate(epoch: Epoch) -> Result<Self> {
        Ok(Self(Arc::pin_init(
            pin_init!(CallbackState {
                epoch,
                gate <- Lock::new(Gate::default(), kernel::c_str!("mt7925-host-callback"), kernel::static_lock_class!()),
                destination <- kernel::new_mutex!(None, "mt7925-host-destination"),
                work <- DelayedWork::new(kernel::c_str!("mt7925-host-work"), kernel::static_lock_class!(), kernel::c_str!("mt7925-host-timer"), kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )?))
    }

    fn notify(&self, fault: bool) {
        let mut gate = self.0.gate.lock();
        if fault && !gate.faulted {
            gate.faulted = true;
            pr_err!(
                "MT7925 native epoch {:?}: host containment requested\n",
                self.0.epoch
            );
        }
        if gate.sealed {
            return;
        }
        gate.requested = true;
        if gate.bound && !gate.armed {
            gate.armed = true;
            reschedule(self.0.clone(), 0);
        }
    }

    fn bind(&self, destination: Destination) -> Result {
        if destination.port.epoch() != self.0.epoch {
            return Err(EINVAL);
        }
        let mut slot = self.0.destination.lock();
        let mut gate = self.0.gate.lock();
        if gate.sealed || gate.bound || gate.faulted || slot.is_some() {
            return Err(EIO);
        }
        *slot = Some(destination);
        gate.bound = true;
        if gate.requested {
            gate.armed = true;
            reschedule(self.0.clone(), 0);
        }
        Ok(())
    }

    fn seal_join(&self) -> Result {
        self.0.gate.lock().sealed = true;
        flush(&self.0.work);
        if self.0.gate.lock().armed {
            return Err(EBUSY);
        }
        let destination = self.0.destination.lock().take();
        drop(destination);
        Ok(())
    }

    fn rejected(&self) {
        let mut gate = self.0.gate.lock();
        gate.rejected = gate.rejected.saturating_add(1);
    }
}
impl WorkItem for CallbackState {
    type Pointer = Arc<Self>;
    fn run(this: Arc<Self>) {
        let faulted = {
            let mut gate = this.gate.lock();
            gate.requested = false;
            if gate.sealed {
                gate.armed = false;
                return;
            }
            gate.faulted
        };
        let destination = this.destination.lock().clone();
        if let Some(destination) = destination {
            if faulted {
                // A native IRQ fault has already closed the mailbox and
                // masked interrupt admission. For upper-only faults,
                // enter the original live Port to perform the same close.
                let _ = destination
                    .port
                    .with_live(|mut live| live.interface_fault(EIO));
                // No reset or DMA release outside the PCI lifecycle. The
                // original unbind owns the fence and retryable retirement.
                let _ = destination.core.close(destination.id);
            } else {
                let _ = destination
                    .core
                    .inspect_retained(destination.id, |frontend, _| frontend.0.wake());
            }
        }
        let mut gate = this.gate.lock();
        gate.armed = false;
        if !gate.sealed && gate.requested {
            gate.armed = true;
            reschedule(this.clone(), 0);
        }
    }
}
impl Wake for Callbacks {
    fn kick(&self) {
        self.notify(false);
    }
}
impl mt7925_service::Recovery for Callbacks {
    fn fault(&self, fault: Fault) {
        pr_err!("MT7925 native IRQ/service fault: {:?}\n", fault);
        self.notify(true);
    }
}
impl Signals for Callbacks {
    fn wake(&self) {
        self.notify(false);
    }
    fn management(&self, _: InterfaceId) {
        self.notify(false);
    }
    fn record(&self, epoch: Epoch, _: txfree::Record) {
        if epoch != self.0.epoch {
            self.notify(true);
            return;
        }
        let mut gate = self.0.gate.lock();
        gate.terminal = gate.terminal.saturating_add(1);
    }
    fn fault(&self, error: status::Error) {
        pr_err!("MT7925 native terminal fault: {:?}\n", error);
        self.notify(true);
    }
    fn lost(&self, error: dispatch::Error) {
        pr_err!("MT7925 native terminal delivery failed: {:?}\n", error);
        self.notify(true);
    }
}
impl mt7925_inbox::Events for Callbacks {
    fn event(&mut self, event: Event<'_>) -> Result {
        {
            let mut gate = self.0.gate.lock();
            gate.mcu = gate.mcu.saturating_add(1);
        }
        // Connac3 unified firmware assertion, or legacy coredump event.
        // Fail the real boot/command rather than acknowledge recovery.
        if (event.options & 4 != 0 && event.id == 0x0a)
            || (event.options & 4 == 0 && event.id == 0xf0)
        {
            self.notify(true);
            return Err(EIO);
        }
        Ok(())
    }
}
impl mt7925_offchannel::Observer for Callbacks {
    fn offchannel(&mut self, _: offchannel::Notice) -> Result {
        self.rejected();
        Ok(())
    }
}
impl mt7925_cqm::Observer for Callbacks {
    fn cqm(&mut self, _: cqm::Notice) -> Result {
        self.rejected();
        Ok(())
    }
}
impl ReceiveSink for Callbacks {
    fn discontinuity(&mut self, epoch: Epoch, _: RingKind) {
        if epoch != self.0.epoch {
            self.notify(true);
        }
        self.rejected();
    }
    fn frame(
        &mut self,
        epoch: Epoch,
        _: RingKind,
        _: PacketKind,
        _: &mut Frame<'_, CpuPacket>,
    ) -> Result {
        if epoch != self.0.epoch {
            return Err(EIO);
        }
        let mut gate = self.0.gate.lock();
        gate.rx = gate.rx.saturating_add(1);
        Ok(())
    }
}
impl Management for Callbacks {
    fn receive_management(&self, packet: mt7925_rx::ManagementPacket) -> Result {
        if packet.capture().source().link().station.epoch != self.0.epoch {
            return Err(EIO);
        }
        // Discovery-only ownership has no admitted MLME connection.
        // Retire the detached original, never reinterpret its receipt.
        self.rejected();
        Ok(())
    }

    fn non_data(&self, epoch: Epoch, _: rx_normalize::Frame<'_, '_, CpuPacket>) -> Result {
        if epoch != self.0.epoch {
            return Err(EIO);
        }
        self.rejected();
        Ok(())
    }
    fn rejected(&self, _: Epoch, _: mt7925_rx::ReceiveError) {
        self.rejected();
    }
    fn malformed(&self, _: Epoch, _: PacketKind, _: mac_rx::Error) {
        self.rejected();
    }
    fn discarded(
        &self,
        _: wireless_mt7925::rx_admission::Link,
        _: wireless_mac80211::reorder::Discard,
    ) {
        self.rejected();
    }
    fn inactive(
        &self,
        _: NonZeroU64,
        _: wireless_mac80211::rx_ba::Agreement,
        _: core::result::Result<
            wireless_mt7925::rx_dispatch::peer::LaneTicket,
            wireless_mt7925::rx_dispatch::peer::Error,
        >,
    ) {
        self.rejected();
        self.notify(false);
    }
}
impl production_rx::Observer for Callbacks {
    fn data_result(
        &self,
        _: wireless_mt7925::rx_admission::Link,
        result: DResult<production_rx::Report>,
    ) {
        if result.is_err() {
            self.notify(true);
        }
        self.rejected();
    }
}

// Board::new already checked the exact PCI identity, firmware images
// and installation. This capability authorizes reception only.
struct WyseScan {
    layout: Layout,
    expires_ms: u64,
}

// SAFETY: no initiating waveform is admitted. Cleanup and the MCU
// publication path are bound to the exact qualified firmware layout;
// a transmit fence cannot be produced by this receive-only owner.
unsafe impl scan_service::Qualification<Native> for WyseScan {
    fn retirement_layout(&self) -> Layout {
        self.layout
    }

    fn requests(
        &mut self,
        channel: Channel,
        passive: bool,
        now_ms: u64,
    ) -> DResult<scan_service::Requests> {
        if !passive || self.expires_ms <= now_ms {
            return Err(dispatch::Error::PERMISSION);
        }
        let (class, phy) = match channel.band {
            Band::Ghz2 | Band::Ghz5 => (rf::PowerClass::Legacy, rf::Phy::Ofdm),
            Band::Ghz6 => (rf::PowerClass::Lpi, rf::Phy::He),
            _ => return Err(dispatch::Error::INVALID),
        };
        let frequency = channel.frequency_khz().ok_or(dispatch::Error::INVALID)?;
        let channel = rf::ChannelDef::new(channel, rf::Width::Mhz20, frequency, None, 0)
            .map_err(|_| dispatch::Error::INVALID)?;
        let expires_ms = now_ms.saturating_add(5_000).min(self.expires_ms);
        Ok(scan_service::Requests {
            primary: rf::Request {
                channel,
                operation: rf::Operation::Listen(class),
                phy,
                power: None,
                expires_ms,
            },
            secondary: None,
        })
    }

    fn transmit_fence(&mut self, _: &mut Live<'_, Native>, _: offchannel::Ticket) -> Result<bool> {
        Err(EACCES)
    }
}

kernel::sync::global_lock! {
    // SAFETY: Module initializes before PCI registration and clears the
    // slot after PCI unregister; no callback can run after removal.
    unsafe(uninit) static FAMILY: Mutex<Option<Family<Wyse>>> = None;
}
struct Wyse {
    family: Family<Self>,
    identity: Identity,
    callbacks: Callbacks,
    board: Option<Board<'static>>,
}
fn family_clone(family: &Family<Wyse>) -> Family<Wyse> {
    Family {
        core: family.core.clone(),
        publisher: family.publisher,
        notifier: family.notifier.clone(),
    }
}

// SAFETY: all original callbacks retain the device epoch, defer process
// work outside the IRQ/Port/Core locks, and synchronously seal/join before
// native retirement. The shared Publication owns interface cleanup.
unsafe impl Host for Wyse {
    type Profile = Published;
    type Composite = Composite;
    type Global = Global;
    type Signals = Callbacks;
    type Management = Callbacks;
    type Events = Callbacks;
    type Other = Callbacks;
    type Recovery = Callbacks;
    type Scan = WyseScan;
    fn prepare(pdev: &pci::Device<DeviceCore>, epoch: Epoch) -> Result<Self> {
        let identity = board_policy::identity(pdev)?;
        let family = family_clone(FAMILY.lock().as_ref().ok_or(ENODEV)?);
        Ok(Self {
            family,
            identity,
            callbacks: Callbacks::allocate(epoch)?,
            board: None,
        })
    }
    fn limits(&self) -> mt7925_device::Limits {
        mt7925_device::Limits {
            rx: mt7925_setup::ReceiveLimits {
                fragments: const { NonZeroUsize::new(32).unwrap() },
                bytes: const { NonZeroUsize::new(65536).unwrap() },
                extent: const { NonZeroU16::new(2048).unwrap() },
            },
            assembly: wireless_mt7925::rx_admission::Limits {
                parts: const { NonZeroU16::new(64).unwrap() },
                bytes: const { NonZeroU32::new(65536).unwrap() },
            },
            association: mt7925_association::Limits {
                fragments_per_link: const { NonZeroUsize::new(16).unwrap() },
                fragment_bytes: const { NonZeroUsize::new(65536).unwrap() },
                fragment_timeout_ms: const { NonZeroU64::new(2000).unwrap() },
            },
            scan: crate::mt7925_scan::Limits {
                records: const { NonZeroUsize::new(256).unwrap() },
                bytes: const { NonZeroUsize::new(512 * 1024).unwrap() },
            },
            mailbox_records: const { NonZeroUsize::new(64).unwrap() },
            poll_budget: const { NonZeroUsize::new(64).unwrap() },
        }
    }
    fn signals(&self) -> Callbacks {
        self.callbacks.clone()
    }
    fn management(&self) -> Callbacks {
        self.callbacks.clone()
    }
    fn management_wake(&self) -> Result<Arc<dyn Wake>> {
        Ok(Arc::new(self.callbacks.clone(), GFP_KERNEL)?)
    }
    fn recovery(&self) -> Callbacks {
        self.callbacks.clone()
    }
    fn callbacks(
        &mut self,
        _: &Arc<Stations<Account, Status>>,
    ) -> Result<(Callbacks, [Callbacks; 2])> {
        Ok((
            self.callbacks.clone(),
            [self.callbacks.clone(), self.callbacks.clone()],
        ))
    }
    fn family(&self) -> Result<Family<Self>> {
        Ok(family_clone(&self.family))
    }
    fn initial(&mut self, live: &mut Live<'_, Native>) -> Result<Initial> {
        if self.callbacks.0.gate.lock().faulted || self.board.is_some() {
            return Err(EIO);
        }
        let band = |width| {
            Some(profile::BandLimit {
                width,
                modes: profile::Modes::ALL,
                power_dbm: -63,
            })
        };
        let mut boot = Boot {
            profile: profile::Limits {
                roles: profile::Roles::one(profile::Role::Station),
                bands: [
                    band(profile::Width::Mhz40),
                    band(profile::Width::Mhz160),
                    band(profile::Width::Mhz160),
                ],
                streams: 2,
                random_scan: false,
            },
            common: capability::Common {
                roles: capability::Role::Station.bit(),
                features: 0,
                extended: [0; 4],
                mlo_roles: 0,
                max_links: 1,
                netns: false,
            },
            combinations: &[],
            configuration: Configuration {
                interfaces: const { NonZeroUsize::new(1).unwrap() },
                host_capacity: const { NonZeroUsize::new(64).unwrap() },
                host_budget: const { NonZeroUsize::new(32).unwrap() },
                timing: mlme::Timing {
                    reports_ack: false,
                    firmware_sme: false,
                    driver_ms: const { NonZeroU32::new(1000).unwrap() },
                    external_ms: const { NonZeroU32::new(10000).unwrap() },
                    firmware_ms: const { NonZeroU32::new(10000).unwrap() },
                },
                limits: Limits::default(),
            },
            scheduler: tx_scheduler::Policy {
                aql: false,
                tx_airtime: false,
                rx_airtime: false,
                threshold: 0,
                limits: [tx_scheduler::Limits::new(0, 0).ok_or(EINVAL)?; 4],
                weight: const { NonZeroU16::new(256).unwrap() },
                active_us: 100000,
            },
            queues: const { NonZeroUsize::new(16).unwrap() },
            packets: const { NonZeroUsize::new(128).unwrap() },
            statuses: const { NonZeroUsize::new(128).unwrap() },
            rf_grants: const { NonZeroUsize::new(32).unwrap() },
            rf_networks: const { NonZeroUsize::new(1).unwrap() },
            pump_budget: const { NonZeroUsize::new(32).unwrap() },
        };
        // This installation's country was independently observed; no
        // indoor/outdoor or positive conducted-power evidence is assumed.
        // A bounded receive-only lease cannot authorize any transmission.
        let installation = Installation {
            country: Country::new(*b"PL").map_err(|_| EINVAL)?,
            environment: Environment::Any,
            expires_ms: monotonic_ms()
                .checked_add(24 * 60 * 60 * 1000)
                .ok_or(EOVERFLOW)?,
            ranges: &[],
        };
        let (initial, board) =
            board_policy::prepare::<Self>(self.identity, live, &mut boot, installation)?;
        self.board = Some(board);
        pr_info!(
            "MT7925 native firmware boot and receive-only regulatory transaction acknowledged\n"
        );
        Ok(initial)
    }
    fn scan(&mut self, _: &Published) -> Result<Option<physical::Scan<WyseScan>>> {
        let board = self.board.ok_or(ENODEV)?;
        let layout = board.scan_layout();
        Ok(Some(physical::Scan {
            qualification: WyseScan {
                layout,
                expires_ms: board.expires_ms(),
            },
            timing: scan_service::Timing {
                drain_ms: const { NonZeroU64::new(3000).unwrap() },
                poll_ms: const { NonZeroU32::new(10).unwrap() },
            },
            records: const { NonZeroUsize::new(256).unwrap() },
        }))
    }
    fn wrap(device: KBox<Device>) -> Composite {
        Composite(device)
    }
    fn project(frontend: &mut Composite) -> DResult<&mut Device> {
        Ok(&mut frontend.0)
    }
    fn project_ref(frontend: &Composite) -> DResult<&Device> {
        Ok(&frontend.0)
    }
    fn bind(&mut self, family: &Family<Self>, id: WiphyId, port: &Arc<Port<Native>>) -> Result {
        self.callbacks.bind(Destination {
            core: family.core.clone(),
            id,
            port: port.clone(),
        })
    }
    fn close(&mut self) -> Result {
        self.callbacks.seal_join()
    }
    fn retired(&mut self, retired: &DeviceRetirement<'_, Native>) -> Result {
        if retired.epoch() != self.callbacks.0.epoch {
            return Err(EINVAL);
        }
        self.callbacks.seal_join()?;
        let gate = self.callbacks.0.gate.lock();
        pr_info!(
            "MT7925 native retired: MCU {}, other RX {}, rejected {}, terminal {}, faulted {}\n",
            gate.mcu,
            gate.rx,
            gate.rejected,
            gate.terminal,
            gate.faulted
        );
        Ok(())
    }
}

/// Module initialization publishes exactly one family and shared notifier
/// before PCI driver registration. The original bus registration retires
/// before either common owner is dropped.
pub(crate) struct Module {
    pci: Option<PciRegistration>,
    family: FamilyRegistration,
}
impl kernel::Module for Module {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: once per module lifetime, before any PCI callback.
        unsafe { FAMILY.init() };
        let family = FamilyRegistration::register(
            Global,
            production_core::Capacities {
                inventory: (1, 1, 1),
                devices: 1,
                work: 64,
                reply_bytes: 64 * 1024,
            },
        )?;
        let notifier = Arc::new(native_netdev::Notifier::register()?, GFP_KERNEL)?;
        *FAMILY.lock() = Some(Family {
            core: family.core(),
            publisher: family.publisher(),
            notifier,
        });
        // SAFETY: one original driver registration after common ownership.
        let pci = match unsafe {
            physical::register::<Wyse>(kernel::c_str!("wireless_mt7925_native"), module)
        } {
            Ok(pci) => pci,
            Err(error) => {
                let owner = FAMILY.lock().take();
                drop(owner);
                return Err(error);
            }
        };
        Ok(Self {
            pci: Some(pci),
            family,
        })
    }
}
impl Drop for Module {
    fn drop(&mut self) {
        // No global lock across Linux bus callbacks or notifier teardown.
        drop(self.pci.take());
        let owner = FAMILY.lock().take();
        drop(owner);
        if !self.family.core().empty() {
            pr_err!("MT7925 module retained native device ownership at exit\n");
        }
    }
}
