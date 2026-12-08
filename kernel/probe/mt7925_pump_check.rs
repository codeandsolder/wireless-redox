// SPDX-License-Identifier: GPL-2.0-only
//! Compile the complete shared-radio/PCI producer with actual portable
//! owner types. The diagnostic module neither registers this driver nor
//! creates a physical device; these function pointers force code generation.

use core::num::NonZeroUsize;
use kernel::{device::Core as DeviceCore, pci, prelude::*, sync::Arc};
use wireless_cfg80211::{
    endpoint::Activation,
    inventory::{Profile, ProfileSource, Radio, WiphyId, capability::Combination},
    regulatory as rf,
};
use wireless_mt7925::{session::Epoch, tx_admission::InterfaceRoute};

use super::{
    host_skb::HostSkb,
    lifecycle_check::Diagnostic,
    mt7925_device,
    mt7925_driver::{Frontend, Port},
    mt7925_netdev::scheduled::{Account, pump, terminal},
    mt7925_station::Stations,
    mt7925_wiphy::Published,
    netdev::{Submission, Transmit},
    production_core::Core,
};

use super::wireless_core::RfPolicy;
type Shared = super::production_station::Datapath<RfPolicy>;

#[used]
static CAPTURE_RF: fn(rf::Policy<'_>) -> Result<RfPolicy> = super::wireless_core::capture_rf;

// Use a different inventory and frontend type from the MT7925 owners.
// Both physical drivers must fit the one shared family's generic core.
// This compile witness checks the projection boundary without registering
// a simulated PHY or advertising fabricated physical capability.
#[allow(dead_code, reason = "compile-only composite profile witness")]
enum CompositeProfile {
    Mt(Published),
    Other(Profile<'static>),
}
impl From<Published> for CompositeProfile {
    fn from(profile: Published) -> Self {
        Self::Mt(profile)
    }
}
impl ProfileSource for CompositeProfile {
    fn radios(&self) -> impl Iterator<Item = Radio<'_>> {
        let mt = match self {
            Self::Mt(profile) => Some(profile.radios()),
            _ => None,
        };
        let other = match self {
            Self::Other(profile) => Some(profile.radios()),
            _ => None,
        };
        Iterator::chain(mt.into_iter().flatten(), other.into_iter().flatten())
    }
    fn combinations(&self) -> &[Combination] {
        match self {
            Self::Mt(profile) => profile.combinations(),
            Self::Other(profile) => profile.combinations(),
        }
    }
    fn software_roles(&self) -> u16 {
        match self {
            Self::Mt(profile) => profile.software_roles(),
            Self::Other(profile) => profile.software_roles(),
        }
    }
}
#[allow(dead_code, reason = "compile-only composite frontend witness")]
enum CompositeFrontend {
    Mt(KBox<MtDevice>),
    Other,
}
// SAFETY: the only nontrivial variant owns the boxed native Device.
// Every field is Send (the assertion below checks it with this recursive
// bound discharged). The cycle is via refcounted, serialized Core/Port
// handles in the endpoint and terminal workers, not an unsynchronized
// borrowed frontend. No additional cross-thread access is granted.
unsafe impl Send for CompositeFrontend {}
const _: fn() = || {
    fn check<T: Send>() {}
    check::<MtDevice>();
};
type SharedCore = Core<CompositeProfile, CompositeFrontend, ()>;

struct Signals;
impl super::production_status::Signals for Signals {
    fn wake(&self) {}
    fn management(&self, _: InterfaceId) {}
    fn record(&self, _: Epoch, _: wireless_mt7925::txfree::Record) {}
    fn fault(&self, _: wireless_mt7925::status::Error) {}
    fn lost(&self, _: wireless_cfg80211::dispatch::Error) {}
}
type CoreSink =
    super::production_status::CoreSink<CompositeProfile, CompositeFrontend, (), RfPolicy, Signals>;
type Sink = Arc<CoreSink>;
type Status = Arc<terminal::Deferred<Sink>>;
type RxReceiver = super::production_rx::Receiver<
    CompositeProfile,
    CompositeFrontend,
    (),
    RfPolicy,
    Endpoint,
    Diagnostic,
>;
impl super::production_rx::Observer for Diagnostic {
    fn data_result(
        &self,
        _: wireless_mt7925::rx_admission::Link,
        _: wireless_cfg80211::dispatch::Result<super::production_rx::Report>,
    ) {
    }
}
// The complete physical PCI owner is instantiated over the same composite
// types as the command/packet witness. These deliberately unregistered
// host callbacks cannot be used for physical qualification.
use super::mt7925_production::physical::{
    self, Family, Host, Initial, Physical as PhysicalFrontend,
};

struct WitnessWake;
impl super::mt7925_production::Wake for WitnessWake {
    fn kick(&self) {}
}

struct WitnessHost {
    family: Family<Self>,
    initial: Option<Initial>,
    scan: Option<physical::Scan<ScanQualification>>,
}

type PciFrontend = PhysicalFrontend<WitnessHost>;

// SAFETY: this is a compile-only Host. PCI preparation cannot succeed;
// the typed fields qualify the actual Physical publication methods
// without inventing a boot/board policy or advertising a device.
unsafe impl Host for WitnessHost {
    type Profile = CompositeProfile;
    type Composite = CompositeFrontend;
    type Global = ();
    type Signals = Signals;
    type Management = Diagnostic;
    type Events = Diagnostic;
    type Other = Diagnostic;
    type Recovery = Diagnostic;
    type Scan = ScanQualification;

    fn prepare(_: &pci::Device<DeviceCore>, _: Epoch) -> Result<Self> {
        Err(ENODEV)
    }
    fn limits(&self) -> mt7925_device::Limits {
        Diagnostic.limits()
    }
    fn signals(&self) -> Signals {
        Signals
    }
    fn management(&self) -> Diagnostic {
        Diagnostic
    }
    fn management_wake(&self) -> Result<Arc<dyn super::mt7925_production::Wake>> {
        Ok(Arc::new(WitnessWake, GFP_KERNEL)?)
    }
    fn recovery(&self) -> Diagnostic {
        Diagnostic
    }
    fn callbacks(
        &mut self,
        _: &Arc<Stations<Account, Status>>,
    ) -> Result<(Diagnostic, [Diagnostic; 2])> {
        Ok((Diagnostic, [Diagnostic, Diagnostic]))
    }
    fn family(&self) -> Result<Family<Self>> {
        Ok(Family {
            core: self.family.core.clone(),
            publisher: self.family.publisher,
            notifier: self.family.notifier.clone(),
        })
    }
    fn initial(&mut self, _: &mut super::mt7925_driver::Live<'_, PciFrontend>) -> Result<Initial> {
        self.initial.take().ok_or(ENODEV)
    }
    fn scan(&mut self, _: &Published) -> Result<Option<physical::Scan<Self::Scan>>> {
        Ok(self.scan.take())
    }
    fn wrap(device: KBox<MtDevice>) -> CompositeFrontend {
        CompositeFrontend::Mt(device)
    }
    fn project(frontend: &mut CompositeFrontend) -> DResult<&mut MtDevice> {
        frontend.mt_mut()
    }
    fn project_ref(frontend: &CompositeFrontend) -> DResult<&MtDevice> {
        frontend.mt()
    }
    fn bind(&mut self, _: &Family<Self>, _: WiphyId, _: &Arc<Port<PciFrontend>>) -> Result {
        Ok(())
    }
    fn close(&mut self) -> Result {
        Ok(())
    }
    fn retired(&mut self, _: &super::mt7925_driver::DeviceRetirement<'_, PciFrontend>) -> Result {
        Ok(())
    }
}

type DriverRegistration = core::pin::Pin<
    KBox<kernel::driver::Registration<pci::Adapter<super::mt7925_driver::Driver<PciFrontend>>>>,
>;
#[used]
static REGISTER_PHYSICAL: unsafe fn(
    &'static CStr,
    &'static ThisModule,
) -> Result<DriverRegistration> = physical::register::<WitnessHost>;
#[used]
static PUBLISH_PHYSICAL: fn(&mut PciFrontend, Arc<Port<PciFrontend>>) -> Result =
    PciFrontend::publish;
#[used]
static CLOSE_PHYSICAL: fn(&mut PciFrontend) -> Result = PciFrontend::unpublish;
#[used]
static FINISH_PHYSICAL: fn(
    &mut PciFrontend,
    &super::mt7925_driver::DeviceRetirement<'_, PciFrontend>,
) -> Result = PciFrontend::retire_frontend;

// Force code generation through the concrete shared owner, not a bespoke
// diagnostic implementation of the packet scheduler.
type Pump = pump::Pump<PciFrontend, CompositeProfile, CompositeFrontend, (), Shared, Sink>;
type Endpoint =
    pump::EndpointTx<PciFrontend, CompositeProfile, CompositeFrontend, (), Shared, Sink>;

#[used]
static ALLOCATE: fn(
    SharedCore,
    WiphyId,
    Arc<Port<PciFrontend>>,
    Status,
    NonZeroUsize,
    fn(&mut CompositeFrontend) -> dispatch::Result<&mut Shared>,
) -> Result<Arc<Pump>> = Pump::allocate;
#[used]
static KICK: fn(&Arc<Pump>) = Pump::kick;
#[used]
static CLOSE: fn(&Arc<Pump>) -> Result = Pump::close_join;
#[used]
static SUBMIT: fn(&Endpoint, Activation<InterfaceRoute>, HostSkb) -> Submission = Endpoint::submit;

#[used]
static BIND_TERMINAL: fn(
    &CoreSink,
    SharedCore,
    WiphyId,
    super::genl::Publisher,
    fn(&mut CompositeFrontend) -> dispatch::Result<&mut Shared>,
) -> wireless_cfg80211::dispatch::Result<()> = CoreSink::bind;
#[used]
static DETACH_TERMINAL: fn(&CoreSink) -> wireless_cfg80211::dispatch::Result<()> = CoreSink::detach;
#[used]
static ALLOCATE_SINK: fn(Epoch, Signals) -> Result<Sink> = CoreSink::allocate;
#[used]
static ALLOCATE_TERMINAL: fn(Sink) -> Result<Status> = terminal::Deferred::allocate;

use super::{
    genl::Net,
    production_station::{Joined, LinkConfig, StationOwner},
    streaming::CpuPacket,
    wireless_core::Rf,
};
use core::num::NonZeroU64;
use wireless_cfg80211::{
    dispatch::{self, Target, operations::ControlFrame},
    inventory::{InterfaceId, Registry},
    runtime::{control_port, station},
};
use wireless_ieee80211::msdu::EthernetHeader;
use wireless_mac80211::{mlme, tx_scheduler::Policy};
use wireless_mt7925::{rx_admission, status::Station as PhysicalStation};
type Inv<'a> = Registry<'a, CompositeProfile>;
type DResult<T> = dispatch::Result<T>;

#[used]
static ALLOCATE_STATION: fn(
    InterfaceId,
    PhysicalStation,
    Net,
    mlme::Timing,
) -> Result<KBox<StationOwner>> = StationOwner::allocate;
#[used]
static ALLOCATE_DATA: fn(
    Epoch,
    &mut Option<Rf<RfPolicy>>,
    Policy,
    NonZeroUsize,
    NonZeroUsize,
    NonZeroUsize,
    NonZeroUsize,
) -> Result<KBox<Shared>> = Shared::allocate;
type Child = super::production_interface::Child<PciFrontend, Endpoint>;
type Creation = super::production_interface::Creation<PciFrontend, Endpoint>;
#[used]
static RESERVE_INTERFACE: fn(
    &mut Inv<'_>,
    WiphyId,
    &Published,
    Arc<Port<PciFrontend>>,
    Net,
    dispatch::Socket,
    dispatch::operations::InterfaceConfig<'_>,
) -> DResult<Creation> = Creation::reserve;
#[used]
static EXECUTE_INTERFACE: unsafe fn(
    &mut Creation,
    Arc<super::native_netdev::Notifier>,
    Arc<super::production_core::native_wiphy::Registered>,
    NonZeroUsize,
    NonZeroUsize,
    mlme::Timing,
    Endpoint,
    Arc<dyn super::native_netdev::Control>,
) -> Result = Creation::execute;
#[used]
static PUBLISH_INTERFACE: fn(&mut Creation, &mut Inv<'_>, &mut Shared) -> DResult<Child> =
    Creation::publish;
#[used]
static CLOSE_PRIVATE_HOST: fn(&mut Creation) = Creation::close_host;
#[used]
static RETIRE_PRIVATE: fn(&mut Creation) -> Result = Creation::retire_private;
#[used]
static RELEASE_PRIVATE: unsafe fn(&mut Creation) -> Result = Creation::release_private_after_fence;
#[used]
static RELEASE_DEVICE: fn(
    &mut Creation,
    &super::mt7925_driver::DeviceRetirement<'_, PciFrontend>,
) -> Result = Creation::release_device;
#[used]
static CANCEL_INTERFACE: fn(&mut Creation, &mut Inv<'_>) -> DResult<()> = Creation::cancel;
#[used]
static BIND_MANAGEMENT: fn(
    &mut Shared,
    &Inv<'_>,
    InterfaceId,
    wireless_mt7925::management_rx::Source,
) -> DResult<()> = Shared::bind_management;
#[used]
static CLOSE_MANAGEMENT: fn(
    &mut Shared,
    InterfaceId,
    wireless_mt7925::management_rx::Source,
) -> DResult<()> = Shared::close_management;
#[used]
static QUALIFY_MANAGEMENT: fn(
    &mut Shared,
    &Inv<'_>,
    InterfaceId,
    mlme::ConnectionId,
    wireless_cfg80211::runtime::connection::ManagementProtection,
) -> DResult<()> = Shared::qualify_management;
#[used]
static RECEIVE_MANAGEMENT: fn(
    &mut Shared,
    &Inv<'_>,
    wireless_mt7925::management_rx::Capture,
    fn(
        wireless_mac80211::pmf::Peer,
        wireless_ieee80211::channel::Channel,
    ) -> core::result::Result<
        wireless_mac80211::pmf::Admitted<'static>,
        wireless_mt7925::management_rx::Error,
    >,
    &mut mlme::topology::Scratch<'_>,
    u64,
) -> core::result::Result<
    super::mt7925_runtime_control::ingress::AcceptedManagement,
    super::mt7925_runtime_control::ingress::Rejection,
> = Shared::receive_management;
type NativeAssociation = super::mt7925_association::Association<Account, Status, Arc<RxReceiver>>;
type MgmtIngress<'a> = super::mt7925_runtime_control::ingress::Ingress<
    'a,
    CompositeProfile,
    CompositeFrontend,
    (),
    RfPolicy,
>;
#[used]
static ROUTE_MANAGEMENT: fn(
    &MgmtIngress<'_>,
    &NativeAssociation,
    super::mt7925_rx::ManagementPacket,
    &mut mlme::topology::Scratch<'_>,
    u64,
) -> core::result::Result<
    super::mt7925_runtime_control::ingress::Routed,
    super::mt7925_runtime_control::ingress::Rejected,
> = |ingress, association, packet, scratch, now| ingress.route(association, packet, scratch, now);
#[used]
static PMF_NOTICE_REPORT: fn(
    &MgmtIngress<'_>,
    &mut super::mt7925_runtime_control::ingress::Notices,
    super::mt7925_runtime_control::ingress::Rejected,
    u64,
) -> DResult<bool> =
    |ingress, notices, rejected, now| ingress.report_rejection(notices, rejected, now);
#[used]
static PMF_NOTICE_JOIN: fn(
    &MgmtIngress<'_>,
    &mut super::mt7925_runtime_control::ingress::Notices,
) -> DResult<()> = |ingress, notices| ingress.join_notices(notices);
struct ManagementEffects;
impl super::mt7925_runtime_control::service::Effects for ManagementEffects {
    fn accepted(&self, _: super::mt7925_runtime_control::ingress::Routed) {}
    fn rejected(&self, _: super::mt7925_runtime_control::ingress::Rejection, _: DResult<bool>) {}
    fn expired(
        &self,
        _: super::mt7925_runtime_control::ba::Inactive,
        _: DResult<Option<super::mt7925_runtime_control::ba::ActionTx>>,
    ) {
    }
}
type ManagementRxService = super::mt7925_runtime_control::service::Service<
    PciFrontend,
    CompositeProfile,
    CompositeFrontend,
    (),
    RfPolicy,
    ManagementEffects,
>;
#[used]
static ALLOCATE_MANAGEMENT_RX: fn(
    Epoch,
    ManagementEffects,
    NonZeroUsize,
) -> Result<ManagementRxService> = ManagementRxService::allocate;
#[used]
static BIND_MANAGEMENT_RX: fn(
    &ManagementRxService,
    Arc<super::mt7925_driver::Port<PciFrontend>>,
    super::production_core::Core<CompositeProfile, CompositeFrontend, ()>,
    WiphyId,
    fn(&mut CompositeFrontend) -> DResult<&mut Shared>,
    super::genl::Publisher,
    NonZeroUsize,
) -> DResult<()> = ManagementRxService::bind;
#[used]
static ENQUEUE_MANAGEMENT_RX: fn(
    &ManagementRxService,
    super::mt7925_rx::ManagementPacket,
) -> core::result::Result<(), super::mt7925_rx::ManagementPacket> = ManagementRxService::enqueue;
#[used]
static ENQUEUE_BA_EXPIRY: fn(
    &ManagementRxService,
    super::mt7925_runtime_control::ba::Inactive,
) -> core::result::Result<
    (),
    super::mt7925_runtime_control::ba::Inactive,
> = ManagementRxService::enqueue_inactive;
#[used]
static JOIN_MANAGEMENT_RX: fn(&ManagementRxService) -> DResult<()> =
    ManagementRxService::close_join;
#[used]
static RX_BA_ACTION: fn(
    &MgmtIngress<'_>,
    &Port<PciFrontend>,
    super::mt7925_runtime_control::ingress::Routed,
    wireless_mac80211::rx_ba::Capabilities,
) -> DResult<super::mt7925_runtime_control::ba::Outcome> =
    |ingress, port, routed, caps| ingress.receive_rx_ba(port, routed, caps);
#[used]
static TAKE_ADMITTED_FRAME: fn(
    super::mt7925_runtime_control::ingress::Routed,
) -> Result<(usize, bool)> =
    |routed| routed.into_admitted(|_, _, frame| (frame.body.len(), frame.proof.is_some()));
#[used]
static ADMITTED_FRAME: fn(
    &super::mt7925_runtime_control::ingress::Routed,
) -> Result<(usize, usize)> = |routed| routed.with_frame(|header, body| (header.len(), body.len()));
#[used]
static REGISTER_PEER: fn(&mut Shared, &Inv<'_>, InterfaceId) -> DResult<()> = Shared::register_peer;
#[used]
static ATTACH_LINK: fn(&mut Shared, InterfaceId, LinkConfig) -> DResult<()> = Shared::attach_link;
#[used]
static REFRESH_LINK: fn(&mut Shared, InterfaceId, LinkConfig) -> DResult<()> = Shared::refresh_link;
#[used]
static QUALIFY_LINK: fn(&mut Shared, &Inv<'_>, InterfaceId, u8, rf::Ticket, u64) -> DResult<()> =
    Shared::qualify_link;
#[used]
static ACTIVATE: fn(&mut Shared, &Inv<'_>, InterfaceId, Activation<InterfaceRoute>) -> DResult<()> =
    Shared::activate;
#[used]
static DEACTIVATE: fn(&mut Shared, InterfaceId, Activation<InterfaceRoute>) -> DResult<()> =
    Shared::deactivate;
#[used]
static QUALIFY_CONTROL: for<'a> fn(
    &Shared,
    &Inv<'_>,
    Target,
    ControlFrame<'a>,
) -> DResult<control_port::Transmit<'a>> = Shared::qualify_control;
#[used]
static ENQUEUE_CONTROL: fn(
    &mut Shared,
    &Inv<'_>,
    Target,
    ControlFrame<'_>,
    control_port::Transmit<'_>,
    CpuPacket,
    pump::Clock,
) -> core::result::Result<
    Option<NonZeroU64>,
    station::Rejected<CpuPacket>,
> = Shared::enqueue_control;
type ControlWork =
    pump::ControlWork<PciFrontend, CompositeProfile, CompositeFrontend, (), Shared, Sink>;
#[used]
static RESERVE_CONTROL: fn(
    &Arc<Pump>,
    &Shared,
    &Inv<'_>,
    wireless_cfg80211::runtime::production::Reservation<'_, '_, super::genl::RequestBuffer>,
) -> DResult<ControlWork> = Pump::reserve_control;
#[used]
static EXECUTE_CONTROL: fn(
    ControlWork,
) -> DResult<wireless_cfg80211::runtime::production::Response> = ControlWork::execute;
#[used]
static RECEIVE: fn(
    &StationOwner,
    &Inv<'_>,
    rx_admission::Link,
    EthernetHeader,
    bool,
) -> DResult<control_port::Delivery> = StationOwner::receive;
#[used]
static CLOSE_STATION: fn(&mut Shared, InterfaceId) -> DResult<()> = Shared::close;
#[used]
static DRAIN: fn(&mut Shared, InterfaceId) -> DResult<Option<Joined>> = Shared::drain;
#[used]
static RETIRE_PEER: fn(&mut Shared, InterfaceId) -> DResult<()> = Shared::retire_peer;
#[used]
static REMOVE: fn(&mut Shared, InterfaceId) -> DResult<KBox<StationOwner>> = Shared::remove;
#[used]
static SEAL_TERMINAL: fn(&Status) -> Result = terminal::Deferred::seal_join;

type RxIngress =
    super::production_rx::Ingress<CompositeProfile, CompositeFrontend, (), RfPolicy, Endpoint>;
#[used]
static RX_INGRESS: fn(
    SharedCore,
    WiphyId,
    super::genl::Publisher,
    fn(&CompositeFrontend) -> dispatch::Result<&Shared>,
    fn(&CompositeFrontend, InterfaceId) -> Option<Arc<super::netdev::Endpoint<Endpoint>>>,
) -> RxIngress = RxIngress::new;
#[used]
static RX_DELIVER: fn(
    &mut RxIngress,
    rx_admission::Link,
    super::mt7925_rx::EthernetBatch,
) -> DResult<super::production_rx::Report> = RxIngress::deliver;
#[used]
static RX_JOIN: fn(&mut RxIngress) -> DResult<()> = RxIngress::join;

#[used]
static RX_RECEIVER_ALLOCATE: fn(Epoch, Diagnostic) -> Result<Arc<RxReceiver>> =
    RxReceiver::allocate;
#[used]
static RX_RECEIVER_BIND: fn(&RxReceiver, RxIngress) -> DResult<()> = RxReceiver::bind;
#[used]
static RX_RECEIVER_CLOSE: fn(&RxReceiver) -> DResult<()> = RxReceiver::close_join;

type Phy = super::production_wiphy::Wiphy<PciFrontend, CompositeProfile, CompositeFrontend, ()>;
#[used]
static RESERVE_PHY: fn(
    &SharedCore,
    Arc<Port<PciFrontend>>,
    Net,
    Published,
    CompositeFrontend,
) -> core::result::Result<Phy, (dispatch::Error, CompositeFrontend)> = Phy::reserve;
#[used]
static PROJECT_PHY: fn(&mut Phy) -> DResult<()> = Phy::project;
#[used]
static PUBLISH_PHY: fn(&mut Phy) -> DResult<()> = Phy::publish;

type Interfaces = super::production_owners::Interfaces<PciFrontend, Endpoint>;
type Create = super::production_owners::Create<PciFrontend, Endpoint>;
type Cleanup = super::production_owners::Cleanup<PciFrontend, Endpoint>;
#[used]
static ALLOCATE_INTERFACES: fn(NonZeroUsize) -> Result<Interfaces> = Interfaces::allocate;
#[used]
static RESERVE_CREATE: fn(
    &mut Interfaces,
    &mut Inv<'_>,
    WiphyId,
    &Published,
    Arc<Port<PciFrontend>>,
    Net,
    dispatch::Socket,
    dispatch::operations::InterfaceConfig<'_>,
) -> DResult<Create> = Interfaces::reserve;
#[used]
static JOIN_CREATE: fn(
    &mut Interfaces,
    &mut Inv<'_>,
    &mut Shared,
    &mut Option<Create>,
    DResult<()>,
) -> DResult<()> = Interfaces::join_create;
#[used]
static ADMIN_UP: fn(&mut Interfaces, &mut Inv<'_>, &mut Shared, InterfaceId, u64) -> DResult<()> =
    Interfaces::up;
#[used]
static ADMIN_DOWN: fn(&mut Interfaces, &mut Inv<'_>, &mut Shared, InterfaceId, u64) -> DResult<()> =
    Interfaces::down;
#[used]
static HOST_DRAINED: fn(
    &mut Interfaces,
    &mut Inv<'_>,
    &Shared,
    InterfaceId,
    bool,
) -> DResult<bool> = Interfaces::host_drained;
#[used]
static ADMIN_CLOSE: fn(
    &mut Interfaces,
    &mut Inv<'_>,
    &mut Shared,
    InterfaceId,
    u64,
) -> DResult<()> = Interfaces::close;
#[used]
static SOCKET_CLOSED: fn(
    &mut Interfaces,
    &mut Inv<'_>,
    &mut Shared,
    dispatch::Socket,
    u64,
) -> DResult<()> = Interfaces::close_socket;
#[used]
static CLOSE_ALL: fn(&mut Interfaces, &mut Inv<'_>, &mut Shared, u64) -> DResult<()> =
    Interfaces::close_all;
#[used]
static TAKE_HOST: fn(&mut Interfaces, InterfaceId) -> DResult<Cleanup> =
    Interfaces::take_host_cleanup;
#[used]
static CLOSE_HOST: fn(&mut Cleanup) = Interfaces::close_host;
#[used]
static JOIN_HOST: fn(
    &mut Interfaces,
    &mut Inv<'_>,
    &Shared,
    &mut Option<Cleanup>,
    bool,
) -> DResult<bool> = Interfaces::join_host_cleanup;
#[used]
static TAKE_RETIRE: fn(&mut Interfaces, &Shared, InterfaceId, bool) -> DResult<Cleanup> =
    Interfaces::take_retirement;
#[used]
static RETIRE_PHYSICAL: unsafe fn(&mut Cleanup) -> Result = Interfaces::retire_physical;
#[used]
static RETIRE_FENCE: unsafe fn(&mut Cleanup) -> Result = Interfaces::release_after_fence;
#[used]
static RETIRE_DEVICE: fn(
    &mut Cleanup,
    &super::mt7925_driver::DeviceRetirement<'_, PciFrontend>,
) -> Result = Interfaces::release_device;
#[used]
static JOIN_RETIRE: fn(
    &mut Interfaces,
    &mut Inv<'_>,
    &mut Shared,
    &mut Option<Cleanup>,
) -> DResult<Option<KBox<StationOwner>>> = Interfaces::finish_retirement;
type Admin = super::production_owners::Admin<CompositeProfile, CompositeFrontend, ()>;
#[used]
static CALLBACK_UP: fn(&Admin, InterfaceId) -> Result =
    <Admin as super::native_netdev::Control>::up;
#[used]
static CALLBACK_DOWN: fn(&Admin, InterfaceId) = <Admin as super::native_netdev::Control>::down;
#[used]
static CALLBACK_DRAINED: fn(&Admin, InterfaceId) =
    <Admin as super::native_netdev::Control>::host_drained;
#[used]
static CALLBACK_RENAMED: fn(&Admin, InterfaceId, [u8; 16]) =
    <Admin as super::native_netdev::Control>::renamed;

// Force compilation of the actual native command owner and its unlocked
// execution path against the same composite types used by the data pump.
use super::{
    genl::{Publisher, RequestBuffer},
    mt7925_production as prod,
    production_core::Execute,
};
use wireless_cfg80211::{
    dispatch::replies,
    runtime::production::{Accepted, Control, Reservation, Response},
};
type MtDevice = prod::Device<PciFrontend, CompositeProfile, CompositeFrontend, (), Sink>;
type MtWork = prod::Work<PciFrontend, CompositeProfile, CompositeFrontend, (), Sink>;
type MtBinding = prod::Binding<PciFrontend, CompositeProfile, CompositeFrontend, (), Sink>;

#[used]
static ALLOCATE_DEVICE: fn(
    Published,
    Arc<Port<PciFrontend>>,
    Net,
    KBox<Shared>,
    prod::Configuration,
) -> Result<KBox<MtDevice>> = MtDevice::allocate;
#[used]
static BIND_DEVICE: fn(
    &mut MtDevice,
    MtBinding,
    WiphyId,
) -> core::result::Result<(), (dispatch::Error, MtBinding)> = MtDevice::bind;
#[used]
static RESERVE_DEVICE: fn(
    &mut MtDevice,
    &mut Inv<'_>,
    Reservation<'_, '_, RequestBuffer>,
) -> DResult<Accepted<MtWork>> = MtDevice::reserve;
#[used]
static EXECUTE_DEVICE: fn(MtWork, Publisher) -> prod::Completion = MtWork::execute;
#[used]
static COMPLETE_DEVICE: fn(
    &mut MtDevice,
    &mut Inv<'_>,
    prod::Completion,
    replies::Encoding<'_>,
) -> DResult<Response> = MtDevice::complete;
#[used]
static CLOSE_SOCKET_DEVICE: fn(&mut MtDevice, &mut Inv<'_>, dispatch::Socket) =
    MtDevice::socket_closed;

type MtLifecycle = prod::Lifecycle<PciFrontend, CompositeProfile, CompositeFrontend, (), Sink>;
#[used]
static DEVICE_CLOSE_HOSTS: fn(&mut MtLifecycle) -> DResult<()> = MtLifecycle::close_hosts;
#[used]
static DEVICE_HOSTS_REMOVED: fn(&MtLifecycle) -> DResult<bool> = MtLifecycle::hosts_removed;
#[used]
static DEVICE_RELEASE_INTERFACES: fn(
    &mut MtLifecycle,
    &super::mt7925_driver::DeviceRetirement<'_, PciFrontend>,
) -> DResult<()> = MtLifecycle::release_interfaces;

type MtLifecycleService =
    prod::LifecycleService<PciFrontend, CompositeProfile, CompositeFrontend, (), Sink>;
#[used]
static ALLOCATE_LIFECYCLE_SERVICE: fn(MtLifecycle) -> Result<Arc<MtLifecycleService>> =
    MtLifecycleService::allocate;
#[used]
static SEAL_LIFECYCLE_SERVICE: fn(&MtLifecycleService, bool) -> DResult<()> =
    MtLifecycleService::seal_join;
#[used]
static RELEASE_LIFECYCLE_SERVICE: fn(
    &MtLifecycleService,
    &super::mt7925_driver::DeviceRetirement<'_, PciFrontend>,
) -> DResult<()> = MtLifecycleService::release_interfaces;

// Compile the concrete owner as an actual member of the shared router.
// The other variant stands only for the type-composition boundary and
// cannot be published by this diagnostic.
use core::num::NonZeroU32;
use wireless_cfg80211::{
    dispatch::{ApState, DiscoveryNetdev, InterfaceState, Limits, LinkTarget, ScanChannel},
    inventory::{InterfaceView, Namespace, Physical},
    runtime::production::{Frontend as SharedFrontend, WiphyReport},
};
impl CompositeFrontend {
    fn mt(&self) -> DResult<&MtDevice> {
        match self {
            Self::Mt(device) => Ok(device),
            Self::Other => Err(dispatch::Error::NO_DEVICE),
        }
    }

    fn mt_mut(&mut self) -> DResult<&mut MtDevice> {
        match self {
            Self::Mt(device) => Ok(device),
            Self::Other => Err(dispatch::Error::NO_DEVICE),
        }
    }
}

impl dispatch::Policy for CompositeFrontend {
    fn discovery_netdev(&self, namespace: Namespace, index: NonZeroU32) -> DiscoveryNetdev {
        self.mt().map_or(DiscoveryNetdev::Missing, |d| {
            d.discovery_netdev(namespace, index)
        })
    }
    fn supports(&self, id: Option<WiphyId>, command: u8) -> bool {
        self.mt().is_ok_and(|d| d.supports(id, command))
    }
    fn limits(&self, id: WiphyId) -> Limits<'_> {
        self.mt()
            .map_or_else(|_| Limits::default(), |d| d.limits(id))
    }
    fn antenna_masks(&self, id: WiphyId) -> Option<replies::AntennaMasks> {
        self.mt().ok()?.antenna_masks(id)
    }
    fn radio_details(&self, id: WiphyId, physical: Physical) -> replies::RadioDetails {
        self.mt().map_or_else(
            |_| replies::RadioDetails::default(),
            |d| d.radio_details(id, physical),
        )
    }
    fn interface_state(&self, id: InterfaceId) -> InterfaceState {
        self.mt()
            .map_or_else(|_| InterfaceState::default(), |d| d.interface_state(id))
    }
    fn ap_state(&self, target: Target, link: LinkTarget) -> ApState {
        self.mt()
            .map_or(ApState::Idle, |d| d.ap_state(target, link))
    }
    fn scan_busy(&self, id: WiphyId) -> bool {
        self.mt().is_ok_and(|d| d.scan_busy(id))
    }
    fn scan_channel(&self, id: InterfaceId, frequency: u32) -> ScanChannel {
        self.mt()
            .map_or(ScanChannel::Unknown, |d| d.scan_channel(id, frequency))
    }
    fn scan_frequencies(&self, id: WiphyId) -> impl Iterator<Item = u32> + '_ {
        self.mt()
            .ok()
            .into_iter()
            .flat_map(move |d| d.scan_frequencies(id))
    }
}
impl Control<CompositeProfile, RequestBuffer> for CompositeFrontend {
    type Work = MtWork;
    type Completion = prod::Completion;
    fn reserve(
        &mut self,
        registry: &mut Inv<'_>,
        request: Reservation<'_, '_, RequestBuffer>,
    ) -> DResult<Accepted<MtWork>> {
        self.mt_mut()?.reserve(registry, request)
    }
    fn complete(
        &mut self,
        registry: &mut Inv<'_>,
        completion: prod::Completion,
        output: replies::Encoding<'_>,
    ) -> DResult<Response> {
        self.mt_mut()?.complete(registry, completion, output)
    }
    fn socket_closed(&mut self, registry: &mut Inv<'_>, socket: dispatch::Socket) {
        if let Ok(device) = self.mt_mut() {
            device.socket_closed(registry, socket);
        }
    }
}
impl SharedFrontend<CompositeProfile, RequestBuffer> for CompositeFrontend {
    fn with_wiphy_report<R>(
        &self,
        consume: impl FnOnce(WiphyReport<'_>) -> DResult<R>,
    ) -> DResult<R> {
        self.mt()?.with_wiphy_report(consume)
    }
    fn interface_report(
        &self,
        view: InterfaceView,
        generation: u32,
    ) -> DResult<replies::Interface<'_>> {
        self.mt()?.interface_report(view, generation)
    }
    fn scan_generation(&self) -> Option<u32> {
        self.mt().ok()?.scan_generation()
    }
    fn next_bss(
        &self,
        view: InterfaceView,
        after: Option<dispatch::bss::Id>,
        now_ms: u64,
    ) -> DResult<Option<replies::ScanResult<'_>>> {
        self.mt()?.next_bss(view, after, now_ms)
    }
    fn close(&mut self, registry: &mut Inv<'_>, id: WiphyId) {
        if let Ok(device) = self.mt_mut() {
            device.close(registry, id);
        }
    }
    fn drained(&self) -> bool {
        self.mt().is_ok_and(SharedFrontend::drained)
    }
}
type MtPublication = prod::Publication<PciFrontend, CompositeProfile, CompositeFrontend, (), Sink>;
#[used]
static RESERVE_PUBLICATION: fn(
    &SharedCore,
    Arc<Port<PciFrontend>>,
    Net,
    Published,
    CompositeFrontend,
    fn(&mut CompositeFrontend) -> DResult<&mut MtDevice>,
) -> core::result::Result<
    MtPublication,
    (dispatch::Error, CompositeFrontend),
> = MtPublication::reserve;
#[used]
static PREPARE_PUBLICATION: fn(
    &mut MtPublication,
    Status,
    NonZeroUsize,
    fn(&mut CompositeFrontend) -> DResult<&mut Shared>,
    Arc<super::native_netdev::Notifier>,
    Arc<dyn super::native_netdev::Control>,
) -> Result = MtPublication::prepare;
#[used]
static PUBLISH_DEVICE: unsafe fn(&mut MtPublication) -> Result = MtPublication::publish;
#[used]
static CLOSE_PUBLICATION: fn(&mut MtPublication) -> Result = MtPublication::close;
#[used]
static FINISH_PUBLICATION: unsafe fn(
    &mut MtPublication,
    &super::mt7925_driver::DeviceRetirement<'_, PciFrontend>,
) -> Result<Option<(CompositeProfile, CompositeFrontend)>> = MtPublication::finish;
#[used]
static REPORT_DEVICE: fn(&MtDevice, InterfaceView, u32) -> DResult<replies::Interface<'_>> =
    MtDevice::interface_report;
#[used]
static DEVICE_UP: fn(&mut MtDevice, &mut Inv<'_>, InterfaceId) -> DResult<()> = MtDevice::up;
#[used]
static DEVICE_DOWN: fn(&mut MtDevice, &mut Inv<'_>, InterfaceId) -> DResult<()> = MtDevice::down;
#[used]
static DEVICE_DRAINED: fn(&mut MtDevice, &mut Inv<'_>, InterfaceId) -> DResult<()> =
    MtDevice::host_drained;

#[used]
static PREPARE_BOOT: fn(
    &mut super::mt7925_driver::Live<'_, PciFrontend>,
    &prod::boot::Boot<'_>,
    &prod::boot::Policy<'_>,
    fn(
        wireless_ieee80211::channel::Channel,
    ) -> Option<wireless_mt7925::host_regulatory::BoardLimit<'static>>,
) -> Result<Initial> = Initial::prepare::<WitnessHost>;

// Compile-only qualification uses externally provided board and firmware
// evidence callbacks. No instance is constructed or registered by this
// module, and neither callback manufactures a publication fence.
struct ScanQualification {
    request: fn(
        wireless_ieee80211::channel::Channel,
        bool,
        u64,
    ) -> DResult<prod::scan_service::Requests>,
    fence: fn(
        &mut super::mt7925_driver::Live<'_, PciFrontend>,
        wireless_mt7925::offchannel::Ticket,
    ) -> Result<bool>,
}

// SAFETY: this is a code-generation witness for a host-supplied physical
// qualification. A real binding must supply the documented evidence.
unsafe impl prod::scan_service::Qualification<PciFrontend> for ScanQualification {
    fn requests(
        &mut self,
        channel: wireless_ieee80211::channel::Channel,
        passive: bool,
        now_ms: u64,
    ) -> DResult<prod::scan_service::Requests> {
        (self.request)(channel, passive, now_ms)
    }

    fn fence(
        &mut self,
        live: &mut super::mt7925_driver::Live<'_, PciFrontend>,
        ticket: wireless_mt7925::offchannel::Ticket,
    ) -> Result<bool> {
        (self.fence)(live, ticket)
    }
}

type ScanService = prod::scan_service::ScanService<
    PciFrontend,
    CompositeProfile,
    CompositeFrontend,
    (),
    Sink,
    ScanQualification,
>;

#[used]
static SCAN_SERVICE: fn(
    SharedCore,
    Arc<Port<PciFrontend>>,
    WiphyId,
    fn(&mut CompositeFrontend) -> DResult<&mut MtDevice>,
    super::genl::Net,
    super::genl::Publisher,
    ScanQualification,
    prod::scan_service::Timing,
    u8,
) -> Result<Arc<ScanService>> = ScanService::allocate;
#[used]
static BIND_SCAN_SERVICE: fn(&Arc<ScanService>, NonZeroUsize, NonZeroUsize) -> Result<()> =
    ScanService::bind;
#[used]
static SEAL_SCAN_SERVICE: fn(&ScanService) -> DResult<()> = ScanService::seal_join;
#[used]
static RETIRE_SCAN_SERVICE: fn(
    &ScanService,
    &super::mt7925_driver::DeviceRetirement<'_, PciFrontend>,
) -> DResult<()> = ScanService::join_retired;
#[used]
static RETIRE_SCAN_CACHE: fn(
    &ScanService,
    &super::mt7925_driver::DeviceRetirement<'_, PciFrontend>,
) -> DResult<()> = ScanService::retire_cache;
#[used]
static RUN_SCAN_SERVICE: fn(Arc<ScanService>) = <ScanService as kernel::workqueue::WorkItem>::run;

// Force compilation of the connection/cache path with the actual retained
// kernel request buffers and the composite family, not a second station.
use prod::connection::{Original, ReleasedConnection, RetiredConnection};
use wireless_cfg80211::{
    dispatch::bss,
    runtime::connection::{DriverCompletion, Selection, Superseded},
};

#[used]
static SELECT_CONNECTION_BSS: fn(
    &mut MtDevice,
    &Original,
    u64,
    fn(&bss::View<'_>) -> bool,
) -> DResult<bss::Hold> = MtDevice::select_bss;
#[used]
static INSPECT_CONNECTION_BSS: fn(
    &mut MtDevice,
    &bss::Hold,
    u64,
    fn(bss::View<'_>) -> DResult<()>,
) -> DResult<()> = MtDevice::with_bss;
#[used]
static RELEASE_CONNECTION_BSS: fn(&mut MtDevice, &mut Option<bss::Hold>) -> DResult<()> =
    MtDevice::release_bss;
#[used]
static BEGIN_CONNECTION: fn(
    &mut MtDevice,
    &Inv<'_>,
    &mut Option<Original>,
    &mut Selection,
    u64,
) -> DResult<mlme::Effect> = MtDevice::begin_connection;
#[used]
static CONTINUE_AUTH: fn(
    &mut MtDevice,
    &Inv<'_>,
    &mut Option<Original>,
    u64,
) -> DResult<(mlme::Effect, Superseded<RequestBuffer>)> = MtDevice::continue_authentication;
#[used]
static ASSOCIATE_CONNECTION: fn(
    &mut MtDevice,
    &Inv<'_>,
    &mut Option<Original>,
    &mlme::topology::Target,
    u64,
) -> DResult<mlme::Effect> = MtDevice::associate;
#[used]
static DRAIN_CONNECTION: unsafe fn(
    &mut MtDevice,
    InterfaceId,
    mlme::Ticket,
    u64,
) -> DResult<RetiredConnection> = MtDevice::connection_drained;
#[used]
static RELEASE_CONNECTION: fn(
    &mut MtDevice,
    &mut Option<RetiredConnection>,
) -> DResult<ReleasedConnection> = MtDevice::release_connection;
#[used]
static COMPLETE_CONNECTION: fn(
    &mut MtDevice,
    InterfaceId,
    mlme::Ticket,
    DriverCompletion,
    u64,
) -> DResult<mlme::Effect> = MtDevice::complete_connection;
#[used]
static CONNECTION_DEADLINE: fn(&mut MtDevice, InterfaceId) -> DResult<Option<(mlme::Ticket, u64)>> =
    MtDevice::connection_deadline;
#[used]
static EXPIRE_CONNECTION: fn(
    &mut MtDevice,
    InterfaceId,
    mlme::Ticket,
    u64,
) -> DResult<mlme::Effect> = MtDevice::expire_connection;
#[used]
static INITIAL_AUTHENTICATION: fn(
    &mut MtDevice,
    &Inv<'_>,
    InterfaceId,
    u64,
) -> DResult<mlme::Effect> = MtDevice::initial_authentication;
#[used]
static ARM_AUTHENTICATION: fn(
    &mut MtDevice,
    InterfaceId,
    mlme::Ticket,
    mlme::Ticket,
) -> DResult<()> = MtDevice::arm_authentication;

type ManagementTransport = prod::connection::ManagementTransport<
    PciFrontend,
    CompositeProfile,
    CompositeFrontend,
    (),
    Sink,
>;
#[used]
static SEND_BA_REPLY: fn(
    &ManagementTransport,
    &mut Option<super::mt7925_runtime_control::ba::ActionTx>,
) -> DResult<()> = ManagementTransport::submit_ba;
#[used]
static MANAGEMENT_TRANSPORT: fn(&MtDevice, InterfaceId) -> DResult<ManagementTransport> =
    MtDevice::management_transport;
#[used]
static SUBMIT_MANAGEMENT: fn(
    &ManagementTransport,
    wireless_mt7925::mac_tx::Link,
    Arc<super::mt7925_netdev::scheduled::Proofs>,
    &mut Option<prod::connection::PreparedManagement>,
) -> DResult<()> = ManagementTransport::submit;
#[used]
static TAKE_MANAGEMENT_EFFECT: fn(&mut MtDevice, InterfaceId) -> DResult<Option<mlme::Effect>> =
    MtDevice::take_management_effect;

#[used]
static RESERVE_NATIVE_PEER: fn(&ManagementTransport) -> DResult<core::num::NonZeroU64> =
    ManagementTransport::reserve_peer_identity;
#[used]
static RETIRE_UNSTARTED_PEER: fn(&ManagementTransport, core::num::NonZeroU64) -> DResult<()> =
    ManagementTransport::retire_unstarted_peer;
#[used]
static PREPARE_NATIVE_PEER: fn(
    &ManagementTransport,
    mlme::Ticket,
    wireless_cfg80211::regulatory::Ticket,
    wireless_mt7925::regulatory::Permit,
) -> DResult<mlme::Effect> = ManagementTransport::prepare_peer;
#[used]
static JOIN_DATA_POLICY: fn(&ManagementTransport, mlme::Ticket) -> DResult<mlme::Effect> =
    ManagementTransport::join_data_policy;
#[used]
static REQUEST_PORT: fn(&ManagementTransport, bool) -> DResult<mlme::Effect> =
    ManagementTransport::request_port;
#[used]
static MARK_AUTHENTICATED: fn(&ManagementTransport, mlme::Ticket) -> DResult<mlme::Effect> =
    ManagementTransport::mark_authenticated;
#[inline(never)]
fn association_bss<'a>(
    registry: &wireless_mt7925::station::Registry,
    target: wireless_mt7925::station::Target,
    selectors: wireless_mt7925::control::Selectors,
    basic: wireless_mt7925::control::BasicBss,
    channel: wireless_mt7925::control::ChannelContext,
    bytes: &'a mut [u8],
    requests: &mut KVVec<wireless_mt7925::control::Request<'a>>,
) -> core::result::Result<(), wireless_mt7925::control::Error> {
    let mut bss = wireless_mt7925::control::Bss::new(target, selectors, bytes)?;
    bss.basic(registry, basic)?;
    bss.channel(channel)?;
    requests
        .push(bss.finish()?, GFP_KERNEL)
        .map_err(|_| wireless_mt7925::control::Error::Storage)
}

#[inline(never)]
fn association_sta<'a>(
    target: wireless_mt7925::station::Target,
    selectors: wireless_mt7925::control::Selectors,
    address: [u8; 6],
    aid: u16,
    phy: wireless_mt7925::control::PeerPhy,
    rates: u16,
    bytes: &'a mut [u8],
    requests: &mut KVVec<wireless_mt7925::control::Request<'a>>,
) -> core::result::Result<(), wireless_mt7925::control::Error> {
    use wireless_mt7925::control;
    let mut sta = control::Sta::new(target, selectors, bytes)?;
    sta.basic(control::BasicStation {
        connection: control::Connection::InfrastructureAp,
        address,
        aid,
        qos: true,
        newly: false,
    })?;
    sta.phy(phy)?;
    sta.rates(phy.band, rates, None)?;
    sta.state(control::StationState::Associated, None)?;
    requests
        .push(sta.finish()?, GFP_KERNEL)
        .map_err(|_| control::Error::Storage)
}

#[used]
static PROGRAM_ASSOCIATION: fn(
    &ManagementTransport,
    mlme::Ticket,
    u8,
    wireless_mt7925::regulatory::Permit,
    wireless_mt7925::control::BasicBss,
    wireless_mt7925::control::PeerPhy,
    u16,
    &mut [[u8; 256]; 2],
) -> DResult<()> = |transport, ticket, link, permit, basic, phy, rates, buffers| {
    use wireless_mt7925::control;
    let [bss_bytes, sta_bytes] = buffers;
    transport.program_association(
        ticket,
        link,
        permit,
        |registry, target, association, requests| {
            let config = registry
                .tx_bss_ref(target.interface())?
                .ok_or(control::Error::Target)?;
            association_bss(
                registry,
                target,
                config.selectors,
                basic,
                permit.channel(),
                bss_bytes,
                requests,
            )?;
            association_sta(
                target,
                config.selectors,
                basic.bssid,
                association.aid.map_or(0, core::num::NonZeroU16::get),
                phy,
                rates,
                sta_bytes,
                requests,
            )
        },
    )
};
#[used]
static PREPARE_MANAGEMENT_AUTH: fn(
    &ManagementTransport,
    mlme::Ticket,
) -> DResult<prod::connection::PreparedManagement> = ManagementTransport::prepare_authentication;
#[used]
static TRANSPORT_QUALIFY_MANAGEMENT: fn(
    &ManagementTransport,
    mlme::ConnectionId,
    wireless_cfg80211::runtime::connection::ManagementProtection,
) -> DResult<()> = ManagementTransport::qualify_management;
#[used]
static PREPARE_MANAGEMENT_ASSOC: fn(
    &ManagementTransport,
    mlme::Ticket,
    mlme::wire::AssocRequest<'_>,
) -> DResult<prod::connection::PreparedManagement> = ManagementTransport::prepare_association;

type Deadline = prod::deadline::DeadlineService<CompositeProfile, CompositeFrontend, (), RfPolicy>;
#[used]
static BIND_DEADLINE: fn(&Arc<Deadline>) -> Result = Deadline::bind;
#[used]
static JOIN_DEADLINE: fn(&Deadline) -> DResult<()> = Deadline::seal_join;
#[used]
static RUN_DEADLINE: fn(Arc<Deadline>) = <Deadline as kernel::workqueue::WorkItem>::run;
#[used]
static NEXT_MANAGEMENT_EFFECT: fn(&MtDevice) -> Option<InterfaceId> =
    MtDevice::next_management_effect;
