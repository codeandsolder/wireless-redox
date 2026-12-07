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
    Mt(KBox<Shared>),
    Other,
}
type SharedCore = Core<CompositeProfile, CompositeFrontend, ()>;

struct Signals;
impl super::production_status::Signals for Signals {
    fn wake(&self) {}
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
struct PciFrontend(Status, Arc<RxReceiver>);

// SAFETY: this is a compile-only frontend, not registered or probed.
// It supplies the same native owner types as the production pump.
unsafe impl Frontend for PciFrontend {
    type Account = Account;
    type Status = Status;
    type Events = Diagnostic;
    type Receive = Arc<RxReceiver>;
    type Other = Diagnostic;
    type Recovery = Diagnostic;

    fn prepare(_: &pci::Device<DeviceCore>, epoch: Epoch) -> Result<Self> {
        Ok(Self(
            terminal::Deferred::allocate(CoreSink::allocate(epoch, Signals)?)?,
            RxReceiver::allocate(epoch, Diagnostic)?,
        ))
    }

    fn limits(&self) -> mt7925_device::Limits {
        Diagnostic.limits()
    }

    fn status(&self) -> Status {
        self.0.clone()
    }

    fn recovery(&self) -> Diagnostic {
        Diagnostic
    }

    fn callbacks(
        &mut self,
        _: &Arc<Stations<Account, Status>>,
    ) -> Result<(Diagnostic, Arc<RxReceiver>, [Diagnostic; 2])> {
        Ok((Diagnostic, self.1.clone(), [Diagnostic, Diagnostic]))
    }

    fn publish(&mut self, _: Arc<Port<Self>>) -> Result {
        Err(ENOTSUPP)
    }

    fn unpublish(&mut self) -> Result {
        self.1
            .close_join()
            .map_err(|error| Error::from_errno(error.linux()))
    }

    fn retire_frontend(&mut self, _: &super::mt7925_driver::DeviceRetirement<'_, Self>) -> Result {
        terminal::Deferred::seal_join(&self.0)
    }
}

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
) -> Result<Shared> = Shared::allocate;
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
