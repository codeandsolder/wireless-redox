// SPDX-License-Identifier: GPL-2.0-only
//! Compile the complete shared-radio/PCI producer with actual portable
//! owner types. The diagnostic module neither registers this driver nor
//! creates a physical device; these function pointers force code generation.

use core::num::NonZeroUsize;
use kernel::{device::Core as DeviceCore, pci, prelude::*, sync::Arc};
use wireless_cfg80211::{endpoint::Activation, inventory::WiphyId, regulatory as rf};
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

type Shared = super::production_station::Datapath<rf::Policy<'static>>;
struct Signals;
impl super::production_status::Signals for Signals {
    fn wake(&self) {}
    fn record(&self, _: Epoch, _: wireless_mt7925::txfree::Record) {}
    fn fault(&self, _: wireless_mt7925::status::Error) {}
    fn lost(&self, _: wireless_cfg80211::dispatch::Error) {}
}
type CoreSink = super::production_status::CoreSink<Shared, (), rf::Policy<'static>, Signals>;
type Sink = Arc<CoreSink>;
type Status = Arc<terminal::Deferred<Sink>>;
type RxReceiver =
    super::production_rx::Receiver<Shared, (), rf::Policy<'static>, Endpoint, Diagnostic>;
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
type Pump = pump::Pump<PciFrontend, Shared, (), Sink>;
type Endpoint = pump::EndpointTx<PciFrontend, Shared, (), Sink>;

#[used]
static ALLOCATE: fn(
    Core<Published, Shared, ()>,
    WiphyId,
    Arc<Port<PciFrontend>>,
    Status,
    NonZeroUsize,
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
    Core<Published, Shared, ()>,
    WiphyId,
    super::genl::Publisher,
    fn(&mut Shared) -> &mut Shared,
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
type Inv<'a> = Registry<'a, Published>;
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
    &mut Option<Rf<rf::Policy<'static>>>,
    Policy,
    NonZeroUsize,
    NonZeroUsize,
    NonZeroUsize,
    NonZeroUsize,
) -> Result<Shared> = Shared::allocate;
#[used]
static INSERT: fn(&mut Shared, KBox<StationOwner>) -> core::result::Result<(), KBox<StationOwner>> =
    Shared::insert;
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

type RxIngress = super::production_rx::Ingress<Shared, (), rf::Policy<'static>, Endpoint>;
#[used]
static RX_INGRESS: fn(
    Core<Published, Shared, ()>,
    WiphyId,
    super::genl::Publisher,
    fn(&Shared) -> &Shared,
    fn(&Shared, InterfaceId) -> Option<Arc<super::netdev::Endpoint<Endpoint>>>,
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
