// SPDX-License-Identifier: GPL-2.0-only
//! Compile the native Linux adapter as its own target-kernel object.
//! The diagnostic deliberately performs no device access.

const __LOG_PREFIX: &[u8] = b"wireless_mt7925_probe\0";

#[allow(
    dead_code,
    reason = "compile-only shared kernel streaming qualification"
)]
#[path = "../adapter/streaming.rs"]
mod streaming;

#[allow(dead_code, reason = "compile-only shared netdev skb qualification")]
#[path = "../adapter/host_skb.rs"]
mod host_skb;

#[allow(dead_code, reason = "compile-only native netdev qualification")]
#[path = "../adapter/netdev.rs"]
mod netdev;

#[allow(dead_code, reason = "compile-only shared IRQ-lock qualification")]
#[path = "../adapter/irq_lock.rs"]
mod irq_lock;

#[allow(dead_code, reason = "compile-only shared MMIO qualification")]
#[path = "../adapter/mmio_region.rs"]
mod mmio_region;

#[allow(dead_code, reason = "compile-only MT7925 Linux DMA qualification")]
#[path = "../adapter/mt7925.rs"]
mod mt7925;

#[allow(dead_code, reason = "compile-only MT7925 MCU mailbox qualification")]
#[path = "../adapter/mt7925_inbox.rs"]
mod mt7925_inbox;

#[allow(dead_code, reason = "compile-only MT7925 IRQ worker qualification")]
#[path = "../adapter/mt7925_irq.rs"]
mod mt7925_irq;

#[allow(
    dead_code,
    reason = "compile-only MT7925 WFDMA worker service qualification"
)]
#[path = "../adapter/mt7925_service.rs"]
mod mt7925_service;

#[allow(dead_code, reason = "compile-only MT7925 CQM ownership qualification")]
#[path = "../adapter/mt7925_cqm.rs"]
mod mt7925_cqm;
#[allow(
    dead_code,
    reason = "compile-only MT7925 off-channel ownership qualification"
)]
#[path = "../adapter/mt7925_offchannel.rs"]
mod mt7925_offchannel;

#[allow(dead_code, reason = "compile-only MT7925 PCI resource qualification")]
#[path = "../adapter/mt7925_pci.rs"]
mod mt7925_pci;

#[allow(
    dead_code,
    reason = "compile-only MT7925 startup composition qualification"
)]
#[path = "../adapter/mt7925_setup.rs"]
mod mt7925_setup;

#[allow(dead_code, reason = "compile-only MT7925 TX token qualification")]
#[path = "../adapter/mt7925_tx.rs"]
mod mt7925_tx;

#[allow(dead_code, reason = "compile-only MT7925 MAC descriptor qualification")]
#[path = "../adapter/mt7925_mac.rs"]
mod mt7925_mac;

#[allow(
    dead_code,
    reason = "compile-only MT7925 station TX status qualification"
)]
#[path = "../adapter/mt7925_status.rs"]
mod mt7925_status;

#[allow(
    dead_code,
    reason = "compile-only MT7925 RX MAC ownership qualification"
)]
#[path = "../adapter/mt7925_rx.rs"]
mod mt7925_rx;

#[allow(
    dead_code,
    reason = "compile-only MT7925 station lifecycle qualification"
)]
#[path = "../adapter/mt7925_station.rs"]
mod mt7925_station;

#[allow(
    dead_code,
    reason = "compile-only shared firmware ownership qualification"
)]
#[path = "../adapter/firmware_blob.rs"]
mod firmware_blob;

#[allow(
    dead_code,
    reason = "compile-only MT7925 complete binding lifecycle qualification"
)]
#[path = "../adapter/mt7925_device.rs"]
mod mt7925_device;

#[allow(dead_code, reason = "compile-only PCI driver entry qualification")]
#[path = "../adapter/mt7925_driver.rs"]
mod mt7925_driver;

// Retain actual concrete function bodies in the target object. These
// diagnostic callbacks are not a production MAC and are never invoked.
mod lifecycle_check {
    use super::{
        mt7925::ReceiveSink, mt7925_association, mt7925_cqm, mt7925_device, mt7925_driver,
        mt7925_inbox, mt7925_irq, mt7925_mac, mt7925_offchannel, mt7925_rx, mt7925_service,
        mt7925_setup, mt7925_station, mt7925_status, streaming,
    };
    use kernel::{device::Core, pci, prelude::*};
    use wireless_mt7925::{
        control, cqm, mac_rx, offchannel,
        pci::RingKind,
        regulatory,
        rx::{Frame, PacketKind},
        rx_normalize,
        session::{Epoch, Event},
        station, status, token, tx,
        txfree::Record,
    };

    pub(super) struct Diagnostic;

    impl mt7925_status::Delivery<()> for Diagnostic {
        fn complete(&self, _: mt7925_status::Retired<()>, _: mt7925_status::Evidence) {}
        fn canceled(&self, _: mt7925_mac::Packet<()>) {}
        fn record(&self, _: Epoch, _: Record) {}
        fn fault(&self, _: status::Error) {}
    }
    impl mt7925_service::Recovery for Diagnostic {
        fn fault(&self, _: mt7925_irq::Fault) {}
    }
    impl mt7925_inbox::Events for Diagnostic {
        fn event(&mut self, _: Event<'_>) -> Result {
            Err(ENOTSUPP)
        }
    }
    impl mt7925_offchannel::Observer for Diagnostic {
        fn offchannel(&mut self, _: offchannel::Notice) -> Result {
            Err(ENOTSUPP)
        }
    }
    impl mt7925_cqm::Observer for Diagnostic {
        fn cqm(&mut self, _: cqm::Notice) -> Result {
            Err(ENOTSUPP)
        }
    }
    impl ReceiveSink for Diagnostic {
        fn discontinuity(&mut self, _: Epoch, _: RingKind) {}
        fn frame(
            &mut self,
            _: Epoch,
            _: RingKind,
            _: PacketKind,
            _: &mut Frame<'_, streaming::CpuPacket>,
        ) -> Result {
            Err(ENOTSUPP)
        }
    }
    impl mt7925_association::Delivery for Diagnostic {
        fn data(&self, _: wireless_mt7925::rx_admission::Link, _: mt7925_rx::EthernetBatch) {}
        fn non_data(
            &self,
            _: Epoch,
            _: rx_normalize::Frame<'_, '_, streaming::CpuPacket>,
        ) -> Result {
            Ok(())
        }
        fn rejected(&self, _: Epoch, _: mt7925_rx::ReceiveError) {}
        fn malformed(&self, _: Epoch, _: PacketKind, _: mac_rx::Error) {}
        fn discarded(
            &self,
            _: wireless_mt7925::rx_admission::Link,
            _: wireless_mac80211::reorder::Discard,
        ) {
        }
        fn inactive(
            &self,
            _: core::num::NonZeroU64,
            _: wireless_mac80211::rx_ba::Agreement,
            _: core::result::Result<
                wireless_mt7925::rx_dispatch::peer::LaneTicket,
                wireless_mt7925::rx_dispatch::peer::Error,
            >,
        ) {
        }
    }

    // SAFETY: these callbacks are compile-only and cannot publish an
    // upper frontend. The registration pointer below is never invoked.
    unsafe impl mt7925_driver::Frontend for Diagnostic {
        type Account = ();
        type Status = Self;
        type Events = Self;
        type Receive = Self;
        type Other = Self;
        type Recovery = Self;

        fn prepare(pdev: &pci::Device<Core>, _: Epoch) -> Result<Self> {
            if wireless_mt7925::pci::matches(pdev.vendor_id().as_raw(), pdev.device_id()) {
                Ok(Self)
            } else {
                Err(ENODEV)
            }
        }
        fn limits(&self) -> mt7925_device::Limits {
            use core::num::{NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize};
            // Diagnostic policy is not a production default.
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
                mailbox_records: const { NonZeroUsize::new(64).unwrap() },
                poll_budget: const { NonZeroUsize::new(64).unwrap() },
            }
        }
        fn status(&self) -> Self {
            Self
        }
        fn recovery(&self) -> Self {
            Self
        }
        fn callbacks(
            &mut self,
            _: &kernel::sync::Arc<mt7925_station::Stations<(), Self>>,
        ) -> Result<(Self, Self, [Self; 2])> {
            Ok((Self, Self, [Self, Self]))
        }
        fn publish(&mut self, port: kernel::sync::Arc<mt7925_driver::Port<Self>>) -> Result {
            // Exercise the real gated live borrow without registering any
            // actual upper interface. This module never invokes REGISTER_PCI.
            port.with_live(|live| live.context.ready_for(port.epoch()))?
                .then_some(())
                .ok_or(EPIPE)
        }
        fn unpublish(&mut self) {}
    }

    type PciDriver = mt7925_driver::Driver<Diagnostic>;
    type PciRegistration =
        core::pin::Pin<KBox<kernel::driver::Registration<pci::Adapter<PciDriver>>>>;

    #[used]
    static REGISTER_PCI: unsafe fn(&'static CStr, &'static ThisModule) -> Result<PciRegistration> =
        mt7925_driver::register::<Diagnostic>;

    #[used]
    static PCI_PROBE: fn(&pci::Device<Core>, &()) -> Result<core::pin::Pin<KBox<PciDriver>>> =
        <PciDriver as pci::Driver>::probe;

    #[used]
    static PCI_UNBIND: fn(&pci::Device<Core>, core::pin::Pin<&PciDriver>) =
        <PciDriver as pci::Driver>::unbind;

    type Binding =
        mt7925_device::Binding<(), Diagnostic, Diagnostic, Diagnostic, Diagnostic, Diagnostic>;
    type Live<'a> =
        mt7925_device::Live<'a, (), Diagnostic, Diagnostic, Diagnostic, Diagnostic, Diagnostic>;

    unsafe fn prepare(
        pdev: &pci::Device<Core>,
        epoch: Epoch,
        limits: mt7925_device::Limits,
    ) -> core::result::Result<Binding, mt7925_device::Failure> {
        // SAFETY: this diagnostic only instantiates the function; a caller
        // would need the same exclusive binding/fence as Binding::prepare.
        unsafe {
            Binding::prepare(pdev, epoch, limits, Diagnostic, Diagnostic, |_| {
                Ok((Diagnostic, Diagnostic, [Diagnostic, Diagnostic]))
            })
        }
    }

    #[used]
    static PREPARE: unsafe fn(
        &pci::Device<Core>,
        Epoch,
        mt7925_device::Limits,
    ) -> core::result::Result<Binding, mt7925_device::Failure> = prepare;
    #[used]
    static START: unsafe fn(
        &mut Binding,
        &pci::Device<Core>,
    ) -> core::result::Result<(), mt7925_device::OperationFailure> = Binding::start_locked;
    #[used]
    static LIVE: for<'a> fn(&'a mut Binding) -> Option<Live<'a>> = Binding::live;
    #[used]
    static RETIRE: unsafe fn(
        &mut Binding,
        &pci::Device<Core>,
    ) -> core::result::Result<(), mt7925_device::OperationFailure> = Binding::retire_locked;
    fn apply_regulatory(
        live: &mut Live<'_>,
        policy: regulatory::Policy<'_>,
    ) -> core::result::Result<regulatory::Generation, mt7925_setup::Failure> {
        let ticket = live
            .context
            .host_gate()
            .revoke()
            .ok_or(mt7925_setup::Failure::Kernel(EOVERFLOW))?;
        live.context.apply_regulatory(live.engine, ticket, policy)
    }

    fn program_station(
        live: &mut Live<'_>,
        ticket: station::Ticket,
        requests: &[control::Request<'_>],
        permit: Option<regulatory::Permit>,
    ) -> core::result::Result<(), mt7925_station::Failure> {
        live.stations
            .program(live.context, live.engine, ticket, requests, permit)
    }

    fn stage_mac(
        live: &Live<'_>,
        packet: mt7925_mac::Packet<()>,
        policy: mt7925_status::ReportPolicy,
        key: Option<wireless_mac80211::rx_security::Identity>,
        grants: &[wireless_mt7925::tx_admission::Grant],
    ) -> core::result::Result<token::Ticket, mt7925_mac::SubmitFailure<()>> {
        live.stage_mac(packet, policy, key, grants)
    }

    fn publish(live: &Live<'_>) -> core::result::Result<usize, tx::Error<Error>> {
        live.publish_tx()
    }

    unsafe fn suspend(live: &mut Live<'_>) -> core::result::Result<(), mt7925_setup::Failure> {
        // SAFETY: the caller must satisfy Context::suspend's operation gate and fence.
        unsafe { live.context.suspend(live.engine, live.registered) }
    }

    unsafe fn resume(live: &mut Live<'_>) -> core::result::Result<(), mt7925_setup::Failure> {
        // SAFETY: the caller must satisfy Context::resume's operation gate and fence.
        unsafe { live.context.resume(live.engine, live.registered) }
    }

    #[used]
    static RESERVE_PEER: fn(
        &Live<'_>,
    ) -> core::result::Result<
        core::num::NonZeroU64,
        mt7925_association::Failure,
    > = |live| live.association.reserve_peer();
    #[used]
    static ATTACH: fn(
        &Live<'_>,
        wireless_mt7925::rx_admission::Link,
        wireless_mt7925::rx_admission::Policy,
    ) -> core::result::Result<(), mt7925_association::Failure> =
        |live, link, policy| live.association.attach(link, policy);
    #[used]
    static CLOSE_LINK: fn(
        &Live<'_>,
        status::Station,
    ) -> core::result::Result<(), mt7925_device::Failure> =
        |live, station| live.close_link(station);
    #[used]
    static ACTIVATE_LINK: unsafe fn(
        &Live<'_>,
        status::Station,
    ) -> core::result::Result<
        wireless_mt7925::rx_admission::Link,
        mt7925_device::Failure,
    > = activate_link;
    unsafe fn activate_link(
        live: &Live<'_>,
        station: status::Station,
    ) -> core::result::Result<wireless_mt7925::rx_admission::Link, mt7925_device::Failure> {
        // SAFETY: the diagnostic only instantiates the function; a caller
        // must supply the original physical old-event fence.
        unsafe { live.activate_link_after_fence(station) }
    }
    #[used]
    static ATTACH_GROUP: fn(
        &Live<'_>,
        status::Station,
    ) -> core::result::Result<(), mt7925_association::Failure> =
        |live, interface| live.association.attach_local_group(interface);
    #[used]
    static TAKE_GROUP: fn(
        &Live<'_>,
        status::Station,
    ) -> core::result::Result<
        mt7925_association::LocalLease,
        mt7925_association::Failure,
    > = |live, interface| live.association.take_local_group(interface);
    #[used]
    static RESTORE_GROUP: fn(
        &Live<'_>,
        mt7925_association::LocalLease,
    ) -> core::result::Result<(), mt7925_association::LocalLease> =
        |live, lease| live.association.restore_local_group(lease);
    #[used]
    static PROGRAM_GROUP: fn(
        &Live<'_>,
        &mut mt7925_association::LocalLease,
        wireless_mac80211::rx_security::Operation,
        wireless_mt7925::key::Binding,
    ) -> core::result::Result<(), mt7925_device::Failure> =
        |live, lease, operation, binding| live.program_local_group_key(lease, operation, binding);
    #[used]
    static RETIRE_GROUP: fn(
        &Live<'_>,
        status::Station,
    ) -> core::result::Result<(), mt7925_association::Failure> =
        |live, interface| live.association.retire_local_group(interface);
    #[used]
    static TAKE_KEY: fn(
        &Live<'_>,
        wireless_mac80211::rx_security::Scope,
    ) -> core::result::Result<
        mt7925_association::Lease,
        mt7925_association::Failure,
    > = |live, scope| live.association.take_key(scope);
    #[used]
    static RESTORE_KEY: fn(
        &Live<'_>,
        mt7925_association::Lease,
    ) -> core::result::Result<(), mt7925_association::Lease> =
        |live, lease| live.association.restore_key(lease);
    #[used]
    static PROGRAM_KEY: fn(
        &Live<'_>,
        &mut mt7925_association::Lease,
        wireless_mac80211::rx_security::Operation,
        &[wireless_mt7925::key::Binding],
    ) -> core::result::Result<(), mt7925_device::Failure> =
        |live, lease, operation, bindings| live.program_association_key(lease, operation, bindings);
    #[used]
    static CLOSE_BA: fn(
        &Live<'_>,
        core::num::NonZeroU64,
        wireless_ieee80211::qos::Tid,
    ) -> core::result::Result<
        wireless_mt7925::rx_dispatch::peer::LaneTicket,
        mt7925_association::Failure,
    > = |live, peer, tid| live.association.close_ba(peer, tid);
    #[used]
    static SETUP_BA: fn(
        &Live<'_>,
        wireless_mt7925::rx_dispatch::peer::LaneTicket,
        wireless_mac80211::rx_ba::Agreement,
        &[control::BaLink],
    ) -> core::result::Result<(), mt7925_device::Failure> =
        |live, ticket, agreement, links| live.setup_rx_ba(ticket, agreement, links);
    #[used]
    static STOP_BA: fn(
        &Live<'_>,
        wireless_mt7925::rx_dispatch::peer::LaneTicket,
        wireless_mac80211::rx_ba::Agreement,
        &[control::BaLink],
    ) -> core::result::Result<(), mt7925_device::Failure> =
        |live, ticket, agreement, links| live.stop_rx_ba(ticket, agreement, links);
    #[used]
    static DETACH: fn(
        &Live<'_>,
        status::Station,
    ) -> core::result::Result<(), mt7925_association::Failure> =
        |live, station| live.association.detach(station);
    #[used]
    static RETIRE_PEER: fn(
        &Live<'_>,
        core::num::NonZeroU64,
    ) -> core::result::Result<(), mt7925_association::Failure> =
        |live, peer| live.association.retire_peer(peer);

    #[used]
    static REGULATORY: fn(
        &mut Live<'_>,
        regulatory::Policy<'_>,
    )
        -> core::result::Result<regulatory::Generation, mt7925_setup::Failure> = apply_regulatory;
    #[used]
    static STATION: fn(
        &mut Live<'_>,
        station::Ticket,
        &[control::Request<'_>],
        Option<regulatory::Permit>,
    ) -> core::result::Result<(), mt7925_station::Failure> = program_station;
    #[used]
    static STAGE_MAC: fn(
        &Live<'_>,
        mt7925_mac::Packet<()>,
        mt7925_status::ReportPolicy,
        Option<wireless_mac80211::rx_security::Identity>,
        &[wireless_mt7925::tx_admission::Grant],
    )
        -> core::result::Result<token::Ticket, mt7925_mac::SubmitFailure<()>> = stage_mac;
    #[used]
    static CANCEL_TX: fn(
        &Live<'_>,
    ) -> core::result::Result<
        Option<mt7925_mac::Packet<()>>,
        mt7925_mac::SubmitFailure<()>,
    > = |live| live.cancel_tx();
    #[used]
    static PUBLISH: fn(&Live<'_>) -> core::result::Result<usize, tx::Error<Error>> = publish;
    #[used]
    static SUSPEND: unsafe fn(&mut Live<'_>) -> core::result::Result<(), mt7925_setup::Failure> =
        suspend;
    #[used]
    static RESUME: unsafe fn(&mut Live<'_>) -> core::result::Result<(), mt7925_setup::Failure> =
        resume;
}

#[allow(dead_code, reason = "compile-only native association qualification")]
#[path = "../adapter/mt7925_association.rs"]
mod mt7925_association;

#[allow(dead_code, reason = "compile-only native netdev TX qualification")]
#[path = "../adapter/mt7925_netdev.rs"]
mod mt7925_netdev;

mod netdev_check {
    use super::{
        lifecycle_check::Diagnostic,
        mt7925_driver::{Live, Port},
        mt7925_netdev::{NativeTx, Selection, Selector},
        mt7925_rx::EthernetBatch,
        netdev,
        streaming::CpuPacket,
    };
    use core::{
        num::{NonZeroU64, NonZeroUsize},
        ptr::NonNull,
    };
    use kernel::{prelude::*, sync::Arc};
    use wireless_cfg80211::endpoint::Activation;
    use wireless_mt7925::tx_admission::InterfaceRoute;

    // Compile-only selector uses a supplied real descriptor policy. No
    // diagnostic callback is registered or invoked.
    struct Policy {
        station: wireless_mt7925::status::Station,
        request: wireless_mt7925::mac_tx::Request,
        grants: Arc<KVVec<wireless_mt7925::tx_admission::Grant>>,
    }

    // SAFETY: this diagnostic selector does not perform native operations.
    unsafe impl Selector<Diagnostic> for Policy {
        fn select(
            &self,
            _: &Live<'_, Diagnostic>,
            _: InterfaceRoute,
            _: &CpuPacket,
        ) -> Result<Selection<()>> {
            Ok(Selection {
                station: self.station,
                request: self.request,
                key: None,
                grants: self.grants.clone(),
                account: (),
            })
        }
    }

    type Consumer = NativeTx<Diagnostic, Policy>;
    type Endpoint = netdev::Registered<Consumer>;

    unsafe fn register(
        radio: NonNull<c_void>,
        mac: [u8; 6],
        id: NonZeroU64,
        capacity: NonZeroUsize,
        port: Arc<Port<Diagnostic>>,
        policy: Policy,
    ) -> Result<Endpoint> {
        // SAFETY: this diagnostic instantiates but never invokes the
        // registration path; a real caller supplies the live wiphy.
        unsafe {
            netdev::Registered::register(
                radio,
                kernel::c_str!("wlan%d"),
                mac,
                netdev::Role::Station,
                id,
                capacity,
                capacity,
                NativeTx::new(port, policy),
            )
        }
    }

    #[used]
    static REGISTER: unsafe fn(
        NonNull<c_void>,
        [u8; 6],
        NonZeroU64,
        NonZeroUsize,
        Arc<Port<Diagnostic>>,
        Policy,
    ) -> Result<Endpoint> = register;

    #[used]
    static HANDLE: fn(&Endpoint) -> Arc<netdev::Endpoint<Consumer>> = Endpoint::endpoint;

    #[used]
    static ACTIVATE: fn(
        &netdev::Endpoint<Consumer>,
        InterfaceRoute,
    ) -> Result<Activation<InterfaceRoute>> = netdev::Endpoint::activate;

    #[used]
    static RECEIVE: fn(
        EthernetBatch,
        &netdev::Endpoint<Consumer>,
        Activation<InterfaceRoute>,
    ) -> Result<usize> = EthernetBatch::deliver_to::<Consumer>;

    #[used]
    static DEACTIVATE: fn(&netdev::Endpoint<Consumer>) = netdev::Endpoint::deactivate;

    #[used]
    static UNREGISTER: fn(Endpoint) = core::mem::drop;
}

#[allow(dead_code, reason = "compile-only native wiphy qualification")]
#[path = "../adapter/wiphy.rs"]
mod wiphy;

mod wiphy_check;

#[allow(dead_code, reason = "compile-only native MT7925 scan execution")]
#[path = "../adapter/mt7925_scan.rs"]
mod mt7925_scan;

mod scan_check {
    use super::{
        lifecycle_check::Diagnostic, mt7925_driver::Live, mt7925_scan, mt7925_setup, wiphy,
    };
    use kernel::prelude::*;
    use wireless_mt7925::offchannel::ScanTarget;
    type Session = mt7925_scan::Session;
    type Native<'a> = Live<'a, Diagnostic>;

    #[used]
    static PREPARE: fn(
        &Native<'_>,
        wireless_cfg80211::scan::Ticket,
        ScanTarget,
        wiphy::ScanInput,
    ) -> Result<Session> = Session::prepare::<Diagnostic>;
    #[used]
    static START: fn(
        &mut Session,
        &mut Native<'_>,
    ) -> core::result::Result<(), mt7925_setup::Failure> = Session::start::<Diagnostic>;
    #[used]
    static STOP: fn(&mut Session, &Native<'_>) -> core::result::Result<(), mt7925_setup::Failure> =
        Session::stop::<Diagnostic>;
    #[used]
    static OBSERVE: fn(&Session, u8) -> Result<kernel::sync::Arc<mt7925_scan::Observation>> =
        Session::observation;
    #[used]
    static REPORT: fn(
        &mt7925_scan::Observation,
        &wiphy::Controller<super::wiphy_check::Policy>,
        wireless_mt7925::session::Epoch,
        &wireless_mt7925::rx_normalize::Frame<'_, '_, super::streaming::CpuPacket>,
    ) -> Result = mt7925_scan::Observation::report;
    #[used]
    static STATE: fn(&Session, &Native<'_>) -> mt7925_scan::State = Session::state::<Diagnostic>;
    #[used]
    static ABORT: fn(&mut Session) = Session::abort;
    #[used]
    static RELEASE: unsafe fn(
        &mut Session,
        &Native<'_>,
    ) -> core::result::Result<(), mt7925_setup::Failure> = Session::release::<Diagnostic>;
}

#[allow(dead_code, reason = "compile-only native boot-derived wiphy profile")]
#[path = "../adapter/mt7925_wiphy.rs"]
mod mt7925_wiphy;

#[allow(
    dead_code,
    reason = "compile-only native regulatory worker qualification"
)]
#[path = "../adapter/mt7925_regulatory.rs"]
mod mt7925_regulatory;

mod profile_check {
    use super::{
        lifecycle_check::Diagnostic,
        mt7925_driver::{Live, Port},
        mt7925_regulatory::{self, Upper},
        mt7925_wiphy, wiphy,
    };
    use core::num::NonZeroU64;
    use kernel::{prelude::*, sync::Arc};
    use wireless_cfg80211::scan::Ticket as ScanTicket;
    use wireless_ieee80211::channel::Channel;
    use wireless_mt7925::{
        host_regulatory::{BoardLimit, Domain},
        profile::Limits,
        regulatory_gate::{Gate, Ticket},
    };

    struct Policy {
        drained: Result<bool>,
        domain: Result<Domain>,
        board: Option<BoardLimit<'static>>,
    }

    // SAFETY: compile-only policy receives runtime inputs to instantiate
    // both branches. The diagnostic registration is never called.
    unsafe impl Upper<Diagnostic> for Policy {
        fn scan(&self, _: ScanTicket, _: wiphy::Interface, _: wiphy::ScanInput) -> Result {
            Err(ENOTSUPP)
        }
        fn abort(&self, _: ScanTicket) {}
        fn revoked(&self) {}
        fn drain(&self, _: &mut Live<'_, Diagnostic>) -> Result<bool> {
            self.drained
        }
        fn domain(&self, _: &Live<'_, Diagnostic>, _: &wiphy::RegulatoryChange) -> Result<Domain> {
            self.domain
        }
        fn board(&self, _: Channel) -> Option<BoardLimit<'_>> {
            self.board
        }
        fn result(&self, _: &Gate, _: Ticket, _: mt7925_regulatory::Outcome) {}
        fn join(&self) {}
    }
    type Radio = mt7925_wiphy::Radio<Diagnostic, Policy>;
    unsafe fn register(
        port: Arc<Port<Diagnostic>>,
        limits: Limits,
        drain_ms: NonZeroU64,
        policy: Policy,
    ) -> Result<Radio> {
        // SAFETY: compile-only diagnostic never invokes registration.
        unsafe { Radio::register(port, limits, policy, drain_ms) }
    }
    #[used]
    static REGISTER: unsafe fn(Arc<Port<Diagnostic>>, Limits, NonZeroU64, Policy) -> Result<Radio> =
        register;
    #[used]
    static UNREGISTER: fn(Radio) = core::mem::drop;
}
