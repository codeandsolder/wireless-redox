// SPDX-License-Identifier: GPL-2.0-only
//! Compile the native Linux adapter as its own target-kernel object.
//! The diagnostic deliberately performs no device access.

// Kernel in-place initialization expands recursively over the original owner fields.
#![recursion_limit = "256"]

const __LOG_PREFIX: &[u8] = b"wireless_mt7925_probe\0";

#[allow(dead_code, reason = "compile-only shared kernel crypto qualification")]
#[path = "../adapter/crypto.rs"]
mod crypto;
#[allow(
    dead_code,
    reason = "compile-only shared kernel streaming qualification"
)]
#[path = "../adapter/streaming.rs"]
mod streaming;

#[allow(dead_code, reason = "compile-only shared netdev skb qualification")]
#[path = "../adapter/host_skb.rs"]
mod host_skb;
#[allow(
    dead_code,
    reason = "compile-only native shared runtime allocation qualification"
)]
#[path = "../adapter/wireless_core.rs"]
mod wireless_core;

#[allow(
    dead_code,
    reason = "compile-only shared native station skb gate qualification"
)]
#[path = "../adapter/native_station_tx.rs"]
mod native_station_tx;

type NativeGate<'a, 'i, 'r> = native_station_tx::Gate<
    'a,
    'i,
    'r,
    wireless_cfg80211::inventory::Profile<'static>,
    wireless_cfg80211::regulatory::Policy<'static>,
>;
type NativeLink<'a> =
    wireless_cfg80211::runtime::station::TxLink<'a, wireless_mac80211::rx_security::Keys<[u8; 16]>>;

#[used]
static NATIVE_ENQUEUE: fn(
    &mut NativeGate<'_, '_, '_>,
    &NativeLink<'_>,
    wireless_mac80211::runtime::tx::Route,
    host_skb::HostSkb,
) -> core::result::Result<
    (),
    wireless_cfg80211::runtime::station::Rejected<host_skb::HostSkb>,
> = native_station_tx::enqueue;

#[used]
static NATIVE_ENQUEUE_CONTROL: fn(
    &mut NativeGate<'_, '_, '_>,
    &NativeLink<'_>,
    &wireless_cfg80211::runtime::control_port::Transmit<'_>,
    host_skb::HostSkb,
    Option<core::num::NonZeroU64>,
) -> core::result::Result<
    (),
    wireless_cfg80211::runtime::station::Rejected<host_skb::HostSkb>,
> = native_station_tx::enqueue_control;

#[used]
static NATIVE_RESERVE: fn(
    &mut NativeGate<'_, '_, '_>,
    &NativeLink<'_>,
    wireless_mac80211::tx_scheduler::QueueId,
    fn(&host_skb::HostSkb) -> u32,
    &mut Option<wireless_mac80211::runtime::tx::Reserved<host_skb::HostSkb>>,
) -> wireless_cfg80211::dispatch::Result<
    wireless_cfg80211::runtime::station::Publication,
> = native_station_tx::reserve;

#[used]
static NATIVE_CONTROL_SKB: fn(
    &wireless_cfg80211::runtime::control_port::Transmit<'_>,
) -> kernel::error::Result<host_skb::HostSkb> = host_skb::HostSkb::control;

#[used]
static NATIVE_SKB_HEADER: fn(
    &host_skb::HostSkb,
) -> Option<wireless_ieee80211::msdu::EthernetHeader> = host_skb::HostSkb::header;

#[used]
static NATIVE_RADIO_ALLOCATE: fn(
    core::num::NonZeroU64,
    wireless_mac80211::tx_scheduler::Policy,
    (usize, usize, usize),
)
    -> kernel::error::Result<wireless_core::Radio<host_skb::HostSkb>> =
    wireless_core::radio::<host_skb::HostSkb>;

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
        session::Epoch,
        station, status, token,
        transport::Observation,
        tx,
        txfree::Record,
    };

    pub(super) struct Diagnostic;

    impl<T: Send + 'static> mt7925_status::Delivery<T> for Diagnostic {
        fn complete(&self, _: mt7925_status::Retired<T>, _: mt7925_status::Evidence) {}
        fn canceled(&self, _: mt7925_mac::Packet<T>) {}
        fn credit(&self) {}
        fn record(&self, _: Epoch, _: Record) {}
        fn fault(&self, _: status::Error) {}
    }
    impl mt7925_service::Recovery for Diagnostic {
        fn fault(&self, _: mt7925_irq::Fault) {}
    }
    impl mt7925_inbox::Events for Diagnostic {
        fn event(&mut self, _: Observation<'_>) -> Result {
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
        type Management = Self;
        fn management(&self) -> &Self {
            self
        }
        fn data(&self, _: wireless_mt7925::rx_admission::Link, _: mt7925_rx::EthernetBatch) {}
    }
    impl mt7925_association::Management for Diagnostic {
        fn receive_management(&self, _: mt7925_rx::ManagementPacket) -> Result {
            Ok(())
        }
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
                scan: super::mt7925_scan::Limits {
                    records: const { NonZeroUsize::new(256).unwrap() },
                    bytes: const { NonZeroUsize::new(512 * 1024).unwrap() },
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
        fn pause_upper(&mut self) -> Result {
            Ok(())
        }
        fn resume_upper(&mut self) -> Result {
            Ok(())
        }
        fn unpublish(&mut self) -> Result {
            Ok(())
        }
        fn retire_frontend(&mut self, _: &mt7925_driver::DeviceRetirement<'_, Self>) -> Result {
            Ok(())
        }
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

    #[used]
    static PCI_SUSPEND: unsafe fn(&pci::Device<Core>, core::pin::Pin<&PciDriver>) -> Result =
        PciDriver::suspend_locked;
    #[used]
    static PCI_RESUME: unsafe fn(&pci::Device<Core>, core::pin::Pin<&PciDriver>) -> Result =
        PciDriver::resume_locked;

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
    #[used]
    static QUALIFY_HMINFO: for<'a> unsafe fn(
        &mut Live<'_>,
        wireless_mt7925::hminfo::Probe,
        &'a mut wireless_mt7925::hminfo::Capture<'_>,
    ) -> core::result::Result<
        wireless_mt7925::hminfo::Exchange<'a>,
        mt7925_setup::DiagnosticFailure,
    > = qualify_hminfo;

    unsafe fn qualify_hminfo<'a>(
        live: &mut Live<'_>,
        probe: wireless_mt7925::hminfo::Probe,
        output: &'a mut wireless_mt7925::hminfo::Capture<'_>,
    ) -> core::result::Result<wireless_mt7925::hminfo::Exchange<'a>, mt7925_setup::DiagnosticFailure>
    {
        // SAFETY: instantiate the exact path in the nonexecuting
        // diagnostic object; no device access is performed.
        unsafe { live.qualify_hminfo(probe, output) }
    }

    #[used]
    static QUALIFY_STATION_HMINFO: for<'a> unsafe fn(
        &mut Live<'_>,
        wireless_mt7925::status::Station,
        &'a mut wireless_mt7925::hminfo::Capture<'_>,
    ) -> core::result::Result<
        wireless_mt7925::cnm_residency::StationDiagnostic<'a>,
        mt7925_setup::DiagnosticFailure,
    > = qualify_station_hminfo;

    unsafe fn qualify_station_hminfo<'a>(
        live: &mut Live<'_>,
        peer: wireless_mt7925::status::Station,
        output: &'a mut wireless_mt7925::hminfo::Capture<'_>,
    ) -> core::result::Result<
        wireless_mt7925::cnm_residency::StationDiagnostic<'a>,
        mt7925_setup::DiagnosticFailure,
    > {
        // SAFETY: instantiate the exact path in the nonexecuting
        // diagnostic object; no device access is performed.
        unsafe { live.qualify_station_hminfo(peer, output) }
    }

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
        key: Option<wireless_mac80211::rx_security::KeyEpoch>,
        grants: &[wireless_mt7925::tx_admission::Grant],
    ) -> core::result::Result<token::Ticket, mt7925_mac::SubmitFailure<()>> {
        live.stage_mac(packet, policy, key, grants, |_, _| Ok(()))
    }

    fn publish(live: &Live<'_>) -> core::result::Result<usize, tx::Error<Error>> {
        live.with_tx_publication(|producer| producer.publish(&mut ()))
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
        status::Station,
    ) -> core::result::Result<
        core::num::NonZeroU64,
        mt7925_association::Failure,
    > = |live, origin| live.association.reserve_peer(origin);
    #[used]
    static MANAGEMENT_SOURCE: fn(
        &Live<'_>,
        wireless_mt7925::rx_admission::Link,
    ) -> Option<wireless_mt7925::management_rx::Source> =
        |live, link| live.association.management_source(link);
    #[used]
    static ADMIT_MANAGEMENT: fn(
        &Live<'_>,
        wireless_mt7925::management_rx::Capture,
        &[u8],
        wireless_mac80211::pmf::Peer,
        wireless_ieee80211::channel::Channel,
    )
        -> core::result::Result<(), wireless_mt7925::management_rx::Error> =
        |live, capture, bytes, policy, channel| {
            live.association.with_management(capture, |admission| {
                admission.admit(bytes, policy, channel).map(|_| ())
            })
        };
    #[used]
    static INSTALL_INTEGRITY: fn(
        &Live<'_>,
        wireless_mt7925::management_rx::Source,
        u8,
        Option<wireless_mac80211::rx_fragments::PacketNumber>,
        super::mt7925_runtime_control::integrity::Prepared,
    ) -> Result<wireless_mac80211::rx_security::Identity> = |live, source, index, initial, key| {
        live.association
            .install_integrity(source, index, initial, key)
    };
    #[used]
    static REMOVE_INTEGRITY: fn(
        &Live<'_>,
        wireless_mt7925::management_rx::Source,
        wireless_mac80211::rx_security::Identity,
    ) -> Result = |live, source, identity| live.association.remove_integrity(source, identity);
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
    > = |live, scope| live.association.take_group_key(scope);
    type HardwarePeer =
        wireless_mac80211::runtime::tx::Peer<wireless_mac80211::runtime::tx::key::HardwareKeys>;
    #[used]
    static TAKE_PAIRWISE: fn(
        &Live<'_>,
        &mut HardwarePeer,
    ) -> core::result::Result<
        mt7925_association::Lease,
        mt7925_association::Failure,
    > = |live, peer| {
        live.association
            .with_producer(|producer| producer.take_pairwise_key(peer))
    };
    #[used]
    static REFRESH_PAIRWISE: fn(
        &Live<'_>,
        &mut HardwarePeer,
    ) -> core::result::Result<(), mt7925_association::Failure> = |live, peer| {
        live.association
            .with_producer(|producer| producer.refresh_tx_keys(peer))
    };
    #[used]
    static RESTORE_KEY: fn(
        &Live<'_>,
        mt7925_association::Lease,
    ) -> core::result::Result<(), mt7925_association::Lease> =
        |live, lease| live.association.restore_key(lease);
    #[used]
    static ADVANCE_PEER: fn(
        &mut Live<'_>,
        status::Station,
    ) -> core::result::Result<(), mt7925_device::Failure> = |live, station| {
        let mut output = [0; 64];
        live.advance_peer(
            station,
            wireless_mt7925::control::StationState::Authenticated,
            None,
            |registry, target, requests| {
                let bss = registry
                    .tx_bss_ref(target.interface())?
                    .ok_or(wireless_mt7925::control::Error::Target)?;
                let mut sta =
                    wireless_mt7925::control::Sta::new(target, bss.selectors, &mut output)?;
                sta.state(wireless_mt7925::control::StationState::Authenticated, None)?;
                requests
                    .push(sta.finish()?, GFP_KERNEL)
                    .map_err(|_| wireless_mt7925::control::Error::Storage)
            },
        )
    };
    #[used]
    static REMOVE_CLOSED_ASSOCIATION: fn(
        &mut Live<'_>,
        status::Station,
        core::num::NonZeroU64,
    ) -> core::result::Result<
        KVVec<station::Removed>,
        mt7925_device::Failure,
    > = |live, origin, peer| live.remove_closed_association(origin, peer);

    #[used]
    static RESTORE_DISCONNECTED_CLIENT: unsafe fn(
        &mut Live<'_>,
        status::Station,
    ) -> core::result::Result<
        station::Ticket,
        mt7925_device::Failure,
    > = restore_disconnected_client;
    unsafe fn restore_disconnected_client(
        live: &mut Live<'_>,
        interface: status::Station,
    ) -> core::result::Result<station::Ticket, mt7925_device::Failure> {
        // SAFETY: this diagnostic instantiates the adapter path only.
        // A live caller must establish the independent producer fence.
        unsafe { live.restore_disconnected_client(interface) }
    }
    #[used]
    static ACTIVATE_RESTORED_CLIENT: fn(
        &Live<'_>,
        station::Ticket,
    ) -> core::result::Result<(), mt7925_station::Failure> =
        |live, ticket| live.stations.activate_restored_client(ticket);

    #[used]
    static REMOVE_CLOSED_PEER: fn(
        &mut Live<'_>,
        status::Station,
    ) -> core::result::Result<
        station::Removed,
        mt7925_device::Failure,
    > = |live, station| live.remove_closed_peer(station);
    #[used]
    static REMOVE_CLOSED_KEYS: fn(
        &Live<'_>,
        &mut mt7925_association::Lease,
        &[wireless_mt7925::key::Binding],
    ) -> core::result::Result<(), mt7925_device::Failure> =
        |live, lease, bindings| live.remove_closed_keys(lease, bindings);
    #[used]
    static JOIN_REMOVED_EVENTS: unsafe fn(
        &Live<'_>,
        station::Removed,
    ) -> core::result::Result<
        Option<mt7925_service::StationEventsJoined>,
        mt7925_device::Failure,
    > = join_removed_events;
    unsafe fn join_removed_events(
        live: &Live<'_>,
        removed: station::Removed,
    ) -> core::result::Result<Option<mt7925_service::StationEventsJoined>, mt7925_device::Failure>
    {
        // SAFETY: the diagnostic only instantiates the original receipt
        // path; a physical caller must prove producer exclusion.
        unsafe { live.join_removed_events(removed) }
    }
    #[used]
    static JOIN_CLOSED_PEER_EVENTS: unsafe fn(
        &Live<'_>,
        status::Station,
        core::num::NonZeroU64,
    ) -> core::result::Result<
        Option<mt7925_service::PeerEventsJoined>,
        mt7925_device::Failure,
    > = join_closed_peer_events;
    unsafe fn join_closed_peer_events(
        live: &Live<'_>,
        origin: status::Station,
        peer: core::num::NonZeroU64,
    ) -> core::result::Result<Option<mt7925_service::PeerEventsJoined>, mt7925_device::Failure>
    {
        // SAFETY: compile-only instantiation; actual producer exclusion
        // is supplied by the physical caller, never by this probe.
        unsafe { live.join_closed_peer_events(origin, peer) }
    }
    #[used]
    static RELEASE_JOINED_PEER: fn(
        &mut Live<'_>,
        mt7925_service::PeerEventsJoined,
    ) -> core::result::Result<
        KVVec<status::Station>,
        mt7925_device::Failure,
    > = |live, joined| live.release_joined_peer(joined);

    #[used]
    static RELEASE_REMOVED: fn(
        &Live<'_>,
        mt7925_service::StationEventsJoined,
        status::Station,
    ) -> core::result::Result<(), mt7925_station::Failure> =
        |live, joined, station| live.stations.release_removed(joined, station);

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
        Option<wireless_mt7925::rx_dispatch::peer::LaneTicket>,
    ) -> core::result::Result<
        wireless_mt7925::rx_dispatch::peer::LaneTicket,
        mt7925_association::Failure,
    > = |live, peer, tid, expected| live.association.close_ba(peer, tid, expected);
    #[used]
    static SETUP_BA: fn(
        &Live<'_>,
        wireless_mt7925::rx_dispatch::peer::LaneTicket,
        mt7925_association::Ba,
        Option<wireless_mac80211::rx_ba::Agreement>,
        &[control::BaLink],
    ) -> core::result::Result<(), mt7925_device::Failure> =
        |live, ticket, lane, previous, links| live.setup_rx_ba(ticket, lane, previous, links);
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
        status::Station,
        core::num::NonZeroU64,
    ) -> core::result::Result<(), mt7925_association::Failure> =
        |live, origin, peer| live.association.retire_peer(origin, peer);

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
        Option<wireless_mac80211::rx_security::KeyEpoch>,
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

    // Compile the actual shared scheduler -> native queue/PID/doorbell
    // transaction, including all retained publication account types.
    use wireless_cfg80211::{
        dispatch,
        inventory::{Profile, Registry},
        regulatory as rf,
        runtime::station::Publication,
    };
    use wireless_mac80211::{
        mlme,
        runtime::tx::{Peer, Route},
    };

    use super::mt7925_netdev::scheduled::{
        self, Account, Pending, Policy as ScheduledPolicy, Proofs, RetirementFailure, StageFailure,
        TerminalPacket,
    };
    type ScheduledLive<'a> = mt7925_device::Live<
        'a,
        Account,
        kernel::sync::Arc<scheduled::terminal::Deferred<TerminalDiagnostic>>,
        Diagnostic,
        Diagnostic,
        Diagnostic,
        Diagnostic,
    >;
    type ScheduledRadio = super::wireless_core::Radio<streaming::CpuPacket>;
    type Resolve<'a> = fn(
        Route,
    ) -> dispatch::Result<(
        &'a Peer<wireless_mac80211::rx_security::Keys<[u8; 16]>>,
        &'a mlme::Station,
    )>;

    fn publish_shared<'a>(
        live: &ScheduledLive<'_>,
        registry: &Registry<'_, Profile<'static>>,
        rf: &mut rf::Owner<'_, rf::Policy<'static>>,
        radio: &mut ScheduledRadio,
        scratch: &mut KVVec<Publication>,
        now_ms: u64,
        resolve: Resolve<'a>,
    ) -> core::result::Result<usize, tx::Error<Error>> {
        live.with_tx_publication(|producer| {
            producer.publish(&mut scheduled::SharedBatch::new(
                registry, rf, radio, scratch, now_ms, resolve,
            ))
        })
    }

    #[used]
    static PUBLISH_SHARED: fn(
        &ScheduledLive<'_>,
        &Registry<'_, Profile<'static>>,
        &mut rf::Owner<'_, rf::Policy<'static>>,
        &mut ScheduledRadio,
        &mut KVVec<Publication>,
        u64,
        Resolve<'_>,
    ) -> core::result::Result<usize, tx::Error<Error>> = publish_shared;

    #[used]
    static STAGE_SHARED: fn(
        &ScheduledLive<'_>,
        wireless_mt7925::tx_admission::InterfaceRoute,
        &mut Option<wireless_mac80211::runtime::tx::Reserved<streaming::CpuPacket>>,
        Publication,
        ScheduledPolicy,
        kernel::sync::Arc<Proofs>,
    ) -> core::result::Result<token::Ticket, StageFailure> = scheduled::stage;

    pub(super) struct TerminalDiagnostic;
    impl scheduled::terminal::Sink for TerminalDiagnostic {
        fn finish(
            &self,
            pending: Pending,
        ) -> core::result::Result<(), scheduled::terminal::FinishFailure> {
            Err(scheduled::terminal::FinishFailure::Retain(pending))
        }
        fn status(&self) -> scheduled::terminal::StatusPass {
            scheduled::terminal::StatusPass::Idle
        }
        fn drained(&self) -> bool {
            true
        }
        fn wake(&self, _: bool) {}
        fn record(&self, _: wireless_mt7925::session::Epoch, _: wireless_mt7925::txfree::Record) {}
        fn fault(&self, _: wireless_mt7925::status::Error) {}
    }
    type Deferred = scheduled::terminal::Deferred<TerminalDiagnostic>;

    #[used]
    static ALLOCATE_TERMINAL: fn(TerminalDiagnostic) -> Result<kernel::sync::Arc<Deferred>> =
        Deferred::allocate;
    #[used]
    static JOIN_TERMINAL: fn(&kernel::sync::Arc<Deferred>) -> Result = Deferred::seal_join;
    #[used]
    static ENQUEUE_TERMINAL: fn(&kernel::sync::Arc<Deferred>, Pending) = Deferred::enqueue;

    #[used]
    static RETIRE_SHARED: fn(
        Pending,
        &mut ScheduledRadio,
        u64,
    ) -> core::result::Result<TerminalPacket, RetirementFailure> = Pending::retire;

    #[used]
    static COMPLETE_SHARED: fn(
        mt7925_status::Retired<Account>,
        mt7925_status::Evidence,
    ) -> Pending = Pending::physical;

    #[used]
    static PROOFS: fn(
        &mut rf::Owner<'_, rf::Policy<'static>>,
        &mt7925_setup::Context,
        &wireless_mt7925::board_policy::Board<&'static [wireless_mt7925::board_policy::PowerRange]>,
        wireless_mt7925::status::Station,
        rf::NetworkEvidence,
        wireless_mt7925::control::ChannelContext,
        [u8; 2],
        u64,
    ) -> Result<(
        scheduled::ClientReservation,
        kernel::sync::Arc<Proofs>,
        wireless_mt7925::regulatory::ClientPowerPlan,
    )> = Proofs::reserve_client;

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

#[allow(
    dead_code,
    reason = "compile-only native management inbox qualification"
)]
#[path = "../adapter/mt7925_runtime_control.rs"]
mod mt7925_runtime_control;

mod management_inbox_check {
    use super::{
        mt7925_runtime_control::{DeferredRx, Receive},
        mt7925_rx::ManagementPacket,
    };
    use core::num::NonZeroUsize;
    use kernel::{prelude::*, sync::Arc};

    struct Sink;
    impl Receive for Sink {
        fn receive(&self, packet: ManagementPacket) {
            if let Ok(prepared) = packet.prepare() {
                let _ = prepared
                    .bytes()
                    .map(|bytes| (prepared.capture(), bytes.len()));
            }
        }
        fn inactive(&self, _: super::mt7925_runtime_control::ba::Inactive) {}
        fn wake(&self) {}
    }

    #[used]
    static ALLOCATE: fn(NonZeroUsize) -> Result<Arc<DeferredRx<Sink>>> =
        |capacity| DeferredRx::allocate(Sink, capacity);
    #[used]
    static ENQUEUE: fn(
        &Arc<DeferredRx<Sink>>,
        ManagementPacket,
    ) -> core::result::Result<(), ManagementPacket> = DeferredRx::enqueue;
    #[used]
    static SEAL: fn(&Arc<DeferredRx<Sink>>) = DeferredRx::seal_join;
    #[used]
    static KICK: fn(&Arc<DeferredRx<Sink>>) = DeferredRx::kick;
}

#[allow(dead_code, reason = "compile-only native netdev TX qualification")]
#[path = "../adapter/mt7925_netdev.rs"]
mod mt7925_netdev;

mod netdev_check {
    use super::{
        lifecycle_check::Diagnostic,
        mt7925_driver::Live,
        mt7925_netdev::{NativeTx, Selection, Selector},
        native_netdev, netdev,
        streaming::CpuPacket,
    };
    use kernel::{prelude::*, sync::Arc};
    use wireless_cfg80211::{
        dispatch,
        endpoint::{Activation, ClosedActivation},
    };
    use wireless_mt7925::tx_admission::InterfaceRoute;

    // Compile-only selector uses a supplied real descriptor policy. No
    // diagnostic callback is registered or invoked.
    pub(super) struct Policy {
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
    type Endpoint = native_netdev::Registered<Consumer>;

    #[used]
    static HANDLE: fn(&Endpoint) -> Arc<netdev::Endpoint<Consumer>> = Endpoint::endpoint;

    #[used]
    static ACTIVATE: fn(
        &netdev::Endpoint<Consumer>,
        InterfaceRoute,
        fn(Activation<InterfaceRoute>) -> wireless_cfg80211::dispatch::Result<()>,
    ) -> wireless_cfg80211::dispatch::Result<Activation<InterfaceRoute>> =
        netdev::Endpoint::activate;

    #[used]
    static JOIN_CLOSE: fn(
        &netdev::Endpoint<Consumer>,
        Option<Activation<InterfaceRoute>>,
    ) -> dispatch::Result<ClosedActivation<InterfaceRoute>> =
        netdev::Endpoint::join_association_close;

    #[used]
    static UNREGISTER: fn(Endpoint) = core::mem::drop;
}

#[allow(dead_code, reason = "compile-only native MT7925 scan execution")]
#[path = "../adapter/mt7925_scan.rs"]
mod mt7925_scan;

#[allow(
    dead_code,
    reason = "compile-only native interface lifecycle qualification"
)]
#[path = "../adapter/mt7925_interface.rs"]
mod mt7925_interface;

mod scan_check {
    use super::{
        genl::RequestBuffer,
        lifecycle_check::Diagnostic,
        mt7925_driver::Live,
        mt7925_scan::{Input, Routes, Session, State},
        mt7925_setup::Failure,
        streaming::CpuPacket,
        wireless_core::Arena,
    };
    use kernel::prelude::*;
    use wireless_cfg80211::{
        dispatch::Target, nl80211::decoder::INDEX_LEN, regulatory::Grant, runtime::scan::Plan,
        scan::Ticket,
    };
    use wireless_mt7925::{
        pci::RingKind, regulatory_gate::Ticket as Revision, rx_normalize::Frame,
        scan::retirement::Layout, session::Epoch,
    };
    #[used]
    static OBSERVE: fn(&Routes, Epoch, RingKind, &Frame<'_, '_, CpuPacket>) = Routes::receive;
    #[used]
    static CAPTURE: fn(
        &Plan<RequestBuffer, Arena<u32>>,
        &mut [u32; INDEX_LEN],
        &[Grant],
        Option<[u8; 6]>,
    ) -> Result<Input> = Input::capture::<RequestBuffer, Arena<u32>>;
    #[used]
    static PREPARE: fn(&Live<'_, Diagnostic>, Ticket, Input, Revision) -> Result<Session> =
        Session::prepare::<Diagnostic>;
    #[used]
    static STATE: fn(&Session, &Live<'_, Diagnostic>) -> State = Session::state::<Diagnostic>;
    #[used]
    static START: fn(
        &mut Session,
        &mut Live<'_, Diagnostic>,
        &Routes,
        Layout,
        u8,
        fn(Target, &[Grant], &mut wireless_mt7925::transport::Doorbell<'_>) -> Result,
    ) -> core::result::Result<(), Failure> = Session::start::<Diagnostic>;
    #[used]
    static STOP: fn(&mut Session, &Live<'_, Diagnostic>) -> core::result::Result<(), Failure> =
        Session::stop::<Diagnostic>;
    #[used]
    static FENCE: unsafe fn(
        &mut Session,
        &Live<'_, Diagnostic>,
    ) -> core::result::Result<(), Failure> = Session::release::<Diagnostic>;
}

mod native_interface_check {
    use super::{
        lifecycle_check::Diagnostic,
        mt7925_driver::Port,
        mt7925_interface::{InstallFailure, NativeInstall, NativeInterface},
    };
    use kernel::{prelude::*, sync::Arc};
    use wireless_cfg80211::inventory::{InterfaceId, Namespace, Profile, Registry};
    use wireless_mt7925::{session::Epoch, tx_admission::InterfaceRoute};
    type Interface = NativeInterface<Diagnostic>;

    #[used]
    static PREPARE: fn(
        &Registry<'_, Profile<'static>>,
        Namespace,
        InterfaceId,
        Epoch,
    ) -> Result<NativeInstall> = NativeInstall::prepare::<Profile<'static>>;
    #[used]
    static INSTALL: fn(
        Arc<Port<Diagnostic>>,
        NativeInstall,
    ) -> core::result::Result<Interface, InstallFailure<Interface>> = Interface::install;
    #[used]
    static ROUTE: fn(&Interface) -> Result<InterfaceRoute> = Interface::data_route;
    #[used]
    static CLOSE: fn(&Interface) = Interface::close_capture;
    #[used]
    static RETIRE: unsafe fn(&mut Interface) -> Result = Interface::retire_after_host_join;
    #[used]
    static FENCE: unsafe fn(&mut Interface) -> Result = Interface::release_after_producer_exclusion;
    #[used]
    static DEVICE_RETIRED: fn(
        &mut Interface,
        &super::mt7925_driver::DeviceRetirement<'_, Diagnostic>,
    ) -> Result = Interface::release_device;
}

#[allow(
    dead_code,
    reason = "shared family registration used by production module composition"
)]
#[path = "../adapter/family.rs"]
mod family;
#[allow(dead_code, reason = "compile-only native endpoint namespace interface")]
#[path = "../adapter/genl.rs"]
mod genl;
#[allow(dead_code, reason = "compile-only concrete MT7925 shared frontend")]
#[path = "../adapter/mt7925_production.rs"]
mod mt7925_production;
#[allow(dead_code, reason = "compile-only native endpoint registration")]
#[path = "../adapter/native_netdev.rs"]
mod native_netdev;
#[allow(dead_code, reason = "compile-only native PHY projection")]
#[path = "../adapter/production_core.rs"]
mod production_core;
#[allow(
    dead_code,
    reason = "compile-only original native firmware/host interface"
)]
#[path = "../adapter/mt7925_production/interface.rs"]
mod production_interface;
#[allow(dead_code, reason = "compile-only native interface owner composition")]
#[path = "../adapter/mt7925_production/owners.rs"]
mod production_owners;

#[allow(dead_code, reason = "compile-only concrete station datapath")]
#[path = "../adapter/mt7925_production/station.rs"]
mod production_station;

#[allow(dead_code, reason = "compile-only original native RX publication")]
#[path = "../adapter/mt7925_production/rx.rs"]
mod production_rx;

#[allow(dead_code, reason = "compile-only original shared terminal transport")]
#[path = "../adapter/mt7925_production/status.rs"]
mod production_status;

#[allow(dead_code, reason = "compile-only original native PHY publication")]
#[path = "../adapter/mt7925_production/wiphy.rs"]
mod production_wiphy;

mod production_interface_check {
    use super::{
        genl::Net,
        lifecycle_check::Diagnostic,
        mt7925_driver::Port,
        mt7925_interface::{InstallFailure, NativeInstall},
        mt7925_netdev::NativeTx,
        native_netdev::{Control, Notifier},
        netdev_check::Policy,
        production_core::native_wiphy,
        production_interface::{Child, Host},
    };
    use kernel::{prelude::*, sync::Arc};
    use wireless_cfg80211::{
        dispatch,
        inventory::{Profile, Registry},
    };

    type Endpoint = Child<Diagnostic, NativeTx<Diagnostic, Policy>>;
    #[used]
    static INSTALL: fn(
        Arc<Port<Diagnostic>>,
        NativeInstall,
    ) -> core::result::Result<Endpoint, InstallFailure<Endpoint>> = Endpoint::install;
    #[used]
    static REGISTER: unsafe fn(
        &mut Endpoint,
        Arc<Notifier>,
        &Net,
        Arc<native_wiphy::Registered>,
        Host<'_>,
        NativeTx<Diagnostic, Policy>,
        Arc<dyn Control>,
    ) -> Result = Endpoint::register;
    #[used]
    static PUBLISH: fn(&Endpoint, &mut Registry<'_, Profile<'static>>) -> dispatch::Result<()> =
        Endpoint::publish::<Profile<'static>>;
    #[used]
    static CLOSE: fn(&mut Endpoint) = Endpoint::close_host;
    #[used]
    static RETIRE: unsafe fn(&mut Endpoint) -> Result = Endpoint::retire;
    #[used]
    static FENCE: unsafe fn(&mut Endpoint) -> Result = Endpoint::release_after_producer_exclusion;
    #[used]
    static DEVICE_RETIRED: fn(
        &mut Endpoint,
        &super::mt7925_driver::DeviceRetirement<'_, Diagnostic>,
    ) -> Result = Endpoint::release_device;
}

#[allow(dead_code, reason = "compile-only original native PHY inventory")]
#[path = "../adapter/mt7925_wiphy.rs"]
mod mt7925_wiphy;

mod inventory_check {
    use super::{
        lifecycle_check::Diagnostic,
        mt7925_driver::Live,
        mt7925_wiphy::{Channels, Published},
    };
    use kernel::prelude::*;
    use wireless_cfg80211::inventory::{
        ProfileSource,
        capability::{Combination, Common},
    };
    use wireless_cfg80211::{dispatch, runtime::production::WiphyReport};
    use wireless_mt7925::profile::Limits;

    #[used]
    static CAPTURE: fn(&Live<'_, Diagnostic>, Limits, Common, &[Combination]) -> Result<Published> =
        Published::capture::<Diagnostic>;

    fn radio(profile: &Published) -> Option<Common> {
        profile.common()
    }
    #[used]
    static REPORT: fn(
        &Published,
        Option<&Channels>,
        fn(WiphyReport<'_>) -> dispatch::Result<usize>,
    ) -> dispatch::Result<usize> = Published::with_report::<usize>;
    #[used]
    static COMMON: fn(&Published) -> Option<Common> = radio;
}

#[allow(dead_code, reason = "compile-only native shared regulatory worker")]
#[path = "../adapter/mt7925_regulatory.rs"]
mod mt7925_regulatory;
#[allow(dead_code, reason = "compile-only native physical scan worker")]
#[path = "../adapter/mt7925_scan_worker.rs"]
mod mt7925_scan_worker;

mod worker_check {
    use super::{
        lifecycle_check::Diagnostic,
        mt7925_driver::{Live, Port},
        mt7925_regulatory::{Change, Outcome, Upper, Worker},
        mt7925_scan::{Routes, Session},
        mt7925_scan_worker::{Batch, Pass},
    };
    use core::num::NonZeroU64;
    use kernel::{prelude::*, sync::Arc};
    use wireless_cfg80211::{dispatch::Target, regulatory::Grant};
    use wireless_ieee80211::channel::Channel;
    use wireless_mt7925::{
        host_regulatory::{BoardLimit, Domain, Snapshot},
        offchannel::Ticket,
        profile::Profile,
        regulatory_gate::{Gate, Ticket as Revision},
    };

    #[used]
    static NEW: fn(Session, NonZeroU64, wireless_mt7925::scan::retirement::Layout) -> Batch =
        Batch::new;
    #[used]
    static ADVANCE: unsafe fn(
        &mut Batch,
        &mut Live<'_, Diagnostic>,
        &Routes,
        u8,
        fn(Target, &[Grant]) -> bool,
        fn(Target, &[Grant], &mut wireless_mt7925::transport::Doorbell<'_>) -> Result,
        fn(&mut Live<'_, Diagnostic>, Ticket) -> Result<bool>,
    ) -> Pass = Batch::advance::<Diagnostic>;

    struct Policy {
        drained: Result<bool>,
        board: Option<BoardLimit<'static>>,
    }

    // SAFETY: compile-only diagnostic never registers or executes these
    // callbacks; the inputs instantiate both native worker branches.
    unsafe impl Upper<Diagnostic> for Policy {
        fn revoked(&self) {}
        fn drain(&self, _: &mut Live<'_, Diagnostic>) -> Result<bool> {
            self.drained
        }
        fn board(&self, _: Channel) -> Option<BoardLimit<'_>> {
            self.board
        }
        fn result(&self, _: &Gate, _: Revision, _: Outcome) {}
        fn join(&self) {}
    }

    type Regulatory = Worker<Diagnostic, Policy>;
    #[used]
    static CAPTURE: fn(Domain, Snapshot<'_>) -> Result<Change> = Change::capture;
    #[used]
    static ALLOCATE: fn(
        Arc<Port<Diagnostic>>,
        Arc<Gate>,
        Profile,
        Policy,
        NonZeroU64,
    ) -> Result<Arc<Regulatory>> = Regulatory::allocate;
    #[used]
    static REVOKE: fn(&Regulatory) -> Option<Revision> = Regulatory::revoke;
    #[used]
    static SUBMIT: fn(&Arc<Regulatory>, Revision, Result<Change>) -> Result = Regulatory::submit;
    #[used]
    static JOIN: fn(&Regulatory) = Regulatory::close_join;
}

// Concrete code-generation qualification of the complete shared TX pump.
#[path = "mt7925_pump_check.rs"]
mod pump_check;
