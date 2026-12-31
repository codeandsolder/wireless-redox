// SPDX-License-Identifier: GPL-2.0-only
//! Compile-only qualification of the native ath12k Linux adapter.
//! The diagnostic module entry point remains independent of this object.

const __LOG_PREFIX: &[u8] = b"wireless_redox_probe\0";

// Type-check the production-facing adapter against the target kernel API.
// The diagnostic has no device, so it must never invoke its hardware paths.
#[allow(dead_code, reason = "compile-only kernel adapter qualification")]
#[path = "../adapter/ce.rs"]
mod ce;

// Instantiate the real independent coherent TX-monitor bindings.
mod tx_monitor_ring_codegen {
    use super::ce::tx_monitor::{Bindings, Destination, Source};
    use kernel::{
        device::{Bound, Device},
        prelude::*,
    };
    use wireless_ath12k::{
        dp_hw, dp_lmac,
        platform_lifecycle::GroupDrained,
        srng_hw::DmaRegion,
        tx_monitor_rings::{Kind, Notification},
    };

    #[used]
    static ALLOCATE: fn(
        &Device<Bound>,
        &dp_hw::Initialized,
        &dp_lmac::Initialized,
        [u32; 2],
        Notification,
        &[DmaRegion],
    ) -> Result<KBox<Bindings>> = Bindings::allocate;
    #[used]
    static SOURCE: fn(&mut Bindings) -> Result<Source> = Bindings::source;
    #[used]
    static DESTINATION: fn(&mut Bindings) -> Result<Destination> = Bindings::destination;
    #[used]
    static RELEASE: fn(&mut Bindings, &GroupDrained<'_>) -> Result = Bindings::release;

    fn setup(bindings: &Bindings, kind: Kind) -> Result<[u8; 52]> {
        bindings
            .ready()
            .ok_or(EINVAL)?
            .setup(kind)
            .map_err(|_| EINVAL)
    }
    #[used]
    static SETUP: fn(&Bindings, Kind) -> Result<[u8; 52]> = setup;
}

// Instantiate the complete original TX-monitor DMA node without operating hardware.
mod tx_monitor_owner_codegen {
    use super::ce::tx_monitor::owner::{Config, Failure, Owner};
    use kernel::{
        device::{Bound, Device},
        prelude::*,
    };
    use wireless_ath12k::{
        dp_hw, dp_lmac,
        dp_service::{Pending, Progress, WorkError},
        platform_lifecycle::{GroupDrained, Quiesced},
        srng_hw::DmaRegion,
        transport::BootIdentity,
        tx_monitor::status::Observation,
        tx_monitor_rings::Ready,
    };

    #[used]
    static PREPARE: unsafe fn(
        &Device<Bound>,
        &dp_hw::Initialized,
        &dp_lmac::Initialized,
        Config,
        &[DmaRegion],
    ) -> Result<KBox<Owner>> = Owner::prepare;
    #[used]
    static BIND: fn(&mut Owner) -> Result = Owner::bind;
    #[used]
    static READY: for<'a> fn(&'a Owner) -> Option<Ready<'a>> = Owner::ready;
    #[used]
    static PRIME: fn(&mut Owner, u32) -> core::result::Result<Pending, Failure> = Owner::refill;
    #[used]
    static DRAIN: fn(&mut Owner, &Quiesced) -> Result = Owner::drain;
    #[used]
    static RELEASE: fn(&mut Owner, &GroupDrained<'_>) -> Result = Owner::release;

    fn poll(
        owner: &mut Owner,
        limit: u32,
        sink: fn(BootIdentity, Observation<'_>) -> Result,
    ) -> core::result::Result<Progress, WorkError<Failure>> {
        owner.poll(limit, sink)
    }

    #[used]
    static POLL: fn(
        &mut Owner,
        u32,
        fn(BootIdentity, Observation<'_>) -> Result,
    ) -> core::result::Result<Progress, WorkError<Failure>> = poll;
}

// Instantiate the real PPE runtime, including issuance and group handback.
mod ppe_codegen {
    use super::{
        ce,
        datapath_group::Group,
        page_pool::ppe_provider::runtime::{Config, Node, Poll, Runtime, Service},
    };
    use core::num::{NonZeroU64, NonZeroUsize};
    use kernel::{
        device::{Bound, Device},
        prelude::*,
    };
    use wireless_ath12k::{
        dp_service::Pending,
        platform_lifecycle::{GroupDrained, Quiesced},
        ppe_direct_switch::{
            AstProgress, AstSelection, AstTicket, Port, Profile, peer_route::RoutePort,
        },
        transport::{BootIdentity, VifTarget},
    };

    #[used]
    static ISSUE: fn(&mut Group, BootIdentity, NonZeroU64) -> Result<KBox<Node>> = Node::issue;
    #[used]
    static PREPARE: fn(&mut Node, &Device<Bound>, &mut ce::UmacBindings<'_>, Config) -> Result =
        Node::prepare;
    #[used]
    static SEAL: fn(&mut Node, &mut Group, &Quiesced) -> Result = Node::seal_group;
    #[used]
    static RETURN: fn(
        &mut Node,
        &mut Group,
        Option<&mut Service<'_>>,
        &GroupDrained<'_>,
    ) -> Result = Node::return_group;
    #[used]
    static PRIME: fn(&mut Runtime) -> Result<Pending> = Runtime::prime;
    #[used]
    static START: fn(&mut Runtime, &mut Service<'_>) -> Result = Runtime::start;
    #[used]
    static STOP: fn(&mut Runtime, &mut Service<'_>) -> Result = Runtime::stop;
    #[used]
    static FENCE: fn(&mut Runtime, &mut Service<'_>) -> Result<bool> = Runtime::poll_fence;
    #[used]
    static ATTACH: fn(&mut Runtime, &mut Service<'_>, VifTarget, Profile) -> Result<Port> =
        Runtime::attach;
    #[used]
    static ROUTE_PORT: for<'a> fn(&'a Runtime, Port) -> Result<RoutePort<'a>> = Runtime::route_port;
    #[used]
    static AST_SELECTION: fn(&Runtime, Port) -> Option<AstSelection> = Runtime::ast_selection;
    #[used]
    static BEGIN_AST: fn(&mut Runtime, &mut Service<'_>, Port, AstSelection) -> Result<AstTicket> =
        Runtime::begin_ast;
    #[used]
    static POLL_AST: fn(&mut Runtime, &mut Service<'_>, AstTicket) -> Result<AstProgress> =
        Runtime::poll_ast;
    #[used]
    static DETACH: fn(&mut Runtime, &mut Service<'_>, Port) -> Result = Runtime::detach;
    #[used]
    static POLL_DETACH: fn(&mut Runtime, &mut Service<'_>, Port) -> Result<bool> =
        Runtime::poll_detach;
    #[used]
    static POLL: fn(&mut Runtime, &mut Service<'_>, NonZeroUsize) -> Result<Poll> = Runtime::poll;
}

// Instantiate the borrowed original AP TTLM template boundary.
mod broadcast_ttlm_codegen {
    use super::{
        ap_control::TemplateBytes, ath12k_production::broadcast_ttlm as native, data_vdev,
    };
    use wireless_ath12k::broadcast_ttlm::{BeaconView, Error, QualifiedBeacons, Slot, Ticket};
    use wireless_cfg80211::runtime::ap::Binding;
    use wireless_mac80211::ap::lifecycle::{ApLink, Ticket as ApTicket};

    #[used]
    static STAGED: for<'a> fn(
        Binding,
        data_vdev::Binding,
        &'a ApLink<(), TemplateBytes>,
        ApTicket,
    ) -> Result<BeaconView<'a>, Error> = native::staged_beacon::<()>;

    #[used]
    static QUALIFY: for<'a> fn(
        &Slot,
        Ticket,
        &'a [BeaconView<'a>],
    ) -> Result<QualifiedBeacons<'a>, Error> = Slot::qualify_beacons;
}

// Instantiate the native passive PMLO receive and allocation paths.
mod pmlo_codegen {
    use super::{ath12k_production::pmlo_telemetry as native, streaming::CpuPacket};
    use core::num::NonZeroU64;
    use kernel::prelude::*;
    use wireless_ath12k::{
        diagnostic_catalog::LoadedImage,
        htc_ingress::Event,
        pmlo_telemetry::collector::{Error as CaptureError, Progress},
        transport::{BootIdentity, RadioReady},
    };
    use wireless_mac80211::telemetry::{Clock, Scope, Stamp};

    #[used]
    static ALLOCATE: fn(
        &RadioReady,
        &LoadedImage,
        Scope,
        Clock,
        NonZeroU64,
        usize,
    ) -> Result<native::Collector> = native::allocate;

    #[used]
    static CAPTURE: fn(
        &mut native::Collector,
        BootIdentity,
        Event,
        &CpuPacket,
        Stamp,
    ) -> core::result::Result<Progress, CaptureError> = native::capture;

    #[used]
    static POP: fn(&mut native::Collector) -> Option<wireless_mac80211::telemetry::Record> =
        native::Collector::pop;

    #[used]
    static SNAPSHOT: fn(&native::Collector) -> wireless_mac80211::telemetry::Export =
        native::Collector::snapshot;
}

// Instantiate the optional MU-EDCA adapter against the original CE, AP
// lifecycle and private template storage. Never execute in the probe.
mod mu_edca_codegen {
    use super::{
        ap_control::TemplateBytes, ath12k_production::mu_edca_feedback as native, data_vdev,
    };
    use core::num::NonZeroU64;
    use wireless_ath12k::{
        mu_edca_feedback::{Binding, Candidate, Error, Observation, Source},
        transport::RadioReady,
        vdev::Snapshot,
    };
    use wireless_cfg80211::runtime::ap::Binding as Registration;
    use wireless_mac80211::{
        ap::lifecycle::{ApLink, Ticket},
        mu_edca::{Outcome, ap},
        telemetry::Stamp,
    };

    type Link = ApLink<(), TemplateBytes>;

    #[used]
    static SOURCE: fn(RadioReady, Stamp) -> Source = native::source;

    fn capture(
        source: &mut Source,
        delivery: native::Delivery<'_>,
        candidates: &[Candidate<'_>],
        emit: fn(Observation),
    ) -> Result<bool, Error> {
        native::capture(source, delivery, candidates.iter().copied(), emit)
    }

    #[used]
    static CAPTURE: fn(
        &mut Source,
        native::Delivery<'_>,
        &[Candidate<'_>],
        fn(Observation),
    ) -> Result<bool, Error> = capture;

    #[used]
    static NEW: fn(
        Binding,
        Registration,
        data_vdev::Binding,
        &Link,
        ap::Config,
        Stamp,
    ) -> Result<native::Link, native::Failure> = native::Link::new::<()>;

    #[used]
    static CANDIDATE: for<'a> fn(&'a native::Link, &Link, &'a Snapshot) -> Option<Candidate<'a>> =
        native::Link::candidate::<()>;

    #[used]
    static RESERVE: fn(
        &mut native::Link,
        &mut Link,
        Observation,
        Stamp,
        NonZeroU64,
    ) -> Result<Option<native::Update>, native::Failure> = native::Link::reserve::<()>;

    #[used]
    static VALIDATE: fn(
        &mut native::Link,
        &Link,
        &native::Update,
        Stamp,
    ) -> Result<(), native::Failure> = native::Link::validate::<()>;

    #[used]
    static FINISH: fn(
        &mut native::Link,
        &Link,
        &native::Update,
        Ticket,
        Outcome,
        Stamp,
    ) -> Result<(), native::Failure> = native::Link::finish::<()>;

    #[used]
    static AUTHORITY: fn(&mut native::Link) -> &mut wireless_ath12k::mu_edca_feedback::Owner =
        native::Link::authority;

    #[used]
    static PUBLICATION: fn(&native::Update) -> ap::Publication = native::Update::publication;

    #[used]
    static TICKET: fn(&native::Update) -> Ticket = native::Update::ticket;

    #[used]
    static REPORT_FAILURE: fn(native::Failure) = |failure| match failure {
        native::Failure::Kernel(error) => kernel::pr_err!("MU-EDCA kernel: {:?}\n", error),
        native::Failure::Feedback(error) => kernel::pr_err!("MU-EDCA feedback: {:?}\n", error),
        native::Failure::Ap(error) => kernel::pr_err!("MU-EDCA AP: {:?}\n", error),
    };
}

#[allow(dead_code, reason = "compile-only shared kernel crypto qualification")]
#[path = "../adapter/crypto.rs"]
mod crypto;
#[allow(
    dead_code,
    reason = "compile-only kernel streaming adapter qualification"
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

#[allow(dead_code, reason = "compile-only shared IRQ-lock qualification")]
#[path = "../adapter/irq_lock.rs"]
mod irq_lock;

#[allow(dead_code, reason = "compile-only shared MMIO qualification")]
#[path = "../adapter/mmio_region.rs"]
mod mmio_region;

#[allow(dead_code, reason = "compile-only CE streaming geometry qualification")]
#[path = "../adapter/ce_streaming.rs"]
mod ce_streaming;

#[allow(dead_code, reason = "compile-only kernel IRQ adapter qualification")]
#[path = "../adapter/irq.rs"]
mod irq;

#[allow(dead_code, reason = "compile-only kernel refill work qualification")]
#[path = "../adapter/refill.rs"]
mod refill;

#[allow(dead_code, reason = "compile-only concrete CE service qualification")]
#[path = "../adapter/service.rs"]
mod service;

#[allow(dead_code, reason = "compile-only shared peer registry qualification")]
#[path = "../adapter/peer_group.rs"]
mod peer_group;

#[allow(dead_code, reason = "compile-only HTC service qualification")]
#[path = "../adapter/htc.rs"]
mod htc;

#[allow(
    dead_code,
    reason = "compile-only immutable SPT DMA mapping qualification"
)]
#[path = "../adapter/spt.rs"]
mod spt;

#[allow(dead_code, reason = "compile-only RX page-pool adapter qualification")]
#[path = "../adapter/page_pool.rs"]
mod page_pool;

#[allow(dead_code, reason = "compile-only runtime packet owner qualification")]
#[path = "../adapter/packets.rs"]
mod packets;

#[allow(
    dead_code,
    reason = "compile-only datapath completion worker qualification"
)]
#[path = "../adapter/completions.rs"]
mod completions;
#[allow(
    dead_code,
    reason = "compile-only concrete datapath runtime qualification"
)]
#[path = "../adapter/datapath.rs"]
mod datapath;
#[allow(dead_code, reason = "compile-only REO exception runtime qualification")]
#[path = "../adapter/exception.rs"]
mod exception;
#[allow(dead_code, reason = "compile-only grouped NAPI callback qualification")]
#[path = "../adapter/napi.rs"]
mod napi;
#[allow(
    dead_code,
    reason = "compile-only physical interrupt allocation qualification"
)]
#[path = "../adapter/platform_irq.rs"]
mod platform_irq;
#[allow(dead_code, reason = "compile-only native QRTR socket qualification")]
#[path = "../adapter/qrtr.rs"]
mod qrtr;
#[allow(
    dead_code,
    reason = "compile-only physical recovery composition qualification"
)]
#[path = "../adapter/recovery.rs"]
mod recovery;
#[allow(dead_code, reason = "compile-only UserPD reference qualification")]
#[path = "../adapter/remoteproc.rs"]
mod remoteproc;
#[allow(dead_code, reason = "compile-only skb RX ownership qualification")]
#[path = "../adapter/rx_skb.rs"]
mod rx_skb;
// Instantiate the ordered receive path, including its actual control-port
// encoding and retained reassembly owner. No fake MIC result is accepted.
struct ProbeMichael;

impl wireless_ath12k::rx_admission::MichaelVerifier<[u8; 32]> for ProbeMichael {
    fn verify_stripped(
        &mut self,
        _: &wireless_ath12k::rx_admission::Part<'_>,
        _: &[u8; 32],
    ) -> wireless_ath12k::rx_admission::MichaelStatus {
        wireless_ath12k::rx_admission::MichaelStatus::Unavailable
    }
}

#[used]
static NATIVE_RX_PREPARE: fn(
    rx_skb::Complete,
    &peer_group::Group,
    &mut wireless_ath12k::rx_admission::KeyTables<'_, [u8; 32]>,
    wireless_ath12k::rx_admission::Policy,
    &mut ProbeMichael,
    wireless_mac80211::rx_data::AggregateFormat,
    &rx_skb::Destination<'_>,
) -> core::result::Result<rx_skb::Batch, rx_skb::DeliveryError> = rx_skb::prepare_mpdu::<[u8; 32]>;

#[used]
static NATIVE_RX_REASSEMBLED: fn(
    rx_skb::Returned,
    &wireless_ath12k::peer::Registry<'_>,
    Option<&mut wireless_mac80211::rx_security::Keys<[u8; 32]>>,
    &wireless_ath12k::reo::Queue<()>,
    wireless_ath12k::rx_admission::Policy,
    &rx_skb::Destination<'_>,
) -> core::result::Result<
    rx_skb::ReassembledBatch,
    rx_skb::DeliveryError,
> = rx_skb::Returned::prepare::<[u8; 32], ()>;

#[allow(dead_code, reason = "compile-only skb TX ownership qualification")]
#[path = "../adapter/tx_skb.rs"]
mod tx_skb;

#[allow(
    dead_code,
    reason = "compile-only platform resource acquisition qualification"
)]
#[path = "../adapter/platform_resources.rs"]
mod platform_resources;

#[allow(
    dead_code,
    reason = "compile-only fixed firmware memory ownership qualification"
)]
#[path = "../adapter/firmware_memory.rs"]
mod firmware_memory;

#[allow(
    dead_code,
    reason = "compile-only serialized WLFW worker qualification"
)]
#[path = "../adapter/wlfw.rs"]
mod wlfw;

#[allow(
    dead_code,
    reason = "compile-only shared firmware ownership qualification"
)]
#[path = "../adapter/firmware_blob.rs"]
mod firmware_blob;

#[allow(
    dead_code,
    reason = "compile-only WLFW group coordination qualification"
)]
#[path = "../adapter/wlfw_group.rs"]
mod wlfw_group;

#[allow(
    dead_code,
    reason = "compile-only firmware file selection qualification"
)]
#[path = "../adapter/wlfw_files.rs"]
mod wlfw_files;

#[allow(dead_code, reason = "compile-only concrete HIF startup qualification")]
#[path = "../adapter/hif_start.rs"]
mod hif_start;
#[path = "../adapter/wave7_umac_mailbox.rs"]
mod wave7_umac_mailbox;

#[allow(
    dead_code,
    reason = "compile-only native monitor DMA ownership qualification"
)]
#[path = "../adapter/monitor_dma.rs"]
mod monitor_dma;

#[path = "../adapter/monitor_skb.rs"]
mod monitor_skb;

#[path = "../adapter/data_key.rs"]
mod data_key;

#[path = "../adapter/data_peer.rs"]
mod data_peer;

#[path = "../adapter/data_vdev.rs"]
mod data_vdev;

#[path = "../adapter/ap_control.rs"]
mod ap_control;

#[allow(dead_code, reason = "compile-only native AP control qualification")]
#[path = "../adapter/wave7_control.rs"]
mod wave7_control;

#[path = "../adapter/monitor_control.rs"]
mod monitor_control;

#[path = "../adapter/monitor_netdev.rs"]
mod monitor_netdev;
#[path = "../adapter/monitor_wiphy.rs"]
mod monitor_wiphy;
#[path = "../adapter/regulatory_control.rs"]
mod regulatory_control;
#[path = "../adapter/wiphy.rs"]
mod wiphy;
mod wiphy_check;

// Instantiate the generic worker graph, not just its interfaces. These
// retained function pointers are never called by the diagnostic module.
mod startup_codegen {
    use super::{
        firmware_memory, hif_start, htc, peer_group, platform_resources, remoteproc, streaming,
        wlfw, wlfw_files, wlfw_group,
    };
    use core::num::NonZeroU64;
    use kernel::{
        device::{Bound, Device},
        prelude::*,
        sync::Arc,
    };
    use wireless_ath12k::{
        firmware_boot::HostSettings, htc_ingress, qmi_session::Identity,
        qmi_target::TargetResponse, transport::BootIdentity,
    };

    mod calibration_codegen {
        use super::htc::calibration_cache as cal;
        use super::{BootIdentity, Controller, Result, streaming};
        use core::result::Result as Outcome;
        use wireless_ath12k::{
            calibration_cache::{
                Context,
                exchange::{Progress, owner},
            },
            diagnostic_catalog::Profile,
            htc_ingress::Event,
        };
        #[used]
        static ALLOCATE: fn(BootIdentity, Profile) -> Result<cal::Exchange> = cal::allocate;
        #[used]
        static PREPARE: fn(
            &Controller,
            &mut cal::Exchange,
            Context,
        ) -> Outcome<cal::Mapped, cal::PrepareFailure> = cal::prepare;
        #[used]
        static PUBLISH: fn(
            &Controller,
            &super::super::service::Hif<Controller>,
            &mut cal::Exchange,
            &mut cal::Mapped,
        ) -> Outcome<bool, cal::OperationFailure> = cal::publish;
        #[used]
        static CANCEL: fn(
            &Controller,
            &mut cal::Exchange,
            &mut cal::Mapped,
        ) -> Outcome<(), cal::OperationFailure> = cal::cancel;
        #[used]
        static CANCEL_UNMAPPED: fn(
            &Controller,
            &mut cal::Exchange,
            cal::Unmapped,
        ) -> Outcome<(), cal::UnmappedFailure> = cal::cancel_unmapped;
        #[used]
        static OBSERVE: fn(
            &mut cal::Exchange,
            BootIdentity,
            Context,
            Event,
            &streaming::CpuPacket,
        ) -> Outcome<Progress, owner::Error> = cal::observe;
    }

    struct ProbeProtocol;
    impl super::datapath::Sink<super::tx_skb::Owner<()>> for ProbeProtocol {
        fn tx_eligible(&self, _: &super::tx_skb::Owner<()>) -> bool {
            true
        }
        fn tx_retired(
            &self,
            _: super::completions::TxResult<super::tx_skb::Owner<()>>,
        ) -> core::result::Result<(), wireless_ath12k::tx_owner::Retirement<super::tx_skb::Owner<()>>>
        {
            Ok(())
        }
        fn tx_notification(&self, _: wireless_ath12k::wbm::Completion) {}
        fn tx_invalid(
            &self,
            _: wireless_ath12k::wbm::Completion,
            _: wireless_ath12k::cookie::Error,
        ) {
        }
        fn tx_aborted(
            &self,
            _: super::tx_skb::Owner<()>,
            _: wireless_ath12k::tx_aggregate::Abort<'_>,
        ) -> core::result::Result<(), super::tx_skb::Owner<()>> {
            Ok(())
        }
        fn tx_pause(
            &self,
            _: &wireless_ath12k::htt::umac_recovery::StagePermit,
            _: &kernel::sync::Arc<dyn super::wlfw_group::Kick>,
        ) -> Result<bool> {
            // The compile-only witness has no external process producer.
            Ok(true)
        }
        fn tx_resume(&self, _: wireless_ath12k::htt::umac_recovery::Completed) -> Result {
            Ok(())
        }
        fn tx_recovery_joined(
            &self,
            _: &wireless_ath12k::htt::umac_recovery::StagePermit,
            _: &kernel::sync::Arc<dyn super::wlfw_group::Kick>,
        ) -> Result<bool> {
            Ok(true)
        }
        fn rx(
            &self,
            _: wireless_ath12k::rx_msdu::Packet<'_, super::packets::RxPacket>,
            _: wireless_ath12k::rx_compact::Metadata,
        ) {
        }
        fn rx_rejected(&self, _: wireless_ath12k::rx_poll::Failure<Error>) {}
        fn fragment(
            &self,
            _: wireless_ath12k::rx_fragment::Input<super::packets::RxPacket>,
        ) -> Option<wireless_ath12k::rx_link::ReturnRequest> {
            None
        }
        fn exception_invalid(&self) {}
        fn reo(
            &self,
            _: core::result::Result<
                &wireless_ath12k::reo::Completion<wireless_ath12k::reo::Ticket>,
                super::completions::StatusFailure,
            >,
        ) -> Result {
            Ok(())
        }
        fn reo_aborted(
            &self,
            _: wireless_ath12k::reo::Aborted<wireless_ath12k::reo::Ticket>,
            _: &wireless_ath12k::platform_lifecycle::Quiesced,
        ) {
        }
        fn monitor_policy(&self) -> wireless_ath12k::monitor_output::Policy {
            wireless_ath12k::monitor_output::Policy::default()
        }
        fn monitor(&self, _: wireless_ath12k::monitor_status::Delivery<'_>) {}
        fn process(&self, _: wireless_ath12k::dp_service::Group) -> super::napi::Process {
            super::napi::Process::Ready
        }
        fn ring_fault(
            &self,
            _: wireless_ath12k::dp_service::Work,
            _: super::completions::ReadFault,
        ) {
        }
        fn fault(&self, _: u8, _: super::datapath::Fault) {}
        fn drain(&self, _: &wireless_ath12k::platform_lifecycle::Quiesced) -> Result {
            Ok(())
        }
    }
    impl htc::Protocol for ProbeProtocol {
        type Metadata = ();
        type Sink = Self;
        fn datapath_sink(&self, _: BootIdentity) -> Result<Self::Sink> {
            Ok(Self)
        }
        fn receive(&self, _: BootIdentity, _: htc_ingress::Delivery<streaming::CpuPacket>) {}
        fn management_retired(&self, _: htc::management::Retired) {}
        fn rejected(&self, _: BootIdentity, _: htc_ingress::Error) {}
        fn fault(&self, _: BootIdentity, _: htc::Fault) {}
        fn monitor_drain(&self, _: wireless_ath12k::transport::VifTarget) {}
    }

    struct ProbeControl;
    impl wlfw::Control for ProbeControl {
        type Protocol = ProbeProtocol;
        fn host_settings(&self) -> HostSettings<'_> {
            HostSettings {
                memory_mode: 0,
                calibration_done: 0,
                internal_sleep_clock: false,
                features: None,
                platform_name: None,
            }
        }
        fn target(&mut self, _: TargetResponse<'_>) -> Result {
            Err(ENOTSUPP)
        }
        fn decap(&self) -> wireless_ath12k::wmi_init::Decap {
            wireless_ath12k::wmi_init::Decap::NativeWifi
        }
        fn runtime(
            &mut self,
            _: &hif_start::Owner<ProbeProtocol>,
            boot: &wireless_ath12k::firmware_boot::Boot<super::wlfw_files::File>,
        ) -> Result<bool> {
            let _ = boot.board_provenance().map_err(|_| EINVAL)?;
            Err(ENOTSUPP)
        }
        fn logging(&self) -> bool {
            false
        }
        fn failed(&mut self, _: BootIdentity, _: Option<Identity>, _: wlfw::Failure) {}
    }

    type DataPeer = super::data_peer::Owner;
    #[used]
    static DATA_PEER_RESTORE_REO: unsafe fn(
        &mut DataPeer,
        &Live<'_>,
        &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result<bool> = DataPeer::restore_reo_for_recovery::<ProbeProtocol>;
    #[used]
    static DATA_PEER_ABORT_REO: fn(
        &mut DataPeer,
        &wireless_ath12k::htt::umac_recovery::StagePermit,
        &wireless_ath12k::reo::RecoveryAbort<wireless_ath12k::reo::Ticket>,
    ) -> Result = DataPeer::reo_recovery_abort;

    #[used]
    static DATA_PEER_RESERVE: fn(
        &Live<'_>,
        &DataRegistry<'_>,
        super::data_vdev::Binding,
        [u8; 6],
        super::data_peer::Purpose,
    ) -> Result<KBox<DataPeer>> = DataPeer::reserve;
    #[used]
    static DATA_PEER_ADVANCE: fn(
        &mut DataPeer,
        &mut Live<'_>,
        &DataRegistry<'_>,
        Option<&wireless_ath12k::wmi_assoc::Association<'_>>,
    ) -> Result<super::data_peer::Progress> = DataPeer::advance;
    #[used]
    static DATA_PEER_MAP: fn(&DataPeer, &Live<'_>) -> Result<wireless_ath12k::peer::Resolved> =
        DataPeer::mapped;
    #[used]
    static DATA_PEER_ACTIVATE: unsafe fn(
        &DataPeer,
        &Live<'_>,
        &DataRegistry<'_>,
        wireless_ath12k::peer::Resolved,
    ) -> Result = DataPeer::activate;
    #[used]
    static DATA_PEER_ACTIVATE_SELF: unsafe fn(&DataPeer, &Live<'_>, &DataRegistry<'_>) -> Result =
        DataPeer::activate_ap_self;
    #[used]
    static DATA_PEER_EXPECTS_KEY: fn(&DataPeer, wireless_ath12k::wmi_key::Receipt) -> bool =
        DataPeer::expects_key;
    #[used]
    static DATA_PEER_OWNS_REO: fn(&DataPeer, wireless_ath12k::reo::AllocationId) -> bool =
        DataPeer::owns_reo;
    #[used]
    static DATA_PEER_ID: fn(&DataPeer) -> wireless_ath12k::peer::Single = DataPeer::identity;
    #[used]
    static DATA_PEER_SELF: fn(&DataPeer) -> Result<super::data_peer::ApSelf> = DataPeer::ap_self;
    #[used]
    static DATA_PEER_CLOSE: fn(&mut DataPeer) = DataPeer::close;
    #[used]
    static DATA_PEER_DRAINED: unsafe fn(&mut DataPeer, &Live<'_>) -> Result = DataPeer::drained;
    #[used]
    static DATA_PEER_RELEASE: unsafe fn(&mut DataPeer, &Live<'_>) -> Result =
        DataPeer::release_drained;
    #[used]
    static DATA_PEER_QUEUE: fn(
        &DataPeer,
        wireless_ath12k::reo::Tid,
    ) -> Option<&wireless_ath12k::reo::Queue<()>> = DataPeer::queue;
    type DataKeys = wireless_mac80211::rx_security::Keys<[u8; 16]>;
    #[used]
    static DATA_PEER_KEY_BEGIN: unsafe fn(
        &mut DataPeer,
        &Live<'_>,
        &mut DataKeys,
        wireless_mac80211::rx_security::Operation,
    ) -> Result = DataPeer::begin_key;
    #[used]
    static DATA_PEER_KEY_ADVANCE: fn(
        &mut DataPeer,
        &Live<'_>,
        &mut DataKeys,
    ) -> Result<super::data_key::Progress> = DataPeer::advance_key;
    #[used]
    static DATA_PEER_KEY_COMPLETE: fn(&mut DataPeer, wireless_ath12k::wmi_key::Receipt) -> Result =
        DataPeer::key_complete;
    #[used]
    static DATA_PEER_KEY_ABORT: fn(&mut DataPeer) -> Result = DataPeer::abort_key;
    #[used]
    static DATA_PEER_KEY_FAIL: fn(
        &mut DataPeer,
        &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
        &mut DataKeys,
    ) -> Result = DataPeer::fail_key_fenced;
    #[used]
    static DATA_PEER_REO_COMPLETE: fn(
        &mut DataPeer,
        &wireless_ath12k::reo::Completion<wireless_ath12k::reo::Ticket>,
    ) -> Result = DataPeer::reo_complete;
    #[used]
    static DATA_PEER_FENCED: fn(
        &mut DataPeer,
        &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    ) -> Result = DataPeer::retire_fenced;

    type DataVdev = super::data_vdev::Owner;
    type DataRegistry<'a> =
        wireless_cfg80211::inventory::Registry<'a, wireless_cfg80211::inventory::Profile<'static>>;
    #[used]
    static DATA_VDEV_RESERVE: fn(
        &Live<'_>,
        &DataRegistry<'_>,
        wireless_cfg80211::inventory::Namespace,
        wireless_cfg80211::inventory::Activation,
        wireless_cfg80211::inventory::LinkId,
        wireless_cfg80211::inventory::Physical,
        wireless_ath12k::wmi_vdev::DataFormat,
        u32,
    ) -> Result<KBox<DataVdev>> = DataVdev::reserve;
    #[used]
    static DATA_VDEV_ADVANCE: fn(
        &mut DataVdev,
        &Live<'_>,
        &DataRegistry<'_>,
    ) -> Result<super::data_vdev::Progress> = DataVdev::advance;
    #[used]
    static DATA_VDEV_BINDING: fn(&DataVdev) -> super::data_vdev::Binding = DataVdev::binding;
    #[used]
    static DATA_VDEV_CLOSE: fn(&mut DataVdev) = DataVdev::close;
    #[used]
    static DATA_VDEV_DRAINED: unsafe fn(&mut DataVdev, &Live<'_>) -> Result = DataVdev::drained;
    #[used]
    static DATA_VDEV_RELEASE: unsafe fn(&mut DataVdev, &Live<'_>) -> Result =
        DataVdev::release_drained;
    #[used]
    static DATA_VDEV_FENCED: fn(
        &mut DataVdev,
        &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    ) -> Result = DataVdev::retire_fenced;

    type Ap = super::ap_control::Owner;
    type ApFailure = super::ap_control::Failure;
    type ApTemplate = super::ap_control::TemplateBytes;
    type ApGrant = KBox<wireless_cfg80211::regulatory::Grant>;
    type ApLink = wireless_mac80211::ap::lifecycle::ApLink<ApGrant, ApTemplate>;
    type ApRetained = wireless_mac80211::ap::lifecycle::Retained<ApGrant, ApTemplate>;
    type ApAuthority<'a, 'i, 'r> = super::ap_control::Authority<
        'a,
        'i,
        'r,
        wireless_cfg80211::inventory::Profile<'static>,
        wireless_cfg80211::regulatory::Policy<'static>,
    >;
    #[used]
    static AP_TEMPLATE: fn(wireless_mac80211::ap::BeaconTemplate<'_>) -> Result<ApTemplate> =
        ApTemplate::new;
    #[used]
    static AP_NEW: fn(
        wireless_cfg80211::runtime::ap::Binding,
        super::data_vdev::Binding,
        super::data_peer::ApSelf,
        &ApLink,
        wireless_mac80211::ap::lifecycle::Ticket,
        Option<wireless_cfg80211::runtime::ap::StartBinding>,
    ) -> core::result::Result<KBox<Ap>, ApFailure> = Ap::new;
    #[used]
    static AP_ADVANCE: fn(
        &mut Ap,
        &Live<'_>,
        &mut ApAuthority<'_, '_, '_>,
        &mut ApLink,
        Option<wireless_ath12k::wmi_vdev::Start<'_>>,
        &[u8],
        &mut [u8],
    ) -> core::result::Result<super::ap_control::Progress, ApFailure> = Ap::advance;
    #[used]
    static AP_RECEIVE: fn(
        &mut Ap,
        wireless_ath12k::vdev::Receipt,
    ) -> core::result::Result<(), ApFailure> = Ap::receive;
    #[used]
    static AP_DRAIN: unsafe fn(&mut Ap) -> core::result::Result<(), ApFailure> = Ap::drained;
    #[used]
    static AP_COMPLETE: fn(
        &Ap,
        &Live<'_>,
        &mut ApAuthority<'_, '_, '_>,
        &mut ApLink,
    ) -> core::result::Result<ApRetained, ApFailure> = Ap::complete;
    #[used]
    static AP_ABORT: fn(
        &mut Ap,
        &Live<'_>,
        &mut wireless_cfg80211::inventory::Registry<
            '_,
            wireless_cfg80211::inventory::Profile<'static>,
        >,
        &mut ApLink,
    ) -> core::result::Result<ApRetained, ApFailure> = Ap::abort;

    type Monitor = super::monitor_control::Owner;
    type Live<'a> = hif_start::Runtime<'a, ProbeProtocol>;
    include!("wave7_control_check.rs");
    type MonitorFailure = super::monitor_control::Failure;
    #[used]
    static DATA_PREPARE: for<'a> fn(
        &'a Live<'_>,
        wireless_ath12k::transport::VifTarget,
        wireless_ath12k::peer::LinkId,
        &mut Option<super::tx_skb::Skb>,
        (),
        wireless_ath12k::tx_bank::Packet,
    ) -> Result<super::tx_skb::Prepared<()>> = |runtime, target, link, input, context, packet| {
        runtime.prepare_data(target, link, input, context, packet)
    };
    #[used]
    static DATA_SUBMIT: fn(
        &Live<'_>,
        u8,
        &mut super::tx_skb::Prepared<()>,
    ) -> Result<wireless_ath12k::cookie_pool::Identity> =
        |runtime, ring, packet| runtime.submit_data(ring, packet, |_, _| {});
    #[used]
    static DATA_PREPARE_TSO: for<'a> fn(
        &'a Live<'_>,
        wireless_ath12k::transport::VifTarget,
        wireless_ath12k::peer::LinkId,
        &mut Option<super::tx_skb::Skb>,
        (),
        wireless_ath12k::tx_bank::Packet,
    ) -> Result<super::tx_skb::PreparedTso<()>> =
        |runtime, target, link, input, context, packet| {
            runtime.prepare_data_tso(target, link, input, context, packet)
        };
    #[used]
    static DATA_SUBMIT_TSO: fn(&Live<'_>, u8, &mut super::tx_skb::PreparedTso<()>) -> Result<u32> =
        |runtime, ring, packet| runtime.submit_data_tso(ring, packet, |_, _| {});

    #[used]
    static MONITOR_RESERVE: fn(
        &Live<'_>,
        wireless_ath12k::monitor_control::Config,
        wireless_ath12k::monitor_control::Tuning,
    ) -> core::result::Result<KBox<Monitor>, MonitorFailure> = Monitor::reserve;
    #[used]
    static MONITOR_ADVANCE: unsafe fn(
        &mut Monitor,
        &Live<'_>,
        core::ptr::NonNull<kernel::bindings::net_device>,
    ) -> core::result::Result<
        super::monitor_control::Progress,
        MonitorFailure,
    > = Monitor::advance;
    #[used]
    static MONITOR_RELEASE: unsafe fn(
        &mut Monitor,
        &Live<'_>,
    ) -> core::result::Result<(), MonitorFailure> = Monitor::release_drained;
    #[used]
    static MONITOR_CLOSE: fn(&mut Monitor) = Monitor::close;

    #[used]
    static PLATFORM_PREPARE: fn(
        super::ath12k_platform::ReadyGroup,
    ) -> Result<super::ath12k_platform::BootGroup<ProbeControl>> =
        |group| group.prepare(|_| Ok((ProbeProtocol, ProbeControl)));
    struct ProbePlatform(BootIdentity);
    impl super::recovery::Platform for ProbePlatform {
        const POWERED_DIAGNOSTIC: bool = false;

        fn boot(&self) -> BootIdentity {
            self.0
        }
        fn close(&mut self) -> Result {
            Err(ENOTSUPP)
        }
        fn mask(&mut self) -> Result {
            Err(ENOTSUPP)
        }
        fn join(&mut self) -> Result {
            Err(ENOTSUPP)
        }
        fn halt_powered_group<P: super::htc::Protocol>(
            _: &wireless_ath12k::platform_lifecycle::Inventory,
            _: [Option<super::recovery::PoweredMember<'_, Self, P>>;
                wireless_ath12k::platform_lifecycle::MAX_DEVICES],
        ) -> Result {
            Err(ENOTSUPP)
        }
        fn diagnose_powered_group<P: super::htc::Protocol>(
            _: &wireless_ath12k::platform_lifecycle::Inventory,
            _: [Option<super::recovery::PoweredMember<'_, Self, P>>;
                wireless_ath12k::platform_lifecycle::MAX_DEVICES],
        ) -> Result {
            Err(ENOTSUPP)
        }
        fn fence_group<P: super::htc::Protocol>(
            _: &wireless_ath12k::platform_lifecycle::Inventory,
            _: [Option<super::recovery::PhysicalMember<'_, Self, P>>;
                wireless_ath12k::platform_lifecycle::MAX_DEVICES],
        ) -> Result {
            Err(ENOTSUPP)
        }
        fn drain(&mut self, _: &wireless_ath12k::platform_lifecycle::Quiesced) -> Result {
            Err(ENOTSUPP)
        }
        fn release(&mut self, _: &wireless_ath12k::platform_lifecycle::GroupDrained<'_>) -> Result {
            Err(ENOTSUPP)
        }
    }
    struct ProbeUpper;
    impl super::recovery::GroupUpper for ProbeUpper {
        fn join_producers(&mut self) -> Result {
            Err(ENOTSUPP)
        }
        fn close(&mut self) -> Result {
            Err(ENOTSUPP)
        }
        fn join(&mut self) -> Result {
            Err(ENOTSUPP)
        }
        fn drain(&mut self, _: &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>) -> Result {
            Err(ENOTSUPP)
        }
    }
    type Group = super::recovery::Group<ProbePlatform, ProbeProtocol, ProbeUpper>;
    #[used]
    static PLATFORM_FAULT: fn(&dyn super::ath12k_production::FaultSignal, BootIdentity) =
        |signal, boot| {
            signal.ready(boot);
            signal.failed(boot);
            signal.halt(boot);
        };
    struct ProbeFrontend;
    // SAFETY: compile-only frontend, never registered on a physical device.
    // The test platform deliberately rejects every physical operation.
    unsafe impl super::ath12k_production::Frontend for ProbeFrontend {
        type Control = ProbeControl;
        type Platform = ProbePlatform;
        type Upper = ProbeUpper;
        type Persistent = ();
        type Live = core::convert::Infallible;
        const LIVE_RECOVERY: bool = false;
        const COLD_BOOT_ONLY: bool = false;

        fn prepare_live(
            _: &mut Group,
            _: Arc<dyn super::wlfw_group::Kick>,
        ) -> Result<Option<Self::Live>> {
            Ok(None)
        }

        fn activate_live(_: &mut Group, _: &mut Self::Live) -> Result {
            Err(ENOTSUPP)
        }

        fn advance_live(_: &mut Group, _: &mut Self::Live) -> Result<Option<u64>> {
            Err(ENOTSUPP)
        }

        fn qualify_topology(_: &wireless_ath12k::platform_group::Topology) -> Result {
            Ok(())
        }

        fn persistent(_: &super::ath12k_platform::ReadyGroup) -> Result<()> {
            Ok(())
        }

        fn prepare(
            group: super::ath12k_platform::ReadyGroup,
            fault: Arc<dyn super::ath12k_production::FaultSignal>,
            _: &mut (),
        ) -> Result<Group> {
            group.prepare(|_| Ok((ProbeProtocol, ProbeControl)))?.bind(
                |boot, _| Ok(ProbePlatform(boot)),
                ProbeUpper,
                fault,
            )
        }
    }

    #[used]
    static PLATFORM_REGISTER: unsafe fn(
        &'static CStr,
        &'static ThisModule,
    ) -> Result<
        core::pin::Pin<
            KBox<kernel::driver::Registration<super::ath12k_production::Adapter<ProbeFrontend>>>,
        >,
    > = super::ath12k_production::register::<ProbeFrontend>;

    #[used]
    static PLATFORM_BIND: fn(
        super::ath12k_platform::BootGroup<ProbeControl>,
        Arc<dyn super::ath12k_production::FaultSignal>,
    ) -> Result<Group> =
        |group, fault| group.bind(|boot, _| Ok(ProbePlatform(boot)), ProbeUpper, fault);
    #[used]
    static PLATFORM_START: fn(
        &mut Group,
        &wireless_ath12k::platform_lifecycle::Admission,
    ) -> core::result::Result<
        (),
        wireless_ath12k::platform_lifecycle::StartupFailure<Error>,
    > = Group::start_once;
    type Owner = hif_start::Owner<ProbeProtocol>;
    type Controller = htc::Controller<ProbeProtocol>;
    #[used]
    static TX_MONITOR_RUNTIME_BEGIN: fn(
        &Owner,
        &super::wlfw_group::Group,
        hif_start::tx_monitor::Config,
    ) -> Result = Owner::begin_tx_monitor;
    #[used]
    static TX_MONITOR_RUNTIME_ADVANCE: fn(
        &Owner,
        &super::wlfw_group::Group,
        bool,
    ) -> core::result::Result<
        hif_start::tx_monitor::Progress,
        hif_start::tx_monitor::Failure,
    > = Owner::advance_tx_monitor;
    #[used]
    static TX_MONITOR_RUNTIME_READ: fn(
        &Owner,
        usize,
        &mut [u8],
    ) -> Result<(hif_start::tx_monitor::Snapshot, usize)> = Owner::tx_monitor_read;

    #[used]
    static TX_MONITOR_BEGIN: fn(
        &Controller,
        &wireless_ath12k::tx_monitor_rings::Ready<'_>,
    ) -> core::result::Result<(), htc::PrepareError> = Controller::begin_tx_monitor;
    #[used]
    static TX_MONITOR_SETUP: fn(
        &Controller,
    )
        -> core::result::Result<Option<htc::Pending>, htc::PrepareError> =
        Controller::prepare_tx_monitor_setup;
    #[used]
    static TX_MONITOR_FILTER: fn(
        &Controller,
        wireless_ath12k::tx_monitor::Filter,
    )
        -> core::result::Result<Option<htc::Pending>, htc::PrepareError> =
        Controller::prepare_tx_monitor_filter;
    #[used]
    static TX_MONITOR_PROGRESS: fn(
        &Controller,
    ) -> core::result::Result<
        Option<wireless_ath12k::transport::TxMonitorProgress>,
        htc::PrepareError,
    > = Controller::tx_monitor_progress;

    use super::ath12k_production::sawf as native_sawf;
    #[used]
    static SAWF_NEW: fn(
        &hif_start::Runtime<'_, ProbeProtocol>,
        core::num::NonZeroU64,
        wireless_ath12k::sawf::Qualification,
        usize,
    ) -> core::result::Result<native_sawf::Owner, native_sawf::Error> =
        native_sawf::Owner::new::<ProbeProtocol>;
    #[used]
    static SAWF_ATTACH: fn(
        &mut native_sawf::Owner,
        wireless_ath12k::sawf::Binding,
        wireless_mac80211::service_policy::EntryView,
        wireless_ath12k::sawf::Extras,
    ) -> core::result::Result<
        wireless_ath12k::sawf::class_owner::Consumer,
        native_sawf::Error,
    > = native_sawf::Owner::attach;
    #[used]
    static SAWF_SUBMITTED: fn(
        &native_sawf::Owner,
        wireless_ath12k::sawf::class_owner::Consumer,
    ) -> core::result::Result<bool, native_sawf::Error> = native_sawf::Owner::submitted;
    #[used]
    static SAWF_ADVANCE: fn(
        &mut native_sawf::Owner,
        &hif_start::Runtime<'_, ProbeProtocol>,
    )
        -> core::result::Result<native_sawf::Progress, native_sawf::Error> =
        native_sawf::Owner::advance::<ProbeProtocol>;
    #[used]
    static SAWF_RETIRE_CONSUMER: fn(
        &mut native_sawf::Owner,
        wireless_ath12k::sawf::class_owner::Consumer,
    ) -> core::result::Result<(), native_sawf::Error> = native_sawf::Owner::retire_consumer;
    #[used]
    static SAWF_CLOSE: fn(&mut native_sawf::Owner) = native_sawf::Owner::close;
    #[used]
    static SAWF_FENCE: fn(
        &mut native_sawf::Owner,
        &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    ) -> core::result::Result<(), native_sawf::Error> = native_sawf::Owner::retire_fenced;
    type ServiceSlots = kernel::alloc::KVVec<wireless_mac80211::service_policy::Slot>;
    type ServiceAuthority = wireless_mac80211::service_policy::Authority<ServiceSlots>;
    #[used]
    static SAWF_LATENCY_NEW: fn(
        &hif_start::Runtime<'_, ProbeProtocol>,
        core::num::NonZeroU64,
        wireless_ath12k::sawf::Qualification,
        usize,
    ) -> core::result::Result<
        native_sawf::LatencyOwner,
        native_sawf::Error,
    > = native_sawf::LatencyOwner::new::<ProbeProtocol>;
    #[used]
    static SAWF_LATENCY_PREPARE: fn(
        &mut native_sawf::LatencyOwner,
        &hif_start::Runtime<'_, ProbeProtocol>,
        &ServiceAuthority,
        wireless_ath12k::sawf::Binding,
        wireless_mac80211::service_policy::Operation,
    ) -> core::result::Result<
        Option<wireless_ath12k::sawf::peer_owner::Ticket>,
        native_sawf::Error,
    > = native_sawf::LatencyOwner::prepare::<ProbeProtocol, ServiceSlots>;
    #[used]
    static SAWF_LATENCY_PUBLISH: fn(
        &mut native_sawf::LatencyOwner,
        &hif_start::Runtime<'_, ProbeProtocol>,
        &ServiceAuthority,
    ) -> core::result::Result<bool, native_sawf::Error> =
        native_sawf::LatencyOwner::publish::<ProbeProtocol, ServiceSlots>;
    #[used]
    static SAWF_LATENCY_CANCEL: fn(
        &mut native_sawf::LatencyOwner,
        &hif_start::Runtime<'_, ProbeProtocol>,
    ) -> core::result::Result<(), native_sawf::Error> =
        native_sawf::LatencyOwner::cancel::<ProbeProtocol>;
    #[used]
    static SAWF_LATENCY_STATE: fn(
        &native_sawf::LatencyOwner,
        wireless_mac80211::service_policy::Ticket,
    ) -> wireless_ath12k::sawf::peer_owner::State = native_sawf::LatencyOwner::state;
    #[used]
    static SAWF_LATENCY_COMPLETE: fn(
        &mut native_sawf::LatencyOwner,
        &ServiceAuthority,
        wireless_ath12k::sawf::peer_owner::Ticket,
        wireless_ath12k::sawf::peer_owner::Effect,
    ) -> core::result::Result<(), native_sawf::Error> =
        native_sawf::LatencyOwner::complete::<ServiceSlots>;
    #[used]
    static SAWF_LATENCY_UNCERTAIN: fn(
        &mut native_sawf::LatencyOwner,
        wireless_ath12k::sawf::peer_owner::Ticket,
    ) -> core::result::Result<(), native_sawf::Error> = native_sawf::LatencyOwner::uncertain;
    #[used]
    static SAWF_LATENCY_CLOSE: fn(&mut native_sawf::LatencyOwner) =
        native_sawf::LatencyOwner::close;
    #[used]
    static SAWF_LATENCY_FENCE: fn(
        &mut native_sawf::LatencyOwner,
        &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    ) -> core::result::Result<(), native_sawf::Error> = native_sawf::LatencyOwner::retire_fenced;
    #[used]
    static SAWF_QUEUE_NEW: fn(
        &hif_start::Runtime<'_, ProbeProtocol>,
        core::num::NonZeroU64,
        wireless_ath12k::sawf::queue_owner::Profile,
        usize,
    )
        -> core::result::Result<native_sawf::QueueOwner, native_sawf::Error> =
        native_sawf::QueueOwner::new::<ProbeProtocol>;
    #[used]
    static SAWF_QUEUE_BEGIN: fn(
        &mut native_sawf::QueueOwner,
        &mut native_sawf::Owner,
        &ServiceAuthority,
        wireless_ath12k::sawf::Binding,
        wireless_mac80211::service_policy::Operation,
        wireless_ath12k::sawf::class_owner::Consumer,
    ) -> core::result::Result<
        wireless_ath12k::sawf::queue_owner::State,
        native_sawf::Error,
    > = native_sawf::QueueOwner::begin::<ServiceSlots>;
    #[used]
    static SAWF_QUEUE_PREPARE: fn(
        &mut native_sawf::QueueOwner,
        &hif_start::Runtime<'_, ProbeProtocol>,
        &ServiceAuthority,
        wireless_ath12k::sawf::Binding,
    ) -> core::result::Result<
        wireless_ath12k::sawf::queue_owner::Ticket,
        native_sawf::Error,
    > = native_sawf::QueueOwner::prepare::<ProbeProtocol, ServiceSlots>;
    #[used]
    static SAWF_QUEUE_PUBLISH: fn(
        &mut native_sawf::QueueOwner,
        &hif_start::Runtime<'_, ProbeProtocol>,
        &ServiceAuthority,
    ) -> core::result::Result<bool, native_sawf::Error> =
        native_sawf::QueueOwner::publish::<ProbeProtocol, ServiceSlots>;
    #[used]
    static SAWF_QUEUE_CANCEL: fn(
        &mut native_sawf::QueueOwner,
        &hif_start::Runtime<'_, ProbeProtocol>,
    ) -> core::result::Result<(), native_sawf::Error> =
        native_sawf::QueueOwner::cancel::<ProbeProtocol>;
    #[used]
    static SAWF_QUEUE_OBSERVE: fn(
        &mut native_sawf::QueueOwner,
        &mut native_sawf::Owner,
        &ServiceAuthority,
        wireless_ath12k::sawf::queue_owner::Observation,
    ) -> core::result::Result<
        wireless_ath12k::sawf::queue_owner::State,
        native_sawf::Error,
    > = native_sawf::QueueOwner::observe::<ServiceSlots>;
    #[used]
    static SAWF_QUEUE_STATE: fn(
        &native_sawf::QueueOwner,
        wireless_ath12k::sawf::Binding,
    ) -> wireless_ath12k::sawf::queue_owner::State = native_sawf::QueueOwner::state;
    #[used]
    static SAWF_QUEUE_MAPPED: fn(
        &native_sawf::QueueOwner,
        wireless_ath12k::sawf::Binding,
        wireless_ieee80211::qos::Tid,
        wireless_mac80211::service_policy::Ticket,
    ) -> Option<wireless_ath12k::sawf::ClassId> = native_sawf::QueueOwner::mapped;
    #[used]
    static SAWF_QUEUE_ABANDON: fn(
        &mut native_sawf::QueueOwner,
        &mut native_sawf::Owner,
        wireless_ath12k::sawf::Binding,
    ) -> core::result::Result<(), native_sawf::Error> = native_sawf::QueueOwner::abandon_unmapped;
    #[used]
    static SAWF_QUEUE_UNCERTAIN: fn(
        &mut native_sawf::QueueOwner,
        wireless_ath12k::sawf::Binding,
    ) -> core::result::Result<(), native_sawf::Error> = native_sawf::QueueOwner::uncertain;
    #[used]
    static SAWF_QUEUE_CLOSE: fn(&mut native_sawf::QueueOwner) = native_sawf::QueueOwner::close;
    #[used]
    static SAWF_QUEUE_FENCE: fn(
        &mut native_sawf::QueueOwner,
        &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    ) -> core::result::Result<(), native_sawf::Error> = native_sawf::QueueOwner::retire_fenced;
    type DefaultPacket = native_sawf::DefaultPacket<super::tx_skb::Prepared<()>>;
    type DefaultTso = native_sawf::DefaultPacket<super::tx_skb::PreparedTso<()>>;
    #[used]
    static SAWF_TX_PREPARE: for<'a> fn(
        &native_sawf::QueueOwner,
        &'a hif_start::Runtime<'_, ProbeProtocol>,
        &ServiceAuthority,
        wireless_ath12k::sawf::Binding,
        wireless_mac80211::service_policy::Ticket,
        &mut Option<super::tx_skb::Skb>,
        (),
        wireless_ath12k::tx_bank::Packet,
    )
        -> core::result::Result<DefaultPacket, native_sawf::Error> =
        native_sawf::QueueOwner::prepare_default::<ProbeProtocol, ServiceSlots>;
    #[used]
    static SAWF_TX_SUBMIT: fn(
        &mut native_sawf::QueueOwner,
        &hif_start::Runtime<'_, ProbeProtocol>,
        &ServiceAuthority,
        u8,
        &mut DefaultPacket,
    ) -> core::result::Result<
        wireless_ath12k::cookie_pool::Identity,
        native_sawf::Error,
    > = |owner, runtime, authority, ring, prepared| {
        owner.submit_default(runtime, authority, ring, prepared, |_, _, _receipt| {})
    };
    #[used]
    static SAWF_TSO_PREPARE: for<'a> fn(
        &native_sawf::QueueOwner,
        &'a hif_start::Runtime<'_, ProbeProtocol>,
        &ServiceAuthority,
        wireless_ath12k::sawf::Binding,
        wireless_mac80211::service_policy::Ticket,
        &mut Option<super::tx_skb::Skb>,
        (),
        wireless_ath12k::tx_bank::Packet,
    )
        -> core::result::Result<DefaultTso, native_sawf::Error> =
        native_sawf::QueueOwner::prepare_default_tso::<ProbeProtocol, ServiceSlots>;
    #[used]
    static SAWF_TSO_SUBMIT: fn(
        &mut native_sawf::QueueOwner,
        &hif_start::Runtime<'_, ProbeProtocol>,
        &ServiceAuthority,
        u8,
        &mut DefaultTso,
    ) -> core::result::Result<u32, native_sawf::Error> =
        |owner, runtime, authority, ring, prepared| {
            owner.submit_default_tso(runtime, authority, ring, prepared, |_, _, _receipt| {})
        };
    #[used]
    static SAWF_TX_RETIRE: fn(
        &mut native_sawf::QueueOwner,
        wireless_ath12k::sawf::queue_owner::TxReceipt,
    ) -> core::result::Result<
        (),
        wireless_ath12k::sawf::queue_owner::TxRetirementError,
    > = native_sawf::QueueOwner::retire_tx;
    type DynamicPacket = native_sawf::DynamicPacket<super::tx_skb::Prepared<()>>;
    type DynamicTso = native_sawf::DynamicPacket<super::tx_skb::PreparedTso<()>>;
    #[used]
    static SAWF_DYNAMIC_NEW: fn(
        &hif_start::Runtime<'_, ProbeProtocol>,
        core::num::NonZeroU64,
        wireless_ath12k::sawf::dynamic_owner::Profile,
        usize,
    ) -> core::result::Result<
        native_sawf::DynamicOwner,
        native_sawf::Error,
    > = native_sawf::DynamicOwner::new::<ProbeProtocol>;
    #[used]
    static SAWF_DYNAMIC_ASSIGN: fn(
        &mut native_sawf::DynamicOwner,
        &mut native_sawf::Owner,
        &ServiceAuthority,
        wireless_ath12k::sawf::Binding,
        wireless_mac80211::service_policy::Operation,
        wireless_ath12k::sawf::class_owner::Consumer,
    ) -> core::result::Result<
        wireless_ath12k::sawf::dynamic_owner::Assignment,
        native_sawf::Error,
    > = native_sawf::DynamicOwner::assign::<ServiceSlots>;
    #[used]
    static SAWF_DYNAMIC_RELEASE: fn(
        &mut native_sawf::DynamicOwner,
        &mut native_sawf::Owner,
        &ServiceAuthority,
        wireless_mac80211::service_policy::Operation,
        wireless_ath12k::sawf::dynamic_owner::Assignment,
    ) -> core::result::Result<(), native_sawf::Error> =
        native_sawf::DynamicOwner::release::<ServiceSlots>;
    #[used]
    static SAWF_DYNAMIC_RETIRE: fn(
        &mut native_sawf::DynamicOwner,
        wireless_ath12k::sawf::dynamic_owner::TxReceipt,
    ) -> core::result::Result<
        (),
        wireless_ath12k::sawf::dynamic_owner::TxRetirementError,
    > = native_sawf::DynamicOwner::retire_tx;
    #[used]
    static SAWF_DYNAMIC_CLOSE: fn(&mut native_sawf::DynamicOwner) =
        native_sawf::DynamicOwner::close;
    #[used]
    static SAWF_DYNAMIC_FENCE: fn(
        &mut native_sawf::DynamicOwner,
        &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    ) -> core::result::Result<(), native_sawf::Error> = native_sawf::DynamicOwner::retire_fenced;
    #[used]
    static SAWF_TX_CANCEL: fn(
        DefaultPacket,
    ) -> Option<(super::tx_skb::Skb, super::tx_skb::Charge<()>)> = |packet| packet.cancel();
    #[used]
    static SAWF_DYNAMIC_TX_PREPARE: for<'a> fn(
        &native_sawf::DynamicOwner,
        &'a hif_start::Runtime<'_, ProbeProtocol>,
        &ServiceAuthority,
        wireless_ath12k::sawf::dynamic_owner::Assignment,
        wireless_ath12k::transport::VifTarget,
        &mut Option<super::tx_skb::Skb>,
        (),
        wireless_ath12k::tx_bank::Packet,
    ) -> core::result::Result<
        DynamicPacket,
        native_sawf::Error,
    > = native_sawf::DynamicOwner::prepare::<ProbeProtocol, ServiceSlots>;
    #[used]
    static SAWF_DYNAMIC_TX_SUBMIT: fn(
        &mut native_sawf::DynamicOwner,
        &hif_start::Runtime<'_, ProbeProtocol>,
        &ServiceAuthority,
        u8,
        &mut DynamicPacket,
    ) -> core::result::Result<
        wireless_ath12k::cookie_pool::Identity,
        native_sawf::Error,
    > = |owner, runtime, authority, ring, prepared| {
        owner.submit(runtime, authority, ring, prepared, |_, _, _receipt| {})
    };
    #[used]
    static SAWF_DYNAMIC_TX_CANCEL: fn(
        DynamicPacket,
    )
        -> Option<(super::tx_skb::Skb, super::tx_skb::Charge<()>)> = |packet| packet.cancel();
    #[used]
    static SAWF_TSO_CANCEL: fn(
        DefaultTso,
    ) -> Option<(super::tx_skb::Skb, super::tx_skb::Charge<()>)> = |packet| packet.cancel();
    #[used]
    static SAWF_DYNAMIC_TSO_PREPARE: for<'a> fn(
        &native_sawf::DynamicOwner,
        &'a hif_start::Runtime<'_, ProbeProtocol>,
        &ServiceAuthority,
        wireless_ath12k::sawf::dynamic_owner::Assignment,
        wireless_ath12k::transport::VifTarget,
        &mut Option<super::tx_skb::Skb>,
        (),
        wireless_ath12k::tx_bank::Packet,
    ) -> core::result::Result<
        DynamicTso,
        native_sawf::Error,
    > = native_sawf::DynamicOwner::prepare_tso::<ProbeProtocol, ServiceSlots>;
    #[used]
    static SAWF_DYNAMIC_TSO_SUBMIT: fn(
        &mut native_sawf::DynamicOwner,
        &hif_start::Runtime<'_, ProbeProtocol>,
        &ServiceAuthority,
        u8,
        &mut DynamicTso,
    ) -> core::result::Result<u32, native_sawf::Error> =
        |owner, runtime, authority, ring, prepared| {
            owner.submit_tso(runtime, authority, ring, prepared, |_, _, _receipt| {})
        };
    #[used]
    static SAWF_DYNAMIC_TSO_CANCEL: fn(
        DynamicTso,
    )
        -> Option<(super::tx_skb::Skb, super::tx_skb::Charge<()>)> = |packet| packet.cancel();
    use wireless_ath12k::dynamic_link::{LinkInfo, Query, ReportStamp, RouteInput, Ticket};
    use wireless_mac80211::link_reconfiguration::Authority;

    #[used]
    static AP_REMOVAL_PREPARE: fn(
        &Controller,
        wireless_ath12k::dynamic_link::ap_removal::ApRemovalRoute<'_>,
        &[u8],
    ) -> core::result::Result<htc::Pending, htc::PrepareError> = Controller::prepare_ap_removal;
    #[used]
    static AP_REMOVAL_PUBLISH: fn(
        &Controller,
        &super::service::Hif<Controller>,
        &mut htc::Pending,
        wireless_ath12k::dynamic_link::ap_removal::ApRemovalRoute<'_>,
    ) -> core::result::Result<bool, htc::PublishError> = Controller::publish_ap_removal;

    #[used]
    static AP_PROBE_ADVERTISEMENT: fn(
        &Controller,
        &wireless_ath12k::htc_ingress::Delivery<super::streaming::CpuPacket>,
        wireless_mac80211::mlme::topology::Address,
        &[htc::ProbeRoute<'_, ProbeProtocol>],
        &mut [u8],
        &mut wireless_mac80211::mlme::topology::Scratch<'_>,
    ) -> core::result::Result<
        bool,
        super::ath12k_production::dynamic_link::Failure,
    > = super::ath12k_production::dynamic_link::update_probe_response::<ProbeProtocol>;

    #[used]
    static AP_PROBE_FAILURE: fn(super::ath12k_production::dynamic_link::Failure) = |failure| {
        use super::ath12k_production::dynamic_link::Failure;
        match failure {
            Failure::Ingress(error) => kernel::pr_err!("AP probe ingress: {:?}\n", error),
            Failure::Advertisement(error) => {
                kernel::pr_err!("AP removal advertisement: {:?}\n", error)
            }
        }
    };

    #[used]
    static AP_COUNTDOWN_CONSUME: fn(
        &Controller,
        wireless_ath12k::dynamic_link::ap_removal::ApRemovalStamp,
        wireless_ath12k::dynamic_link::ap_removal::ApRemovalRoute<'_>,
    ) -> core::result::Result<
        wireless_ath12k::dynamic_link::Countdown,
        wireless_ath12k::htc_ingress::Error,
    > = Controller::consume_ap_removal_countdown;

    #[used]
    static AP_REMOVAL_FENCE: unsafe fn(
        &Controller,
        wireless_ath12k::dynamic_link::ap_removal::ApRemovalTicket,
    ) -> core::result::Result<
        (),
        wireless_ath12k::htc_ingress::Error,
    > = Controller::ap_removal_ingress_fenced;

    #[used]
    static LINK_QUERY_PREPARE: fn(
        &Controller,
        Query,
        &[RouteInput<'_>],
        &[&Controller],
        &Authority,
    ) -> core::result::Result<htc::Pending, htc::PrepareError> = Controller::prepare_link_query;
    #[used]
    static LINK_QUERY_PUBLISH: fn(
        &Controller,
        &super::service::Hif<Controller>,
        &mut htc::Pending,
        &[RouteInput<'_>],
        &[&Controller],
        &Authority,
    ) -> core::result::Result<bool, htc::PublishError> = Controller::publish_link_query;
    #[used]
    static LINK_QUERY_COMPLETE: fn(
        &Controller,
        ReportStamp,
        &[RouteInput<'_>],
        &[&Controller],
        &Authority,
    )
        -> core::result::Result<Option<LinkInfo>, htc::PrepareError> =
        |controller, stamp, routes, controllers, authority| {
            controller.complete_link_query(stamp, routes, controllers, authority, |report| {
                report
                    .observe(stamp.ticket().query().binding.link)
                    .ok()
                    .flatten()
            })
        };
    #[used]
    static LINK_QUERY_TIMEOUT: fn(
        &Controller,
        Ticket,
    ) -> core::result::Result<bool, htc_ingress::Error> = Controller::link_query_timeout_if_pending;
    #[used]
    static LINK_QUERY_ABANDON: fn(
        &Controller,
        Ticket,
    ) -> core::result::Result<(), htc_ingress::Error> = Controller::abandon_link_query;
    #[used]
    static LINK_QUERY_FENCE: unsafe fn(
        &Controller,
        Ticket,
    ) -> core::result::Result<(), htc_ingress::Error> = Controller::link_query_ingress_fenced;
    use wireless_ath12k::clock_telemetry as timing;
    use wireless_mac80211::clock_correlation as correlation;
    type ReferenceWindow = htc::clock_telemetry::ReferenceWindow;
    #[used]
    static REFERENCE_READ: fn(&Owner, correlation::Domain) -> Result<timing::TqmReferenceRead> =
        |owner, host| owner.with_runtime(|runtime| runtime.sample_tqm_reference(host));
    #[used]
    static REFERENCE_ALLOCATE: fn(
        timing::TqmReferenceBinding,
        timing::TqmReferenceRead,
        timing::TqmReferencePolicy,
        correlation::Limits,
        usize,
    ) -> core::result::Result<
        ReferenceWindow,
        htc::clock_telemetry::AllocateError,
    > = ReferenceWindow::allocate;
    #[used]
    static REFERENCE_OBSERVE: fn(
        &mut ReferenceWindow,
        timing::TqmReferenceRead,
    ) -> core::result::Result<
        Option<timing::TqmReferenceObservation>,
        timing::Error,
    > = ReferenceWindow::observe;
    #[used]
    static REFERENCE_FIT: fn(
        &mut ReferenceWindow,
    ) -> core::result::Result<correlation::Mapping, timing::Error> = ReferenceWindow::fit;
    type TwtDialogs = wireless_ath12k::twt_dialog::owner::Dialogs<
        [wireless_ath12k::twt_dialog::owner::DialogSlot; 2],
    >;
    type TwtAuthority = wireless_mac80211::twt::Authority<[wireless_mac80211::twt::Slot; 2]>;
    #[used]
    static TWT_DIALOG_RESERVE: fn(
        &mut TwtDialogs,
        &TwtAuthority,
        &wireless_ath12k::peer::Registry<'_>,
        &wireless_ath12k::wmi::Services,
        wireless_ath12k::twt_dialog::Binding,
        wireless_mac80211::twt::Ticket,
        wireless_ath12k::twt_dialog::Command,
    ) -> core::result::Result<
        wireless_ath12k::twt_dialog::owner::Submission,
        wireless_ath12k::twt_dialog::Error,
    > = TwtDialogs::reserve;
    #[used]
    static TWT_DIALOG_CANCEL: fn(
        &mut TwtDialogs,
        &mut TwtAuthority,
        &wireless_ath12k::twt_dialog::owner::Submission,
    )
        -> core::result::Result<(), wireless_ath12k::twt_dialog::Error> = TwtDialogs::cancel;
    #[used]
    static TWT_DIALOG_TIMEOUT: fn(
        &TwtDialogs,
        &mut TwtAuthority,
        &wireless_ath12k::twt_dialog::owner::Submission,
    )
        -> core::result::Result<(), wireless_ath12k::twt_dialog::Error> = TwtDialogs::timeout;
    #[used]
    static TWT_DIALOG_FENCE: fn(
        &mut TwtDialogs,
        &mut TwtAuthority,
        &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    )
        -> core::result::Result<(), wireless_ath12k::twt_dialog::Error> = TwtDialogs::retire_fenced;
    #[used]
    static PEER_PRIORITY_PREPARE: fn(
        &Controller,
        &[&Controller],
        wireless_ath12k::peer_link_priority::Projection<'_>,
        &mut [u8],
    ) -> core::result::Result<htc::Pending, htc::PrepareError> =
        Controller::prepare_peer_link_priority;
    #[used]
    static PEER_PRIORITY_PUBLISH: fn(
        &Controller,
        &super::service::Hif<Controller>,
        &mut htc::Pending,
        &[&Controller],
        &[wireless_ath12k::peer::LinkId],
        wireless_ath12k::peer_link_priority::Publication<'_>,
    ) -> core::result::Result<bool, htc::PublishError> = Controller::publish_peer_link_priority;
    #[used]
    static TWT_DIALOG_PREPARE: fn(
        &Controller,
        &TwtDialogs,
        &TwtAuthority,
        &wireless_ath12k::twt_dialog::owner::Submission,
    ) -> core::result::Result<htc::Pending, htc::PrepareError> = Controller::prepare_twt_dialog;
    #[used]
    static TWT_DIALOG_PUBLISH: fn(
        &Controller,
        &super::service::Hif<Controller>,
        &mut htc::Pending,
        &mut TwtDialogs,
        &TwtAuthority,
    ) -> core::result::Result<bool, htc::PublishError> = Controller::publish_twt_dialog;
    #[used]
    static TWT_DIALOG_COMPLETE: fn(
        &Controller,
        &mut TwtDialogs,
        &mut TwtAuthority,
        wireless_ath12k::twt_dialog::owner::Observation,
        wireless_mac80211::twt::Completion,
    ) -> core::result::Result<(), htc_ingress::Error> = Controller::complete_twt_dialog;
    #[used]
    static TWT_RADIO_PREPARE: fn(
        &Controller,
        wireless_ath12k::twt_dialog::RadioCommand,
    ) -> core::result::Result<htc::Pending, htc::PrepareError> = Controller::prepare_twt_radio;
    #[used]
    static TWT_RADIO_PHASE: fn(
        &Controller,
    ) -> core::result::Result<
        wireless_ath12k::transport::TwtRadioPhase,
        htc_ingress::Error,
    > = Controller::twt_radio_phase;
    #[used]
    static TWT_RADIO_TIMEOUT: fn(
        &Controller,
        wireless_ath12k::transport::ControlTicket,
    ) -> core::result::Result<bool, htc_ingress::Error> = Controller::twt_radio_timeout;
    use super::ath12k_production::wsi_load as native_wsi;
    #[used]
    static WSI_MEMBER: fn(
        &hif_start::Runtime<'_, ProbeProtocol>,
        wireless_ath12k::wsi_load::Profile,
    ) -> core::result::Result<native_wsi::Member, native_wsi::Error> =
        native_wsi::Member::observe::<ProbeProtocol>;
    #[used]
    static WSI_GROUP_NEW: fn(
        core::num::NonZeroU64,
        &[native_wsi::Member],
    ) -> core::result::Result<native_wsi::Group, native_wsi::Error> = native_wsi::Group::new;
    #[used]
    static WSI_GROUP_OBSERVE: fn(
        &mut native_wsi::Group,
        core::num::NonZeroU64,
        &[wireless_ath12k::wsi_load::Peer],
    ) -> core::result::Result<(), native_wsi::Error> = native_wsi::Group::observe;
    #[used]
    static WSI_GROUP_ADVANCE: fn(
        &mut native_wsi::Group,
        &hif_start::Runtime<'_, ProbeProtocol>,
    )
        -> core::result::Result<native_wsi::Progress, native_wsi::Error> =
        native_wsi::Group::advance::<ProbeProtocol>;
    #[used]
    static WSI_GROUP_BLOCK: fn(
        &mut native_wsi::Group,
    ) -> core::result::Result<(), native_wsi::Error> = native_wsi::Group::block;
    #[used]
    static WSI_GROUP_ALLOW: fn(
        &mut native_wsi::Group,
    ) -> core::result::Result<(), native_wsi::Error> = native_wsi::Group::allow;
    #[used]
    static WSI_GROUP_CLOSE: fn(&mut native_wsi::Group) = native_wsi::Group::close;
    #[used]
    static WSI_GROUP_SUBMITTED: fn(&native_wsi::Group) -> Option<core::num::NonZeroU64> =
        native_wsi::Group::submitted_revision;
    #[used]
    static WSI_GROUP_RETIRE: fn(
        &mut native_wsi::Group,
        &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    ) -> core::result::Result<(), native_wsi::Error> = native_wsi::Group::retire_fenced;
    #[used]
    static WSI_PREPARE: fn(
        &Controller,
        &mut wireless_ath12k::wsi_load::Owner,
    ) -> core::result::Result<Option<htc::Pending>, htc::PrepareError> =
        Controller::prepare_wsi_load;
    #[used]
    static WSI_PUBLISH: fn(
        &Controller,
        &super::service::Hif<Controller>,
        &mut htc::Pending,
        &mut wireless_ath12k::wsi_load::Owner,
        &[wireless_ath12k::wsi_load::Peer],
    ) -> core::result::Result<bool, htc::PublishError> = Controller::publish_wsi_load;
    #[used]
    static WSI_CANCEL: fn(
        &Controller,
        &mut htc::Pending,
        &mut wireless_ath12k::wsi_load::Owner,
    ) -> core::result::Result<(), htc::PublishError> = Controller::cancel_wsi_load;
    #[used]
    static WSI_CANCEL_UNMAPPED: fn(
        &Controller,
        &mut wireless_ath12k::wsi_load::Owner,
        wireless_ath12k::transport::Reservation,
    ) -> core::result::Result<
        (),
        wireless_ath12k::transport::RetirementError,
    > = Controller::cancel_wsi_load_unmapped;
    use hif_start::umac_pair;
    type RecoveryPair = umac_pair::Owner<ProbeProtocol>;
    #[used]
    static RECOVERY_PAIR_PREPARE: fn(
        [Owner; 2],
        &wlfw_group::Group,
        Arc<dyn wlfw_group::Kick>,
        NonZeroU64,
        NonZeroU64,
    ) -> core::result::Result<
        Option<KBox<RecoveryPair>>,
        umac_pair::Failure,
    > = RecoveryPair::prepare;
    #[used]
    static RECOVERY_PAIR_ACTIVATE: unsafe fn(
        &mut RecoveryPair,
        [&remoteproc::UserPd; 2],
    ) -> core::result::Result<(), umac_pair::Failure> = RecoveryPair::activate;
    // The compile-only probe has no actual upper REO owner and therefore
    // cannot advance a live recovery. The production composition
    // instantiates advance with the actual retained Wave7 protocol.
    #[used]
    static RECOVERY_PAIR_CANCEL: fn(&mut RecoveryPair) -> Result = RecoveryPair::discard_private;
    #[used]
    static RECOVERY_PAIR_INVALIDATE: fn(&mut RecoveryPair) = RecoveryPair::invalidate;

    // Force actual ARM64 code generation for all three SMPS transport
    // entry points without executing an unqualified radio operation.
    #[used]
    static SMPS_POLICY: fn(
        &Controller,
        wireless_ath12k::smps_control::Command,
    ) -> core::result::Result<htc::Pending, htc::PrepareError> = Controller::prepare_smps_policy;
    #[used]
    static SMPS_PEER: fn(
        &Controller,
        &wireless_ath12k::smps_control::PeerProjection,
        &wireless_mac80211::smps::Authority,
        wireless_mac80211::smps::Context,
        wireless_mac80211::smps::Streams,
    ) -> core::result::Result<htc::Pending, htc::PrepareError> = Controller::prepare_smps_peer;
    #[used]
    static SMPS_PUBLISH: fn(
        &Controller,
        &super::service::Hif<Controller>,
        &mut htc::Pending,
        wireless_ath12k::smps_control::Authorization<'_>,
    ) -> core::result::Result<bool, htc::PublishError> = Controller::publish_smps;

    #[used]
    static PPE_ROUTE_PREPARE: fn(
        &Controller,
        wireless_ath12k::ppe_direct_switch::peer_route::RoutePort<'_>,
        wireless_ath12k::peer::LinkId,
        wireless_ath12k::ppe_direct_switch::peer_route::RouteParameters,
    ) -> core::result::Result<htc::Pending, htc::PrepareError> = Controller::prepare_ppe_route;
    #[used]
    static PPE_ROUTE_PUBLISH: fn(
        &Controller,
        &super::service::Hif<Controller>,
        &mut htc::Pending,
        wireless_ath12k::ppe_direct_switch::peer_route::RoutePort<'_>,
    ) -> core::result::Result<bool, htc::PublishError> = Controller::publish_ppe_route;
    #[used]
    static PPDU_PREPARE: fn(
        &Controller,
        wireless_ath12k::transport::Radio,
        u16,
    ) -> core::result::Result<Option<htc::Pending>, htc::PrepareError> =
        Controller::prepare_ppdu_stats;
    #[used]
    static PPDU_INSPECT_USER: fn(
        &Controller,
        BootIdentity,
        &[u8],
        wireless_ath12k::ppdu_telemetry::PeerTid,
    ) -> core::result::Result<
        Option<wireless_ath12k::ppdu_telemetry::local::CurrentUser>,
        wireless_ath12k::ppdu_telemetry::local::Error,
    > = Controller::inspect_wbe_ppdu_user;
    #[used]
    static UL_OFDMA_PREPARE: fn(
        &Controller,
        wireless_ath12k::ul_ofdma::Request<'_>,
    ) -> core::result::Result<htc::Pending, htc::PrepareError> = Controller::prepare_ul_ofdma;
    #[used]
    static UL_OFDMA_PUBLISH: fn(
        &Controller,
        &super::service::Hif<Controller>,
        &mut htc::Pending,
        wireless_ath12k::ul_ofdma::Request<'_>,
    ) -> core::result::Result<bool, htc::PublishError> = Controller::publish_ul_ofdma;
    #[used]
    static UL_OFDMA_EXPIRE: fn(
        &Controller,
        wireless_ath12k::ul_ofdma::Ticket,
    ) -> core::result::Result<bool, htc_ingress::Error> = Controller::expire_ul_ofdma;
    #[used]
    static UL_OFDMA_DRAIN: fn(
        &Controller,
        wireless_ath12k::ul_ofdma::Ticket,
    ) -> core::result::Result<(), htc_ingress::Error> = Controller::drain_ul_ofdma;
    #[used]
    static UL_OFDMA_RETIRE: fn(
        &Controller,
        wireless_ath12k::ul_ofdma::Ticket,
    ) -> core::result::Result<(), htc_ingress::Error> = Controller::retire_ul_ofdma_fenced;
    #[used]
    static ECHO_PREPARE: fn(&Controller) -> core::result::Result<htc::Pending, htc::PrepareError> =
        Controller::prepare_echo;
    #[used]
    static ECHO_STATE: fn(
        &Controller,
        wireless_ath12k::wmi_echo::Ticket,
    ) -> core::result::Result<
        wireless_ath12k::wmi_echo::State,
        htc_ingress::Error,
    > = Controller::echo_state;
    #[used]
    static ECHO_RECEIPT: fn(
        &Controller,
        wireless_ath12k::wmi_echo::Ticket,
    ) -> core::result::Result<
        Option<wireless_ath12k::wmi_echo::Receipt>,
        htc_ingress::Error,
    > = Controller::take_echo_receipt;
    #[used]
    static ECHO_TIMEOUT: fn(
        &Controller,
        wireless_ath12k::wmi_echo::Ticket,
    ) -> core::result::Result<bool, htc_ingress::Error> = Controller::echo_timeout_if_pending;
    #[used]
    static BROADCAST_TTLM_ARM: fn(
        &Controller,
        &mut wireless_ath12k::broadcast_ttlm::Slot,
        wireless_ath12k::broadcast_ttlm::Ticket,
        wireless_ath12k::transport::VifTarget,
    ) -> core::result::Result<(), htc::PrepareError> = Controller::arm_broadcast_ttlm;
    #[used]
    static BROADCAST_TTLM_PREPARE: fn(
        &Controller,
        &mut wireless_ath12k::broadcast_ttlm::Slot,
        wireless_ath12k::broadcast_ttlm::Ticket,
        &[u8],
        &wireless_ath12k::broadcast_ttlm::QualifiedBeacons<'_>,
    ) -> core::result::Result<
        htc::broadcast_mapping::Pending,
        htc::PrepareError,
    > = Controller::prepare_broadcast_ttlm;
    #[used]
    static BROADCAST_TTLM_PUBLISH: fn(
        &Controller,
        &super::service::Hif<Controller>,
        &mut htc::broadcast_mapping::Pending,
        &mut wireless_ath12k::broadcast_ttlm::Slot,
        &mut wireless_mac80211::tid_link::Authority,
        htc::broadcast_mapping::Cohort<'_, '_, ProbeProtocol>,
    ) -> core::result::Result<bool, htc::PublishError> = Controller::publish_broadcast_ttlm;
    #[used]
    static BROADCAST_TTLM_CANCEL: fn(
        &Controller,
        &mut htc::broadcast_mapping::Pending,
        &mut wireless_ath12k::broadcast_ttlm::Slot,
    ) -> core::result::Result<(), htc::PublishError> = Controller::cancel_broadcast_ttlm;

    #[used]
    static BEACON_PREPARE: fn(
        &Controller,
        wireless_ath12k::wmi_beacon::Template<'_>,
        &mut [u8],
    ) -> core::result::Result<htc::Pending, htc::PrepareError> = Controller::prepare_beacon;
    #[used]
    static MANAGEMENT_PREPARE: fn(
        &Controller,
        wireless_ath12k::mgmt_tx::Intent,
        &mut Option<htc::management::Packet>,
        &mut Option<htc::management::Pending>,
    ) -> core::result::Result<(), htc::management::ErrorKind> = Controller::prepare_management;
    #[used]
    static MANAGEMENT_PUBLISH: fn(
        &Controller,
        &super::service::Hif<Controller>,
        &mut Option<htc::management::Pending>,
    ) -> core::result::Result<
        Option<wireless_ath12k::mgmt_tx::Identity>,
        htc::management::ErrorKind,
    > = Controller::publish_management;
    #[used]
    static MANAGEMENT_CANCEL: fn(
        &Controller,
        &mut Option<htc::management::Pending>,
    ) -> core::result::Result<
        htc::management::Retired,
        htc::management::ErrorKind,
    > = Controller::cancel_management;
    #[used]
    static MANAGEMENT_TIMEOUT: fn(
        &Controller,
        wireless_ath12k::mgmt_tx::Identity,
    ) -> core::result::Result<(), htc::management::ErrorKind> = Controller::management_timeout;
    #[used]
    static KEY_PREPARE: fn(
        &Controller,
        &mut wireless_ath12k::key_program::Transaction<
            [Option<wireless_ath12k::key_program::LinkStep>; 1],
            [wireless_ath12k::key_program::QueueStep; 0],
        >,
        &wireless_mac80211::rx_security::Keys<[u8; 16]>,
        wireless_ath12k::peer::LinkId,
    ) -> core::result::Result<htc::Pending, htc::PrepareError> =
        Controller::prepare_key::<[u8; 16]>;
    #[used]
    static KEY_TIMEOUT: fn(
        &Controller,
        wireless_ath12k::wmi_key::Ticket,
    ) -> core::result::Result<
        wireless_ath12k::wmi_key::Receipt,
        htc_ingress::Error,
    > = Controller::key_timeout;
    use super::regulatory_control::{
        FirmwareDomain, Input as RegulatoryInput, Owner as RegulatoryOwner,
    };
    use wireless_ath12k::{
        radio_profile::BootBands,
        regulatory_policy::Policy,
        wmi_regulatory::{Country, Modulation},
    };
    use wireless_cfg80211::regulatory as rf;
    use wireless_ieee80211::channel::Channel;

    type ScanPower =
        fn(Channel, Modulation) -> Option<wireless_ath12k::regulatory_policy::native::Evidence>;
    #[used]
    static NATIVE_REGULATORY_INPUT: fn(
        &BootBands,
        rf::HostScanPolicy<'_>,
        Option<Country>,
        Policy,
        u64,
        ScanPower,
    ) -> Result<RegulatoryInput> = RegulatoryInput::native;
    #[used]
    static REGULATORY_DEADLINE: fn(&RegulatoryOwner) -> Option<u64> = RegulatoryOwner::deadline;
    #[used]
    static DOMAIN_SOURCE: for<'a> fn(&'a FirmwareDomain) -> rf::Source<'a> = FirmwareDomain::source;
    #[used]
    static DOMAIN_RADIO: fn(&FirmwareDomain) -> wireless_ath12k::transport::Radio =
        FirmwareDomain::radio;
    #[used]
    static DOMAIN_ALPHA2: fn(&FirmwareDomain) -> [u8; 2] = FirmwareDomain::alpha2;
    #[used]
    static DOMAIN_DFS: fn(&FirmwareDomain) -> rf::DfsRegion = FirmwareDomain::dfs_region;
    #[used]
    static DOMAIN_REPORT: fn(
        &FirmwareDomain,
        wireless_cfg80211::inventory::WiphyId,
    ) -> wireless_cfg80211::dispatch::replies::RegDomain<'_> = FirmwareDomain::report;
    #[used]
    static DOMAIN_CHANNELS: fn(&FirmwareDomain) -> &[wireless_ath12k::wmi_regulatory::ScanChannel] =
        FirmwareDomain::channels;
    #[used]
    static FIRMWARE_DOMAIN: for<'a> fn(
        &super::regulatory_control::Owner,
        &hif_start::Runtime<'a, ProbeProtocol>,
    ) -> Result<
        Option<super::regulatory_control::FirmwareDomain>,
    > = super::regulatory_control::Owner::firmware_domain::<ProbeProtocol>;
    #[used]
    static NATIVE_POLICY: for<'a> fn(
        &super::regulatory_control::Owner,
        &hif_start::Runtime<'a, ProbeProtocol>,
    )
        -> Result<Option<super::regulatory_control::NativePolicy>> =
        super::regulatory_control::Owner::native_policy::<ProbeProtocol>;
    #[used]
    static NATIVE_FREQUENCY: fn(
        &super::wireless_core::Rf<super::regulatory_control::NativePolicy>,
        Channel,
        wireless_cfg80211::dispatch::replies::Frequency,
        u64,
    ) -> wireless_cfg80211::dispatch::Result<
        wireless_cfg80211::dispatch::replies::Frequency,
    > = super::regulatory_control::NativePolicy::frequency;
    #[used]
    static COMPLETE_RADAR: fn(
        &Controller,
        wireless_ath12k::wmi_dfs::Receipt,
    )
        -> core::result::Result<(), wireless_ath12k::htc_ingress::Error> =
        Controller::complete_radar;
    #[used]
    static NATIVE_CURRENT: for<'a> fn(
        &'a super::wireless_core::Rf<super::regulatory_control::NativePolicy>,
        &Controller,
        wireless_ath12k::transport::Radio,
        u64,
    ) -> wireless_cfg80211::dispatch::Result<
        Option<&'a super::regulatory_control::NativePolicy>,
    > = super::regulatory_control::NativePolicy::current_policy::<ProbeProtocol>;
    #[used]
    static NATIVE_AP_REQUEST: fn(
        &super::regulatory_control::NativePolicy,
        &Controller,
        wireless_cfg80211::regulatory::ChannelDef,
        wireless_cfg80211::regulatory::Phy,
        u64,
    ) -> wireless_cfg80211::dispatch::Result<
        wireless_cfg80211::regulatory::Request,
    > = super::regulatory_control::NativePolicy::ap_request::<ProbeProtocol>;
    #[used]
    static DOMAIN_CURRENT: for<'a> fn(
        &super::regulatory_control::Owner,
        &hif_start::Runtime<'a, ProbeProtocol>,
        &super::regulatory_control::FirmwareDomain,
    ) -> Result<bool> = super::regulatory_control::Owner::domain_current::<ProbeProtocol>;
    #[used]
    static SCAN_START: for<'a, 'b> fn(
        &super::regulatory_control::Owner,
        &hif_start::Runtime<'a, ProbeProtocol>,
        wireless_ath12k::transport::VifTarget,
        wireless_ath12k::scan::Request<'b>,
        &mut [u8],
    )
        -> core::result::Result<htc::Pending, htc::PrepareError> =
        super::regulatory_control::Owner::prepare_scan_start::<ProbeProtocol>;
    #[used]
    static SCAN_STOP: fn(
        &Controller,
        wireless_ath12k::scan::Identity,
    ) -> core::result::Result<htc::Pending, htc::PrepareError> = Controller::prepare_scan_stop;
    #[used]
    static SCAN_TIMEOUT: fn(
        &Controller,
        wireless_ath12k::scan::Identity,
    ) -> core::result::Result<(), htc_ingress::Error> = Controller::scan_timeout;
    type Registration = wlfw::Registration<ProbeControl>;
    type MonitorRegistration = super::monitor_netdev::Registered<ProbeProtocol>;
    type MonitorRadio = super::monitor_wiphy::Registered<ProbeProtocol>;
    #[used]
    static MONITOR_RADIO: unsafe fn(
        &Owner,
        &super::monitor_wiphy::Limits<'_>,
        &CStr,
        u32,
    ) -> Result<Arc<MonitorRadio>> = MonitorRadio::register;
    #[used]
    static MONITOR_RADIO_RECOVERY: fn(
        Arc<MonitorRadio>,
    )
        -> Arc<dyn super::monitor_netdev::Callbacks<ProbeProtocol>> = |radio| radio;
    #[used]
    static MONITOR_RADIO_DRAIN: fn(&MonitorRadio) -> Option<wireless_ath12k::transport::VifTarget> =
        MonitorRadio::pending_drain;
    #[used]
    static MONITOR_RADIO_COMPLETE: unsafe fn(
        &MonitorRadio,
        wireless_ath12k::transport::VifTarget,
    ) -> Result = MonitorRadio::complete_drain;
    #[used]
    static MONITOR_REGISTER: unsafe fn(
        &Owner,
        core::ptr::NonNull<core::ffi::c_void>,
        &CStr,
        wireless_ath12k::monitor_control::Config,
    ) -> Result<Arc<MonitorRegistration>> = MonitorRegistration::register;
    #[used]
    static MONITOR_RETUNE: fn(
        &Arc<MonitorRegistration>,
        Option<super::wiphy::Interface>,
        super::regulatory_control::Candidate,
    ) -> Result = MonitorRegistration::set_tuning;
    #[used]
    static MONITOR_DRAIN_REQUEST: fn(
        &MonitorRegistration,
    ) -> Option<wireless_ath12k::transport::VifTarget> = MonitorRegistration::pending_drain;
    #[used]
    static MONITOR_DRAIN_COMPLETE: unsafe fn(
        &Arc<MonitorRegistration>,
        wireless_ath12k::transport::VifTarget,
    ) -> Result = MonitorRegistration::complete_drain;
    #[used]
    static MONITOR_UNREGISTER: fn(&MonitorRegistration) -> Result =
        MonitorRegistration::unregister_idle;
    #[used]
    static MONITOR_RECOVERY: fn(
        Arc<MonitorRegistration>,
    ) -> Arc<dyn super::monitor_netdev::Callbacks<ProbeProtocol>> = |registration| registration;

    #[used]
    static PREPARE: fn(
        &Device<Bound>,
        &platform_resources::Owner,
        &peer_group::Group,
        Arc<wireless_ath12k::platform_lifecycle::Admission>,
        core::num::NonZeroU32,
        ProbeProtocol,
    ) -> Result<Owner> = Owner::prepare;
    #[used]
    static REGISTER: fn(
        platform_resources::Owner,
        firmware_memory::Group,
        wlfw_group::Group,
        wlfw_files::Files,
        Owner,
        core::num::NonZeroU32,
        ProbeControl,
    ) -> Result<Registration> = Registration::new;
    #[used]
    static START: fn(&Registration, &remoteproc::UserPd, NonZeroU64) -> Result =
        Registration::start;
    #[used]
    static CLOSE: fn(&Owner) -> Result = Owner::close;
    #[used]
    static MASK: fn(&Owner) -> Result = Owner::mask;
    #[used]
    static JOIN: fn(&Owner) -> Result = Owner::join;
    #[used]
    static DRAIN: for<'a> fn(
        &'a Owner,
        &'a wireless_ath12k::platform_lifecycle::Quiesced,
    ) -> Result<hif_start::Drained<'a, ProbeProtocol>> = Owner::drain;
    #[used]
    static RELEASE: unsafe fn(
        &Owner,
        &wireless_ath12k::platform_lifecycle::GroupDrained<'_>,
    ) -> Result = Owner::release;
}

#[allow(
    dead_code,
    reason = "compile-only native group datapath startup qualification"
)]
#[path = "../adapter/datapath_group.rs"]
mod datapath_group;

#[allow(dead_code, reason = "compile-only physical WSI graph qualification")]
#[path = "../adapter/ath12k_platform.rs"]
mod ath12k_platform;

#[path = "../adapter/ath12k_production.rs"]
mod ath12k_production;

#[used]
static PLATFORM_GRAPH: fn(
    &kernel::device::Device<kernel::device::Bound>,
) -> Result<ath12k_platform::Graph, kernel::error::Error> = ath12k_platform::Graph::discover;

#[used]
static PLATFORM_ACQUIRE: unsafe fn(
    &kernel::device::Device<kernel::device::Bound>,
    wireless_ath12k::transport::BootIdentity,
) -> Result<
    kernel::alloc::KBox<ath12k_platform::PreparedMember>,
    kernel::error::Error,
> = ath12k_platform::PreparedMember::acquire;

#[used]
static PLATFORM_SEAL: fn(
    &mut Option<ath12k_platform::PendingGroup>,
    u8,
    kernel::sync::Arc<wireless_ath12k::platform_lifecycle::Admission>,
) -> Result<ath12k_platform::ReadyGroup, kernel::error::Error> =
    ath12k_platform::PendingGroup::seal;

#[used]
static PLATFORM_ADMISSION: fn(
    &ath12k_platform::ReadyGroup,
)
    -> kernel::sync::Arc<wireless_ath12k::platform_lifecycle::Admission> =
    ath12k_platform::ReadyGroup::admission;

// Retain the concrete recovery operations in the shared adapter codegen
// audit too, rather than suppressing dead-code diagnostics for the mailbox.
mod recovery_mailbox_check {
    use super::wave7_umac_mailbox::{Armed, Prepared};
    use core::num::NonZeroU32;
    use kernel::prelude::*;
    use wireless_ath12k::htt::umac_recovery::{Acknowledgement, Observation, Setup};

    #[used]
    static PREPARED_IRQ: fn(&Prepared) -> NonZeroU32 = Prepared::irq;
    #[used]
    static ARMED_IRQ: fn(&Armed) -> NonZeroU32 = Armed::irq;
    #[used]
    static PENDING: fn(&Armed) -> bool = Armed::notification_pending;
    #[used]
    static REARM: unsafe fn(&Armed) -> Result = Armed::rearm_notification;
    #[used]
    static OBSERVE: fn(&mut Armed, Setup) -> Result<Observation> = Armed::observe;
    #[used]
    static CONSUME: fn(&mut Armed, Observation) -> Result = Armed::consume_initiation;
    #[used]
    static ACK: fn(&mut Armed, Acknowledgement) -> Result = Armed::acknowledge;
}

// Compile the TX monitor codec against the actual ARM64 kernel ABI.
// The probe owns no TX monitor DMA rings and must never publish a filter.
mod tx_monitor_codegen {
    use wireless_ath12k::tx_monitor::{
        CONFIG_BYTES, Completion, Config, Destination, End, Error, PacketReference, Phy, PowerPair,
        Ppdu, Record, Reuse, Tlv,
    };

    #[used]
    static CONFIG: fn(Config) -> Result<[u8; CONFIG_BYTES], Error> = Config::encode;
    #[used]
    static TLV: for<'a> fn(&'a [u8]) -> Result<(Tlv<'a>, &'a [u8]), Error> =
        |bytes| Tlv::split(bytes);
    #[used]
    static DECODE: for<'a> fn(Tlv<'a>) -> Result<Record<'a>, Error> = |tlv| tlv.decode();
    #[used]
    static DESTINATION: fn(Destination) -> Completion = Destination::completion;
    #[used]
    static TERMINAL: fn(End<'_>) -> (Reuse, PowerPair) = |end| (end.reuse(), end.commanded_power());
    #[used]
    static PROGRAMMED: fn(Phy<'_>) -> PowerPair = |phy| phy.programmed_power();
    #[used]
    static GRANTED: fn(Ppdu<'_>) -> PowerPair = |ppdu| ppdu.granted_power();
    #[used]
    static PACKET: fn(PacketReference<'_>) -> (u64, u16, bool, bool, bool) = |packet| {
        (
            packet.cookie(),
            packet.dma_bytes(),
            packet.continuation(),
            packet.truncated(),
            packet.has_reserved_bits(),
        )
    };
}

#[path = "../adapter/wave7_datapath.rs"]
#[allow(dead_code, reason = "compile-only native Wave7 qualification")]
mod wave7_datapath;

#[path = "wave7_datapath_check.rs"]
mod wave7_datapath_check;

#[allow(dead_code, reason = "compile the original shared frontend graph")]
#[path = "../adapter/genl.rs"]
mod genl;

#[allow(dead_code, reason = "compile the original shared frontend graph")]
#[path = "../adapter/netdev.rs"]
mod netdev;

#[allow(dead_code, reason = "compile the original shared frontend graph")]
#[path = "../adapter/production_core.rs"]
mod production_core;
