// SPDX-License-Identifier: GPL-2.0-only
//! Code-generation-only qualification of the native station data transaction.
//! These retained function pointers never run against hardware.
use super::{htc, streaming};
use kernel::prelude::*;
use wireless_ath12k::{htc_ingress, transport::BootIdentity};

struct WaveProtocol;
impl super::datapath::Sink<super::tx_skb::Owner<super::wave7_datapath::DataCharge>>
    for WaveProtocol
{
    fn tx_eligible(&self, _: &super::tx_skb::Owner<super::wave7_datapath::DataCharge>) -> bool {
        true
    }
    fn tx_retired(
        &self,
        _: super::completions::TxResult<super::tx_skb::Owner<super::wave7_datapath::DataCharge>>,
    ) {
    }
    fn tx_notification(&self, _: wireless_ath12k::wbm::Completion) {}
    fn tx_invalid(&self, _: wireless_ath12k::wbm::Completion, _: wireless_ath12k::cookie::Error) {}
    fn tx_aborted(
        &self,
        _: super::tx_skb::Owner<super::wave7_datapath::DataCharge>,
        _: &wireless_ath12k::platform_lifecycle::Quiesced,
    ) {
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
            wireless_ath12k::reo::Completion<wireless_ath12k::reo::Ticket>,
            super::completions::StatusFailure,
        >,
    ) {
    }
    fn reo_aborted(&self, _: wireless_ath12k::reo::Aborted<wireless_ath12k::reo::Ticket>) {}
    fn monitor_policy(&self) -> wireless_ath12k::monitor_output::Policy {
        wireless_ath12k::monitor_output::Policy::default()
    }
    fn monitor(&self, _: wireless_ath12k::monitor_status::Delivery<'_>) {}
    fn process(&self, _: wireless_ath12k::dp_service::Group) -> super::napi::Process {
        super::napi::Process::Ready
    }
    fn ring_fault(&self, _: wireless_ath12k::dp_service::Work, _: super::completions::ReadFault) {}
    fn fault(&self, _: u8, _: super::datapath::Fault) {}
    fn drain(&self, _: &wireless_ath12k::platform_lifecycle::Quiesced) -> Result {
        Ok(())
    }
}
impl htc::Protocol for WaveProtocol {
    type Metadata = super::wave7_datapath::DataCharge;
    type Sink = Self;
    fn datapath_sink(&self, _: BootIdentity) -> Result<Self::Sink> {
        Ok(Self)
    }
    fn receive(&self, _: BootIdentity, _: htc_ingress::Event, _: streaming::CpuPacket) {}
    fn management_retired(&self, _: htc::management::Retired) {}
    fn rejected(&self, _: BootIdentity, _: htc_ingress::Error) {}
    fn fault(&self, _: BootIdentity, _: htc::Fault) {}
    fn monitor_drain(&self, _: wireless_ath12k::transport::VifTarget) {}
}

use super::{host_skb::HostSkb, wave7_datapath as wave, wireless_core};
type Profile = wireless_cfg80211::inventory::Profile<'static>;
type Policy = wireless_cfg80211::regulatory::Policy<'static>;
type Authorities<'a, 'i, 'r> = wave::Authorities<'a, 'i, 'r, Profile, Policy>;
type Link<'a> = wave::StationLink<'a, [u8; 16]>;
type Staged<'a> = wave::Staged<'a, WaveProtocol>;
#[used]
static WAVE_NEW: for<'a> fn(
    &'a super::datapath::RadioOf<WaveProtocol>,
) -> Result<KBox<Staged<'a>>> = |physical| Staged::new(physical);
#[used]
static WAVE_PREPARE: fn(
    &mut Staged<'_>,
    &htc::Controller<WaveProtocol>,
    &mut Authorities<'_, '_, '_>,
    &Link<'_>,
    &mut Option<wave::Pending>,
) -> core::result::Result<(), wave::Failure> = |staged, controller, authorities, link, slot| {
    staged.prepare(controller, authorities, link, slot)
};
#[used]
static WAVE_PUBLISH: fn(
    &mut Staged<'_>,
    &htc::Controller<WaveProtocol>,
    &mut Authorities<'_, '_, '_>,
    &Link<'_>,
    &[u8],
) -> core::result::Result<
    wireless_ath12k::cookie_pool::Identity,
    wave::Failure,
> = |staged, controller, authorities, link, ring| {
    staged.publish(controller, authorities, link, ring)
};
#[used]
static WAVE_RETURN: fn(
    &mut Staged<'_>,
    &mut wireless_core::Radio<HostSkb>,
    &mut Option<wave::Pending>,
) -> core::result::Result<(), wave::Failure> =
    |staged, radio, output| staged.return_unpublished(radio, output);
#[used]
static WAVE_TERMINAL: fn(
    super::tx_skb::Completed<wave::DataCharge>,
) -> core::result::Result<
    wave::Terminal<wave::DataCharge>,
    super::tx_skb::Completed<wave::DataCharge>,
> = |completed| wave::Terminal::from_completed(completed, Some);
#[used]
static WAVE_COMPLETE: fn(
    &mut wave::Terminal<wave::DataCharge>,
    &mut wireless_core::Radio<HostSkb>,
    &wave::status::Queue,
    u64,
) -> core::result::Result<
    (HostSkb, wireless_mac80211::runtime::tx::Terminal, bool),
    wave::Failure,
> = wave::Terminal::join;

// Retained only to monomorphize the real process-context RX handoff.
struct WaveEndpoint;
// SAFETY: this compile-only fixture drops packets and performs no callbacks.
unsafe impl super::netdev::Transmit for WaveEndpoint {
    type Route = wireless_cfg80211::inventory::Activation;
    fn submit(
        &self,
        _: wireless_cfg80211::endpoint::Activation<Self::Route>,
        _: HostSkb,
    ) -> super::netdev::Submission {
        super::netdev::Submission::Dropped
    }
}

type Deferred = wave::receive::Deferred;
#[used]
static WAVE_RX_NEW: fn(
    wireless_cfg80211::endpoint::Activation<wireless_cfg80211::inventory::Activation>,
    super::rx_skb::Batch,
) -> core::result::Result<Deferred, super::rx_skb::DeliveryError> = Deferred::new;
#[used]
static WAVE_RX_VALIDATE: fn(
    Deferred,
    &wireless_ath12k::peer::Registry<'_>,
    &wireless_ath12k::rx_admission::KeyTables<'_, [u8; 32]>,
    wireless_ath12k::rx_admission::Policy,
    &super::rx_skb::Destination<'_>,
) -> core::result::Result<
    wave::receive::Validated,
    (super::rx_skb::DeliveryError, Deferred),
> = wave::receive::Deferred::validate;

#[used]
static WAVE_RX_PREPARE: fn(
    wave::receive::Validated,
    &kernel::sync::Arc<super::netdev::Endpoint<WaveEndpoint>>,
    super::genl::Publisher,
    &super::genl::Net,
) -> core::result::Result<
    wave::receive::Publication<WaveEndpoint>,
    super::rx_skb::DeliveryError,
> = wave::receive::Validated::prepare;
#[used]
static WAVE_RX_FINISH: fn(wave::receive::Publication<WaveEndpoint>) -> wave::receive::Report =
    wave::receive::Publication::finish;

#[used]
static WAVE_ENQUEUE: fn(
    &mut Authorities<'_, '_, '_>,
    &Link<'_>,
    (
        wireless_cfg80211::endpoint::Activation<wireless_cfg80211::inventory::Activation>,
        wireless_cfg80211::endpoint::Activation<wireless_cfg80211::inventory::Activation>,
    ),
    &wireless_mac80211::runtime::tx::queues::LinkQueues<
        wireless_core::Arena<Option<wireless_mac80211::runtime::tx::Route>>,
    >,
    wireless_mac80211::tx_scheduler::Wmm,
    Option<wireless_mac80211::tx_scheduler::QosMap<'_>>,
    HostSkb,
) -> super::netdev::Submission = wave::producer::enqueue;

#[used]
static WAVE_STEP: fn(
    &mut wave::producer::Cursor,
    &mut Staged<'_>,
    &htc::Controller<WaveProtocol>,
    &mut Authorities<'_, '_, '_>,
    &Link<'_>,
    wireless_mac80211::tx_scheduler::Ac,
    &[u8],
    fn(&HostSkb) -> u32,
) -> core::result::Result<wave::producer::Step, wave::Failure> =
    |cursor, staged, controller, authorities, link, ac, rings, estimate| {
        cursor.step(staged, controller, authorities, ac, rings, estimate, |_| {
            Ok(wave::StationLink {
                shared: wireless_cfg80211::runtime::station::TxLink {
                    binding: link.shared.binding,
                    peer: link.shared.peer,
                    station: link.shared.station,
                },
                vdev: link.vdev,
                peer: link.peer,
                raw_sequence: link.raw_sequence,
            })
        })
    };

#[used]
static WAVE_STATUS: fn(
    &mut wave::status::Queue,
    &wireless_cfg80211::inventory::Registry<'_, Profile>,
    core::num::NonZeroU64,
    wireless_cfg80211::dispatch::replies::Encoding<'_>,
) -> wireless_cfg80211::dispatch::Result<
    wireless_cfg80211::dispatch::replies::Event,
> = wave::status::prepare;
#[used]
static WAVE_STATUS_ALLOCATE: fn(
    usize,
    wireless_cfg80211::runtime::control_port::Cookies,
) -> Result<wave::status::Queue> = wave::status::allocate;
#[used]
static WAVE_STATUS_COMPLETE: fn(
    &mut wave::status::Queue,
    HostSkb,
    wireless_mac80211::runtime::tx::Terminal,
    bool,
) -> core::result::Result<
    Option<HostSkb>,
    (HostSkb, wireless_mac80211::runtime::tx::Terminal, bool),
> = wave::status::complete;

#[used]
static WAVE_CLOSE: fn(
    &mut wave::producer::Cursor,
    &mut Staged<'_>,
    &mut wireless_core::Radio<HostSkb>,
    u64,
) -> core::result::Result<(), wave::Failure> =
    |cursor, staged, radio, now| cursor.close(staged, radio, now);

#[used]
static WAVE_CONTROL_ENQUEUE: fn(
    &mut Authorities<'_, '_, '_>,
    &Link<'_>,
    wireless_cfg80211::dispatch::Target,
    wireless_cfg80211::dispatch::operations::ControlFrame<'_>,
    &wireless_cfg80211::runtime::control_port::Transmit<'_>,
    HostSkb,
    &mut wave::status::Queue,
    wireless_cfg80211::runtime::control_port::Binding,
    &super::genl::Net,
) -> core::result::Result<
    Option<core::num::NonZeroU64>,
    wireless_cfg80211::runtime::station::Rejected<HostSkb>,
> = wave::producer::enqueue_control;

// Retain the actual NAPI-to-worker terminal bridge, including its
// monomorphized WorkItem trampoline and final producer join.
struct ProbeSignals;
impl wave::core_sink::Signals for ProbeSignals {
    fn wake(&self) {}
    fn fault(&self, _: wave::Failure) {}
    fn lost(&self, _: wireless_cfg80211::dispatch::Error) {}
}
struct ProbeFrontend {
    boot: BootIdentity,
    radio: wireless_core::Radio<HostSkb>,
    statuses: wave::status::Queue,
}
type TerminalSink =
    kernel::sync::Arc<wave::core_sink::CoreSink<Profile, ProbeFrontend, (), ProbeSignals>>;
type TerminalInbox = wave::terminal::Deferred<wave::DataCharge, TerminalSink>;
#[used]
static WAVE_SINK: fn(BootIdentity, ProbeSignals) -> Result<TerminalSink> =
    wave::core_sink::CoreSink::allocate;
#[used]
static WAVE_BIND: fn(
    &TerminalSink,
    super::production_core::Core<Profile, ProbeFrontend, ()>,
    wireless_cfg80211::inventory::WiphyId,
    super::genl::Publisher,
) -> wireless_cfg80211::dispatch::Result<()> = |sink, core, id, publisher| {
    sink.bind(core, id, publisher, |frontend| {
        Ok(wave::core_sink::Projection {
            boot: frontend.boot,
            radio: &mut frontend.radio,
            statuses: &mut frontend.statuses,
        })
    })
};
#[used]
static WAVE_DETACH: fn(&TerminalSink) -> wireless_cfg80211::dispatch::Result<()> =
    |sink| sink.detach();
type PhysicalOwner = super::tx_skb::Owner<wave::DataCharge>;
#[used]
static WAVE_INBOX: fn(TerminalSink) -> Result<kernel::sync::Arc<TerminalInbox>> =
    TerminalInbox::allocate;
#[used]
static WAVE_INBOX_TERMINAL: fn(
    &kernel::sync::Arc<TerminalInbox>,
    wireless_ath12k::tx_owner::Retirement<PhysicalOwner>,
) -> core::result::Result<
    (),
    wireless_ath12k::tx_owner::Retirement<PhysicalOwner>,
> = TerminalInbox::terminal;
#[used]
static WAVE_INBOX_FENCED: fn(
    &kernel::sync::Arc<TerminalInbox>,
    PhysicalOwner,
    &wireless_ath12k::platform_lifecycle::Quiesced,
) -> core::result::Result<(), PhysicalOwner> = TerminalInbox::fenced;
#[used]
static WAVE_INBOX_JOIN: fn(&kernel::sync::Arc<TerminalInbox>) -> Result = TerminalInbox::seal_join;

type DResult<T> = wireless_cfg80211::dispatch::Result<T>;
type Registry<'a> = wireless_cfg80211::inventory::Registry<'a, Profile>;
type RxResult = core::result::Result<wave::receive::Report, super::rx_skb::DeliveryError>;
type RxPrepared =
    core::result::Result<wave::receive::Publication<WaveEndpoint>, super::rx_skb::DeliveryError>;
struct RxFrontend {
    boot: BootIdentity,
    deliver: fn(&mut Self, &mut Registry<'_>, Deferred) -> RxPrepared,
}
impl wave::receive::Owner<Profile> for RxFrontend {
    type Endpoint = WaveEndpoint;
    fn boot(&self) -> BootIdentity {
        self.boot
    }
    fn deliver(&mut self, r: &mut Registry<'_>, batch: Deferred) -> RxPrepared {
        (self.deliver)(self, r, batch)
    }
}
struct RxReporter;
impl wave::receive::Reporter for RxReporter {
    fn report(&self, _: RxResult) {}
}
type RxSink = wave::receive::CoreSink<Profile, RxFrontend, (), RxReporter>;
type RxWorker = wave::receive::Worker<RxSink>;

#[used]
static WAVE_RX_CORE: fn(
    super::production_core::Core<Profile, RxFrontend, ()>,
    wireless_cfg80211::inventory::WiphyId,
    BootIdentity,
    RxReporter,
) -> DResult<RxSink> = RxSink::new;
#[used]
static WAVE_RX_WORKER: fn(
    BootIdentity,
    core::num::NonZeroUsize,
    core::num::NonZeroUsize,
    RxSink,
) -> Result<kernel::sync::Arc<RxWorker>> = RxWorker::allocate;
#[used]
static WAVE_RX_PUSH: fn(
    &kernel::sync::Arc<RxWorker>,
    Deferred,
) -> core::result::Result<(), wave::receive::IngressRejected> = RxWorker::push;
#[used]
static WAVE_RX_CLOSE: fn(&kernel::sync::Arc<RxWorker>) -> Result = RxWorker::close_join;
