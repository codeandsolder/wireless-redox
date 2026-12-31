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
    ) -> core::result::Result<
        (),
        wireless_ath12k::tx_owner::Retirement<
            super::tx_skb::Owner<super::wave7_datapath::DataCharge>,
        >,
    > {
        Ok(())
    }
    fn tx_notification(&self, _: wireless_ath12k::wbm::Completion) {}
    fn tx_invalid(&self, _: wireless_ath12k::wbm::Completion, _: wireless_ath12k::cookie::Error) {}
    fn tx_aborted(
        &self,
        _: super::tx_skb::Owner<super::wave7_datapath::DataCharge>,
        _: wireless_ath12k::tx_aggregate::Abort<'_>,
    ) -> core::result::Result<(), super::tx_skb::Owner<super::wave7_datapath::DataCharge>> {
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
    fn receive(&self, _: BootIdentity, _: htc_ingress::Delivery<streaming::CpuPacket>) {}
    fn management_retired(&self, _: htc::management::Retired) {}
    fn rejected(&self, _: BootIdentity, _: htc_ingress::Error) {}
    fn fault(&self, _: BootIdentity, _: htc::Fault) {}
    fn monitor_drain(&self, _: wireless_ath12k::transport::VifTarget) {}
}

use super::{host_skb::HostSkb, wave7_datapath as wave, wireless_core};
type Profile = wireless_cfg80211::inventory::Profile<'static>;
type Policy = wireless_cfg80211::regulatory::Policy<'static>;
type Authorities<'a, 'i, 'r> = wave::Authorities<'a, 'i, 'r, Profile, Policy>;
type StationKeys = wave::ap_owner::Pairwise<super::crypto::Key>;
type ApKeys = wave::ap_owner::Pairwise<super::crypto::Key>;
type Link<'a> = wave::Link<'a, StationKeys, ApKeys, KBox<wireless_cfg80211::regulatory::Grant>, ()>;
type Staged = wave::Staged<WaveProtocol>;
#[used]
static WAVE_NEW: fn(
    kernel::sync::Arc<super::datapath::RadioOf<WaveProtocol>>,
) -> Result<KBox<Staged>> = Staged::new;
#[used]
static WAVE_PLAN: fn(
    &mut Staged,
    &htc::Controller<WaveProtocol>,
    &mut Authorities<'_, '_, '_>,
    &Link<'_>,
    &wave::Pending,
) -> core::result::Result<(), wave::Failure> = |staged, controller, authorities, link, pending| {
    staged.plan(controller, authorities, link, pending)
};
#[used]
static WAVE_STAGE: fn(
    &mut Staged,
    &mut Option<wave::Pending>,
) -> core::result::Result<(), wave::Failure> = Staged::stage;
#[used]
static WAVE_PUBLISH: fn(
    &mut Staged,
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
    &mut Staged,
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
    wave::producer::Queues<'_>,
    wireless_mac80211::tx_scheduler::Wmm,
    Option<wireless_mac80211::tx_scheduler::QosMap<'_>>,
    HostSkb,
) -> core::result::Result<
    (),
    wireless_cfg80211::runtime::station::Rejected<HostSkb>,
> = wave::producer::enqueue;

#[used]
static WAVE_PICK: fn(
    &mut wave::producer::Cursor,
    &mut Staged,
    &htc::Controller<WaveProtocol>,
    &mut Authorities<'_, '_, '_>,
    Link<'_>,
    wireless_mac80211::tx_scheduler::Ac,
    fn(&HostSkb) -> u32,
) -> core::result::Result<wave::producer::Step, wave::Failure> =
    |cursor, staged, controller, authorities, link, ac, estimate| {
        cursor.pick(staged, controller, authorities, ac, estimate, |_| Ok(link))
    };

#[used]
static WAVE_CURSOR_STAGE: fn(
    &mut wave::producer::Cursor,
    &mut Staged,
) -> core::result::Result<(), wave::Failure> = wave::producer::Cursor::stage;

#[used]
static WAVE_CURSOR_PUBLISH: fn(
    &mut wave::producer::Cursor,
    &mut Staged,
    &htc::Controller<WaveProtocol>,
    &mut Authorities<'_, '_, '_>,
    Link<'_>,
    wireless_mac80211::tx_scheduler::Ac,
    &[u8],
) -> core::result::Result<wave::producer::Step, wave::Failure> =
    |cursor, staged, controller, authorities, link, ac, rings| {
        cursor.publish(staged, controller, authorities, ac, rings, |_| Ok(link))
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
    &dyn wave::status::Accounting,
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
    &mut Staged,
    &mut wireless_core::Radio<HostSkb>,
    u64,
) -> core::result::Result<(), wave::Failure> = |cursor, staged, radio, now| {
    cursor.join_private(
        staged,
        radio,
        wireless_mac80211::tx_scheduler::Cancel::Return,
        now,
    )
};

#[used]
static WAVE_CONTROL_ENQUEUE: fn(
    &mut Authorities<'_, '_, '_>,
    &Link<'_>,
    wireless_cfg80211::dispatch::Target,
    wireless_cfg80211::dispatch::operations::ControlFrame<'_>,
    &wireless_cfg80211::runtime::control_port::Transmit<'_, wireless_mac80211::runtime::tx::Source>,
    HostSkb,
    &mut wave::status::Queue,
    wave::producer::ControlBinding,
    &super::genl::Net,
) -> core::result::Result<
    Option<core::num::NonZeroU64>,
    wireless_cfg80211::runtime::station::Rejected<HostSkb>,
> = wave::producer::enqueue_control;

// Retain the actual NAPI-to-worker terminal bridge, including its
// monomorphized WorkItem trampoline and final producer join.
struct ProbeSignals;
impl wave::core_sink::Signals for ProbeSignals {
    fn fault(&self, _: wave::Failure) {}
    fn lost(&self, _: wireless_cfg80211::dispatch::Error) {}
}
struct ProbeAccounting {
    route: wireless_mac80211::runtime::tx::Route<wireless_mac80211::runtime::tx::Source>,
    stats: super::netdev::TxStats,
}
impl wave::status::Accounting for ProbeAccounting {
    fn record_ethernet(
        &self,
        route: wireless_mac80211::runtime::tx::Route<wireless_mac80211::runtime::tx::Source>,
        bytes: u32,
        published: bool,
        _acked: bool,
    ) -> bool {
        if route != self.route {
            return false;
        }
        self.stats.record(bytes, published);
        true
    }
}
struct ProbeFrontend {
    boot: BootIdentity,
    radio: wireless_core::Radio<HostSkb>,
    statuses: wave::status::Queue,
    accounting: ProbeAccounting,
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
    sink.bind(
        core,
        id,
        publisher,
        |frontend| {
            Ok(wave::core_sink::Projection {
                boot: frontend.boot,
                radio: &mut frontend.radio,
                statuses: &mut frontend.statuses,
                accounting: &frontend.accounting,
            })
        },
        |_| {},
        |frontend| frontend.radio.drained() && frontend.statuses.empty(),
    )
};
#[used]
static WAVE_DETACH: fn(&TerminalSink) -> wireless_cfg80211::dispatch::Result<()> =
    |sink| sink.detach();
type PhysicalOwner = super::tx_skb::Owner<wave::DataCharge>;
#[used]
static WAVE_INBOX: fn(BootIdentity, TerminalSink) -> Result<kernel::sync::Arc<TerminalInbox>> =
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
static WAVE_INBOX_RECOVERY_JOINED: fn(
    &kernel::sync::Arc<TerminalInbox>,
    &wireless_ath12k::htt::umac_recovery::StagePermit,
    &kernel::sync::Arc<dyn super::wlfw_group::Kick>,
) -> Result<bool> = TerminalInbox::recovery_joined;
#[used]
static WAVE_INBOX_ABORTED: fn(
    &kernel::sync::Arc<TerminalInbox>,
    PhysicalOwner,
    wireless_ath12k::tx_aggregate::Abort<'_>,
) -> core::result::Result<(), PhysicalOwner> = TerminalInbox::aborted;
#[used]
static WAVE_INBOX_JOIN: fn(&kernel::sync::Arc<TerminalInbox>) -> Result = TerminalInbox::seal_join;

type Act = wireless_cfg80211::endpoint::Activation<wireless_cfg80211::inventory::Activation>;
type Rejected = wireless_cfg80211::runtime::station::Rejected<HostSkb>;
type Frame<'a> = wireless_cfg80211::dispatch::operations::ControlFrame<'a>;
type Target = wireless_cfg80211::dispatch::Target;
type Tx<'a> =
    wireless_cfg80211::runtime::control_port::Transmit<'a, wireless_mac80211::runtime::tx::Source>;
type DResult<T> = wireless_cfg80211::dispatch::Result<T>;
type Registry<'a> = wireless_cfg80211::inventory::Registry<'a, Profile>;
type Clock = wave::pump::Clock;
type Cursor = wave::producer::Cursor;
type Ac = wireless_mac80211::tx_scheduler::Ac;
type StepResult = core::result::Result<wave::producer::Step, wave::Failure>;

// The compile-only frontend calls externally supplied projections, so
// codegen cannot discard the accepted, rejected, or retry paths.
struct PumpFrontend {
    boot: BootIdentity,
    radio: wireless_core::Radio<HostSkb>,
    statuses: wave::status::Queue,
    accounting: ProbeAccounting,
    enqueue:
        fn(&mut Self, &mut Registry<'_>, Act, HostSkb, Clock) -> core::result::Result<(), Rejected>,
    qualify: for<'a> fn(&Self, &Registry<'_>, Target, Frame<'a>) -> DResult<Tx<'a>>,
    control: fn(
        &mut Self,
        &mut Registry<'_>,
        Target,
        Frame<'_>,
        Tx<'_>,
        HostSkb,
        Clock,
    ) -> core::result::Result<Option<core::num::NonZeroU64>, Rejected>,
    pick: fn(
        &mut Self,
        &mut Registry<'_>,
        &htc::Controller<WaveProtocol>,
        &mut Cursor,
        &mut Staged,
        Ac,
        Clock,
    ) -> StepResult,
    publish: fn(
        &mut Self,
        &mut Registry<'_>,
        &htc::Controller<WaveProtocol>,
        &mut Cursor,
        &mut Staged,
        Ac,
        &[u8],
        Clock,
    ) -> StepResult,
}

impl wave::pump::Owner<WaveProtocol, Profile> for PumpFrontend {
    fn boot(&self) -> BootIdentity {
        self.boot
    }
    fn tx_owners(&mut self) -> DResult<wave::core_sink::Projection<'_>> {
        Ok(wave::core_sink::Projection {
            boot: self.boot,
            radio: &mut self.radio,
            statuses: &mut self.statuses,
            accounting: &self.accounting,
        })
    }
    fn enqueue(
        &mut self,
        r: &mut Registry<'_>,
        a: Act,
        p: HostSkb,
        c: Clock,
    ) -> core::result::Result<(), Rejected> {
        (self.enqueue)(self, r, a, p, c)
    }
    fn qualify_control<'a>(&self, r: &Registry<'_>, t: Target, f: Frame<'a>) -> DResult<Tx<'a>> {
        (self.qualify)(self, r, t, f)
    }
    fn enqueue_control(
        &mut self,
        r: &mut Registry<'_>,
        t: Target,
        f: Frame<'_>,
        q: Tx<'_>,
        p: HostSkb,
        c: Clock,
    ) -> core::result::Result<Option<core::num::NonZeroU64>, Rejected> {
        (self.control)(self, r, t, f, q, p, c)
    }
    fn pick(
        &mut self,
        r: &mut Registry<'_>,
        h: &htc::Controller<WaveProtocol>,
        c: &mut Cursor,
        s: &mut Staged,
        a: Ac,
        clock: Clock,
    ) -> StepResult {
        (self.pick)(self, r, h, c, s, a, clock)
    }
    fn publish(
        &mut self,
        r: &mut Registry<'_>,
        h: &htc::Controller<WaveProtocol>,
        c: &mut Cursor,
        s: &mut Staged,
        a: Ac,
        rings: &[u8],
        clock: Clock,
    ) -> StepResult {
        (self.publish)(self, r, h, c, s, a, rings, clock)
    }
}

type PumpSink =
    kernel::sync::Arc<wave::core_sink::CoreSink<Profile, PumpFrontend, (), ProbeSignals>>;
type PumpWorker = wave::terminal::Deferred<wave::DataCharge, PumpSink>;
type Pump = wave::pump::Pump<WaveProtocol, Profile, PumpFrontend, (), PumpSink>;
type PumpTx = wave::pump::EndpointTx<WaveProtocol, Profile, PumpFrontend, (), PumpSink>;
type ControlWork = wave::pump::ControlWork<WaveProtocol, Profile, PumpFrontend, (), PumpSink>;

#[used]
static WAVE_PUMP: fn(
    super::production_core::Core<Profile, PumpFrontend, ()>,
    wireless_cfg80211::inventory::WiphyId,
    super::hif_start::Owner<WaveProtocol>,
    super::wlfw_group::Group,
    kernel::sync::Arc<PumpWorker>,
    core::num::NonZeroUsize,
    &[u8],
) -> Result<kernel::sync::Arc<Pump>> = Pump::allocate;
#[used]
static WAVE_PUMP_KICK: fn(&kernel::sync::Arc<Pump>) = Pump::kick;
#[used]
static WAVE_PUMP_CLOSE: fn(&kernel::sync::Arc<Pump>) -> core::result::Result<(), wave::Failure> =
    Pump::close_join;
#[used]
static WAVE_PUMP_PAUSE: fn(
    &kernel::sync::Arc<Pump>,
    &wireless_ath12k::htt::umac_recovery::StagePermit,
    &kernel::sync::Arc<dyn super::wlfw_group::Kick>,
) -> core::result::Result<bool, wave::Failure> = Pump::pause_recovery;
#[used]
static WAVE_PUMP_RESUME: fn(
    &kernel::sync::Arc<Pump>,
    wireless_ath12k::htt::umac_recovery::Completed,
) -> core::result::Result<(), wave::Failure> = Pump::resume_recovery;
#[used]
static WAVE_PUMP_ENQUEUE: fn(&PumpTx, Act, HostSkb) -> super::netdev::Submission =
    <PumpTx as super::netdev::Transmit>::submit;
#[used]
static WAVE_PUMP_CONTROL: fn(
    &kernel::sync::Arc<Pump>,
    &PumpFrontend,
    &Registry<'_>,
    wireless_cfg80211::runtime::production::Reservation<'_, '_, super::genl::RequestBuffer>,
) -> DResult<ControlWork> = Pump::reserve_control;
#[used]
static WAVE_PUMP_EXECUTE: fn(
    ControlWork,
) -> DResult<wireless_cfg80211::runtime::production::Response> = ControlWork::execute;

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
    &super::hif_start::Owner<WaveProtocol>,
    super::wlfw_group::Group,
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
static WAVE_RX_PAUSE: fn(
    &kernel::sync::Arc<RxWorker>,
    &wireless_ath12k::htt::umac_recovery::StagePermit,
    &kernel::sync::Arc<dyn super::wlfw_group::Kick>,
) -> Result<bool> = RxWorker::pause_recovery;
#[used]
static WAVE_RX_RESUME: fn(
    &kernel::sync::Arc<RxWorker>,
    wireless_ath12k::htt::umac_recovery::Completed,
) -> Result = RxWorker::resume_recovery;
#[used]
static WAVE_RX_CLOSE: fn(&kernel::sync::Arc<RxWorker>) -> Result = RxWorker::close_join;

type ApOwner = wave::ap_owner::Owner<super::crypto::Key>;
type ApGrant = KBox<wireless_cfg80211::regulatory::Grant>;
type Ap = wireless_core::Ap<ApGrant, ()>;
type PsStation = wireless_mac80211::ap::power_save::Station;
type Port = wireless_mac80211::ap::port::Port;
type ApIdentity = wireless_mac80211::ap::lifecycle::LinkIdentity;

#[used]
static AP_REGISTER: fn(
    &mut wireless_core::Radio<HostSkb>,
    &Ap,
    wireless_mac80211::runtime::tx::ap::Spec,
    kernel::sync::Arc<super::netdev::TxStats>,
) -> DResult<KBox<ApOwner>> = ApOwner::register;
#[used]
static AP_POPULATE: fn(
    &mut ApOwner,
    &mut wireless_core::Radio<HostSkb>,
    &Ap,
    &PsStation,
    &Port,
    ApIdentity,
    bool,
) -> DResult<()> = ApOwner::populate;
#[used]
static AP_PROJECT: for<'a> fn(
    &'a ApOwner,
    &'a Ap,
    &'a PsStation,
    &'a Port,
    wireless_cfg80211::runtime::ap::Binding,
    super::data_vdev::Binding,
    &'a super::data_peer::Owner,
) -> DResult<wave::ApLink<'a, ApKeys, ApGrant, ()>> = ApOwner::link;
#[used]
static AP_CLOSE: fn(&mut ApOwner, &mut wireless_core::Radio<HostSkb>) -> DResult<()> =
    ApOwner::close;
#[used]
static AP_DRAIN: fn(
    &ApOwner,
    &mut wireless_core::Radio<HostSkb>,
) -> DResult<Option<wireless_mac80211::runtime::tx::Packet<HostSkb>>> = ApOwner::drain;
#[used]
static AP_RETIRE: fn(
    &mut ApOwner,
    &mut wireless_core::Radio<HostSkb>,
    &wave::status::Queue,
) -> DResult<KBox<wireless_mac80211::rx_security::Keys<super::crypto::Key>>> = ApOwner::retire;

type GroupOwner = wave::group_owner::Owner;
type NativeApLink = wireless_mac80211::ap::lifecycle::ApLink<ApGrant, ()>;
#[used]
static GROUP_REGISTER: fn(
    &mut wireless_core::Radio<HostSkb>,
    &NativeApLink,
    wireless_cfg80211::runtime::ap::Binding,
    super::data_vdev::Binding,
    &super::data_peer::Owner,
    wireless_mac80211::runtime::tx::PortPolicy,
    kernel::sync::Arc<super::netdev::TxStats>,
) -> DResult<GroupOwner> = GroupOwner::register;
#[used]
static GROUP_POPULATE: fn(&mut GroupOwner, &mut wireless_core::Radio<HostSkb>) -> DResult<()> =
    GroupOwner::populate;
#[used]
static GROUP_PROJECT: for<'a> fn(
    &'a GroupOwner,
    &'a NativeApLink,
    wireless_cfg80211::runtime::ap::Binding,
    super::data_vdev::Binding,
    &'a super::data_peer::Owner,
    &'a wireless_mac80211::rx_security::Keys<super::crypto::Key>,
    Option<wireless_mac80211::rx_security::KeyEpoch>,
) -> DResult<wave::GroupLink<'a, ApGrant, ()>> = GroupOwner::link;
#[used]
static GROUP_CLOSE: fn(&mut GroupOwner, &mut wireless_core::Radio<HostSkb>) -> DResult<()> =
    GroupOwner::close;
#[used]
static GROUP_DRAIN: fn(
    &GroupOwner,
    &mut wireless_core::Radio<HostSkb>,
) -> DResult<Option<wireless_mac80211::runtime::tx::Packet<HostSkb>>> = GroupOwner::drain;
#[used]
static GROUP_RETIRE: fn(
    &mut Option<GroupOwner>,
    &mut wireless_core::Radio<HostSkb>,
) -> DResult<()> = GroupOwner::retire;

type StationOwner = wave::station_owner::Owner<super::crypto::Key>;
type NativeStation = wireless_mac80211::mlme::Station;
type Rf<'a> = wireless_cfg80211::regulatory::Owner<'a, Policy>;
#[used]
static STA_REGISTER: fn(
    &mut wireless_core::Radio<HostSkb>,
    &NativeStation,
    &wireless_cfg80211::runtime::connection::Connection<super::genl::RequestBuffer>,
    [wireless_mac80211::runtime::tx::SequenceSource; 16],
    super::data_vdev::Binding,
    &super::data_peer::Owner,
    kernel::sync::Arc<super::netdev::TxStats>,
) -> DResult<KBox<StationOwner>> = StationOwner::register;
#[used]
static STA_POPULATE: fn(
    &mut StationOwner,
    &mut wireless_core::Radio<HostSkb>,
    &NativeStation,
    bool,
) -> DResult<()> = StationOwner::populate;
#[used]
static STA_BIND: fn(
    &mut StationOwner,
    &Registry<'_>,
    &mut Rf<'_>,
    &NativeStation,
    wireless_cfg80211::regulatory::Ticket,
    u64,
) -> DResult<()> = StationOwner::bind;
#[used]
static STA_PROJECT: for<'a> fn(
    &'a StationOwner,
    &'a NativeStation,
    &'a super::data_peer::Owner,
    Option<wave::RawSequence>,
) -> DResult<wave::StationLink<'a, StationKeys>> = StationOwner::link;
#[used]
static STA_KEYS: fn(
    &mut StationOwner,
) -> DResult<wireless_mac80211::rx_security::KeyTables<'_, super::crypto::Key>> =
    StationOwner::key_tables;
#[used]
static STA_CLOSE: fn(&mut StationOwner, &mut wireless_core::Radio<HostSkb>) -> DResult<()> =
    StationOwner::close;
#[used]
static STA_DRAIN: fn(
    &StationOwner,
    &mut wireless_core::Radio<HostSkb>,
) -> DResult<Option<wireless_mac80211::runtime::tx::Packet<HostSkb>>> = StationOwner::drain;
#[used]
static STA_RETIRE: fn(
    &mut StationOwner,
    &mut wireless_core::Radio<HostSkb>,
    &wave::status::Queue,
) -> DResult<wave::station_owner::Retired<super::crypto::Key>> = StationOwner::retire;
