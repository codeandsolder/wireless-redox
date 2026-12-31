// SPDX-License-Identifier: GPL-2.0-only
//! Target codegen witnesses for the real concrete frontend while the
//! independent physical backend is still being qualified. No platform
//! implementation is substituted and no hardware is registered.
use super::{
    ath12k_platform::ReadyGroup,
    ath12k_production::FaultSignal,
    family, hif_start,
    production_core::Capacities,
    regdb,
    wave7_module::{BootControl, Published},
    wave7_native::{self, Device, NativeBoot, NativeUpper, Persistent, Upper},
    wave7_protocol::Protocol,
    wlfw,
};
use kernel::{prelude::*, sync::Arc};

#[used]
static PREPARE: fn(
    ReadyGroup,
    &Persistent,
    Arc<dyn FaultSignal>,
) -> Result<(NativeBoot, NativeUpper)> = wave7_native::prepare_boot;

#[used]
static RUNTIME: fn(
    &mut BootControl<Upper>,
    &hif_start::Owner<Protocol>,
    &wireless_ath12k::firmware_boot::Boot<super::wlfw_files::File>,
) -> Result<bool> = <BootControl<Upper> as wlfw::Control>::runtime;

#[used]
static FAMILY: fn(
    regdb::Global,
    Capacities,
) -> Result<family::Registration<Published, Device, regdb::Global>> =
    family::Registration::register;

#[used]
static CALLBACKS: fn(
    Arc<wlfw::Registration<BootControl<Upper>>>,
) -> Arc<dyn wlfw::Callbacks<Protocol>> = |registration| registration;

#[used]
static PERSISTENT: fn(&ReadyGroup) -> Result<Persistent> = Persistent::recover;

// Instantiate the original partially qualified physical stages and HIF
// owner. These are actual code-generation witnesses, not a Platform
// implementation or an authorization to issue a quiescence proof.
use super::{platform_resources::Owner as Resources, remoteproc::UserPd, wave7_dma_fence as fence};
use wireless_ath12k::{
    dp_hw::{self, HostSourceStop},
    firmware_boot::Off,
};

#[used]
static SOURCE_STOP: fn(&hif_start::Owner<Protocol>) -> Result<KBox<HostSourceStop>> =
    hif_start::Owner::take_host_source_stop;

#[used]
static FENCE_CE: fn(&Resources) -> fence::PoweredCe = fence::PoweredCe::new;

#[used]
static FENCE_CE_PAIR: fn(
    &mut fence::PoweredCe,
    &mut fence::PoweredCe,
    [&UserPd; 2],
    [Off; 2],
) -> Result = fence::PoweredCe::halt_group;

#[used]
static FENCE_HOST_SOURCES: fn(
    &mut fence::PoweredCe,
    &mut fence::PoweredCe,
    [&UserPd; 2],
    [&mut HostSourceStop; 2],
) -> Result = fence::PoweredCe::halt_host_sources_group;

#[used]
static FENCE_TCL: fn(
    &mut fence::PoweredCe,
    &mut fence::PoweredCe,
    [&UserPd; 2],
    [&HostSourceStop; 2],
) -> Result = fence::PoweredCe::halt_tcl_group;

#[used]
static FENCE_RX: fn(
    &mut fence::PoweredCe,
    &mut fence::PoweredCe,
    [&UserPd; 2],
    [&HostSourceStop; 2],
) -> Result = fence::PoweredCe::halt_receive_group;

#[used]
static FENCE_WBM_MLO: fn(
    &mut fence::PoweredCe,
    &mut fence::PoweredCe,
    [&UserPd; 2],
    [&HostSourceStop; 2],
    &mut dp_hw::wbm::admission::Session,
) -> Result = fence::PoweredCe::close_mlo_admission_group;

#[used]
static TQM_PREFETCH: fn([&Resources; 2], [&UserPd; 2]) -> Result<[dp_hw::tqm::Observation; 2]> =
    fence::observe_group_tqm_prefetch;

#[used]
static PEER_ADMISSION: fn(
    [&Resources; 2],
    [&UserPd; 2],
    wireless_ath12k::qmi::diagnostic::PeerMlo,
) -> Result<dp_hw::peer::admission::fetch::HostObservation> = fence::observe_group_peer_admission;

#[used]
static GCC_OBSERVATION: fn(&UserPd, &UserPd) -> Result<fence::Observation<fence::GccRegisters>> =
    fence::observe;

// Instantiate the actual joined service/paired admission path while
// independent physical isolation is still being qualified.
use super::{recovery::JoinedMember, wave7_pre_off as pre_off};
use wireless_ath12k::platform_lifecycle::Inventory;

#[used]
static PRE_OFF_PAIR: for<'a> fn(
    &Inventory,
    [JoinedMember<'a, Protocol>; 2],
) -> Result<pre_off::Pair<'a, Protocol>> =
    |inventory, members| pre_off::Pair::new(inventory, members);

#[used]
static PRE_OFF_OWNER: fn(&pre_off::Pair<'_, Protocol>) -> Result<pre_off::Owner> =
    pre_off::Owner::new;

#[used]
static PRE_OFF_STOP: fn(&mut pre_off::Owner, &pre_off::Pair<'_, Protocol>) -> Result<[Off; 2]> =
    pre_off::Owner::stop;

#[used]
static PRE_OFF_VERIFY: fn(&mut pre_off::Owner, &pre_off::Pair<'_, Protocol>) -> Result<[Off; 2]> =
    pre_off::Owner::verify_after_off;

#[used]
static POWERED_STOPS: fn(&pre_off::Pair<'_, Protocol>) -> Result<KBox<pre_off::PoweredStops>> =
    pre_off::PoweredStops::new;

#[used]
static POWERED_HALT: fn(&mut pre_off::PoweredStops, &pre_off::Pair<'_, Protocol>) -> Result =
    pre_off::PoweredStops::halt;

// Code-generate the actual joined host REO command/status retirement
// separately from the independently qualified physical fence.
#[used]
static REO_CACHE: fn(
    &mut pre_off::PoweredStops,
    &pre_off::Pair<'_, Protocol>,
) -> Result<[wireless_ath12k::reo::CacheRestore; 2]> = pre_off::PoweredStops::probe_reo;

// Code-generate the original paired parser flush and bracketed idle
// observation, without manufacturing an aggregate or fabric witness.
#[used]
static PARSER_CACHE: fn(
    &mut pre_off::PoweredStops,
    &pre_off::Pair<'_, Protocol>,
) -> Result<[dp_hw::wbm::ParserCache; 2]> = pre_off::PoweredStops::flush_parser;

#[used]
static IDLE_OBSERVATION: fn(
    &mut pre_off::PoweredStops,
    &pre_off::Pair<'_, Protocol>,
) -> Result<[dp_hw::observation::IdleObservation; 2]> =
    pre_off::PoweredStops::observe_idle_after_parser;

// Code-generate the original reversible normal request, independently
// of the currently admitted powered REO image.
#[used]
static IDLE_TRIAL: fn(
    &mut pre_off::PoweredStops,
    &pre_off::Pair<'_, Protocol>,
) -> Result<dp_hw::idle_trial::Outcome> = pre_off::PoweredStops::probe_idle;
// Code-generate the real boot-local RF checkout and return using the
// installed Wave7 policy type. No detector, AP, or RF grant is enabled.
use super::{
    regulatory_control::NativePolicy,
    wave7_services::{ActiveRf, BootRadio},
};
use wireless_ieee80211::channel::Channel;

#[used]
static RF_CHECKOUT: fn(
    &BootRadio,
    NativePolicy,
    &[Channel],
    u64,
    (usize, usize),
) -> core::result::Result<
    KBox<ActiveRf<NativePolicy>>,
    (Error, NativePolicy),
> = BootRadio::activate;

#[used]
static RF_RETURN: fn(&mut ActiveRf<NativePolicy>) -> Result<NativePolicy> = ActiveRf::finish;

// Code-generate the actual coherent allocation, ordered mailbox
// operations and proof-gated release. No firmware command or IRQ is
// activated by this composition-only witness.
use super::{platform_irq, wave7_umac_mailbox as mailbox};
use wireless_ath12k::{
    htt::umac_recovery::{Acknowledgement, Observation, Setup, Start},
    platform_lifecycle::GroupDrained,
};

#[used]
static RECOVERY_MAILBOX_ALLOCATE: fn(
    &super::platform_resources::Armed,
    &platform_irq::Armed,
) -> Result<mailbox::Prepared> = mailbox::Prepared::allocate;

#[used]
static RECOVERY_MAILBOX_REGISTER: fn(
    mailbox::Prepared,
    Arc<dyn super::wlfw_group::Kick>,
) -> Result<mailbox::Registered> = mailbox::Prepared::register;

#[used]
static RECOVERY_MAILBOX_ARM: fn(mailbox::Registered) -> mailbox::Armed = mailbox::Registered::arm;

#[used]
static RECOVERY_MAILBOX_OBSERVE: fn(&mut mailbox::Armed, Setup) -> Result<Observation> =
    mailbox::Armed::observe;

#[used]
static RECOVERY_MAILBOX_ACK: fn(&mut mailbox::Armed, Acknowledgement) -> Result =
    mailbox::Armed::acknowledge;

#[used]
static RECOVERY_MAILBOX_RELEASE: fn(
    mailbox::Armed,
    &GroupDrained<'_>,
) -> core::result::Result<(), mailbox::Armed> = mailbox::Armed::release;

#[used]
static RECOVERY_MAILBOX_CONSUME: fn(&mut mailbox::Armed, Observation) -> Result =
    mailbox::Armed::consume_initiation;

#[used]
static RECOVERY_NOTIFICATION_START: unsafe fn(&mailbox::Armed) -> Result =
    mailbox::Armed::start_notification;

#[used]
static RECOVERY_NOTIFICATION_REARM: unsafe fn(&mailbox::Armed) -> Result =
    mailbox::Armed::rearm_notification;

#[used]
static RECOVERY_NOTIFICATION_CLOSE: fn(&mailbox::Armed) = mailbox::Armed::close;

#[used]
static RECOVERY_NOTIFICATION_JOIN: fn(&mailbox::Armed) -> Result = mailbox::Armed::join;

#[used]
static RECOVERY_SETUP: fn(&mailbox::Armed) -> Result<Setup> = mailbox::Armed::setup_for_publish;

#[used]
static RECOVERY_PREPARE_SETUP: fn(
    &super::htc::Controller<Protocol>,
    Setup,
) -> core::result::Result<
    Option<super::htc::Pending>,
    super::htc::PrepareError,
> = super::htc::Controller::prepare_umac_recovery_setup;

#[used]
static RECOVERY_PREPARE_START: fn(
    &super::htc::Controller<Protocol>,
    Start,
) -> core::result::Result<
    Option<super::htc::Pending>,
    super::htc::PrepareError,
> = super::htc::Controller::prepare_umac_recovery_start;

#[used]
static RECOVERY_PUBLISHED_SETUP: fn(
    &super::htc::Controller<Protocol>,
) -> core::result::Result<
    Option<Setup>,
    wireless_ath12k::htc_ingress::Error,
> = super::htc::Controller::published_umac_recovery_setup;

#[used]
static RECOVERY_PUBLISHED_START: fn(
    &super::htc::Controller<Protocol>,
) -> core::result::Result<
    Option<Start>,
    wireless_ath12k::htc_ingress::Error,
> = super::htc::Controller::published_umac_recovery_start;

// Instantiate reversible scheduling on the original concrete NAPI owner.
// This is neither a ring-reset implementation nor a firmware ACK.
use super::{datapath, napi};
use wireless_ath12k::platform_lifecycle::{Admission, OwnedPause, PauseError};

type RecoveryNapi = napi::Irqs<Arc<datapath::RadioOf<Protocol>>>;
type RecoveryPause = OwnedPause<Arc<Admission>>;

#[used]
static RECOVERY_DP_PAUSE: fn(&mut RecoveryNapi) -> Result = RecoveryNapi::pause;

#[used]
static RECOVERY_DP_JOIN: fn(&mut RecoveryNapi) -> Result = RecoveryNapi::join_pause;

#[used]
static RECOVERY_DP_RESUME: unsafe fn(&mut RecoveryNapi) -> Result = RecoveryNapi::resume_pause;

#[used]
static RECOVERY_ADMISSION_PAUSE: fn(
    Arc<Admission>,
) -> core::result::Result<RecoveryPause, PauseError> = Admission::pause_owned;

#[used]
static RECOVERY_ADMISSION_DRAINED: fn(&RecoveryPause) -> bool = RecoveryPause::drained;

#[used]
static RECOVERY_ADMISSION_RESUME: fn(
    RecoveryPause,
) -> core::result::Result<(), (PauseError, RecoveryPause)> = RecoveryPause::resume;

#[used]
static RECOVERY_HIF_PREPARE: fn(
    &hif_start::Owner<Protocol>,
    Arc<dyn super::wlfw_group::Kick>,
) -> core::result::Result<bool, hif_start::Failure> = hif_start::Owner::prepare_recovery;

#[used]
static RECOVERY_HIF_DISCARD: fn(&hif_start::Owner<Protocol>) -> Result =
    hif_start::Owner::discard_private_recovery;

#[used]
static RECOVERY_HIF_ACTIVATE: unsafe fn(&hif_start::Owner<Protocol>) -> Result =
    hif_start::Owner::activate_recovery;

#[used]
static RECOVERY_HIF_SETUP: fn(
    &hif_start::Owner<Protocol>,
) -> core::result::Result<Option<Setup>, hif_start::Failure> =
    hif_start::Owner::publish_recovery_setup;

#[used]
static RECOVERY_HIF_START: fn(
    &hif_start::Owner<Protocol>,
    Start,
) -> core::result::Result<bool, hif_start::Failure> = hif_start::Owner::publish_recovery_start;

#[used]
static RECOVERY_HIF_OBSERVE: fn(&hif_start::Owner<Protocol>, Setup) -> Result<Observation> =
    |hif, setup| hif.with_recovery_mailbox(setup, |mailbox| mailbox.observe(setup));

// Actual paired HIF/remoteproc binding, with the physical stage
// implementation supplied by the retained group owner.
use super::hif_start::umac_pair;
type RecoveryPair = umac_pair::Owner<Protocol>;

#[used]
static RECOVERY_PAIR_PREPARE: fn(
    [hif_start::Owner<Protocol>; 2],
    &super::wlfw_group::Group,
    Arc<dyn super::wlfw_group::Kick>,
    core::num::NonZeroU64,
    core::num::NonZeroU64,
) -> core::result::Result<
    Option<KBox<RecoveryPair>>,
    umac_pair::Failure,
> = RecoveryPair::prepare;

#[used]
static RECOVERY_PAIR_ACTIVATE: unsafe fn(
    &mut RecoveryPair,
    [&super::remoteproc::UserPd; 2],
) -> core::result::Result<(), umac_pair::Failure> = RecoveryPair::activate;

#[used]
static RECOVERY_PAIR_ADVANCE: fn(
    &mut RecoveryPair,
    [&super::remoteproc::UserPd; 2],
    &mut dyn umac_pair::HostStages<Protocol>,
) -> core::result::Result<umac_pair::Progress, umac_pair::Failure> = RecoveryPair::advance;

#[used]
static RECOVERY_PAIR_CANCEL: fn(&mut RecoveryPair) -> Result = RecoveryPair::discard_private;

#[used]
static RECOVERY_PAIR_INVALIDATE: fn(&mut RecoveryPair) = RecoveryPair::invalidate;

// Retain the actual paired producer/NAPI pause and resume graph without
// pretending that the physical ring/packet restore is complete.
type RecoveryMembers<'a> = umac_pair::Members<'a, Protocol>;

#[used]
static RECOVERY_PAIR_DP_PAUSE: fn(
    &RecoveryMembers<'_>,
    &wireless_ath12k::htt::umac_recovery::StagePermit,
) -> Result<KBox<umac_pair::DatapathPause>> = |members, permit| members.pause_datapath(permit);

#[used]
static RECOVERY_PAIR_DP_JOIN: fn(
    &mut umac_pair::DatapathPause,
    &RecoveryMembers<'_>,
    &wireless_ath12k::htt::umac_recovery::StagePermit,
) -> Result<bool> = umac_pair::DatapathPause::join::<Protocol>;

#[used]
static RECOVERY_PAIR_DP_JOINED: fn(
    &umac_pair::DatapathPause,
    &RecoveryMembers<'_>,
    &wireless_ath12k::htt::umac_recovery::StagePermit,
) -> Result<bool> = umac_pair::DatapathPause::joined::<Protocol>;

#[used]
static RECOVERY_PAIR_DP_RESUME: unsafe fn(
    &mut umac_pair::DatapathPause,
    &mut RecoveryMembers<'_>,
    &wireless_ath12k::htt::umac_recovery::StagePermit,
) -> Result = umac_pair::DatapathPause::resume::<Protocol>;

type RetainedPeer = super::data_peer::Owner;
type RecoveryPermit = wireless_ath12k::htt::umac_recovery::StagePermit;
type ReoAbort = wireless_ath12k::reo::RecoveryAbort<wireless_ath12k::reo::Ticket>;

#[used]
static RECOVERY_PEER_RESTORE: unsafe fn(
    &mut RetainedPeer,
    &hif_start::Runtime<'_, Protocol>,
    &RecoveryPermit,
) -> Result<bool> = RetainedPeer::restore_reo_for_recovery::<Protocol>;

#[used]
static RECOVERY_PEER_ABORT: fn(&mut RetainedPeer, &RecoveryPermit, &ReoAbort) -> Result =
    RetainedPeer::reo_recovery_abort;

// New EDMA ABI composition witnesses. No mock route authority and no
// physical recovery activation: these retain the actual provider calls.
use super::page_pool::ppe_provider::runtime::{
    RouteControl, Runtime as PpeRuntime, Service as PpeService,
};

#[used]
static PPE_RECOVERY_SERVICE: for<'a> unsafe fn(
    &'a super::ce::Mapping,
    &'a mut dyn RouteControl,
    &'a RecoveryPermit,
    &'a datapath::ProducerPause,
) -> PpeService<'a> = |mapping, routes, permit, pause| {
    // SAFETY: this witness has the same authority requirements as the
    // constructor; it does not construct an independent recovery scope.
    unsafe { PpeService::for_recovery(mapping, routes, permit, pause) }
};

#[used]
static PPE_RECOVERY_TX_JOIN: fn(
    &mut PpeRuntime,
    &mut PpeService<'_>,
    &RecoveryPermit,
) -> Result<bool> = PpeRuntime::reconcile_recovery_tx;

#[used]
static PPE_RECOVERY_RECONSTRUCT: fn(
    &mut PpeRuntime,
    &mut PpeService<'_>,
    &RecoveryPermit,
) -> Result = PpeRuntime::restore_recovery;

#[used]
static PPE_RECOVERY_REFILL: fn(
    &mut PpeRuntime,
    &PpeService<'_>,
    &RecoveryPermit,
) -> Result<wireless_ath12k::dp_service::Pending> = PpeRuntime::prime_recovery;

#[used]
static PPE_RECOVERY_RESTART: fn(&mut PpeRuntime, &mut PpeService<'_>, &RecoveryPermit) -> Result =
    PpeRuntime::restart_recovery;

#[used]
static PPE_RECOVERY_READMIT: fn(
    &mut PpeRuntime,
    wireless_ath12k::htt::umac_recovery::Completed,
) -> Result = PpeRuntime::readmit_recovery;

type NativeMember = super::wave7_protocol::Member;

#[used]
static RECOVERY_NATIVE_REO_ABORT: fn(&NativeMember, &RecoveryPermit, &ReoAbort) -> Result =
    NativeMember::reo_recovery_abort;

#[used]
static RECOVERY_NATIVE_REO_RESTORE: unsafe fn(
    &NativeMember,
    &hif_start::Runtime<'_, Protocol>,
    &RecoveryPermit,
) -> Result<bool> = NativeMember::restore_reo_for_recovery;
