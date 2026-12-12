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
) -> core::result::Result<ActiveRf<NativePolicy>, (Error, NativePolicy)> = BootRadio::activate;

#[used]
static RF_RETURN: fn(
    ActiveRf<NativePolicy>,
) -> core::result::Result<NativePolicy, (Error, ActiveRf<NativePolicy>)> = ActiveRf::finish;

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
