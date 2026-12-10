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
static RUNTIME: fn(&mut BootControl<Upper>, &hif_start::Owner<Protocol>) -> Result<bool> =
    <BootControl<Upper> as wlfw::Control>::runtime;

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
