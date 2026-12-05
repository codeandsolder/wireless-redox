// SPDX-License-Identifier: GPL-2.0-only
//! Compile-only qualification of the common wiphy ABI, including scan fields.

use super::{streaming::DeviceRef, wiphy};
use core::num::NonZeroU64;
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::scan::Ticket;
use wireless_ieee80211::channel::Channel;

pub(super) struct Policy;

// SAFETY: compile-only callbacks do not publish or retain a request.
unsafe impl wiphy::Operations for Policy {
    fn start(&self, _: Ticket, _: wiphy::Interface, _: wiphy::ScanInput) -> Result {
        Err(ENOTSUPP)
    }
    fn abort(&self, _: Ticket) {}
    fn monitor_channel(&self, _: Option<wiphy::Interface>, _: wiphy::MonitorChannel) -> Result {
        Err(ENOTSUPP)
    }
    fn revoke(&self) {}
    fn regulatory(&self, _: wiphy::RegulatoryChange) {}
    fn join(&self) {}
}
type Radio = wiphy::Registered<Policy>;
unsafe fn register(
    parent: &DeviceRef,
    id: NonZeroU64,
    profile: &wiphy::Profile<'_>,
) -> Result<Radio> {
    // SAFETY: diagnostic instantiates but never registers a wiphy.
    unsafe { wiphy::Registered::register(parent, id, profile, Policy) }
}
#[used]
static REGISTER: unsafe fn(&DeviceRef, NonZeroU64, &wiphy::Profile<'_>) -> Result<Radio> = register;
#[used]
static HANDLE: fn(&Radio) -> Arc<wiphy::Controller<Policy>> = Radio::controller;
#[used]
static DONE: fn(&wiphy::Controller<Policy>, Ticket, bool, fn() -> bool) -> Result =
    wiphy::Controller::complete;
#[used]
static BSS: fn(&wiphy::Controller<Policy>, Ticket, Channel, i32, &[u8], fn() -> bool) -> Result =
    wiphy::Controller::report_bss;
#[used]
static SHUTDOWN: fn(&mut Radio) = Radio::shutdown;
#[used]
static UNREGISTER: fn(Radio) = core::mem::drop;
#[used]
static CHANNEL_SPEC: fn(Channel, u32, i32) -> Result<wiphy::ChannelSpec> = wiphy::ChannelSpec::new;
#[used]
static RUNNING: fn(&wiphy::Controller<Policy>, Ticket) -> bool = wiphy::Controller::running;
#[used]
static SCAN_INPUT: fn(wiphy::ScanInput) = |input| {
    let wiphy::ScanInput {
        channels,
        ssids,
        ies,
        rates,
        flags,
        duration,
        duration_mandatory,
        no_cck,
        scan_6ghz,
        first_part,
        tsf_link,
        bssid,
        mac,
        mask,
        random_mac,
        rates_restricted,
        hints,
    } = input;
    for ssid in &ssids {
        let _ = ssid.bytes();
    }
    drop((
        channels,
        ssids,
        ies,
        rates,
        flags,
        duration,
        duration_mandatory,
        no_cck,
        scan_6ghz,
        first_part,
        tsf_link,
        bssid,
        mac,
        mask,
        random_mac,
        rates_restricted,
        hints,
    ));
};
#[used]
static REGULATORY_INPUT: fn(wiphy::RegulatoryChange) = |change| {
    let wiphy::RegulatoryChange {
        country,
        initiator,
        dfs_region,
        environment,
        channels,
    } = change;
    drop((country, initiator, dfs_region, environment, channels));
};
#[used]
static INTERFACE_DOWN: fn(&dyn wiphy::InterfaceStop, wiphy::Interface) =
    |owner, interface| owner.interface_down(interface);
#[used]
static STOP_OWNER: fn(&Radio) -> Arc<dyn wiphy::InterfaceStop> = |radio| radio.controller();
