// SPDX-License-Identifier: GPL-2.0-only
//! Native AP probe-response timer application under the original group
//! and AP inventory ownership. No independent beacon or clock authority.

use super::super::{
    htc::{Controller, ProbeRoute, Protocol},
    streaming::CpuPacket,
};
use wireless_ath12k::htc_ingress::{self, Delivery};
use wireless_mac80211::{
    link_reconfiguration::{
        self,
        wire::probe::{self, Coverage},
    },
    mlme::topology::{Address, Scratch},
};

#[derive(Debug)]
pub(crate) enum Failure {
    Ingress(htc_ingress::Error),
    Advertisement(link_reconfiguration::Error),
}

/// Update a newly built probe response from one original synchronized
/// receive delivery. All candidate routes are borrowed from the original
/// live AP owners. The caller serializes AP/template lifetime through
/// construction and transmission, and supplies independently owned
/// defragmentation scratch.
///
/// False means at least one requested observation is absent; the caller
/// must omit or rebuild the advertisement. A successful response cannot
/// contain an unobserved removal profile. No field is changed on failure.
pub(crate) fn update_probe_response<P: Protocol>(
    source: &Controller<P>,
    delivery: &Delivery<CpuPacket>,
    mld: Address,
    routes: &[ProbeRoute<'_, P>],
    ies: &mut [u8],
    scratch: &mut Scratch<'_>,
) -> core::result::Result<bool, Failure> {
    let Some(timers) = source
        .collect_ap_probe_timers(delivery, mld, routes)
        .map_err(Failure::Ingress)?
    else {
        return Ok(false);
    };
    probe::apply(ies, &timers, Coverage::Complete, scratch).map_err(Failure::Advertisement)?;
    Ok(true)
}
