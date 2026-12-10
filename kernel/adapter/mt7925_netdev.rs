// SPDX-License-Identifier: GPL-2.0-only
//! Connect a shared Linux Ethernet endpoint to the original native TX owner.
//! Selection is MLME policy; the native registry, association, key and RF
//! admission still independently validate the selection before mapping.

use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::endpoint::{Activation, RetryWhen};
use wireless_mac80211::rx_security::KeyEpoch;
use wireless_mt7925::{
    descriptor::TX_POINTER_SEGMENTS,
    mac_tx::{Format, Request},
    status::Station,
    tx_admission::{Grant, InterfaceRoute},
};

use super::{
    host_skb::HostSkb,
    mt7925_driver::{Frontend, Live, Port},
    mt7925_mac::PacketStorage,
    mt7925_status::ReportPolicy,
    netdev::{Submission, Transmit},
    streaming::CpuPacket,
};

/// Selection supplied by the owning MLME, never inferred from an arbitrary
/// WCID. The retained grant inventory is shared across packets.
pub(crate) struct Selection<T> {
    pub(crate) station: Station,
    pub(crate) request: Request,
    pub(crate) key: Option<KeyEpoch>,
    pub(crate) grants: Arc<KVVec<Grant>>,
    pub(crate) account: T,
}

/// # Safety
/// Selection runs inside the original Port gate. It may inspect live owners
/// but must not stage, publish, cancel, acquire RTNL/wiphy or reenter the Port.
pub(crate) unsafe trait Selector<P: Frontend>: Send + Sync + 'static {
    fn select(
        &self,
        live: &Live<'_, P>,
        route: InterfaceRoute,
        packet: &CpuPacket,
    ) -> Result<Selection<P::Account>>;
}

/// The original Port also pins the PCI module throughout endpoint lifetime.
pub(crate) struct NativeTx<P: Frontend, S> {
    port: Arc<Port<P>>,
    selector: S,
}

impl<P: Frontend, S> NativeTx<P, S> {
    pub(crate) fn new(port: Arc<Port<P>>, selector: S) -> Self {
        Self { port, selector }
    }
}

impl<P: Frontend, S: Selector<P>> NativeTx<P, S> {
    fn submit_live(&self, live: Live<'_, P>, route: InterfaceRoute, packet: HostSkb) -> Submission {
        match live.netdev_credit() {
            Ok(true) => {}
            Ok(false) => return Submission::Retry(packet, RetryWhen::Ready),
            Err(_) => return Submission::Dropped,
        }
        let Ok(packet) = CpuPacket::from_host(packet) else {
            return Submission::Dropped;
        };
        let Ok(selection) = self.selector.select(&live, route, &packet) else {
            return Submission::Dropped;
        };
        if !matches!(selection.request.format, Format::Ethernet { .. })
            || live
                .stations
                .encode(|registry| route.check(registry, selection.station))
                .is_err()
        {
            return Submission::Dropped;
        }
        let mut fragments: [Option<CpuPacket>; TX_POINTER_SEGMENTS] = Default::default();
        fragments[0] = Some(packet);
        let Ok(storage) = PacketStorage::allocate() else {
            return Submission::Dropped;
        };
        let packet = storage.initialize(
            selection.request,
            selection.station,
            fragments,
            selection.account,
        );
        if let Err(failure) = live.stage_mac(
            packet,
            ReportPolicy::Untracked,
            selection.key,
            &selection.grants,
            |_, _| Ok(()),
        ) {
            if failure.packet.is_none() {
                live.netdev_fault();
            }
            return Submission::Dropped;
        }
        match live.with_tx_publication(|producer| producer.publish(&mut ())) {
            Ok(1) => Submission::Published,
            Err(_) => {
                // cancel_tx only works on a definite pre-doorbell failure.
                // Ambiguous ownership stays in the queue until fenced drain.
                if !matches!(live.cancel_tx(), Ok(Some(_))) {
                    live.netdev_fault();
                }
                Submission::Dropped
            }
            Ok(_) => {
                live.netdev_fault();
                Submission::Dropped
            }
        }
    }
}

// SAFETY: Port serializes native operations and keeps the original module
// alive; Selector's contract prohibits reentry/upper lock inversion. Each
// staged owner is published or canceled before returning from the gate.
unsafe impl<P: Frontend, S: Selector<P>> Transmit for NativeTx<P, S> {
    type Route = InterfaceRoute;

    fn submit(&self, activation: Activation<InterfaceRoute>, packet: HostSkb) -> Submission {
        self.port
            .with_live(|live| self.submit_live(live, activation.route(), packet))
            .unwrap_or(Submission::Dropped)
    }
}

#[path = "mt7925_netdev/scheduled.rs"]
pub(crate) mod scheduled;
