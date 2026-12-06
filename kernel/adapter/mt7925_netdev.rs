// SPDX-License-Identifier: GPL-2.0-only
//! Connect a shared Linux Ethernet endpoint to the original native TX owner.
//! Selection is MLME policy; the native registry, association, key and RF
//! admission still independently validate the selection before mapping.

use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch,
    endpoint::Activation,
    inventory::{ProfileSource, Registry},
    regulatory as rf,
    runtime::station,
};
use wireless_mac80211::{
    mlme,
    runtime::tx::{Peer, Route},
    rx_security::Identity,
};
use wireless_mt7925::{
    descriptor::TX_POINTER_SEGMENTS,
    mac_tx::{Format, Request},
    status::Station,
    tx,
    tx_admission::{Grant, InterfaceRoute},
};

use super::{
    host_skb::HostSkb,
    mt7925_driver::{Frontend, Live, Port},
    mt7925_mac::Packet,
    mt7925_status::ReportPolicy,
    netdev::{Submission, Transmit},
    streaming::CpuPacket,
    wireless_core::Radio,
};

/// Selection supplied by the owning MLME, never inferred from an arbitrary
/// WCID. The retained grant inventory is shared across packets.
pub(crate) struct Selection<T> {
    pub(crate) station: Station,
    pub(crate) request: Request,
    pub(crate) key: Option<Identity>,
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
            Ok(false) => return Submission::Retry(packet),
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
        let packet = Packet::new(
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
        ) {
            if failure.packet.is_none() {
                live.netdev_fault();
            }
            return Submission::Dropped;
        }
        match live.publish_tx(&mut ()) {
            Ok(1) => Submission::Accepted,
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

/// Physical WFDMA publication of original shared scheduler receipts. The
/// caller holds the shared inventory, RF and MAC serialization through the
/// actual producer write. Native admission, DMA and PID checks still run.
///
/// The caller provides a preallocated receipt arena large enough for the
/// physical staging budget. There are no allocations under the TX lock.
/// Construct a fresh guard for each producer attempt, including retries.
/// The packet account in the hardware queue is the exact Publication that
/// was prepared for that packet; no route-based reconstruction is allowed.
pub(crate) struct SharedBatch<'a, 'i, 'r, I, R, P, F> {
    inventory: &'a Registry<'i, I>,
    rf: &'a mut rf::Owner<'r, R>,
    radio: &'a mut Radio<P>,
    receipts: &'a mut KVVec<station::Publication>,
    now_ms: u64,
    resolve: F,
}

impl<'a, 'i, 'r, I, R, P, F> SharedBatch<'a, 'i, 'r, I, R, P, F> {
    pub(crate) fn new(
        inventory: &'a Registry<'i, I>,
        rf: &'a mut rf::Owner<'r, R>,
        radio: &'a mut Radio<P>,
        receipts: &'a mut KVVec<station::Publication>,
        now_ms: u64,
        resolve: F,
    ) -> Self {
        receipts.clear();
        Self {
            inventory,
            rf,
            radio,
            receipts,
            now_ms,
            resolve,
        }
    }
}

impl<'p, I, R, P, K: 'p, F> tx::Publication<station::Publication, Error>
    for SharedBatch<'_, '_, '_, I, R, P, F>
where
    I: ProfileSource,
    R: rf::PolicyProvider,
    F: FnMut(Route) -> dispatch::Result<(&'p Peer<K>, &'p mlme::Station)>,
{
    fn validate(&mut self, owner: &station::Publication) -> Result {
        self.receipts
            .push_within_capacity(*owner)
            .map_err(|_| ENOSPC)
    }

    fn arm_batch(&mut self) -> Result {
        // The native queue has already validated each actual mapped owner.
        // Shared arming revalidates the entire original batch atomically,
        // including expired RF grants, changed MLME/key and duplicate receipts.
        station::arm_batch(
            self.inventory,
            self.rf,
            self.radio,
            self.receipts.as_slice(),
            |receipt| receipt,
            self.now_ms,
            &mut self.resolve,
        )
        .map_err(|error| Error::from_errno(error.linux()))
    }

    fn arm(&mut self, _: &station::Publication) -> Result {
        // All shared receipts were armed atomically in arm_batch().
        // Per-owner native token/PID transitions are independent.
        Ok(())
    }

    fn rollback(&mut self, owner: &station::Publication) -> Result {
        // Invoked only after definite pre-doorbell rollback. The original
        // packet remains mapped/staged until the native owner returns it.
        self.radio
            .rollback_unpublished(owner.mac())
            .map(|_| ())
            .map_err(|_| EIO)
    }
}
