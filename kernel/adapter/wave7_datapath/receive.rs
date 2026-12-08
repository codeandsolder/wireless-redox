// SPDX-License-Identifier: GPL-2.0-only
//! Deferred RX publication through the original endpoint and namespace.
//!
//! The caller retains the original control serialization across the
//! current-peer/key validation and endpoint publication. Neither Linux
//! receive enqueue nor netlink notification reenters the control gate.

use super::super::{genl, netdev, rx_skb};
use wireless_ath12k::{
    peer::Registry,
    rx_admission::{KeyTables, Policy},
};
use wireless_cfg80211::{dispatch, endpoint::Activation, inventory};

/// Owned admitted MPDU, including all page-pool references and replay proof.
/// Its activation must be captured from the actual original endpoint before
/// the deferred work is scheduled, never reconstructed at delivery.
pub(crate) struct Deferred {
    activation: Activation<inventory::Activation>,
    batch: rx_skb::Batch,
}

#[derive(Default, Debug)]
pub(crate) struct Report {
    pub ethernet: usize,
    pub netlink: usize,
    pub rejected: usize,
    pub notification_error: Option<dispatch::Error>,
}

impl Deferred {
    pub(crate) fn new(
        activation: Activation<inventory::Activation>,
        batch: rx_skb::Batch,
    ) -> core::result::Result<Self, rx_skb::DeliveryError> {
        if activation.route() != batch.activation() {
            return Err(dispatch::Error::STALE.into());
        }
        Ok(Self { activation, batch })
    }

    /// Consume the original admitted MPDU only under the exact surviving
    /// endpoint activation. Replay was already committed by ordered RX;
    /// recheck that proof without advancing the replay floor again.
    /// Current authorization is checked separately for each MSDU.
    /// Netlink rejection never redirects a control frame into Ethernet.
    pub(crate) fn publish<C: netdev::Transmit<Route = inventory::Activation>, K>(
        self,
        endpoint: &netdev::Endpoint<C>,
        registry: &Registry<'_>,
        tables: &KeyTables<'_, K>,
        current: Policy,
        destination: &rx_skb::Destination<'_>,
        publisher: genl::Publisher,
        namespace: &genl::Net,
    ) -> core::result::Result<Report, rx_skb::DeliveryError> {
        let port = self
            .batch
            .revalidate(registry, tables, current, destination)?;
        Ok(endpoint.with_receive(self.activation, |receive| {
            let mut report = Report::default();
            for delivery in self.batch.frames {
                if !delivery.allowed(port) {
                    report.rejected += 1;
                    continue;
                }
                match delivery {
                    rx_skb::Delivery::Ethernet(frame) => {
                        let bytes = frame.len();
                        // SAFETY: with_receive holds the exact original
                        // registration live across the process-context
                        // enqueue. All native RX borrows have ended.
                        let accepted = unsafe { frame.enqueue(receive.device()) } == 0;
                        receive.account(bytes, accepted);
                        if accepted {
                            report.ethernet += 1;
                        } else {
                            report.rejected += 1;
                        }
                    }
                    rx_skb::Delivery::Netlink(frame) => {
                        match publisher.notify(Some(namespace), frame.event, &frame.output) {
                            Ok(()) => report.netlink += 1,
                            Err(error) => {
                                report.rejected += 1;
                                report.notification_error = Some(error);
                            }
                        }
                    }
                }
            }
            report
        })?)
    }
}
