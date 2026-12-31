// SPDX-License-Identifier: GPL-2.0-only
//! Retain validated HTC events in their original ingress order. Exactly one
//! process worker drains outside all peer, transport and delivery locks.
//! CE callbacks never execute upper protocol callbacks inline.

use super::{Controller, Event, Fault, Protocol, htc_ingress, management, streaming::CpuPacket};
use kernel::{prelude::*, sync::Arc, workqueue};
use wireless_ath12k::{ce_owner::CpuReceived, ce_profile, mgmt_tx, peer, vdev};
use wireless_ieee80211::fifo::Serial;

type Management = core::result::Result<mgmt_tx::Retirement<management::Dma>, htc_ingress::Error>;

pub(super) struct Delivery {
    received: htc_ingress::Received<CpuPacket>,
    management: Option<Management>,
    fault: Option<Fault>,
}

pub(super) type Queue = Serial<Delivery, super::super::wireless_core::Arena<Option<Delivery>>>;

pub(super) fn allocate() -> Result<Queue> {
    // At least the original complete CE receive-ring inventory. Refill
    // can replenish while the drainer is active, so overflow still has
    // an explicit recovery path rather than assuming this is a hard bound.
    let count = ce_profile::HOST
        .iter()
        .map(|pipe| pipe.destination_entries as usize)
        .sum();
    Serial::new(super::super::wireless_core::Arena::allocate(count, || {
        None
    })?)
    .map_err(|_| EINVAL)
}

fn poll(event: Event) -> Option<u8> {
    match event {
        Event::Service { poll_tx_pipe, .. }
        | Event::Key { poll_tx_pipe, .. }
        | Event::LinkQueryReport { poll_tx_pipe, .. }
        | Event::ApRemovalCountdown { poll_tx_pipe, .. }
        | Event::BroadcastTtlm { poll_tx_pipe, .. }
        | Event::ClockSnapshot { poll_tx_pipe, .. }
        | Event::ManagementRx { poll_tx_pipe, .. }
        | Event::ManagementTx { poll_tx_pipe, .. }
        | Event::Twt { poll_tx_pipe, .. }
        | Event::PeerLinkObservation { poll_tx_pipe, .. }
        | Event::Echo { poll_tx_pipe, .. }
        | Event::CalibrationVersion { poll_tx_pipe }
        | Event::BeaconStatus { poll_tx_pipe, .. }
        | Event::UlOfdma { poll_tx_pipe, .. }
        | Event::UlOfdmaRejected { poll_tx_pipe, .. }
        | Event::Radar { poll_tx_pipe, .. }
        | Event::Scan { poll_tx_pipe, .. }
        | Event::Vdev { poll_tx_pipe, .. }
        | Event::Regulatory { poll_tx_pipe, .. } => Some(poll_tx_pipe),
        Event::Peer { poll_tx_pipe, .. }
        | Event::Ppdu { poll_tx_pipe, .. }
        | Event::SawfQueue { poll_tx_pipe, .. }
        | Event::SawfDynamic { poll_tx_pipe, .. }
        | Event::MloOffset { poll_tx_pipe, .. } => poll_tx_pipe,
        Event::ReadyRetained
        | Event::Credits
        | Event::Connected { .. }
        | Event::Control(_)
        | Event::RawHtt(_)
        | Event::Discard => None,
    }
}

fn fault(event: Event) -> Option<Fault> {
    match event {
        Event::Key { receipt, .. }
            if receipt.outcome() == Some(wireless_mac80211::rx_security::Outcome::Unknown) =>
        {
            Some(Fault::KeyFailed(receipt.ticket()))
        }
        Event::Vdev { receipt, .. }
            if matches!(receipt.completion, vdev::Completion::StartFailed(_)) =>
        {
            Some(Fault::VdevFailed(receipt))
        }
        Event::Peer {
            receipt: peer::Receipt::Unmapped(unmap),
            ..
        } if unmap.recovery_required => Some(Fault::PeerLost(unmap)),
        _ => None,
    }
}

impl<P: Protocol> Controller<P> {
    pub(super) fn enqueue_receive(&self, packet: CpuReceived<CpuPacket>) -> Option<u8> {
        // Terminal suspension is the sole receive owner after ordinary
        // group admission closes. The transport discards non-control
        // payloads and still validates the original boot, CE and HTC route.
        if self.admission().is_err() {
            return self.receive_terminal_suspend(packet);
        }
        let mut poll_pipe = None;
        let mut overflow = false;
        let start = self.shared.peers.with_probe(|peers, group| {
            let mut ingress = self.shared.ingress.lock();
            if self.admission().is_err() {
                return Err(packet);
            }
            let mut delivery = self.shared.delivery.lock();
            // Reserve the delivery slot BEFORE decoding or taking any
            // original management owner. On exhaustion the entire ingress
            // epoch closes; its physical/upper owners stay available for
            // fenced recovery, including uncertain detector exposure.
            let mut observed_poll = None;
            let make = |packet| {
                let received = ingress.receive(packet, peers, group, Self::ul_stamp);
                let terminal = ingress.is_closed();
                let (management, reason) = match received.result() {
                    Ok(event) => {
                        observed_poll = poll(event);
                        let management = match event {
                            Event::ManagementTx { completion, .. } => {
                                Some(self.complete_management(completion))
                            }
                            _ => None,
                        };
                        (management, fault(event))
                    }
                    Err(reason) => (None, terminal.then_some(Fault::Ingress(reason))),
                };
                if reason.is_some() {
                    ingress.close();
                    self.shared.group_admission.close();
                }
                Delivery {
                    received,
                    management,
                    fault: reason,
                }
            };
            match delivery.push_from(packet, make) {
                Ok(start) => {
                    poll_pipe = observed_poll;
                    Ok(start)
                }
                Err(packet) => {
                    // The constructor has not consumed the packet or
                    // retired any transport/management owner.
                    ingress.close();
                    self.shared.group_admission.close();
                    overflow = true;
                    Err(packet)
                }
            }
        });
        if overflow {
            self.report_fault(Fault::DeliveryOverflow);
        }
        match start {
            Ok(true) => {
                // The queue transferred the unique drain obligation. Linux
                // serializes invocations of this same work item, including
                // a new enqueue after the previous invocation saw empty.
                let _ = workqueue::system()
                    .enqueue_delayed::<Arc<super::Shared<P>>, 0>(self.shared.clone(), 0);
            }
            Ok(false) => (),
            Err(packet) => return self.receive_terminal_suspend(packet),
        }
        poll_pipe
    }

    /// Consume only the original terminal-control notification. No upper
    /// callback or ordinary service publication can be revived here.
    #[inline(never)]
    fn receive_terminal_suspend(&self, packet: CpuReceived<CpuPacket>) -> Option<u8> {
        let outcome = self.shared.peers.with_probe(|peers, group| {
            let mut ingress = self.shared.ingress.lock();
            if self.suspend_admission().is_err()
                || !ingress
                    .transport_mut()
                    .is_ok_and(|transport| transport.terminal_control_active())
            {
                return Err(packet);
            }
            let received = ingress.receive(packet, peers, group, Self::ul_stamp);
            let closed = ingress.is_closed();
            self.shared.suspend_changed.notify_all();
            Ok((received, closed))
        });
        let (received, closed) = match outcome {
            Ok(value) => value,
            Err(packet) => {
                drop(packet);
                return None;
            }
        };
        if let Ok(Event::Control(control)) = received.result() {
            pr_info!(
                "Wave7 terminal HTC control: boot={:?} event={:?}\n",
                self.shared.boot,
                control
            );
        }
        if closed {
            let reason = received
                .result()
                .err()
                .unwrap_or(htc_ingress::Error::Closed);
            self.report_fault(Fault::Ingress(reason));
        }
        drop(received);
        None
    }

    #[inline(never)]
    pub(super) fn drain_delivery(&self) {
        loop {
            let next = self.shared.delivery.lock().take_next();
            let Some(delivery) = next else {
                return;
            };
            self.deliver(delivery);
        }
    }

    #[inline(never)]
    fn deliver(&self, delivery: Delivery) {
        let Delivery {
            received,
            management,
            fault,
        } = delivery;
        match received.into_delivery() {
            Ok(delivery) => {
                let event = delivery.event();
                // Ingress has already committed credit/control state.
                // Wake the paired process owner outside all ingress locks.
                self.kick_recovery();
                if let Some(retired) = management {
                    drop(delivery);
                    self.deliver_management(retired);
                } else if let Event::UlOfdmaRejected { reason, .. } = event {
                    drop(delivery);
                    self.shared
                        .protocol
                        .rejected(self.shared.boot, htc_ingress::Error::Transport(reason));
                } else if matches!(event, Event::Echo { .. } | Event::CalibrationVersion { .. }) {
                    // Both replies have already been committed to the original
                    // transport owner. Wake its consumer without delivering a
                    // second runtime event or retaining the CE packet.
                    drop(delivery);
                    self.kick();
                } else {
                    super::boot_evidence::observe(
                        self.shared.boot,
                        &self.shared.boot_evidence_serial,
                        event,
                        delivery.owner(),
                    );
                    let wake = Self::startup_event(event, delivery.owner());
                    self.shared.protocol.receive(self.shared.boot, delivery);
                    if wake {
                        self.kick();
                    }
                    if matches!(
                        event,
                        Event::Vdev { .. }
                            | Event::Scan { .. }
                            | Event::Regulatory { .. }
                            | Event::Credits
                    ) {
                        self.kick_monitor();
                    }
                }
            }
            Err(htc_ingress::Rejected { owner, reason }) => {
                drop(owner);
                if fault.is_none() {
                    self.shared.protocol.rejected(self.shared.boot, reason);
                }
            }
        }
        if let Some(reason) = fault {
            self.report_fault(reason);
        }
    }

    /// Called only after original CE handlers have joined. The queue
    /// cannot carry a callback or terminal owner across that barrier.
    /// No HIF/upper lock may be held while joining the process worker.
    pub(crate) fn join_delivery(&self) -> Result {
        super::super::irq_lock::flush(&self.shared.delivery_work);
        super::super::irq_lock::flush(&self.shared.tpc_work);
        self.retire_ap_tpc()?;
        if self.shared.delivery.lock().joined() {
            Ok(())
        } else {
            Err(EBUSY)
        }
    }
}
