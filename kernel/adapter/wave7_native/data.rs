// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave7 radio-wide shared TX and status ownership.

use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::transport::{BootIdentity, RadioReady};
use wireless_cfg80211::{inventory::WiphyId, runtime::control_port::Cookies};
use wireless_mac80211::{
    runtime::tx::{self as mac, queues::LINK_QUEUES},
    tx_scheduler::Policy,
};

use crate::{
    crypto::Key,
    host_skb::HostSkb,
    netdev::TxStats,
    wave7_datapath::{ap_owner, core_sink::Projection, group_owner, status},
    wireless_core::{self, Arena},
};

/// Wake the original process producer and retained host FIFO, without
/// reentering Core. Its concrete binding is installed before host admission.
pub(crate) trait Credit: Send + Sync + 'static {
    fn kick(&self);
}

struct Accounting {
    group: Option<group_owner::Owner>,
    peers: Arena<Option<KBox<ap_owner::Owner<Key>>>>,
    credit: Option<Arc<dyn Credit>>,
}

impl status::Accounting for Accounting {
    fn stats(&self, route: mac::Route<mac::Source>) -> Option<&TxStats> {
        self.group
            .as_ref()
            .and_then(|owner| owner.stats(route))
            .or_else(|| {
                self.peers
                    .iter()
                    .flatten()
                    .find_map(|owner| owner.stats(route))
            })
    }
}

/// One physical boot, with the original scheduler and per-association
/// attachments. The AP control owner borrows these key tables; it does not
/// create a parallel MAC peer inventory.
pub(super) struct Data {
    boot: BootIdentity,
    radio: wireless_core::Radio<HostSkb>,
    statuses: status::Queue,
    accounting: Accounting,
}

impl Data {
    #[inline(never)]
    pub(super) fn allocate(id: WiphyId, ready: &RadioReady) -> Result<KBox<Self>> {
        let resources = ready.plan().resources();
        // One AP self peer and all admitted remote peers. The firmware plan
        // is the upper bound; the shared owner still checks actual admission.
        let peers =
            usize::try_from(resources.peers().min(ready.total_peers())).map_err(|_| EOVERFLOW)?;
        if peers == 0 || resources.vdevs() == 0 {
            return Err(EINVAL);
        }
        let queues = peers.checked_mul(LINK_QUEUES).ok_or(EOVERFLOW)?;
        // Host queue/status capacity is bounded independently of physical
        // descriptors and firmware capacity. No measured airtime is supplied
        // by the original WBM terminal report.
        const PACKETS: usize = 128;
        KBox::new_uninit(GFP_KERNEL)?.write_init(try_init!(Self {
            boot: ready.radio().boot,
            radio: wireless_core::radio(
                id.incarnation(), Policy::UNMETERED, (peers, queues, PACKETS),
            )?,
            statuses: status::allocate(PACKETS, Cookies::default())?,
            accounting: Accounting {
                group: None,
                peers: Arena::allocate(peers - 1, || None)?,
                credit: None,
            },
        } ? Error))
    }

    pub(super) fn project(&mut self) -> Projection<'_> {
        Projection {
            boot: self.boot,
            radio: &mut self.radio,
            statuses: &mut self.statuses,
            accounting: &self.accounting,
        }
    }

    pub(super) fn credit(&self) {
        if let Some(credit) = &self.accounting.credit {
            credit.kick();
        }
    }

    pub(super) fn drained(&self) -> bool {
        self.radio.drained()
            && self.statuses.empty()
            && self.accounting.group.is_none()
            && self.accounting.peers.iter().all(Option::is_none)
            && self.accounting.credit.is_none()
    }
}
