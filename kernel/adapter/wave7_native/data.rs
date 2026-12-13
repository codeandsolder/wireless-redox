// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave7 radio-wide shared TX and status ownership.

use super::ap::{Bss, Progress, Remote};
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    htc_ingress::Event,
    peer::{self, Single},
    transport::{BootIdentity, RadioReady},
};
use wireless_cfg80211::{
    dispatch::{Socket, Target},
    inventory::{InterfaceId, LinkId, Physical, ProfileSource, Registry},
    regulatory::PolicyProvider,
};
use wireless_cfg80211::{inventory::WiphyId, runtime::control_port::Cookies};
use wireless_mac80211::{
    runtime::tx::{self as mac, queues::LINK_QUEUES},
    tx_scheduler::Policy,
};

use crate::{
    ap_control::{Authority, Failure},
    hif_start::Runtime,
    host_skb::HostSkb,
    htc,
    netdev::TxStats,
    wave7_datapath::{core_sink::Projection, status},
    wireless_core::{self, Arena},
};

/// Wake the original process producer and retained host FIFO, without
/// reentering Core. Its concrete binding is installed before host admission.
pub(crate) trait Credit: Send + Sync + 'static {
    fn kick(&self);
}

struct Accounting {
    bsses: Arena<Option<KBox<Bss>>>,
    peers: Arena<Option<KBox<Remote>>>,
    credit: Option<Arc<dyn Credit>>,
}

impl status::Accounting for Accounting {
    fn stats(&self, route: mac::Route<mac::Source>) -> Option<&TxStats> {
        self.bsses
            .iter()
            .flatten()
            .filter_map(|bss| bss.group.as_ref())
            .find_map(|owner| owner.stats(route))
            .or_else(|| {
                self.peers
                    .iter()
                    .flatten()
                    .filter_map(|peer| peer.data.as_deref())
                    .find_map(|owner| owner.stats(route))
            })
    }
}

/// One physical boot, with the original scheduler and per-association
/// attachments. The AP control owner borrows these key tables; it does not
/// create a parallel MAC peer inventory.
pub(super) struct Data {
    boot: BootIdentity,
    id: WiphyId,
    radio: wireless_core::Radio<HostSkb>,
    statuses: status::Queue,
    accounting: Accounting,
}

type Outcome<T> = core::result::Result<T, Failure>;

impl Data {
    #[inline(never)]
    pub(super) fn reserve_bss<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &Runtime<'_, P>,
        registry: &Registry<'_, I>,
        socket: Socket,
        target: Target,
        link: LinkId,
        physical: Physical,
        stats: Arc<TxStats>,
        rts_threshold: u32,
    ) -> Outcome<()> {
        if runtime.controller.boot() != self.boot || target.id().wiphy() != self.id {
            return Err(Failure::Kernel(EINVAL));
        }
        if self
            .accounting
            .bsses
            .iter()
            .flatten()
            .any(|bss| bss.id() == target.id())
        {
            return Err(Failure::Kernel(EBUSY));
        }
        let slot = self
            .accounting
            .bsses
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Failure::Kernel(ENOSPC))?;
        *slot = Some(Bss::reserve(
            runtime,
            registry,
            socket,
            target,
            link,
            physical,
            stats,
            rts_threshold,
        )?);
        Ok(())
    }

    pub(super) fn provision_bss<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &mut Runtime<'_, P>,
        registry: &Registry<'_, I>,
        id: InterfaceId,
    ) -> Outcome<Progress> {
        let associations = self
            .accounting
            .peers
            .len()
            .min(usize::from(wireless_mac80211::ap::MAX_AID));
        self.bss_mut(id)?.provision(runtime, registry, associations)
    }

    pub(super) fn bss_mut(&mut self, id: InterfaceId) -> Outcome<&mut Bss> {
        self.accounting
            .bsses
            .iter_mut()
            .flatten()
            .find(|bss| bss.id() == id)
            .map(|bss| &mut **bss)
            .ok_or(Failure::Kernel(ENODEV))
    }

    pub(super) fn attach_group(&mut self, id: InterfaceId) -> Outcome<()> {
        self.accounting
            .bsses
            .iter_mut()
            .flatten()
            .find(|bss| bss.id() == id)
            .ok_or(Failure::Kernel(ENODEV))?
            .attach_group(&mut self.radio)
    }

    #[inline(never)]
    pub(super) fn reserve_peer<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        id: InterfaceId,
        address: [u8; 6],
    ) -> Outcome<Single> {
        let bss = self
            .accounting
            .bsses
            .iter()
            .flatten()
            .find(|bss| bss.id() == id)
            .ok_or(Failure::Kernel(ENODEV))?;
        if self
            .accounting
            .peers
            .iter()
            .flatten()
            .any(|peer| peer.control.target() == bss.target() && peer.control.address() == address)
        {
            return Err(Failure::Kernel(EBUSY));
        }
        let slot = self
            .accounting
            .peers
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Failure::Kernel(ENOSPC))?;
        let remote = Remote::reserve(bss, runtime, authority, address)?;
        let identity = remote.control.identity();
        *slot = Some(remote);
        Ok(identity)
    }

    pub(super) fn remote_mut(&mut self, identity: Single) -> Outcome<&mut Remote> {
        self.accounting
            .peers
            .iter_mut()
            .flatten()
            .find(|peer| peer.control.identity() == identity)
            .map(|peer| &mut **peer)
            .ok_or(Failure::Kernel(ENODEV))
    }

    pub(super) fn attach_peer(&mut self, identity: Single) -> Outcome<()> {
        let peer = self
            .accounting
            .peers
            .iter_mut()
            .flatten()
            .find(|peer| peer.control.identity() == identity)
            .ok_or(Failure::Kernel(ENODEV))?;
        let bss = self
            .accounting
            .bsses
            .iter()
            .flatten()
            .find(|bss| bss.target() == peer.control.target())
            .ok_or(Failure::Kernel(ENODEV))?;
        peer.attach(bss, &mut self.radio)
    }

    /// The ordered CE consumer has already validated and consumed the
    /// transport receipt. Route only to the same retained logical owner.
    #[inline(never)]
    pub(super) fn receipt(&mut self, event: Event) -> Outcome<()> {
        match event {
            Event::Vdev { receipt, .. } => self
                .accounting
                .bsses
                .iter_mut()
                .flatten()
                .find(|bss| bss.target() == receipt.ticket.target())
                .ok_or(Failure::Kernel(ENODEV))?
                .vdev_receipt(receipt),
            Event::Key { receipt, .. } => {
                if receipt.ticket().radio().boot != self.boot {
                    return Err(Failure::Kernel(EINVAL));
                }
                let owner = self
                    .accounting
                    .bsses
                    .iter_mut()
                    .flatten()
                    .filter_map(|bss| bss.local_mut())
                    .chain(
                        self.accounting
                            .peers
                            .iter_mut()
                            .flatten()
                            .map(|peer| peer.control.owners().0),
                    )
                    .find(|owner| owner.expects_key(receipt))
                    .ok_or(Failure::Kernel(ENODEV))?;
                owner.key_complete(receipt).map_err(Failure::Kernel)
            }
            Event::Peer { receipt, .. } => {
                let link = match receipt {
                    peer::Receipt::Mapped(link) | peer::Receipt::Deleted(link) => link,
                    peer::Receipt::Unmapped(unmap) if !unmap.recovery_required => unmap.link,
                    peer::Receipt::Associated(ticket) => ticket.link(),
                    _ => return Err(Failure::Kernel(EINVAL)),
                };
                if !self
                    .accounting
                    .bsses
                    .iter()
                    .flatten()
                    .filter_map(|bss| bss.local())
                    .chain(
                        self.accounting
                            .peers
                            .iter()
                            .flatten()
                            .map(|peer| peer.control.physical()),
                    )
                    .any(|owner| owner.identity().link() == link)
                {
                    return Err(Failure::Kernel(ENODEV));
                }
                Ok(())
            }
            _ => Err(Failure::Kernel(EINVAL)),
        }
    }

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
        let vdevs = usize::try_from(resources.vdevs())
            .map_err(|_| EOVERFLOW)?
            .min(peers);
        let queues = peers.checked_mul(LINK_QUEUES).ok_or(EOVERFLOW)?;
        // Host queue/status capacity is bounded independently of physical
        // descriptors and firmware capacity. No measured airtime is supplied
        // by the original WBM terminal report.
        const PACKETS: usize = 128;
        KBox::new_uninit(GFP_KERNEL)?.write_init(try_init!(Self {
            boot: ready.radio().boot,
            id,
            radio: wireless_core::radio(
                id.incarnation(), Policy::UNMETERED, (peers, queues, PACKETS),
            )?,
            statuses: status::allocate(PACKETS, Cookies::default())?,
            accounting: Accounting {
                bsses: Arena::allocate(vdevs, || None)?,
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
            && self.accounting.bsses.iter().all(Option::is_none)
            && self.accounting.peers.iter().all(Option::is_none)
            && self.accounting.credit.is_none()
    }
}
