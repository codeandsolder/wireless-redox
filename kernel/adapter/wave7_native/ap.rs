// SPDX-License-Identifier: GPL-2.0-only
//! Retained original AP interface and remote association resources.
//!
//! The inventory is the authority for interface identity, Ap owns the
//! original AP lifecycle and GTK table, and the original physical peer
//! owns its WMI/REO transactions. These records only keep their lifetimes
//! together with the shared scheduler attachments.

use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    platform_lifecycle::DevicesDrained, transport::VifTarget, wmi_vdev::DataFormat,
};
use wireless_cfg80211::{
    dispatch::{Socket, Target},
    endpoint::Activation as EndpointActivation,
    inventory::{
        Activation, InterfaceId, LinkId, Physical, ProfileSource, Registry, capability::Role,
    },
    regulatory::{self as rf, PolicyProvider},
};
use wireless_mac80211::runtime::tx::{SequenceSource, ap::Spec};

use crate::{
    ap_control::{Authority, Failure},
    crypto::Key,
    data_peer, data_vdev,
    genl::Net,
    hif_start::Runtime,
    host_skb::HostSkb,
    htc, native_netdev,
    netdev::{Endpoint, Transmit, TxStats},
    wave7_control::{Ap, ApPeer, Retired},
    wave7_datapath::{ap_owner, group_owner},
    wireless_core,
};

type Outcome<T> = core::result::Result<T, Failure>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Progress {
    Again,
    Wait { retry_ms: u64 },
    Response { deadline_ms: u64 },
    Ready,
}

/// The actual endpoint Arc is erased only to break the recursive
/// Device -> BSS -> endpoint -> producer -> Core type dependency.
pub(crate) trait HostEndpoint: Send + Sync {
    fn active(&self) -> Option<EndpointActivation<Activation>>;
    fn credit(&self);
    fn deactivate(&self);
}

struct NativeHost<C: Transmit<Route = Activation>>(Arc<Endpoint<C>>);

impl<C: Transmit<Route = Activation>> HostEndpoint for NativeHost<C> {
    fn active(&self) -> Option<EndpointActivation<Activation>> {
        self.0.active()
    }
    fn credit(&self) {
        Endpoint::credit(&self.0);
    }
    fn deactivate(&self) {
        self.0.deactivate();
    }
}

pub(crate) struct Host {
    pub(crate) endpoint: Arc<dyn HostEndpoint>,
    pub(crate) net: Net,
}

/// The original VDEV, self peer, AP and data attachment are retained in
/// this one interface record, including partially prepared resources.
pub(super) struct Bss {
    socket: Socket,
    target: Target,
    vdev: KBox<data_vdev::Owner>,
    local: Option<KBox<data_peer::Owner>>,
    ap: Option<KBox<Ap>>,
    retained: Option<KBox<Retired>>,
    pub(super) group: Option<group_owner::Owner>,
    stats: Arc<TxStats>,
    host: Option<Host>,
}

impl Bss {
    #[inline(never)]
    pub(super) fn reserve<P: htc::Protocol, I: ProfileSource>(
        runtime: &Runtime<'_, P>,
        registry: &Registry<'_, I>,
        socket: Socket,
        target: Target,
        link: LinkId,
        physical: Physical,
        stats: Arc<TxStats>,
        rts_threshold: u32,
    ) -> Outcome<KBox<Self>> {
        if target.interface.spec.role != Role::Ap || link.interface() != target.id() {
            return Err(Failure::Kernel(EINVAL));
        }
        let activation = target.activation.ok_or(Failure::Kernel(ENODEV))?;
        if activation.interface() != target.id() {
            return Err(Failure::Kernel(EINVAL));
        }
        let storage =
            KBox::new_uninit(GFP_KERNEL).map_err(|error| Failure::Kernel(error.into()))?;
        let vdev = data_vdev::Owner::reserve(
            runtime,
            registry,
            socket.namespace,
            activation,
            link,
            physical,
            DataFormat::Ethernet,
            rts_threshold,
        )
        .map_err(Failure::Kernel)?;
        Ok(storage.write(Self {
            socket,
            target,
            vdev,
            local: None,
            ap: None,
            retained: None,
            group: None,
            stats,
            host: None,
        }))
    }

    /// Attach only the actual registered endpoint sharing the original
    /// stats owner. The interface lifecycle retains the registration itself.
    pub(super) fn bind_host<C: Transmit<Route = Activation>>(
        &mut self,
        owner: &native_netdev::Registered<C>,
        net: Net,
    ) -> Outcome<()> {
        let endpoint = owner.endpoint();
        if self.host.is_some()
            || owner.id() != self.id()
            || owner.namespace() != net.id()
            || net.id() != self.socket.namespace
            || !Arc::ptr_eq(&endpoint.tx_stats(), &self.stats)
        {
            return Err(Failure::Kernel(EINVAL));
        }
        self.host = Some(Host {
            endpoint: Arc::new(NativeHost(endpoint), GFP_KERNEL)
                .map_err(|error| Failure::Kernel(error.into()))?,
            net,
        });
        Ok(())
    }

    pub(super) fn host(&self) -> Option<&Host> {
        self.host.as_ref()
    }

    pub(super) fn take_host(&mut self) -> Option<Host> {
        self.host.take()
    }

    pub(super) const fn id(&self) -> InterfaceId {
        self.target.id()
    }

    pub(super) fn target(&self) -> VifTarget {
        self.vdev.binding().target()
    }

    pub(super) fn ap(&self) -> Outcome<&Ap> {
        self.ap.as_deref().ok_or(Failure::Kernel(EBUSY))
    }

    pub(super) fn ap_mut(&mut self) -> Outcome<&mut Ap> {
        self.ap.as_deref_mut().ok_or(Failure::Kernel(EBUSY))
    }

    pub(super) fn local(&self) -> Option<&data_peer::Owner> {
        self.local.as_deref()
    }

    pub(super) fn local_mut(&mut self) -> Option<&mut data_peer::Owner> {
        self.local.as_deref_mut()
    }

    /// Drive the same original VDEV and local peer through configured and
    /// mapped states, then create the shared AP owner. A failed allocation
    /// leaves the actual VDEV and peer in this record for retry or retirement.
    #[inline(never)]
    pub(super) fn provision<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &mut Runtime<'_, P>,
        registry: &Registry<'_, I>,
        associations: usize,
    ) -> Outcome<Progress> {
        let binding = self.vdev.binding();
        if self.ap.is_some() {
            binding
                .configured(runtime, registry)
                .map_err(Failure::Kernel)?;
            return Ok(Progress::Ready);
        }
        match self
            .vdev
            .advance(runtime, registry)
            .map_err(Failure::Kernel)?
        {
            data_vdev::Progress::Again => return Ok(Progress::Again),
            data_vdev::Progress::Wait { retry_ms } => return Ok(Progress::Wait { retry_ms }),
            data_vdev::Progress::Response { deadline_ms } => {
                return Ok(Progress::Response { deadline_ms });
            }
            data_vdev::Progress::Configured => (),
            _ => return Err(Failure::Kernel(EBUSY)),
        }
        let Some(local) = self.local.as_deref_mut() else {
            self.local = Some(
                data_peer::Owner::reserve(
                    runtime,
                    registry,
                    binding,
                    binding.address(),
                    data_peer::Purpose::ApSelf,
                )
                .map_err(Failure::Kernel)?,
            );
            return Ok(Progress::Again);
        };
        match local
            .advance(runtime, registry, None)
            .map_err(Failure::Kernel)?
        {
            data_peer::Progress::Again => Ok(Progress::Again),
            data_peer::Progress::Wait { retry_ms } => Ok(Progress::Wait { retry_ms }),
            data_peer::Progress::Response { deadline_ms } => Ok(Progress::Response { deadline_ms }),
            data_peer::Progress::Mapped => {
                let local = local.ap_self().map_err(Failure::Kernel)?;
                self.ap = Some(Ap::new(
                    registry,
                    self.socket,
                    self.target,
                    binding,
                    local,
                    associations,
                )?);
                Ok(Progress::Ready)
            }
            _ => Err(Failure::Kernel(EBUSY)),
        }
    }

    /// The actual acknowledged AP owns the link and GTK table. Register
    /// the original group queue only after that acknowledgement; retain
    /// the owner if queue population is temporarily blocked.
    #[inline(never)]
    pub(super) fn attach_group(
        &mut self,
        radio: &mut wireless_core::Radio<HostSkb>,
    ) -> Outcome<()> {
        if self.group.is_none() {
            let ap = self.ap()?.data()?;
            let physical = self.local().ok_or(Failure::Kernel(ENODEV))?;
            self.group = Some(
                group_owner::Owner::register(
                    radio,
                    ap.link,
                    ap.binding,
                    ap.vdev,
                    physical,
                    ap.policy,
                    self.stats.clone(),
                )
                .map_err(Failure::Dispatch)?,
            );
        }
        self.group
            .as_mut()
            .ok_or(Failure::Kernel(EINVAL))?
            .populate(radio)
            .map_err(Failure::Dispatch)
    }

    pub(super) fn close(&mut self, radio: &mut wireless_core::Radio<HostSkb>) -> Outcome<()> {
        self.vdev.close();
        if let Some(local) = self.local.as_deref_mut() {
            local.close();
        }
        if let Some(group) = self.group.as_mut() {
            group.close(radio).map_err(Failure::Dispatch)?;
        }
        Ok(())
    }

    /// Retire the local VDEV and self peer only after the actual group
    /// fence and every remote association and software terminal join.
    #[inline(never)]
    pub(super) fn retire_fenced<R: PolicyProvider>(
        &mut self,
        proof: &DevicesDrained<'_>,
        radio: &mut wireless_core::Radio<HostSkb>,
        mut authority: Option<&mut rf::Owner<'_, R>>,
    ) -> Outcome<()> {
        if self.host.is_some() || !proof.quiesced().contains(self.target().radio.boot) {
            return Err(Failure::Kernel(EINVAL));
        }
        if self.group.is_some() {
            group_owner::Owner::retire(&mut self.group, radio).map_err(Failure::Dispatch)?;
        }
        if let Some(ap) = self.ap.as_deref_mut() {
            // Reserve storage before taking the original RF and template owners.
            let slot =
                KBox::new_uninit(GFP_KERNEL).map_err(|error| Failure::Kernel(error.into()))?;
            let local = self.local.as_deref_mut().ok_or(Failure::Kernel(ENODEV))?;
            ap.join_group_key_fenced(proof, local)?;
            self.retained = Some(slot.write(ap.reclaim_fenced(proof)?));
            self.ap = None;
        }
        if let Some(local) = self.local.as_deref_mut() {
            local.retire_fenced(proof).map_err(Failure::Kernel)?;
            self.local = None;
        }
        self.vdev.retire_fenced(proof).map_err(Failure::Kernel)?;
        if let Some(retained) = self.retained.as_deref_mut() {
            if let Some(config) = &retained.active {
                let owner = authority.as_deref_mut().ok_or(Failure::Kernel(ENODEV))?;
                owner
                    .release_after_uncertain_drain(
                        config.channel.ticket,
                        crate::monitor_control::now_ms(),
                    )
                    .map_err(|_| Failure::Kernel(EIO))?;
                retained.active = None;
            }
            if let Some(switch) = &retained.target {
                let owner = authority.as_deref_mut().ok_or(Failure::Kernel(ENODEV))?;
                owner
                    .release_after_uncertain_drain(
                        switch.target.channel.ticket,
                        crate::monitor_control::now_ms(),
                    )
                    .map_err(|_| Failure::Kernel(EIO))?;
                retained.target = None;
            }
            self.retained = None;
        }
        Ok(())
    }

    pub(super) fn vdev_receipt(&mut self, receipt: wireless_ath12k::vdev::Receipt) -> Outcome<()> {
        use wireless_ath12k::vdev::Operation;
        if receipt.ticket.target() != self.target() {
            return Err(Failure::Kernel(EINVAL));
        }
        match receipt.ticket.operation() {
            Operation::Start | Operation::Stop => {
                if !self
                    .ap
                    .as_deref_mut()
                    .ok_or(Failure::Kernel(ENODEV))?
                    .receive(receipt)?
                {
                    return Err(Failure::Kernel(EINVAL));
                }
            }
            // Provision retirement observes the original transport snapshot.
            Operation::Delete => (),
            _ => return Err(Failure::Kernel(EINVAL)),
        }
        Ok(())
    }
}

/// One original peer and its single shared pairwise key/scheduler owner.
/// A peer can exist before association and survive disassociation, but
/// the old data attachment must retire before a fresh association.
pub(super) struct Remote {
    pub(super) control: ApPeer,
    pub(super) data: Option<KBox<ap_owner::Owner<Key>>>,
}

impl Remote {
    pub(super) fn reserve<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        bss: &Bss,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        address: [u8; 6],
    ) -> Outcome<KBox<Self>> {
        let storage =
            KBox::new_uninit(GFP_KERNEL).map_err(|error| Failure::Kernel(error.into()))?;
        let control = ApPeer::reserve(bss.ap()?, runtime, authority, address)?;
        Ok(storage.write(Self {
            control,
            data: None,
        }))
    }

    pub(super) fn close(
        &mut self,
        radio: &mut wireless_core::Radio<HostSkb>,
        pool: &mut wireless_core::ApPackets<HostSkb>,
    ) -> Outcome<()> {
        self.control.close(pool)?;
        if let Some(data) = self.data.as_deref_mut() {
            data.close(radio).map_err(Failure::Dispatch)?;
        }
        Ok(())
    }

    #[inline(never)]
    pub(super) fn retire_fenced(
        &mut self,
        bss: &mut Bss,
        proof: &DevicesDrained<'_>,
        radio: &mut wireless_core::Radio<HostSkb>,
        statuses: &crate::wave7_datapath::status::Queue,
        pool: &mut wireless_core::ApPackets<HostSkb>,
    ) -> Outcome<()> {
        let keys = self
            .data
            .as_deref_mut()
            .map(ap_owner::Owner::keys_mut)
            .transpose()
            .map_err(Failure::Dispatch)?;
        self.control.join_pairwise_key_fenced(proof, keys)?;
        if let Some(data) = self.data.as_deref_mut() {
            // The complete device fence allows the installed material
            // to retire with the original scheduler/key owner.
            drop(data.retire(radio, statuses).map_err(Failure::Dispatch)?);
            self.data = None;
        }
        self.control.retire_fenced(bss.ap_mut()?, proof, pool)
    }

    /// Prepare the original association's scheduler and sole pairwise
    /// keys before enabling hardware lookup. Repeated calls populate the
    /// same attachment rather than creating duplicate owners.
    #[inline(never)]
    pub(super) fn attach(
        &mut self,
        bss: &Bss,
        radio: &mut wireless_core::Radio<HostSkb>,
    ) -> Outcome<()> {
        let ap = bss.ap()?;
        let ap_data = ap.data()?;
        let peer = self.control.data(ap)?;
        let spec = Spec {
            association: peer.station.association(),
            lifetime: peer.physical.identity().station().generation(),
            address: peer.address,
            policy: ap_data.policy,
            sequences: [SequenceSource::Device; 16],
        };
        if let Some(data) = self.data.as_deref() {
            let original = data.peer().map_err(Failure::Dispatch)?;
            if original.association() != spec.association
                || original.lifetime() != spec.lifetime
                || original.address() != spec.address
                || original.policy() != spec.policy
            {
                return Err(Failure::Kernel(EINVAL));
            }
        } else {
            self.data = Some(
                ap_owner::Owner::register(radio, ap_data.shared, spec, bss.stats.clone())
                    .map_err(Failure::Dispatch)?,
            );
        }
        self.data
            .as_deref_mut()
            .ok_or(Failure::Kernel(EINVAL))?
            .populate(
                radio,
                ap_data.shared,
                peer.station,
                peer.port,
                ap_data.binding.native(),
                peer.qos,
            )
            .map_err(Failure::Dispatch)
    }
}
