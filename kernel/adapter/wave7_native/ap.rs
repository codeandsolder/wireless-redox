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
    inventory::{InterfaceId, LinkId, Physical, ProfileSource, Registry, capability::Role},
    regulatory::{self as rf, PolicyProvider},
};
use wireless_mac80211::runtime::tx::ap::Spec;

use crate::{
    ap_control::{Authority, Failure},
    crypto::Key,
    data_peer, data_vdev,
    genl::Net,
    hif_start::Runtime,
    host_skb::HostSkb,
    htc,
    netdev::{Endpoint, TxStats},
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

/// The actual typed endpoint shared with the registration and RX worker.
#[derive(Clone)]
pub(crate) struct Host {
    pub(crate) id: InterfaceId,
    pub(crate) endpoint: Arc<Endpoint<super::data::HostTx>>,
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
    private_grant: Option<KBox<rf::Grant>>,
    retained: Option<KBox<Retired>>,
    pub(super) group: Option<group_owner::Owner>,
    stats: Arc<TxStats>,
    host: Option<Host>,
    closed: bool,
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
        host: Host,
        rts_threshold: u32,
    ) -> Outcome<KBox<Self>> {
        if target.interface.spec.role != Role::Ap
            || link.interface() != target.id()
            || host.id != target.id()
            || host.net.id() != socket.namespace
        {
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
            private_grant: None,
            retained: None,
            group: None,
            stats: host.endpoint.tx_stats(),
            host: Some(host),
            closed: false,
        }))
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

    pub(super) fn ap_local(&mut self) -> Outcome<(&mut Ap, &mut data_peer::Owner)> {
        Ok((
            self.ap.as_deref_mut().ok_or(Failure::Kernel(EBUSY))?,
            self.local.as_deref_mut().ok_or(Failure::Kernel(ENODEV))?,
        ))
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
        if self.ap.is_some() {
            self.vdev
                .binding()
                .configured(runtime, registry)
                .map_err(Failure::Kernel)?;
            return Ok(Progress::Ready);
        }
        match self
            .vdev
            .advance(runtime, registry)
            .map_err(Failure::Kernel)?
        {
            data_vdev::Progress::Again => Ok(Progress::Again),
            data_vdev::Progress::Wait { retry_ms } => Ok(Progress::Wait { retry_ms }),
            data_vdev::Progress::Response { deadline_ms } => {
                Ok(Progress::Response { deadline_ms })
            }
            data_vdev::Progress::Configured => self.provision_local(runtime, registry, associations),
            _ => Err(Failure::Kernel(EBUSY)),
        }
    }

    // Keep the self-peer allocation and AP construction frames off every
    // VDEV setup, publication and mapping rollback path.
    #[inline(never)]
    fn provision_local<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &mut Runtime<'_, P>,
        registry: &Registry<'_, I>,
        associations: usize,
    ) -> Outcome<Progress> {
        let binding = self.vdev.binding();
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

    /// Reserve the original shared RF ticket before handing it to the
    /// existing AP start owner. No WMI publication occurs in this step.
    /// A failed release retains the private ticket in this same BSS for
    /// fenced retirement rather than losing its RF capacity reservation.
    #[inline(never)]
    pub(super) fn start<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        socket: Socket,
        command: &wireless_cfg80211::dispatch::ap::Start<'_>,
        request: rf::Request,
        now: u64,
    ) -> Outcome<()> {
        if self.closed
            || self.private_grant.is_some()
            || command.target.id() != self.id()
            || command.channel != Some(request.channel)
            || authority.rf.radio() != self.vdev.binding().physical()
        {
            return Err(Failure::Dispatch(wireless_cfg80211::dispatch::Error::STALE));
        }
        let ap = self.ap.as_deref_mut().ok_or(Failure::Kernel(EBUSY))?;
        let storage =
            KBox::new_uninit(GFP_KERNEL).map_err(|error| Failure::Kernel(error.into()))?;
        let grant = wireless_cfg80211::dispatch::owners::reserve_channel(
            authority.rf,
            request.channel,
            request,
            now,
        )
        .map_err(Failure::Dispatch)?;
        self.private_grant = Some(storage.write(grant));
        let result = ap.start(runtime, authority, socket, command, &mut self.private_grant);
        if let Some(grant) = &self.private_grant {
            // Ap::start only prepares the original shared operation. A
            // returned grant was never published by any firmware producer.
            authority
                .rf
                .release_after_drain(grant.ticket, None, crate::monitor_control::now_ms())
                .map_err(|_| Failure::Kernel(EIO))?;
            self.private_grant = None;
            if result.is_ok() {
                return Err(Failure::Kernel(EIO));
            }
        }
        result
    }

    /// Only a confirmed VDEV stop retires a live channel. Retain the
    /// original grant on a failed RF release, including a failed clock check.
    #[inline(never)]
    pub(super) fn complete_ap<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
    ) -> Outcome<()> {
        if self.private_grant.is_some() || self.retained.is_some() {
            return Err(Failure::Kernel(EBUSY));
        }
        let retired = self.ap_mut()?.complete(runtime, authority)?;
        // This profile has no channel-switch operation or second channel.
        if retired.target.is_some() {
            return Err(Failure::Kernel(EIO));
        }
        if let Some(active) = retired.active {
            self.private_grant = Some(active.channel);
            let grant = self.private_grant.as_ref().ok_or(Failure::Kernel(EIO))?;
            authority
                .rf
                .release_after_drain(grant.ticket, None, crate::monitor_control::now_ms())
                .map_err(|_| Failure::Kernel(EIO))?;
            self.private_grant = None;
        }
        Ok(())
    }

    /// The actual acknowledged AP owns the link and GTK table. Register
    /// the original group queue only after that acknowledgement; retain
    /// the owner if queue population is temporarily blocked.
    #[inline(never)]
    pub(super) fn attach_group<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &Runtime<'_, P>,
        registry: &Registry<'_, I>,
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
            .map_err(Failure::Dispatch)?;
        let local = self.local().ok_or(Failure::Kernel(ENODEV))?;
        // SAFETY: the original published AP, scheduler, keys and physical
        // queues retain their ownership until ordered AP retirement.
        unsafe { local.activate_ap_self(runtime, registry) }.map_err(Failure::Kernel)
    }

    pub(super) fn closed(&self) -> bool {
        self.closed
    }

    pub(super) fn close(&mut self, radio: &mut wireless_core::Radio<HostSkb>) -> Outcome<()> {
        if self.closed {
            return Ok(());
        }
        self.vdev.close();
        if let Some(local) = self.local.as_deref_mut() {
            local.close();
        }
        if let Some(group) = self.group.as_mut() {
            group.close(radio).map_err(Failure::Dispatch)?;
        }
        self.closed = true;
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
        if let Some(grant) = &self.private_grant {
            authority
                .as_deref_mut()
                .ok_or(Failure::Kernel(ENODEV))?
                .release_after_drain(grant.ticket, None, crate::monitor_control::now_ms())
                .map_err(|_| Failure::Kernel(EIO))?;
            self.private_grant = None;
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
    pub(super) measurements: super::stations::Measurements,
    pub(super) rx: crate::rx_skb::Collector,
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
        let rx = crate::rx_skb::Collector::new(rx_limits().map_err(Failure::Kernel)?);
        let control = ApPeer::reserve(bss.ap()?, runtime, authority, address)?;
        Ok(storage.write(Self {
            control,
            data: None,
            measurements: Default::default(),
            rx,
        }))
    }

    pub(super) fn clear_rx(&mut self) {
        self.rx.clear();
    }

    pub(super) fn close(
        &mut self,
        radio: &mut wireless_core::Radio<HostSkb>,
        pool: &mut wireless_core::ApPackets<HostSkb>,
    ) -> Outcome<()> {
        self.measurements.published = false;
        self.clear_rx();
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
        self.clear_rx();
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
            sequences: wireless_ath12k::ap_control::native::peer_sequences(),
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

fn rx_limits() -> Result<wireless_ath12k::rx_admission::AssemblyLimits> {
    use core::num::{NonZeroU16, NonZeroU32};
    const PARTS: u16 = 128;
    // The compact extent is 14 bits. Native Wi-Fi can duplicate the
    // wireless header on each split subframe; retain at most 36 such
    // bytes per part in addition to the complete MPDU's original extent.
    let bytes = 0x3fff + u32::from(PARTS) * 36;
    Ok(wireless_ath12k::rx_admission::AssemblyLimits {
        parts: NonZeroU16::new(PARTS).ok_or(EINVAL)?,
        bytes: NonZeroU32::new(bytes).ok_or(EINVAL)?,
    })
}
