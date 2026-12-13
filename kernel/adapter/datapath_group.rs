// SPDX-License-Identifier: GPL-2.0-only
//! Group-wide pre-INIT cookie publication and post-HTT readiness barrier.
//!
//! The WLFW group's existing publication mutex serializes these operations.
//! No worker holds another worker's HIF mutex or sleeps waiting for a peer.
//! Every member retains its own coherent storage; the group owns the single
//! immutable SPT/PPT mapping set through fenced release.

use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    cookie_hw::PpeReservation,
    peer,
    platform_lifecycle::{Admission, DevicesDrained, GroupDrained, Inventory, MAX_DEVICES},
    runtime_start, rx_route,
    transport::{BootIdentity, HttVersion, RadioReady},
    wmi_mlo_setup,
};

use super::{
    completions::Routing,
    datapath::{OriginOwners, Pools},
    packets,
    page_pool::{GroupLease, SharedDomain},
    peer_group, spt,
};

/// The one original provider lease travels with its issued cookie pool.
/// Its identity survives handoff to the producer until fenced handback.
struct PpeNode {
    reservation: PpeReservation,
    identity: usize,
    lease: Option<GroupLease>,
}

// A failed QMI-to-MLO derivation must not be interpreted as a group
// for which MLO is explicitly disabled.
enum MloStartup {
    Unconfigured,
    Disabled,
    Required(wmi_mlo_setup::Group),
}

pub(super) struct Group {
    inventory: Inventory,
    admission: Arc<Admission>,
    peers: peer_group::Group,
    inputs: [Option<spt::Input>; MAX_DEVICES],
    ppe: [Option<PpeNode>; MAX_DEVICES],
    ppe_domain: Option<SharedDomain>,
    cookies: Option<KBox<spt::ArmedGroup>>,
    ready: [Option<peer::Member>; MAX_DEVICES],
    installed: bool,
    mlo: MloStartup,
    links: rx_route::Links,
    routing: Option<Arc<Routing>>,
    origins: KVec<OriginOwners>,
    pools: Option<Arc<Pools>>,
    primed: bool,
    runtime: runtime_start::Barrier,
}

impl Group {
    pub(super) fn new(
        inventory: &Inventory,
        peers: &peer_group::Group,
        admission: Arc<Admission>,
    ) -> Result<KBox<Self>> {
        if peers.inventory() != *inventory {
            return Err(EINVAL);
        }
        let mut origins = KVec::with_capacity(MAX_DEVICES, GFP_KERNEL)?;
        for _ in 0..MAX_DEVICES {
            origins.push(OriginOwners::default(), GFP_KERNEL)?;
        }
        Ok(KBox::try_init(
            try_init!(Self {
                inventory: *inventory,
                admission,
                peers: peers.clone(),
                inputs: core::array::from_fn(|_| None),
                ppe: core::array::from_fn(|_| None),
                ppe_domain: None,
                cookies: None,
                ready: [None; MAX_DEVICES],
                installed: false,
                mlo: MloStartup::Unconfigured,
                links: rx_route::Links::new(inventory),
                routing: None,
                origins,
                pools: None,
                primed: false,
                runtime: runtime_start::Barrier::new(inventory),
            }),
            GFP_KERNEL,
        )?)
    }

    pub(super) fn uses_peers(&self, peers: &peer_group::Group) -> bool {
        self.peers.same_group(peers)
    }

    pub(super) fn milestones(
        &self,
    ) -> (
        bool,
        bool,
        bool,
        bool,
        runtime_start::Stage,
        Option<wmi_mlo_setup::Phase>,
    ) {
        (
            self.cookies().is_some(),
            self.installed,
            self.pools.is_some(),
            self.primed,
            self.runtime.stage(),
            match &self.mlo {
                MloStartup::Required(group) => Some(group.phase()),
                MloStartup::Disabled | MloStartup::Unconfigured => None,
            },
        )
    }

    /// Called once when the original QMI capability barrier seals.
    pub(super) fn configure_mlo(
        &mut self,
        group: Option<wmi_mlo_setup::Group>,
    ) -> core::result::Result<(), wireless_ath12k::qmi_group::Error> {
        if self.mlo_configured() {
            return Err(wireless_ath12k::qmi_group::Error::ConflictingObservation);
        }
        self.mlo = group.map_or(MloStartup::Disabled, MloStartup::Required);
        Ok(())
    }

    pub(super) fn mlo_configured(&self) -> bool {
        !matches!(self.mlo, MloStartup::Unconfigured)
    }

    pub(super) fn mlo(&mut self) -> Option<&mut wmi_mlo_setup::Group> {
        match &mut self.mlo {
            MloStartup::Required(group) => Some(group),
            MloStartup::Disabled | MloStartup::Unconfigured => None,
        }
    }

    pub(super) fn mlo_complete(&self) -> bool {
        match &self.mlo {
            MloStartup::Unconfigured => false,
            MloStartup::Disabled => true,
            MloStartup::Required(group) => group.phase() == wmi_mlo_setup::Phase::Published,
        }
    }

    pub(super) fn index(&self, boot: BootIdentity) -> Result<u8> {
        self.inventory.device_index(boot).ok_or(EINVAL)
    }

    /// Admit a qualified EDMA node's dedicated TX range before any
    /// member starts cookie initialization. Never renumber a live group.
    pub(super) fn reserve_ppe(
        &mut self,
        reservation: PpeReservation,
        lease: &mut Option<GroupLease>,
    ) -> Result {
        let index = usize::from(self.index(reservation.boot)?);
        let owner = lease.as_ref().ok_or(EINVAL)?;
        if owner.wlan() != reservation.boot {
            return Err(EINVAL);
        }
        let domain = owner.domain();
        if !self.admission.is_open()
            || self.inputs.iter().any(Option::is_some)
            || self.cookies.is_some()
            || self.ppe[index].is_some()
        {
            return Err(EBUSY);
        }
        if self
            .inventory
            .boots()
            .iter()
            .flatten()
            .any(|boot| boot.device == domain.boot().device)
            || self
                .ppe_domain
                .as_ref()
                .is_some_and(|previous| !previous.same(domain))
        {
            return Err(EINVAL);
        }
        if self.ppe_domain.is_none() {
            self.ppe_domain = Some(domain.clone());
        }
        self.ppe[index] = Some(PpeNode {
            reservation,
            identity: owner.identity(),
            lease: lease.take(),
        });
        Ok(())
    }

    /// Move the original node lease and dedicated cookie pool together.
    /// A caller cannot acquire a producer without its provider retention.
    pub(super) fn take_ppe(&mut self, boot: BootIdentity) -> Result<(packets::PpeTx, GroupLease)> {
        if !self.installed || !self.admission.is_open() {
            return Err(EBUSY);
        }
        let index = usize::from(self.index(boot)?);
        let node = self.ppe[index].as_mut().ok_or(ENODEV)?;
        let cookies = self.cookies.as_deref_mut().ok_or(EINVAL)?;
        let mut lease = node.lease.take().ok_or(EBUSY)?;
        match cookies.take_ppe_tx(boot) {
            Ok(pool) => {
                lease.bind_tx_directory(&pool);
                Ok((pool, lease))
            }
            Err(error) => {
                // No cookie pool was issued. Restore the exact lease.
                node.lease = Some(lease);
                Err(error)
            }
        }
    }

    /// Join the exact retired backend lease and cookie pool together.
    /// Failure preserves both inputs; no other node can replace them.
    pub(super) fn return_ppe(
        &mut self,
        boot: BootIdentity,
        returned: &mut Option<packets::PpeTx>,
        lease: &mut Option<GroupLease>,
        proof: &GroupDrained<'_>,
    ) -> Result {
        if proof.quiesced().inventory() != &self.inventory {
            return Err(EINVAL);
        }
        if self.admission.is_open() {
            return Err(EBUSY);
        }
        let index = usize::from(self.index(boot)?);
        let node = self.ppe[index].as_mut().ok_or(ENODEV)?;
        let owner = lease.as_ref().ok_or(EINVAL)?;
        if node.lease.is_some() || owner.wlan() != boot || owner.identity() != node.identity {
            return Err(EINVAL);
        }
        self.cookies
            .as_deref_mut()
            .ok_or(EINVAL)?
            .return_ppe_tx(boot, returned, proof)?;
        node.lease = lease.take();
        Ok(())
    }

    /// The last initialized radio publishes the complete group. All earlier
    /// members return to their worker without blocking on its completion.
    #[inline(never)]
    pub(super) fn observe(&mut self, input: spt::Input) -> Result {
        let index = usize::from(self.index(input.boot())?);
        if self.inputs[index].is_some() || self.cookies.is_some() {
            return Err(EBUSY);
        }
        self.inputs[index] = Some(input);
        if self
            .inventory
            .boots()
            .iter()
            .zip(&self.inputs)
            .any(|(boot, input)| boot.is_some() != input.is_some())
        {
            return Ok(());
        }
        let mut ordered = KVec::with_capacity(MAX_DEVICES, GFP_KERNEL)?;
        for input in self.inputs.iter().flatten() {
            ordered.push(input, GFP_KERNEL)?;
        }
        let mut ppe = KVec::with_capacity(MAX_DEVICES, GFP_KERNEL)?;
        for node in self.ppe.iter().flatten() {
            if node.lease.is_none() {
                return Err(EINVAL);
            }
            ppe.push(node.reservation, GFP_KERNEL)?;
        }
        // All mappings are retained before any PPT word can become visible.
        let output = KBox::new_uninit(GFP_KERNEL)?;
        let prepared = spt::PreparedGroup::allocate(
            &self.inventory,
            ordered.as_slice(),
            ppe.as_slice(),
            self.ppe_domain.as_ref(),
        )?;
        // The supplier hold is irreversible before any armed group owner
        // can survive a failed publication. Its private Drop path is no
        // longer available, even if the first PPT write fails.
        for lease in self
            .ppe
            .iter_mut()
            .flatten()
            .filter_map(|node| node.lease.as_mut())
        {
            lease.arm();
        }
        self.cookies = Some(output.write(prepared.arm()));
        self.cookies.as_mut().ok_or(EINVAL)?.program()
    }

    pub(super) fn cookies(&self) -> Option<&spt::ArmedGroup> {
        self.cookies
            .as_deref()
            .filter(|cookies| cookies.programmed().is_ok())
    }

    /// Every member must have accepted its original INIT and HTT version.
    /// Install the shared peer authority only once, after all such receipts.
    #[inline(never)]
    pub(super) fn ready(&mut self, radio: RadioReady, version: HttVersion) -> Result {
        let boot = radio.radio().boot;
        let index = usize::from(self.index(boot)?);
        if version.boot() != boot
            || !self.inputs[index]
                .as_ref()
                .is_some_and(|input| input.matches(radio.plan()))
            || self.cookies().is_none()
            || self.ready[index].is_some()
            || self.installed
            || !self.mlo_configured()
        {
            return Err(EINVAL);
        }
        let member = peer::Member::from_ready(&radio).map_err(|_| EINVAL)?;
        self.links.observe(radio.plan()).map_err(|_| EINVAL)?;
        if let MloStartup::Required(group) = &mut self.mlo {
            group
                .observe(radio.radio(), radio.plan().radio().hw_link())
                .map_err(|reason| {
                    pr_warn!(
                        "Wave7 MLO discovery rejected: {:?} radio={:?} link={}\n",
                        reason,
                        radio.radio(),
                        radio.plan().radio().hw_link()
                    );
                    EINVAL
                })?;
        }
        self.ready[index] = Some(member);
        if self
            .inventory
            .boots()
            .iter()
            .zip(&self.ready)
            .any(|(boot, ready)| boot.is_some() != ready.is_some())
        {
            return Ok(());
        }
        let links = self.links.complete().map_err(|_| EINVAL)?;
        self.routing = Some(self.cookies().ok_or(EINVAL)?.routing(links)?);
        self.peers.install(&self.ready)?;
        self.installed = true;
        Ok(())
    }

    pub(super) fn installed(&self) -> bool {
        self.installed
    }

    /// Store each fallible ring acquisition directly in the original group
    /// inventory, not in a stack-local handoff.
    pub(super) fn origin(
        &mut self,
        boot: BootIdentity,
    ) -> Result<(&spt::ArmedGroup, &mut OriginOwners)> {
        if !self.installed || !self.mlo_complete() || self.pools.is_some() {
            return Err(EBUSY);
        }
        let index = usize::from(self.index(boot)?);
        let cookies = self.cookies.as_deref().ok_or(EINVAL)?;
        let origin = self.origins.get_mut(index).ok_or(EINVAL)?;
        if origin.complete() {
            return Err(EBUSY);
        }
        Ok((cookies, origin))
    }

    /// The last origin installs the unique group pool. Failed allocation
    /// leaves every original ring and packet owner in the partial slots.
    pub(super) fn finish_origin(&mut self) -> Result {
        if self.pools.is_some() {
            return Err(EBUSY);
        }
        if self
            .inventory
            .boots()
            .iter()
            .zip(&self.origins)
            .any(|(boot, origin)| boot.is_some() != origin.complete())
        {
            return Ok(());
        }
        let origins = self.origins.as_mut_slice().try_into().map_err(|_| EINVAL)?;
        self.pools = Some(Pools::new(
            self.routing.as_ref().ok_or(EINVAL)?.clone(),
            origins,
            self.admission.clone(),
        )?);
        Ok(())
    }

    pub(super) fn pools(&self) -> Option<&Arc<Pools>> {
        self.pools.as_ref()
    }

    pub(super) fn primed(&self) -> bool {
        self.primed
    }

    /// Settle startup refill debt before the first firmware LMAC command.
    /// Use the same originating-device leases and counters as runtime.
    pub(super) fn prime(&mut self, limit: u32) -> Result<wireless_ath12k::dp_service::Pending> {
        use wireless_ath12k::dp_service::Pending;
        if self.primed {
            return Ok(Pending::Idle);
        }
        let pools = self.pools.as_ref().ok_or(EINVAL)?;
        let progress = pools.refill(limit)?;
        self.primed = pools.initial_ready();
        Ok(progress)
    }

    pub(super) fn runtime_stage(&self) -> runtime_start::Stage {
        self.runtime.stage()
    }

    pub(super) fn observe_runtime(
        &mut self,
        boot: BootIdentity,
        stage: runtime_start::Stage,
    ) -> Result {
        if !self.primed {
            return Err(EINVAL);
        }
        self.runtime.observe(boot, stage).map_err(|_| EINVAL)?;
        Ok(())
    }

    pub(super) fn close(&self) {
        self.admission.close();
    }

    pub(super) fn joined(&self) -> bool {
        self.admission.drained()
    }

    /// Join each original PPE producer before group RX owners can drain.
    pub(super) fn accept_ppe_fence(
        &mut self,
        receipt: &mut Option<wireless_ath12k::ppe_direct_switch::GroupFence>,
    ) -> Result {
        if self.admission.is_open() || !self.admission.drained() {
            return Err(EBUSY);
        }
        self.cookies
            .as_deref_mut()
            .ok_or(EINVAL)?
            .accept_ppe_fence(receipt)
    }

    pub(super) fn drain(&mut self, proof: &DevicesDrained<'_>) -> Result {
        if proof.quiesced().inventory() != &self.inventory {
            return Err(EINVAL);
        }
        if self
            .cookies
            .as_ref()
            .is_some_and(|cookies| !cookies.ppe_fenced())
        {
            return Err(EBUSY);
        }
        if let Some(pools) = &self.pools {
            pools.drain(proof)?;
        }
        for origin in self.origins.iter_mut() {
            origin.drain(proof.quiesced())?;
        }
        Ok(())
    }

    pub(super) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if proof.quiesced().inventory() != &self.inventory {
            return Err(EINVAL);
        }
        // A missing PPE handback must block release of every shared DMA
        // allocation, not only the cookie tables at the end of release.
        if self
            .cookies
            .as_ref()
            .is_some_and(|cookies| !cookies.ppe_joined())
            || self.ppe.iter().flatten().any(|node| node.lease.is_none())
        {
            return Err(EBUSY);
        }
        if let Some(pools) = &self.pools {
            pools.release(proof)?;
        }
        for origin in self.origins.iter_mut() {
            origin.release(proof)?;
        }
        self.pools = None;
        self.primed = false;
        self.routing = None;
        if let Some(cookies) = &mut self.cookies {
            cookies.release(proof)?;
        }
        self.cookies = None;
        self.inputs = core::array::from_fn(|_| None);
        // Every original pool and immutable SPT mapping has retired.
        // A provider error retains the exact lease for retry, never
        // allowing devres to silently free a still-owned node.
        for slot in &mut self.ppe {
            if let Some(node) = slot.as_mut() {
                let lease = node.lease.as_mut().ok_or(EINVAL)?;
                // SAFETY: the matching group proof and the joined PPE
                // cookie owners above cover all producers and callbacks;
                // all packet pools and SPT mappings have been released.
                unsafe { lease.release(proof) }?;
                *slot = None;
            }
        }
        self.ppe_domain = None;
        self.installed = false;
        Ok(())
    }
}
