// SPDX-License-Identifier: GPL-2.0-only
//! Group-wide pre-INIT cookie publication and post-HTT readiness barrier.
//!
//! The WLFW group's existing publication mutex serializes these operations.
//! No worker holds another worker's HIF mutex or sleeps waiting for a peer.
//! Every member retains its own coherent storage; the group owns the single
//! immutable SPT/PPT mapping set through fenced release.

use kernel::prelude::*;
use wireless_ath12k::{
    peer,
    platform_lifecycle::{GroupDrained, Inventory, MAX_DEVICES},
    transport::{BootIdentity, HttVersion, RadioReady},
};

use super::{peer_group, spt};

pub(super) struct Group {
    inventory: Inventory,
    peers: peer_group::Group,
    inputs: [Option<spt::Input>; MAX_DEVICES],
    cookies: Option<spt::ArmedGroup>,
    ready: [Option<peer::Member>; MAX_DEVICES],
    installed: bool,
}

impl Group {
    pub(super) fn new(inventory: &Inventory, peers: &peer_group::Group) -> Result<Self> {
        if peers.inventory() != *inventory {
            return Err(EINVAL);
        }
        Ok(Self {
            inventory: *inventory,
            peers: peers.clone(),
            inputs: core::array::from_fn(|_| None),
            cookies: None,
            ready: [None; MAX_DEVICES],
            installed: false,
        })
    }

    pub(super) fn uses_peers(&self, peers: &peer_group::Group) -> bool {
        self.peers.same_group(peers)
    }

    pub(super) fn milestones(&self) -> (bool, bool) {
        (self.cookies().is_some(), self.installed)
    }

    pub(super) fn index(&self, boot: BootIdentity) -> Result<u8> {
        self.inventory.device_index(boot).ok_or(EINVAL)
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
        // All mappings are retained before any PPT word can become visible.
        self.cookies =
            Some(spt::PreparedGroup::allocate(&self.inventory, ordered.as_slice())?.arm());
        self.cookies.as_mut().ok_or(EINVAL)?.program()
    }

    pub(super) fn cookies(&self) -> Option<&spt::ArmedGroup> {
        self.cookies
            .as_ref()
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
        {
            return Err(EINVAL);
        }
        self.ready[index] = Some(peer::Member::from_ready(&radio).map_err(|_| EINVAL)?);
        if self
            .inventory
            .boots()
            .iter()
            .zip(&self.ready)
            .any(|(boot, ready)| boot.is_some() != ready.is_some())
        {
            return Ok(());
        }
        self.peers.install(&self.ready)?;
        self.installed = true;
        Ok(())
    }

    pub(super) fn installed(&self) -> bool {
        self.installed
    }

    pub(super) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if proof.quiesced().inventory() != &self.inventory {
            return Err(EINVAL);
        }
        if let Some(cookies) = &mut self.cookies {
            cookies.release(proof)?;
        }
        self.cookies = None;
        self.inputs = core::array::from_fn(|_| None);
        self.installed = false;
        Ok(())
    }
}
