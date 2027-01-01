// SPDX-License-Identifier: GPL-2.0-only
//! Original AP key command ownership. Pairwise tables remain with the
//! original MAC peer; group tables belong to the AP self peer. Data
//! programming joins WMI and REO; integrity keys are exclusively host-owned.

use kernel::prelude::*;
use wireless_ath12k::{key_program::GroupTxKey, peer::Single, transport::BootIdentity};
use wireless_cfg80211::{
    dispatch::{
        LinkTarget,
        keys::{self, Action, Cipher, DefaultKey},
    },
    inventory::ProfileSource,
    regulatory::PolicyProvider,
};
use wireless_mac80211::rx_security::{
    self, Algorithm, BipAlgorithm, BipKeys, KeyEpoch, Keys, Operation, Scope,
    update::{Completion, Mutation, Progress as MutationProgress},
};

use super::super::{
    crypto::{Key, Suite},
    data_key, data_peer,
};
use super::{Ap, ApError, ApPeer, Authority, Failure, Outcome, Runtime, htc};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Progress {
    Again,
    Wait,
    Finished(Completion),
}

fn invalid(_: rx_security::Error) -> Failure {
    Failure::Kernel(EINVAL)
}

fn busy() -> Failure {
    Failure::State(ApError::Busy)
}

fn unsupported() -> Failure {
    Failure::State(ApError::Unsupported)
}

fn pairwise(single: Single) -> Scope {
    Scope::Pairwise {
        peer: single.station().generation(),
    }
}

fn group(single: Single) -> Scope {
    Scope::Group {
        peer: single.station().generation(),
        link: single.link().generation(),
    }
}

fn exact(keys: &Keys<Key>, scope: Scope) -> Outcome<()> {
    if keys.scope() != scope || keys.receive_only() || keys.software_tx() {
        return Err(Failure::Kernel(EINVAL));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Snapshot {
    pub(crate) cipher: u32,
    pub(crate) sequence: Option<[u8; 6]>,
}

/// A retained command, not another key table. Its only backend is the
/// original physical peer's programming owner.
pub(super) struct DataRequest {
    single: Single,
    boot: BootIdentity,
    mutation: Mutation<Key, Algorithm>,
    started: Option<Operation>,
    aborting: bool,
    index: u8,
}

impl DataRequest {
    fn new(
        single: Single,
        boot: BootIdentity,
        scope: Scope,
        request: keys::Key<'_>,
    ) -> Outcome<Self> {
        if request.index >= 4 || (matches!(scope, Scope::Pairwise { .. }) && request.index != 0) {
            return Err(Failure::Kernel(EINVAL));
        }
        let mutation = match request.action {
            Action::Install(install) => {
                if install.receive_only || install.vlan.is_some() {
                    return Err(unsupported());
                }
                let Some(Cipher::Data(algorithm)) = Cipher::from_uapi(install.cipher) else {
                    return Err(unsupported());
                };
                let initial =
                    keys::initial_sequence(install.sequence).map_err(Failure::Dispatch)?;
                let material = Key::new(Suite::Data(algorithm), install.material.bytes())
                    .map_err(Failure::Kernel)?;
                Mutation::install(scope, request.index, algorithm, initial, material)
            }
            Action::Delete => Mutation::delete(scope, request.index),
            _ => return Err(unsupported()),
        };
        Ok(Self {
            single,
            boot,
            mutation,
            started: None,
            aborting: false,
            index: request.index,
        })
    }

    fn check(
        &self,
        boot: BootIdentity,
        physical: &data_peer::Owner,
        keys: &Keys<Key>,
    ) -> Outcome<()> {
        if self.single != physical.identity() || self.boot != boot {
            return Err(Failure::State(ApError::Stale));
        }
        exact(keys, self.mutation.scope())
    }

    /// # Safety
    /// The caller retains the original table and closes/joins all dependent
    /// transmit, receive, management and queue producers throughout.
    unsafe fn advance<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        physical: &mut data_peer::Owner,
        keys: &mut Keys<Key>,
        completed: impl FnOnce(&Keys<Key>, Operation, rx_security::Outcome),
    ) -> Outcome<Progress> {
        self.check(runtime.controller.boot(), physical, keys)?;
        if let Some(operation) = self.started {
            match physical
                .advance_key(runtime, keys)
                .map_err(Failure::Kernel)?
            {
                data_key::Progress::Again => return Ok(Progress::Again),
                data_key::Progress::Wait => return Ok(Progress::Wait),
                data_key::Progress::Finished(outcome) => {
                    self.mutation
                        .complete(keys, operation, outcome)
                        .map_err(invalid)?;
                    completed(keys, operation, outcome);
                    self.started = None;
                }
            }
        }
        if self.aborting {
            return self
                .mutation
                .cancel_unpublished(keys)
                .map(Progress::Finished)
                .map_err(invalid);
        }
        match self.mutation.next(keys).map_err(invalid)? {
            MutationProgress::Complete(result) => Ok(Progress::Finished(result)),
            MutationProgress::Program(operation) => {
                // SAFETY: the caller holds the complete original producer fence.
                unsafe { physical.begin_key(runtime, keys, operation) }.map_err(Failure::Kernel)?;
                self.started = Some(operation);
                Ok(Progress::Again)
            }
        }
    }

    fn abort(&mut self, physical: &mut data_peer::Owner) -> Outcome<()> {
        if self.single != physical.identity() {
            return Err(Failure::State(ApError::Stale));
        }
        if self.started.is_some() {
            physical.abort_key().map_err(Failure::Kernel)?;
        }
        self.aborting = true;
        Ok(())
    }

    fn fail_fenced(
        &mut self,
        proof: &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
        physical: &mut data_peer::Owner,
        keys: &mut Keys<Key>,
    ) -> Outcome<Completion> {
        if !proof.quiesced().contains(self.boot) {
            return Err(Failure::Kernel(EINVAL));
        }
        self.check(self.boot, physical, keys)?;
        physical
            .fail_key_fenced(proof, keys)
            .map_err(Failure::Kernel)?;
        if let Some(operation) = self.started {
            self.mutation
                .complete(keys, operation, rx_security::Outcome::Unknown)
                .map_err(invalid)?;
            self.started = None;
        }
        self.mutation.cancel_unpublished(keys).map_err(invalid)
    }
}

fn data_snapshot(keys: &Keys<Key>, index: u8) -> Outcome<Snapshot> {
    let epoch = keys.epoch(index).ok_or(Failure::Kernel(ENOENT))?;
    // Hardware owns TX packet numbers; an RX replay floor is not that value.
    Ok(Snapshot {
        cipher: Cipher::Data(epoch.algorithm()).uapi(),
        sequence: None,
    })
}

impl Ap {
    fn key_target<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
        request: keys::Key<'_>,
    ) -> Outcome<()> {
        if request.target.activation != Some(self.binding.activation())
            || request.target.id() != self.binding.inventory().interface()
            || runtime.controller.boot() != self.target().radio.boot
        {
            return Err(Failure::State(ApError::Stale));
        }
        Ok(())
    }

    fn group_target<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
        request: keys::Key<'_>,
    ) -> Outcome<()> {
        self.key_target(runtime, request)?;
        if request.scope
            != (keys::Scope::Group {
                link: LinkTarget::Legacy,
                peer: None,
            })
        {
            return Err(Failure::Kernel(EINVAL));
        }
        Ok(())
    }

    /// Queue the exact local group data key request. Deletion remains
    /// possible during stop or RF revocation.
    pub(crate) fn group_data_request<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        request: keys::Key<'_>,
    ) -> Outcome<()> {
        self.group_target(runtime, request)?;
        if self.group.pending.is_some() || !self.group.data.stable() {
            return Err(busy());
        }
        if matches!(request.action, Action::Install(_)) {
            self.data_grant(runtime, authority)?;
        }
        let single = self.self_peer.identity();
        self.group.pending = Some(DataRequest::new(
            single,
            self.target().radio.boot,
            group(single),
            request,
        )?);
        Ok(())
    }

    /// # Safety
    /// All original AP group data/key/management producers are joined for
    /// the complete request, including replacement between delete/install.
    pub(crate) unsafe fn advance_group_key<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        physical: &mut data_peer::Owner,
    ) -> Outcome<Progress> {
        let pending = self
            .group
            .pending
            .as_mut()
            .ok_or(Failure::State(ApError::Stale))?;
        // SAFETY: original producer fence is retained by the frontend.
        let programmed = &mut self.group.programmed_data;
        let result = unsafe {
            pending.advance(
                runtime,
                physical,
                &mut self.group.data,
                |keys, operation, outcome| {
                    programmed.complete(keys, operation, outcome);
                },
            )
        }?;
        if matches!(result, Progress::Finished(_)) {
            if self.group.data.epoch(pending.index).is_none()
                && self.group.default_data == Some(pending.index)
            {
                self.group.default_data = None;
            }
            self.group.pending = None;
        }
        Ok(result)
    }

    pub(crate) fn abort_group_key(&mut self, physical: &mut data_peer::Owner) -> Outcome<()> {
        self.group
            .pending
            .as_mut()
            .ok_or(Failure::State(ApError::Stale))?
            .abort(physical)
    }

    pub(crate) fn fail_group_key(
        &mut self,
        proof: &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
        physical: &mut data_peer::Owner,
    ) -> Outcome<Completion> {
        let result = self
            .group
            .pending
            .as_mut()
            .ok_or(Failure::State(ApError::Stale))?
            .fail_fenced(proof, physical, &mut self.group.data)?;
        self.group.pending = None;
        self.group.programmed_data = GroupTxKey::Unknown;
        self.group.default_data = None;
        self.group.default_management = None;
        Ok(result)
    }

    /// Retire the pending original group mutation, if any, after the
    /// group-wide physical fence. Stable installed material is retained
    /// until the original AP owner itself is dropped.
    pub(crate) fn join_group_key_fenced(
        &mut self,
        proof: &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
        physical: &mut data_peer::Owner,
    ) -> Outcome<()> {
        if self.group.pending() {
            let _ = self.fail_group_key(proof, physical)?;
        }
        Ok(())
    }

    /// Host-only management key operation under the same AP serialization.
    /// No firmware IPN producer is configured. Beacon keys are not supported
    /// by the current firmware-owned beacon path.
    pub(crate) fn group_integrity_request<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        request: keys::Key<'_>,
    ) -> Outcome<Completion> {
        self.group_target(runtime, request)?;
        if !(4..=5).contains(&request.index) {
            return Err(unsupported());
        }
        if self.group.pending.is_some() || !self.group.integrity.stable() {
            return Err(busy());
        }
        let scope = self.group.integrity.scope();
        let mut mutation = match request.action {
            Action::Install(install) => {
                self.data_grant(runtime, authority)?;
                if install.receive_only || install.vlan.is_some() {
                    return Err(unsupported());
                }
                let Some(Cipher::Management(algorithm)) = Cipher::from_uapi(install.cipher) else {
                    return Err(unsupported());
                };
                let initial =
                    keys::initial_sequence(install.sequence).map_err(Failure::Dispatch)?;
                let key = Key::new(Suite::Management(algorithm), install.material.bytes())
                    .map_err(Failure::Kernel)?;
                Mutation::install(scope, request.index, algorithm, initial, key)
            }
            Action::Delete => Mutation::delete(scope, request.index),
            _ => return Err(unsupported()),
        };
        let result = loop {
            match mutation.next(&mut self.group.integrity).map_err(invalid)? {
                MutationProgress::Complete(result) => break result,
                MutationProgress::Program(operation) => {
                    let claim = self
                        .group
                        .integrity
                        .claim_programming(operation)
                        .map_err(invalid)?;
                    // The host table is the actual integrity producer.
                    self.group
                        .integrity
                        .finish_claim(&claim, rx_security::Outcome::Accepted)
                        .map_err(invalid)?;
                    mutation
                        .complete(
                            &self.group.integrity,
                            operation,
                            rx_security::Outcome::Accepted,
                        )
                        .map_err(invalid)?;
                }
            }
        };
        if self.group.integrity.epoch(request.index).is_none()
            && self.group.default_management == Some(request.index)
        {
            self.group.default_management = None;
        }
        Ok(result)
    }

    pub(crate) fn group_default<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        request: keys::Key<'_>,
    ) -> Outcome<()> {
        self.group_target(runtime, request)?;
        self.data_grant(runtime, authority)?;
        if self.group.pending.is_some() {
            return Err(busy());
        }
        match request.action {
            Action::Default(DefaultKey::Data {
                multicast: true, ..
            }) => {
                self.group
                    .data
                    .epoch(request.index)
                    .ok_or(Failure::Kernel(ENOENT))?;
                self.group.default_data = Some(request.index);
            }
            Action::Default(DefaultKey::Management) if (4..=5).contains(&request.index) => {
                self.group
                    .integrity
                    .epoch(request.index)
                    .ok_or(Failure::Kernel(ENOENT))?;
                self.group.default_management = Some(request.index);
            }
            _ => return Err(unsupported()),
        }
        Ok(())
    }

    pub(crate) fn group_snapshot<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
        request: keys::Key<'_>,
    ) -> Outcome<Snapshot> {
        self.group_target(runtime, request)?;
        if !matches!(request.action, Action::Get) || self.group.pending.is_some() {
            return Err(busy());
        }
        if request.index < 4 {
            return data_snapshot(&self.group.data, request.index);
        }
        let epoch = self
            .group
            .integrity
            .epoch(request.index)
            .ok_or(Failure::Kernel(ENOENT))?;
        let ipn = self
            .group
            .integrity
            .transmit_ipn(epoch.identity())
            .map_err(invalid)?;
        let bytes = ipn.get().to_le_bytes();
        Ok(Snapshot {
            cipher: Cipher::Management(epoch.algorithm()).uapi(),
            sequence: Some([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]]),
        })
    }

    /// Borrow the original group table and exact selected epoch.
    /// An open BSS with no live GTK retains its actual empty table.
    /// Missing, stale or ambiguous selection never authorizes cleartext.
    pub(crate) fn group_data(&self) -> Option<GroupData<'_>> {
        if self.group.pending.is_some()
            || !self.group.data.stable()
            || !self.shared.link(self.identity).ok()?.data_allowed()
        {
            return None;
        }
        let policy = self.port_policy?;
        let epoch = wireless_mac80211::ap::port::group_epoch(
            policy,
            &*self.group.data,
            self.group.default_data,
        )
        .ok()?;
        // The physical producer must still qualify firmware key selection.
        Some(GroupData {
            keys: &self.group.data,
            selected: epoch,
            programmed: &self.group.programmed_data,
        })
    }

    /// Borrow the actual host BIP table, never copy or reset its counter.
    pub(super) fn group_integrity(
        &mut self,
    ) -> Option<(&mut BipKeys<Key>, KeyEpoch<BipAlgorithm>)> {
        let epoch = self.group_integrity_epoch()?;
        Some((&mut self.group.integrity, epoch))
    }

    pub(super) fn group_integrity_epoch(&self) -> Option<KeyEpoch<BipAlgorithm>> {
        if self.group.pending.is_some()
            || !self.group.integrity.stable()
            || !self.shared.link(self.identity).ok()?.data_allowed()
        {
            return None;
        }
        self.group.integrity.epoch(self.group.default_management?)
    }
}

/// Original GTK authority borrowed by the Ethernet producer.
pub(crate) struct GroupData<'a> {
    pub(crate) keys: &'a Keys<Key>,
    pub(crate) selected: Option<KeyEpoch>,
    pub(crate) programmed: &'a GroupTxKey,
}

/// Sole per-AP local transmitter key tables. The pairwise table is not here.
pub(super) struct Group {
    data: KBox<Keys<Key>>,
    integrity: KBox<BipKeys<Key>>,
    pending: Option<DataRequest>,
    default_data: Option<u8>,
    programmed_data: GroupTxKey,
    default_management: Option<u8>,
}

impl Group {
    pub(super) fn new(single: Single) -> Result<Self> {
        let scope = group(single);
        let data = KBox::new_uninit(GFP_KERNEL)?.write(Keys::new(scope, false));
        let integrity = KBox::new_uninit(GFP_KERNEL)?
            .write(BipKeys::new_management(scope, false).map_err(|_| EINVAL)?);
        Ok(Self {
            data,
            integrity,
            pending: None,
            default_data: None,
            programmed_data: GroupTxKey::Empty,
            default_management: None,
        })
    }

    pub(super) const fn pending(&self) -> bool {
        self.pending.is_some()
    }

    pub(super) fn receive_keys_mut(&mut self) -> Option<&mut Keys<Key>> {
        if self.pending() {
            None
        } else {
            Some(&mut self.data)
        }
    }

    pub(super) fn drained(&self) -> bool {
        self.pending.is_none()
            && self.data.stable()
            && self.integrity.stable()
            && (0..4).all(|index| self.data.epoch(index).is_none())
            && (4..8).all(|index| self.integrity.epoch(index).is_none())
    }
}

impl ApPeer {
    /// Queue one original pairwise request. The caller supplies the same
    /// shared table used by TX, RX and management for this physical peer.
    pub(crate) fn pairwise_key_request<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        keys: &Keys<Key>,
        request: keys::Key<'_>,
    ) -> Outcome<()> {
        self.check(ap)?;
        ap.key_target(runtime, request)?;
        if request.scope != keys::Scope::Pairwise(self.address) || self.association.is_none() {
            return Err(Failure::Kernel(EINVAL));
        }
        let single = self.identity();
        exact(keys, pairwise(single))?;
        if self.key_request.is_some() || !keys.stable() {
            return Err(busy());
        }
        if matches!(request.action, Action::Install(_)) {
            self.check_live_port(ap, runtime, authority)?;
            // No extended key-ID TX switching is advertised yet.
            if (0..4).any(|index| index != request.index && keys.epoch(index).is_some()) {
                return Err(unsupported());
            }
        }
        self.key_request = Some(DataRequest::new(
            single,
            self.target.radio.boot,
            pairwise(single),
            request,
        )?);
        Ok(())
    }

    /// # Safety
    /// All users of this original key table and the physical queues are
    /// closed and joined until terminal completion.
    pub(crate) unsafe fn advance_pairwise_key<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        keys: &mut Keys<Key>,
    ) -> Outcome<Progress> {
        let pending = self
            .key_request
            .as_mut()
            .ok_or(Failure::State(ApError::Stale))?;
        // SAFETY: the original frontend producer fence is retained.
        let result = unsafe { pending.advance(runtime, &mut self.physical, keys, |_, _, _| ()) }?;
        if let Progress::Finished(completion) = result {
            self.key_request = None;
            if completion.outcome == rx_security::Outcome::Unknown {
                self.closing = true;
                if let Some(association) = &mut self.association {
                    association.port.close();
                }
            }
        }
        Ok(result)
    }

    pub(crate) fn abort_pairwise_key(&mut self) -> Outcome<()> {
        self.key_request
            .as_mut()
            .ok_or(Failure::State(ApError::Stale))?
            .abort(&mut self.physical)
    }

    pub(crate) fn fail_pairwise_key(
        &mut self,
        proof: &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
        keys: &mut Keys<Key>,
    ) -> Outcome<Completion> {
        let result = self
            .key_request
            .as_mut()
            .ok_or(Failure::State(ApError::Stale))?
            .fail_fenced(proof, &mut self.physical, keys)?;
        self.key_request = None;
        self.closing = true;
        if let Some(association) = &mut self.association {
            association.port.close();
        }
        Ok(result)
    }

    pub(crate) fn join_pairwise_key_fenced(
        &mut self,
        proof: &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
        keys: Option<&mut Keys<Key>>,
    ) -> Outcome<()> {
        if self.key_request.is_some() {
            let keys = keys.ok_or_else(busy)?;
            let _ = self.fail_pairwise_key(proof, keys)?;
        }
        Ok(())
    }

    pub(crate) fn pairwise_snapshot<P: htc::Protocol>(
        &self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        keys: &Keys<Key>,
        request: keys::Key<'_>,
    ) -> Outcome<Snapshot> {
        self.check(ap)?;
        ap.key_target(runtime, request)?;
        if request.scope != keys::Scope::Pairwise(self.address)
            || self.association.is_none()
            || self.key_request.is_some()
            || !matches!(request.action, Action::Get)
        {
            return Err(Failure::Kernel(EINVAL));
        }
        exact(keys, pairwise(self.identity()))?;
        data_snapshot(keys, request.index)
    }
}
