// SPDX-License-Identifier: GPL-2.0-only
//! Process-context station mutations. Firmware, shared MAC, and packet
//! producer ownership stay in the original Core throughout the request.

use super::{
    Completion, DResult, Device, Member, Protocol, Published, commands, data, keys,
    management::Stage,
};
use crate::{
    ap_control::{Authority, Failure},
    data_peer::Progress as Physical,
    genl::{RequestBuffer, Scratch},
    hif_start::Runtime,
    monitor_control::now_ms,
    wave7_control::station::{Authorization, Progress},
};
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::peer::Single;
use wireless_cfg80211::{
    dispatch::{
        self, Error as Denied, Operation, Target,
        keys::{Action, Key},
        operations::Peer,
        replies,
    },
    inventory::Registry,
    nl80211::uapi,
    runtime::{
        connection::Transport,
        production::{Reservation, Response},
    },
};
use wireless_mac80211::ap::power_save::{PowerSaveOwner, StationPolicy};

#[derive(Clone, Copy)]
pub(super) struct Pending {
    pub(super) target: Target,
    pub(super) mutating: bool,
    pub(super) changing_gtk: bool,
}

pub(crate) enum Reply {
    Ack,
    Key {
        index: u8,
        snapshot: crate::wave7_control::keys::Snapshot,
    },
}

impl Reply {
    pub(super) fn encode(self, target: Target, output: replies::Encoding<'_>) -> DResult<Response> {
        match self {
            Self::Ack => Ok(Response::Ack),
            Self::Key { index, snapshot } => {
                let key = replies::KeyState {
                    interface: target.interface,
                    index,
                    peer: None,
                    link: None,
                    cipher: Some(snapshot.cipher),
                    sequence: snapshot.sequence.as_ref().map(<[u8; 6]>::as_slice),
                };
                Ok(Response::Reply(key.encode(output)?))
            }
        }
    }
}

pub(crate) struct Work {
    service: Arc<commands::Service>,
    member: Arc<Member>,
    pub(super) target: Target,
    request: RequestBuffer,
    transport: Transport,
}

pub(super) fn platform(error: Error) -> Denied {
    Denied::platform(error.to_errno())
}

impl Work {
    pub(super) fn reserve(
        device: &mut Device,
        target: Target,
        mut reservation: Reservation<'_, '_, RequestBuffer>,
    ) -> DResult<Self> {
        if device.ap_pending.is_some() || device.peer_pending.is_some() {
            return Err(Denied::BUSY);
        }
        let service = device.service.clone().ok_or(Denied::NO_DEVICE)?;
        if device.id != Some(target.id().wiphy()) || target.activation.is_none() {
            return Err(Denied::STALE);
        }
        let request = reservation.take_buffer().ok_or(Denied::NO_MEMORY)?;
        let mutating = !matches!(
            reservation.command().operation,
            Operation::Key(Key {
                action: Action::Get,
                ..
            })
        );
        let changing_gtk = matches!(
            reservation.command().operation,
            Operation::Key(Key {
                scope: dispatch::keys::Scope::Group { .. },
                index: 0..=3,
                action: Action::Install(_) | Action::Default(_),
                ..
            })
        );
        device.peer_pending = Some(Pending {
            target,
            mutating,
            changing_gtk,
        });
        Ok(Self {
            service,
            member: device.member.clone(),
            target,
            request,
            transport: reservation.transport(),
        })
    }

    pub(super) fn execute(self) -> Completion {
        let lease = Lease {
            service: &self.service,
            member: &self.member,
            target: self.target,
            purpose: Purpose::Request,
        };
        let result = Scratch::new().map_err(platform).and_then(|mut scratch| {
            let operation = lease.read(|_, device, registry| {
                Ok(dispatch::prepare(
                    self.transport.context,
                    self.transport.features,
                    self.request.as_ref(),
                    self.transport.flags,
                    scratch.index_mut(),
                    registry,
                    device,
                )?
                .operation)
            })?;
            lease.command(operation)
        });
        Completion::Peer(self.target, result)
    }
}

/// The AP worker retains its original STOP ticket throughout cleanup.
/// Do not publish a second request or borrow teardown from another BSS.
pub(super) fn drain(service: &commands::Service, member: &Member, target: Target) -> DResult<()> {
    let lease = Lease {
        service,
        member,
        target,
        purpose: Purpose::Stop,
    };
    lease.read(|_, _, _| Ok(()))?;
    let result = (|| {
        lease.delete(Peer::default())?;
        for index in 0..=5 {
            match keys::request(
                &lease,
                Key {
                    target,
                    index,
                    scope: dispatch::keys::Scope::Group {
                        link: dispatch::LinkTarget::Legacy,
                        peer: None,
                    },
                    action: Action::Delete,
                },
            ) {
                Ok(()) => {}
                Err(error) if error == platform(ENOENT) => {}
                Err(error) => return Err(error),
            }
        }
        lease.join_management()
    })();
    if result.is_err() {
        // Keep the original retained AP, queues and keys for group recovery.
        member.fail();
    }
    result
}

enum Purpose {
    Request,
    Stop,
}

pub(super) struct Lease<'a> {
    service: &'a commands::Service,
    member: &'a Member,
    pub(super) target: Target,
    purpose: Purpose,
}

impl Lease<'_> {
    fn check(&self, device: &Device, registry: &Registry<'_, Published>) -> DResult<()> {
        let retained = match self.purpose {
            Purpose::Request => device
                .peer_pending
                .is_some_and(|pending| pending.target == self.target),
            Purpose::Stop => {
                device.ap_pending == Some(self.target) && device.peer_pending.is_none()
            }
        };
        if !retained || Some(registry.running(self.target.id())?) != self.target.activation {
            return Err(Denied::STALE);
        }
        Ok(())
    }

    pub(super) fn read<T>(
        &self,
        inspect: impl FnOnce(&Runtime<'_, Protocol>, &Device, &Registry<'_, Published>) -> DResult<T>,
    ) -> DResult<T> {
        self.service.run(|runtime, device, registry| {
            self.check(device, registry)?;
            inspect(runtime, device, registry)
        })
    }

    pub(super) fn step<T>(
        &self,
        transition: impl FnOnce(
            &mut Runtime<'_, Protocol>,
            &mut Device,
            &mut Registry<'_, Published>,
        ) -> DResult<T>,
    ) -> DResult<T> {
        self.service.mutate(|runtime, device, registry| {
            self.check(device, registry)?;
            transition(runtime, device, registry)
        })
    }

    /// The caller retained the original owner before entering this loop.
    /// A timeout or failed step cannot certify that hardware is idle.
    pub(super) fn drive<T>(&self, mut step: impl FnMut() -> DResult<Next<T>>) -> DResult<T> {
        let end = now_ms().saturating_add(10_000);
        loop {
            let before = self.service.peer_progress();
            let result = if now_ms() < end {
                step()
            } else {
                Err(platform(ETIMEDOUT))
            };
            match result {
                Ok(Next::Done(value)) => return Ok(value),
                Ok(Next::Again) => {}
                Ok(Next::Wait) => self.service.wait_for_peer(before),
                Err(error) => {
                    self.member.fail();
                    return Err(error);
                }
            }
        }
    }

    /// The exact reservation closes new management admission to this BSS.
    /// Let old flights finish using the current peer and keys before the
    /// caller changes either. Each poll releases Core, HIF and group locks.
    pub(super) fn join_management(&self) -> DResult<()> {
        self.drive(|| {
            self.read(|_, device, _| {
                let id = self.target.id();
                if !device.peer_mutation_pending(id) {
                    return Err(Denied::STALE);
                }
                Ok(if device.management_flight_pending(id) {
                    Next::Wait
                } else {
                    Next::Done(())
                })
            })
        })
    }

    fn station(&self, request: Peer<'_>, create: bool) -> DResult<()> {
        let authorize = request.flag(uapi::NL80211_STA_FLAG_AUTHORIZED) == Some(true);
        if create {
            self.observe(Stage::StationAssociationRequested);
        }
        if authorize {
            self.observe(Stage::AuthorizationRequested);
        }
        let result = self.update_station(request, create);
        if authorize && result.is_err() {
            self.observe(Stage::AuthorizationFailed);
        }
        result
    }

    // These two full station intents are needed only before reservation.
    // Keep them off the firmware and regulatory validation call chains.
    #[inline(never)]
    fn validate_new_station(address: [u8; 6], request: Peer<'_>) -> DResult<()> {
        wireless_cfg80211::dispatch::operations::ap_station::Intent::new(address)?
            .merge(request)?;
        Ok(())
    }

    fn update_station(&self, request: Peer<'_>, create: bool) -> DResult<()> {
        const ASSOC: u32 = 1 << uapi::NL80211_STA_FLAG_ASSOCIATED;
        const AUTH: u32 = 1 << uapi::NL80211_STA_FLAG_AUTHENTICATED;
        if request.link.is_some()
            || request.mld_address.is_some()
            || request.wme.is_some_and(|wme| {
                wme.delivery != wireless_mac80211::ap::AccessCategories::from_tids(0)
            })
        {
            return Err(Denied::UNSUPPORTED);
        }
        let address = request.address.ok_or(Denied::INVALID)?;
        let (mask, set) = request.flags.unwrap_or_default();
        if create && (set & (AUTH | ASSOC) != AUTH | ASSOC)
            || !create && (mask & (AUTH | ASSOC) & !set != 0)
        {
            // Disassociation without deleting the original firmware peer
            // requires a separate worker lifecycle. Legacy hostapd deletes.
            return Err(Denied::UNSUPPORTED);
        }
        if create {
            Self::validate_new_station(address, request)?;
        }
        self.join_management()?;
        let (identity, progress) = self.step(|runtime, device, registry| {
            let data = device.data.as_deref_mut().ok_or(Denied::NO_DEVICE)?;
            let firmware = &*device.firmware;
            let existing = data.peer_identity(self.target.id(), Some(address));
            let identity = match (create, existing) {
                (true, Some(_)) => return Err(platform(EEXIST)),
                (true, None) => data
                    .reserve_peer(runtime, registry, firmware, self.target.id(), address)
                    .map_err(commands::rejected)?,
                (false, Some(identity)) => identity,
                (false, None) => return Err(platform(ENOENT)),
            };
            let progress = (|| {
                let parts = data
                    .peer_resources(self.target.id())
                    .map_err(commands::rejected)?;
                let (_, mut rf) = parts.rf.owner().map_err(platform)?;
                let mut authority = Authority {
                    registry,
                    rf: &mut rf,
                    firmware,
                };
                let remote = data::exact_peer(parts.peers, identity).map_err(commands::rejected)?;
                remote.control.station_request(
                    parts.bss.ap_mut().map_err(commands::rejected)?,
                    runtime,
                    &mut authority,
                    parts.ps,
                    request,
                    StationPolicy {
                        sleep: PowerSaveOwner::Firmware,
                        service: PowerSaveOwner::Firmware,
                        tim: PowerSaveOwner::Firmware,
                    },
                )
                .map_err(commands::rejected)
            })();
            match progress {
                Ok(progress) => Ok((identity, progress)),
                Err(error) => {
                    // A rejected new station has never reached advance(), so
                    // retire its original private reservation under this Core
                    // borrow. Only a failed retirement needs group recovery.
                    if create
                        && data
                            .cancel_reserved_peer(runtime, self.target.id(), identity)
                            .is_err()
                    {
                        self.member.fail();
                    }
                    Err(error)
                }
            }
        })?;
        match progress {
            Progress::Retained => Ok(()),
            Progress::Associate { authorize } => {
                let result = self.drive(|| self.advance_association(identity));
                self.observe(if result.is_ok() {
                    Stage::StationAssociated
                } else {
                    Stage::StationAssociationFailed
                });
                result?;
                if authorize {
                    self.finish_authorization(identity, true)?;
                }
                Ok(())
            }
            Progress::Authorization { open } => {
                if !open {
                    keys::delete_pairwise(self, identity, address)?;
                }
                self.finish_authorization(identity, open)
            }
            Progress::Disassociate => Err(Denied::UNSUPPORTED),
        }
    }

    fn observe(&self, stage: Stage) {
        if cfg!(wireless_redox_wave7_ap)
            && let Some(route) = self.member.management()
        {
            route.observe(stage);
        }
    }

    fn finish_authorization(&self, identity: Single, open: bool) -> DResult<()> {
        let result = self.drive(|| self.authorization(identity).map(Next::Done))?;
        if matches!(result, Authorization::ProtectionRequired) {
            return Err(platform(EACCES));
        }
        if open {
            self.observe(Stage::StationAuthorized);
        }
        Ok(())
    }

    fn advance_association(&self, identity: Single) -> DResult<Next<()>> {
        self.step(|runtime, device, registry| {
            let firmware = &*device.firmware;
            let data = device.data.as_deref_mut().ok_or(Denied::NO_DEVICE)?;
            let parts = data
                .peer_resources(self.target.id())
                .map_err(commands::rejected)?;
            let (_, mut rf) = parts.rf.owner().map_err(platform)?;
            let mut authority = Authority {
                registry,
                rf: &mut rf,
                firmware,
            };
            let remote = data::exact_peer(parts.peers, identity).map_err(commands::rejected)?;
            let ap = parts.bss.ap().map_err(commands::rejected)?;
            match remote
                .control
                .advance(ap, runtime, &mut authority)
                .map_err(commands::rejected)?
            {
                Physical::Again => Ok(Next::Again),
                Physical::Wait { .. } | Physical::Response { .. } => Ok(Next::Wait),
                Physical::Associated => {
                    remote
                        .attach(parts.bss, parts.radio)
                        .map_err(commands::rejected)?;
                    let mapped = remote.control.mapped(runtime).map_err(commands::rejected)?;
                    // SAFETY: the original exact RX/REO mapping and shared TX
                    // and key owners are retained until their terminal fence.
                    unsafe { remote.control.activate(ap, runtime, &mut authority, mapped) }
                        .map_err(commands::rejected)?;
                    remote.measurements.publish();
                    data.station_membership_changed();
                    Ok(Next::Done(()))
                }
                _ => Err(Denied::STALE),
            }
        })
    }

    fn authorization(&self, identity: Single) -> DResult<Authorization> {
        self.step(|runtime, device, registry| {
            let data = device.data.as_deref_mut().ok_or(Denied::NO_DEVICE)?;
            let parts = data
                .peer_resources(self.target.id())
                .map_err(commands::rejected)?;
            let (_, mut rf) = parts.rf.owner().map_err(platform)?;
            let mut authority = Authority {
                registry,
                rf: &mut rf,
                firmware: &device.firmware,
            };
            let remote = data::exact_peer(parts.peers, identity).map_err(commands::rejected)?;
            let peer = remote.data.as_deref().ok_or(Denied::STALE)?.peer()?;
            remote
                .control
                .finish_authorization(
                    parts.bss.ap().map_err(commands::rejected)?,
                    runtime,
                    &mut authority,
                    peer.keys(),
                    peer.selected_key(),
                )
                .map_err(commands::rejected)
        })
    }

    fn delete(&self, request: Peer<'_>) -> DResult<()> {
        if request.link.is_some() || request.mld_address.is_some() {
            return Err(Denied::UNSUPPORTED);
        }
        loop {
            let id = self.read(|_, device, _| {
                Ok(device
                    .data
                    .as_deref()
                    .and_then(|data| data.peer_identity(self.target.id(), request.address)))
            })?;
            let Some(identity) = id else {
                return if request.address.is_some() {
                    Err(platform(ENOENT))
                } else {
                    Ok(())
                };
            };
            let address = self.read(|_, device, _| {
                let data = device.data.as_deref().ok_or(Denied::NO_DEVICE)?;
                Ok(data
                    .remote(identity)
                    .map_err(commands::rejected)?
                    .control
                    .address())
            })?;
            self.join_management()?;
            keys::delete_pairwise(self, identity, address)?;
            self.drive(|| {
                self.step(|_, device, _| {
                    let data = device.data.as_deref_mut().ok_or(Denied::NO_DEVICE)?;
                    let parts = data
                        .peer_resources(self.target.id())
                        .map_err(commands::rejected)?;
                    let remote =
                        data::exact_peer(parts.peers, identity).map_err(commands::rejected)?;
                    let published = remote.measurements.published;
                    let result = remote.close(parts.radio, parts.ps);
                    if published {
                        data.station_membership_changed();
                    }
                    result.map_err(commands::rejected)?;
                    Ok(Next::Done(()))
                })
            })?;
            self.drive(|| self.advance_delete(identity))?;
            if request.address.is_some() {
                return Ok(());
            }
        }
    }

    fn advance_delete(&self, identity: Single) -> DResult<Next<()>> {
        let step = self.step(|runtime, device, registry| {
            if device.management_flight_pending(self.target.id()) {
                return Ok(DeleteStep::Wait);
            }
            let data = device.data.as_deref_mut().ok_or(Denied::NO_DEVICE)?;
            if let Some(packet) = data
                .drain_key_owner(self.target.id(), data::DrainOwner::Closed(identity))
                .map_err(crate::wave7_datapath::Failure::dispatch)?
            {
                return Ok(DeleteStep::Software(packet));
            }
            if let Some(route) = self.member.management()
                && data.defer_flushes(identity).map_err(commands::rejected)?
            {
                super::management::Route::flush_ready(&route);
            }
            let parts = data
                .peer_resources(self.target.id())
                .map_err(commands::rejected)?;
            let (_, mut rf) = parts.rf.owner().map_err(platform)?;
            let mut authority = Authority {
                registry,
                rf: &mut rf,
                firmware: &device.firmware,
            };
            let remote = data::exact_peer(parts.peers, identity).map_err(commands::rejected)?;
            let ap = parts.bss.ap_mut().map_err(commands::rejected)?;
            match remote
                .control
                .advance(ap, runtime, &mut authority)
                .map_err(commands::rejected)?
            {
                Physical::Again => Ok(DeleteStep::Again),
                Physical::Wait { .. } | Physical::Response { .. } => Ok(DeleteStep::Wait),
                Physical::Drain => {
                    if let Some(owner) = remote.data.as_deref_mut() {
                        match owner.retire(parts.radio, parts.statuses) {
                            Ok(_keys) => remote.data = None,
                            Err(error) if error == Denied::BUSY => return Ok(DeleteStep::Wait),
                            Err(error) => return Err(error),
                        }
                    }
                    // SAFETY: original shared queues, terminal statuses and
                    // management producers joined. Core rejects stale RX epochs.
                    match unsafe { remote.control.drained(runtime, parts.ps) } {
                        Ok(()) => Ok(DeleteStep::Again),
                        Err(
                            Failure::State(wireless_ath12k::ap_control::Error::Busy)
                            | Failure::Kernel(EBUSY),
                        ) => Ok(DeleteStep::Wait),
                        Err(error) => Err(commands::rejected(error)),
                    }
                }
                Physical::Retire => {
                    // SAFETY: advance returned the original physical retirement
                    // proof, following all producer joins and deletion receipts.
                    match unsafe { remote.control.release(ap, runtime, parts.ps) } {
                        Ok(()) => (),
                        // Another notice can queue between advance and release.
                        Err(Failure::Kernel(EBUSY)) => return Ok(DeleteStep::Wait),
                        Err(error) => return Err(commands::rejected(error)),
                    }
                    data.forget_peer(identity).map_err(commands::rejected)?;
                    Ok(DeleteStep::Done)
                }
                _ => Err(Denied::STALE),
            }
        })?;
        Ok(match step {
            DeleteStep::Software(packet) => {
                drop(packet);
                Next::Again
            }
            DeleteStep::Again => Next::Again,
            DeleteStep::Wait => Next::Wait,
            DeleteStep::Done => Next::Done(()),
        })
    }

    fn command(&self, operation: Operation<'_>) -> DResult<Reply> {
        match operation {
            Operation::NewStation(target, peer) if target == self.target => {
                self.station(peer, true)?
            }
            Operation::SetStation(target, mut peer) if target == self.target => {
                peer.confirm_ap_binding(&self.target)?;
                self.station(peer, false)?
            }
            Operation::DeleteStation(target, peer) if target == self.target => self.delete(peer)?,
            Operation::Key(key) if key.target == self.target => {
                if matches!(key.action, Action::Get) {
                    return keys::snapshot(self, key).map(|snapshot| Reply::Key {
                        index: key.index,
                        snapshot,
                    });
                }
                keys::request(self, key)?;
            }
            _ => return Err(Denied::UNSUPPORTED),
        }
        Ok(Reply::Ack)
    }
}

pub(super) enum Next<T> {
    Again,
    Wait,
    Done(T),
}

enum DeleteStep {
    Again,
    Wait,
    Done,
    Software(Option<crate::host_skb::HostSkb>),
}
