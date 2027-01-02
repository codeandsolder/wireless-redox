// SPDX-License-Identifier: GPL-2.0-only
//! Retain exact scheduler pauses across physical key mutations. Management
//! and RX admission stay closed from command reservation through completion.

use super::{
    DResult, commands, data,
    peers::{Lease, Next, platform},
};
use crate::{
    ap_control::Authority, monitor_control::now_ms, wave7_control::keys::Progress, wave7_datapath,
};
use kernel::prelude::*;
use wireless_ath12k::peer::Single;
use wireless_cfg80211::{
    dispatch::{
        Error as Denied, LinkTarget,
        keys::{Action, Key, Scope},
    },
    runtime::station::mac_error,
};
use wireless_mac80211::{
    rx_security::{Outcome, update::Completion},
    tx_scheduler::PeerPause,
};

pub(super) fn snapshot(
    work: &Lease<'_>,
    request: Key<'_>,
) -> DResult<crate::wave7_control::keys::Snapshot> {
    if !matches!(
        request.scope,
        Scope::Group {
            link: LinkTarget::Legacy,
            peer: None
        }
    ) || !(4..=5).contains(&request.index)
    {
        // Firmware owns the data TX packet numbers; no corresponding
        // live readback is qualified. The RX replay floor is unrelated.
        return Err(Denied::UNSUPPORTED);
    }
    work.read(|runtime, device, _| {
        let data = device.data.as_deref().ok_or(Denied::NO_DEVICE)?;
        data.bss(work.target.id())
            .map_err(commands::rejected)?
            .ap()
            .map_err(commands::rejected)?
            .group_snapshot(runtime, request)
            .map_err(commands::rejected)
    })
}

pub(super) fn delete_pairwise(work: &Lease<'_>, identity: Single, address: [u8; 6]) -> DResult<()> {
    for index in 0..4 {
        let exists = work.read(|_, device, _| {
            let data = device.data.as_deref().ok_or(Denied::NO_DEVICE)?;
            let remote = data.remote(identity).map_err(commands::rejected)?;
            Ok(remote
                .data
                .as_deref()
                .map(|owner| owner.peer().map(|peer| peer.keys().epoch(index).is_some()))
                .transpose()?
                .unwrap_or(false))
        })?;
        if exists {
            request(
                work,
                Key {
                    target: work.target,
                    scope: Scope::Pairwise(address),
                    index,
                    action: Action::Delete,
                },
            )?;
        }
    }
    Ok(())
}

pub(super) fn request(work: &Lease<'_>, request: Key<'_>) -> DResult<()> {
    if matches!(request.action, Action::Delete)
        && !work.read(|_, device, _| Ok(device.has_bss(work.target.id())))?
    {
        return Err(platform(ENOENT));
    }
    let identity = match request.scope {
        Scope::Group {
            link: LinkTarget::Legacy,
            peer: None,
        } => None,
        Scope::Pairwise(address) => Some(work.read(|_, device, _| {
            device
                .data
                .as_deref()
                .and_then(|data| data.peer_identity(work.target.id(), Some(address)))
                .ok_or(platform(ENOENT))
        })?),
        _ => return Err(Denied::UNSUPPORTED),
    };
    match (identity, request.index, request.action) {
        (None, 0..=5, Action::Default(_)) | (None, 4..=5, Action::Install(_) | Action::Delete) => {
            // Software integrity mutation/default selection never holds
            // firmware state. Join prior use of the original IGTK first.
            work.join_management()?;
            let decision = work.step(|runtime, device, registry| {
                if device.management_flight_pending(work.target.id()) {
                    return Err(Denied::BUSY);
                }
                let data = device.data.as_deref_mut().ok_or(Denied::NO_DEVICE)?;
                let parts = data
                    .peer_resources(work.target.id())
                    .map_err(commands::rejected)?;
                let (_, mut rf) = parts.rf.owner().map_err(platform)?;
                let mut authority = Authority {
                    registry,
                    rf: &mut rf,
                    firmware: &device.firmware,
                };
                let ap = parts.bss.ap_mut().map_err(commands::rejected)?;
                if matches!(request.action, Action::Default(_)) {
                    ap.group_default(runtime, &mut authority, request)
                        .map_err(commands::rejected)?;
                    return Ok(None);
                }
                if matches!(request.action, Action::Delete) {
                    ap.group_snapshot(
                        runtime,
                        Key {
                            action: Action::Get,
                            ..request
                        },
                    )
                    .map_err(commands::rejected)?;
                }
                ap.group_integrity_request(runtime, &mut authority, request)
                    .map(Some)
                    .map_err(commands::rejected)
            })?;
            decision.map_or(Ok(()), finished)
        }
        (_, 0..=3, Action::Install(_) | Action::Delete) => {
            work.join_management()?;
            let pause = begin(work, request, identity)?;
            let result = work.drive(|| advance(work, request, identity, pause))?;
            finished(result)
        }
        _ => Err(Denied::UNSUPPORTED),
    }
}

fn finished(completion: Completion) -> DResult<()> {
    match completion.outcome {
        Outcome::Accepted => Ok(()),
        Outcome::Rejected | Outcome::Unknown => Err(platform(EIO)),
    }
}

fn begin(work: &Lease<'_>, request: Key<'_>, identity: Option<Single>) -> DResult<PeerPause> {
    work.step(|runtime, device, registry| {
        let data = device.data.as_deref_mut().ok_or(Denied::NO_DEVICE)?;
        let parts = data
            .peer_resources(work.target.id())
            .map_err(commands::rejected)?;
        let (_, mut rf) = parts.rf.owner().map_err(platform)?;
        let mut authority = Authority {
            registry,
            rf: &mut rf,
            firmware: &device.firmware,
        };
        if let Some(identity) = identity {
            let ap = parts.bss.ap().map_err(commands::rejected)?;
            let remote = data::exact_peer(parts.peers, identity).map_err(commands::rejected)?;
            let owner = remote.data.as_deref().ok_or(platform(ENOENT))?;
            let peer = owner.peer()?;
            if matches!(request.action, Action::Delete)
                && peer.keys().epoch(request.index).is_none()
            {
                return Err(platform(ENOENT));
            }
            let pause = parts.radio.pause_ap(peer).map_err(mac_error)?;
            if let Err(error) = remote.control.pairwise_key_request(
                ap,
                runtime,
                &mut authority,
                peer.keys(),
                request,
            ) {
                parts
                    .radio
                    .resume_ap(peer, pause, now_ms())
                    .map_err(mac_error)?;
                return Err(commands::rejected(error));
            }
            Ok(pause)
        } else {
            let ap = parts.bss.ap().map_err(commands::rejected)?;
            if matches!(request.action, Action::Delete) {
                ap.group_snapshot(
                    runtime,
                    Key {
                        action: Action::Get,
                        ..request
                    },
                )
                .map_err(commands::rejected)?;
            }
            let group = parts.bss.group.as_ref().ok_or(Denied::STALE)?;
            let pause = group.pause(parts.radio)?;
            if let Err(error) = parts
                .bss
                .ap_mut()
                .map_err(commands::rejected)?
                .group_data_request(runtime, &mut authority, request)
            {
                parts.bss.group.as_ref().ok_or(Denied::STALE)?.resume(
                    parts.radio,
                    pause,
                    now_ms(),
                )?;
                return Err(commands::rejected(error));
            }
            Ok(pause)
        }
    })
}

enum Fence {
    Wait,
    Software(Option<crate::host_skb::HostSkb>),
    Quiescent,
}

fn drain(
    work: &Lease<'_>,
    identity: Option<Single>,
    pause: PeerPause,
    retain_group: bool,
) -> DResult<Next<()>> {
    let fence = work.step(|_, device, _| {
        let data = device.data.as_deref_mut().ok_or(Denied::NO_DEVICE)?;
        let target = identity.map_or(data::DrainOwner::Group, |peer| {
            data::DrainOwner::Paused(peer, pause)
        });
        if !retain_group
            && let Some(packet) = data
                .drain_key_owner(work.target.id(), target)
                .map_err(wave7_datapath::Failure::dispatch)?
        {
            return Ok(Fence::Software(packet));
        }
        let parts = data
            .peer_resources(work.target.id())
            .map_err(commands::rejected)?;
        if let Some(identity) = identity {
            let remote = data::exact_peer(parts.peers, identity).map_err(commands::rejected)?;
            let peer = remote.data.as_deref().ok_or(Denied::STALE)?.peer()?;
            if parts.statuses.owns_peer(peer.owner())
                || !parts
                    .radio
                    .ap_pause_drained(peer, pause)
                    .map_err(mac_error)?
            {
                return Ok(Fence::Wait);
            }
        } else {
            let group = parts.bss.group.as_ref().ok_or(Denied::STALE)?;
            let ready = if retain_group {
                group.paused_quiescent(parts.radio, pause)?
            } else {
                group.paused_drained(parts.radio, pause)?
            };
            if !ready {
                return Ok(Fence::Wait);
            }
        }
        Ok(Fence::Quiescent)
    })?;
    Ok(match fence {
        Fence::Software(packet) => {
            drop(packet);
            Next::Again
        }
        Fence::Wait => Next::Wait,
        Fence::Quiescent => Next::Done(()),
    })
}

fn advance(
    work: &Lease<'_>,
    request: Key<'_>,
    identity: Option<Single>,
    pause: PeerPause,
) -> DResult<Next<Completion>> {
    let retain_group = identity.is_none() && matches!(request.action, Action::Install(_));
    match drain(work, identity, pause, retain_group)? {
        Next::Again => return Ok(Next::Again),
        Next::Wait => return Ok(Next::Wait),
        Next::Done(()) => {}
    }
    work.step(|runtime, device, _| {
        if device.management_flight_pending(work.target.id()) {
            return Ok(Next::Wait);
        }
        let data = device.data.as_deref_mut().ok_or(Denied::NO_DEVICE)?;
        let parts = data
            .peer_resources(work.target.id())
            .map_err(commands::rejected)?;
        let progress = if let Some(identity) = identity {
            let remote = data::exact_peer(parts.peers, identity).map_err(commands::rejected)?;
            let owner = remote.data.as_deref_mut().ok_or(Denied::STALE)?;
            // SAFETY: this exact scheduler is paused/drained, ingress is
            // blocked for the original interface, and management joined.
            let result = unsafe {
                remote
                    .control
                    .advance_pairwise_key(runtime, owner.keys_mut()?)
            }
            .map_err(commands::rejected)?;
            if let Progress::Finished(completion) = result {
                if completion.outcome == Outcome::Unknown {
                    return Err(platform(EIO));
                }
                let selected = owner
                    .keys_mut()?
                    .epoch(request.index)
                    .map(|_| request.index);
                owner.select_key(selected)?;
                parts
                    .radio
                    .resume_ap(owner.peer()?, pause, now_ms())
                    .map_err(mac_error)?;
            }
            result
        } else {
            let (ap, local) = parts.bss.ap_local().map_err(commands::rejected)?;
            // SAFETY: the original group scheduler is paused, every physical
            // owner has joined and no management flight can start. Across
            // installation only, unreserved Ethernet packets may remain.
            // They hold no epoch or PN and recheck protection on resume.
            let result =
                unsafe { ap.advance_group_key(runtime, local) }.map_err(commands::rejected)?;
            if let Progress::Finished(completion) = result {
                if completion.outcome == Outcome::Unknown {
                    return Err(platform(EIO));
                }
                parts.bss.group.as_ref().ok_or(Denied::STALE)?.resume(
                    parts.radio,
                    pause,
                    now_ms(),
                )?;
            }
            result
        };
        Ok(match progress {
            Progress::Again => Next::Again,
            Progress::Wait => Next::Wait,
            Progress::Finished(completion) => Next::Done(completion),
        })
    })
}
