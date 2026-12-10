// SPDX-License-Identifier: GPL-2.0-only
//! Broadcast TTLM through the original native AP link registrations,
//! regulatory grants, self peers, immutable templates and shared authority.
//! The process owner serializes the whole MLD, including its packet and BA
//! producers, through qualification and CE publication. No hardware
//! acknowledgement or producer fence is inferred from template intent.

use core::borrow::Borrow;
use kernel::prelude::*;
use wireless_ath12k::{
    ap_control::TemplateSource,
    broadcast_ttlm::{self, BeaconView, Binding, Prepared, Request, RouteIdentity, Slot, Ticket},
};
use wireless_cfg80211::{
    dispatch,
    inventory::{LinkId, LinkNumber, ProfileSource, Registry, capability::Role},
    regulatory::{Grant, PolicyProvider},
    runtime::ap::Binding as Registration,
};
use wireless_mac80211::{
    ap::lifecycle::{ApLink, Operation, Phase},
    tid_link::Authority,
};

use super::super::{
    ap_control, data_peer, data_vdev, hif_start::Runtime, htc, monitor_control::now_ms,
};

#[derive(Debug)]
pub(crate) enum Failure {
    Kernel(Error),
    Dispatch(dispatch::Error),
    Mapping(broadcast_ttlm::Error),
    Ap(wireless_mac80211::ap::Error),
    Prepare(htc::PrepareError),
    Publish(htc::PublishError),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Kernel(error)
    }
}

impl From<broadcast_ttlm::Error> for Failure {
    fn from(error: broadcast_ttlm::Error) -> Self {
        Self::Mapping(error)
    }
}

impl From<wireless_mac80211::ap::Error> for Failure {
    fn from(error: wireless_mac80211::ap::Error) -> Self {
        Self::Ap(error)
    }
}

/// Original provision and AP registration for one candidate. Clock and
/// timer anchors are independently supplied by the physical timing owner.
pub(crate) struct Candidate<'a, C> {
    pub(crate) registration: Registration,
    pub(crate) provision: data_vdev::Binding,
    pub(crate) self_peer: data_peer::ApSelf,
    pub(crate) link: &'a ApLink<C, ap_control::TemplateBytes>,
    pub(crate) route: Binding,
}

/// Borrow of the actual immutable AP template, not a separately supplied
/// buffer. Retain the frontend serialization during cohort use.
#[derive(Clone, Copy)]
pub(crate) struct Member<'a> {
    inventory: LinkId,
    route: Binding,
    identity: RouteIdentity,
    view: BeaconView<'a>,
}

/// Capture the exact native AP's acknowledged physical and shared state.
/// A prospective template comes only from the original AP update owner.
#[inline(never)]
pub(crate) fn capture<'a, P, I, R, C>(
    runtime: &Runtime<'_, P>,
    authority: &mut ap_control::Authority<'_, '_, '_, I, R>,
    candidate: Candidate<'a, C>,
) -> core::result::Result<Member<'a>, Failure>
where
    P: htc::Protocol,
    I: ProfileSource,
    R: PolicyProvider,
    C: Borrow<Grant>,
{
    let Candidate {
        registration,
        provision,
        self_peer,
        link,
        route,
    } = candidate;
    let inventory = registration.inventory();
    if registration.native() != link.identity()
        || inventory != provision.link()
        || provision.role() != Role::Ap
        || !self_peer.matches(provision)
        || route.vif != provision.target()
        || inventory.number() != LinkNumber::Mld(route.ieee)
        || registration.native().link().get() != Some(route.ieee)
        || route.link.incarnation != inventory.lifetime()
    {
        return Err(broadcast_ttlm::Error::Identity.into());
    }
    provision.configured(runtime, authority.registry)?;
    self_peer.validate(runtime)?;
    let identity = runtime
        .controller
        .broadcast_ttlm_identity(route.vif)
        .map_err(Failure::Prepare)?;
    if identity.hardware() != route.hardware || identity.bssid() != provision.address() {
        return Err(broadcast_ttlm::Error::Identity.into());
    }
    let grant = registration
        .validate(authority.registry, authority.rf, link, now_ms())
        .map_err(Failure::Dispatch)?;
    if grant.context.id.radio() != provision.physical() {
        return Err(broadcast_ttlm::Error::Identity.into());
    }
    let profile = authority.firmware.ap_tuning(runtime, grant)?.profile;
    if runtime
        .controller
        .vdev_started(route.vif)
        .map_err(Failure::Prepare)?
        != Some(profile)
    {
        return Err(broadcast_ttlm::Error::Identity.into());
    }
    let template = match (link.phase(), link.pending_operation()) {
        (Phase::Running, None) => &link.active().ok_or(broadcast_ttlm::Error::State)?.template,
        (Phase::Updating, Some((ticket, _))) if ticket.operation() == Operation::Update => {
            link.replacement().ok_or(broadcast_ttlm::Error::State)?
        }
        _ => return Err(broadcast_ttlm::Error::State.into()),
    };
    Ok(Member {
        inventory,
        route,
        identity,
        view: BeaconView {
            target: route.vif,
            template: template.beacon()?,
        },
    })
}

fn check_cohort<I: ProfileSource>(
    registry: &Registry<'_, I>,
    authority: &Authority,
    members: &[Member<'_>],
) -> core::result::Result<(), Failure> {
    let first = members.first().ok_or(broadcast_ttlm::Error::Geometry)?;
    let interface = first.inventory.interface();
    if members.len() > broadcast_ttlm::MAX_LINKS
        || authority.revision().association() != interface.wire()
        || members.iter().enumerate().any(|(index, member)| {
            member.inventory.interface() != interface
                || member.identity.mld() != first.identity.mld()
                || members[..index].iter().any(|other| {
                    other.inventory == member.inventory || other.route.vif == member.route.vif
                })
        })
    {
        return Err(broadcast_ttlm::Error::Identity.into());
    }
    let mut count = 0;
    for (id, _) in registry.live_links(interface).map_err(|_| EINVAL)? {
        if !members.iter().any(|member| member.inventory == id) {
            return Err(broadcast_ttlm::Error::Identity.into());
        }
        count += 1;
    }
    if count != members.len() {
        return Err(broadcast_ttlm::Error::Identity.into());
    }
    Ok(())
}

/// Reserve only the complete live AP MLD cohort, with no synthetic
/// second AP or mapping authority. The caller retains its original owners.
#[inline(never)]
pub(crate) fn begin<I: ProfileSource>(
    slot: &mut Slot,
    authority: &Authority,
    registry: &Registry<'_, I>,
    request: Request<'_>,
    members: &[Member<'_>],
    out: &mut [u8],
) -> core::result::Result<Prepared, Failure> {
    check_cohort(registry, authority, members)?;
    if request.bindings.len() != members.len()
        || request
            .bindings
            .iter()
            .any(|route| !members.iter().any(|member| member.route == *route))
    {
        return Err(broadcast_ttlm::Error::Identity.into());
    }
    Ok(slot.begin(authority, request, out)?)
}

/// Arm the original live route through its own WMI transport.
pub(crate) fn arm<P: htc::Protocol>(
    runtime: &Runtime<'_, P>,
    slot: &mut Slot,
    ticket: Ticket,
    member: &Member<'_>,
) -> core::result::Result<(), Failure> {
    runtime
        .controller
        .arm_broadcast_ttlm(slot, ticket, member.route.vif)
        .map_err(Failure::Prepare)
}

/// Join the complete live registry and actual original template owners
/// before reserving or publishing the exact command. No hardware state is
/// changed by qualification.
pub(crate) fn qualify<I: ProfileSource>(
    slot: &mut Slot,
    ticket: Ticket,
    authority: &Authority,
    registry: &Registry<'_, I>,
    members: &[Member<'_>],
) -> core::result::Result<(), Failure> {
    check_cohort(registry, authority, members)?;
    let first = members.first().ok_or(broadcast_ttlm::Error::Geometry)?;
    let mut views = [first.view; broadcast_ttlm::MAX_LINKS];
    for (view, member) in views.iter_mut().zip(members) {
        *view = member.view;
    }
    Ok(slot.qualify_beacons(ticket, &views[..members.len()])?)
}

/// Resolve the original source controller and retain any failed cancellation
/// token in the returned preparation error. Mapped sends are not cloneable.
pub(crate) fn prepare<P: htc::Protocol, I: ProfileSource>(
    runtime: &Runtime<'_, P>,
    slot: &mut Slot,
    ticket: Ticket,
    authority: &Authority,
    registry: &Registry<'_, I>,
    members: &[Member<'_>],
    payload: &[u8],
) -> core::result::Result<htc::broadcast_mapping::Pending, Failure> {
    qualify(slot, ticket, authority, registry, members)?;
    runtime
        .controller
        .prepare_broadcast_ttlm(slot, ticket, payload)
        .map_err(Failure::Prepare)
}

/// Requalify the original complete cohort immediately before the source
/// doorbell under the same AP serialization. The caller must independently
/// keep packet/BA admission closed and retain the original producer fence.
pub(crate) fn publish<P: htc::Protocol, I: ProfileSource>(
    runtime: &Runtime<'_, P>,
    slot: &mut Slot,
    authority: &mut Authority,
    registry: &Registry<'_, I>,
    ticket: Ticket,
    members: &[Member<'_>],
    pending: &mut htc::broadcast_mapping::Pending,
) -> core::result::Result<bool, Failure> {
    qualify(slot, ticket, authority, registry, members)?;
    runtime
        .controller
        .publish_broadcast_ttlm(runtime.hif, pending, slot, authority)
        .map_err(Failure::Publish)
}
