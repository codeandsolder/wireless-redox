// SPDX-License-Identifier: GPL-2.0-only
//! Actual scoped WMI/HTC/CE publication against the original PPE VP.

use super::{
    Backend, HTC_PIPE, PIPE, beacon_owner, check, initialize, mapped_association_peer,
    ppe_owner_fixture as ppe, publish_vdev_start, publish_vdev_up, regulatory_fixture, vdev_create,
    vdev_packet, vdev_response, vdev_runtime, with_peer_registry,
};
use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_owner::{self, IoError, OwnerSlot, Tx},
    htc::Endpoint,
    peer::{self, LinkId, Registry},
    ppe_direct_switch::{
        self, AstSelection, Owner, Port, Profile, RouteMode, peer_route::RouteParameters,
    },
    transport::{self, Transport, VifTarget},
    vdev::Command,
    wmi::MessageId,
    wmi_assoc::Association,
    wmi_vdev::{DataFormat, Parameter, SetParam},
};

const ENABLE: RouteParameters = RouteParameters {
    mode: RouteMode::EnabledWithoutFlowTag,
    service_code: 12,
    priority_valid: false,
    source_info: 0,
};
const DISABLE: RouteParameters = RouteParameters {
    mode: RouteMode::Ordinary,
    ..ENABLE
};
const PROFILE: Profile = Profile {
    selector_low: 0,
    selector_high: 0,
    flags: 0,
    search: true,
};

fn associated(
    peers: &mut Registry<'_>,
) -> Result<(Transport, Endpoint, VifTarget, LinkId), String> {
    let (mut transport, endpoint) = vdev_runtime()?;
    let vif = check(transport.allocate_vdev())?;
    let credits = transport.available(endpoint);
    for command in [
        vdev_create(vif),
        Command::SetParam(SetParam {
            target: vif,
            parameter: Parameter::TxEncap(DataFormat::Ethernet),
        }),
    ] {
        let frame = check(transport.prepare_vdev(command, Some(peers)))?;
        check(transport.published(frame.into_reservation(), Some(peers)))?;
    }
    publish_vdev_start(&mut transport, vif, endpoint)?;
    beacon_owner::publish_fixture(&mut transport, vif)?;
    publish_vdev_up(&mut transport, vif)?;
    let link = mapped_association_peer(&mut transport, peers, vif)?;
    let returned = credits - transport.available(endpoint);
    regulatory_fixture::credits(&mut transport, endpoint, returned)?;
    let mut scratch = [0; wireless_ath12k::wmi_assoc::MAX_BYTES];
    let frame = check(transport.prepare_peer(
        peers,
        peer::Command::Associate {
            link,
            parameters: &Association {
                nss: 2,
                new_assoc: true,
                ..Association::default()
            },
        },
        &mut scratch,
    ))?;
    let reservation = frame.into_reservation();
    let used = reservation.credits();
    check(transport.published(reservation, Some(peers)))?;
    let event = vdev_response(
        endpoint,
        MessageId::PEER_ASSOCIATED,
        434,
        &[vif.vdev, 2, 0x0100],
    )?;
    check(transport.receive(PIPE.boot, 2, &event, Some(peers)))?;
    regulatory_fixture::credits(&mut transport, endpoint, used)?;
    check(peers.activate(link))?;
    check(transport.tx_config(vif))?;
    Ok((transport, endpoint, vif, link))
}

fn owner(
    vif: VifTarget,
) -> Result<
    (
        ppe::TestOwner,
        std::rc::Rc<std::cell::RefCell<ppe::Trace>>,
        Port,
    ),
    String,
> {
    let (mut owner, trace) = ppe::fixture(NonZeroU64::MIN)?;
    check(ppe::activate(&mut owner))?;
    let port = check(owner.attach(&mut (), vif, PROFILE))?;
    Ok((owner, trace, port))
}

fn retire(
    mut owner: ppe::TestOwner,
    trace: &std::rc::Rc<std::cell::RefCell<ppe::Trace>>,
) -> Result<(), String> {
    check(owner.stop(&mut ()))?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    Ok(())
}

#[test]
fn ppe_route_requires_exact_scoped_ce_submission() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, link) = associated(peers)?;
        let (owner, trace, port) = owner(vif)?;
        let permit = check(owner.route_port(port))?;
        let initial = transport.available(endpoint);
        let frame = check(transport.prepare_ppe_route(permit, peers, link, ENABLE))?;
        let ticket = frame.ticket();
        let original = check(peers.live_link(link))?;
        assert_eq!(
            &frame.bytes()[8..],
            &check(
                ppe_direct_switch::RouteRequest {
                    target: wireless_ath12k::wmi_peer::Target {
                        vif,
                        address: original.spec.address
                    },
                    mode: ENABLE.mode,
                    service_code: ENABLE.service_code,
                    priority_valid: ENABLE.priority_valid,
                    source_info: ENABLE.source_info,
                }
                .encode()
            )?
        );
        assert_eq!(
            transport.prepare(endpoint, &frame.bytes()[8..]).err(),
            Some(transport::Error::ControlState)
        );
        let mut pending = [vdev_packet(frame, 1)?];
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots[..],
        ))))?;
        let rejected = Err(IoError::Owner(ce_owner::Error::Transport(
            transport::Error::InvalidReservation,
        )));
        assert_eq!(
            tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, Some(peers)),
            rejected
        );
        assert_eq!(transport.reserved(endpoint), 1);
        backend.fail(true);
        assert_eq!(
            check(
                transport.publish_ppe_route(permit, peers, ticket, |transport, peers| tx
                    .submit_htc(HTC_PIPE, transport, &mut pending, Some(peers)))
            )?,
            Err(IoError::Io("write"))
        );
        assert!(pending[0].is_some());
        assert_eq!(transport.reserved(endpoint), 1);
        backend.fail(false);
        assert_eq!(
            check(check(transport.publish_ppe_route(
                permit,
                peers,
                ticket,
                |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers))
            )))?,
            1
        );
        assert!(pending[0].is_none());
        assert_eq!(transport.reserved(endpoint), 0);
        backend.remote(4);
        assert_eq!(check(tx.refresh(HTC_PIPE))?, 1);
        assert_eq!(
            check(tx.complete(HTC_PIPE))?
                .ok_or("completion")?
                .into_owner(),
            1
        );
        regulatory_fixture::credits(&mut transport, endpoint, 1)?;
        assert_eq!(transport.available(endpoint), initial);
        retire(owner, &trace)
    })
}

#[test]
fn ppe_route_ast_revision_and_closure_invalidate_pending_enable() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, link) = associated(peers)?;
        let (mut owner, trace, port) = owner(vif)?;
        let initial = transport.available(endpoint);
        let frame = check(transport.prepare_ppe_route(
            check(owner.route_port(port))?,
            peers,
            link,
            ENABLE,
        ))?;
        let ticket = frame.ticket();
        let update = check(owner.begin_ast(&mut (), port, AstSelection::Clear))?;
        let permit = check(owner.route_port(port))?;
        assert_eq!(
            transport.publish_ppe_route(permit, peers, ticket, |_, _| ()),
            Err(transport::Error::PpeRoute(
                ppe_direct_switch::Error::Identity
            ))
        );
        check(transport.cancel(frame.into_reservation(), Some(peers)))?;
        assert_eq!(
            transport
                .prepare_ppe_route(permit, peers, link, ENABLE)
                .err(),
            Some(transport::Error::PpeRoute(ppe_direct_switch::Error::Phase))
        );
        let disable = check(transport.prepare_ppe_route(permit, peers, link, DISABLE))?;
        check(transport.cancel(disable.into_reservation(), Some(peers)))?;
        trace.borrow_mut().drained = true;
        assert_eq!(
            check(owner.poll_ast(&mut (), update))?,
            ppe_direct_switch::AstProgress::Applied
        );
        let frame = check(transport.prepare_ppe_route(
            check(owner.route_port(port))?,
            peers,
            link,
            ENABLE,
        ))?;
        let ticket = frame.ticket();
        check(peers.begin_delete(link))?;
        assert_eq!(
            transport.publish_ppe_route(check(owner.route_port(port))?, peers, ticket, |_, _| ()),
            Err(transport::Error::PpeRoute(
                ppe_direct_switch::Error::Identity
            ))
        );
        check(transport.cancel(frame.into_reservation(), Some(peers)))?;
        assert_eq!(transport.available(endpoint), initial);
        retire(owner, &trace)
    })
}
