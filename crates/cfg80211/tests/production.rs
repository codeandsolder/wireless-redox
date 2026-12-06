// SPDX-License-Identifier: GPL-2.0-only
//! Production registration and exact asynchronous owner qualification.
#[path = "../../../kernel/probe/production_core_test_frontend.rs"]
pub mod frontend;

use core::num::{NonZeroU32, NonZeroU64};
use frontend::{Device, Profile, Work};
use wireless_cfg80211::{
    dispatch::{Context, DiscoveryNetdev, Error, Socket, replies::Encoding},
    inventory::{
        Authority, Generations, Interface, Link, Namespace, Registry, Wiphy, WiphyId,
        capability::Role,
    },
    nl80211::{
        Attributes,
        decoder::{Features, INDEX_LEN},
        uapi as u,
    },
    runtime::{
        connection::Transport,
        production::{
            Accepted, DeviceSlot, Dispatched, DumpProgress, Input, Response, Router, WorkSlot,
        },
    },
};
type Test<T = ()> = Result<T, String>;
type Inventory =
    Authority<Profile, [Option<Wiphy<Profile>>; 4], [Option<Interface>; 8], [Option<Link>; 0]>;
type Routing = Router<Device, Device, Vec<DeviceSlot<Device>>, Vec<WorkSlot>>;
const NS: Namespace = NonZeroU64::MIN;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
fn nz(n: u64) -> Test<NonZeroU64> {
    NonZeroU64::new(n).ok_or_else(|| "zero".into())
}
fn init() -> Test<(Inventory, Routing)> {
    let inv = check(Authority::new(
        Generations::default(),
        [const { None }; 4],
        [const { None }; 8],
        [],
    ))?;
    let router = check(Router::new(
        NS,
        Device::new(NS, b"global"),
        Vec::from([const { DeviceSlot::EMPTY }; 4]),
        vec![WorkSlot::EMPTY],
    ))?;
    Ok((inv, router))
}
fn add(
    reg: &mut Registry<'_, Profile>,
    router: &mut Routing,
    ns: Namespace,
    radio: NonZeroU64,
) -> Test<WiphyId> {
    let id = check(router.reserve(reg, ns, Profile(radio), Device::new(radio, b"phy")))?;
    check(router.publish(reg, id))?;
    Ok(id)
}
fn transport(namespace: Namespace, incarnation: NonZeroU64, flags: u16) -> Transport {
    Transport {
        context: Context {
            socket: Socket {
                namespace,
                incarnation,
                port: NonZeroU32::MIN,
            },
            namespace_admin: true,
            global_admin: true,
        },
        features: Features::default(),
        flags,
    }
}
const fn fallback(_: Namespace, _: NonZeroU32) -> DiscoveryNetdev {
    DiscoveryNetdev::Missing
}
fn request(
    cmd: u8,
    fill: impl FnOnce(&mut Attributes<'_>) -> Result<(), wireless_cfg80211::nl80211::Error>,
) -> Test<Vec<u8>> {
    let mut buffer = [0; 512];
    buffer[0] = cmd;
    buffer[1] = 1;
    let mut attrs = Attributes::new(&mut buffer[4..]);
    check(fill(&mut attrs))?;
    let len = attrs.len() + 4;
    Ok(buffer[..len].to_vec())
}
fn create(id: WiphyId, socket_owner: bool) -> Test<Vec<u8>> {
    request(u::NL80211_CMD_NEW_INTERFACE, |a| {
        a.u32(u::NL80211_ATTR_WIPHY, id.index())?;
        a.string(u::NL80211_ATTR_IFNAME, b"p2p-test")?;
        a.u32(u::NL80211_ATTR_IFTYPE, u32::from(Role::P2pDevice as u8))?;
        if socket_owner {
            a.flag(u::NL80211_ATTR_SOCKET_OWNER)?;
        }
        Ok(())
    })
}
fn dispatch(
    reg: &mut Registry<'_, Profile>,
    router: &mut Routing,
    t: Transport,
    payload: &[u8],
) -> Result<Dispatched<Work>, Error> {
    router.dispatch(
        reg,
        Input {
            transport: t,
            payload,
            retained: &mut Some(payload.to_vec()),
            index: &mut [0; INDEX_LEN],
        },
        &fallback,
        Encoding::new(&mut [0; 4096], 0, false),
    )
}
fn work(dispatched: Dispatched<Work>) -> Test<wireless_cfg80211::runtime::production::Work<Work>> {
    match dispatched.result {
        Accepted::Execute(w) => Ok(w),
        Accepted::Respond(r) => Err(format!("unexpected response: {r:?}")),
    }
}
fn complete(
    reg: &mut Registry<'_, Profile>,
    router: &mut Routing,
    w: wireless_cfg80211::runtime::production::Work<Work>,
) -> Result<Response, Error> {
    router.complete::<Profile, Vec<u8>>(
        reg,
        w.ticket,
        &mut Some(w.owner.run()),
        Encoding::new(&mut [0; 4096], 0, false),
    )
}
#[test]
fn exact_device_routing_and_socket_incarnation() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let a = add(&mut reg, &mut router, NS, nz(2)?)?;
    let b = add(&mut reg, &mut router, nz(3)?, nz(4)?)?;
    let t = transport(NS, NS, 0);
    assert!(dispatch(&mut reg, &mut router, t, &create(b, false)?).is_err());
    let w = work(check(dispatch(
        &mut reg,
        &mut router,
        t,
        &create(a, true)?,
    ))?)?;
    assert_eq!(w.ticket.wiphy(), Some(a));
    assert_eq!(reg.visible_interfaces(NS).count(), 0);
    assert!(matches!(
        check(complete(&mut reg, &mut router, w))?,
        Response::Reply(_)
    ));
    assert_eq!(reg.visible_interfaces(NS).count(), 1);
    router.socket_closed::<Profile, Vec<u8>>(&mut reg, transport(NS, nz(5)?, 0).context.socket);
    assert_eq!(reg.visible_interfaces(NS).count(), 1);
    router.socket_closed::<Profile, Vec<u8>>(&mut reg, t.context.socket);
    assert_eq!(reg.visible_interfaces(NS).count(), 0);
    router.close_registration();
    for id in [a, b] {
        check(router.close::<Profile, Vec<u8>>(&mut reg, id))?;
        let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, id))?;
    }
    assert!(router.empty());
    Ok(())
}
#[test]
fn failed_creation_and_retirement_join_original_work() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let id = add(&mut reg, &mut router, NS, nz(2)?)?;
    check(router.with_live(&mut reg, id, |f, _| f.fail_next()))?;
    let t = transport(NS, NS, 0);
    let bytes = create(id, false)?;
    let w = work(check(dispatch(&mut reg, &mut router, t, &bytes))?)?;
    assert_eq!(complete(&mut reg, &mut router, w), Err(Error::NO_DEVICE));
    assert_eq!(reg.visible_interfaces(NS).count(), 0);
    let w = work(check(dispatch(&mut reg, &mut router, t, &bytes))?)?;
    assert_eq!(
        dispatch(&mut reg, &mut router, t, &bytes).err(),
        Some(Error::BUSY)
    );
    check(router.close::<Profile, Vec<u8>>(&mut reg, id))?;
    assert_eq!(
        router.retire::<Profile, Vec<u8>>(&mut reg, id).err(),
        Some(Error::BUSY)
    );
    let ticket = w.ticket;
    assert_eq!(complete(&mut reg, &mut router, w), Err(Error::NO_DEVICE));
    let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, id))?;
    let mut duplicate = None;
    assert_eq!(
        router.complete::<Profile, Vec<u8>>(
            &mut reg,
            ticket,
            &mut duplicate,
            Encoding::new(&mut [0; 4096], 0, false)
        ),
        Err(Error::STALE)
    );
    assert!(router.empty());
    Ok(())
}
#[test]
fn dump_commit_and_inventory_generation() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let id = add(&mut reg, &mut router, NS, nz(2)?)?;
    let bytes = request(u::NL80211_CMD_GET_WIPHY, |a| {
        a.flag(u::NL80211_ATTR_SPLIT_WIPHY_DUMP)
    })?;
    let (mut cursor, _) = check(router.start_dump::<Profile, Vec<u8>>(
        &reg,
        transport(NS, NS, 0x300),
        &bytes,
        &mut [0; INDEX_LEN],
        &fallback,
    ))?;
    let original = cursor;
    assert_eq!(
        router.next_dump::<Profile, Vec<u8>>(
            &reg,
            &mut cursor,
            0,
            Encoding::new(&mut [0; 4096], 0, false),
            |_| Err(Error::MESSAGE_SIZE)
        ),
        Err(Error::MESSAGE_SIZE)
    );
    assert_eq!(cursor, original);
    check(router.with_live(&mut reg, id, |_, _| ()))?;
    assert_eq!(
        check(router.next_dump::<Profile, Vec<u8>>(
            &reg,
            &mut cursor,
            0,
            Encoding::new(&mut [0; 4096], 0, false),
            |_| Ok(())
        ))?,
        DumpProgress::Record
    );
    let w = work(check(dispatch(
        &mut reg,
        &mut router,
        transport(NS, NS, 0),
        &create(id, false)?,
    ))?)?;
    check(complete(&mut reg, &mut router, w))?;
    assert_eq!(
        check(router.next_dump::<Profile, Vec<u8>>(
            &reg,
            &mut cursor,
            0,
            Encoding::new(&mut [0; 4096], 0, false),
            |_| Ok(())
        ))?,
        DumpProgress::Interrupted
    );
    Ok(())
}

#[test]
fn event_receipt_survives_frontend_closure() -> Test {
    use wireless_cfg80211::{
        dispatch::replies::{Destination, Event},
        nl80211::Multicast,
        runtime::production::EventPhase,
    };
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let id = add(&mut reg, &mut router, NS, nz(2)?)?;
    let mut output = [0; 4096];
    let mut pending = Some(check(router.reserve_event(
        &mut reg,
        id,
        EventPhase::Live,
        Encoding::new(&mut output, 0, false),
        |_, _, _| {
            Ok((
                Event {
                    length: 0,
                    destination: Destination::Multicast(NS, Multicast::Config),
                },
                Box::new(71u32),
            ))
        },
    ))?);
    check(router.close::<Profile, Vec<u8>>(&mut reg, id))?;
    assert_eq!(
        router.retire::<Profile, Vec<u8>>(&mut reg, id).err(),
        Some(Error::BUSY)
    );
    let (_, mut other) = init()?;
    assert_eq!(
        other.finish_event(&mut reg, &mut pending, |_, _, _| ()),
        Err(Error::STALE)
    );
    assert!(pending.is_some());
    let receipt = check(router.finish_event(&mut reg, &mut pending, |_, _, receipt| receipt))?;
    assert_eq!(*receipt, 71);
    assert!(pending.is_none());
    let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, id))?;
    assert!(router.empty());
    Ok(())
}
