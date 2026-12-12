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
            DeviceSlot, DispatchResult, Dispatched, DumpProgress, Input, Phase, Response, Router,
            WorkSlot,
        },
    },
};
type Test<T = ()> = Result<T, String>;
type Inventory =
    Authority<Profile, [Option<Wiphy<Profile>>; 4], [Option<Interface>; 8], [Option<Link>; 15]>;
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
        [const { None }; 15],
    ))?;
    let mut global = Device::new(NS);
    global.set_domain(
        *b"00",
        wireless_cfg80211::dispatch::replies::RegScope::Global { cell_hint: false },
    );
    let router = check(Router::new(
        NS,
        global,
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
    let id = check(router.reserve(reg, ns, Profile(radio, None), Device::new(radio)))?;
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
        DispatchResult::Execute(w) => Ok(w),
        DispatchResult::Respond(r) => Err(format!("unexpected response: {r:?}")),
        DispatchResult::Rename(ticket) => Err(format!("unexpected rename: {ticket:?}")),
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
fn terminal_routing_retains_original_owner_on_missing_or_private_device() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let radio = nz(2)?;
    let id = check(router.reserve(&mut reg, NS, Profile(radio, None), Device::new(radio)))?;
    assert_eq!(
        check(router.inspect_retained(id, |_, phase| phase))?,
        Phase::Reserved
    );
    let packet = Box::new([1u8, 2, 3]);
    let allocation = core::ptr::from_ref(packet.as_ref());
    let rejected = router
        .with_terminal_owned(&mut reg, id, packet, |_, _, _| ())
        .err()
        .ok_or("private device accepted terminal owner")?;
    assert_eq!(rejected.0, Error::NO_DEVICE);
    assert_eq!(core::ptr::from_ref(rejected.1.as_ref()), allocation);

    check(router.publish(&mut reg, id))?;
    assert_eq!(
        check(router.inspect_retained(id, |_, phase| phase))?,
        Phase::Live
    );
    check(router.close::<Profile, Vec<u8>>(&mut reg, id))?;
    assert_eq!(
        check(router.inspect_retained(id, |_, phase| phase))?,
        Phase::Closing
    );
    let rejected = router
        .with_live_owned(&mut reg, id, rejected.1, |_, _, _| ())
        .err()
        .ok_or("closed device accepted live owner")?;
    assert_eq!(rejected.0, Error::NO_DEVICE);
    assert_eq!(core::ptr::from_ref(rejected.1.as_ref()), allocation);
    router.close_registration();
    let packet = check(router.with_terminal_owned(&mut reg, id, rejected.1, |_, _, owner| owner))?;
    assert_eq!(core::ptr::from_ref(packet.as_ref()), allocation);
    let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, id))?;

    assert_eq!(
        router.inspect_retained(id, |_, phase| phase),
        Err(Error::STALE)
    );
    let rejected = router
        .with_terminal_owned(&mut reg, id, packet, |_, _, _| ())
        .err()
        .ok_or("retired device accepted terminal owner")?;
    assert_eq!(core::ptr::from_ref(rejected.1.as_ref()), allocation);
    assert_eq!(*rejected.1, [1, 2, 3]);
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
    assert_eq!(router.commands_pending(id), Err(Error::BUSY));
    check(router.close::<Profile, Vec<u8>>(&mut reg, id))?;
    assert!(check(router.commands_pending(id))?);
    assert_eq!(
        router.retire::<Profile, Vec<u8>>(&mut reg, id).err(),
        Some(Error::BUSY)
    );
    let ticket = w.ticket;
    assert_eq!(complete(&mut reg, &mut router, w), Err(Error::NO_DEVICE));
    assert!(!check(router.commands_pending(id))?);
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
    check(router.unpause(&reg, pause))?;
    assert_eq!(router.unpause(&reg, pause), Err(Error::STALE));
    check(router.with_live(&mut reg, a, |_, _| ()))?;
    check(router.close::<Profile, Vec<u8>>(&mut reg, a))?;
    let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, a))?;
    assert!(router.empty());
    Ok(())
}

#[test]
fn pause_is_per_device_and_retirement_supersedes_original_receipt() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let a = add(&mut reg, &mut router, NS, nz(2)?)?;
    let b = add(&mut reg, &mut router, NS, nz(3)?)?;
    let t = transport(NS, NS, 0);
    let w = work(check(dispatch(
        &mut reg,
        &mut router,
        t,
        &create(a, false)?,
    ))?)?;
    assert_eq!(router.pause(&reg, a), Err(Error::BUSY));
    let pause_b = check(router.pause(&reg, b))?;
    check(complete(&mut reg, &mut router, w))?;
    check(router.unpause(&reg, pause_b))?;
    let pause = check(router.pause(&reg, a))?;
    assert_eq!(router.unpause(&reg, pause_b), Err(Error::STALE));
    let w = work(check(dispatch(
        &mut reg,
        &mut router,
        t,
        &create(b, false)?,
    ))?)?;
    check(complete(&mut reg, &mut router, w))?;
    check(router.unpause(&reg, pause))?;
    assert_eq!(reg.visible_interfaces(NS).count(), 2);

    let next = check(router.pause(&reg, a))?;
    assert_ne!(pause, next);
    assert_eq!(router.unpause(&reg, pause), Err(Error::STALE));
    check(router.close::<Profile, Vec<u8>>(&mut reg, a))?;
    assert_eq!(router.unpause(&reg, next), Err(Error::STALE));
    assert_eq!(
        check(router.inspect_retained(a, |_, phase| phase))?,
        Phase::Closing
    );
    assert_eq!(reg.visible_interfaces(NS).count(), 1);
    let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, a))?;
    check(router.close::<Profile, Vec<u8>>(&mut reg, b))?;
    let _ = check(router.retire::<Profile, Vec<u8>>(&mut reg, b))?;
    assert!(router.empty());
    Ok(())
}

#[test]
fn pause_rejects_unjoined_rename_and_channel_transaction() -> Test {
    let (mut inv, mut router) = init()?;
    let mut reg = inv.registry();
    let id = add(&mut reg, &mut router, NS, nz(2)?)?;
    let rename = check(reg.begin_rename(id, b"sleep-radio"))?.ok_or("rename receipt")?;
    assert_eq!(router.pause(&reg, id), Err(Error::BUSY));
    check(reg.finish_rename(rename, true))?;
    assert!(!reg.rename_pending(id));
    // The physical name is committed but the original notification still
    // owns the transition. A pause must not overtake that receipt.
    assert_eq!(router.pause(&reg, id), Err(Error::BUSY));
    check(reg.complete_rename_notification(rename))?;
    let change = check(reg.begin_change(id))?;
    assert_eq!(router.pause(&reg, id), Err(Error::BUSY));
    check(reg.rollback_change_restored(change))?;
    let pause = check(router.pause(&reg, id))?;
    check(router.unpause(&reg, pause))?;
    Ok(())
}
