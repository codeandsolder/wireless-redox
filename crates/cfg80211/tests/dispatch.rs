// SPDX-License-Identifier: GPL-2.0-only
use core::{
    fmt::Debug,
    num::{NonZeroU32, NonZeroU64},
};
use wireless_cfg80211::{
    dispatch::{
        self, ApState, Command, Consumer, Context, Error, InterfaceState, Limits, LinkTarget,
        Operation, Policy, Qualified, ScanChannel, Socket, Target, bss, keys, owners, replies,
        station,
    },
    inventory::{
        Authority, FrequencyRange, Generations, Interface, InterfaceId, InterfaceRegistration,
        Link, Profile, Radio, Registry, Selector, Wiphy, WiphyId,
        capability::{Common, Role},
    },
    nl80211::{
        Attributes, Error as WireError, Multicast,
        decoder::{Features, INDEX_LEN, NESTED},
        uapi as u,
    },
};

const NS: NonZeroU64 = NonZeroU64::MIN;
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const PEER: [u8; 6] = [2, 0, 0, 0, 0, 2];
const FREQUENCIES: [FrequencyRange; 2] = [
    FrequencyRange {
        low: 2_400_000,
        high: 2_500_000,
    },
    FrequencyRange {
        low: 5_000_000,
        high: 5_900_000,
    },
];
const COMMON: Common = Common {
    roles: Role::Station.bit() | Role::Ap.bit(),
    features: 0,
    extended: [0; 4],
    mlo_roles: Role::Station.bit() | Role::Ap.bit(),
    max_links: 2,
    netns: true,
};
const RADIO: [Radio<'static>; 1] = [Radio {
    id: NS,
    common: COMMON,
    frequencies: &FREQUENCIES,
    combinations: &[],
}];
const PROFILE: Profile<'static> = Profile {
    radios: &RADIO,
    software_roles: 0,
    combinations: &[],
};
const CIPHERS: [u32; 3] = [0x000f_ac04, 0x000f_ac08, 0x000f_ac06];
const AKMS: [u32; 2] = [0x000f_ac02, 0x000f_ac08];
type TestAuthority = Authority<
    Profile<'static>,
    Vec<Option<Wiphy<Profile<'static>>>>,
    Vec<Option<Interface>>,
    Vec<Option<Link>>,
>;
type TestResult<T = ()> = Result<T, String>;

fn checked<T, E: Debug>(r: Result<T, E>) -> TestResult<T> {
    r.map_err(|e| format!("{e:?}"))
}
fn authority() -> TestResult<TestAuthority> {
    checked(Authority::new(
        Generations::default(),
        (0..4).map(|_| None).collect(),
        (0..8).map(|_| None).collect(),
        (0..16).map(|_| None).collect(),
    ))
}
fn wiphy(registry: &mut Registry<'_, Profile<'static>>) -> TestResult<WiphyId> {
    let id = checked(registry.reserve_wiphy(NS, PROFILE))?;
    checked(registry.publish_wiphy(id))?;
    Ok(id)
}
fn setup(registry: &mut Registry<'_, Profile<'static>>, role: Role) -> TestResult<Target> {
    let wiphy = wiphy(registry)?;
    let id = checked(registry.reserve_interface(
        wiphy,
        InterfaceRegistration {
            role,
            address: MAC,
            radio: NS,
        },
    ))?;
    checked(registry.bind_ifindex(NS, id, NonZeroU32::MIN))?;
    checked(registry.publish_interface(id))?;
    let active = checked(registry.start(id))?;
    checked(registry.publish_start(active))?;
    Ok(Target {
        interface: checked(registry.resolve(
            NS,
            Selector {
                wdev: Some(id.wire().get()),
                ..Selector::default()
            },
        ))?,
        activation: Some(active),
    })
}
const fn context() -> Context {
    Context {
        socket: Socket {
            namespace: NS,
            incarnation: NS,
            port: NonZeroU32::MIN,
        },
        namespace_admin: true,
        global_admin: true,
    }
}
fn message(
    cmd: u8,
    fill: impl FnOnce(&mut Attributes<'_>) -> Result<(), WireError>,
) -> TestResult<Vec<u8>> {
    let mut buffer = vec![0; 4096];
    buffer[0] = cmd;
    buffer[1] = 1;
    let mut attrs = Attributes::new(&mut buffer[4..]);
    checked(fill(&mut attrs))?;
    let len = attrs.len() + 4;
    buffer.truncate(len);
    Ok(buffer)
}

#[derive(Debug)]
struct Frontend {
    scan: owners::ScanLane<Vec<Vec<u8>>>,
    state: InterfaceState,
    ap: ApState,
}
impl Frontend {
    const fn new(wiphy: WiphyId) -> Self {
        Self {
            scan: owners::ScanLane::new(wiphy),
            state: InterfaceState {
                connected: false,
                connection_owner: None,
                ibss_joined: false,
            },
            ap: ApState::Idle,
        }
    }
}
impl Policy for Frontend {
    fn discovery_netdev(
        &self,
        namespace: NonZeroU64,
        ifindex: NonZeroU32,
    ) -> dispatch::DiscoveryNetdev {
        if namespace == NS && ifindex == NonZeroU32::MIN {
            dispatch::DiscoveryNetdev::Wireless(0)
        } else {
            dispatch::DiscoveryNetdev::Missing
        }
    }
    fn supports(&self, _: Option<WiphyId>, command: u8) -> bool {
        dispatch::operations::implemented(command)
    }
    fn management_types(&self, _: WiphyId, role: Role) -> Option<dispatch::management::Types> {
        match role {
            Role::Ap => Some(dispatch::management::Types {
                tx: 0xffff,
                rx: 0x3c15,
            }),
            Role::Station => Some(dispatch::management::Types {
                tx: 1 << 13,
                rx: (1 << 11) | (1 << 13),
            }),
            _ => None,
        }
    }
    fn limits(&self, _: WiphyId) -> Limits<'_> {
        Limits {
            scan_ssids: 4,
            scan_ie_bytes: 256,
            ciphers: &CIPHERS,
            akms: &AKMS,
            scan_flags: (1 << 3) | (1 << 13),
            features: Qualified::EXTENDED_KEY_ID.union(Qualified::CONTROL_PORT_NL),
            auth_mask: 0x3ff,
            connect_auth_mask: 1,
            ap_auth_mask: 1,
        }
    }
    fn interface_state(&self, _: InterfaceId) -> InterfaceState {
        self.state
    }
    fn ap_state(&self, _: Target, _: LinkTarget) -> ApState {
        self.ap
    }
    fn scan_busy(&self, _: WiphyId) -> bool {
        self.scan.busy()
    }
    fn scan_channel(&self, _: InterfaceId, frequency_khz: u32) -> ScanChannel {
        match frequency_khz {
            2_412_000 | 5_180_000 => ScanChannel::Available,
            2_437_000 => ScanChannel::Disabled,
            _ => ScanChannel::Unknown,
        }
    }
    fn scan_frequencies(&self, _: WiphyId) -> impl Iterator<Item = u32> + '_ {
        [2_412_000, 2_437_000, 5_180_000].into_iter()
    }
}
impl Consumer<Profile<'static>> for Frontend {
    type Accepted = wireless_cfg80211::scan::Ticket;
    fn accept(
        &mut self,
        registry: &mut Registry<'_, Profile<'static>>,
        command: Command<'_>,
    ) -> dispatch::Result<Self::Accepted> {
        let Operation::TriggerScan(request) = command.operation else {
            return Err(Error::UNSUPPORTED);
        };
        let owned = request.ssids().map(<[u8]>::to_vec).collect();
        self.scan
            .begin(registry, command.context.socket, request.target, owned)
            .map_err(|(e, _)| e)
    }
}
fn prepare<'a>(
    ctx: Context,
    msg: &'a [u8],
    flags: u16,
    registry: &Registry<'_, Profile<'static>>,
    frontend: &Frontend,
) -> dispatch::Result<Command<'a>> {
    dispatch::prepare(
        ctx,
        Features::default(),
        msg,
        flags,
        &mut [0; INDEX_LEN],
        registry,
        frontend,
    )
}
fn error(result: dispatch::Result<Command<'_>>) -> Option<i32> {
    result.err().map(Error::linux)
}
fn index(attrs: &mut Attributes<'_>) -> Result<(), WireError> {
    attrs.u32(u::NL80211_ATTR_IFINDEX, 1)
}

#[test]
fn discovery_and_scan_transcript() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let mut frontend = Frontend::new(target.id().wiphy());
    let ctx = context();
    let dump = message(u::NL80211_CMD_GET_WIPHY, |a| {
        a.flag(u::NL80211_ATTR_SPLIT_WIPHY_DUMP)
    })?;
    assert!(matches!(
        checked(prepare(ctx, &dump, 0x300, &registry, &frontend))?.operation,
        Operation::DumpWiphy {
            split: true,
            filter: dispatch::DumpFilter::All
        }
    ));
    let trigger = message(u::NL80211_CMD_TRIGGER_SCAN, |a| {
        index(a)?;
        a.nest(u::NL80211_ATTR_SCAN_SSIDS, |ssids| {
            ssids.push(1, b"")?;
            ssids.push(2, b"test")
        })?;
        a.nest(u::NL80211_ATTR_SCAN_FREQUENCIES, |f| {
            f.u32(1, 2412)?;
            f.u32(2, 2437)?;
            f.u32(3, 5180)
        })
    })?;
    let Operation::TriggerScan(scan) =
        checked(prepare(ctx, &trigger, 0, &registry, &frontend))?.operation
    else {
        return Err("scan".into());
    };
    assert_eq!(
        scan.frequencies(&frontend).collect::<Vec<_>>(),
        [2_412_000, 5_180_000]
    );
    assert_eq!(scan.ssids().collect::<Vec<_>>(), [&b""[..], &b"test"[..]]);
    assert!(!scan.passive());
    let ticket = checked(dispatch::dispatch(
        ctx,
        Features::default(),
        &trigger,
        0,
        &mut [0; INDEX_LEN],
        &mut registry,
        &mut frontend,
    ))?;
    assert_eq!(
        error(prepare(ctx, &trigger, 0, &registry, &frontend)),
        Some(-16)
    );
    let abort = message(u::NL80211_CMD_ABORT_SCAN, index)?;
    let Operation::AbortScan(abort_target) =
        checked(prepare(ctx, &abort, 0, &registry, &frontend))?.operation
    else {
        return Err("abort".into());
    };
    assert_eq!(checked(frontend.scan.abort(abort_target))?, Some(ticket));
    assert_eq!(checked(frontend.scan.abort(abort_target))?, None);
    assert!(!frontend.scan.running(ticket));
    checked(frontend.scan.complete(ticket, false))?;
    assert_eq!(
        error(prepare(ctx, &trigger, 0, &registry, &frontend)),
        Some(-16)
    );
    let pending = frontend.scan.pending().ok_or("pending")?;
    assert!(pending.completion.aborted);
    let mut buffer = [0; 512];
    let report = replies::ScanInfo {
        interface: target.interface,
        namespace: NS,
        ssids: &[b"", b"test"],
        frequencies: &[2_412_000, 5_180_000],
        ies: &[],
        flags: 0,
    };
    let event = checked(report.event(
        replies::ScanEvent::Aborted,
        replies::Encoding::new(&mut buffer, 0, false),
    ))?;
    assert_eq!(buffer[0], u::NL80211_CMD_SCAN_ABORTED);
    assert_eq!(
        event.destination,
        replies::Destination::Multicast(NS, Multicast::Scan)
    );
    let completion = checked(frontend.scan.notified(ticket))?;
    assert_eq!(completion.request, [Vec::new(), b"test".to_vec()]);
    assert!(!frontend.scan.busy());
    assert_eq!(frontend.scan.complete(ticket, false), Err(Error::STALE));
    passive_scan(&registry, &frontend, ctx)?;
    Ok(())
}

fn passive_scan(
    registry: &Registry<'_, Profile<'static>>,
    frontend: &Frontend,
    ctx: Context,
) -> TestResult {
    let passive = message(u::NL80211_CMD_TRIGGER_SCAN, index)?;
    let Operation::TriggerScan(scan) =
        checked(prepare(ctx, &passive, 0, registry, frontend))?.operation
    else {
        return Err("passive".into());
    };
    assert!(scan.passive());
    let invalid = message(u::NL80211_CMD_TRIGGER_SCAN, |a| {
        index(a)?;
        a.nest(u::NL80211_ATTR_SCAN_FREQUENCIES, |f| f.u32(1, 1234))
    })?;
    assert_eq!(
        error(prepare(ctx, &invalid, 0, registry, frontend)),
        Some(-22)
    );
    Ok(())
}

#[test]
fn privilege_and_original_registration() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let ctx = context();
    let unauth = Context {
        namespace_admin: false,
        global_admin: false,
        ..ctx
    };
    let malformed = message(u::NL80211_CMD_TRIGGER_SCAN, |a| {
        a.push(u::NL80211_ATTR_IFINDEX, &[0])
    })?;
    assert_eq!(
        error(prepare(unauth, &malformed, 0, &registry, &frontend)),
        Some(-1)
    );
    let get = message(u::NL80211_CMD_GET_INTERFACE, index)?;
    assert!(
        matches!(checked(prepare(unauth,&get,0,&registry,&frontend))?.operation,Operation::GetInterface(t) if t==target)
    );
    let foreign = Context {
        socket: Socket {
            namespace: NonZeroU64::new(2).ok_or("ns")?,
            ..ctx.socket
        },
        ..ctx
    };
    assert_eq!(
        error(prepare(foreign, &get, 0, &registry, &frontend)),
        Some(-19)
    );
    let conflict = message(u::NL80211_CMD_GET_INTERFACE, |a| {
        index(a)?;
        a.u64(
            u::NL80211_ATTR_WDEV,
            target.id().wire().get() + 1,
            u::NL80211_ATTR_PAD,
            false,
        )
    })?;
    assert_eq!(
        error(prepare(ctx, &conflict, 0, &registry, &frontend)),
        Some(-19)
    );
    let old = target.activation.ok_or("active")?;
    checked(registry.stop(old))?;
    checked(registry.stopped_drained(old))?;
    let trigger = message(u::NL80211_CMD_TRIGGER_SCAN, index)?;
    assert_eq!(
        error(prepare(ctx, &trigger, 0, &registry, &frontend)),
        Some(-100)
    );
    let new = checked(registry.start(target.id()))?;
    checked(registry.publish_start(new))?;
    assert_ne!(old, new);
    assert!(owners::link(&registry, ctx.socket, target, LinkTarget::Legacy).is_err());
    Ok(())
}

#[test]
fn key_operations_and_owner_checks() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let mut frontend = Frontend::new(target.id().wiphy());
    let ctx = context();
    let get = message(u::NL80211_CMD_GET_KEY, index)?;
    assert!(matches!(
        checked(prepare(ctx, &get, 0, &registry, &frontend))?.operation,
        Operation::Key(keys::Key {
            index: 0,
            action: keys::Action::Get,
            ..
        })
    ));
    let install = message(u::NL80211_CMD_NEW_KEY, |a| {
        index(a)?;
        a.push(u::NL80211_ATTR_MAC, &PEER)?;
        a.nest(u::NL80211_ATTR_KEY, |k| {
            k.u8(u::NL80211_KEY_IDX, 1)?;
            k.u32(u::NL80211_KEY_CIPHER, 0x000f_ac04)?;
            k.push(u::NL80211_KEY_DATA, &[0x42; 16])?;
            k.u8(u::NL80211_KEY_MODE, 1)
        })
    })?;
    assert_eq!(
        error(prepare(ctx, &install, 0, &registry, &frontend)),
        Some(-67)
    );
    frontend.state.connected = true;
    let result = checked(prepare(ctx, &install, 0, &registry, &frontend))?;
    let Operation::Key(key) = result.operation else {
        return Err("key".into());
    };
    assert_eq!(key.scope, keys::Scope::Pairwise(PEER));
    let keys::Action::Install(key) = key.action else {
        return Err("install".into());
    };
    assert_eq!(key.material.bytes(), &[0x42; 16]);
    assert!(key.receive_only);
    assert!(!format!("{key:?}").contains("66, 66"));
    let disconnect = message(u::NL80211_CMD_DISCONNECT, index)?;
    frontend.state.connection_owner = Some(ctx.socket);
    let recycled = Context {
        socket: Socket {
            incarnation: NonZeroU64::new(2).ok_or("incarnation")?,
            ..ctx.socket
        },
        ..ctx
    };
    assert_eq!(
        error(prepare(recycled, &disconnect, 0, &registry, &frontend)),
        Some(-1)
    );
    assert!(matches!(
        checked(prepare(ctx, &disconnect, 0, &registry, &frontend))?.operation,
        Operation::Disconnect(_)
    ));
    let mut reply = [0; 256];
    let state = replies::KeyState {
        interface: target.interface,
        index: 1,
        peer: Some(PEER),
        link: None,
        cipher: Some(0x000f_ac04),
        sequence: Some(&[1, 2, 3, 4, 5, 6]),
    };
    let size = checked(state.encode(replies::Encoding::new(&mut reply, 0, false)))?;
    assert_eq!(reply[0], u::NL80211_CMD_NEW_KEY);
    assert!(size > 4);
    Ok(())
}

fn advertisement(peer: [u8; 6], name: &[u8], probe: bool) -> TestResult<Vec<u8>> {
    let mut frame = vec![0; 36];
    frame[0] = if probe { 0x50 } else { 0x80 };
    frame[4..10].fill(255);
    frame[10..16].copy_from_slice(&peer);
    frame[16..22].copy_from_slice(&peer);
    frame[32..34].copy_from_slice(&100u16.to_le_bytes());
    frame[34..36].copy_from_slice(&1u16.to_le_bytes());
    frame.push(0);
    frame.push(checked(u8::try_from(name.len()))?);
    frame.extend(name);
    Ok(frame)
}
const fn meta(now: u64, signal: i32) -> bss::Metadata {
    bss::Metadata {
        frequency_khz: 2_412_000,
        seen_ms: now,
        boottime_ns: Some(now * 1_000_000),
        signal_mbm: Some(signal),
        chain_dbm: [None; 8],
    }
}

#[test]
fn bss_owner_expiry_and_exact_association() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let mut slots = [bss::Slot::empty(), bss::Slot::empty()];
    let mut cache = checked(bss::Cache::new(target.id().wiphy(), &mut slots))?;
    let hidden = checked(cache.inform(advertisement(PEER, b"", false)?, meta(1, -5000)))?;
    let visible = checked(cache.inform(advertisement(PEER, b"test", true)?, meta(2, -4800)))?;
    assert_ne!(hidden.id, visible.id);
    let selection = station::BssSelection {
        ssid: b"test",
        bssid: Some(PEER),
        bssid_hint: None,
        frequency_khz: Some(2_412_000),
        frequency_hint_khz: None,
        mld: None,
        link: None,
        links: None,
    };
    let (hold, ()) = checked(cache.select(selection, 3, |_| Some(())))?;
    assert_eq!(hold.id(), visible.id);
    let view = cache.view(hold.id(), 3).ok_or("record")?;
    assert!(view.has_probe && view.beacon.is_some() && view.held);
    assert_eq!(view.hidden_beacon, Some(hidden.id));
    let mut output = [0; 512];
    let report = replies::ScanResult {
        interface: target.interface,
        generation: cache.generation(),
        bss: view,
        now_ms: 3,
        status: None,
        use_for: 1,
        cannot_use: 0,
    };
    assert!(checked(report.encode(replies::Encoding::new(&mut output, 0, false)))? > 4);
    assert_eq!(output[0], u::NL80211_CMD_NEW_SCAN_RESULTS);
    assert!(cache.expire(100_000, None).is_none());
    assert!(cache.view(hold.id(), 100_000).is_some());
    checked(cache.release(hold))?;
    assert!(cache.expire(100_000, None).is_some());
    assert!(cache.view(visible.id, 100_000).is_none());
    let replacement =
        checked(cache.inform(advertisement(PEER, b"test", true)?, meta(100_001, -5000)))?;
    assert_ne!(replacement.id, visible.id);
    assert!(cache.hold(visible.id, 100_001).is_err());
    assert!(cache.drain().is_some());
    assert!(cache.drain().is_some());
    assert!(cache.drained());
    Ok(())
}

#[test]
fn incomplete_nested_attributes_are_not_exposed_in_committed_output() -> TestResult {
    let mut output = [0; 16];
    let mut attrs = Attributes::new(&mut output);
    checked(attrs.u8(1, 2))?;
    assert_eq!(
        attrs.nest(3 | NESTED, |n| n.u64(2, 3, 0, false)),
        Err(WireError::ShortOutput)
    );
    checked(attrs.u32(4, 5))?;
    let expected = [
        5u16.to_ne_bytes().as_slice(),
        1u16.to_ne_bytes().as_slice(),
        &[2, 0, 0, 0],
        8u16.to_ne_bytes().as_slice(),
        4u16.to_ne_bytes().as_slice(),
        5u32.to_ne_bytes().as_slice(),
    ]
    .concat();
    assert_eq!(attrs.len(), expected.len());
    assert_eq!(output, expected.as_slice());
    Ok(())
}

#[test]
fn multipart_delivery_retries_without_missing_or_duplicate_records() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let mut dump = replies::Dump::new(3);
    let mut scratch = [0; 32];
    let mut delivered = Vec::new();
    let encode = |section, encoding: replies::Encoding<'_>| {
        replies::power_save(target.interface, section == 1, encoding)
    };
    // Two sections of object 2. A short encoder, rejected append, wrong
    // object and duplicate completion must never commit a record.
    for (id, offset, capacity, accept, expected) in [
        (2, 0, 4, true, Err(Error::MESSAGE_SIZE)),
        (2, 0, 32, false, Err(Error::MESSAGE_SIZE)),
        (2, 0, 32, true, Ok(12)),
        (3, 12, 32, true, Err(Error::INVALID)),
        (2, 12, 32, false, Err(Error::MESSAGE_SIZE)),
        (2, 12, 32, true, Ok(12)),
        (2, 24, 32, true, Err(Error::INVALID)),
    ] {
        let result = dump.next(
            id,
            2,
            replies::Encoding::new(&mut scratch[..capacity], offset, false),
            encode,
            |payload| {
                if !accept {
                    return Err(Error::MESSAGE_SIZE);
                }
                delivered.push(payload.to_vec());
                Ok(())
            },
        );
        assert_eq!(
            result, expected,
            "id {id}, offset {offset}, capacity {capacity}, accept {accept}"
        );
    }
    // GET_POWER_SAVE reply: command 62, NLA 93 (PS_STATE), u32 disabled/enabled.
    let expected = [0u32, 1].map(|state| {
        [
            &[62, 1, 0, 0][..],
            8u16.to_ne_bytes().as_slice(),
            93u16.to_ne_bytes().as_slice(),
            state.to_ne_bytes().as_slice(),
        ]
        .concat()
    });
    assert_eq!(delivered, expected);
    assert!(dump.interrupted(4));
    Ok(())
}

fn ap_start_message(head: &[u8]) -> TestResult<Vec<u8>> {
    message(u::NL80211_CMD_START_AP, |a| {
        index(a)?;
        a.u32(u::NL80211_ATTR_BEACON_INTERVAL, 100)?;
        a.u32(u::NL80211_ATTR_DTIM_PERIOD, 2)?;
        a.push(u::NL80211_ATTR_BEACON_HEAD, head)?;
        a.push(u::NL80211_ATTR_SSID, b"test")?;
        a.u32(u::NL80211_ATTR_WIPHY_FREQ, 5180)?;
        a.u32(u::NL80211_ATTR_CHANNEL_WIDTH, 3)?;
        a.u32(u::NL80211_ATTR_CENTER_FREQ1, 5210)
    })
}

#[test]
fn ap_start_and_channel_validation() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Ap)?;
    let mut frontend = Frontend::new(target.id().wiphy());
    let ctx = context();
    let head = advertisement(MAC, b"test", false)?;
    let start = ap_start_message(&head)?;
    let Operation::StartAp(request) =
        checked(prepare(ctx, &start, 0, &registry, &frontend))?.operation
    else {
        return Err("AP".into());
    };
    assert_eq!(request.dtim, 2);
    assert_eq!(request.interval, 100);
    assert_eq!(request.channel.ok_or("channel")?.center_khz(), 5_210_000);
    assert_eq!(request.spatial_reuse, None);
    let mut control = start.clone();
    let mut nested = [0; 16];
    let mut attrs = Attributes::new(&mut nested);
    checked(attrs.u8(u::NL80211_HE_OBSS_PD_ATTR_SR_CTRL, 4))?;
    checked(attrs.u8(u::NL80211_HE_OBSS_PD_ATTR_NON_SRG_MAX_OFFSET, 11))?;
    let len = attrs.len();
    let mut outer = [0; 20];
    let mut attrs = Attributes::new(&mut outer);
    checked(attrs.push(u::NL80211_ATTR_HE_OBSS_PD | NESTED, &nested[..len]))?;
    let len = attrs.len();
    control.extend_from_slice(&outer[..len]);
    let Operation::StartAp(request) =
        checked(prepare(ctx, &control, 0, &registry, &frontend))?.operation
    else {
        return Err("AP control".into());
    };
    assert_eq!(request.spatial_reuse.ok_or("control")?.non_srg_max(), 11);
    frontend.ap = ApState::Running;
    assert_eq!(
        error(prepare(ctx, &start, 0, &registry, &frontend)),
        Some(-114)
    );
    let stop = message(u::NL80211_CMD_STOP_AP, index)?;
    assert!(matches!(
        checked(prepare(ctx, &stop, 0, &registry, &frontend))?.operation,
        Operation::StopAp(_, LinkTarget::Legacy)
    ));
    Ok(())
}

#[test]
fn ap_beacon_rate_override_is_rejected_on_start_and_update() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Ap)?;
    let mut frontend = Frontend::new(target.id().wiphy());
    let head = advertisement(MAC, b"test", false)?;
    let mut default = ap_start_message(&head)?;

    // Pinned wpad's explicit 6 Mbps legacy rate on the 5 GHz band.
    let mut legacy = [0; 8];
    checked(Attributes::new(&mut legacy).u8(1, 12))?;
    let mut band = [0; 12];
    checked(Attributes::new(&mut band).push(1 | NESTED, &legacy))?;
    let mut rate = [0; 16];
    checked(Attributes::new(&mut rate).push(u::NL80211_ATTR_TX_RATES | NESTED, &band))?;

    for (command, state) in [
        (u::NL80211_CMD_START_AP, ApState::Idle),
        (u::NL80211_CMD_SET_BEACON, ApState::Running),
    ] {
        default[0] = command;
        frontend.ap = state;
        checked(prepare(context(), &default, 0, &registry, &frontend))?;
        let mut explicit = default.clone();
        explicit.extend(rate);
        assert_eq!(
            error(prepare(context(), &explicit, 0, &registry, &frontend)),
            Some(-95)
        );
    }
    Ok(())
}

#[test]
fn station_and_endpoint_reservations() -> TestResult {
    use wireless_ieee80211::channel::{Band, Channel};
    use wireless_mac80211::mlme::{self, topology};
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let ctx = context();
    let auth = message(u::NL80211_CMD_AUTHENTICATE, |a| {
        index(a)?;
        a.push(u::NL80211_ATTR_MAC, &PEER)?;
        a.push(u::NL80211_ATTR_SSID, b"test")?;
        a.u32(u::NL80211_ATTR_WIPHY_FREQ, 2412)?;
        a.u32(u::NL80211_ATTR_AUTH_TYPE, 0)?;
        a.flag(u::NL80211_ATTR_SOCKET_OWNER)
    })?;
    let Operation::Authenticate(request) =
        checked(prepare(ctx, &auth, 0, &registry, &frontend))?.operation
    else {
        return Err("auth".into());
    };
    let topology = checked(topology::Target::single(topology::Link {
        lifetime: NS,
        local: topology::Address::new(MAC).ok_or("local")?,
        peer: topology::Address::new(PEER).ok_or("peer")?,
        channel: Channel::from_frequency_khz(Band::Ghz2, 2_412_000).ok_or("channel")?,
    }))?;
    let mut native = mlme::Station::new(
        target.id().wire(),
        mlme::Timing {
            reports_ack: true,
            firmware_sme: false,
            driver_ms: NonZeroU32::MIN,
            external_ms: NonZeroU32::MIN,
            firmware_ms: NonZeroU32::MIN,
        },
    );
    checked(native.up())?;
    let mut slots = [bss::Slot::empty()];
    let mut cache = checked(bss::Cache::new(target.id().wiphy(), &mut slots))?;
    checked(cache.inform(advertisement(PEER, b"test", false)?, meta(0, -5000)))?;
    let (hold, ()) = checked(cache.select(request.bss, 0, |_| Some(())))?;
    let (binding, _effect) = checked(owners::connect(
        &registry,
        ctx.socket,
        &mut native,
        &request,
        &owners::Selected {
            bss: &hold,
            topology,
            peer: NS,
            authentication: mlme::AuthOwner::Open,
        },
        0,
    ))?;
    assert_eq!(native.current(), Some(binding.id()));
    assert_eq!(
        native.request(binding.id()).ok_or("request")?.ssid.bytes(),
        b"test"
    );
    let mut queue = checked(wireless_cfg80211::endpoint::Queue::new(
        target.id().wire(),
        [None],
    ))?;
    checked(queue.up())?;
    let _activation = checked(queue.prepare_activation(binding.id()))?.commit();
    let recycled = Socket {
        incarnation: NonZeroU64::new(2).ok_or("socket")?,
        ..ctx.socket
    };
    assert_eq!(
        owners::enqueue_station(&registry, recycled, target, &binding, &mut queue, 10),
        Err((Error::PERMISSION, 10))
    );
    checked(owners::enqueue_station(
        &registry, ctx.socket, target, &binding, &mut queue, 20,
    ))?;
    assert_eq!(
        owners::enqueue_station(&registry, ctx.socket, target, &binding, &mut queue, 30),
        Err((Error::BUSY, 30))
    );
    queue.deactivate();
    let packet = queue.discard().ok_or("packet")?;
    assert_eq!(packet.into_parts().1, 20);
    assert!(queue.drained());
    Ok(())
}

#[test]
fn native_key_reservation_and_removal() -> TestResult {
    use wireless_mac80211::rx_security::{self, Keys, Scope};
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let mut frontend = Frontend::new(target.id().wiphy());
    frontend.state.connected = true;
    let ctx = context();
    let msg = message(u::NL80211_CMD_NEW_KEY, |a| {
        index(a)?;
        a.push(u::NL80211_ATTR_MAC, &PEER)?;
        a.u8(u::NL80211_ATTR_KEY_IDX, 0)?;
        a.u32(u::NL80211_ATTR_KEY_CIPHER, 0x000f_ac04)?;
        a.push(u::NL80211_ATTR_KEY_DATA, &[0x42; 16])
    })?;
    let Operation::Key(key) = checked(prepare(ctx, &msg, 0, &registry, &frontend))?.operation
    else {
        return Err("key".into());
    };
    let keys::Action::Install(request) = key.action else {
        return Err("install".into());
    };
    let scope = Scope::Pairwise { peer: NS };
    let mut table = Keys::new(scope, false);
    let mut proposed = Some([0x41; 16]);
    let mut retired = None;
    assert_eq!(
        owners::stage_data_key(
            &mut table,
            scope,
            key.index,
            request,
            &mut proposed,
            &mut retired
        ),
        Err(Error::INVALID)
    );
    assert_eq!(proposed, Some([0x41; 16]));
    proposed = Some([0x42; 16]);
    let rx_security::Install::Program(op) = checked(owners::stage_data_key(
        &mut table,
        scope,
        key.index,
        request,
        &mut proposed,
        &mut retired,
    ))?
    else {
        return Err("program".into());
    };
    assert!(proposed.is_none());
    checked(table.finish_install(op, rx_security::Outcome::Accepted))?;
    assert_eq!(table.live(key.index), Some(op.identity()));
    let removal = checked(owners::remove_key(&mut table, op.identity()))?;
    checked(table.finish_remove(removal, rx_security::Outcome::Accepted))?;
    assert!(table.live(key.index).is_none());
    Ok(())
}

fn station_auth_message(auth: u32, data: Option<&[u8]>, local: bool) -> TestResult<Vec<u8>> {
    message(u::NL80211_CMD_AUTHENTICATE, |a| {
        index(a)?;
        a.push(u::NL80211_ATTR_MAC, &PEER)?;
        a.push(u::NL80211_ATTR_SSID, b"test")?;
        a.u32(u::NL80211_ATTR_WIPHY_FREQ, 2412)?;
        a.u32(u::NL80211_ATTR_AUTH_TYPE, auth)?;
        a.push(u::NL80211_ATTR_IE, &[221, 2, 1, 2])?;
        if let Some(data) = data {
            a.push(u::NL80211_ATTR_AUTH_DATA, data)?;
        }
        if local {
            a.flag(u::NL80211_ATTR_LOCAL_STATE_CHANGE)?;
        }
        Ok(())
    })
}

fn station_request<'a>(
    ctx: Context,
    msg: &'a [u8],
    registry: &Registry<'_, Profile<'static>>,
    frontend: &Frontend,
) -> TestResult<station::Connect<'a>> {
    match checked(prepare(ctx, msg, 0, registry, frontend))?.operation {
        Operation::Authenticate(request)
        | Operation::Associate(request)
        | Operation::Connect(request) => Ok(request),
        _ => Err("expected station operation".into()),
    }
}

#[test]
fn split_authentication_uapi_original_fields() -> TestResult {
    use wireless_mac80211::mlme::policy::Algorithm;
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let mut frontend = Frontend::new(target.id().wiphy());
    let ctx = context();
    let payload = [3, 0, 126, 0, 0, 0, 0x42, 0x51];
    for (uapi, wire) in [
        (0, 0),
        (1, 1),
        (2, 2),
        (3, 128),
        (4, 3),
        (5, 4),
        (6, 5),
        (7, 6),
        (8, 9),
        (9, 8),
    ] {
        let data = (uapi >= 4).then_some(payload.as_slice());
        let msg = station_auth_message(uapi, data, false)?;
        let request = station_request(ctx, &msg, &registry, &frontend)?;
        let auth = checked(request.authentication())?;
        assert_eq!(auth.algorithm, Algorithm::from_wire(wire));
        assert_eq!(auth.data, data.map_or(&[][..], |bytes| &bytes[4..]));
        assert_eq!(request.ies, &[221, 2, 1, 2]);
        let fields = if matches!(uapi, 4 | 8 | 9) {
            (3, 126)
        } else {
            (1, 0)
        };
        assert_eq!((auth.transaction, auth.status), fields);
    }
    let short = station_auth_message(4, Some(&[1, 0, 0]), false)?;
    assert_eq!(
        error(prepare(ctx, &short, 0, &registry, &frontend)),
        Some(Error::RANGE.linux())
    );
    let missing = station_auth_message(4, None, false)?;
    assert_eq!(
        error(prepare(ctx, &missing, 0, &registry, &frontend)),
        Some(Error::INVALID.linux())
    );
    let foreign = Socket {
        incarnation: NonZeroU64::new(8).ok_or("socket")?,
        ..ctx.socket
    };
    frontend.state.connection_owner = Some(foreign);
    let local = station_auth_message(4, Some(&[1, 0, 0, 0]), true)?;
    assert!(
        matches!(checked(prepare(ctx, &local, 0, &registry, &frontend))?.operation, Operation::AuthenticateLocal(t) if t == target)
    );
    Ok(())
}

fn station_topology() -> TestResult<wireless_mac80211::mlme::topology::Target> {
    use wireless_ieee80211::channel::{Band, Channel};
    use wireless_mac80211::mlme::topology;
    checked(topology::Target::single(topology::Link {
        lifetime: NS,
        local: topology::Address::new(MAC).ok_or("local")?,
        peer: topology::Address::new(PEER).ok_or("peer")?,
        channel: Channel::from_frequency_khz(Band::Ghz2, 2_412_000).ok_or("channel")?,
    }))
}

fn native_station(target: Target) -> TestResult<wireless_mac80211::mlme::Station> {
    use wireless_mac80211::mlme;
    let ms = NonZeroU32::new(1000).ok_or("timeout")?;
    let mut native = mlme::Station::new(
        target.id().wire(),
        mlme::Timing {
            reports_ack: true,
            firmware_sme: false,
            driver_ms: ms,
            external_ms: ms,
            firmware_ms: ms,
        },
    );
    checked(native.up())?;
    Ok(native)
}

fn auth_response(
    native: &mut wireless_mac80211::mlme::Station,
    id: wireless_mac80211::mlme::ConnectionId,
    transaction: u16,
    now: u64,
) -> TestResult<wireless_mac80211::mlme::Effect> {
    use wireless_ieee80211::{frame::Frame, management::Header};
    use wireless_mac80211::{
        mlme::{self, topology::Scratch, wire},
        pmf::Admitted,
    };
    let mut bytes = [0; 31];
    checked(wire::write_header(&mut bytes, 11, PEER, MAC))?;
    bytes[16..22].copy_from_slice(&PEER);
    let auth = wire::Auth {
        algorithm: mlme::policy::Algorithm::SAE,
        transaction,
        status: 0,
        data: &[9],
    };
    checked(auth.write(&mut bytes[24..]))?;
    let frame = checked(Frame::parse(&bytes))?;
    checked(native.receive(
        mlme::RxLink {
            connection: id,
            lifetime: NS,
            id: 0,
        },
        &Admitted {
            header: checked(Header::parse(frame))?,
            wire_header: &bytes[..24],
            body: &bytes[24..],
            proof: None,
        },
        &mut Scratch {
            multi_link: &mut [0; 128],
            profile: &mut [0; 128],
        },
        now,
    ))
}

fn station_assoc_message(socket_owner: bool) -> TestResult<Vec<u8>> {
    message(u::NL80211_CMD_ASSOCIATE, |a| {
        index(a)?;
        a.push(u::NL80211_ATTR_MAC, &PEER)?;
        a.push(u::NL80211_ATTR_SSID, b"test")?;
        a.u32(u::NL80211_ATTR_WIPHY_FREQ, 2412)?;
        a.flag(u::NL80211_ATTR_CONTROL_PORT)?;
        if socket_owner {
            a.flag(u::NL80211_ATTR_SOCKET_OWNER)?;
        }
        Ok(())
    })
}

fn start_split(
    registry: &Registry<'_, Profile<'static>>,
    native: &mut wireless_mac80211::mlme::Station,
    request: &station::Connect<'_>,
    selected: &owners::Selected<'_>,
) -> TestResult<(owners::ConnectionBinding, wireless_mac80211::mlme::Ticket)> {
    use wireless_mac80211::mlme::{self, Work};
    let ctx = context();
    let (binding, effect) = checked(owners::connect(
        registry, ctx.socket, native, request, selected, 0,
    ))?;
    assert_eq!(binding.exchange_owner(), Some(ctx.socket));
    assert_eq!(binding.socket_owner(), None);
    assert_eq!(binding.bss(), selected.bss.id());
    let Work::Prepare(prep) = effect.work else {
        return Err("prepare".into());
    };
    let Work::SplitAuthentication(exchange, mlme::policy::Algorithm::SAE) =
        checked(native.prepared(prep, true, 1))?.work
    else {
        return Err("split".into());
    };
    Ok((binding, exchange))
}

fn split_dispatch_tx(
    registry: &Registry<'_, Profile<'static>>,
    native: &mut wireless_mac80211::mlme::Station,
    binding: &owners::ConnectionBinding,
    request: &station::Connect<'_>,
    selected: &owners::Selected<'_>,
    now: u64,
) -> TestResult<wireless_mac80211::mlme::Ticket> {
    use wireless_mac80211::mlme::Work;
    let Work::SendExternalAuthentication(exchange, tx) = checked(owners::continue_authentication(
        registry,
        context().socket,
        native,
        binding,
        request,
        selected,
        now,
    ))?
    .work
    else {
        return Err("TX".into());
    };
    checked(native.split_tx_arm(exchange, tx))?;
    Ok(tx)
}

fn reject_foreign_split(
    registry: &Registry<'_, Profile<'static>>,
    native: &mut wireless_mac80211::mlme::Station,
    binding: &mut owners::ConnectionBinding,
    req: &station::Connect<'_>,
    selected: &owners::Selected<'_>,
    wrong: &bss::Hold,
) -> TestResult {
    use wireless_mac80211::mlme;
    let ctx = context();
    let recycled = Socket {
        incarnation: NonZeroU64::new(2).ok_or("socket")?,
        ..ctx.socket
    };
    assert_eq!(
        owners::continue_authentication(registry, recycled, native, binding, req, selected, 2),
        Err(Error::PERMISSION)
    );
    assert_eq!(
        owners::continue_authentication(
            registry,
            ctx.socket,
            native,
            binding,
            req,
            &owners::Selected {
                bss: wrong,
                ..*selected
            },
            2
        ),
        Err(Error::INVALID)
    );
    let wrong_algorithm = station::Connect {
        auth: Some(2),
        auth_data: None,
        ..*req
    };
    assert_eq!(
        owners::continue_authentication(
            registry,
            ctx.socket,
            native,
            binding,
            &wrong_algorithm,
            selected,
            2
        ),
        Err(Error::INVALID)
    );
    let link = selected.topology.link(0).ok_or("link")?;
    let wrong_topology = checked(mlme::topology::Target::single(mlme::topology::Link {
        lifetime: recycled.incarnation,
        ..link
    }))?;
    let wrong_link = owners::Selected {
        topology: wrong_topology,
        ..*selected
    };
    assert_eq!(
        owners::continue_authentication(registry, ctx.socket, native, binding, req, &wrong_link, 2),
        Err(Error::INVALID)
    );
    let wrong_peer = owners::Selected {
        peer: recycled.incarnation,
        ..*selected
    };
    assert_eq!(
        owners::continue_authentication(registry, ctx.socket, native, binding, req, &wrong_peer, 2),
        Err(Error::INVALID)
    );
    assert_eq!(
        checked(owners::socket_closed(native, binding, recycled, 2))?,
        mlme::Effect::NONE
    );
    Ok(())
}

fn accept_split_association(
    registry: &Registry<'_, Profile<'static>>,
    native: &mut wireless_mac80211::mlme::Station,
    binding: &mut owners::ConnectionBinding,
    request: &station::Connect<'_>,
    selection: owners::AssociationTarget<'_>,
    next: wireless_mac80211::mlme::Ticket,
    socket: Socket,
) -> TestResult<wireless_mac80211::mlme::Ticket> {
    use wireless_mac80211::mlme::Work;
    let ctx = context();
    let recycled = Socket {
        incarnation: NonZeroU64::new(2).ok_or("socket")?,
        ..ctx.socket
    };
    assert_eq!(
        owners::associate(registry, recycled, native, binding, request, selection, 5),
        Err(Error::PERMISSION)
    );
    assert_eq!(
        owners::associate(registry, socket, native, binding, request, selection, 5),
        Err(Error::NOT_CONNECTED)
    );
    assert_eq!(binding.exchange_owner(), Some(ctx.socket));
    assert_eq!(binding.socket_owner(), None);
    checked(native.split_tx_status(next, true, 6))?;
    if socket != ctx.socket {
        let unowned = station::Connect {
            socket_owner: false,
            ..*request
        };
        assert_eq!(
            owners::associate(registry, socket, native, binding, &unowned, selection, 7),
            Err(Error::PERMISSION)
        );
        assert_eq!(binding.exchange_owner(), Some(ctx.socket));
    }
    let Work::MarkAuthenticated(mark) = checked(owners::associate(
        registry, socket, native, binding, request, selection, 7,
    ))?
    .work
    else {
        return Err("mark".into());
    };
    assert_eq!(binding.exchange_owner(), None);
    assert_eq!(
        binding.socket_owner(),
        request.socket_owner.then_some(socket)
    );
    if socket != ctx.socket {
        assert_eq!(
            checked(owners::socket_closed(native, binding, ctx.socket, 8))?,
            wireless_mac80211::mlme::Effect::NONE
        );
    }
    Ok(mark)
}

#[test]
fn split_sae_dispatch_socket_and_bss_binding() -> TestResult {
    use wireless_mac80211::mlme::{self, Work, policy::Algorithm};
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let ctx = context();
    let auth = station_auth_message(4, Some(&[1, 0, 0, 0, 7]), false)?;
    let req = station_request(ctx, &auth, &registry, &frontend)?;
    let confirm = station_auth_message(4, Some(&[2, 0, 0, 0, 8]), false)?;
    let cont = station_request(ctx, &confirm, &registry, &frontend)?;
    let mut slots = [bss::Slot::empty(), bss::Slot::empty()];
    let mut cache = checked(bss::Cache::new(target.id().wiphy(), &mut slots))?;
    checked(cache.inform(advertisement(PEER, b"test", false)?, meta(0, -5000)))?;
    let other = checked(cache.inform(
        advertisement([2, 0, 0, 0, 0, 3], b"test", false)?,
        meta(0, -5000),
    ))?;
    let (hold, ()) = checked(cache.select(req.bss, 0, |_| Some(())))?;
    let wrong = checked(cache.hold(other.id, 0))?;
    let selected = owners::Selected {
        bss: &hold,
        topology: station_topology()?,
        peer: NS,
        authentication: mlme::AuthOwner::External(Algorithm::SAE),
    };
    let dedicated = Socket {
        port: NonZeroU32::new(9).ok_or("port")?,
        incarnation: NonZeroU64::new(3).ok_or("socket")?,
        ..ctx.socket
    };
    for (durable, socket) in [(false, ctx.socket), (true, ctx.socket), (true, dedicated)] {
        let mut native = native_station(target)?;
        let (mut binding, exchange) = start_split(&registry, &mut native, &req, &selected)?;
        reject_foreign_split(
            &registry,
            &mut native,
            &mut binding,
            &req,
            &selected,
            &wrong,
        )?;
        let first = split_dispatch_tx(&registry, &mut native, &binding, &req, &selected, 2)?;
        assert_eq!(
            auth_response(&mut native, binding.id(), 1, 3)?.work,
            Work::ExternalFrame(exchange)
        );
        assert!(native.split_tx_status(first, true, 4).is_err());
        let next = split_dispatch_tx(&registry, &mut native, &binding, &cont, &selected, 4)?;
        assert_eq!(
            auth_response(&mut native, binding.id(), 2, 5)?.work,
            Work::ExternalFrame(exchange)
        );
        let assoc = station_assoc_message(durable)?;
        let request = station_request(Context { socket, ..ctx }, &assoc, &registry, &frontend)?;
        let selection = owners::AssociationTarget {
            bss: &hold,
            topology: &selected.topology,
        };
        let mark = accept_split_association(
            &registry,
            &mut native,
            &mut binding,
            &request,
            selection,
            next,
            socket,
        )?;
        if durable {
            assert!(matches!(
                checked(owners::socket_closed(&mut native, &mut binding, socket, 8))?.work,
                Work::Drain(_, _)
            ));
            assert!(native.authenticated(mark, true, 9).is_err());
        } else {
            assert_eq!(
                checked(owners::socket_closed(
                    &mut native,
                    &mut binding,
                    ctx.socket,
                    8
                ))?,
                mlme::Effect::NONE
            );
            assert!(matches!(
                checked(native.authenticated(mark, true, 9))?.work,
                Work::PrepareAssociation(_)
            ));
        }
    }
    close_and_rebind_split(&registry, target, &req, &selected)?;
    checked(cache.release(hold))?;
    checked(cache.release(wrong))?;
    Ok(())
}

fn station_deauth_message(local: bool, ies: &[u8]) -> TestResult<Vec<u8>> {
    message(u::NL80211_CMD_DEAUTHENTICATE, |a| {
        index(a)?;
        a.push(u::NL80211_ATTR_MAC, &PEER)?;
        a.u16(u::NL80211_ATTR_REASON_CODE, 7)?;
        a.push(u::NL80211_ATTR_IE, ies)?;
        if local {
            a.flag(u::NL80211_ATTR_LOCAL_STATE_CHANGE)?;
        }
        Ok(())
    })
}

#[test]
fn explicit_disconnect_preserves_original_owner_and_drain() -> TestResult {
    use wireless_mac80211::mlme::{self, Work, policy::Algorithm, wire::DisconnectKind};
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let ctx = context();
    let auth = station_auth_message(4, Some(&[1, 0, 0, 0, 7]), false)?;
    let req = station_request(ctx, &auth, &registry, &frontend)?;
    let mut slots = [bss::Slot::empty()];
    let mut cache = checked(bss::Cache::new(target.id().wiphy(), &mut slots))?;
    checked(cache.inform(advertisement(PEER, b"test", false)?, meta(0, -5000)))?;
    let (hold, ()) = checked(cache.select(req.bss, 0, |_| Some(())))?;
    let selected = owners::Selected {
        bss: &hold,
        topology: station_topology()?,
        peer: NS,
        authentication: mlme::AuthOwner::External(Algorithm::SAE),
    };
    for local in [false, true] {
        let mut native = native_station(target)?;
        let (binding, exchange) = start_split(&registry, &mut native, &req, &selected)?;
        let tx = split_dispatch_tx(&registry, &mut native, &binding, &req, &selected, 2)?;
        let ies = [221, 4, 1, 2, 3, 4];
        let msg = station_deauth_message(local, &ies)?;
        let Operation::Deauthenticate(request) =
            checked(prepare(ctx, &msg, 0, &registry, &frontend))?.operation
        else {
            return Err("deauthenticate".into());
        };
        assert_eq!(request.ies, ies);
        let kind = DisconnectKind::Deauthentication;
        let foreign = Socket {
            incarnation: NonZeroU64::new(2).ok_or("socket")?,
            ..ctx.socket
        };
        assert_eq!(
            owners::disconnect(&registry, foreign, &mut native, &binding, request, kind, 3),
            Err(Error::PERMISSION)
        );
        let wrong_peer = station::Disconnect {
            peer: Some(MAC),
            ..request
        };
        assert_eq!(
            owners::disconnect(
                &registry,
                ctx.socket,
                &mut native,
                &binding,
                wrong_peer,
                kind,
                3
            ),
            Err(Error::NO_LINK)
        );
        let Work::Drain(ticket, retirement) = checked(owners::disconnect(
            &registry,
            ctx.socket,
            &mut native,
            &binding,
            request,
            kind,
            3,
        ))?
        .work
        else {
            return Err("drain".into());
        };
        assert_eq!(retirement.cause, mlme::Cause::Local(kind, 7));
        assert_eq!(retirement.transmit, !local);
        assert!(native.split_tx_arm(exchange, tx).is_err());
        assert_eq!(
            checked(owners::disconnect(
                &registry,
                ctx.socket,
                &mut native,
                &binding,
                request,
                kind,
                4
            ))?,
            mlme::Effect::NONE
        );
        assert_eq!(checked(native.retirement(ticket))?, retirement);
        assert_eq!(native.current(), Some(binding.id()));
        assert_eq!(
            checked(native.drained(ticket, 5))?.notice,
            Some(mlme::Notice::Disconnected(binding.id(), retirement))
        );
        assert_eq!(native.current(), None);
    }
    checked(cache.release(hold))?;
    Ok(())
}

fn close_and_rebind_split(
    registry: &Registry<'_, Profile<'static>>,
    target: Target,
    req: &station::Connect<'_>,
    selected: &owners::Selected<'_>,
) -> TestResult {
    use wireless_mac80211::mlme::{self, Work};
    let ctx = context();
    let mut native = native_station(target)?;
    let (mut binding, exchange) = start_split(registry, &mut native, req, selected)?;
    let tx = split_dispatch_tx(registry, &mut native, &binding, req, selected, 2)?;
    let Work::Drain(drain, _) = checked(owners::socket_closed(
        &mut native,
        &mut binding,
        ctx.socket,
        3,
    ))?
    .work
    else {
        return Err("socket drain".into());
    };
    assert!(native.split_tx_arm(exchange, tx).is_err());
    checked(native.drained(drain, 4))?;
    assert_eq!(native.current(), None);
    let recycled = Socket {
        incarnation: NonZeroU64::new(2).ok_or("socket")?,
        ..ctx.socket
    };
    let link = selected.topology.link(0).ok_or("link")?;
    let topology = checked(mlme::topology::Target::single(mlme::topology::Link {
        lifetime: recycled.incarnation,
        ..link
    }))?;
    let selection = owners::Selected {
        topology,
        peer: recycled.incarnation,
        ..*selected
    };
    let (mut rebound, effect) = checked(owners::connect(
        registry,
        recycled,
        &mut native,
        req,
        &selection,
        5,
    ))?;
    assert_ne!(rebound.id(), binding.id());
    assert_eq!(rebound.exchange_owner(), Some(recycled));
    assert_eq!(
        checked(owners::socket_closed(
            &mut native,
            &mut rebound,
            ctx.socket,
            6
        ))?,
        mlme::Effect::NONE
    );
    assert!(matches!(effect.work, Work::Prepare(_)));
    assert!(native.split_tx_status(tx, true, 6).is_err());
    Ok(())
}

fn connection_decode<'a>(
    frontend: &'a Frontend,
    target: Target,
    scratch: &'a mut [u32; INDEX_LEN],
) -> wireless_cfg80211::runtime::connection::Decode<'a> {
    wireless_cfg80211::runtime::connection::Decode {
        limits: frontend.limits(target.id().wiphy()),
        index: scratch,
    }
}

fn retained_request(
    ctx: Context,
    buffer: &mut Option<Vec<u8>>,
    registry: &Registry<'_, Profile<'static>>,
    frontend: &Frontend,
) -> TestResult<wireless_cfg80211::runtime::connection::Request<Vec<u8>>> {
    use wireless_cfg80211::runtime::connection::{Request, Transport};
    checked(Request::accept(
        buffer,
        Transport {
            context: ctx,
            features: Features::default(),
            flags: 0,
        },
        registry,
        frontend,
        &mut [0; INDEX_LEN],
    ))
}

#[test]
fn runtime_rejects_foreign_bss_and_algorithm_without_consuming_request() -> TestResult {
    use wireless_cfg80211::runtime::connection::{Authentication, Connection, Selection};
    use wireless_mac80211::mlme::{AuthOwner, Work, policy::Algorithm};
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let mut slots = [bss::Slot::empty(), bss::Slot::empty()];
    let mut cache = checked(bss::Cache::new(target.id().wiphy(), &mut slots))?;
    let good = checked(cache.inform(advertisement(PEER, b"test", false)?, meta(0, -5000)))?;
    let wrong = checked(cache.inform(
        advertisement([2, 0, 0, 0, 0, 3], b"test", false)?,
        meta(0, -5000),
    ))?;
    let mut buffer = Some(station_auth_message(4, Some(&[1, 0, 0, 0, 7]), false)?);
    let ptr = buffer.as_ref().ok_or("buffer")?.as_ptr();
    let mut request = Some(retained_request(
        context(),
        &mut buffer,
        &registry,
        &frontend,
    )?);
    assert!(buffer.is_none());
    let mut index = [0; INDEX_LEN];
    let mut decode = connection_decode(&frontend, target, &mut index);
    let mut selected = Selection {
        bss: Some(checked(cache.hold(wrong.id, 0))?),
        topology: station_topology()?,
        peer: NS,
        authentication: Authentication {
            algorithm: 4,
            owner: AuthOwner::External(Algorithm::SAE),
        },
    };
    let mut native = native_station(target)?;
    assert_eq!(
        Connection::begin(
            &registry,
            &cache,
            &mut native,
            &mut request,
            &mut selected,
            &mut decode,
            0
        )
        .err(),
        Some(Error::INVALID)
    );
    assert!(native.current().is_none());
    checked(cache.release(selected.bss.take().ok_or("lost BSS")?))?;
    selected.bss = Some(checked(cache.hold(good.id, 0))?);
    selected.authentication = Authentication {
        algorithm: 0,
        owner: AuthOwner::Open,
    };
    assert_eq!(
        Connection::begin(
            &registry,
            &cache,
            &mut native,
            &mut request,
            &mut selected,
            &mut decode,
            0
        )
        .err(),
        Some(Error::INVALID)
    );
    assert!(native.current().is_none());
    assert!(request.is_some());
    selected.authentication = Authentication {
        algorithm: 4,
        owner: AuthOwner::External(Algorithm::SAE),
    };
    let (connection, effect) = checked(Connection::begin(
        &registry,
        &cache,
        &mut native,
        &mut request,
        &mut selected,
        &mut decode,
        0,
    ))?;
    assert!(request.is_none() && selected.bss.is_none());
    assert!(matches!(effect.work, Work::Prepare(_)));
    let mut slot = Some(connection);
    let connection = slot.as_mut().ok_or("connection")?;
    let Work::Drain(drain, _) =
        checked(connection.socket_closed(&mut native, context().socket, 1))?.work
    else {
        return Err("drain".into());
    };
    let retired = checked(Connection::drained(&mut slot, &mut native, drain, 2))?;
    assert!(slot.is_none());
    let original = retired.primary.into_buffer();
    assert_eq!(original.as_ptr(), ptr);
    checked(cache.release(retired.bss))?;
    Ok(())
}

#[test]
fn whole_device_retirement_releases_exact_connection_cache_without_restart() -> TestResult {
    use wireless_cfg80211::runtime::connection::{Authentication, Connection, Selection};
    use wireless_mac80211::mlme::{AuthOwner, Effect, Work, policy::Algorithm};
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let mut slots = [bss::Slot::empty()];
    let mut cache = checked(bss::Cache::new(target.id().wiphy(), &mut slots))?;
    let good = checked(cache.inform(advertisement(PEER, b"test", false)?, meta(0, -5000)))?;
    let mut buffer = Some(station_auth_message(4, Some(&[1, 0, 0, 0, 7]), false)?);
    let ptr = buffer.as_ref().ok_or("buffer")?.as_ptr();
    let mut request = Some(retained_request(
        context(),
        &mut buffer,
        &registry,
        &frontend,
    )?);
    let mut index = [0; INDEX_LEN];
    let mut decode = connection_decode(&frontend, target, &mut index);
    let mut selected = Selection {
        bss: Some(checked(cache.hold(good.id, 0))?),
        topology: station_topology()?,
        peer: NS,
        authentication: Authentication {
            algorithm: 4,
            owner: AuthOwner::External(Algorithm::SAE),
        },
    };
    let mut native = native_station(target)?;
    let (connection, effect) = checked(Connection::begin(
        &registry,
        &cache,
        &mut native,
        &mut request,
        &mut selected,
        &mut decode,
        0,
    ))?;
    assert!(matches!(effect.work, Work::Prepare(_)));
    let mut slot = Some(connection);
    assert_eq!(
        Connection::release_after_device(&mut slot, &registry, &mut cache).err(),
        Some(Error::BUSY)
    );
    assert!(slot.is_some());
    checked(registry.close_wiphy(target.id().wiphy()))?;
    checked(registry.close_interface(target.id()))?;
    let mut foreign_slots: [bss::Slot<Vec<u8>>; 1] = [bss::Slot::empty()];
    let mut foreign = checked(bss::Cache::new(target.id().wiphy(), &mut foreign_slots))?;
    assert_eq!(
        Connection::release_after_device(&mut slot, &registry, &mut foreign).err(),
        Some(Error::STALE)
    );
    assert!(slot.is_some());
    assert!(cache.expire(100_000, None).is_none());
    let released = checked(Connection::release_after_device(
        &mut slot, &registry, &mut cache,
    ))?;
    assert!(slot.is_none());
    assert_eq!(released.effect, Effect::NONE);
    let original = released.primary.into_buffer();
    assert_eq!(original.as_ptr(), ptr);
    assert!(cache.expire(100_000, None).is_some());
    assert_eq!(
        Connection::release_after_device(&mut slot, &registry, &mut cache).err(),
        Some(Error::STALE)
    );
    Ok(())
}

fn authentication_bytes(
    connection: &wireless_cfg80211::runtime::connection::Connection<Vec<u8>>,
    native: &wireless_mac80211::mlme::Station,
    ticket: wireless_mac80211::mlme::Ticket,
    decode: &mut wireless_cfg80211::runtime::connection::Decode<'_>,
) -> TestResult<Vec<u8>> {
    let plan = checked(connection.authentication_tx(native, ticket, decode))?;
    let length = checked(plan.length())?;
    let mut bytes = vec![0xa5; length + 4];
    assert_eq!(checked(plan.write(&mut bytes))?.len(), length);
    assert_eq!(&bytes[length..], &[0xa5; 4]);
    bytes.truncate(length);
    Ok(bytes)
}

#[expect(
    clippy::too_many_lines,
    reason = "single original split authentication lifecycle"
)]
fn owned_split_confirm(
    registry: &Registry<'_, Profile<'static>>,
    native: &mut wireless_mac80211::mlme::Station,
    connection: &mut wireless_cfg80211::runtime::connection::Connection<Vec<u8>>,
    frontend: &Frontend,
    decode: &mut wireless_cfg80211::runtime::connection::Decode<'_>,
    exchange: wireless_mac80211::mlme::Ticket,
) -> TestResult {
    use wireless_cfg80211::runtime::connection::DriverCompletion;
    use wireless_mac80211::mlme::Work;
    let effect = checked(connection.initial_authentication(registry, native, decode, 2))?;
    let Work::SendExternalAuthentication(owner, first) = effect.work else {
        return Err("first".into());
    };
    assert_eq!(owner, exchange);
    let initial = checked(connection.authentication_request(first))?;
    let auth = checked(checked(initial.view(decode))?.authentication())?;
    assert_eq!(auth.data, [7]);
    let first_frame = authentication_bytes(connection, native, first, decode)?;
    assert_eq!(
        first_frame,
        [
            &[0xb0, 0, 0, 0][..],
            &PEER,
            &MAC,
            &PEER,
            &[0, 0],
            &[3, 0, 1, 0, 0, 0, 7, 221, 2, 1, 2],
        ]
        .concat()
    );
    checked(connection.arm_authentication(native, exchange, first))?;
    let retry = checked(connection.complete_driver(
        native,
        first,
        DriverCompletion::Transmitted(false),
        3,
    ))?;
    let Work::RetrySplitAuthentication(_, previous, next) = retry.work else {
        return Err("retry".into());
    };
    assert_eq!(previous, first);
    assert!(
        connection
            .complete_driver(native, first, DriverCompletion::Transmitted(true), 3)
            .is_err()
    );
    assert_eq!(
        connection.authentication_request(first).err(),
        Some(Error::STALE)
    );
    let auth = checked(
        checked(checked(connection.authentication_request(next))?.view(decode))?.authentication(),
    )?;
    assert_eq!(auth.data, [7]);
    assert!(connection.authentication_tx(native, first, decode).is_err());
    assert_eq!(
        authentication_bytes(connection, native, next, decode)?,
        first_frame
    );
    checked(connection.arm_authentication(native, exchange, next))?;
    assert!(
        connection
            .arm_authentication(native, exchange, first)
            .is_err()
    );
    assert_eq!(
        auth_response(native, connection.binding().id(), 1, 4)?.work,
        Work::ExternalFrame(exchange)
    );
    let mut confirm = Some(station_auth_message(4, Some(&[2, 0, 0, 0, 8]), false)?);
    let foreign = Context {
        socket: Socket {
            incarnation: NonZeroU64::new(2).ok_or("socket")?,
            ..context().socket
        },
        ..context()
    };
    let mut incoming = Some(retained_request(foreign, &mut confirm, registry, frontend)?);
    assert_eq!(
        connection
            .continue_authentication(registry, native, &mut incoming, decode, 5)
            .err(),
        Some(Error::PERMISSION)
    );
    let mut confirm = Some(incoming.take().ok_or("lost foreign request")?.into_buffer());
    let mut incoming = Some(retained_request(
        context(),
        &mut confirm,
        registry,
        frontend,
    )?);
    let (effect, superseded) =
        checked(connection.continue_authentication(registry, native, &mut incoming, decode, 5))?;
    assert!(incoming.is_none());
    assert_eq!(superseded.transmission, Some(next));
    assert_eq!(
        checked(checked(superseded.request.view(decode))?.authentication())?.data,
        [7]
    );
    let Work::SendExternalAuthentication(_, confirm) = effect.work else {
        return Err("confirm".into());
    };
    assert_eq!(
        checked(
            checked(checked(connection.authentication_request(confirm))?.view(decode))?
                .authentication()
        )?
        .data,
        [8]
    );
    let confirm_frame = authentication_bytes(connection, native, confirm, decode)?;
    assert_eq!(&confirm_frame[24..], &[3, 0, 2, 0, 0, 0, 8, 221, 2, 1, 2]);
    checked(connection.arm_authentication(native, exchange, confirm))?;
    assert_eq!(
        auth_response(native, connection.binding().id(), 2, 6)?.work,
        Work::ExternalFrame(exchange)
    );
    checked(connection.complete_driver(native, confirm, DriverCompletion::Transmitted(true), 7))?;
    Ok(())
}

fn protected_association_message() -> TestResult<Vec<u8>> {
    message(u::NL80211_CMD_ASSOCIATE, |a| {
        index(a)?;
        a.u32(u::NL80211_ATTR_USE_MFP, 1)?;
        a.push(u::NL80211_ATTR_MAC, &PEER)?;
        a.push(u::NL80211_ATTR_SSID, b"test")?;
        a.u32(u::NL80211_ATTR_WIPHY_FREQ, 2412)?;
        a.flag(u::NL80211_ATTR_CONTROL_PORT)?;
        a.flag(u::NL80211_ATTR_PRIVACY)?;
        a.u16(u::NL80211_ATTR_CONTROL_PORT_ETHERTYPE, 0x888e)?;
        a.flag(u::NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT)?;
        a.flag(u::NL80211_ATTR_SOCKET_OWNER)?;
        a.push(
            u::NL80211_ATTR_CIPHER_SUITES_PAIRWISE,
            &CIPHERS[0].to_ne_bytes(),
        )
    })
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end split authentication and drain lifecycle"
)]
fn runtime_retains_split_retry_and_actual_association_until_native_drain() -> TestResult {
    use wireless_cfg80211::runtime::connection::{
        Authentication, Connection, DriverCompletion, ManagementProtection, Selection,
    };
    use wireless_mac80211::{
        mlme::{AuthOwner, Work, policy::Algorithm},
        pmf::Peer,
    };
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let mut slots = [bss::Slot::empty()];
    let mut cache = checked(bss::Cache::new(target.id().wiphy(), &mut slots))?;
    let entry = checked(cache.inform(advertisement(PEER, b"test", false)?, meta(0, -5000)))?;
    let mut selected = Selection {
        bss: Some(checked(cache.hold(entry.id, 0))?),
        topology: station_topology()?,
        peer: NS,
        authentication: Authentication {
            algorithm: 4,
            owner: AuthOwner::External(Algorithm::SAE),
        },
    };
    let mut buffer = Some(station_auth_message(4, Some(&[1, 0, 0, 0, 7]), false)?);
    let mut request = Some(retained_request(
        context(),
        &mut buffer,
        &registry,
        &frontend,
    )?);
    let mut scratch = [0; INDEX_LEN];
    let mut decode = connection_decode(&frontend, target, &mut scratch);
    let mut native = native_station(target)?;
    let (mut connection, effect) = checked(Connection::begin(
        &registry,
        &cache,
        &mut native,
        &mut request,
        &mut selected,
        &mut decode,
        0,
    ))?;
    assert!(connection.association().is_none());
    let Work::Prepare(prep) = effect.work else {
        return Err("prepare".into());
    };
    let Work::SplitAuthentication(exchange, _) = checked(connection.complete_driver(
        &mut native,
        prep,
        DriverCompletion::Prepared(true),
        1,
    ))?
    .work
    else {
        return Err("exchange".into());
    };
    owned_split_confirm(
        &registry,
        &mut native,
        &mut connection,
        &frontend,
        &mut decode,
        exchange,
    )?;
    let mut assoc = Some(protected_association_message()?);
    let pointer = assoc.as_ref().ok_or("association")?.as_ptr();
    let mut incoming = Some(retained_request(
        context(),
        &mut assoc,
        &registry,
        &frontend,
    )?);
    let effect = checked(connection.associate(
        &registry,
        &mut native,
        &mut incoming,
        &selected.topology,
        &mut decode,
        8,
    ))?;
    let Work::MarkAuthenticated(mark) = effect.work else {
        return Err("mark authenticated".into());
    };
    assert!(incoming.is_none());
    let policy = connection
        .association()
        .ok_or("missing association request")?
        .port_policy();
    assert!(policy.protected_data && policy.clear_control);
    assert_eq!(connection.management_peer(&native), Err(Error::BUSY));
    assert_eq!(
        connection.authentication_peer(&native),
        Ok(Peer::Known {
            associated: false,
            pmf: false,
            pairwise_required: false,
            beacon_required: false,
            encrypted_association: false,
        })
    );
    let Work::PrepareAssociation(prepare) = checked(connection.complete_driver(
        &mut native,
        mark,
        DriverCompletion::Authenticated(true),
        9,
    ))?
    .work
    else {
        return Err("prepare association".into());
    };
    let Work::SendAssociation(tx, _) = checked(connection.complete_driver(
        &mut native,
        prepare,
        DriverCompletion::AssociationPrepared(true),
        10,
    ))?
    .work
    else {
        return Err("send association".into());
    };
    let plan = checked(connection.association_tx(&native, tx, &mut decode))?;
    assert_eq!(plan.request().crypto.mfp, 1);
    assert_eq!(connection.management_peer(&native), Err(Error::BUSY));
    let id = connection.binding().id();
    assert_eq!(
        connection.qualify_management(&native, id, ManagementProtection::default()),
        Err(Error::INVALID)
    );
    let selected = ManagementProtection {
        pmf: true,
        beacon: false,
    };
    checked(connection.qualify_management(&native, id, selected))?;
    checked(connection.qualify_management(&native, id, selected))?;
    assert_eq!(
        connection.qualify_management(
            &native,
            id,
            ManagementProtection {
                pmf: true,
                beacon: true
            }
        ),
        Err(Error::BUSY)
    );
    assert_eq!(
        connection.management_peer(&native),
        Ok(Peer::Known {
            associated: false,
            pmf: true,
            pairwise_required: false,
            beacon_required: false,
            encrypted_association: false,
        })
    );
    let mut slot = Some(connection);
    assert_eq!(
        Connection::drained(&mut slot, &mut native, prep, 11).err(),
        Some(Error::NOT_CONNECTED)
    );
    assert!(cache.expire(100_000, None).is_none());
    let Work::Drain(drain, _) = checked(slot.as_mut().ok_or("connection")?.socket_closed(
        &mut native,
        context().socket,
        12,
    ))?
    .work
    else {
        return Err("drain".into());
    };
    let retired = checked(Connection::drained(&mut slot, &mut native, drain, 13))?;
    assert!(slot.is_none());
    let original = retired.association.ok_or("lost association")?.into_buffer();
    assert_eq!(original.as_ptr(), pointer);
    checked(cache.release(retired.bss))?;
    assert!(cache.expire(100_000, None).is_some());
    Ok(())
}

#[path = "dispatch/runtime_scan.rs"]
mod runtime_scan;

#[path = "dispatch/control_port.rs"]
mod control_port;

#[path = "dispatch/management.rs"]
mod management;

#[path = "dispatch/production_mlme.rs"]
mod production_mlme;
#[test]
fn key_install_requires_qualified_cipher_and_exact_key_and_replay_widths() {
    // IEEE RSN cipher suite selectors and key material sizes, in bytes.
    // WEP has no supplied replay counter; TKIP/CCMP/GCMP/BIP use 48 bits.
    let suites = [
        (0x000f_ac01, 5, None, 0, true),      // WEP-40
        (0x000f_ac05, 13, None, 0, true),     // WEP-104
        (0x000f_ac02, 32, Some(6), 0, true),  // TKIP
        (0x000f_ac04, 16, Some(6), 0, true),  // CCMP-128
        (0x000f_ac08, 16, Some(6), 0, true),  // GCMP-128
        (0x000f_ac09, 32, Some(6), 0, true),  // GCMP-256
        (0x000f_ac0a, 32, Some(6), 0, true),  // CCMP-256
        (0x000f_ac06, 16, Some(6), 4, false), // BIP-CMAC-128 IGTK
        (0x000f_ac0b, 16, Some(6), 4, false), // BIP-GMAC-128 IGTK
        (0x000f_ac0c, 32, Some(6), 4, false), // BIP-GMAC-256 IGTK
        (0x000f_ac0d, 32, Some(6), 4, false), // BIP-CMAC-256 IGTK
    ];
    for (cipher, width, sequence, index, pairwise) in suites {
        let ciphers = [cipher];
        let limits = Limits {
            ciphers: &ciphers,
            ..Limits::default()
        };
        let install =
            |key, seq, limits| keys::validate_install(cipher, index, pairwise, 0, key, seq, limits);
        assert_eq!(
            install(width, sequence, limits),
            Ok(()),
            "cipher {cipher:#x}"
        );
        assert_eq!(install(width, None, limits), Ok(()));
        for wrong in [0, width - 1, width + 1] {
            assert_eq!(install(wrong, sequence, limits), Err(Error::INVALID));
        }
        for wrong in [0, 5, 7] {
            assert_eq!(install(width, Some(wrong), limits), Err(Error::INVALID));
        }
        if sequence.is_none() {
            assert_eq!(install(width, Some(6), limits), Err(Error::INVALID));
        }
        assert_eq!(
            install(width, sequence, Limits::default()),
            Err(Error::INVALID)
        );
    }
}

#[test]
fn extended_pairwise_and_integrity_key_ids_require_the_appropriate_role() {
    let ciphers = [0x000f_ac02, 0x000f_ac04, 0x000f_ac06];
    let base = Limits {
        ciphers: &ciphers,
        ..Limits::default()
    };
    let extended = Limits {
        features: Qualified::EXTENDED_KEY_ID,
        ..base
    };
    let beacon = Limits {
        features: Qualified::BEACON_PROTECTION,
        ..base
    };
    // Default PTK is ID 0, extended key ID permits a second PTK.
    // Receive-only staging is a pairwise operation; mode 2 is a separate
    // SET_KEY transmit-enable operation, not a NEW_KEY installation.
    for (cipher, index, pairwise, mode, width, limits, expected) in [
        (0x000f_ac04, 0, true, 0, 16, base, Ok(())),
        (0x000f_ac04, 1, true, 0, 16, base, Err(Error::INVALID)),
        (0x000f_ac04, 1, true, 1, 16, extended, Ok(())),
        (0x000f_ac04, 2, true, 0, 16, extended, Err(Error::INVALID)),
        (0x000f_ac04, 0, false, 1, 16, extended, Err(Error::INVALID)),
        (0x000f_ac04, 0, true, 2, 16, extended, Err(Error::INVALID)),
        (0x000f_ac02, 1, true, 0, 32, extended, Err(Error::INVALID)),
        (0x000f_ac02, 0, true, 1, 32, extended, Err(Error::INVALID)),
        (0x000f_ac06, 0, true, 0, 16, base, Err(Error::INVALID)),
        (0x000f_ac06, 3, false, 0, 16, base, Err(Error::INVALID)),
        (0x000f_ac06, 4, false, 0, 16, base, Ok(())),
        (0x000f_ac06, 5, false, 0, 16, base, Ok(())),
        (0x000f_ac06, 6, false, 0, 16, base, Err(Error::INVALID)),
        (0x000f_ac06, 6, false, 0, 16, beacon, Ok(())),
        (0x000f_ac06, 7, false, 0, 16, beacon, Ok(())),
        (0x000f_ac06, 8, false, 0, 16, beacon, Err(Error::INVALID)),
    ] {
        assert_eq!(
            keys::validate_install(cipher, index, pairwise, mode, width, Some(6), limits),
            expected,
            "cipher {cipher:#x}, index {index}, pairwise {pairwise}, mode {mode}"
        );
    }
}

#[test]
fn scan_frequency_lists_reject_duplicates_and_non_u32_payloads() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());

    // Original nl80211 validate_scan_freqs rejects duplicates before
    // disabled-channel filtering, in either unit representation.
    for (attr, scale) in [
        (u::NL80211_ATTR_SCAN_FREQUENCIES, 1),
        (u::NL80211_ATTR_SCAN_FREQ_KHZ | NESTED, 1000),
    ] {
        for freq in [2412, 2437] {
            let duplicate = message(u::NL80211_CMD_TRIGGER_SCAN, |a| {
                index(a)?;
                a.nest(attr, |list| {
                    list.u32(1, freq * scale)?;
                    list.u32(2, 5180 * scale)?;
                    list.u32(3, freq * scale)
                })
            })?;
            assert_eq!(
                error(prepare(context(), &duplicate, 0, &registry, &frontend)),
                Some(-22)
            );
        }
        let oversized = message(u::NL80211_CMD_TRIGGER_SCAN, |a| {
            index(a)?;
            a.nest(attr, |list| {
                list.push(1, &(2412 * u64::from(scale)).to_ne_bytes())
            })
        })?;
        assert_eq!(
            error(prepare(context(), &oversized, 0, &registry, &frontend)),
            Some(-22)
        );

        let valid = message(u::NL80211_CMD_TRIGGER_SCAN, |a| {
            index(a)?;
            a.nest(attr, |list| {
                list.u32(1, 5180 * scale)?;
                list.u32(2, 2437 * scale)?;
                list.u32(3, 2412 * scale)
            })
        })?;
        let Operation::TriggerScan(scan) =
            checked(prepare(context(), &valid, 0, &registry, &frontend))?.operation
        else {
            return Err("scan".into());
        };
        assert_eq!(
            scan.frequencies(&frontend).collect::<Vec<_>>(),
            [5_180_000, 2_412_000]
        );
    }
    Ok(())
}

#[test]
fn random_scan_is_rejected_only_while_associated() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let mut frontend = Frontend::new(target.id().wiphy());
    let request = message(u::NL80211_CMD_TRIGGER_SCAN, |a| {
        index(a)?;
        a.u32(u::NL80211_ATTR_SCAN_FLAGS, 8)
    })?;
    checked(prepare(context(), &request, 0, &registry, &frontend))?;
    frontend.state.connected = true;
    assert_eq!(
        error(prepare(context(), &request, 0, &registry, &frontend)),
        Some(-95)
    );
    let regular = message(u::NL80211_CMD_TRIGGER_SCAN, index)?;
    checked(prepare(context(), &regular, 0, &registry, &frontend))?;
    Ok(())
}

#[test]
fn scan_events_preserve_requested_units_and_linux_nested_abi() -> TestResult {
    use wireless_cfg80211::nl80211::decoder::AttributeIter;
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    // The pinned Linux nl80211_add_scan_req uses zero-based child IDs,
    // a legacy SSID nest even when empty, and kHz only on explicit flag.
    for (flags, frequency_attr, expected) in [
        (0, u::NL80211_ATTR_SCAN_FREQUENCIES, [2412, 5180]),
        (
            8192,
            u::NL80211_ATTR_SCAN_FREQ_KHZ | 0x8000,
            [2_412_000, 5_180_500],
        ),
    ] {
        for ssids in [&[][..], &[&b""[..], &b"test"[..]][..]] {
            let report = replies::ScanInfo {
                interface: target.interface,
                namespace: NS,
                ssids,
                frequencies: &[2_412_000, 5_180_500],
                ies: &[],
                flags,
            };
            for kind in [
                replies::ScanEvent::Started,
                replies::ScanEvent::Completed,
                replies::ScanEvent::Aborted,
            ] {
                let mut wire = [0; 512];
                let event =
                    checked(report.event(kind, replies::Encoding::new(&mut wire, 0, false)))?;
                let attrs = || AttributeIter::new(&wire[4..event.length], 4);
                let ssid = attrs()
                    .find(|a| a.kind() == u::NL80211_ATTR_SCAN_SSIDS)
                    .ok_or("SSID nest")?;
                assert_eq!(ssid.raw_type(), u::NL80211_ATTR_SCAN_SSIDS);
                assert_eq!(
                    ssid.children()
                        .map(|a| (a.raw_type(), a.bytes()))
                        .collect::<Vec<_>>(),
                    ssids
                        .iter()
                        .copied()
                        .enumerate()
                        .map(|(i, s)| (u16::try_from(i).unwrap_or_default(), s))
                        .collect::<Vec<_>>()
                );
                let freq = attrs()
                    .find(|a| {
                        matches!(
                            a.kind(),
                            u::NL80211_ATTR_SCAN_FREQ_KHZ | u::NL80211_ATTR_SCAN_FREQUENCIES
                        )
                    })
                    .ok_or("frequency nest")?;
                assert_eq!(freq.raw_type(), frequency_attr);
                assert_eq!(
                    freq.children()
                        .map(|a| (a.raw_type(), a.u32()))
                        .collect::<Vec<_>>(),
                    [(0, Some(expected[0])), (1, Some(expected[1]))]
                );
                assert_eq!(
                    attrs()
                        .filter(|a| matches!(
                            a.kind(),
                            u::NL80211_ATTR_SCAN_FREQ_KHZ | u::NL80211_ATTR_SCAN_FREQUENCIES
                        ))
                        .count(),
                    1
                );
            }
        }
    }
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end retained request and deadline lifecycle"
)]
fn runtime_driver_completion_and_exact_timer_retry() -> TestResult {
    use wireless_cfg80211::runtime::connection::{
        Authentication, Connection, DriverCompletion, Selection,
    };
    use wireless_mac80211::mlme::{AuthOwner, Effect, Work};
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let mut slots = [bss::Slot::empty()];
    let mut cache = checked(bss::Cache::new(target.id().wiphy(), &mut slots))?;
    let entry = checked(cache.inform(advertisement(PEER, b"test", false)?, meta(0, -5000)))?;
    let mut selected = Selection {
        bss: Some(checked(cache.hold(entry.id, 0))?),
        topology: station_topology()?,
        peer: NS,
        authentication: Authentication {
            algorithm: 0,
            owner: AuthOwner::Open,
        },
    };
    let mut buffer = Some(station_auth_message(0, None, false)?);
    let pointer = buffer.as_ref().ok_or("original")?.as_ptr();
    let mut request = Some(retained_request(
        context(),
        &mut buffer,
        &registry,
        &frontend,
    )?);
    let mut scratch = [0; INDEX_LEN];
    let mut decode = connection_decode(&frontend, target, &mut scratch);
    let mut native = native_station(target)?;
    let (mut connection, effect) = checked(Connection::begin(
        &registry,
        &cache,
        &mut native,
        &mut request,
        &mut selected,
        &mut decode,
        0,
    ))?;
    let Work::Prepare(prep) = effect.work else {
        return Err("prepare".into());
    };
    let Work::SendAuthentication(first) = checked(connection.complete_driver(
        &mut native,
        prep,
        DriverCompletion::Prepared(true),
        1,
    ))?
    .work
    else {
        return Err("authentication".into());
    };
    assert_eq!(
        &authentication_bytes(&connection, &native, first, &mut decode)?[24..],
        &[0, 0, 1, 0, 0, 0, 221, 2, 1, 2]
    );
    let (armed, deadline) = native.deadline().ok_or("deadline")?;
    assert_eq!(armed, first);
    assert!(
        connection
            .complete_driver(&mut native, first, DriverCompletion::Installed(true), 2)
            .is_err()
    );
    assert_eq!(
        checked(connection.expire(&mut native, first, deadline - 1))?.work,
        Effect::NONE.work
    );
    assert_eq!(
        checked(connection.expire(&mut native, prep, deadline))?.work,
        Effect::NONE.work
    );
    let Work::SendAuthentication(retry) =
        checked(connection.expire(&mut native, first, deadline))?.work
    else {
        return Err("retry".into());
    };
    assert_ne!(first, retry);
    assert_eq!(
        connection.authentication_request(first).err(),
        Some(Error::STALE)
    );
    assert!(core::ptr::eq(
        checked(connection.authentication_request(retry))?,
        connection.primary(),
    ));
    assert!(
        connection
            .complete_driver(
                &mut native,
                first,
                DriverCompletion::Transmitted(true),
                deadline
            )
            .is_err()
    );
    assert_eq!(
        checked(connection.expire(&mut native, first, deadline))?.work,
        Effect::NONE.work
    );
    let Work::Drain(drain, _) =
        checked(connection.socket_closed(&mut native, context().socket, deadline + 1))?.work
    else {
        return Err("drain".into());
    };
    let retired = checked(Connection::drained(
        &mut Some(connection),
        &mut native,
        drain,
        deadline + 2,
    ))?;
    let original = retired.primary.into_buffer();
    assert_eq!(original.as_ptr(), pointer);
    checked(cache.release(retired.bss))?;
    Ok(())
}

#[path = "dispatch/dfs.rs"]
mod dfs;
#[test]
fn station_authorization_is_connection_wide_and_exact() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let mut flags = [0; 8];
    let authorized = 1u32 << u::NL80211_STA_FLAG_AUTHORIZED;
    flags[..4].copy_from_slice(&authorized.to_ne_bytes());
    for open in [true, false] {
        flags[4..].copy_from_slice(&(if open { authorized } else { 0 }).to_ne_bytes());
        let msg = message(u::NL80211_CMD_SET_STATION, |a| {
            index(a)?;
            a.push(u::NL80211_ATTR_MAC, &PEER)?;
            a.push(u::NL80211_ATTR_STA_FLAGS2, &flags)
        })?;
        let Operation::SetStation(resolved, peer) =
            checked(prepare(context(), &msg, 0, &registry, &frontend))?.operation
        else {
            return Err("set station".into());
        };
        assert_eq!(resolved, target);
        assert_eq!(checked(peer.authorization())?, (PEER, open));
        let mut mixed = peer;
        mixed.flags = Some((authorized | 4, authorized));
        assert_eq!(mixed.authorization(), Err(Error::UNSUPPORTED));
        let mut linked = peer;
        linked.link = Some(0);
        assert_eq!(linked.authorization(), Err(Error::UNSUPPORTED));
        let mut changed = peer;
        changed.aid = Some(1);
        assert_eq!(changed.authorization(), Err(Error::UNSUPPORTED));
        let mut missing = peer;
        missing.address = None;
        assert_eq!(missing.authorization(), Err(Error::INVALID));
    }
    Ok(())
}

#[test]
fn netifd_automatic_power_is_an_isolated_phy_request() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let id = wiphy(&mut registry)?;
    let frontend = Frontend::new(id);
    for (mode, retry, expected) in [
        (0, false, true),
        (0, true, false),
        (1, false, false),
        (2, false, false),
    ] {
        let msg = message(u::NL80211_CMD_SET_WIPHY, |a| {
            a.u32(u::NL80211_ATTR_WIPHY, id.index())?;
            a.u32(u::NL80211_ATTR_WIPHY_TX_POWER_SETTING, mode)?;
            if mode != 0 {
                a.u32(u::NL80211_ATTR_WIPHY_TX_POWER_LEVEL, 1400)?;
            }
            if retry {
                a.u8(u::NL80211_ATTR_WIPHY_RETRY_SHORT, 7)?;
            }
            Ok(())
        })?;
        let Operation::SetWiphy(radio, None, mut config) =
            checked(prepare(context(), &msg, 0, &registry, &frontend))?.operation
        else {
            return Err("set wiphy".into());
        };
        assert_eq!(radio, id);
        assert_eq!(config.automatic_power_only(), expected);
        config.unsupported_parameters = true;
        assert!(!config.automatic_power_only());
    }
    Ok(())
}

#[test]
fn hostapd_confirms_the_untagged_ap_station_port() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Ap)?;
    let frontend = Frontend::new(target.id().wiphy());
    for index_value in [0, 1, 2] {
        let msg = message(u::NL80211_CMD_SET_STATION, |a| {
            index(a)?;
            a.push(u::NL80211_ATTR_MAC, &PEER)?;
            a.u32(u::NL80211_ATTR_STA_VLAN, index_value)
        })?;
        let Operation::SetStation(resolved, mut peer) =
            checked(prepare(context(), &msg, 0, &registry, &frontend))?.operation
        else {
            return Err("set station".into());
        };
        assert_eq!(resolved, target);
        assert_eq!(peer.vlan, Some(index_value));
        if index_value != 1 {
            assert_eq!(peer.confirm_ap_binding(&resolved), Err(Error::UNSUPPORTED));
            assert_eq!(peer.vlan, Some(index_value));
            continue;
        }
        let mut down = resolved;
        down.activation = None;
        assert_eq!(peer.confirm_ap_binding(&down), Err(Error::UNSUPPORTED));
        let mut unbound = resolved;
        unbound.interface.spec.ifindex = None;
        assert_eq!(peer.confirm_ap_binding(&unbound), Err(Error::UNSUPPORTED));
        let mut mixed = peer;
        let authorized = 1u32 << u::NL80211_STA_FLAG_AUTHORIZED;
        mixed.flags = Some((authorized, authorized));
        checked(mixed.confirm_ap_binding(&resolved))?;
        assert_eq!(checked(mixed.authorization())?, (PEER, true));

        checked(peer.confirm_ap_binding(&resolved))?;
        assert_eq!(peer.vlan, None);
        assert_eq!(peer.address, Some(PEER));
        assert_eq!(peer.flags, None);
    }
    let offload = message(u::NL80211_CMD_SET_STATION, |a| {
        index(a)?;
        a.push(u::NL80211_ATTR_MAC, &PEER)?;
        a.u32(u::NL80211_ATTR_STA_VLAN, 1)?;
        a.u16(u::NL80211_ATTR_VLAN_ID, 5)
    })?;
    assert_eq!(
        error(prepare(context(), &offload, 0, &registry, &frontend)),
        Some(-95)
    );
    Ok(())
}

#[test]
fn station_mutation_preserves_wme_and_link_capabilities() -> TestResult {
    use wireless_mac80211::ap::{AccessCategories, power_save::MaxService};
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Ap)?;
    let frontend = Frontend::new(target.id().wiphy());
    let mask = (1u32 << u::NL80211_STA_FLAG_WME) | (1 << u::NL80211_STA_FLAG_AUTHORIZED);
    let set = 1u32 << u::NL80211_STA_FLAG_WME;
    let flags = [mask.to_ne_bytes(), set.to_ne_bytes()].concat();
    for command in [u::NL80211_CMD_NEW_STATION, u::NL80211_CMD_SET_STATION] {
        let request = message(command, |a| {
            index(a)?;
            a.push(u::NL80211_ATTR_MAC, &PEER)?;
            if command == u::NL80211_CMD_NEW_STATION {
                a.u16(u::NL80211_ATTR_STA_AID, 23)?;
                a.u16(u::NL80211_ATTR_STA_LISTEN_INTERVAL, 7)?;
                a.push(u::NL80211_ATTR_STA_SUPPORTED_RATES, &[12, 24, 48])?;
            }
            a.push(u::NL80211_ATTR_STA_FLAGS2, &flags)?;
            a.push(u::NL80211_ATTR_HE_6GHZ_CAPABILITY, &[0x35, 0x12])?;
            a.u8(u::NL80211_ATTR_OPMODE_NOTIF, 0x21)?;
            a.nest(u::NL80211_ATTR_STA_WME, |wme| {
                wme.u8(u::NL80211_STA_WME_UAPSD_QUEUES, 5)?;
                wme.u8(u::NL80211_STA_WME_MAX_SP, 3)
            })
        })?;
        let (Operation::NewStation(_, peer) | Operation::SetStation(_, peer)) =
            checked(prepare(context(), &request, 0, &registry, &frontend))?.operation
        else {
            return Err("station mutation".into());
        };
        assert_eq!(peer.flag(u::NL80211_STA_FLAG_WME), Some(true));
        assert_eq!(peer.flag(u::NL80211_STA_FLAG_AUTHORIZED), Some(false));
        assert_eq!(peer.flag(u::NL80211_STA_FLAG_MFP), None);
        if command == u::NL80211_CMD_NEW_STATION {
            assert_eq!(peer.flag(u::NL80211_STA_FLAG_AUTHENTICATED), Some(true));
            assert_eq!(peer.flag(u::NL80211_STA_FLAG_ASSOCIATED), Some(true));
        } else {
            assert_eq!(peer.flag(u::NL80211_STA_FLAG_ASSOCIATED), None);
        }
        assert_eq!(peer.he_6ghz, Some(0x1235));
        assert_eq!(peer.operating_mode, Some(0x21));
        let wme = peer.wme.ok_or("lost WME")?;
        assert_eq!(wme.delivery, checked(AccessCategories::new(5))?);
        assert_eq!(wme.max_service, MaxService::Six);
    }
    for (queues, max_sp) in [(16, 0), (0, 4)] {
        let request = message(u::NL80211_CMD_SET_STATION, |a| {
            index(a)?;
            a.push(u::NL80211_ATTR_MAC, &PEER)?;
            a.nest(u::NL80211_ATTR_STA_WME, |wme| {
                wme.u8(u::NL80211_STA_WME_UAPSD_QUEUES, queues)?;
                wme.u8(u::NL80211_STA_WME_MAX_SP, max_sp)
            })
        })?;
        assert_eq!(
            error(prepare(context(), &request, 0, &registry, &frontend)),
            Some(-22)
        );
    }
    Ok(())
}

#[test]
fn association_protection_uses_exact_ap_and_station_rsn() -> TestResult {
    use wireless_cfg80211::runtime::connection::ManagementProtection;
    use wireless_ieee80211::security::rsn::Rsn;
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let msg = message(u::NL80211_CMD_ASSOCIATE, |a| {
        index(a)?;
        a.push(u::NL80211_ATTR_MAC, &PEER)?;
        a.push(u::NL80211_ATTR_SSID, b"test")?;
        a.u32(u::NL80211_ATTR_WIPHY_FREQ, 2412)?;
        a.flag(u::NL80211_ATTR_PRIVACY)?;
        a.u32(u::NL80211_ATTR_WPA_VERSIONS, 2)?;
        a.u32(u::NL80211_ATTR_CIPHER_SUITE_GROUP, CIPHERS[0])?;
        a.push(
            u::NL80211_ATTR_CIPHER_SUITES_PAIRWISE,
            &CIPHERS[0].to_ne_bytes(),
        )?;
        a.push(u::NL80211_ATTR_AKM_SUITES, &AKMS[0].to_ne_bytes())?;
        a.u32(u::NL80211_ATTR_USE_MFP, 1)
    })?;
    let Operation::Associate(request) =
        checked(prepare(context(), &msg, 0, &registry, &frontend))?.operation
    else {
        return Err("association".into());
    };
    let mut limits = frontend.limits(target.id().wiphy());
    let mut ap = vec![
        48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0xc0, 0,
    ];
    let mut sta = ap.clone();
    sta[20] = 0x80;
    let selected = checked(ManagementProtection::negotiate(
        request.crypto,
        limits,
        &ap,
        &sta,
    ))?;
    assert_eq!(
        selected,
        ManagementProtection {
            pmf: true,
            beacon: false
        }
    );
    let parsed = checked(Rsn::from_ies(&sta))?.ok_or("rsn")?;
    assert_eq!(parsed.management_cipher(), 0x000f_ac06);
    assert_eq!(parsed.pairwise_suites().collect::<Vec<_>>(), [0x000f_ac04]);
    assert!(parsed.capable() && !parsed.required());
    sta[20] = 0;
    assert!(ManagementProtection::negotiate(request.crypto, limits, &ap, &sta).is_err());
    sta[20] = 0x80;
    sta[19] = 1; // different AKM from the original AP and accepted request
    assert!(ManagementProtection::negotiate(request.crypto, limits, &ap, &sta).is_err());
    sta[19] = 2;
    let ext = [127, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
    ap.extend(ext);
    sta.extend(ext);
    assert_eq!(
        ManagementProtection::negotiate(request.crypto, limits, &ap, &sta),
        Err(Error::UNSUPPORTED)
    );
    limits.features = limits.features.union(Qualified::BEACON_PROTECTION);
    assert_eq!(
        checked(ManagementProtection::negotiate(
            request.crypto,
            limits,
            &ap,
            &sta
        ))?,
        ManagementProtection {
            pmf: true,
            beacon: true
        }
    );
    sta.extend_from_slice(&ap[..22]); // duplicate RSNE
    assert!(Rsn::from_ies(&sta).is_err());
    assert!(Rsn::parse(&[1, 0, 0]).is_err());
    assert!(Rsn::parse(&[2, 0]).is_err());
    Ok(())
}

#[test]
fn retained_ap_command_preserves_original_beacon_bytes_and_sender_across_busy_phase() -> TestResult
{
    use wireless_cfg80211::runtime::{
        ap,
        connection::{Decode, Transport},
    };
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Ap)?;
    let mut frontend = Frontend::new(target.id().wiphy());
    let transport = Transport {
        context: context(),
        features: Features::default(),
        flags: 0,
    };
    let head = advertisement(MAC, b"test", false)?;
    let mut buffer = Some(ap_start_message(&head)?);
    let allocation = buffer.as_ref().ok_or("buffer")?.as_ptr();
    let mut scratch = [0; INDEX_LEN];
    let request = checked(ap::Request::accept(
        &mut buffer,
        transport,
        &registry,
        &frontend,
        &mut scratch,
    ))?;
    assert!(buffer.is_none());
    assert_eq!(request.target(), target);
    assert_eq!(request.transport().context.socket, transport.context.socket);
    assert_eq!(request.link(), LinkTarget::Legacy);

    // Accepted work must decode the original immutable bytes even while
    // its own lifecycle is busy. A new command is no longer admitted.
    frontend.ap = ApState::Busy;
    let mut decode = Decode {
        limits: frontend.limits(target.id().wiphy()),
        index: &mut scratch,
    };
    checked(request.with_command(&mut decode, |command| {
        let ap::Command::Start(start) = command else {
            return Err(Error::INVALID);
        };
        assert_eq!(start.beacon.head, Some(head.as_slice()));
        assert_eq!(start.ssid, Some(&b"test"[..]));
        assert_eq!(start.interval, 100);
        assert_eq!(start.dtim, 2);
        assert_eq!(start.channel.ok_or(Error::INVALID)?.center_khz(), 5_210_000);
        Ok(())
    }))?;
    let original = request.into_buffer();
    assert_eq!(original.as_ptr(), allocation);
    assert_eq!(
        error(prepare(context(), &original, 0, &registry, &frontend)),
        Some(-16)
    );

    // Rejected admission leaves the exact original allocation intact.
    let mut rejected = Some(original);
    assert_eq!(
        ap::Request::accept(&mut rejected, transport, &registry, &frontend, &mut scratch).err(),
        Some(Error::BUSY)
    );
    assert_eq!(rejected.as_ref().ok_or("rejected")?.as_ptr(), allocation);
    Ok(())
}

#[test]
fn split_sae_accepts_wpa3_without_the_wpa2_bit_and_still_requires_pmf() -> TestResult {
    use wireless_cfg80211::runtime::connection::Authentication;
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let limits = frontend.limits(target.id().wiphy());
    let rsne = [
        48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8, 0xc0, 0,
    ];
    let auth = station_auth_message(4, Some(&[1, 0, 126, 0, 19, 0]), false)?;
    let request = station_request(context(), &auth, &registry, &frontend)?;
    let sae = checked(Authentication::native_candidate(
        &request, limits, 0x11, &rsne,
    ))?;
    for (versions, mfp, allowed) in [(4, 1, true), (6, 1, true), (1, 1, false), (4, 0, false)] {
        let assoc = message(u::NL80211_CMD_ASSOCIATE, |a| {
            index(a)?;
            a.push(u::NL80211_ATTR_MAC, &PEER)?;
            a.push(u::NL80211_ATTR_SSID, b"test")?;
            a.u32(u::NL80211_ATTR_WIPHY_FREQ, 2412)?;
            a.flag(u::NL80211_ATTR_PRIVACY)?;
            a.u32(u::NL80211_ATTR_WPA_VERSIONS, versions)?;
            a.u32(u::NL80211_ATTR_CIPHER_SUITE_GROUP, CIPHERS[0])?;
            a.push(
                u::NL80211_ATTR_CIPHER_SUITES_PAIRWISE,
                &CIPHERS[0].to_ne_bytes(),
            )?;
            a.push(u::NL80211_ATTR_AKM_SUITES, &AKMS[1].to_ne_bytes())?;
            a.u32(u::NL80211_ATTR_USE_MFP, mfp)?;
            a.push(u::NL80211_ATTR_IE, &rsne)
        })?;
        let request = station_request(context(), &assoc, &registry, &frontend)?;
        let result = sae.association_candidate(&request, limits, 0x11, &rsne);
        if allowed {
            assert!(checked(result)?.pmf);
        } else {
            assert!(matches!(result, Err(dispatch::Error::PERMISSION)));
        }
    }
    Ok(())
}

#[test]
fn split_open_authentication_requires_one_pmkid_and_pmf_only_for_cached_sae() -> TestResult {
    use wireless_cfg80211::runtime::connection::Authentication;
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let limits = frontend.limits(target.id().wiphy());
    let mut ap = [
        48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8, 0x80, 0,
    ];
    let auth = station_auth_message(0, None, false)?;
    let request = station_request(context(), &auth, &registry, &frontend)?;
    for (suite, count, pmf, allowed) in [
        (AKMS[0], 0_u8, false, true),
        (AKMS[0], 1, false, true),
        (AKMS[1], 0, true, false),
        (AKMS[1], 1, true, true),
        (AKMS[1], 2, true, false),
        (AKMS[1], 1, false, false),
    ] {
        ap[16..20].copy_from_slice(&suite.to_be_bytes());
        let open = checked(Authentication::native_candidate(
            &request, limits, 0x11, &ap,
        ))?;
        let mut sta = ap.to_vec();
        sta[1] += 2 + count * 16;
        sta[20] = if pmf { 0x80 } else { 0 };
        sta.extend([count, 0]);
        sta.resize(2 + usize::from(sta[1]), 0x55);
        let assoc = message(u::NL80211_CMD_ASSOCIATE, |a| {
            index(a)?;
            a.push(u::NL80211_ATTR_MAC, &PEER)?;
            a.push(u::NL80211_ATTR_SSID, b"test")?;
            a.u32(u::NL80211_ATTR_WIPHY_FREQ, 2412)?;
            a.flag(u::NL80211_ATTR_PRIVACY)?;
            a.u32(
                u::NL80211_ATTR_WPA_VERSIONS,
                if suite == AKMS[1] { 4 } else { 2 },
            )?;
            a.u32(u::NL80211_ATTR_CIPHER_SUITE_GROUP, CIPHERS[0])?;
            a.push(
                u::NL80211_ATTR_CIPHER_SUITES_PAIRWISE,
                &CIPHERS[0].to_ne_bytes(),
            )?;
            a.push(u::NL80211_ATTR_AKM_SUITES, &suite.to_ne_bytes())?;
            a.u32(u::NL80211_ATTR_USE_MFP, u32::from(pmf))?;
            a.push(u::NL80211_ATTR_IE, &sta)
        })?;
        let association = station_request(context(), &assoc, &registry, &frontend)?;
        let result = open.association_candidate(&association, limits, 0x11, &ap);
        if allowed {
            assert_eq!(checked(result)?.pmf, pmf);
        } else {
            assert!(result.is_err());
        }
    }
    ap[16..20].copy_from_slice(&AKMS[1].to_be_bytes());
    ap[20] = 0;
    assert!(Authentication::native_candidate(&request, limits, 0x11, &ap).is_err());
    Ok(())
}

#[test]
fn native_candidate_rejects_stronger_incompatible_security_before_selection() -> TestResult {
    use wireless_cfg80211::runtime::connection::{Authentication, ManagementProtection};
    use wireless_mac80211::mlme::AuthOwner;
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let limits = frontend.limits(target.id().wiphy());
    let mut ap = [
        48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0x80, 0,
    ];
    let open = message(u::NL80211_CMD_CONNECT, |a| {
        index(a)?;
        a.push(u::NL80211_ATTR_SSID, b"test")
    })?;
    let Operation::Connect(request) =
        checked(prepare(context(), &open, 0, &registry, &frontend))?.operation
    else {
        return Err("connect".into());
    };
    assert_eq!(
        checked(Authentication::native_candidate(&request, limits, 1, &[]))?.owner,
        AuthOwner::Open
    );
    assert!(Authentication::native_candidate(&request, limits, 0x11, &ap).is_err());
    let protected = message(u::NL80211_CMD_CONNECT, |a| {
        index(a)?;
        a.push(u::NL80211_ATTR_SSID, b"test")?;
        a.flag(u::NL80211_ATTR_PRIVACY)?;
        a.u32(u::NL80211_ATTR_WPA_VERSIONS, 2)?;
        a.u32(u::NL80211_ATTR_CIPHER_SUITE_GROUP, CIPHERS[0])?;
        a.push(
            u::NL80211_ATTR_CIPHER_SUITES_PAIRWISE,
            &CIPHERS[0].to_ne_bytes(),
        )?;
        a.push(u::NL80211_ATTR_AKM_SUITES, &AKMS[0].to_ne_bytes())?;
        a.u32(u::NL80211_ATTR_USE_MFP, 1)?;
        a.push(u::NL80211_ATTR_IE, &ap)
    })?;
    let Operation::Connect(request) =
        checked(prepare(context(), &protected, 0, &registry, &frontend))?.operation
    else {
        return Err("connect".into());
    };
    assert_eq!(
        checked(Authentication::native_candidate(
            &request, limits, 0x11, &ap
        ))?
        .owner,
        AuthOwner::Open
    );
    assert!(checked(ManagementProtection::candidate(&request, limits, 0x11, &ap))?.pmf);
    assert!(Authentication::native_candidate(&request, limits, 1, &[]).is_err());
    // Actual cache ranking: the highest-signal and hinted candidates
    // are both incompatible. Carry the winning authentication result
    // with the exact weaker BSS hold rather than re-running selection.
    let mut slots = [bss::Slot::empty(), bss::Slot::empty(), bss::Slot::empty()];
    let mut cache = checked(bss::Cache::new(target.id().wiphy(), &mut slots))?;
    let mut weak = advertisement(PEER, b"test", false)?;
    weak[34] = 0x11;
    weak.extend(ap);
    let winner = checked(cache.inform(weak, meta(1, -6500)))?.id;
    let mut wrong = advertisement([2, 0, 0, 0, 0, 3], b"test", false)?;
    wrong[34] = 0x11;
    let mut sae = ap;
    sae[19] = 8;
    wrong.extend(sae);
    checked(cache.inform(wrong, meta(1, -2000)))?;
    checked(cache.inform(
        advertisement([2, 0, 0, 0, 0, 4], b"test", false)?,
        meta(1, -1000),
    ))?;
    let (hold, authentication) = checked(cache.select(request.bss, 2, |view| {
        let advertisement = view.latest();
        Authentication::native_candidate(
            &request,
            limits,
            advertisement.capability,
            advertisement.ies,
        )
        .ok()
    }))?;
    assert_eq!(hold.id(), winner);
    assert_eq!(authentication.owner, AuthOwner::Open);
    checked(cache.release(hold))?;
    ap[19] = 8; // strongest BSS offers SAE only, not the original PSK.
    assert!(Authentication::native_candidate(&request, limits, 0x11, &ap).is_err());
    ap[19] = 2;
    ap[20] = 0; // same cipher/AKM, but no required management protection.
    assert!(Authentication::native_candidate(&request, limits, 0x11, &ap).is_err());
    Ok(())
}

#[test]
fn retained_beacon_update_and_stop_do_not_requalify_against_replacement_owner() -> TestResult {
    use wireless_cfg80211::runtime::{
        ap,
        connection::{Decode, Transport},
    };
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Ap)?;
    let mut frontend = Frontend::new(target.id().wiphy());
    frontend.ap = ApState::Running;
    let transport = Transport {
        context: context(),
        features: Features::default(),
        flags: 0,
    };
    let head = advertisement(MAC, b"replacement", false)?;
    let mut update = Some(message(u::NL80211_CMD_SET_BEACON, |a| {
        index(a)?;
        a.push(u::NL80211_ATTR_BEACON_HEAD, &head)
    })?);
    let mut stop = Some(message(u::NL80211_CMD_STOP_AP, index)?);
    let mut scratch = [0; INDEX_LEN];
    let update = checked(ap::Request::accept(
        &mut update,
        transport,
        &registry,
        &frontend,
        &mut scratch,
    ))?;
    let stop = checked(ap::Request::accept(
        &mut stop,
        transport,
        &registry,
        &frontend,
        &mut scratch,
    ))?;
    let old = target.activation.ok_or("activation")?;
    checked(registry.stop(old))?;
    checked(registry.stopped_drained(old))?;
    let replacement = checked(registry.start(target.id()))?;
    checked(registry.publish_start(replacement))?;
    assert_ne!(replacement, old);
    assert_eq!(update.target().activation, Some(old));
    assert_eq!(stop.target().activation, Some(old));
    // Bytes can still be decoded, but neither request owns the replacement.
    let mut decode = Decode {
        limits: frontend.limits(target.id().wiphy()),
        index: &mut scratch,
    };
    checked(update.with_command(&mut decode, |command| {
        let ap::Command::Update(beacon) = command else {
            return Err(Error::INVALID);
        };
        assert_eq!(beacon.head, Some(head.as_slice()));
        Ok(())
    }))?;
    checked(stop.with_command(&mut decode, |command| {
        assert!(matches!(command, ap::Command::Stop));
        Ok(())
    }))?;
    Ok(())
}
