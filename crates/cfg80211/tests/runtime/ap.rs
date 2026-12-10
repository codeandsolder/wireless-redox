// SPDX-License-Identifier: GPL-2.0-only
//! Actual AP lifecycle with RF/inventory and original packet ownership.

use super::{CH, NS, Test, check, inventory, publish_role, rf_authority};
use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use wireless_cfg80211::{
    dispatch::{self, Error, LinkTarget, Socket, Target, ap, station},
    inventory::{self as inv, capability::Role},
    regulatory as rf,
    runtime::ap::Binding,
};
use wireless_mac80211::ap::{
    self as mac, BeaconOwner, BeaconTicket, GroupOwner,
    buffer::{Limits, OwnerSlot, PacketSlot, Pool},
    lifecycle::{AccessPoint, ApLink, Configuration, LinkId, LinkIdentity, Outcome, Phase},
    power_save::{GroupQueue, GroupReceipt, GroupTicket},
};

type Ap = AccessPoint<
    Box<rf::Grant>,
    Box<[u8; 38]>,
    [Option<NonZeroU64>; 1],
    Vec<Option<ApLink<Box<rf::Grant>, Box<[u8; 38]>>>>,
>;
type Packets = Pool<Box<u32>, [OwnerSlot; 2], [PacketSlot<Box<u32>>; 4]>;

const SOCKET: Socket = Socket {
    namespace: NS,
    incarnation: NS,
    port: NonZeroU32::MIN,
};

fn initiate(rf: &mut rf::Owner<'_, rf::Policy<'_>>) -> Test<rf::Grant> {
    let channel = check(rf::ChannelDef::new(
        CH,
        rf::Width::Mhz20,
        5_180_000,
        None,
        0,
    ))?;
    check(rf.request(
        rf::Request {
            channel,
            operation: rf::Operation::Initiate(rf::PowerClass::Legacy),
            phy: rf::Phy::Eht,
            power: Some(rf::PowerEvidence {
                eirp_gain: 600,
                antenna_gain: 400,
                spectral_spreading: 1000,
            }),
            expires_ms: 1000,
        },
        1,
    ))
}

fn start_request(target: Target, head: &[u8], channel: rf::ChannelDef) -> ap::Start<'_> {
    ap::Start {
        target,
        link: LinkTarget::Legacy,
        channel: Some(channel),
        interval: 100,
        dtim: 1,
        ssid: Some(b"ap"),
        hidden: 0,
        beacon: ap::Beacon {
            head: Some(head),
            tail: None,
            ies: None,
            probe_ies: None,
            assoc_ies: None,
            probe_response: None,
        },
        crypto: station::Crypto {
            privacy: false,
            wpa_versions: 0,
            pairwise: station::Suites::default(),
            group: None,
            akms: station::Suites::default(),
            mfp: 0,
            handshake_1x: false,
            pmk: None,
            port: station::ControlPort {
                controlled: false,
                ethertype: 0x888e,
                transport: station::PortTransport::Ethernet,
                no_encrypt: false,
            },
        },
        auth: None,
        spatial_reuse: None,
    }
}

fn spatial_reuse_control() -> Test<wireless_cfg80211::spatial_reuse::ControlConfig> {
    use wireless_cfg80211::{
        nl80211::{
            decoder::{Features, INDEX_LEN, RequestHeader},
            uapi as u,
        },
        spatial_reuse::ControlConfig,
    };
    // Generic netlink command/version, then a 12-byte nested HE_OBSS_PD
    // attribute containing a 5-byte SR_CTRL attribute and alignment padding.
    let mut wire = [
        u::NL80211_CMD_START_AP,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    wire[4..6].copy_from_slice(&12_u16.to_ne_bytes());
    wire[6..8].copy_from_slice(&0x8117_u16.to_ne_bytes());
    wire[8..10].copy_from_slice(&5_u16.to_ne_bytes());
    wire[10..12].copy_from_slice(&6_u16.to_ne_bytes());
    let mut index = [0; INDEX_LEN];
    let request = check(RequestHeader::parse(&wire, 1, Features::default()))?;
    let request = check(request.validate(&mut index))?;
    check(ControlConfig::from_request(&request))?.ok_or_else(|| "missing SR control".into())
}

fn start(
    reg: &inv::Registry<'_, inv::Profile<'static>>,
    rf: &mut rf::Owner<'_, rf::Policy<'_>>,
    activation: inv::Activation,
    grant: &rf::Grant,
) -> Test<(Ap, LinkIdentity, Binding)> {
    let id = activation.interface();
    let target = Target {
        interface: check(reg.resolve(
            NS,
            inv::Selector {
                wdev: Some(id.wire().get()),
                ..inv::Selector::default()
            },
        ))?,
        activation: Some(activation),
    };
    let mut ap = check(AccessPoint::new(
        id.wire(),
        mac::lifecycle::Role::Ap,
        [None; 1],
        vec![None],
    ))?;
    let native = check(ap.add_link(LinkId::LEGACY))?;
    let link = check(ap.link_mut(native))?;
    let binding = check(Binding::new(reg, SOCKET, target, LinkTarget::Legacy, link))?;
    let mut head = [0; 38];
    head[0] = 0x80;
    head[32] = 100;
    let mut request = start_request(target, &head, grant.request.channel);
    let config = Configuration {
        channel: Box::new(*grant),
        template: Box::new(head),
        dtim_period: NonZeroU8::MIN,
        beacon_owner: BeaconOwner::Host,
        group_owner: GroupOwner::Host,
    };
    request.spatial_reuse = Some(spatial_reuse_control()?);
    let (error, config) = binding
        .start(reg, rf, link, &request, config, 2)
        .err()
        .ok_or("unqualified spatial reuse start accepted")?;
    assert_eq!(error, Error::UNSUPPORTED);
    assert_eq!(link.phase(), Phase::Stopped);
    assert_eq!(*config.channel, *grant);
    assert_eq!(*config.template, head);
    request.spatial_reuse = None;
    let ticket = check(binding.start(reg, rf, link, &request, config, 2))?;
    assert!(!link.data_allowed());
    check(binding.publish(reg, rf, link, ticket, 3))?;
    check(link.complete(ticket, Outcome::Applied))?;
    assert!(link.data_allowed());
    Ok((ap, native, binding))
}

fn pool() -> Test<Packets> {
    check(Pool::new(
        NS,
        Limits {
            normal: 4,
            filtered: 0,
        },
        core::array::from_fn(|_| OwnerSlot::default()),
        core::array::from_fn(|_| PacketSlot::default()),
    ))
}

fn group(
    reg: &inv::Registry<'_, inv::Profile<'static>>,
    rf: &mut rf::Owner<'_, rf::Policy<'_>>,
    ap: &mut Ap,
    binding: Binding,
    pool: &mut Packets,
) -> Test<(GroupQueue, GroupTicket, Box<u32>, BeaconTicket)> {
    let link = check(ap.link_mut(binding.native()))?;
    let clock = link.clock_mut().ok_or("clock")?;
    let mut group = check(GroupQueue::new(pool, clock))?;
    check(group.push(pool, clock, Box::new(42), 4, &mut []))?;
    let beacon = check(clock.reserve(true))?;
    check(binding.publish_beacon(reg, rf, link, beacon, 4))?;
    let clock = link.clock_mut().ok_or("clock")?;
    check(clock.complete(beacon, true))?;
    let (packet, ticket) = check(group.reserve(pool, clock, beacon))?
        .ok_or("group")?
        .into_parts();
    Ok((group, ticket, packet, beacon))
}

fn publish_group(
    reg: &inv::Registry<'_, inv::Profile<'static>>,
    rf: &mut rf::Owner<'_, rf::Policy<'_>>,
    ap: &mut Ap,
    binding: Binding,
    group: &mut GroupQueue,
    pool: &mut Packets,
    ticket: GroupTicket,
) -> Test<GroupReceipt> {
    let link = check(ap.link_mut(binding.native()))?;
    let (receipt, more) = check(binding.arm_group(reg, rf, link, (group, pool), ticket, 5))?;
    assert!(!more);
    check(group.commit(pool, link.clock_mut().ok_or("clock")?, ticket))?;
    assert!(!check(group.drained(pool))?);
    Ok(receipt)
}

#[test]
fn actual_dtim_group_owner_survives_rf_revoke_and_stop() -> Test {
    let mut authority = rf_authority()?;
    let mut rf = authority.owner();
    let grant = initiate(&mut rf)?;
    let mut inventory = inventory()?;
    let mut reg = inventory.registry();
    let (activation, id) = publish_role(&mut reg, &grant, Role::Ap)?;
    let (mut ap, native, binding) = start(&reg, &mut rf, activation, &grant)?;
    let mut pool = pool()?;
    let (mut group, ticket, packet, beacon) = group(&reg, &mut rf, &mut ap, binding, &mut pool)?;
    let receipt = publish_group(
        &reg, &mut rf, &mut ap, binding, &mut group, &mut pool, ticket,
    )?;
    check(rf.revoke(grant.ticket, 6))?;
    let link = check(ap.link_mut(native))?;
    assert_eq!(
        binding.publish_beacon(&reg, &mut rf, link, beacon, 7),
        Err(Error::STALE)
    );
    assert_eq!(binding.validate(&reg, &mut rf, link, 7), Err(Error::STALE));
    check(reg.close_link(id))?;
    check(group.close(&mut pool))?;
    assert_eq!(group.retire(&mut pool), Err(mac::Error::Busy));
    let stop = check(dispatch::owners::stop_ap(link))?;
    check(binding.publish(&reg, &mut rf, link, stop, 8))?;
    // Only the original terminal owner, not DMA consumption or RF closure,
    // makes group retirement legal.
    assert_eq!(*packet, 42);
    check(group.complete(receipt))?;
    check(group.retire(&mut pool))?;
    let retired = check(link.complete(stop, Outcome::Applied))?;
    assert_eq!(link.phase(), Phase::Stopped);
    let retained = retired.active.ok_or("original config")?;
    assert_eq!(*retained.channel, grant);
    check(rf.release_after_drain(retained.channel.ticket, None, 9))?;
    check(reg.retire_link_drained(id))?;
    check(ap.remove_link(native))?;
    let replacement = check(ap.add_link(LinkId::LEGACY))?;
    assert_ne!(replacement, native);
    assert_eq!(
        binding.validate(&reg, &mut rf, check(ap.link(replacement))?, 10),
        Err(Error::STALE)
    );
    Ok(())
}

type OwnedLink = ApLink<Box<rf::Grant>, Box<[u8; 38]>>;

fn announce(
    reg: &mut inv::Registry<'_, inv::Profile<'static>>,
    rf: &mut rf::Owner<'_, rf::Policy<'_>>,
    link: &mut OwnedLink,
    binding: Binding,
    activation: inv::Activation,
    old: &rf::Grant,
) -> Test<(
    wireless_cfg80211::runtime::ap::SwitchBinding,
    wireless_cfg80211::runtime::ap::Change,
    rf::Grant,
)> {
    use wireless_cfg80211::runtime::ap::{Change, ProposedSwitch};
    let channel = check(rf::ChannelDef::new(
        wireless_ieee80211::channel::Channel {
            band: CH.band,
            number: 44,
        },
        rf::Width::Mhz20,
        5_220_000,
        None,
        0,
    ))?;
    let (retune, new) = check(rf.begin_retune(
        rf::Request {
            channel,
            ..old.request
        },
        5,
    ))?;
    let change = Change {
        inventory: check(reg.begin_change(activation.interface().wiphy()))?,
        rf: retune,
    };
    check(reg.stage_change(
        change.inventory,
        binding.inventory(),
        inv::ChannelConfig {
            channel: Some(wireless_cfg80211::runtime::station::channel_use(&new)),
            beacon_interval: Some(100),
        },
    ))?;
    check(reg.prepare_change(change.inventory))?;
    let target = Target {
        interface: check(reg.resolve(
            NS,
            inv::Selector {
                wdev: Some(activation.interface().wire().get()),
                ..inv::Selector::default()
            },
        ))?,
        activation: Some(activation),
    };
    let mut head = [0; 38];
    head[0] = 0x80;
    head[32] = 100;
    let beacon = start_request(target, &head, channel).beacon;
    let request = ap::Switch {
        target,
        link: LinkTarget::Legacy,
        channel,
        count: 3,
        block_tx: true,
        during: beacon,
        after: beacon,
        offsets: &[],
        probe_offsets: &[],
    };
    let proposed = ProposedSwitch {
        change,
        config: mac::lifecycle::Switch {
            target: Configuration {
                channel: Box::new(new),
                template: Box::new(head),
                dtim_period: NonZeroU8::MIN,
                beacon_owner: BeaconOwner::Host,
                group_owner: GroupOwner::Host,
            },
            announcement: Some(Box::new(head)),
            count: 3,
            block_tx: true,
        },
    };
    let switch = check(binding.announce(reg, rf, link, &request, proposed, 5))?;
    Ok((switch, change, new))
}

fn countdown(
    reg: &inv::Registry<'_, inv::Profile<'static>>,
    rf: &mut rf::Owner<'_, rf::Policy<'_>>,
    link: &mut OwnedLink,
    binding: Binding,
    switch: wireless_cfg80211::runtime::ap::SwitchBinding,
) -> Test {
    for (count, now) in [(2, 6), (1, 7)] {
        assert_eq!(link.announcement_count(), Some(count));
        let beacon = check(link.clock_mut().ok_or("clock")?.reserve(false))?;
        check(binding.publish_beacon(reg, rf, link, beacon, now))?;
        check(link.clock_mut().ok_or("clock")?.complete(beacon, true))?;
        check(link.announcement_transmitted(switch.announcement(), beacon, count))?;
    }
    assert_eq!(link.phase(), Phase::SwitchReady);
    Ok(())
}

#[test]
fn csa_waits_for_real_beacons_and_physical_context_retirement() -> Test {
    let mut authority = rf_authority()?;
    let mut rf = authority.owner();
    let old = initiate(&mut rf)?;
    let mut inventory = inventory()?;
    let mut reg = inventory.registry();
    let (activation, id) = publish_role(&mut reg, &old, Role::Ap)?;
    let (mut ap, native, binding) = start(&reg, &mut rf, activation, &old)?;
    let link = check(ap.link_mut(native))?;
    let (switch, change, new) = announce(&mut reg, &mut rf, link, binding, activation, &old)?;
    assert!(!link.data_allowed());
    assert!(switch.reserve(&reg, &mut rf, link, 5).is_err());
    assert!(rf.validate(new.ticket, true, 5).is_err());
    countdown(&reg, &mut rf, link, binding, switch)?;
    let ticket = check(switch.reserve(&reg, &mut rf, link, 8))?;
    assert_eq!(
        switch.publish(&reg, &mut rf, link, ticket, 8),
        Err(Error::BUSY)
    );
    check(rf.arm_retune(change.rf, 9))?;
    assert!(rf.prepare_retune(change.rf, 9).is_err());
    check(rf.release_after_drain(old.ticket, None, 10))?;
    check(rf.prepare_retune(change.rf, 11))?;
    check(switch.publish(&reg, &mut rf, link, ticket, 12))?;
    assert!(switch.complete(&reg, &mut rf, link, ticket, 12).is_err());
    check(rf.commit_retune(change.rf, 13))?;
    assert!(switch.complete(&reg, &mut rf, link, ticket, 13).is_err());
    check(reg.commit_change(change.inventory))?;
    let retired = check(switch.complete(&reg, &mut rf, link, ticket, 14))?;
    assert_eq!(*retired.active.ok_or("original")?.channel, old);
    assert!(retired.template.is_some());
    assert!(link.data_allowed());
    assert_eq!(check(binding.validate(&reg, &mut rf, link, 15))?, &new);
    assert_eq!(
        check(reg.live_link(id))?.channel,
        Some(wireless_cfg80211::runtime::station::channel_use(&new))
    );
    assert!(switch.fault(link).is_err());
    Ok(())
}

#[test]
fn csa_cancel_and_irreversible_failure_preserve_original_owners() -> Test {
    let mut authority = rf_authority()?;
    let mut rf = authority.owner();
    let old = initiate(&mut rf)?;
    let mut inventory = inventory()?;
    let mut reg = inventory.registry();
    let (activation, _) = publish_role(&mut reg, &old, Role::Ap)?;
    let (mut ap, native, binding) = start(&reg, &mut rf, activation, &old)?;
    let link = check(ap.link_mut(native))?;
    let (switch, change, _) = announce(&mut reg, &mut rf, link, binding, activation, &old)?;
    let retained = check(switch.cancel(&reg, &mut rf, link, 5))?;
    assert!(retained.announcement.is_some());
    check(rf.cancel_retune(change.rf, 5))?;
    check(reg.rollback_change_restored(change.inventory))?;
    assert!(link.data_allowed());
    let (switch, change, new) = announce(&mut reg, &mut rf, link, binding, activation, &old)?;
    countdown(&reg, &mut rf, link, binding, switch)?;
    let ticket = check(switch.reserve(&reg, &mut rf, link, 8))?;
    check(rf.arm_retune(change.rf, 9))?;
    check(rf.release_after_drain(old.ticket, None, 10))?;
    check(rf.prepare_retune(change.rf, 11))?;
    check(switch.publish(&reg, &mut rf, link, ticket, 12))?;
    check(switch.fault(link))?;
    assert_eq!(link.phase(), Phase::Faulted);
    assert!(!link.data_allowed());
    assert_eq!(*link.active().ok_or("old owner")?.channel, old);
    assert_eq!(*link.csa().ok_or("replacement owner")?.target.channel, new);
    assert!(switch.complete(&reg, &mut rf, link, ticket, 13).is_err());
    check(rf.abandon_retune_fenced(change.rf, 14))?;
    check(reg.fence_failed_change(change.inventory))?;
    Ok(())
}

#[test]
fn ap_expiry_extension_reuses_exact_template_and_clock_without_stale_snapshot() -> Test {
    let mut authority = rf_authority()?;
    let mut rf = authority.owner();
    let original = initiate(&mut rf)?;
    let mut inventory = inventory()?;
    let mut reg = inventory.registry();
    let (activation, _) = publish_role(&mut reg, &original, Role::Ap)?;
    let (mut ap, native, binding) = start(&reg, &mut rf, activation, &original)?;
    let link = check(ap.link_mut(native))?;
    let pointer = link.active().ok_or("template")?.template.as_ptr();
    let beacon = check(link.clock_mut().ok_or("clock")?.reserve(false))?;
    check(binding.publish_beacon(&reg, &mut rf, link, beacon, 4))?;
    let renewed = check(binding.renew(&reg, &mut rf, link, 2000, 5))?;
    assert!(renewed.extends(&original));
    assert_eq!(renewed.admission.expires_ms, 2000);
    assert_eq!(rf.next_deadline(), Some(2000));
    assert_eq!(
        binding.renew(&reg, &mut rf, link, 1500, 6),
        Err(Error::PERMISSION)
    );
    assert_eq!(
        check(binding.validate(&reg, &mut rf, link, 1001))?,
        &renewed
    );
    assert_eq!(link.active().ok_or("template")?.template.as_ptr(), pointer);
    check(link.clock_mut().ok_or("clock")?.complete(beacon, true))?;
    let next = check(link.clock_mut().ok_or("clock")?.reserve(false))?;
    check(binding.publish_beacon(&reg, &mut rf, link, next, 1999))?;
    assert_eq!(
        binding.renew(&reg, &mut rf, link, 3000, 2000),
        Err(Error::STALE)
    );
    assert_eq!(
        binding.validate(&reg, &mut rf, link, 2000),
        Err(Error::STALE)
    );
    check(link.clock_mut().ok_or("clock")?.complete(next, true))?;
    let stop = check(link.stop())?;
    check(binding.publish(&reg, &mut rf, link, stop, 2001))?;
    let retired = check(link.complete(stop, Outcome::Applied))?;
    assert_eq!(*retired.active.ok_or("original")?.channel, original);
    check(rf.release_after_drain(original.ticket, None, 2002))?;
    Ok(())
}

#[test]
fn ap_unicast_grant_revalidated_at_doorbell_without_losing_original_packet() -> Test {
    use core::num::NonZeroU16;
    use wireless_cfg80211::runtime::ap::{DataGate, DataLink};
    use wireless_ieee80211::{msdu::Ethernet, scatter::Span};
    use wireless_mac80211::{
        ap::{
            AccessCategories, Aid,
            power_save::{MaxService, PowerSaveOwner, Station, StationPolicy},
        },
        runtime::tx::{self as tx, PortPolicy, Radio, SequenceSource},
        rx_security::{Keys, Scope},
        tx_scheduler::{self as sched, Ac, Cancel, Selection, Traffic},
    };

    let mut authority = rf_authority()?;
    let mut rf = authority.owner();
    let grant = initiate(&mut rf)?;
    let mut inventory = inventory()?;
    let mut reg = inventory.registry();
    let (activation, _) = publish_role(&mut reg, &grant, Role::Ap)?;
    let (mut ap, native, binding) = start(&reg, &mut rf, activation, &grant)?;
    let association = check(ap.associate(check(Aid::new(1))?))?;
    let mut ps_pool = pool()?;
    let ps = check(Station::new(
        &mut ps_pool,
        association,
        StationPolicy {
            sleep: PowerSaveOwner::Firmware,
            service: PowerSaveOwner::Firmware,
            tim: PowerSaveOwner::Firmware,
        },
        check(AccessCategories::new(15))?,
        MaxService::Two,
    ))?;
    let mut radio = check(Radio::<Vec<u8>, _, _, _>::new(
        NS,
        sched::Policy {
            aql: true,
            tx_airtime: true,
            rx_airtime: true,
            threshold: 1024,
            limits: [sched::Limits::new(512, 1024).ok_or("limits")?; 4],
            weight: NonZeroU16::new(256).ok_or("weight")?,
            active_us: 100_000,
        },
        [sched::OwnerSlot::default()],
        (0..4)
            .map(|_| sched::QueueSlot::default())
            .collect::<Vec<_>>(),
        (0..4)
            .map(|_| sched::PacketSlot::default())
            .collect::<Vec<_>>(),
    ))?;
    let address = [2, 0, 0, 0, 0, 3];
    let mut peer = check(radio.register_ap(
        &ap,
        tx::ap::Spec {
            association,
            lifetime: NS,
            address,
            policy: PortPolicy {
                ethertype: 0x888e,
                clear_control: true,
                protected_data: false,
            },
            sequences: [SequenceSource::Device; 16],
        },
        Keys::<[u8; 16]>::new(Scope::Pairwise { peer: NS }, false),
    ))?;
    check(peer.port(&ap, true))?;
    let link = || DataLink {
        binding,
        shared: tx::ap::Link {
            ap: &ap,
            peer: &peer,
            power_save: &ps,
            identity: native,
        },
    };
    let route = check(radio.add_ap_queue(&link().shared, Traffic::NonQos))?;
    let mut packet = vec![0; 32];
    packet[..6].copy_from_slice(&address);
    packet[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    packet[12..14].copy_from_slice(&0x800_u16.to_be_bytes());
    let pointer = packet.as_ptr();
    check(DataGate::new(&reg, &mut rf, &mut radio, (4, 4000)).enqueue(
        &link(),
        route,
        packet,
        |p| Ethernet::from_wire(Span::linear(p)).ok().map(|f| f.header),
    ))?;
    assert!(radio.start_round(Ac::BestEffort));
    let queue = loop {
        match check(radio.next_queue(Ac::BestEffort))? {
            Selection::Ready(queue) => break queue,
            Selection::Retry => (),
            Selection::Blocked => return Err("blocked".into()),
        }
    };
    let mut reserved = None;
    let r = check(DataGate::new(&reg, &mut rf, &mut radio, (4, 4000)).reserve(
        &link(),
        queue,
        |_| 100,
        &mut reserved,
    ))?;
    let publication =
        check(DataGate::new(&reg, &mut rf, &mut radio, (4, 4000)).prepare(&link(), r))?;
    assert_eq!(publication.grant(), grant);
    check(rf.revoke(grant.ticket, 5))?;
    assert_eq!(
        DataGate::new(&reg, &mut rf, &mut radio, (6, 6000)).arm_batch(
            &[publication],
            |p| p,
            |_| Ok(link())
        ),
        Err(Error::STALE)
    );
    let (packet, r) = reserved.take().ok_or("reserved")?.into_parts();
    assert_eq!(packet.as_ptr(), pointer);
    let returned = check(radio.cancel(r, packet, Cancel::Return, 6000))?.ok_or("returned")?;
    assert_eq!(returned.retire().0.as_ptr(), pointer);
    check(radio.return_queue(queue, 6001))?;
    assert_eq!(radio.pending_us(), 0);
    Ok(())
}
