// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU64};
use wireless_ath12k::{
    htt::{MloPeerMap, PeerMap},
    key_program::{Error, GroupTxKey, QueueStep, Transaction},
    peer::WireEvent,
    peer::{
        Generations, LinkId, LinkSlot, LinkSpec, MLD_COUNT, Mode, Registry, StationId, StationSlot,
    },
    reo::{
        self, Allocation, AllocationId, CommandRing, Kind, Peer, Pending, Queue, State, Ticket, Tid,
    },
    srng::{Geometry, RemoteIo, Slot, Source, SourceIo},
    transport::{BootIdentity, Radio},
    wmi_assoc::{Association, LinkFlags, MAX_BYTES, Mlo},
    wmi_key::{self, Lane, Target},
    wmi_peer::{Address, Event},
};
use wireless_mac80211::{
    ap::port::group_epoch,
    runtime::tx::{PortPolicy, Protection},
    rx_security::{Algorithm, Install, Keys, Operation, Outcome, Phase, Scope},
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const BOOT2: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN.saturating_add(1),
    ..BOOT
};
const ADDR: [u8; 6] = [2, 1, 2, 3, 4, 5];
const ADDR2: [u8; 6] = [2, 6, 7, 8, 9, 10];
const MLD: [u8; 6] = [2, 11, 12, 13, 14, 15];
type TestResult = Result<(), String>;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
const fn radio(boot: BootIdentity, pdev: u8) -> Radio {
    Radio {
        boot,
        firmware_pdev: pdev as u32,
    }
}
fn publish(
    tx: &Transaction<
        impl wireless_ath12k::key_program::Storage<Option<wireless_ath12k::key_program::LinkStep>>,
        impl wireless_ath12k::key_program::Storage<wireless_ath12k::key_program::QueueStep>,
    >,
    link: LinkId,
    lane: &mut Lane,
) -> Result<(), Error> {
    lane.publish(tx.pending_ticket(link).ok_or(Error::WrongStep)?)?;
    Ok(())
}
fn complete(
    tx: &mut Transaction<
        impl wireless_ath12k::key_program::Storage<Option<wireless_ath12k::key_program::LinkStep>>,
        impl wireless_ath12k::key_program::Storage<wireless_ath12k::key_program::QueueStep>,
    >,
    link: LinkId,
    lane: &mut Lane,
    boot: BootIdentity,
    event: wmi_key::Completion,
) -> Result<(), Error> {
    lane.check_published(tx.pending_ticket(link).ok_or(Error::WrongStep)?)?;
    tx.retire_wmi(lane.complete(boot, event)?)
}
fn timeout(
    tx: &mut Transaction<
        impl wireless_ath12k::key_program::Storage<Option<wireless_ath12k::key_program::LinkStep>>,
        impl wireless_ath12k::key_program::Storage<wireless_ath12k::key_program::QueueStep>,
    >,
    link: LinkId,
    lane: &mut Lane,
) -> Result<(), Error> {
    tx.retire_wmi(lane.timeout(tx.pending_ticket(link).ok_or(Error::WrongStep)?)?)
}
fn cancel(
    tx: &mut Transaction<
        impl wireless_ath12k::key_program::Storage<Option<wireless_ath12k::key_program::LinkStep>>,
        impl wireless_ath12k::key_program::Storage<wireless_ath12k::key_program::QueueStep>,
    >,
    link: LinkId,
    lane: &mut Lane,
) -> Result<(), Error> {
    tx.retire_wmi(lane.cancel(tx.pending_ticket(link).ok_or(Error::WrongStep)?)?)
}

fn with_station(
    test: impl FnOnce(&mut Registry<'_>, StationId, [LinkId; 2]) -> TestResult,
) -> TestResult {
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 2];
    let mut links = [LinkSlot::default(); 3];
    let mut ids = [None; 128];
    let mut mlds = [None; MLD_COUNT];
    let mut boots = [None; wireless_ath12k::platform_lifecycle::MAX_DEVICES];
    boots[0] = Some(BOOT);
    boots[1] = Some(BOOT2);
    let mut registry = check(Registry::new(
        &mut generations,
        boots,
        64,
        &mut stations,
        &mut links,
        &mut ids,
        &mut mlds,
    ))?;
    let station = check(registry.create_station(MLD, Mode::FirmwareMld))?;
    let mut created = [None; 2];
    for (device, address, boot) in [(0, ADDR, BOOT), (1, ADDR2, BOOT2)] {
        let spec = LinkSpec {
            device,
            pdev: device,
            hardware_link: device,
            logical_link: device,
            ieee_link: device,
            vif: wireless_ath12k::transport::VifTarget {
                radio: wireless_ath12k::transport::Radio {
                    boot,
                    firmware_pdev: u32::from(device),
                },
                vdev: u32::from(device),
                incarnation: NonZeroU64::MIN,
            },
            address,
        };
        let link = check(registry.create_link(station, spec))?;
        let command = check(registry.prepare_create(
            link,
            wireless_ath12k::wmi_peer::Kind::Default,
            &mut [0; 36],
        ))?;
        check(registry.publication(command.ticket()))?.commit();
        check(registry.map_link(
            device,
            boot,
            PeerMap {
                vdev: device,
                peer: 12,
                address,
                hardware: None,
            },
        ))?;
        let params = Association {
            nss: 1,
            new_assoc: true,
            mlo: Some(Mlo {
                address: MLD,
                flags: LinkFlags {
                    association: device == 0,
                    ..LinkFlags::default()
                },
                peer_id: None,
                ieee_link: u32::from(device),
                eml_cap: 0,
                partners: &[],
            }),
            ..Association::default()
        };
        let command = check(registry.prepare_associate(link, &params, &mut [0; MAX_BYTES]))?;
        check(registry.publication(command.ticket()))?.commit();
        if device == 0 {
            check(registry.map_mld(
                device,
                boot,
                MloPeerMap {
                    firmware_id: 9,
                    address: MLD,
                },
            ))?;
        }
        check(registry.receive(
            boot,
            WireEvent::Wmi(Event::Associated(Address {
                vdev: u32::from(device),
                peer: address,
            })),
        ))?;
        check(registry.activate(link))?;
        created[usize::from(device)] = Some(link);
    }
    test(
        &mut registry,
        station,
        [created[0].ok_or("link")?, created[1].ok_or("link")?],
    )
}
fn stage(keys: &mut Keys<[u8; 16]>) -> Result<Operation, String> {
    let mut proposed = Some([0x42; 16]);
    let mut retired = None;
    match check(keys.stage(0, Algorithm::Ccmp128, None, &mut proposed, &mut retired))? {
        Install::Program(operation) => Ok(operation),
        Install::Existing(_) => Err("existing".into()),
    }
}
const fn reply(device: u8, status: u32, kind: wmi_key::Kind) -> wmi_key::Completion {
    wmi_key::Completion {
        target: Target {
            vdev: device as u32,
            peer: if device == 0 { ADDR } else { ADDR2 },
            index: 0,
            kind,
        },
        status,
    }
}
fn allocation(boot: BootIdentity, serial: NonZeroU64) -> Result<Allocation, String> {
    check(Allocation::new(
        AllocationId { boot, serial },
        0x10000,
        128,
        Peer::Mld(9),
        Tid::NON_QOS,
    ))
}
#[derive(Debug, Default)]
struct Io {
    writes: usize,
}
impl RemoteIo for Io {
    fn read_remote(&mut self) -> u32 {
        0
    }
    fn acquire_remote(&mut self) {}
}
impl SourceIo for Io {
    fn publish_head(&mut self, _words: u32) {}
}
type TestRing<'a> = CommandRing<Io, Ticket, &'a mut [Option<Pending<Ticket>>]>;

fn ring(
    boot: BootIdentity,
    pending: &mut [Option<Pending<Ticket>>],
) -> Result<TestRing<'_>, String> {
    let source = Source::new(check(Geometry::new(3, 48))?, Io::default());
    check(CommandRing::new(boot, &mut Some((source, pending))))
}
fn write(io: &mut Io, slot: Slot, bytes: &[u8; 48]) -> Result<(), reo::Error> {
    let number = u16::from_le_bytes([bytes[8], bytes[9]]);
    if u32::from(number) != slot.index() + 1 {
        return Err(reo::Error::InvalidCommandNumber);
    }
    io.writes += 1;
    Ok(())
}
fn status(number: NonZeroU16, outcome: u32) -> Result<reo::Status, String> {
    let mut bytes = [0; 8];
    bytes[..4].copy_from_slice(&(u32::from(number.get()) | (outcome << 26)).to_le_bytes());
    check(reo::Status::parse(Kind::UpdateQueue.status_tag(), &bytes))
}

fn assert_exclusive_claim(
    registry: &Registry<'_>,
    station: StationId,
    keys: &mut Keys<[u8; 16]>,
    op: Operation,
    allocations: [Allocation; 2],
) {
    assert_eq!(
        keys.finish_install(op, Outcome::Accepted),
        Err(wireless_mac80211::rx_security::Error::Busy)
    );
    let mut duplicate_links = [None; 2];
    let mut duplicate_queues = allocations.map(QueueStep::new);
    assert!(matches!(
        Transaction::new(
            registry,
            station,
            keys,
            op,
            &mut duplicate_links,
            &mut duplicate_queues
        ),
        Err(Error::Key(wireless_mac80211::rx_security::Error::Busy))
    ));
}

#[test]
fn both_link_and_queue_acknowledgements_are_required() -> TestResult {
    with_station(|registry, station, links| {
        let mut keys = Keys::new(
            Scope::Pairwise {
                peer: station.generation(),
            },
            false,
        );
        let op = stage(&mut keys)?;
        let allocations = [
            allocation(BOOT, NonZeroU64::MIN)?,
            allocation(BOOT2, NonZeroU64::MIN)?,
        ];
        let mut queue_steps = allocations.map(QueueStep::new);
        let mut link_steps = [None; 2];
        let mut tx = check(Transaction::new(
            registry,
            station,
            &mut keys,
            op,
            &mut link_steps,
            &mut queue_steps,
        ))?;
        assert_exclusive_claim(registry, station, &mut keys, op, allocations);
        let mut a = Lane::new(radio(BOOT, 0));
        let mut b = Lane::new(radio(BOOT2, 1));
        let mut wrong = Lane::new(radio(BOOT, 1));
        assert_eq!(tx.reserve(links[0], &mut wrong), Err(Error::WrongStep));
        let mut encoded = [0; 144];
        assert_eq!(check(tx.encode(&keys, links[1], &mut encoded))?, 128);
        assert_eq!(&encoded[112..128], &[0x42; 16]);
        check(tx.reserve(links[0], &mut a))?;
        check(tx.reserve(links[1], &mut b))?;
        check(publish(&tx, links[0], &mut a))?;
        check(publish(&tx, links[1], &mut b))?;
        assert!(
            complete(
                &mut tx,
                links[0],
                &mut a,
                BOOT2,
                reply(0, 0, wmi_key::Kind::Pairwise)
            )
            .is_err()
        );
        check(complete(
            &mut tx,
            links[1],
            &mut b,
            BOOT2,
            reply(1, 0, wmi_key::Kind::Pairwise),
        ))?;
        let mut qa = Queue::new(allocations[0], ());
        let mut qb = Queue::new(allocations[1], ());
        let mut pa = [None, None, None];
        let mut pb = [None, None, None];
        let mut ra = ring(BOOT, &mut pa)?;
        let mut rb = ring(BOOT2, &mut pb)?;
        assert!(tx.stage_reo(&mut ra, &mut qa, 0, write).is_err());
        assert_eq!(
            tx.finish(registry, &mut keys, &allocations),
            Err(Error::Pending)
        );
        check(complete(
            &mut tx,
            links[0],
            &mut a,
            BOOT,
            reply(0, 0, wmi_key::Kind::Pairwise),
        ))?;
        check(tx.stage_reo(&mut ra, &mut qa, 0, write))?;
        check(tx.stage_reo(&mut rb, &mut qb, 0, write))?;
        assert_eq!(ra.publish(), 1);
        assert_eq!(rb.publish(), 1);
        let success = status(NonZeroU16::MIN, 0)?;
        let ca = check(ra.complete(BOOT, success))?;
        assert_eq!(tx.complete_reo(&mut qb, &ca, 0), Err(Error::WrongStep));
        check(tx.complete_reo(&mut qa, &ca, 0))?;
        assert_eq!(
            tx.finish(registry, &mut keys, &allocations),
            Err(Error::Pending)
        );
        assert_eq!(keys.live(0), None);
        check(tx.complete_reo(&mut qb, &check(rb.complete(BOOT2, success))?, 0))?;
        assert_eq!(
            check(tx.finish(registry, &mut keys, &allocations))?,
            Outcome::Accepted
        );
        assert_eq!(keys.live(0), Some(op.identity()));
        assert_eq!(qa.state(), State::Live);
        assert_eq!(qb.state(), State::Live);
        Ok(())
    })
}

#[test]
fn partial_wmi_failure_drains_other_lane_and_faults_key() -> TestResult {
    with_station(|registry, station, links| {
        let mut keys = Keys::new(
            Scope::Pairwise {
                peer: station.generation(),
            },
            false,
        );
        let op = stage(&mut keys)?;
        let mut steps = [None; 2];
        let mut queues = [];
        let mut tx = check(Transaction::new(
            registry,
            station,
            &mut keys,
            op,
            &mut steps,
            &mut queues,
        ))?;
        let mut a = Lane::new(radio(BOOT, 0));
        let mut b = Lane::new(radio(BOOT2, 1));
        check(tx.reserve(links[0], &mut a))?;
        check(tx.reserve(links[1], &mut b))?;
        check(publish(&tx, links[0], &mut a))?;
        check(publish(&tx, links[1], &mut b))?;
        check(timeout(&mut tx, links[0], &mut a))?;
        assert_eq!(tx.finish(registry, &mut keys, &[]), Err(Error::Pending));
        check(complete(
            &mut tx,
            links[1],
            &mut b,
            BOOT2,
            reply(1, 0, wmi_key::Kind::Pairwise),
        ))?;
        assert_eq!(
            check(tx.finish(registry, &mut keys, &[]))?,
            Outcome::Unknown
        );
        assert_eq!(check(keys.phase(op.identity()))?, Phase::Faulted);
        Ok(())
    })
}

#[test]
fn group_scope_and_unpublished_abort_preserve_old_state() -> TestResult {
    with_station(|registry, station, links| {
        let mut keys = Keys::new(
            Scope::Group {
                peer: station.generation(),
                link: links[1].generation(),
            },
            true,
        );
        let op = stage(&mut keys)?;
        let mut steps = [None; 1];
        let mut queues = [];
        let mut tx = check(Transaction::new(
            registry,
            station,
            &mut keys,
            op,
            &mut steps,
            &mut queues,
        ))?;
        let mut a = Lane::new(radio(BOOT, 0));
        let mut b = Lane::new(radio(BOOT2, 1));
        assert_eq!(tx.reserve(links[0], &mut a), Err(Error::WrongStep));
        check(tx.reserve(links[1], &mut b))?;
        check(cancel(&mut tx, links[1], &mut b))?;
        tx.abort();
        assert_eq!(
            check(tx.finish(registry, &mut keys, &[]))?,
            Outcome::Rejected
        );
        assert_eq!(check(keys.phase(op.identity()))?, Phase::Retryable);
        let op = check(keys.reprogram_quiesced(op.identity()))?;
        let mut tx = check(Transaction::new(
            registry,
            station,
            &mut keys,
            op,
            &mut steps,
            &mut queues,
        ))?;
        check(tx.reserve(links[1], &mut b))?;
        check(publish(&tx, links[1], &mut b))?;
        check(complete(
            &mut tx,
            links[1],
            &mut b,
            BOOT2,
            reply(1, 0, wmi_key::Kind::Group),
        ))?;
        assert_eq!(
            check(tx.finish(registry, &mut keys, &[]))?,
            Outcome::Accepted
        );
        let remove = check(keys.begin_remove(op.identity()))?;
        let mut tx = check(Transaction::new(
            registry,
            station,
            &mut keys,
            remove,
            &mut steps,
            &mut queues,
        ))?;
        tx.abort();
        assert_eq!(
            check(tx.finish(registry, &mut keys, &[]))?,
            Outcome::Rejected
        );
        assert_eq!(keys.live(0), Some(op.identity()));
        Ok(())
    })
}

#[test]
fn ap_multicast_follows_the_programmed_default_across_the_first_gtk_swap() -> TestResult {
    with_station(|registry, station, links| {
        let link = links[1];
        let scope = Scope::Group {
            peer: station.generation(),
            link: link.generation(),
        };
        let mut keys = Keys::new(scope, false);
        let mut programmed = GroupTxKey::default();
        let mut lane = Lane::new(radio(BOOT2, 1));
        let policy = PortPolicy {
            ethertype: 0x888e,
            clear_control: true,
            protected_data: true,
        };
        assert!(programmed.admits(&keys, Protection::Clear));
        assert!(group_epoch(policy, &keys, None).is_err());
        let mut previous_default = None;
        for index in 1..=2 {
            let mut material = Some([index; 16]);
            let Install::Program(operation) =
                check(keys.stage(index, Algorithm::Ccmp128, None, &mut material, &mut None))?
            else {
                return Err("expected a new GTK operation".into());
            };
            assert!(!programmed.admits(&keys, Protection::Clear));
            let mut tx = check(Transaction::new(
                registry,
                station,
                &mut keys,
                operation,
                [None; 1],
                [],
            ))?;
            check(tx.reserve(link, &mut lane))?;
            check(publish(&tx, link, &mut lane))?;
            check(complete(
                &mut tx,
                link,
                &mut lane,
                BOOT2,
                wmi_key::Completion {
                    target: Target {
                        index,
                        ..reply(1, 0, wmi_key::Kind::Group).target
                    },
                    status: 0,
                },
            ))?;
            let outcome = check(tx.finish(registry, &mut keys, &[]))?;
            assert_eq!(outcome, Outcome::Accepted);
            programmed.complete(&keys, operation, outcome);

            if let Some(old) = previous_default {
                let refreshed = keys.epoch(1).ok_or("missing previous GTK")?;
                let prior = Protection::Hardware(refreshed);
                assert!(!programmed.admits(&keys, old));
                assert!(!programmed.waiting_for_default(&keys, old));
                assert!(!programmed.admits(&keys, prior));
                assert!(programmed.waiting_for_default(&keys, prior));
                assert!(!GroupTxKey::Unknown.waiting_for_default(&keys, prior));
                assert!(!programmed.waiting_for_default(&keys, Protection::Software(refreshed)));
                let latest = Protection::Hardware(keys.epoch(index).ok_or("missing latest GTK")?);
                assert!(!GroupTxKey::Installed(refreshed).waiting_for_default(&keys, latest));
            }
            let epoch = check(group_epoch(policy, &keys, Some(index)))?.ok_or("missing GTK")?;
            let selected = Protection::Hardware(epoch);
            assert!(programmed.admits(&keys, selected));
            assert!(!programmed.waiting_for_default(&keys, selected));
            assert!(!programmed.admits(&keys, Protection::Clear));
            assert!(!programmed.admits(&keys, Protection::Software(epoch)));
            assert!(!GroupTxKey::Unknown.admits(&keys, selected));
            previous_default = Some(selected);
        }
        let old = previous_default.ok_or("missing selected GTK")?;
        let mut unused = Some([3; 16]);
        let Install::Program(rejected) =
            check(keys.stage(3, Algorithm::Ccmp128, None, &mut unused, &mut None))?
        else {
            return Err("expected an unused GTK slot".into());
        };
        check(keys.finish_install(rejected, Outcome::Rejected))?;
        programmed.complete(&keys, rejected, Outcome::Rejected);
        assert!(!programmed.admits(&keys, old));
        let epoch = keys.epoch(2).ok_or("missing rotated GTK")?;
        let current = Protection::Hardware(epoch);
        assert!(programmed.admits(&keys, current));
        let remove = check(keys.begin_remove(epoch.identity()))?;
        assert!(!programmed.admits(&keys, current));
        check(keys.finish_remove(remove, Outcome::Rejected))?;
        programmed.complete(&keys, remove, Outcome::Rejected);
        assert!(!programmed.admits(&keys, current));
        let restored = keys.epoch(2).ok_or("missing restored GTK")?;
        assert!(programmed.admits(&keys, Protection::Hardware(restored)));
        let remove = check(keys.begin_remove(restored.identity()))?;
        check(keys.finish_remove(remove, Outcome::Accepted))?;
        programmed.complete(&keys, remove, Outcome::Accepted);
        assert!(!programmed.admits(&keys, Protection::Hardware(restored)));
        assert!(!programmed.admits(&keys, Protection::Clear));
        Ok(())
    })
}

#[test]
fn ap_multicast_rejects_foreign_key_contexts_and_unconfirmed_selections() {
    let scope = Scope::Group {
        peer: NonZeroU64::MIN,
        link: NonZeroU64::MIN,
    };
    let software = Keys::<()>::new_software(scope, false);
    let receiver = Keys::<()>::new(scope, true);
    let pairwise = Keys::<()>::new(
        Scope::Pairwise {
            peer: NonZeroU64::MIN,
        },
        false,
    );
    for keys in [&software, &receiver, &pairwise] {
        assert!(!GroupTxKey::Empty.admits(keys, Protection::Clear));
    }
    let empty = Keys::<()>::new(scope, false);
    assert!(!GroupTxKey::Unknown.admits(&empty, Protection::Clear));
}

#[test]
fn replacement_topology_or_queue_inventory_faults_the_operation() -> TestResult {
    with_station(|registry, station, links| {
        let mut keys = Keys::new(
            Scope::Pairwise {
                peer: station.generation(),
            },
            false,
        );
        let op = stage(&mut keys)?;
        let mut steps = [None; 2];
        let mut queues = [];
        let mut tx = check(Transaction::new(
            registry,
            station,
            &mut keys,
            op,
            &mut steps,
            &mut queues,
        ))?;
        for (device, link, boot) in [(0, links[0], BOOT), (1, links[1], BOOT2)] {
            let mut lane = Lane::new(radio(boot, device));
            check(tx.reserve(link, &mut lane))?;
            check(publish(&tx, link, &mut lane))?;
            check(complete(
                &mut tx,
                link,
                &mut lane,
                boot,
                reply(device, 0, wmi_key::Kind::Pairwise),
            ))?;
        }
        check(registry.begin_delete(links[1]))?;
        assert_eq!(
            check(tx.finish(registry, &mut keys, &[]))?,
            Outcome::Unknown
        );
        assert_eq!(check(keys.phase(op.identity()))?, Phase::Faulted);
        Ok(())
    })
}

fn complete_links(
    tx: &mut Transaction<
        impl wireless_ath12k::key_program::Storage<Option<wireless_ath12k::key_program::LinkStep>>,
        impl wireless_ath12k::key_program::Storage<wireless_ath12k::key_program::QueueStep>,
    >,
    links: [LinkId; 2],
) -> TestResult {
    for (device, link, boot) in [(0, links[0], BOOT), (1, links[1], BOOT2)] {
        let mut lane = Lane::new(radio(boot, device));
        check(tx.reserve(link, &mut lane))?;
        check(publish(tx, link, &mut lane))?;
        check(complete(
            tx,
            link,
            &mut lane,
            boot,
            reply(device, 0, wmi_key::Kind::Pairwise),
        ))?;
    }
    Ok(())
}

#[test]
fn failed_reo_update_drains_pending_updates_without_publishing_key() -> TestResult {
    with_station(|registry, station, links| {
        let mut keys = Keys::new(
            Scope::Pairwise {
                peer: station.generation(),
            },
            false,
        );
        let op = stage(&mut keys)?;
        let allocations = [
            allocation(BOOT, NonZeroU64::MIN)?,
            allocation(BOOT2, NonZeroU64::MIN)?,
        ];
        let mut queue_steps = allocations.map(QueueStep::new);
        let mut link_steps = [None; 2];
        let mut tx = check(Transaction::new(
            registry,
            station,
            &mut keys,
            op,
            &mut link_steps,
            &mut queue_steps,
        ))?;
        complete_links(&mut tx, links)?;
        let mut qa = Queue::new(allocations[0], ());
        let mut qb = Queue::new(allocations[1], ());
        let mut pa = [None, None, None];
        let mut pb = [None, None, None];
        let mut ra = ring(BOOT, &mut pa)?;
        let mut rb = ring(BOOT2, &mut pb)?;
        check(tx.stage_reo(&mut ra, &mut qa, 0, write))?;
        check(tx.stage_reo(&mut rb, &mut qb, 0, write))?;
        assert_eq!(ra.publish(), 1);
        assert_eq!(rb.publish(), 1);
        let failed = status(NonZeroU16::MIN, 2)?;
        check(tx.complete_reo(&mut qa, &check(ra.complete(BOOT, failed))?, 0))?;
        assert_eq!(qa.state(), State::ReplayFaulted);
        assert_eq!(
            tx.finish(registry, &mut keys, &allocations),
            Err(Error::Pending)
        );
        let success = status(NonZeroU16::MIN, 0)?;
        check(tx.complete_reo(&mut qb, &check(rb.complete(BOOT2, success))?, 0))?;
        assert_eq!(
            check(tx.finish(registry, &mut keys, &allocations))?,
            Outcome::Unknown
        );
        assert_eq!(keys.live(0), None);
        assert_eq!(check(keys.phase(op.identity()))?, Phase::Faulted);
        Ok(())
    })
}

#[test]
fn duplicate_unrelated_and_changed_queue_inventories_are_rejected() -> TestResult {
    with_station(|registry, station, links| {
        let mut keys = Keys::new(
            Scope::Pairwise {
                peer: station.generation(),
            },
            false,
        );
        let op = stage(&mut keys)?;
        let allocation = allocation(BOOT, NonZeroU64::MIN)?;
        let mut steps = [None; 2];
        let mut duplicate = [QueueStep::new(allocation); 2];
        assert!(matches!(
            Transaction::new(registry, station, &mut keys, op, &mut steps, &mut duplicate),
            Err(Error::Inventory)
        ));
        assert!(steps.iter().all(Option::is_none));
        let unrelated = check(Allocation::new(
            AllocationId {
                boot: BOOT,
                serial: NonZeroU64::MIN,
            },
            0x10000,
            128,
            Peer::Mld(10),
            Tid::NON_QOS,
        ))?;
        let mut wrong = [QueueStep::new(unrelated)];
        assert!(matches!(
            Transaction::new(registry, station, &mut keys, op, &mut steps, &mut wrong),
            Err(Error::Inventory)
        ));
        let mut empty = [];
        let mut tx = check(Transaction::new(
            registry, station, &mut keys, op, &mut steps, &mut empty,
        ))?;
        complete_links(&mut tx, links)?;
        assert_eq!(
            check(tx.finish(registry, &mut keys, &[allocation]))?,
            Outcome::Unknown
        );
        assert_eq!(check(keys.phase(op.identity()))?, Phase::Faulted);
        Ok(())
    })
}

// The physical ring reconstruction is qualified separately in srng_restore.
// This backend isolates transaction behavior using actual command/status
// owners, real paired stage permits, and the original pending tickets.
#[path = "support/umac_recovery_runner.rs"]
mod recovery_fixture;

use wireless_ath12k::{
    dp_hw::Role,
    dp_poll,
    htt::umac_recovery::{Stage, StagePermit},
    srng::{Destination, DestinationIo, ResetIo},
    srng_hw::restore::{Error as ResetError, Progress as ResetProgress},
};

impl DestinationIo for Io {
    fn publish_tail(&mut self, _words: u32) {}
}

impl dp_poll::Io for Io {
    type Error = &'static str;

    fn read_entry(&mut self, _slot: Slot, _output: &mut [u8]) -> Result<(), Self::Error> {
        Err("no hardware completion during recovery")
    }
}

impl ResetIo<()> for Io {
    fn disable_for_recovery(
        &mut self,
        _: &StagePermit,
        (): &(),
    ) -> Result<u64, ResetError<Self::ResetError>> {
        Ok(0)
    }
}

impl wireless_ath12k::srng::RestoreIo<()> for Io {
    type ResetError = core::convert::Infallible;

    fn restore_for_recovery(
        &mut self,
        _: &StagePermit,
        _: u64,
        (): &(),
    ) -> Result<ResetProgress, ResetError<Self::ResetError>> {
        Ok(ResetProgress::Restored)
    }
}

fn recovery_status(boot: BootIdentity) -> Result<dp_poll::Worker<Io>, String> {
    let geometry = check(Geometry::new(
        3,
        wireless_ath12k::reo_wire::STATUS_BYTES
            .try_into()
            .map_err(|_| "status size")?,
    ))?;
    check(dp_poll::Worker::new(
        boot,
        Role::ReoStatus,
        &mut Some(Destination::new(geometry, Io::default())),
    ))
}

#[test]
fn same_boot_recovery_aborts_exact_key_tickets_without_publishing_key() -> TestResult {
    with_station(|registry, station, links| {
        let mut keys = Keys::new(
            Scope::Pairwise {
                peer: station.generation(),
            },
            false,
        );
        let op = stage(&mut keys)?;
        let allocations = [
            allocation(BOOT, NonZeroU64::MIN)?,
            allocation(BOOT2, NonZeroU64::MIN)?,
        ];
        let mut queue_steps = allocations.map(QueueStep::new);
        let mut link_steps = [None; 2];
        let mut tx = check(Transaction::new(
            registry,
            station,
            &mut keys,
            op,
            &mut link_steps,
            &mut queue_steps,
        ))?;
        complete_links(&mut tx, links)?;
        let mut queues = allocations.map(|allocation| Queue::new(allocation, ()));
        let mut pa = [None, None, None];
        let mut pb = [None, None, None];
        let mut rings = [ring(BOOT, &mut pa)?, ring(BOOT2, &mut pb)?];
        let mut statuses = [recovery_status(BOOT)?, recovery_status(BOOT2)?];
        for (ring, queue) in rings.iter_mut().zip(&mut queues) {
            check(tx.stage_reo(ring, queue, 0, write))?;
            assert_eq!(ring.publish(), 1);
        }

        let clock = std::rc::Rc::new(std::cell::Cell::new(0));
        recovery_fixture::run_recoveries([BOOT, BOOT2], &clock, 1, |permit| {
            let index = usize::from(permit.setup().boot() == BOOT2);
            match permit.stage() {
                Stage::PreReset => (),
                Stage::PostResetStart => {
                    let ring = &mut rings[index];
                    let status = &mut statuses[index];
                    let ready = check(ring.disable_for_recovery(status, permit, &()))?;
                    check(ring.restore_for_recovery(status, permit, ready, &()))?;
                    let receipt =
                        check(ring.next_recovery_abort(permit))?.ok_or("missing key receipt")?;
                    let ticket = receipt.aborted().owner;
                    assert!(ring.published_owner(&ticket));
                    assert_eq!(
                        tx.abort_reo(&mut queues[1 - index], permit, &receipt, 0),
                        Err(Error::WrongStep),
                    );
                    check(tx.abort_reo(&mut queues[index], permit, &receipt, 0))?;
                    assert!(ring.published_owner(&ticket));
                    assert_eq!(queues[index].state(), State::ReplayFaulted);
                    assert!(
                        tx.abort_reo(&mut queues[index], permit, &receipt, 0)
                            .is_err()
                    );
                    check(ring.acknowledge_recovery_abort(permit, &receipt))?;
                    if index == 0 {
                        assert_eq!(
                            tx.finish(registry, &mut keys, &allocations),
                            Err(Error::Pending)
                        );
                        assert_eq!(keys.live(0), None);
                    }
                }
                Stage::PostResetComplete => {
                    check(rings[index].resume_after_recovery(permit))?;
                }
            }
            Ok(true)
        })?;
        assert_eq!(
            check(tx.finish(registry, &mut keys, &allocations))?,
            Outcome::Unknown
        );
        assert_eq!(keys.live(0), None);
        assert_eq!(check(keys.phase(op.identity()))?, Phase::Faulted);
        Ok(())
    })
}

#[test]
fn previously_active_tx_key_cannot_be_reprogrammed_without_nonce_restoration() -> TestResult {
    with_station(|registry, station, _links| {
        let mut keys = Keys::new(
            Scope::Pairwise {
                peer: station.generation(),
            },
            false,
        );
        let install = stage(&mut keys)?;
        // This is the already accepted shared key, not a new firmware key.
        check(keys.finish_install(install, Outcome::Accepted))?;
        let retry = check(keys.reprogram_quiesced(install.identity()))?;
        let mut steps = [None; 2];
        let mut queues = [];
        assert!(matches!(
            Transaction::new(registry, station, &mut keys, retry, &mut steps, &mut queues),
            Err(Error::Key(wireless_mac80211::rx_security::Error::KeyReuse))
        ));
        // Rejection has not claimed the key; original recovery still owns it.
        check(keys.finish_install(retry, Outcome::Rejected))?;
        Ok(())
    })
}
