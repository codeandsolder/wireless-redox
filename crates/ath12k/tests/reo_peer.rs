// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use wireless_ath12k::{
    htt::PeerMap,
    peer::{Generations, LinkId, LinkSlot, LinkSpec, MLD_COUNT, Registry, StationSlot},
    reo::{AllocationId, CommandRing, Kind, Operation, Pending, Reference, Status, Ticket},
    reo_peer::{Arena, BYTES, COUNT, QueueSlot, Serials},
    reo_wire::COMMAND_BYTES,
    srng::{Geometry, RemoteIo, Source, SourceIo},
    srng_hw::DmaRegion,
    transport::{BootIdentity, Radio, VifTarget},
    wmi_peer,
};

#[path = "support/quiescence.rs"]
mod quiescence;

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const TARGET: VifTarget = VifTarget {
    radio: Radio {
        boot: BOOT,
        firmware_pdev: 2,
    },
    vdev: 7,
    incarnation: NonZeroU64::MIN,
};
const BASE: u64 = 0x0001_0000;

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn mapped<T>(f: impl FnOnce(&mut Registry<'_>, LinkId) -> Result<T, String>) -> Result<T, String> {
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 4];
    let mut links = [LinkSlot::default(); 4];
    let mut by_link = [None; 128];
    let mut by_mld = [None; MLD_COUNT];
    let mut boots = [None; wireless_ath12k::platform_lifecycle::MAX_DEVICES];
    boots[0] = Some(BOOT);
    let mut peers = check(Registry::new(
        &mut generations,
        boots,
        128,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;
    let address = [2, 1, 2, 3, 4, 5];
    let link = check(peers.reserve_single(LinkSpec {
        device: 0,
        pdev: 0,
        hardware_link: 1,
        logical_link: 0,
        ieee_link: 0,
        vif: TARGET,
        address,
    }))?
    .link();
    let create = check(peers.prepare_create(link, wmi_peer::Kind::Default, &mut [0; 36]))?;
    check(peers.publication(create.ticket()))?.commit();
    check(peers.map_link(
        0,
        BOOT,
        PeerMap {
            vdev: 7,
            peer: 42,
            address,
            hardware: None,
        },
    ))?;
    f(&mut peers, link)
}

#[derive(Debug)]
struct Owner(Rc<Cell<u32>>);

impl Drop for Owner {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

type TestArena = Arena<Owner, Vec<QueueSlot>>;

fn arena(
    peers: &Registry<'_>,
    link: LinkId,
    counter: &Rc<Cell<u32>>,
    serials: &mut Serials,
) -> Result<TestArena, String> {
    let mut input = Some((Owner(counter.clone()), (0..COUNT).map(|_| None).collect()));
    let result = check(Arena::new(
        peers,
        link,
        check(DmaRegion::new(BASE, BYTES))?,
        serials,
        &mut input,
    ))?;
    assert!(input.is_none());
    Ok(result)
}

#[derive(Clone, Debug, Default)]
struct Backend(Rc<RefCell<Model>>);

#[derive(Debug, Default)]
struct Model {
    consumed: u32,
    command: Option<(u32, [u8; COMMAND_BYTES])>,
}

impl RemoteIo for Backend {
    fn read_remote(&mut self) -> u32 {
        self.0.borrow().consumed
    }
    fn acquire_remote(&mut self) {}
}

impl SourceIo for Backend {
    fn publish_head(&mut self, words: u32) {
        self.0.borrow_mut().consumed = words;
    }
}

fn read_command(backend: &Backend, failed: bool) -> Result<(Status, u64), String> {
    let (index, bytes) = backend.0.borrow_mut().command.take().ok_or("command")?;
    let tag = (u16::from_le_bytes([bytes[0], bytes[1]]) >> 1) & 511;
    let kind = match tag {
        339 => Kind::UpdateQueue,
        283 => Kind::FlushCache,
        _ => return Err(format!("unexpected tag {tag}")),
    };
    let number = u16::from_le_bytes([bytes[8], bytes[9]]);
    assert_eq!(u32::from(number), index + 1);
    let address = u64::from_le_bytes([
        bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], 0, 0, 0,
    ]);
    let mut status = [0; 12];
    status[..4].copy_from_slice(&(u32::from(number) | (u32::from(failed) << 27)).to_le_bytes());
    Ok((check(Status::parse(kind.status_tag(), &status))?, address))
}

fn check_closed_allocation(arena: &TestArena, allocation: AllocationId) -> Result<usize, String> {
    let i = usize::try_from(allocation.serial.get() - 1).map_err(|e| e.to_string())?;
    let tid =
        wireless_ath12k::reo::Tid::new(u8::try_from(i).map_err(|e| e.to_string())?).ok_or("tid")?;
    assert_eq!(arena.allocation_tid(allocation), Some(tid));
    assert!(arena.queue(tid).is_none(), "closed queue cannot admit RX");
    let foreign = AllocationId {
        boot: BootIdentity {
            generation: NonZeroU64::new(2).ok_or("generation")?,
            ..BOOT
        },
        ..allocation
    };
    assert!(arena.allocation_tid(foreign).is_none());
    Ok(i)
}

fn failed_flush(status: Status) -> Result<Status, String> {
    let mut raw = [0; 12];
    raw[..4].copy_from_slice(&(u32::from(status.number().get()) | (2 << 26)).to_le_bytes());
    check(Status::parse(Kind::FlushCache.status_tag(), &raw))
}

fn retire(arena: &mut TestArena, installed: usize) -> Result<(), String> {
    let backend = Backend::default();
    let source = Source::new(check(Geometry::new(4, 48))?, backend.clone());
    let mut pending: [Option<Pending<Ticket>>; 4] = core::array::from_fn(|_| None);
    let mut ring = check(CommandRing::new(
        BOOT,
        &mut Some((source, pending.as_mut_slice())),
    ))?;
    let mut retained = Vec::new();
    let mut seen: [Vec<u32>; COUNT] = core::array::from_fn(|_| Vec::new());
    let mut failed_once = false;
    let mut rejected = None;
    for tick in 1..=240_u64 {
        let now = tick * 2_000;
        assert!(arena.reclaim().is_none());
        let published = check(
            arena.advance(&mut ring, now * 1_000_000, |io, slot, bytes| {
                assert!(
                    io.0.borrow_mut()
                        .command
                        .replace((slot.index(), *bytes))
                        .is_none()
                );
                Ok::<_, ()>(())
            }),
        )?;
        assert!(published, "queue retirement stalled");
        let (status, address) = read_command(&backend, false)?;
        // Fail one actual flush, not a delete, and require exactly the same
        // cache line to be invalidated again before its memory can be freed.
        let failure = !failed_once && status.kind() == Kind::FlushCache;
        let status = if failure {
            failed_flush(status)?
        } else {
            status
        };
        assert_eq!(
            arena.expired(now + 4_999, 5_000, |ticket| ring.published_owner(ticket)),
            None
        );
        let expired = arena
            .expired(now + 5_000, 5_000, |ticket| ring.published_owner(ticket))
            .ok_or("outstanding deadline")?;
        let completion = check(ring.complete(BOOT, status))?;
        assert_eq!(completion.owner, expired);
        assert_eq!(
            arena.expired(now + 5_000, 5_000, |ticket| ring.published_owner(ticket)),
            None
        );

        let allocation = completion.owner.allocation();
        let i = check_closed_allocation(arena, allocation)?;
        if !retained.contains(&allocation) {
            retained.push(allocation);
        }
        let base = BASE + u64::try_from(i).map_err(|e| e.to_string())? * 1536;
        match completion.owner.operation() {
            Operation::Delete { address: expected } => {
                assert_eq!(address, base);
                assert_eq!(address, expected);
                assert_eq!(seen[i], [] as [u32; 0]);
                seen[i].push(u32::MAX);
            }
            Operation::Flush {
                offset,
                address: expected,
                ..
            } => {
                assert_eq!(expected, address);
                assert_eq!(address, base + u64::from(offset));
                if failure {
                    failed_once = true;
                    rejected = Some((i, offset));
                } else {
                    if let Some((retry_i, retry_offset)) = rejected.take() {
                        assert_eq!((i, offset), (retry_i, retry_offset));
                    }
                    seen[i].push(offset);
                }
            }
            Operation::ConfigureReplay { .. }
            | Operation::ConfigureBlockAck { .. }
            | Operation::ObserveBlockAck { .. } => {
                return Err("unexpected configuration".into());
            }
        }
        check(arena.complete(&completion, now))?;
        assert!(arena.complete(&completion, now).is_err());
        if arena.drained() {
            break;
        }
    }
    assert_eq!(retained.len(), installed);
    assert!(
        retained
            .into_iter()
            .all(|allocation| arena.allocation_tid(allocation).is_none())
    );
    assert!(arena.drained());
    assert!(failed_once);
    assert!(rejected.is_none());
    verify_retirement(&seen, installed);
    Ok(())
}

fn verify_retirement(seen: &[Vec<u32>; COUNT], installed: usize) {
    for (i, operations) in seen.iter().enumerate() {
        let expected = if i >= installed {
            Vec::new()
        } else if i == 16 {
            vec![u32::MAX, 0]
        } else {
            vec![
                u32::MAX,
                1408,
                1280,
                1152,
                1024,
                896,
                768,
                640,
                512,
                384,
                256,
                128,
                0,
            ]
        };
        assert_eq!(*operations, expected);
    }
}

#[test]
fn all_queues_and_partial_setup_keep_original_memory_until_last_flush() -> Result<(), String> {
    for installed in [2, COUNT] {
        mapped(|peers, link| {
            let count = Rc::new(Cell::new(0));
            let mut arena = arena(peers, link, &count, &mut Serials::new(BOOT))?;
            let mut refs = [None; COUNT];
            for i in 0..installed {
                assert!(arena.witness().is_err());
                assert!(check(arena.install_next(peers, |queue| {
                    let allocation = queue.allocation();
                    let tid = usize::from(allocation.tid().get());
                    assert_eq!(tid, i);
                    let reference = Reference::from_allocation(allocation);
                    assert_eq!(
                        reference.address,
                        BASE + u64::try_from(i).map_err(|e| e.to_string())? * 1536
                    );
                    assert_eq!(
                        reference.id.serial.get(),
                        u64::try_from(i + 1).map_err(|e| e.to_string())?
                    );
                    assert!(refs[tid].replace(reference).is_none());
                    Ok::<_, String>(())
                }))?);
            }
            if installed == COUNT {
                assert!(!check(
                    arena.install_next(peers, |_| Err::<(), _>("unexpected install"))
                )?);
                let witness = check(arena.witness())?;
                check(witness.validate(peers, |_, tid| refs[usize::from(tid.get())]))?;
                let old = refs[3].take();
                assert!(
                    witness
                        .validate(peers, |_, tid| refs[usize::from(tid.get())])
                        .is_err()
                );
                refs[3] = old;
            } else {
                assert!(arena.witness().is_err());
            }
            arena.close();
            for _ in 0..installed {
                assert!(check(arena.detach_next(0, |allocation| {
                    let slot = &mut refs[usize::from(allocation.tid().get())];
                    assert_eq!(slot.take(), Some(Reference::from_allocation(allocation)));
                    Ok::<_, ()>(true)
                }))?);
            }
            assert!(refs.iter().all(Option::is_none));
            assert!(!check(
                arena.detach_next(0, |_| Err::<bool, _>("unexpected unlink"))
            )?);
            retire(&mut arena, installed)?;
            assert_eq!(count.get(), 0);
            drop(arena.reclaim().ok_or("original memory")?);
            assert_eq!(count.get(), 1);
            assert!(arena.reclaim().is_none());
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn cache_work_outlives_the_peer_without_aliasing_replacement_queues() -> Result<(), String> {
    mapped(|peers, link| {
        let count = Rc::new(Cell::new(0));
        let mut serials = Serials::new(BOOT);
        let mut old = arena(peers, link, &count, &mut serials)?;
        let mut refs = install_refs(&mut old, peers, 2)?;
        old.close();
        while check(old.detach_next(0, |allocation| {
            Ok::<_, ()>(
                refs[usize::from(allocation.tid().get())].take()
                    == Some(Reference::from_allocation(allocation)),
            )
        }))? {}
        let backend = Backend::default();
        let source = Source::new(check(Geometry::new(4, 48))?, backend.clone());
        let mut pending: [Option<Pending<Ticket>>; 4] = core::array::from_fn(|_| None);
        let mut ring = check(CommandRing::new(
            BOOT,
            &mut Some((source, pending.as_mut_slice())),
        ))?;
        let mut submit = |arena: &mut TestArena, now_ms: u64, failed| {
            let sent = check(
                arena.advance(&mut ring, now_ms * 1_000_000, |io, slot, bytes| {
                    io.0.borrow_mut().command = Some((slot.index(), *bytes));
                    Ok::<_, ()>(())
                }),
            )?;
            if !sent {
                return Ok::<_, String>(None);
            }
            let (status, _) = read_command(&backend, failed)?;
            check(ring.complete(BOOT, status)).map(Some)
        };
        let first = submit(&mut old, 0, false)?.ok_or("first delete")?;
        let second = submit(&mut old, 0, true)?.ok_or("second delete")?;
        assert_eq!(old.flush_deadline(5_000), None);
        check(old.complete(&second, 1))?;
        check(old.complete(&first, 2))?;
        assert_eq!(old.flush_deadline(5_000), None);
        let retry = submit(&mut old, 101, false)?.ok_or("retry delete")?;
        assert_eq!(old.flush_deadline(5_000), None);
        check(old.complete(&retry, 102))?;
        assert_eq!(old.flush_deadline(5_000), Some(1_002));
        assert!(submit(&mut old, 1_001, false)?.is_none());
        assert!(old.reclaim().is_none());

        let mut replacement = check(Arena::new(
            peers,
            link,
            check(DmaRegion::new(BASE + u64::from(BYTES), BYTES))?,
            &mut serials,
            &mut Some((Owner(count.clone()), (0..COUNT).map(|_| None).collect())),
        ))?;
        let new_refs = install_refs(&mut replacement, peers, COUNT)?;
        let ready = check(replacement.witness())?;
        let line = submit(&mut old, 1_002, false)?.ok_or("first flush")?;
        assert_eq!(old.flush_deadline(5_000), Some(1_102));
        let other = submit(&mut old, 1_102, false)?.ok_or("other flush")?;
        assert_eq!(old.flush_deadline(5_000), Some(6_002));
        assert!(replacement.complete(&line, 1_103).is_err());
        check(old.complete(&other, 1_103))?;
        check(old.complete(&line, 1_104))?;
        for _ in 0..22 {
            assert!(old.reclaim().is_none());
            let next = submit(&mut old, 1_105, false)?.ok_or("remaining line")?;
            check(old.complete(&next, 1_105))?;
        }
        assert_eq!(old.flush_deadline(5_000), None);
        drop(old.reclaim().ok_or("old memory")?);
        assert_eq!(count.get(), 1);
        check(ready.validate(peers, |_, tid| new_refs[usize::from(tid.get())]))?;
        let fenced = check(quiescence::fenced(BOOT))?;
        drop(check(
            replacement.reclaim_quiesced(fenced.quiesced().ok_or("fence")?),
        )?);
        assert_eq!(count.get(), 2);
        Ok(())
    })
}

#[test]
fn uncertain_reference_publication_requires_original_boot_fence() -> Result<(), String> {
    mapped(|peers, link| {
        let count = Rc::new(Cell::new(0));
        let mut serials = Serials::new(BOOT);
        let mut original = arena(peers, link, &count, &mut serials)?;
        assert!(
            original
                .install_next(peers, |_| Err::<(), _>("uncertain write"))
                .is_err()
        );
        original.close();
        assert!(original.reclaim().is_none());
        let stale = check(quiescence::fenced(BootIdentity {
            generation: NonZeroU64::new(2).ok_or("generation")?,
            ..BOOT
        }))?;
        assert!(
            original
                .reclaim_quiesced(stale.quiesced().ok_or("fence")?)
                .is_err()
        );
        let fenced = check(quiescence::fenced(BOOT))?;
        drop(
            check(original.reclaim_quiesced(fenced.quiesced().ok_or("fence")?))?
                .ok_or("original memory")?,
        );
        assert_eq!(count.get(), 1);
        // Reusing the same DMA address and firmware peer must not reuse
        // any allocation identity after even a failed publication.
        let mut next = arena(peers, link, &count, &mut serials)?;
        assert!(check(next.install_next(peers, |queue| {
            assert_eq!(
                queue.allocation().id(),
                AllocationId {
                    boot: BOOT,
                    serial: NonZeroU64::new(18).ok_or("serial")?
                }
            );
            Ok::<_, &str>(())
        }))?);
        drop(
            check(next.reclaim_quiesced(fenced.quiesced().ok_or("fence")?))?
                .ok_or("next memory")?,
        );
        assert_eq!(count.get(), 2);
        Ok(())
    })
}

#[test]
fn owned_pairwise_transaction_reopens_only_after_every_original_queue_ack() -> Result<(), String> {
    use wireless_ath12k::{
        key_program::{Progress, QueueStep, Transaction},
        reo::Tid,
        wmi_key::{self, Lane},
    };
    use wireless_mac80211::rx_security::{Algorithm, Install, Keys, Outcome, Phase, Scope};

    mapped(|peers, link| {
        let count = Rc::new(Cell::new(0));
        let mut arena = arena(peers, link, &count, &mut Serials::new(BOOT))?;
        let mut references = [None; COUNT];
        for _ in 0..COUNT {
            check(arena.install_next(peers, |queue| {
                let allocation = queue.allocation();
                references[usize::from(allocation.tid().get())] =
                    Some(Reference::from_allocation(allocation));
                Ok::<_, ()>(())
            }))?;
        }
        check(arena.ready(peers, |_, tid| references[usize::from(tid.get())]))?;
        check(peers.activate(link))?;
        let station = arena.peer().station;
        let mut keys = Keys::new(
            Scope::Pairwise {
                peer: station.generation(),
            },
            false,
        );
        let mut material = Some([0x42; 16]);
        let Install::Program(operation) =
            check(keys.stage(0, Algorithm::Ccmp128, None, &mut material, &mut None))?
        else {
            return Err("initial key".into());
        };
        let allocations: Vec<_> = (0..=16)
            .filter_map(Tid::new)
            .map(|tid| {
                arena
                    .queue(tid)
                    .map(wireless_ath12k::reo::Queue::allocation)
                    .ok_or("queue")
            })
            .collect::<Result<_, _>>()?;
        let steps: Vec<_> = allocations.iter().copied().map(QueueStep::new).collect();
        let mut tx = check(Transaction::new(
            peers,
            station,
            &mut keys,
            operation,
            [None],
            steps,
        ))?;
        assert_eq!(tx.progress(), Progress::Wmi(link));
        let mut lane = Lane::new(TARGET.radio);
        let ticket = check(tx.reserve(link, &mut lane))?;
        check(lane.publish(ticket))?;
        assert_eq!(tx.progress(), Progress::Awaiting);
        check(tx.retire_wmi(check(lane.complete(
            BOOT,
            wmi_key::Completion {
                target: wmi_key::Target {
                    vdev: 7,
                    peer: [2, 1, 2, 3, 4, 5],
                    index: 0,
                    kind: wmi_key::Kind::Pairwise,
                },
                status: 0,
            },
        ))?))?;
        acknowledge_key_queues(&mut tx, &mut arena, &keys, operation, &allocations)?;
        assert_eq!(tx.progress(), Progress::Finish);
        assert_eq!(check(keys.phase(operation.identity()))?, Phase::Installing);
        check(arena.ready(peers, |_, tid| references[usize::from(tid.get())]))?;
        assert_eq!(
            check(tx.finish(peers, &mut keys, &allocations))?,
            Outcome::Accepted
        );
        assert_eq!(check(keys.phase(operation.identity()))?, Phase::Live);
        let fenced = check(quiescence::fenced(BOOT))?;
        drop(
            check(arena.reclaim_quiesced(fenced.quiesced().ok_or("fence")?))?
                .ok_or("original memory")?,
        );
        assert_eq!(count.get(), 1);
        Ok(())
    })
}

fn acknowledge_key_queues(
    tx: &mut wireless_ath12k::key_program::Transaction<
        [Option<wireless_ath12k::key_program::LinkStep>; 1],
        Vec<wireless_ath12k::key_program::QueueStep>,
    >,
    arena: &mut TestArena,
    keys: &wireless_mac80211::rx_security::Keys<[u8; 16]>,
    operation: wireless_mac80211::rx_security::Operation,
    allocations: &[wireless_ath12k::reo::Allocation],
) -> Result<(), String> {
    use wireless_ath12k::key_program::Progress;
    use wireless_mac80211::rx_security::Phase;
    let backend = Backend::default();
    let source = Source::new(check(Geometry::new(4, 48))?, backend.clone());
    let mut pending: [Option<Pending<Ticket>>; 4] = core::array::from_fn(|_| None);
    let mut ring = check(CommandRing::new(
        BOOT,
        &mut Some((source, pending.as_mut_slice())),
    ))?;
    for allocation in allocations {
        assert_eq!(tx.progress(), Progress::Reo(*allocation));
        assert_eq!(check(keys.phase(operation.identity()))?, Phase::Installing);
        check(ring.refresh())?;
        check(tx.stage_reo(
            &mut ring,
            arena.queue_mut(allocation.tid()).ok_or("queue")?,
            0,
            |io, slot, bytes| {
                assert!(
                    io.0.borrow_mut()
                        .command
                        .replace((slot.index(), *bytes))
                        .is_none()
                );
                Ok::<_, ()>(())
            },
        ))?;
        assert_eq!(ring.publish(), 1);
        let (status, address) = read_command(&backend, false)?;
        assert_eq!(address, allocation.address());
        let completion = check(ring.complete(BOOT, status))?;
        assert_eq!(completion.owner.allocation(), allocation.id());
        check(tx.complete_reo(
            arena.queue_mut(allocation.tid()).ok_or("queue")?,
            &completion,
            0,
        ))?;
    }
    Ok(())
}

#[test]
fn missing_reference_cannot_authorize_retirement() -> Result<(), String> {
    mapped(|peers, link| {
        let count = Rc::new(Cell::new(0));
        let mut arena = arena(peers, link, &count, &mut Serials::new(BOOT))?;
        check(arena.install_next(peers, |_| Ok::<_, ()>(())))?;
        arena.close();
        assert!(matches!(
            arena.detach_next(0, |_| Ok::<_, ()>(false)),
            Err(wireless_ath12k::reo_peer::Failure::State(
                wireless_ath12k::reo_peer::Error::Reference
            ))
        ));
        assert!(!arena.drained());
        assert!(arena.reclaim().is_none());
        assert_eq!(count.get(), 0);
        let fenced = check(quiescence::fenced(BOOT))?;
        drop(
            check(arena.reclaim_quiesced(fenced.quiesced().ok_or("fence")?))?
                .ok_or("original memory")?,
        );
        assert_eq!(count.get(), 1);
        Ok(())
    })
}

use wireless_ath12k::{
    ce_hw::Chip,
    htt::umac_recovery::{Setup, Stage, StagePermit},
};
#[path = "support/umac_recovery_runner.rs"]
mod recovery_fixture;

fn run_recoveries(
    clock: &Rc<Cell<u64>>,
    rounds: usize,
    operation: impl FnMut(&StagePermit) -> Result<bool, String>,
) -> Result<(), String> {
    let partner = BootIdentity {
        device: NonZeroU64::new(2).ok_or("device")?,
        ..BOOT
    };
    recovery_fixture::run_recoveries([BOOT, partner], clock, rounds, operation)
}

fn ba_agreement() -> Result<wireless_mac80211::rx_ba::Agreement, String> {
    use wireless_ieee80211::{
        block_ack::{AddRequest, Encoding, Parameters},
        sequence::SequenceControl,
    };
    use wireless_mac80211::rx_ba::{self, AggregationMode, Capabilities, Decision};
    let Decision::Install(agreement) = check(rx_ba::negotiate(
        AddRequest {
            encoding: Encoding::Normal,
            dialog_token: 7,
            parameters: Parameters::from_wire((64u16 << 6 | 3 << 2 | 3).to_le_bytes()),
            timeout_tu: 200,
            start: SequenceControl::from_wire((0xabc_u16 << 4).to_le_bytes()),
            elements: &[],
        },
        Capabilities {
            mode: Some(AggregationMode::He),
            max_window: core::num::NonZeroU16::new(256).ok_or("window")?,
            admit: true,
            delayed_policy: false,
            encoding: Encoding::Normal,
            receive_amsdu: true,
        },
        None,
    ))?
    else {
        return Err("agreement".into());
    };
    Ok(agreement)
}

fn install_refs(
    arena: &mut TestArena,
    peers: &Registry<'_>,
    count: usize,
) -> Result<[Option<Reference>; COUNT], String> {
    let mut refs = [None; COUNT];
    for _ in 0..count {
        assert!(check(arena.install_next(peers, |queue| {
            let allocation = queue.allocation();
            refs[usize::from(allocation.tid().get())] =
                Some(Reference::from_allocation(allocation));
            Ok::<_, ()>(())
        }))?);
    }
    Ok(refs)
}

#[test]
fn original_arena_recovery_preserves_references_and_rekeys_ba_observations() -> Result<(), String> {
    use wireless_ath12k::reo::{self, Completion, Outcome, Tid};
    mapped(|peers, link| {
        let count = Rc::new(Cell::new(0));
        let mut arena = arena(peers, link, &count, &mut Serials::new(BOOT))?;
        let refs = install_refs(&mut arena, peers, COUNT)?;
        let tid = Tid::new(3).ok_or("tid")?;
        let agreement = ba_agreement()?;
        let queue = arena.queue_mut(tid).ok_or("queue")?;
        let ticket = check(queue.stage_block_ack(Some(agreement), 1, |_| Ok::<_, ()>(())))?;
        check(queue.complete(ticket, Outcome::Success, 2))?;
        let (_, initial_epoch) = queue.acknowledged_agreement().ok_or("epoch")?;
        let sample = check(queue.stage_statistics(3, |_| Ok::<_, ()>(())))?;
        let mut status = [0; 104];
        status[0] = 1;
        check(queue.apply_completion(
            &Completion {
                owner: sample,
                status: check(Status::parse(Kind::QueueStats.status_tag(), &status))?,
                submitted_ns: 3_000_000,
            },
            4,
        ))?;
        let mut visits = Vec::new();
        run_recoveries(&Rc::new(Cell::new(0)), 2, |permit| {
            if permit.setup().boot() != BOOT || permit.stage() != Stage::PostResetStart {
                assert!(
                    arena
                        .restore_next(
                            permit,
                            peers,
                            |_, _| Err::<Option<Reference>, _>("unexpected lookup"),
                            |_, _, _| Err("unexpected reset")
                        )
                        .is_err()
                );
                return Ok(true);
            }
            // One bounded operation per invocation; all 16 original QoS
            // descriptors, not the non-QoS owner, must be restored.
            for index in 0..16u8 {
                assert!(check(arena.restore_next(
                    permit,
                    peers,
                    |_, tid| Ok::<_, String>(refs[usize::from(tid.get())]),
                    |memory, allocation, window| {
                        assert!(Rc::ptr_eq(&memory.0, &count));
                        assert_eq!(allocation.tid().get(), index);
                        assert_eq!(
                            Some(Reference::from_allocation(allocation)),
                            refs[usize::from(index)]
                        );
                        assert_eq!(window, Some(if index == 3 { 64 } else { 2 }));
                        visits.push((permit.serial(), allocation.id()));
                        Ok(())
                    },
                ))?);
            }
            assert!(!check(arena.restore_next(
                permit,
                peers,
                |_, tid| Ok::<_, String>(refs[usize::from(tid.get())]),
                |_, _, _| Err("replayed reset".into())
            ))?);
            assert!(!check(arena.restore_next(
                permit,
                peers,
                |_, _| Err::<Option<Reference>, _>("replayed lookup"),
                |_, _, _| Err("replayed reset")
            ))?);
            Ok(true)
        })?;
        assert_eq!(visits.len(), 32);
        assert_eq!(visits[0].1, visits[16].1);
        assert!(visits[0].0 < visits[16].0);
        let queue = arena.queue_mut(tid).ok_or("queue")?;
        assert_eq!(queue.agreement(), Some(agreement));
        assert_ne!(
            queue.acknowledged_agreement().ok_or("epoch")?.1,
            initial_epoch
        );
        assert_eq!(
            check(queue.finish_statistics(sample))?,
            Some(Err(Outcome::Drained))
        );
        assert_eq!(queue.state(), reo::State::Live);
        check(arena.ready(peers, |_, tid| refs[usize::from(tid.get())]))?;
        assert_eq!(count.get(), 0);
        let fenced = check(quiescence::fenced(BOOT))?;
        drop(check(arena.reclaim_quiesced(fenced.quiesced().ok_or("fence")?))?.ok_or("owner")?);
        assert_eq!(count.get(), 1);
        Ok(())
    })
}

#[test]
fn recovery_never_rewrites_detached_or_uninstalled_queues_and_retains_failed_owner()
-> Result<(), String> {
    use wireless_ath12k::reo_peer::Failure;
    mapped(|peers, link| {
        let count = Rc::new(Cell::new(0));
        let mut arena = arena(peers, link, &count, &mut Serials::new(BOOT))?;
        let mut refs = install_refs(&mut arena, peers, 3)?;
        arena.close();
        assert!(check(arena.detach_next(0, |allocation| {
            refs[usize::from(allocation.tid().get())] = None;
            Ok::<_, ()>(true)
        }))?);
        run_recoveries(&Rc::new(Cell::new(0)), 1, |permit| {
            if permit.setup().boot() != BOOT || permit.stage() != Stage::PostResetStart {
                return Ok(true);
            }
            assert!(matches!(
                arena.restore_next(
                    permit,
                    peers,
                    |_, tid| Ok::<_, ()>(if tid.get() == 1 {
                        None
                    } else {
                        refs[usize::from(tid.get())]
                    }),
                    |_, _, _| Err(()),
                ),
                Err(Failure::State(wireless_ath12k::reo_peer::Error::Reference))
            ));
            assert!(check(arena.restore_next(
                permit,
                peers,
                |_, tid| Ok::<_, String>(refs[usize::from(tid.get())]),
                |_, allocation, _| {
                    assert_eq!(allocation.tid().get(), 1);
                    Ok(())
                },
            ))?);
            assert!(matches!(
                arena.restore_next(
                    permit,
                    peers,
                    |_, tid| Ok(refs[usize::from(tid.get())]),
                    |_, allocation, _| {
                        assert_eq!(allocation.tid().get(), 2);
                        Err("partial write")
                    },
                ),
                Err(Failure::Backend("partial write"))
            ));
            assert!(
                arena
                    .restore_next(
                        permit,
                        peers,
                        |_, _| Err::<Option<Reference>, _>("replayed lookup"),
                        |_, _, _| Err("replayed reset"),
                    )
                    .is_err()
            );
            // The test pair can finish its simulated protocol; the actual
            // kernel backend would fail the group and retain its owners.
            Ok(true)
        })?;
        assert_eq!(count.get(), 0);
        assert!(arena.reclaim().is_none());
        let fenced = check(quiescence::fenced(BOOT))?;
        drop(check(arena.reclaim_quiesced(fenced.quiesced().ok_or("fence")?))?.ok_or("owner")?);
        assert_eq!(count.get(), 1);
        Ok(())
    })
}

#[expect(
    dead_code,
    reason = "shared WMI fixtures provide additional INIT geometries to other tests"
)]
#[path = "support/wmi_init.rs"]
mod wmi_fixture;

#[derive(Default)]
struct LookupIo {
    registers: std::collections::BTreeMap<u32, u32>,
    slots: std::collections::BTreeMap<u64, [u32; 2]>,
}

impl wireless_ath12k::srng_hw::Io for LookupIo {
    type Error = &'static str;

    fn write32(
        &mut self,
        register: wireless_ath12k::srng_hw::Register,
        value: u32,
    ) -> Result<(), Self::Error> {
        self.registers.insert(register.offset, value);
        Ok(())
    }

    fn read32(&mut self, register: wireless_ath12k::srng_hw::Register) -> Result<u32, Self::Error> {
        Ok(self
            .registers
            .get(&register.offset)
            .copied()
            .unwrap_or_default())
    }

    fn zero_dma(&mut self, region: DmaRegion) -> Result<(), Self::Error> {
        self.slots.retain(|address, _| {
            *address < region.address() || *address >= region.address() + u64::from(region.bytes())
        });
        Ok(())
    }

    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl wireless_ath12k::reo_lookup::Io for LookupIo {
    fn write_entry(&mut self, region: DmaRegion, words: [u32; 2]) -> Result<(), Self::Error> {
        self.slots.insert(region.address(), words);
        Ok(())
    }
}

#[test]
fn reset_requires_the_original_coherent_lookup_entry_not_just_host_identity() -> Result<(), String>
{
    use wireless_ath12k::{
        htc::Endpoint,
        reo::{Allocation, Peer, Queue, Tid},
        reo_lookup::{self, Failure},
    };
    let hardware = wmi_fixture::hardware(wmi_fixture::plan(
        BOOT,
        Endpoint::new(1).ok_or("endpoint")?,
    )?)?;
    let table = 0x7200_0000;
    let regions = [
        check(DmaRegion::new(table, reo_lookup::TABLE_BYTES))?,
        check(DmaRegion::new(0x7300_0000, reo_lookup::TABLE_BYTES))?,
    ];
    let mut lookup = check(reo_lookup::Owner::new(
        &hardware,
        regions,
        vec![None; reo_lookup::SLOTS],
    ))?;
    let mut io = LookupIo::default();
    check(lookup.initialize(&mut io))?;
    let tid = Tid::new(3).ok_or("tid")?;
    let peer = Peer::Link(42);
    let allocation = check(Allocation::new(
        AllocationId {
            boot: BOOT,
            serial: NonZeroU64::MIN,
        },
        0x12_3456_7800,
        1536,
        peer,
        tid,
    ))?;
    let queue = Queue::new(allocation, ());
    check(lookup.install(&queue, &mut io))?;
    let slot_address = table + (42 * 17 + 3) * 8;
    let original = io.slots.get(&slot_address).copied().ok_or("slot")?;
    assert_eq!(original, [0x3456_7800, 0x0003_0012]);
    run_recoveries(&Rc::new(Cell::new(0)), 1, |permit| {
        if permit.setup().boot() != BOOT || permit.stage() != Stage::PostResetStart {
            assert!(matches!(
                lookup.recovery_reference(permit, peer, tid, |_| Err::<[u32; 2], _>(
                    "unexpected read"
                )),
                Err(Failure::State(_))
            ));
            return Ok(true);
        }
        let reference = check(lookup.recovery_reference(permit, peer, tid, |slot| {
            assert_eq!(slot.address(), slot_address);
            assert_eq!(slot.bytes(), 8);
            io.slots.get(&slot.address()).copied().ok_or("missing")
        }))?;
        assert_eq!(reference, Some(Reference::from_allocation(allocation)));
        for corrupted in [
            [0, original[1]],
            [original[0], original[1] ^ 1],
            [original[0], original[1] ^ (1 << 16)],
        ] {
            assert!(matches!(
                lookup.recovery_reference(permit, peer, tid, |_| Ok::<_, ()>(corrupted)),
                Err(Failure::State(_))
            ));
            assert_eq!(check(lookup.reference(peer, tid))?, reference);
        }
        let empty = Tid::new(4).ok_or("empty")?;
        assert_eq!(
            check(lookup.recovery_reference(permit, peer, empty, |_| Ok::<_, ()>([0, 0])))?,
            None
        );
        assert!(matches!(
            lookup.recovery_reference(permit, peer, empty, |_| Ok::<_, ()>(original)),
            Err(Failure::State(_))
        ));
        Ok(true)
    })?;
    assert_eq!(io.slots.get(&slot_address), Some(&original));
    Ok(())
}

type TestLookup =
    wireless_ath12k::reo_lookup::Owner<Vec<Option<wireless_ath12k::reo_lookup::Entry>>>;

fn prepared_lookup(boot: BootIdentity, chip: Chip, base: u64) -> Result<TestLookup, String> {
    use wireless_ath12k::{htc::Endpoint, reo_lookup, wmi_init::MemoryProfile};
    let plan = wmi_fixture::profile_plan(
        boot,
        Endpoint::new(1).ok_or("endpoint")?,
        chip,
        MemoryProfile::Low256,
    )?;
    let hardware = wmi_fixture::hardware(plan)?;
    let regions = [
        check(DmaRegion::new(base, reo_lookup::TABLE_BYTES))?,
        check(DmaRegion::new(base + 0x0100_0000, reo_lookup::TABLE_BYTES))?,
    ];
    check(reo_lookup::Owner::new(
        &hardware,
        regions,
        vec![None; reo_lookup::SLOTS],
    ))
}

const LUT_LINK: u32 = 0x00a3_8074;
const LUT_MLD: u32 = 0x00a3_8078;
const LUT_CONTROL: u32 = 0x00a3_807c;
const LUT_MAX_PEER: u32 = 0x00a3_8088;

fn retained_lookup(
    boot: BootIdentity,
    chip: Chip,
    base: u64,
    swap: u32,
) -> Result<(TestLookup, LookupIo), String> {
    let mut lookup = prepared_lookup(boot, chip, base)?;
    let mut io = LookupIo::default();
    io.registers.insert(LUT_CONTROL, swap);
    check(lookup.initialize(&mut io))?;
    assert_eq!(
        io.registers.get(&LUT_LINK),
        Some(&u32::try_from(base >> 8).map_err(|e| e.to_string())?)
    );
    assert_eq!(io.registers.get(&LUT_MAX_PEER), Some(&2047));
    Ok((lookup, io))
}

fn check_recovered_lut(
    lookup: &TestLookup,
    io: &LookupIo,
    permit: &StagePermit,
    setup: Setup,
) -> Result<(), String> {
    use wireless_ath12k::reo_lookup::{Error, Failure};
    let read = |reg: wireless_ath12k::srng_hw::Register| {
        io.registers
            .get(&reg.offset)
            .copied()
            .ok_or("missing register")
    };
    check(lookup.verify_recovered(permit, setup, read))?;
    // Change any independently meaningful field without changing the
    // retained coherent storage or the host owner. No peers are needed
    // for the global register proof to be required.
    for (offset, xor) in [
        (LUT_LINK, 1),
        (LUT_MLD, 1),
        (LUT_CONTROL, 0x80),
        (LUT_CONTROL, 0x40),
        (LUT_CONTROL, 0x100),
        (LUT_MAX_PEER, 0x1000),
    ] {
        let result = lookup.verify_recovered(permit, setup, |reg| {
            read(reg).map(|word| {
                if reg.offset == offset {
                    word ^ xor
                } else {
                    word
                }
            })
        });
        assert!(
            matches!(result, Err(Failure::State(Error::RegisterMismatch { register, .. })) if register.offset == offset)
        );
    }
    // INDEX is a diagnostic selector, not a feature change; upper bits of
    // the 13-bit MAX_SW_PEER_ID register are reserved.
    check(lookup.verify_recovered(permit, setup, |reg| {
        read(reg).map(|word| match reg.offset {
            LUT_CONTROL => word | 0x3f,
            LUT_MAX_PEER => word | 0xffff_e000,
            _ => word,
        })
    }))?;
    for unavailable in [u32::MAX, 0xdead_c0de] {
        assert!(matches!(
            lookup.verify_recovered(permit, setup, |reg| {
                if reg.offset == LUT_MLD { Ok(unavailable) } else { read(reg) }
            }),
            Err(Failure::State(Error::Unavailable(register))) if register.offset == LUT_MLD
        ));
    }
    assert!(matches!(
        lookup.verify_recovered(permit, setup, |_| Err::<u32, _>("MMIO access")),
        Err(Failure::Io("MMIO access"))
    ));
    // A changed control word during the sample must not authorize resume.
    let mut control_reads = 0;
    assert!(matches!(
        lookup.verify_recovered(permit, setup, |reg| {
            let word = read(reg)?;
            if reg.offset == LUT_CONTROL {
                control_reads += 1;
                return Ok::<u32, &str>(if control_reads == 2 { word ^ 0x80 } else { word });
            }
            Ok(word)
        }),
        Err(Failure::State(Error::RegisterMismatch { register, .. })) if register.offset == LUT_CONTROL
    ));
    Ok(())
}

#[test]
fn paired_recovery_verifies_both_retained_lookup_configurations_even_without_peers()
-> Result<(), String> {
    use wireless_ath12k::reo_lookup::{Error, Failure};
    let b = BootIdentity {
        device: NonZeroU64::new(2).ok_or("device")?,
        ..BOOT
    };
    let (a_lookup, a_io) = retained_lookup(BOOT, Chip::Ipq5332, 0x7200_0000, 0)?;
    let (b_lookup, b_io) = retained_lookup(b, Chip::Qcn6432, 0x7500_0000, 0x100)?;
    let uninitialized = prepared_lookup(BOOT, Chip::Ipq5332, 0x7800_0000)?;
    let mut verified = 0;
    run_recoveries(&Rc::new(Cell::new(0)), 2, |permit| {
        let (a, b) = if permit.setup().boot() == BOOT {
            (permit.setup(), permit.peer())
        } else {
            (permit.peer(), permit.setup())
        };
        let no_read = |_| Err::<u32, _>("unexpected MMIO");
        if permit.stage() != Stage::PostResetComplete {
            assert!(matches!(
                a_lookup.verify_recovered(permit, a, no_read),
                Err(Failure::State(Error::Boot))
            ));
            return Ok(true);
        }
        check_recovered_lut(&a_lookup, &a_io, permit, a)?;
        check_recovered_lut(&b_lookup, &b_io, permit, b)?;
        assert!(matches!(
            a_lookup.verify_recovered(permit, b, no_read),
            Err(Failure::State(Error::Boot))
        ));
        let other_mailbox = check(Setup::new(
            BOOT,
            check(DmaRegion::new(0x5678_8000, 12))?,
            Chip::Ipq5332,
        ))?;
        assert!(matches!(
            a_lookup.verify_recovered(permit, other_mailbox, no_read),
            Err(Failure::State(Error::Boot))
        ));
        assert!(matches!(
            uninitialized.verify_recovered(permit, a, no_read),
            Err(Failure::State(Error::State))
        ));
        verified += 1;
        Ok(true)
    })?;
    assert_eq!(verified, 4);
    assert!(a_io.slots.is_empty());
    assert!(b_io.slots.is_empty());
    Ok(())
}

#[test]
fn initial_lookup_unavailable_control_does_not_publish_any_mapping() -> Result<(), String> {
    use wireless_ath12k::reo_lookup::{Error, Failure, Phase};
    for unavailable in [u32::MAX, 0xdead_c0de] {
        let mut lookup = prepared_lookup(BOOT, Chip::Ipq5332, 0x7200_0000)?;
        let mut io = LookupIo::default();
        io.registers.insert(LUT_CONTROL, unavailable);
        assert!(matches!(
            lookup.initialize(&mut io),
            Err(Failure::State(Error::Unavailable(register))) if register.offset == LUT_CONTROL
        ));
        assert_eq!(lookup.phase(), Phase::Faulted);
        assert_eq!(io.registers.len(), 1);
        assert_eq!(io.registers.get(&LUT_CONTROL), Some(&unavailable));
        assert!(io.slots.is_empty());
    }
    Ok(())
}

fn retained_umac(
    boot: BootIdentity,
    chip: Chip,
    base: u32,
) -> Result<(wireless_ath12k::dp_hw::Initialized, LookupIo), String> {
    use wireless_ath12k::{
        dp_hw, htc::Endpoint, qmi_target::DeviceMemory, wmi_init::MemoryProfile,
    };
    let plan = wmi_fixture::profile_plan(
        boot,
        Endpoint::new(1).ok_or("endpoint")?,
        chip,
        MemoryProfile::Low256,
    )?;
    let cmem = check(dp_hw::Cmem::new(
        boot,
        DeviceMemory {
            start: u64::from(base),
            size: 8192,
        },
    ))?;
    let mut io = LookupIo::default();
    // Independent firmware-owned bits must survive masked configuration.
    io.registers.insert(0x00a3_8000, 0x8000_0001);
    io.registers.insert(0x00a3_8b9c, 0x01fe_0001);
    io.registers.insert(0x00a3_4090, 0x40);
    io.registers.insert(0x00a3_4094, 0x80);
    let hardware = wmi_fixture::publish(
        check(dp_hw::Plan::new(plan, cmem, &wmi_fixture::dp_memory(chip)?))?,
        &mut io,
    )?;
    for (offset, value) in [
        (0x00a3_806c, base),
        (0x00a3_8070, 0x001d_1310),
        (0x00a3_4040, base),
        (0x00a3_4044, 0x0005_1310),
        (0x00a3_4090, 0x4b),
        (0x00a3_4094, 0x1de),
        (0x00a3_8000, 0x8000_000d),
        (0x00a3_8b9c, 1),
        (0x00a3_8b28, 100_000),
        (0x00a3_8b2c, 100_000),
        (0x00a3_8b30, 100_000),
        (0x00a3_8b34, 40_000),
        (0x00a3_800c, 0x4321_4321),
        (0x00a3_8010, 0x4321_4321),
    ] {
        assert_eq!(io.registers.get(&offset), Some(&value), "offset={offset:x}");
    }
    Ok((hardware, io))
}

fn check_recovered_umac(
    hardware: &wireless_ath12k::dp_hw::Initialized,
    io: &LookupIo,
    permit: &StagePermit,
    setup: Setup,
) -> Result<(), String> {
    use wireless_ath12k::dp_hw::retained::Error;
    let read = |reg: wireless_ath12k::srng_hw::Register| {
        io.registers
            .get(&reg.offset)
            .copied()
            .ok_or("missing register")
    };
    check(hardware.verify_recovered(permit, setup, read))?;
    // Any independently meaningful setting changed by firmware loses the
    // proof. The separate coherent ring geometry and cookie inventory can
    // still be intact, and must not hide such a global mismatch.
    for (offset, xor) in [
        (0x00a3_806c, 4),
        (0x00a3_8070, 1 << 20),
        (0x00a3_4040, 4),
        (0x00a3_4044, 1 << 13),
        (0x00a3_4090, 1),
        (0x00a3_4094, 1 << 8),
        (0x00a3_8000, 4),
        (0x00a3_8b9c, 1 << 17),
        (0x00a3_8b28, 1),
        (0x00a3_8b2c, 1),
        (0x00a3_8b30, 1),
        (0x00a3_8b34, 1),
        (0x00a3_800c, 1),
        (0x00a3_8010, 1),
    ] {
        assert!(matches!(
            hardware.verify_recovered(permit, setup, |reg| {
                read(reg).map(|word| if reg.offset == offset { word ^ xor } else { word })
            }),
            Err(Error::Mismatch { register, .. }) if register.offset == offset
        ));
    }
    // Firmware controls other producer bits, other release lanes and the
    // debug selector. Do not equate unrelated changes to host mismatch.
    check(hardware.verify_recovered(permit, setup, |reg| {
        read(reg).map(|word| match reg.offset {
            0x00a3_8000 => word ^ 0x8000_0001,
            0x00a3_4090 => word ^ 0x40,
            0x00a3_4094 => word ^ 0x80,
            0x00a3_8070 => word | 0x8000_0000,
            _ => word,
        })
    }))?;
    assert!(matches!(
        hardware.verify_recovered(permit, setup, |_| Err::<u32, _>("access")),
        Err(Error::Access("access"))
    ));
    assert!(matches!(
        hardware.verify_recovered(permit, setup, |_| Ok::<_, ()>(u32::MAX)),
        Err(Error::Unavailable(_))
    ));
    Ok(())
}

#[test]
fn paired_recovery_uses_the_same_original_cookie_and_routing_configuration_as_boot()
-> Result<(), String> {
    use wireless_ath12k::dp_hw::retained::Error;
    let b = BootIdentity {
        device: NonZeroU64::new(2).ok_or("device")?,
        ..BOOT
    };
    let (a_hw, a_io) = retained_umac(BOOT, Chip::Ipq5332, 0x0010_0000)?;
    let (b_hw, b_io) = retained_umac(b, Chip::Qcn6432, 0x0011_0000)?;
    let mut verified = 0;
    run_recoveries(&Rc::new(Cell::new(0)), 1, |permit| {
        let (a, b) = if permit.setup().boot() == BOOT {
            (permit.setup(), permit.peer())
        } else {
            (permit.peer(), permit.setup())
        };
        let no_read = |_| Err::<u32, _>("unexpected MMIO");
        if permit.stage() != Stage::PostResetComplete {
            assert_eq!(
                a_hw.verify_recovered(permit, a, no_read),
                Err(Error::Authority)
            );
            return Ok(true);
        }
        check_recovered_umac(&a_hw, &a_io, permit, a)?;
        check_recovered_umac(&b_hw, &b_io, permit, b)?;
        assert_eq!(
            a_hw.verify_recovered(permit, b, no_read),
            Err(Error::Authority)
        );
        verified += 1;
        Ok(true)
    })?;
    assert_eq!(verified, 2);
    Ok(())
}
