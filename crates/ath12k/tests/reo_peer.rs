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

fn retire(arena: &mut TestArena, installed: usize) -> Result<(), String> {
    let backend = Backend::default();
    let source = Source::new(check(Geometry::new(4, 48))?, backend.clone());
    let mut pending: [Option<Pending<Ticket>>; 4] = core::array::from_fn(|_| None);
    let mut ring = check(CommandRing::new(
        BOOT,
        &mut Some((source, pending.as_mut_slice())),
    ))?;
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
            let mut raw = [0; 12];
            raw[..4].copy_from_slice(&(u32::from(status.number().get()) | (2 << 26)).to_le_bytes());
            check(Status::parse(Kind::FlushCache.status_tag(), &raw))?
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

        let i = usize::try_from(completion.owner.allocation().serial.get() - 1)
            .map_err(|e| e.to_string())?;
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
