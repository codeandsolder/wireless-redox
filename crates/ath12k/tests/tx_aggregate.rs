// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::cell::{Cell, RefCell};
use std::fmt::Debug;
use std::rc::Rc;
use wireless_ath12k::{
    cookie::{ConversionPage, Directory},
    cookie_pool::{Layout, Pool, Slot as OwnerSlot},
    srng::{Geometry, RemoteIo, Slot, Source, SourceIo},
    tcl::{Checksums, Classification, Command, CommandBuffer, Mapping, Search},
    transport::BootIdentity,
    tx_aggregate::{Abort, Aggregate, Error, Identity, Owner, SubmitError},
    tx_owner::{self, Submission},
    wbm::Completion,
};
fn check<T, E: Debug>(value: Result<T, E>) -> Result<T, String> {
    value.map_err(|error| format!("{error:?}"))
}
fn nz16(value: u16) -> Result<NonZeroU16, String> {
    NonZeroU16::new(value).ok_or_else(|| "zero".to_owned())
}
fn nz32(value: u32) -> Result<NonZeroU32, String> {
    NonZeroU32::new(value).ok_or_else(|| "zero".to_owned())
}
fn nz64(value: u64) -> Result<NonZeroU64, String> {
    NonZeroU64::new(value).ok_or_else(|| "zero".to_owned())
}
fn boot() -> Result<BootIdentity, String> {
    Ok(BootIdentity {
        device: nz64(1)?,
        generation: nz64(1)?,
    })
}
fn identity(serial: u64) -> Result<Identity, String> {
    Ok(Identity {
        boot: boot()?,
        serial: nz64(serial)?,
    })
}
fn command(index: u32) -> Result<Command, String> {
    let mapping = check(Mapping::new(0x1000 + u64::from(index) * 128, nz32(72)?))?;
    Ok(Command {
        buffer: CommandBuffer::Extension(check(mapping.buffer(0, nz16(72)?))?),
        return_manager: 3,
        bank: 1,
        metadata: 0,
        checksums: Checksums::ALL,
        to_firmware: false,
        classification: Classification::default(),
        search: Search::default(),
    })
}
#[derive(Clone, Debug, Default)]
struct Backend {
    remote: Rc<Cell<u32>>,
    fail: Rc<Cell<Option<u32>>>,
    doorbells: Rc<RefCell<Vec<u32>>>,
    accounting: Rc<Cell<u32>>,
}
impl RemoteIo for Backend {
    fn read_remote(&mut self) -> u32 {
        self.remote.get()
    }
    fn acquire_remote(&mut self) {}
}
impl SourceIo for Backend {
    fn publish_head(&mut self, words: u32) {
        self.doorbells.borrow_mut().push(words);
    }
}
impl Backend {
    fn write(&mut self, slot: Slot, _descriptor: &[u8; 32]) -> Result<(), u32> {
        if self.fail.get() == Some(slot.index()) {
            Err(slot.index())
        } else {
            Ok(())
        }
    }
    fn account<T>(&self, entries: &[Submission<T>]) {
        assert!(
            entries
                .iter()
                .all(|entry| entry.identity().is_some() && entry.owner().is_none())
        );
        self.accounting.set(self.accounting.get() + 1);
    }
}
#[derive(Debug)]
struct Resource<'a> {
    id: u32,
    drops: &'a RefCell<Vec<u32>>,
}
impl Drop for Resource<'_> {
    fn drop(&mut self) {
        self.drops.borrow_mut().push(self.id);
    }
}

fn ordinary_packet_uses_same_pool<E: Debug>(
    pool: &mut Pool<Owner<u32, E>, impl wireless_ath12k::cookie_pool::Storage<Owner<u32, E>>>,
    ring: &mut Source<Backend>,
    backend: &Backend,
    directory: &Directory<&[ConversionPage]>,
    epoch: BootIdentity,
) -> Result<(), String> {
    // Ordinary TX uses the very same cookie pool while the aggregate is live.
    let mut ordinary = [Submission::new(Owner::Packet(77), command(7)?)];
    assert_eq!(
        check(
            pool.submit_batch(ring, &mut ordinary, Backend::write, |batch| backend
                .account(batch))
        )?,
        1
    );
    let ordinary_id = ordinary[0]
        .identity()
        .ok_or_else(|| "missing ordinary cookie".to_owned())?;
    let mut ordinary_status = [0; 32];
    ordinary_status[4..8].copy_from_slice(&(ordinary_id.cookie.raw() << 12).to_le_bytes());
    let terminal = check(directory.terminal(epoch, check(Completion::parse(&ordinary_status))?))?
        .ok_or_else(|| "nonterminal".to_owned())?;
    assert!(matches!(
        check(pool.claim(terminal, |_| true))?.owner,
        Owner::Packet(77)
    ));
    Ok(())
}

fn complete_out_of_order<'a>(
    aggregate: &mut Aggregate<Resource<'_>>,
    pool: &mut Pool<
        Owner<u32, Resource<'a>>,
        impl wireless_ath12k::cookie_pool::Storage<Owner<u32, Resource<'a>>>,
    >,
    entries: &[Submission<Owner<u32, Resource<'_>>>],
    directory: &Directory<&[ConversionPage]>,
    epoch: BootIdentity,
    drops: &RefCell<Vec<u32>>,
) -> Result<(), String> {
    let mut other = Aggregate::new(identity(2)?, nz16(1)?, ());
    for (completed, index) in [2, 0, 3, 1].into_iter().enumerate() {
        let id = entries[index]
            .identity()
            .ok_or_else(|| "missing identity".to_owned())?;
        let mut bytes = [0; 32];
        bytes[4..8].copy_from_slice(&(id.cookie.raw() << 12).to_le_bytes());
        if index == 0 {
            bytes[8..12].copy_from_slice(&(1u32 << 13).to_le_bytes());
        }
        let terminal = check(directory.terminal(epoch, check(Completion::parse(&bytes))?))?
            .ok_or_else(|| "nonterminal".to_owned())?;
        let retirement = check(pool.claim(terminal, |_| true))?;
        let tx_owner::Retirement {
            identity,
            terminal,
            owner,
        } = retirement;
        let Owner::Segment(segment) = owner else {
            return Err("unexpected ordinary packet".to_owned());
        };
        let retirement = tx_owner::Retirement {
            identity,
            terminal,
            owner: segment,
        };
        let rejected = other
            .complete(retirement, drop)
            .err()
            .ok_or_else(|| "wrong aggregate accepted".to_owned())?;
        assert_eq!(rejected.reason, Error::WrongAggregate);
        let done = check(aggregate.complete(rejected.owner, drop))?;
        assert_eq!(
            aggregate.remaining(),
            Some(u16::try_from(3 - completed).map_err(|error| format!("{error:?}"))?)
        );
        if completed < 3 {
            assert!(done.is_none());
            assert!(!drops.borrow().contains(&99));
        } else {
            let done = done.ok_or_else(|| "shared owner missing".to_owned())?;
            assert!(!done.acknowledged);
            assert!(!done.fenced);
            assert_eq!(done.owner.id, 99);
            drop(done);
        }
    }
    Ok(())
}

#[test]
fn shared_resources_retire_after_last_out_of_order_terminal() -> Result<(), String> {
    let epoch = boot()?;
    let layout = check(Layout::new(0, nz16(1)?, nz16(1)?))?;
    let pages = [check(ConversionPage::new(0, nz64(0x40000)?, nz32(64)?))?];
    let directory = check(Directory::new(epoch, pages.as_slice()))?;
    let drops = RefCell::new(Vec::new());
    let mut aggregate = Aggregate::new(
        identity(1)?,
        nz16(4)?,
        Resource {
            id: 99,
            drops: &drops,
        },
    );
    let mut entries = (0..4)
        .map(|index| {
            Ok(Submission::new(
                Owner::<u32, _>::Segment(check(aggregate.segment(Resource {
                    id: index,
                    drops: &drops,
                }))?),
                command(index)?,
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut slots = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
    let mut pool = check(Pool::new(epoch, layout, 0, &mut Some(slots.as_mut_slice())))?;
    let backend = Backend::default();
    let mut ring = Source::new(check(Geometry::new(8, 32))?, backend.clone());
    backend.fail.set(Some(2));
    assert_eq!(
        aggregate.submit(
            &mut pool,
            &mut ring,
            &mut entries,
            Backend::write,
            |batch| backend.account(batch)
        ),
        Err(SubmitError::Tx(tx_owner::SubmitError::Write(2)))
    );
    assert_eq!(aggregate.remaining(), None);
    assert_eq!(backend.accounting.get(), 0);
    assert!(backend.doorbells.borrow().is_empty());
    assert!(drops.borrow().is_empty());
    for (index, entry) in entries.iter().enumerate() {
        assert_eq!(
            entry.owner().and_then(|owner| match owner {
                Owner::Segment(segment) => Some(usize::from(segment.index())),
                Owner::Packet(_) => None,
            }),
            Some(index)
        );
    }
    backend.fail.set(None);
    assert_eq!(
        check(aggregate.submit(
            &mut pool,
            &mut ring,
            &mut entries,
            Backend::write,
            |batch| backend.account(batch)
        ))?,
        4
    );
    assert_eq!(aggregate.remaining(), Some(4));
    assert_eq!(backend.accounting.get(), 1);
    assert_eq!(*backend.doorbells.borrow(), [32]);
    ordinary_packet_uses_same_pool(&mut pool, &mut ring, &backend, &directory, epoch)?;
    assert_eq!(aggregate.remaining(), Some(4));
    complete_out_of_order(
        &mut aggregate,
        &mut pool,
        &entries,
        &directory,
        epoch,
        &drops,
    )?;
    assert_eq!(*drops.borrow(), [2, 0, 3, 1, 99]);
    assert_eq!(pool.free(), 512);
    Ok(())
}

#[test]
fn quiesced_drain_and_unpublished_cancellation() -> Result<(), String> {
    let epoch = boot()?;
    let layout = check(Layout::new(0, nz16(1)?, nz16(1)?))?;
    let mut slots = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
    let mut pool = check(Pool::new(epoch, layout, 0, &mut Some(slots.as_mut_slice())))?;
    let mut aggregate = Aggregate::new(identity(1)?, nz16(2)?, 42);
    let mut entries = [
        Submission::new(
            Owner::<u32, _>::Segment(check(aggregate.segment(10))?),
            command(0)?,
        ),
        Submission::new(
            Owner::<u32, _>::Segment(check(aggregate.segment(11))?),
            command(1)?,
        ),
    ];
    let backend = Backend::default();
    let mut ring = Source::new(check(Geometry::new(8, 32))?, backend.clone());
    entries.swap(0, 1);
    assert_eq!(
        aggregate.submit(
            &mut pool,
            &mut ring,
            &mut entries,
            Backend::write,
            |batch| backend.account(batch)
        ),
        Err(SubmitError::Aggregate(Error::InvalidBatch))
    );
    assert_eq!(aggregate.remaining(), None);
    entries.swap(0, 1);
    assert_eq!(
        check(aggregate.submit(
            &mut pool,
            &mut ring,
            &mut entries,
            Backend::write,
            |batch| backend.account(batch)
        ))?,
        2
    );
    let mut aggregate = aggregate
        .cancel()
        .err()
        .ok_or_else(|| "published aggregate cancelled".to_owned())?;
    let mut extensions = Vec::new();
    let recovery = check(quiescence::fenced(epoch))?;
    let proof = recovery.quiesced().ok_or("missing fence")?;
    for (index, entry) in entries.iter().enumerate() {
        let identity = entry
            .identity()
            .ok_or_else(|| "missing identity".to_owned())?;
        let segment = check(pool.drain_quiesced(proof, identity.cookie))?
            .ok_or_else(|| "owner missing".to_owned())?;
        let Owner::Segment(segment) = segment else {
            return Err("unexpected ordinary packet".to_owned());
        };
        let done = check(
            aggregate.abort(Abort::Terminal(proof), segment, |extension| {
                extensions.push(extension);
            }),
        )?;
        if index == 0 {
            assert!(done.is_none());
        } else {
            let done = done.ok_or_else(|| "missing aggregate".to_owned())?;
            assert_eq!(done.owner, 42);
            assert!(!done.acknowledged);
            assert!(done.fenced);
        }
    }
    assert_eq!(extensions, [10, 11]);
    assert_eq!(pool.free(), 512);
    let mut prepared = Aggregate::new(identity(2)?, nz16(1)?, 77);
    let segment = check(prepared.segment(123))?;
    let extra = prepared
        .segment(124)
        .err()
        .ok_or_else(|| "extra segment".to_owned())?;
    assert_eq!((extra.reason, extra.owner), (Error::AllSegmentsIssued, 124));
    assert_eq!(segment.into_extension(), 123);
    assert_eq!(check(prepared.cancel())?, 77);
    Ok(())
}

#[path = "support/quiescence.rs"]
mod quiescence;

#[path = "support/umac_recovery_runner.rs"]
mod recovery_fixture;

#[test]
fn paired_recovery_aborts_remaining_segments_without_fabricated_wbm() -> Result<(), String> {
    use wireless_ath12k::htt::umac_recovery::Stage;
    let a = boot()?;
    let b = BootIdentity {
        device: nz64(2)?,
        ..a
    };
    let layout = check(Layout::new(0, nz16(1)?, nz16(1)?))?;
    let pages = [check(ConversionPage::new(0, nz64(0x40000)?, nz32(64)?))?];
    let directory = check(Directory::new(a, pages.as_slice()))?;
    let drops = RefCell::new(Vec::new());
    let mut aggregate = Aggregate::new(
        identity(1)?,
        nz16(3)?,
        Resource {
            id: 99,
            drops: &drops,
        },
    );
    let mut entries = (0..3)
        .map(|index| {
            Ok(Submission::new(
                Owner::<u32, _>::Segment(check(aggregate.segment(Resource {
                    id: index,
                    drops: &drops,
                }))?),
                command(index)?,
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut slots = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
    let mut pool = check(Pool::new(a, layout, 0, &mut Some(slots.as_mut_slice())))?;
    let backend = Backend::default();
    let mut ring = Source::new(check(Geometry::new(8, 32))?, backend.clone());
    check(aggregate.submit(
        &mut pool,
        &mut ring,
        &mut entries,
        Backend::write,
        |batch| backend.account(batch),
    ))?;
    let first = entries[0].identity().ok_or("missing identity")?;
    let mut bytes = [0; 32];
    bytes[4..8].copy_from_slice(&(first.cookie.raw() << 12).to_le_bytes());
    let terminal =
        check(directory.terminal(a, check(Completion::parse(&bytes))?))?.ok_or("terminal")?;
    let retirement = check(pool.claim(terminal, |_| true))?;
    let Owner::Segment(segment) = retirement.owner else {
        return Err("not a segment".to_owned());
    };
    let done = check(aggregate.complete(
        tx_owner::Retirement {
            identity: retirement.identity,
            terminal: retirement.terminal,
            owner: segment,
        },
        drop,
    ))?;
    assert!(done.is_none());
    assert_eq!(*drops.borrow(), [0]);
    let mut completed = None;
    recovery_fixture::run_recoveries([a, b], &Rc::new(Cell::new(0)), 1, |permit| {
        if permit.stage() != Stage::PostResetStart || permit.setup().boot() != a {
            return Ok(true);
        }
        while !check(pool.reconcile_tx(permit, 1, |owner| {
            let Owner::Segment(segment) = owner else {
                return Err(owner);
            };
            match aggregate.abort(Abort::Recovery(permit), segment, drop) {
                Ok(done) => {
                    if let Some(done) = done {
                        completed = Some(done);
                    }
                    Ok(())
                }
                Err(error) => Err(Owner::Segment(error.owner)),
            }
        }))? {}
        assert!(check(pool.reconcile_tx(permit, 32, Err))?);
        Ok(true)
    })?;
    let done = completed.ok_or("original shared owner missing")?;
    assert!(!done.acknowledged);
    assert!(done.fenced);
    assert_eq!(done.owner.id, 99);
    assert_eq!(*drops.borrow(), [0, 1, 2]);
    drop(done);
    assert_eq!(*drops.borrow(), [0, 1, 2, 99]);
    assert_eq!(pool.free(), 512);
    Ok(())
}
