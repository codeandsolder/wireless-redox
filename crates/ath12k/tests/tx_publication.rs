// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::cell::{Cell, RefCell};
use std::fmt::Debug;
use std::rc::Rc;
use wireless_ath12k::{
    cookie::{ConversionPage, Directory},
    cookie_pool::{Layout, Pool, Slot as OwnerSlot},
    srng::{Geometry, RemoteIo, Slot, Source, SourceIo},
    tcl::{self, Checksums, Classification, Command, CommandBuffer, Mapping, Search},
    transport::BootIdentity,
    tx_owner::{Submission, SubmitError},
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
fn command(index: u32) -> Result<Command, String> {
    Ok(Command {
        buffer: CommandBuffer::Direct {
            mapping: check(Mapping::new(0x1000 + u64::from(index) * 2048, nz32(1500)?))?,
            packet_offset: 0,
            data_length: nz16(1500)?,
        },
        return_manager: 3,
        bank: 1,
        metadata: u16::try_from(index).map_err(|error| format!("{error:?}"))?,
        checksums: Checksums::ALL,
        to_firmware: false,
        classification: Classification::default(),
        search: Search::default(),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Write(u32, u32),
    Account(u32),
    Doorbell(u32),
}
#[derive(Clone, Debug, Default)]
struct Backend {
    remote: Rc<Cell<u32>>,
    fail: Rc<Cell<Option<u32>>>,
    events: Rc<RefCell<Vec<Event>>>,
}
impl RemoteIo for Backend {
    fn read_remote(&mut self) -> u32 {
        self.remote.get()
    }
    fn acquire_remote(&mut self) {}
}
impl SourceIo for Backend {
    fn publish_head(&mut self, words: u32) {
        self.events.borrow_mut().push(Event::Doorbell(words));
    }
}
impl Backend {
    fn write(&mut self, slot: Slot, descriptor: &[u8; 32]) -> Result<(), u32> {
        let cookie =
            u32::from_le_bytes([descriptor[4], descriptor[5], descriptor[6], descriptor[7]]) >> 12;
        self.events
            .borrow_mut()
            .push(Event::Write(slot.index(), cookie));
        if self.fail.get() == Some(slot.index()) {
            Err(slot.index())
        } else {
            Ok(())
        }
    }
    fn account<T>(&self, entries: &[Submission<T>]) {
        for entry in entries {
            assert!(entry.owner().is_none());
            if let Some(identity) = entry.identity() {
                self.events
                    .borrow_mut()
                    .push(Event::Account(identity.cookie.raw()));
            }
        }
    }
}

#[test]
fn rollback_every_write_failure_and_retry_without_remapping() -> Result<(), String> {
    let epoch = boot()?;
    let layout = check(Layout::new(3, nz16(1)?, nz16(1)?))?;
    let pages = [check(ConversionPage::new(3, nz64(0x40000)?, nz32(64)?))?];
    let directory = check(Directory::new(epoch, &pages))?;
    for failure in 0..7 {
        let mut storage = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
        let mut pool = check(Pool::new(
            epoch,
            layout,
            0,
            &mut Some(storage.as_mut_slice()),
        ))?;
        let backend = Backend::default();
        let mut ring = Source::new(check(Geometry::new(8, 32))?, backend.clone());
        let mut entries = (0..7)
            .map(|index| Ok(Submission::new(index, command(index)?)))
            .collect::<Result<Vec<_>, String>>()?;
        backend.fail.set(Some(failure));
        assert_eq!(
            pool.submit_batch(&mut ring, &mut entries, Backend::write, |batch| backend
                .account(batch)),
            Err(SubmitError::Write(failure))
        );
        assert_eq!(ring.staged(), 0);
        assert_eq!(ring.free(), 7);
        assert_eq!(pool.free(), 512);
        for (index, entry) in (0..7).zip(&entries) {
            assert_eq!(entry.owner(), Some(&index));
            assert_eq!(entry.identity(), None);
        }
        assert!(
            backend
                .events
                .borrow()
                .iter()
                .all(|event| matches!(event, Event::Write(..)))
        );
        backend.fail.set(None);
        backend.events.borrow_mut().clear();
        assert_eq!(
            check(
                pool.submit_batch(&mut ring, &mut entries, Backend::write, |batch| backend
                    .account(batch))
            )?,
            7
        );
        assert_eq!(pool.free(), 505);
        let events = backend.events.borrow();
        assert_eq!(events.len(), 15);
        for (index, entry) in entries.iter().enumerate() {
            let identity = entry
                .identity()
                .ok_or_else(|| "missing published owner".to_owned())?;
            assert_eq!(
                events[index],
                Event::Write(
                    u32::try_from(index).map_err(|error| format!("{error:?}"))?,
                    identity.cookie.raw()
                )
            );
            assert_eq!(events[index + 7], Event::Account(identity.cookie.raw()));
        }
        assert_eq!(events[14], Event::Doorbell(56));
        drop(events);
        // TCL consumption only frees ring space. WBM terminal evidence
        // is still required to recover each original owner.
        backend.remote.set(56);
        check(ring.refresh())?;
        assert_eq!(ring.reclaim_consumed(), 7);
        assert_eq!(pool.free(), 505);
        for (index, entry) in (0..7).zip(entries) {
            let identity = entry.identity().ok_or_else(|| "missing owner".to_owned())?;
            let mut bytes = [0; 32];
            bytes[4..8].copy_from_slice(&(identity.cookie.raw() << 12).to_le_bytes());
            let terminal = check(directory.terminal(epoch, check(Completion::parse(&bytes))?))?
                .ok_or_else(|| "nonterminal".to_owned())?;
            let retired = check(pool.claim(terminal, |_| true))?;
            assert_eq!(retired.owner, index);
            assert_eq!(retired.identity, identity);
        }
        assert_eq!(pool.free(), 512);
    }
    Ok(())
}

#[test]
fn admission_and_encoding_errors_never_publish_or_charge() -> Result<(), String> {
    let epoch = boot()?;
    let layout = check(Layout::new(0, nz16(1)?, nz16(1)?))?;
    let mut storage = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
    let mut pool = check(Pool::new(
        epoch,
        layout,
        0,
        &mut Some(storage.as_mut_slice()),
    ))?;
    let backend = Backend::default();
    let mut ring = Source::new(check(Geometry::new(3, 32))?, backend.clone());
    let mut invalid = command(1)?;
    invalid.bank = 64;
    let mut entries = [
        Submission::new(0, command(0)?),
        Submission::new(1, invalid),
        Submission::new(2, command(2)?),
    ];
    assert_eq!(
        pool.submit_batch(&mut ring, &mut entries, Backend::write, |batch| backend
            .account(batch)),
        Err(SubmitError::RingFull)
    );
    assert!(backend.events.borrow().is_empty());
    assert_eq!(
        pool.submit_batch(&mut ring, &mut entries[..2], Backend::write, |batch| {
            backend.account(batch);
        }),
        Err(SubmitError::Descriptor(tcl::Error::InvalidField))
    );
    assert_eq!(pool.free(), 512);
    assert_eq!(ring.staged(), 0);
    assert_eq!(entries[0].owner(), Some(&0));
    assert_eq!(entries[1].owner(), Some(&1));
    assert_eq!(backend.events.borrow().len(), 1);
    let mut wrong_ring = Source::new(check(Geometry::new(8, 48))?, Backend::default());
    assert_eq!(
        pool.submit_batch(
            &mut wrong_ring,
            &mut entries[..1],
            Backend::write,
            |batch| backend.account(batch)
        ),
        Err(SubmitError::InvalidRing)
    );
    check(ring.stage::<u32>(|_, _| Ok(())))?;
    assert_eq!(
        pool.submit_batch(&mut ring, &mut entries[..1], Backend::write, |batch| {
            backend.account(batch);
        }),
        Err(SubmitError::RingBusy)
    );
    assert_eq!(pool.free(), 512);
    assert_eq!(ring.staged(), 1);
    Ok(())
}

#[test]
fn private_command_can_be_retargeted_without_replacing_owner() -> Result<(), String> {
    let first = command(0)?;
    let mut entry = Submission::new(77u32, first);
    let next = Command {
        return_manager: 8,
        ..first
    };
    assert!(entry.replace_command(next));
    assert_eq!(entry.owner(), Some(&77));
    assert_eq!(entry.command(), next);
    let epoch = boot()?;
    let layout = check(Layout::new(3, nz16(1)?, nz16(1)?))?;
    let mut storage = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
    let mut pool = check(Pool::new(
        epoch,
        layout,
        0,
        &mut Some(storage.as_mut_slice()),
    ))?;
    let backend = Backend::default();
    let mut ring = Source::new(check(Geometry::new(8, 32))?, backend.clone());
    let mut batch = [entry];
    check(pool.submit_batch(&mut ring, &mut batch, Backend::write, |_| {}))?;
    assert!(!batch[0].replace_command(first));
    assert_eq!(batch[0].command(), next);
    Ok(())
}
