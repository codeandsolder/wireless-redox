// SPDX-License-Identifier: GPL-2.0-only

use std::cell::RefCell;
use std::rc::Rc;
use wireless_ath12k::srng::{
    Destination, DestinationIo, Error, Geometry, RemoteIo, Slot, Source, SourceIo,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Read(u32),
    Acquire,
    Write(u32),
    Consume(u32),
    Head(u32),
    Tail(u32),
}

#[derive(Debug, Default)]
struct Device {
    remote: u32,
    events: Vec<Event>,
}
#[derive(Clone, Debug, Default)]
struct Backend(Rc<RefCell<Device>>);

impl RemoteIo for Backend {
    fn read_remote(&mut self) -> u32 {
        let mut dev = self.0.borrow_mut();
        let pointer = dev.remote;
        dev.events.push(Event::Read(pointer));
        pointer
    }
    fn acquire_remote(&mut self) {
        self.0.borrow_mut().events.push(Event::Acquire);
    }
}
impl SourceIo for Backend {
    fn publish_head(&mut self, words: u32) {
        self.0.borrow_mut().events.push(Event::Head(words));
    }
}
impl DestinationIo for Backend {
    fn publish_tail(&mut self, words: u32) {
        self.0.borrow_mut().events.push(Event::Tail(words));
    }
}
impl Backend {
    fn remote(&self, words: u32) {
        self.0.borrow_mut().remote = words;
    }
    fn write(&mut self, slot: Slot) -> Result<(), Error> {
        self.0
            .try_borrow_mut()
            .map_err(|_| Error::InvalidGeometry)?
            .events
            .push(Event::Write(slot.offset_words()));
        Ok(())
    }
    fn consume(&mut self, slot: Slot) -> Result<(), Error> {
        self.0
            .try_borrow_mut()
            .map_err(|_| Error::InvalidGeometry)?
            .events
            .push(Event::Consume(slot.offset_words()));
        Ok(())
    }
}

#[test]
fn source_private_publication_and_reclamation() -> Result<(), Error> {
    let backend = Backend::default();
    let mut ring = Source::new(Geometry::new(5, 12)?, backend.clone());
    assert_eq!(ring.free(), 4);
    assert_eq!(ring.publish(), 0);
    for _ in 0..4 {
        assert!(ring.stage(Backend::write)?);
    }
    assert_eq!(ring.staged(), 4);
    assert_eq!(ring.free(), 0);
    assert!(!ring.stage(Backend::write)?);
    backend.remote(3);
    assert_eq!(ring.refresh(), Err(Error::RemoteAdvancedBeyondPublished));
    assert_eq!(ring.consumed(), 0);
    assert_eq!(ring.publish(), 4);
    assert_eq!(ring.refresh()?, 1);
    assert_eq!(ring.consumed(), 1);
    assert_eq!(ring.free(), 0);
    assert_eq!(
        ring.reclaim(|_, _| Err(Error::InvalidGeometry)),
        Err(Error::InvalidGeometry)
    );
    assert_eq!(ring.consumed(), 1);
    assert!(ring.reclaim(Backend::consume)?);
    assert_eq!(ring.free(), 1);
    assert_eq!(
        ring.stage(|_, _| Err(Error::InvalidGeometry)),
        Err(Error::InvalidGeometry)
    );
    assert_eq!(ring.staged(), 0);
    assert!(ring.stage(Backend::write)?);
    assert_eq!(ring.publish(), 1);
    backend.remote(0);
    assert_eq!(ring.refresh()?, 4);
    assert_eq!(ring.reclaim_consumed(), 4);
    assert_eq!(ring.free(), 4);
    assert_eq!(ring.consumed(), 0);
    assert_eq!(
        backend.0.borrow().events,
        [
            Event::Write(0),
            Event::Write(3),
            Event::Write(6),
            Event::Write(9),
            Event::Read(3),
            Event::Head(12),
            Event::Read(3),
            Event::Acquire,
            Event::Consume(0),
            Event::Write(12),
            Event::Head(0),
            Event::Read(0),
            Event::Acquire,
        ]
    );
    Ok(())
}

#[test]
fn destination_acquire_and_release_are_batched() -> Result<(), Error> {
    let backend = Backend::default();
    let mut ring = Destination::new(Geometry::new(5, 12)?, backend.clone());
    backend.remote(9);
    assert_eq!(ring.refresh()?, 3);
    assert_eq!(ring.available(), 3);
    assert_eq!(
        ring.consume(|_, _| Err(Error::InvalidGeometry)),
        Err(Error::InvalidGeometry)
    );
    for _ in 0..3 {
        assert!(ring.consume(Backend::consume)?);
    }
    assert_eq!(ring.processed(), 3);
    assert!(!ring.consume(Backend::consume)?);
    backend.remote(0);
    assert_eq!(ring.refresh(), Err(Error::RemoteOverranConsumer));
    assert_eq!(ring.release(), 3);
    assert_eq!(ring.refresh()?, 2);
    assert!(ring.consume(Backend::consume)?);
    assert!(ring.consume(Backend::consume)?);
    assert_eq!(ring.release(), 2);
    assert_eq!(ring.release(), 0);
    assert_eq!(ring.refresh()?, 0);
    assert_eq!(
        backend.0.borrow().events,
        [
            Event::Read(9),
            Event::Acquire,
            Event::Consume(0),
            Event::Consume(3),
            Event::Consume(6),
            Event::Read(0),
            Event::Tail(9),
            Event::Read(0),
            Event::Acquire,
            Event::Consume(9),
            Event::Consume(12),
            Event::Tail(0),
            Event::Read(0),
        ]
    );
    Ok(())
}

#[test]
fn invalid_pointer_and_geometry_are_non_mutating() -> Result<(), Error> {
    for (count, stride) in [(0, 4), (1, 4), (2, 0), (2, 6), (u32::MAX, 8)] {
        assert_eq!(Geometry::new(count, stride), Err(Error::InvalidGeometry));
    }
    let backend = Backend::default();
    let geometry = Geometry::new(7, 28)?;
    let mut source = Source::new(geometry, backend.clone());
    let mut destination = Destination::new(geometry, backend.clone());
    for pointer in [1, 6, 8, 49, 56, u32::MAX] {
        backend.remote(pointer);
        assert_eq!(source.refresh(), Err(Error::InvalidRemotePointer(pointer)));
        assert_eq!(
            destination.refresh(),
            Err(Error::InvalidRemotePointer(pointer))
        );
    }
    assert_eq!(source.free(), 6);
    assert_eq!(destination.available(), 0);
    assert!(
        backend
            .0
            .borrow()
            .events
            .iter()
            .all(|event| matches!(event, Event::Read(_)))
    );
    Ok(())
}

#[test]
fn every_small_ring_wraps_with_exact_capacity() -> Result<(), Error> {
    for count in 2..=64 {
        for stride in [1, 2, 3, 7, 16, 31] {
            let backend = Backend::default();
            let geometry = Geometry::new(count, stride * 4)?;
            let mut source = Source::new(geometry, backend.clone());
            let mut head = 0;
            for batch in 1..=count * 2 {
                let staged = batch.min(count - 1);
                for _ in 0..staged {
                    assert!(source.stage(|_, slot| {
                        assert_eq!(slot.index(), head);
                        assert_eq!(slot.offset_words(), head * stride);
                        head = (head + 1) % count;
                        Ok::<_, Error>(())
                    })?);
                }
                assert_eq!(source.free(), count - 1 - staged);
                assert_eq!(source.publish(), staged);
                backend.remote(head * stride);
                assert_eq!(source.refresh()?, staged);
                assert_eq!(source.reclaim_consumed(), staged);
                assert_eq!(source.free(), count - 1);
            }
        }
    }
    Ok(())
}
