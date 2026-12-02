// SPDX-License-Identifier: GPL-2.0-only
use std::{cell::RefCell, rc::Rc};
use wireless_ath12k::{
    ce_owner::{RxIo, StatusIo, TxIo},
    ring_io::{self, Error, Words},
    srng::{self, DestinationIo, Geometry, RemoteIo, SourceIo},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    ReadRemote,
    Acquire,
    Read(u32),
    Write(u32, u32),
    Head(u32),
    Tail(u32),
}

#[derive(Debug)]
struct Device {
    words: Vec<u32>,
    events: Vec<Event>,
    remote: u32,
    fail_write: Option<u32>,
}

#[derive(Clone, Debug)]
struct Io(Rc<RefCell<Device>>);

impl Io {
    fn new(words: u32) -> Self {
        Self(Rc::new(RefCell::new(Device {
            words: vec![0xdead_beef; words as usize],
            events: Vec::new(),
            remote: 0,
            fail_write: None,
        })))
    }
}

impl Words for Io {
    type Error = &'static str;

    fn words(&self) -> u32 {
        u32::try_from(self.0.borrow().words.len()).unwrap_or(u32::MAX)
    }

    fn read_word(&mut self, index: u32) -> Result<u32, Self::Error> {
        let mut dev = self.0.borrow_mut();
        dev.events.push(Event::Read(index));
        dev.words.get(index as usize).copied().ok_or("range")
    }

    fn write_word(&mut self, index: u32, value: u32) -> Result<(), Self::Error> {
        let mut dev = self.0.borrow_mut();
        if dev.fail_write == Some(index) {
            return Err("write");
        }
        *dev.words.get_mut(index as usize).ok_or("range")? = value;
        dev.events.push(Event::Write(index, value));
        Ok(())
    }
}

impl RemoteIo for Io {
    fn read_remote(&mut self) -> u32 {
        let mut dev = self.0.borrow_mut();
        dev.events.push(Event::ReadRemote);
        dev.remote
    }

    fn acquire_remote(&mut self) {
        self.0.borrow_mut().events.push(Event::Acquire);
    }
}

impl SourceIo for Io {
    fn publish_head(&mut self, words: u32) {
        self.0.borrow_mut().events.push(Event::Head(words));
    }
}

impl DestinationIo for Io {
    fn publish_tail(&mut self, words: u32) {
        self.0.borrow_mut().events.push(Event::Tail(words));
    }
}

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

#[test]
fn source_prefix_preserves_metadata_and_batches_one_publication() -> Result<(), String> {
    let geometry = check(Geometry::new(4, 16))?;
    let io = Io::new(geometry.words());
    let backend = check(ring_io::Source::new(
        geometry,
        &mut Some((io.clone(), io.clone())),
    ))?;
    let mut ring = srng::Source::new(geometry, backend);
    let prefix = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    io.0.borrow_mut().fail_write = Some(1);
    assert_eq!(
        ring.stage(|backend, slot| backend.write_source(slot, &prefix)),
        Err(Error::Access("write"))
    );
    assert_eq!(ring.staged(), 0);
    assert_eq!(ring.publish(), 0);
    io.0.borrow_mut().fail_write = None;
    for _ in 0..3 {
        assert!(check(
            ring.stage(|backend, slot| backend.write_source(slot, &prefix))
        )?);
    }
    assert_eq!(ring.publish(), 3);
    {
        let dev = io.0.borrow();
        for descriptor in dev.words[..12].as_chunks::<4>().0 {
            assert_eq!(
                *descriptor,
                [0x0403_0201, 0x0807_0605, 0x0c0b_0a09, 0xdead_beef]
            );
        }
        assert_eq!(&dev.words[12..], &[0xdead_beef; 4]);
        assert_eq!(dev.events.last(), Some(&Event::Head(12)));
        assert_eq!(
            dev.events
                .iter()
                .filter(|event| matches!(event, Event::Head(_)))
                .count(),
            1
        );
    }
    io.0.borrow_mut().remote = 12;
    assert_eq!(check(ring.refresh())?, 3);
    assert_eq!(ring.reclaim_consumed(), 3);
    assert!(check(
        ring.stage(|backend, slot| backend.write_source(slot, &prefix))
    )?);
    assert_eq!(ring.publish(), 1);
    assert_eq!(io.0.borrow().events.last(), Some(&Event::Head(0)));
    Ok(())
}

#[test]
fn destination_acquires_before_read_and_clears_only_length_word() -> Result<(), String> {
    let geometry = check(Geometry::new(3, 16))?;
    let io = Io::new(geometry.words());
    io.0.borrow_mut().words[..4].copy_from_slice(&[0x1234_5678, 1, 2, 3]);
    io.0.borrow_mut().remote = 4;
    let backend = check(ring_io::Destination::new(
        geometry,
        &mut Some((io.clone(), io.clone())),
    ))?;
    let mut ring = srng::Destination::new(geometry, backend);
    assert_eq!(check(ring.refresh())?, 1);
    assert!(check(ring.consume(|backend, slot| {
        let bytes = backend.read_status(slot)?;
        let status = wireless_ath12k::ce_wire::Status::decode(bytes);
        assert_eq!(status.length(), 0x1234);
        backend.clear_length(slot, status.cleared_flags())
    }))?);
    assert_eq!(ring.release(), 1);
    let dev = io.0.borrow();
    assert_eq!(&dev.words[..4], &[0x5678, 1, 2, 3]);
    assert_eq!(
        dev.events,
        [
            Event::ReadRemote,
            Event::Acquire,
            Event::Read(0),
            Event::Read(1),
            Event::Read(2),
            Event::Read(3),
            Event::Write(0, 0x5678),
            Event::Tail(4),
        ]
    );
    Ok(())
}

#[test]
fn exact_extent_and_slot_geometry_reject_cross_descriptor_access() -> Result<(), String> {
    let geometry = check(Geometry::new(3, 8))?;
    let io = Io::new(geometry.words());
    assert!(matches!(
        ring_io::Source::new(geometry, &mut Some((Io::new(7), io.clone()))),
        Err(Error::Extent)
    ));
    let mut backend = check(ring_io::Source::new(
        geometry,
        &mut Some((io.clone(), io.clone())),
    ))?;
    let mut foreign = srng::Source::new(check(Geometry::new(4, 16))?, io.clone());
    assert!(check(foreign.stage(|_, _| Ok::<(), String>(())))?);
    assert!(check(foreign.stage(|_, slot| {
        assert_eq!(backend.write(slot, 0, &[0; 8]), Err(Error::Slot));
        Ok::<(), String>(())
    }))?);
    let mut ring = srng::Source::new(geometry, backend);
    assert!(check(ring.stage(|backend, slot| {
        assert_eq!(backend.write(slot, 1, &[0; 8]), Err(Error::Extent));
        assert_eq!(backend.write(slot, 0, &[0; 3]), Err(Error::Stride));
        assert_eq!(backend.write_source(slot, &[0; 12]), Err(Error::Stride));
        backend.write_destination(slot, [1, 2, 3, 4, 5, 6, 7, 8])
    }))?);
    assert_eq!(&io.0.borrow().words[..2], &[0x0403_0201, 0x0807_0605]);
    assert_eq!(
        io.0.borrow().events,
        [Event::Write(0, 0x0403_0201), Event::Write(1, 0x0807_0605)]
    );
    Ok(())
}

#[test]
fn rejected_geometry_retains_both_resource_owners() -> Result<(), String> {
    let geometry = check(Geometry::new(4, 16))?;
    let memory = Io::new(7);
    let pointer = Io::new(1);
    let mut input = Some((memory.clone(), pointer.clone()));
    assert_eq!(
        ring_io::Source::new(geometry, &mut input).err(),
        Some(Error::Extent)
    );
    assert_eq!(
        ring_io::Destination::new(geometry, &mut input).err(),
        Some(Error::Extent)
    );
    let (actual_memory, actual_pointer) = input.take().ok_or("lost resources")?;
    assert!(Rc::ptr_eq(&actual_memory.0, &memory.0));
    assert!(Rc::ptr_eq(&actual_pointer.0, &pointer.0));
    Ok(())
}
