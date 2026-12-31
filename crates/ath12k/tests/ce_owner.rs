// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU64};
use std::{cell::RefCell, rc::Rc};
use wireless_ath12k::{
    ce_owner::{self, Buffer, Identity, IoError, OwnerSlot, Rx, RxIo, StatusIo, Tx, TxIo},
    ce_profile::{self, HostPipe},
    ce_wire::{self, Window},
    dp_lmac::PhyStatus,
    htc::{Endpoint, Ready, Service},
    srng::{self, DestinationIo, RemoteIo, Slot, SourceIo},
    transport::{self, BootIdentity, Transport, TransportSlot},
};

#[path = "support/htc.rs"]
mod htc_fixture;

#[path = "support/ppe_owner_fixture.rs"]
pub mod ppe_owner_fixture;

#[path = "support/peer_link_priority_owner.rs"]
mod peer_link_priority_owner;
#[path = "support/ppe_route_owner.rs"]
mod ppe_route_owner;

const PIPE: Identity = Identity {
    boot: BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    pipe: 1,
};
const STALE: Identity = Identity {
    boot: BootIdentity {
        generation: NonZeroU64::MIN.saturating_add(1),
        ..PIPE.boot
    },
    ..PIPE
};
const TX_PIPE: Identity = Identity { pipe: 4, ..PIPE };
const HTC_PIPE: Identity = Identity { pipe: 3, ..PIPE };
const STALE_TX: Identity = Identity { pipe: 4, ..STALE };

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Read,
    Acquire,
    Source(u32, [u8; 12]),
    Destination(u32, [u8; 8]),
    Status(u32),
    Clear(u32, [u8; 4]),
    Head(u32),
    Tail(u32),
}

#[derive(Debug, Default)]
struct Device {
    remote: u32,
    fail: bool,
    fail_clear: bool,
    fail_at: Option<u32>,
    events: Vec<Event>,
    status: [[u8; 16]; 4],
}

#[derive(Clone, Debug, Default)]
struct Backend(Rc<RefCell<Device>>);

impl RemoteIo for Backend {
    fn read_remote(&mut self) -> u32 {
        let mut dev = self.0.borrow_mut();
        dev.events.push(Event::Read);
        dev.remote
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

impl TxIo for Backend {
    type Error = &'static str;
    fn write_source(&mut self, slot: Slot, prefix: &[u8; 12]) -> Result<(), Self::Error> {
        let mut dev = self.0.borrow_mut();
        if dev.fail || dev.fail_at == Some(slot.index()) {
            return Err("write");
        }
        dev.events.push(Event::Source(slot.index(), *prefix));
        Ok(())
    }
}

impl RxIo for Backend {
    type Error = &'static str;
    fn write_destination(&mut self, slot: Slot, descriptor: [u8; 8]) -> Result<(), Self::Error> {
        let mut dev = self.0.borrow_mut();
        if dev.fail || dev.fail_at == Some(slot.index()) {
            return Err("write");
        }
        dev.events
            .push(Event::Destination(slot.index(), descriptor));
        Ok(())
    }
}

impl StatusIo for Backend {
    type Error = &'static str;
    fn read_status(&mut self, slot: Slot) -> Result<[u8; 16], Self::Error> {
        let mut dev = self.0.borrow_mut();
        if dev.fail {
            return Err("read");
        }
        dev.events.push(Event::Status(slot.index()));
        dev.status.get(slot.index() as usize).copied().ok_or("slot")
    }
    fn clear_length(&mut self, slot: Slot, flags: [u8; 4]) -> Result<(), Self::Error> {
        let mut dev = self.0.borrow_mut();
        if dev.fail_clear || dev.fail_at == Some(slot.index()) {
            return Err("clear");
        }
        dev.events.push(Event::Clear(slot.index(), flags));
        dev.status[slot.index() as usize][..4].copy_from_slice(&flags);
        Ok(())
    }
}

impl Backend {
    fn remote(&self, words: u32) {
        self.0.borrow_mut().remote = words;
    }
    fn fail(&self, fail: bool) {
        self.0.borrow_mut().fail = fail;
    }
    fn status(&self, slot: usize, len: u16) {
        let mut dev = self.0.borrow_mut();
        dev.status[slot][..4].copy_from_slice(&(0x200 | (u32::from(len) << 16)).to_le_bytes());
        dev.status[slot][4..].fill(0x55);
    }
}

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

fn buffer(owner: u32, bytes: u16) -> Result<Option<Buffer<u32>>, String> {
    let len = NonZeroU16::new(bytes).ok_or("zero len")?;
    let window = check(Window::new(0x12_0000_0000 + u64::from(owner) * 0x1000, len))?;
    Ok(Some(Buffer::new(window, owner)))
}

#[test]
fn descriptor_fields_and_extent_bounds() -> Result<(), String> {
    let len = NonZeroU16::new(0x1234).ok_or("length")?;
    let w = check(Window::new(0xab_1234_5678, len))?;
    assert_eq!(
        w.source(0x9876, true),
        [
            0x78, 0x56, 0x34, 0x12, 0xab, 2, 0x34, 0x12, 0x76, 0x98, 0, 0
        ]
    );
    assert_eq!(w.destination(), [0x78, 0x56, 0x34, 0x12, 0xab, 0, 0, 0]);
    assert!(Window::new((1 << 40) - u64::from(len.get()), len).is_ok());
    assert_eq!(
        Window::new((1 << 40) - u64::from(len.get()) + 1, len),
        Err(ce_wire::Error::InvalidExtent)
    );
    let status = ce_wire::Status::decode([
        0xff, 0x12, 0x34, 0x12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ]);
    assert_eq!(status.length(), 0x1234);
    assert_eq!(status.cleared_flags(), [0xff, 0x12, 0, 0]);
    assert_eq!(status.hash, [0x0403_0201, 0x0807_0605]);
    assert_eq!(status.metadata, 0x0c0b_0a09);
    Ok(())
}

#[test]
fn tx_owner_retires_only_consumed_published_slots_and_wraps() -> Result<(), String> {
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = tx_ring(backend.clone(), &mut slots)?;
    let mut input = buffer(1, 256)?;
    backend.fail(true);
    assert_eq!(tx.stage(TX_PIPE, &mut input, 1), Err(IoError::Io("write")));
    assert!(input.is_some());
    backend.fail(false);
    assert!(check(tx.stage(TX_PIPE, &mut input, 1))?);
    assert!(input.is_none());
    assert!(check(tx.complete(TX_PIPE))?.is_none());
    backend.remote(4);
    assert_eq!(
        tx.refresh(TX_PIPE),
        Err(ce_owner::Error::Ring(
            srng::Error::RemoteAdvancedBeyondPublished
        ))
    );
    assert_eq!(check(tx.publish(TX_PIPE))?, 1);
    assert_eq!(check(tx.refresh(TX_PIPE))?, 1);
    assert!(matches!(
        tx.complete(STALE_TX),
        Err(ce_owner::Error::WrongPipe)
    ));
    assert_eq!(
        check(tx.complete(TX_PIPE))?.ok_or("missing")?.into_owner(),
        1
    );
    assert!(check(tx.complete(TX_PIPE))?.is_none());
    for id in 2..5 {
        let mut input = buffer(id, 64)?;
        assert!(check(tx.stage(TX_PIPE, &mut input, 0))?);
    }
    let mut full = buffer(5, 64)?;
    assert!(!check(tx.stage(TX_PIPE, &mut full, 0))?);
    assert!(full.is_some());
    assert_eq!(check(tx.publish(TX_PIPE))?, 3);
    backend.remote(0);
    assert_eq!(check(tx.refresh(TX_PIPE))?, 3);
    for id in 2..5 {
        assert_eq!(
            check(tx.complete(TX_PIPE))?.ok_or("missing")?.into_owner(),
            id
        );
    }
    assert!(check(tx.complete(TX_PIPE))?.is_none());
    assert!(check(tx.stage(TX_PIPE, &mut full, 0))?);
    assert_eq!(check(tx.publish(TX_PIPE))?, 1);
    let recovery = check(quiescence::fenced(TX_PIPE.boot))?;
    let proof = recovery.quiesced().ok_or("missing fence")?;
    assert!(matches!(
        tx.drain_quiesced(proof, 0),
        Err(ce_owner::Error::Inactive)
    ));
    check(tx.stop(TX_PIPE))?;
    assert_eq!(tx.publish(TX_PIPE), Err(ce_owner::Error::Inactive));
    assert_eq!(
        check(tx.drain_quiesced(proof, 0))?
            .ok_or("missing")?
            .into_owner(),
        5
    );
    assert!(check(tx.drain_quiesced(proof, 0))?.is_none());
    Ok(())
}

#[test]
fn rx_requires_fifo_status_and_destination_progress() -> Result<(), String> {
    let dest = Backend::default();
    let status = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut rx = rx_ring(dest.clone(), status.clone(), &mut slots)?;
    assert_eq!(rx.needed(), 2);
    let mut too_short = buffer(0, 2047)?;
    assert_eq!(
        rx.stage(PIPE, &mut too_short),
        Err(IoError::Owner(ce_owner::Error::Length))
    );
    for id in 1..=2 {
        assert!(check(rx.stage(PIPE, &mut buffer(id, 4096)?))?);
    }
    assert_eq!(rx.needed(), 0);
    assert_eq!(check(rx.publish(PIPE))?, 2);
    dest.remote(2);
    check(rx.refresh(PIPE))?;
    assert!(check(rx.complete(PIPE))?.is_none());
    assert_eq!(rx.needed(), 0);
    status.status(0, 2048);
    status.status(1, 2049);
    status.remote(8);
    assert_eq!(check(rx.refresh(PIPE))?, 2);
    status.fail(true);
    assert!(matches!(rx.complete(PIPE), Err(IoError::Io("read"))));
    status.fail(false);
    status.0.borrow_mut().fail_clear = true;
    assert!(matches!(rx.complete(PIPE), Err(IoError::Io("clear"))));
    assert_eq!(check(rx.release(PIPE))?, 0);
    assert_eq!(&status.0.borrow().status[0][..4], &[0, 2, 0, 8]);
    status.0.borrow_mut().fail_clear = false;
    let first = check(rx.complete(PIPE))?.ok_or("missing")?;
    assert_eq!(first.valid_length().map(NonZeroU16::get), Some(2048));
    assert_eq!(first.into_buffer().into_owner(), 1);
    assert!(check(rx.complete(PIPE))?.is_none());
    assert_eq!(rx.needed(), 0);
    assert_eq!(check(rx.release(PIPE))?, 1);
    assert_eq!(rx.needed(), 1);
    dest.remote(4);
    check(rx.refresh(PIPE))?;
    let second = check(rx.complete(PIPE))?.ok_or("missing")?;
    assert_eq!(second.valid_length(), None);
    assert_eq!(second.into_buffer().into_owner(), 2);
    assert_eq!(check(rx.release(PIPE))?, 1);
    assert_eq!(rx.needed(), 2);
    assert_eq!(&status.0.borrow().status[0][..4], &[0, 2, 0, 0]);
    assert_eq!(&status.0.borrow().status[0][4..], &[0x55; 12]);
    Ok(())
}

#[test]
fn receive_wrap_and_zero_status_retire_exactly_once() -> Result<(), String> {
    let dest = Backend::default();
    let status = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut rx = rx_ring(dest.clone(), status.clone(), &mut slots)?;
    for round in 0..6 {
        let slot = round % 4;
        let next = (round + 1) % 4;
        assert!(check(rx.stage(PIPE, &mut buffer(round, 2048)?))?);
        assert_eq!(check(rx.publish(PIPE))?, 1);
        status.status(slot as usize, 0);
        status.remote(next * 4);
        dest.remote(next * 2);
        check(rx.refresh(PIPE))?;
        let completed = check(rx.complete(PIPE))?.ok_or("missing")?;
        assert_eq!(completed.valid_length(), None);
        assert_eq!(completed.into_buffer().into_owner(), round);
        assert!(check(rx.complete(PIPE))?.is_none());
        assert_eq!(check(rx.release(PIPE))?, 1);
    }
    assert!(check(rx.stage(PIPE, &mut buffer(7, 2048)?))?);
    check(rx.stop(PIPE))?;
    assert!(matches!(
        rx.complete(PIPE),
        Err(IoError::Owner(ce_owner::Error::Inactive))
    ));
    assert_eq!(
        check(
            rx.drain_quiesced(
                check(quiescence::fenced(PIPE.boot))?
                    .quiesced()
                    .ok_or("missing fence")?,
                2
            )
        )?
        .ok_or("missing")?
        .into_owner(),
        7
    );
    Ok(())
}

#[test]
fn status_cannot_claim_unpublished_or_future_owner() -> Result<(), String> {
    let dest = Backend::default();
    let status = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut rx = rx_ring(dest, status.clone(), &mut slots)?;
    assert!(check(rx.stage(PIPE, &mut buffer(1, 2048)?))?);
    status.status(0, 64);
    status.remote(4);
    assert_eq!(
        rx.refresh(PIPE),
        Err(ce_owner::Error::StatusBeyondPublished)
    );
    assert_eq!(rx.publish(PIPE), Err(ce_owner::Error::Inactive));
    assert!(matches!(
        rx.complete(PIPE),
        Err(IoError::Owner(ce_owner::Error::Inactive))
    ));
    assert_eq!(
        check(
            rx.drain_quiesced(
                check(quiescence::fenced(PIPE.boot))?
                    .quiesced()
                    .ok_or("missing fence")?,
                0
            )
        )?
        .ok_or("missing")?
        .into_owner(),
        1
    );
    Ok(())
}

#[derive(Debug)]
struct InitIo;

impl wireless_ath12k::srng_hw::Io for InitIo {
    type Error = core::convert::Infallible;
    fn write32(
        &mut self,
        _: wireless_ath12k::srng_hw::Register,
        _: u32,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn read32(&mut self, _: wireless_ath12k::srng_hw::Register) -> Result<u32, Self::Error> {
        Ok(0)
    }
    fn zero_dma(&mut self, _: wireless_ath12k::srng_hw::DmaRegion) -> Result<(), Self::Error> {
        Ok(())
    }
    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn initialize(identity: Identity) -> Result<wireless_ath12k::ce_hw::Initialized, String> {
    use wireless_ath12k::{
        ce_hw::{Chip, Memory, Plan, Setup},
        srng_hw::DmaRegion,
    };
    let (profile, memory) = if ce_profile::HOST[usize::from(identity.pipe)].destination_entries != 0
    {
        (
            HostPipe {
                destination_entries: 4,
                ..ce_profile::HOST[usize::from(identity.pipe)]
            },
            Memory {
                source: None,
                destination: Some(check(DmaRegion::new(0x10000, 32))?),
                status: Some(check(DmaRegion::new(0x20000, 64))?),
            },
        )
    } else {
        (
            HostPipe {
                source_entries: 4,
                ..ce_profile::HOST[usize::from(identity.pipe)]
            },
            Memory {
                source: Some(check(DmaRegion::new(0x10000, 64))?),
                destination: None,
                status: None,
            },
        )
    };
    check(
        check(Plan::new(Setup {
            chip: Chip::Ipq5332,
            identity,
            profile,
            memory,
            read_pointers: check(DmaRegion::new(0x30000, 512))?,
            msi: None,
        }))?
        .initialize(&mut InitIo),
    )
}

fn tx_ring(
    backend: Backend,
    slots: &mut [OwnerSlot<u32>],
) -> Result<Tx<u32, Backend, &mut [OwnerSlot<u32>]>, String> {
    let initialized = initialize(TX_PIPE)?.tx.ok_or("source")?;
    check(Tx::new(&mut Some((initialized, backend, slots))))
}

type BorrowedRx<'a> = Rx<u32, Backend, Backend, &'a mut [OwnerSlot<u32>]>;

fn rx_ring(
    dest: Backend,
    status: Backend,
    slots: &mut [OwnerSlot<u32>],
) -> Result<BorrowedRx<'_>, String> {
    let initialized = initialize(PIPE)?.rx.ok_or("receive")?;
    check(Rx::new(&mut Some((initialized, dest, status, slots))))
}

fn htc_transport(boot: BootIdentity, pipe: u8) -> Result<(Transport, Endpoint), String> {
    htc_transport_with_credits(boot, pipe, 8)
}

fn htc_transport_with_credits(
    boot: BootIdentity,
    pipe: u8,
    credits: u16,
) -> Result<(Transport, Endpoint), String> {
    let mut slot = TransportSlot::EMPTY;
    let transport = check(slot.configure(
        boot,
        Ready {
            credits,
            credit_size: 256,
            max_endpoints: 9,
            extended: None,
        },
        1,
        htc_fixture::configuration(pipe),
    ))?;
    let endpoint = check(htc_fixture::install(transport, boot, Service::WMI, 1, 2048))?;
    check(htc_fixture::finish(transport, boot))?;
    Ok((slot.into_transport().ok_or("inactive transport")?, endpoint))
}

fn htc_send(
    transport: &mut Transport,
    endpoint: Endpoint,
    owner: u32,
    length: u16,
) -> Result<Option<ce_owner::HtcSend<u32>>, String> {
    let reservation = check(transport.prepare(endpoint, &vec![0; usize::from(length - 8)]))?;
    Ok(Some(ce_owner::HtcSend {
        buffer: buffer(owner, length)?.ok_or("missing buffer")?,
        reservation,
    }))
}

#[test]
fn htc_batch_preserves_credits_and_owners_until_one_doorbell() -> Result<(), String> {
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
    let mut tx = check(Tx::new(&mut Some((
        initialized,
        backend.clone(),
        &mut slots,
    ))))?;
    let (mut transport, endpoint) = htc_transport(HTC_PIPE.boot, HTC_PIPE.pipe)?;
    let mut pending = [
        htc_send(&mut transport, endpoint, 1, 256)?,
        htc_send(&mut transport, endpoint, 2, 257)?,
        htc_send(&mut transport, endpoint, 3, 128)?,
    ];
    assert_eq!(transport.reserved(endpoint), 4);
    backend.0.borrow_mut().fail_at = Some(1);
    assert_eq!(
        tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert!(pending.iter().all(Option::is_some));
    assert_eq!(transport.reserved(endpoint), 4);
    assert_eq!(
        backend
            .0
            .borrow()
            .events
            .iter()
            .filter(|event| matches!(event, Event::Head(_)))
            .count(),
        0
    );
    backend.0.borrow_mut().fail_at = None;
    assert_eq!(
        check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
        3
    );
    assert!(pending.iter().all(Option::is_none));
    assert_eq!(transport.reserved(endpoint), 0);
    assert_eq!(transport.available(endpoint), 4);
    assert_eq!(
        backend
            .0
            .borrow()
            .events
            .iter()
            .filter(|event| matches!(event, Event::Head(_)))
            .count(),
        1
    );
    let mut retry = [htc_send(&mut transport, endpoint, 4, 256)?];
    assert_eq!(
        check(tx.submit_htc(HTC_PIPE, &mut transport, &mut retry, None))?,
        0
    );
    assert_eq!(transport.reserved(endpoint), 1);
    backend.remote(12);
    assert_eq!(check(tx.refresh(HTC_PIPE))?, 3);
    for id in 1..=3 {
        assert_eq!(
            check(tx.complete(HTC_PIPE))?
                .ok_or("missing completion")?
                .into_owner(),
            id
        );
    }
    assert_eq!(transport.available(endpoint), 3);
    assert_eq!(
        check(tx.submit_htc(HTC_PIPE, &mut transport, &mut retry, None))?,
        1
    );
    backend.remote(0);
    assert_eq!(check(tx.refresh(HTC_PIPE))?, 1);
    assert_eq!(
        check(tx.complete(HTC_PIPE))?
            .ok_or("missing completion")?
            .into_owner(),
        4
    );
    assert_eq!(transport.available(endpoint), 3);
    Ok(())
}

#[test]
fn htc_preflight_rejects_wrong_pipe_boot_and_extent_without_writes() -> Result<(), String> {
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
    let mut tx = check(Tx::new(&mut Some((
        initialized,
        backend.clone(),
        &mut slots,
    ))))?;
    for (boot, pipe, expected) in [
        (HTC_PIPE.boot, TX_PIPE.pipe, transport::Error::WrongPipe),
        (STALE.boot, HTC_PIPE.pipe, transport::Error::WrongBoot),
        (HTC_PIPE.boot, HTC_PIPE.pipe, transport::Error::FrameLength),
    ] {
        let (mut transport, endpoint) = htc_transport(boot, pipe)?;
        let mut pending = [htc_send(&mut transport, endpoint, 1, 256)?];
        if expected == transport::Error::FrameLength {
            pending.as_mut_slice()[0]
                .as_mut()
                .ok_or("missing send")?
                .buffer = buffer(1, 255)?.ok_or("missing buffer")?;
        }
        assert_eq!(
            tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
            Err(IoError::Owner(ce_owner::Error::Transport(expected)))
        );
        let send = pending[0].take().ok_or("missing rejected send")?;
        check(transport.cancel(send.reservation, None))?;
        assert_eq!(transport.available(endpoint), 8);
    }
    assert_eq!(backend.0.borrow().events, [] as [Event; 0]);
    Ok(())
}

fn receive_frame(
    identity: Identity,
    mut bytes: Vec<u8>,
    length: u16,
) -> Result<ce_owner::Received<Vec<u8>>, String> {
    let dest = Backend::default();
    let status = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(identity)?.rx.ok_or("receive")?;
    let mut rx = check(Rx::new(&mut Some((
        initialized,
        dest.clone(),
        status.clone(),
        &mut slots,
    ))))?;
    bytes.resize(2048, 0xab);
    let window = check(Window::new(0x40000, NonZeroU16::new(2048).ok_or("length")?))?;
    assert!(check(
        rx.stage(identity, &mut Some(Buffer::new(window, bytes)))
    )?);
    assert_eq!(check(rx.publish(identity))?, 1);
    dest.remote(2);
    status.status(0, length);
    status.remote(4);
    check(rx.refresh(identity))?;
    let received = check(rx.complete(identity))?.ok_or("completion")?;
    assert_eq!(check(rx.release(identity))?, 1);
    Ok(received)
}

#[test]
fn synchronized_ce_rx_delivers_htc_and_accounts_for_credits_once() -> Result<(), String> {
    use transport::Inbound;
    let identity = Identity { pipe: 2, ..PIPE };
    let (mut transport, endpoint) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let frame = vec![1, 2, 11, 0, 8, 0, 0, 0, 9, 8, 7, 1, 4, 0, 0, 1, 2, 0, 0];
    let received = receive_frame(identity, frame, 19)?;
    assert_eq!(received.identity(), identity);
    let error = received
        .sync(|owner, _, _| {
            Err::<(), _>(ce_owner::SyncFailure {
                reason: "sync failed",
                owner,
            })
        })
        .err()
        .ok_or("failed sync")?;
    let cpu = check(error.received.sync(|bytes, window, length| {
        assert_eq!(bytes.len(), usize::from(window.bytes()));
        assert_eq!(length.map(NonZeroU16::get), Some(19));
        Ok::<_, ce_owner::SyncFailure<_, String>>(bytes.into_boxed_slice())
    }))?;
    let delivered = cpu.dispatch(
        &mut transport,
        AsRef::as_ref,
        |event| {
            assert_eq!(
                event,
                Inbound::Service {
                    endpoint,
                    service: Service::WMI,
                    payload: &[9, 8, 7],
                    poll_tx_pipe: 3
                }
            );
        },
        None,
    );
    check(delivered.result)?;
    assert_eq!(transport.available(endpoint), 10);
    assert_eq!(delivered.owner.len(), 2048);
    Ok(())
}

#[test]
fn ce_rx_rejects_bad_origins_and_lengths_without_credit_mutation() -> Result<(), String> {
    let (mut transport, endpoint) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let identity = Identity { pipe: 2, ..PIPE };
    let frame = vec![1, 2, 8, 0, 8, 0, 0, 0, 1, 4, 0, 0, 1, 2, 0, 0];
    for (origin, length, expected) in [
        (
            PIPE,
            16,
            ce_owner::Error::Transport(transport::Error::WrongPipe),
        ),
        (
            Identity {
                boot: STALE.boot,
                ..identity
            },
            16,
            ce_owner::Error::Transport(transport::Error::WrongBoot),
        ),
        (identity, 2049, ce_owner::Error::Length),
        (
            identity,
            15,
            ce_owner::Error::Transport(transport::Error::Wire(
                wireless_ath12k::htc::Error::TruncatedPayload,
            )),
        ),
    ] {
        let received = receive_frame(origin, frame.clone(), length)?;
        let cpu =
            check(received.sync(|owner, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(owner)))?;
        let delivered = cpu.dispatch(&mut transport, Vec::as_slice, |_| (), None);
        assert_eq!(delivered.result, Err(expected));
        assert_eq!(delivered.owner.len(), 2048);
        assert_eq!(transport.available(endpoint), 8);
    }
    let cpu = check(
        receive_frame(identity, frame, 16)?
            .sync(|owner, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(owner)),
    )?;
    let delivered = cpu.dispatch(
        &mut transport,
        Vec::as_slice,
        |event| {
            assert_eq!(event, transport::Inbound::Credits);
        },
        None,
    );
    check(delivered.result)?;
    assert_eq!(transport.available(endpoint), 10);
    Ok(())
}

#[test]
fn ce5_raw_htt_bypasses_htc_framing() -> Result<(), String> {
    let (mut transport, _) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let cpu = check(
        receive_frame(Identity { pipe: 5, ..PIPE }, vec![0xff, 1, 2, 3], 4)?
            .sync(|owner, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(owner)),
    )?;
    let delivered = cpu.dispatch(
        &mut transport,
        Vec::as_slice,
        |event| {
            assert_eq!(event, transport::Inbound::RawHtt(&[0xff, 1, 2, 3]));
        },
        None,
    );
    check(delivered.result)
}

#[path = "support/quiescence.rs"]
mod quiescence;

#[test]
fn tx_batch_reaps_bounded_snapshot_without_touching_occupied_output() -> Result<(), String> {
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = tx_ring(backend.clone(), &mut slots)?;
    for owner in 1..=3 {
        assert!(check(tx.stage(TX_PIPE, &mut buffer(owner, 64)?, 0))?);
    }
    assert_eq!(tx.in_flight(), 3);
    assert_eq!(check(tx.publish(TX_PIPE))?, 3);
    backend.remote(12);
    let mut output = [None, None];
    assert_eq!(
        check(tx.reap(TX_PIPE, &mut output))?,
        ce_owner::Reaped {
            completed: 2,
            ready: 1,
            blocked: 0
        }
    );
    assert_eq!(tx.in_flight(), 1);
    let events = backend.0.borrow().events.len();
    assert_eq!(
        tx.reap(TX_PIPE, &mut output),
        Err(ce_owner::BatchFailure {
            completed: 0,
            reason: ce_owner::Error::Occupied
        })
    );
    assert_eq!(backend.0.borrow().events.len(), events);
    assert_eq!(
        check(tx.reap(TX_PIPE, &mut []))?,
        ce_owner::Reaped {
            completed: 0,
            ready: 1,
            blocked: 0
        }
    );
    assert_eq!(backend.0.borrow().events.len(), events);
    for (index, item) in output.iter_mut().enumerate() {
        assert_eq!(
            item.take().ok_or("missing")?.into_owner(),
            check(u32::try_from(index + 1))?
        );
    }
    assert_eq!(
        check(tx.reap(TX_PIPE, &mut output))?,
        ce_owner::Reaped {
            completed: 1,
            ready: 0,
            blocked: 0
        }
    );
    assert_eq!(output[0].take().ok_or("missing")?.into_owner(), 3);
    assert_eq!(tx.in_flight(), 0);
    Ok(())
}

#[test]
fn rx_refill_and_reap_publish_only_successful_prefixes() -> Result<(), String> {
    let dest = Backend::default();
    let status = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut rx = rx_ring(dest.clone(), status.clone(), &mut slots)?;
    let mut input = [buffer(1, 2048)?, buffer(2, 2048)?, buffer(3, 2048)?];
    dest.0.borrow_mut().fail_at = Some(1);
    assert_eq!(
        rx.refill(PIPE, &mut input),
        Err(ce_owner::BatchFailure {
            completed: 1,
            reason: IoError::Io("write")
        })
    );
    assert!(input[0].is_none());
    assert!(input[1..].iter().all(Option::is_some));
    assert_eq!(rx.needed(), 1);
    dest.0.borrow_mut().fail_at = None;
    assert_eq!(
        check(rx.refill(PIPE, &mut input[1..]))?,
        ce_owner::Refilled {
            posted: 1,
            needed: 0
        }
    );
    assert!(input[2].is_some());
    dest.remote(4);
    status.remote(8);
    status.status(0, 100);
    status.status(1, 200);
    status.0.borrow_mut().fail_at = Some(1);
    let mut output = [None, None];
    assert_eq!(
        rx.reap(PIPE, &mut output),
        Err(ce_owner::BatchFailure {
            completed: 1,
            reason: IoError::Io("clear")
        })
    );
    assert_eq!(
        output[0]
            .take()
            .ok_or("missing")?
            .into_buffer()
            .into_owner(),
        1
    );
    assert!(output[1].is_none());
    assert_eq!(rx.needed(), 1);
    assert!(status.0.borrow().events.contains(&Event::Tail(4)));
    status.0.borrow_mut().fail_at = None;
    assert_eq!(
        check(rx.reap(PIPE, &mut output))?,
        ce_owner::Reaped {
            completed: 1,
            ready: 0,
            blocked: 0
        }
    );
    assert_eq!(
        output[0]
            .take()
            .ok_or("missing")?
            .into_buffer()
            .into_owner(),
        2
    );
    assert_eq!(rx.needed(), 2);
    assert_eq!(
        status
            .0
            .borrow()
            .events
            .iter()
            .filter(|event| matches!(event, Event::Tail(_)))
            .count(),
        2
    );
    Ok(())
}

#[test]
fn rx_reap_reports_status_waiting_for_destination_without_consuming_it() -> Result<(), String> {
    let dest = Backend::default();
    let status = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut rx = rx_ring(dest.clone(), status.clone(), &mut slots)?;
    let mut input = [buffer(1, 2048)?, buffer(2, 2048)?];
    assert_eq!(check(rx.refill(PIPE, &mut input))?.posted, 2);
    dest.remote(2);
    status.remote(8);
    status.status(0, 100);
    status.status(1, 200);
    let mut output = [None, None];
    assert_eq!(
        check(rx.reap(PIPE, &mut output))?,
        ce_owner::Reaped {
            completed: 1,
            ready: 0,
            blocked: 1
        }
    );
    assert_eq!(
        output[0]
            .take()
            .ok_or("missing")?
            .into_buffer()
            .into_owner(),
        1
    );
    assert!(output[1].is_none());
    dest.remote(4);
    assert_eq!(
        check(rx.reap(PIPE, &mut output))?,
        ce_owner::Reaped {
            completed: 1,
            ready: 0,
            blocked: 0
        }
    );
    assert_eq!(
        output[0]
            .take()
            .ok_or("missing")?
            .into_buffer()
            .into_owner(),
        2
    );
    Ok(())
}

#[test]
fn owned_tx_storage_and_failed_constructor_preserve_resources() -> Result<(), String> {
    let initialized = initialize(TX_PIPE)?.tx.ok_or("source")?;
    let backend = Backend::default();
    let mut input = Some((initialized, backend.clone(), Vec::<OwnerSlot<u32>>::new()));
    assert_eq!(Tx::new(&mut input).err(), Some(ce_owner::Error::Geometry));
    let (_, _, slots) = input.as_mut().ok_or("lost constructor resources")?;
    slots.resize_with(4, OwnerSlot::default);
    let mut tx = check(Tx::new(&mut input))?;
    assert!(input.is_none());
    assert!(check(tx.stage(TX_PIPE, &mut buffer(42, 64)?, 0))?);
    assert_eq!(check(tx.publish(TX_PIPE))?, 1);
    let recovery = check(quiescence::fenced(TX_PIPE.boot))?;
    let proof = recovery.quiesced().ok_or("missing fence")?;
    let failure = tx.retire(proof).err().ok_or("active retirement")?;
    assert_eq!(failure.reason, ce_owner::Error::Inactive);
    let mut tx = failure.owner;
    check(tx.stop(TX_PIPE))?;
    let stale = check(quiescence::fenced(STALE_TX.boot))?;
    let failure = tx
        .retire(stale.quiesced().ok_or("missing fence")?)
        .err()
        .ok_or("wrong generation retirement")?;
    assert_eq!(failure.reason, ce_owner::Error::WrongPipe);
    let failure = failure
        .owner
        .retire(proof)
        .err()
        .ok_or("occupied retirement")?;
    assert_eq!(failure.reason, ce_owner::Error::Occupied);
    let mut tx = failure.owner;
    assert_eq!(
        check(tx.drain_quiesced(proof, 0))?
            .ok_or("missing owner")?
            .into_owner(),
        42
    );
    let (io, slots) = check(tx.retire(proof))?;
    assert!(Rc::ptr_eq(&io.0, &backend.0));
    assert_eq!(slots.len(), 4);
    assert!(slots.iter().all(|slot| !slot.occupied()));
    Ok(())
}

#[test]
fn owned_rx_storage_returns_both_backends_after_drain() -> Result<(), String> {
    let initialized = initialize(PIPE)?.rx.ok_or("receive")?;
    let dest = Backend::default();
    let status = Backend::default();
    let slots: [OwnerSlot<u32>; 4] = core::array::from_fn(|_| OwnerSlot::default());
    let mut rx = check(Rx::new(&mut Some((
        initialized,
        dest.clone(),
        status.clone(),
        slots,
    ))))?;
    assert!(check(rx.stage(PIPE, &mut buffer(7, 2048)?))?);
    let recovery = check(quiescence::fenced(PIPE.boot))?;
    let proof = recovery.quiesced().ok_or("missing fence")?;
    check(rx.stop(PIPE))?;
    let failure = rx.retire(proof).err().ok_or("staged buffer still owned")?;
    assert_eq!(failure.reason, ce_owner::Error::Occupied);
    let mut rx = failure.owner;
    assert_eq!(
        check(rx.drain_quiesced(proof, 0))?
            .ok_or("missing owner")?
            .into_owner(),
        7
    );
    let (io, status_io, slots) = check(rx.retire(proof))?;
    assert!(Rc::ptr_eq(&io.0, &dest.0));
    assert!(Rc::ptr_eq(&status_io.0, &status.0));
    assert!(slots.iter().all(|slot| !slot.occupied()));
    Ok(())
}

#[test]
fn ready_frame_can_be_received_before_transport_exists() -> Result<(), String> {
    let frame = vec![
        0, 2, 16, 0, 8, 0, 0, 0, 1, 0, 16, 0, 0, 1, 9, 0, 1, 4, 0, 0, 0, 3, 0, 0,
    ];
    let received = receive_frame(PIPE, frame.clone(), 24)?;
    let cpu = check(received.sync(|bytes, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(bytes)))?;
    let event = cpu.startup(AsRef::as_ref);
    assert!(event.result.is_ok());
    assert_eq!(event.owner.len(), 2048);
    let received = receive_frame(PIPE, frame, 24)?;
    let cpu = check(received.sync(|bytes, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(bytes)))?;
    let (mut transport, _) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let before = transport.available(Endpoint::CONTROL);
    let delivered = cpu.dispatch(&mut transport, AsRef::as_ref, |_| (), None);
    assert_eq!(
        delivered.result,
        Err(ce_owner::Error::Transport(transport::Error::InvalidReady))
    );
    assert_eq!(transport.available(Endpoint::CONTROL), before);
    Ok(())
}

#[test]
fn htc_control_lane_advances_only_with_ce_doorbell() -> Result<(), String> {
    use transport::{ControlPhase, Inbound};
    let identity = Identity { pipe: 0, ..PIPE };
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(identity)?.tx.ok_or("source")?;
    let mut tx = check(Tx::new(&mut Some((
        initialized,
        backend.clone(),
        &mut slots,
    ))))?;
    let mut slot = TransportSlot::EMPTY;
    let transport = check(slot.configure(
        identity.boot,
        Ready {
            credits: 16,
            credit_size: 256,
            max_endpoints: 9,
            extended: None,
        },
        1,
        wireless_ath12k::ce_profile::configuration(wireless_ath12k::ce_hw::Chip::Qcn6432),
    ))?;
    let command = check(transport.prepare_connect(Service::HTT))?;
    let ticket = command.ticket();
    let length = check(u16::try_from(command.bytes().len()))?;
    let mut pending = [Some(ce_owner::HtcSend {
        buffer: buffer(1, length)?.ok_or("missing")?,
        reservation: command.into_reservation(),
    })];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(identity, transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert_eq!(transport.control_phase(), ControlPhase::Prepared);
    assert_eq!(
        transport.timeout(ticket),
        Err(transport::Error::ControlState)
    );
    assert!(pending[0].is_some());
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(identity, transport, &mut pending, None))?,
        1
    );
    assert_eq!(transport.control_phase(), ControlPhase::Awaiting);
    assert!(pending[0].is_none());
    let endpoint = Endpoint::new(8).ok_or("endpoint")?;
    assert_eq!(
        check(transport.receive(
            identity.boot,
            1,
            &htc_fixture::response(Service::HTT, 8, 256),
            None
        ))?,
        Inbound::Connected {
            endpoint,
            service: Service::HTT
        }
    );
    assert_eq!(transport.control_phase(), ControlPhase::Connecting);
    assert_eq!(transport.binding(endpoint).ok_or("binding")?.tx_pipe, 4);
    backend.remote(4);
    assert_eq!(check(tx.refresh(identity))?, 1);
    assert_eq!(
        check(tx.complete(identity))?
            .ok_or("completion")?
            .into_owner(),
        1
    );
    assert_eq!(transport.control_phase(), ControlPhase::Connecting);
    Ok(())
}

#[test]
fn ingress_retains_only_current_control_ready_and_returns_cpu_owners() -> Result<(), String> {
    use wireless_ath12k::htc_ingress::{Error, Event, Ingress};
    let frame = vec![
        0, 2, 16, 0, 8, 0, 0, 0, 1, 0, 16, 0, 0, 1, 9, 0, 1, 4, 0, 0, 0, 3, 0, 0,
    ];
    let mut ingress = check(Ingress::new(PIPE.boot, Box::new(TransportSlot::EMPTY)))?;
    let mut boots = [None; wireless_ath12k::platform_lifecycle::MAX_DEVICES];
    boots[0] = Some(PIPE.boot);
    let mut group = wireless_ath12k::dynamic_link::group_probe::GroupProbe::new(&check(
        wireless_ath12k::platform_lifecycle::Inventory::new(&boots),
    )?);
    let sampled = core::cell::Cell::new(false);
    let clock = || {
        sampled.set(true);
        wireless_mac80211::telemetry::Stamp {
            clock: wireless_mac80211::telemetry::Clock {
                domain: NonZeroU64::MIN,
                hz: NonZeroU64::MIN,
            },
            ticks: 0,
        }
    };
    for (identity, expected) in [
        (STALE, Error::WrongBoot),
        (Identity { pipe: 2, ..PIPE }, Error::WrongPipe),
    ] {
        let received = receive_frame(identity, frame.clone(), 24)?;
        let cpu =
            check(received.sync(|bytes, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(bytes)))?;
        let routed = ingress.receive(cpu, None, &mut group, clock);
        assert_eq!(routed.result(), Err(expected));
        assert_eq!(routed.owner().len(), 2048);
    }
    for expected in [
        Ok(Event::ReadyRetained),
        Err(Error::DuplicateReady),
        Err(Error::Closed),
    ] {
        let received = receive_frame(PIPE, frame.clone(), 24)?;
        let cpu =
            check(received.sync(|bytes, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(bytes)))?;
        let routed = ingress.receive(cpu, None, &mut group, clock);
        assert_eq!(routed.result(), expected);
        assert_eq!(routed.owner().len(), 2048);
    }
    assert_eq!(ingress.next_control().err(), Some(Error::Closed));
    assert!(!sampled.get());
    Ok(())
}

#[path = "support/wmi_init.rs"]
mod wmi_fixture;

#[test]
fn wmi_init_ownership_advances_only_at_doorbell_and_successful_ready() -> Result<(), String> {
    use transport::{ControlPhase, Inbound};
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
    let mut tx = check(Tx::new(&mut Some((
        initialized,
        backend.clone(),
        &mut slots,
    ))))?;
    let (mut transport, endpoint) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let plan = wmi_fixture::live_plan(
        &mut transport,
        PIPE.boot,
        endpoint,
        wireless_ath12k::wmi_init::MemoryProfile::Low256,
    )?;
    let hardware = wmi_fixture::hardware(plan)?;
    let mut link_slots = [wireless_ath12k::rx_link::State::Vacant; 2];
    let idle = wmi_fixture::idle(&hardware, &mut link_slots)?;
    let lookup = wmi_fixture::lookup(&hardware)?;
    let cookies = programmed_cookies(&hardware)?;
    let cancelled = check(transport.prepare_init(&hardware, &idle, &lookup, &cookies))?;
    check(transport.cancel(cancelled.into_reservation(), None))?;
    assert_eq!(transport.control_phase(), ControlPhase::Running);
    assert_eq!(transport.available(endpoint), 8);
    let frame = check(transport.prepare_init(&hardware, &idle, &lookup, &cookies))?;
    let ticket = frame.ticket();
    let len = check(u16::try_from(frame.bytes().len()))?;
    let mut pending = [Some(ce_owner::HtcSend {
        buffer: buffer(1, len)?.ok_or("buffer")?,
        reservation: frame.into_reservation(),
    })];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert_eq!(transport.control_phase(), ControlPhase::Prepared);
    assert_eq!(transport.radio_ready(), None);
    assert_eq!(transport.phy_capabilities(), None);
    assert_eq!(transport.available(endpoint), 6);
    assert_eq!(transport.reserved(endpoint), 2);
    assert_eq!(
        transport.timeout(ticket),
        Err(transport::Error::ControlState)
    );
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    assert_eq!(transport.control_phase(), ControlPhase::Awaiting);
    assert_eq!(transport.reserved(endpoint), 0);
    let reply = wmi_fixture::ready(endpoint, 0)?;
    assert_eq!(
        transport.receive(STALE.boot, 2, &reply, None),
        Err(transport::Error::WrongBoot)
    );
    assert_eq!(
        transport.receive(PIPE.boot, 1, &reply, None),
        Err(transport::Error::WrongPipe)
    );
    assert_eq!(transport.radio_ready(), None);
    assert_eq!(transport.phy_capabilities(), None);
    assert!(matches!(
        check(transport.receive(PIPE.boot, 2, &reply, None))?,
        Inbound::Service {
            service: Service::WMI,
            ..
        }
    ));
    let ready = transport.radio_ready().ok_or("unified ready")?;
    assert_eq!(ready.plan(), &plan);
    let caps = transport.phy_capabilities().ok_or("acknowledged PHY")?;
    assert_eq!(caps.boot, PIPE.boot);
    assert_eq!(caps.radio, plan.radio());
    assert_eq!(ready.radio().firmware_pdev, 42);
    assert_eq!(ready.mac(), [2, 0x22, 0x33, 0x44, 0x55, 0x66]);
    assert_eq!(ready.total_peers(), 137);
    assert_eq!(transport.available(endpoint), 8);
    assert_eq!(
        transport
            .prepare_init(&hardware, &idle, &lookup, &cookies)
            .err(),
        Some(transport::Error::RadioAlreadyReady)
    );
    assert_eq!(
        transport.receive(PIPE.boot, 2, &reply, None),
        Err(transport::Error::ControlState)
    );
    assert_eq!(transport.available(endpoint), 8);
    assert_eq!(transport.radio_ready(), None);
    assert_eq!(transport.phy_capabilities(), None);
    Ok(())
}

#[test]
fn wmi_ready_before_publication_or_after_rejection_never_grants_radio() -> Result<(), String> {
    use transport::{ControlPhase, Error};
    for published in [false, true] {
        let (mut transport, endpoint) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
        let stale = wmi_fixture::hardware(wmi_fixture::plan(STALE.boot, endpoint)?)?;
        let mut stale_slots = [wireless_ath12k::rx_link::State::Vacant; 2];
        let stale_idle = wmi_fixture::idle(&stale, &mut stale_slots)?;
        let stale_lookup = wmi_fixture::lookup(&stale)?;
        let stale_cookies = programmed_cookies(&stale)?;
        assert_eq!(
            transport
                .prepare_init(&stale, &stale_idle, &stale_lookup, &stale_cookies)
                .err(),
            Some(Error::WrongBoot)
        );
        let plan = wmi_fixture::live_plan(
            &mut transport,
            PIPE.boot,
            endpoint,
            wireless_ath12k::wmi_init::MemoryProfile::Low256,
        )?;
        let hardware = wmi_fixture::hardware(plan)?;
        let mut link_slots = [wireless_ath12k::rx_link::State::Vacant; 2];
        let idle = wmi_fixture::idle(&hardware, &mut link_slots)?;
        let lookup = wmi_fixture::lookup(&hardware)?;
        let cookies = programmed_cookies(&hardware)?;
        assert_eq!(
            transport
                .prepare_init(&hardware, &stale_idle, &lookup, &cookies)
                .err(),
            Some(Error::WrongIdleList)
        );
        assert_eq!(
            transport
                .prepare_init(&hardware, &idle, &stale_lookup, &cookies)
                .err(),
            Some(Error::WrongReoLookup)
        );
        assert_eq!(
            transport
                .prepare_init(&hardware, &idle, &lookup, &stale_cookies)
                .err(),
            Some(Error::CookieTables(
                wireless_ath12k::cookie_hw::Error::WrongBoot
            ))
        );
        let frame = check(transport.prepare_init(&hardware, &idle, &lookup, &cookies))?;
        let reply = wmi_fixture::ready(endpoint, 7)?;
        if published {
            check(transport.published(frame.into_reservation(), None))?;
            assert_eq!(
                transport.receive(PIPE.boot, 2, &reply, None),
                Err(Error::WmiReady(
                    wireless_ath12k::wmi_startup::Error::Rejected(7)
                ))
            );
        } else {
            assert_eq!(
                transport.receive(PIPE.boot, 2, &reply, None),
                Err(Error::ControlState)
            );
            check(transport.cancel(frame.into_reservation(), None))?;
        }
        assert_eq!(transport.control_phase(), ControlPhase::Faulted);
        assert_eq!(transport.radio_ready(), None);
        assert_eq!(transport.available(endpoint), if published { 6 } else { 8 });
        assert_eq!(
            transport
                .prepare_init(&hardware, &idle, &lookup, &cookies)
                .err(),
            Some(Error::ControlState)
        );
    }
    Ok(())
}

#[test]
fn wmi_init_timeout_faults_exact_published_ticket() -> Result<(), String> {
    let (mut transport, endpoint) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let plan = wmi_fixture::live_plan(
        &mut transport,
        PIPE.boot,
        endpoint,
        wireless_ath12k::wmi_init::MemoryProfile::Low256,
    )?;
    let hardware = wmi_fixture::hardware(plan)?;
    let mut link_slots = [wireless_ath12k::rx_link::State::Vacant; 2];
    let idle = wmi_fixture::idle(&hardware, &mut link_slots)?;
    let lookup = wmi_fixture::lookup(&hardware)?;
    let cookies = programmed_cookies(&hardware)?;
    let frame = check(transport.prepare_init(&hardware, &idle, &lookup, &cookies))?;
    let stale = frame.ticket();
    check(transport.cancel(frame.into_reservation(), None))?;
    let frame = check(transport.prepare_init(&hardware, &idle, &lookup, &cookies))?;
    let ticket = frame.ticket();
    check(transport.published(frame.into_reservation(), None))?;
    assert_eq!(
        transport.timeout(stale),
        Err(transport::Error::ControlState)
    );
    check(transport.timeout(ticket))?;
    assert_eq!(transport.radio_ready(), None);
    assert_eq!(transport.control_phase(), transport::ControlPhase::Faulted);
    Ok(())
}

fn radio_initialized() -> Result<(Transport, Endpoint), String> {
    radio_initialized_on(PIPE.boot, 1)
}

fn radio_initialized_on(
    boot: BootIdentity,
    hardware_link: u16,
) -> Result<(Transport, Endpoint), String> {
    radio_initialized_on_with_snapshot_service(boot, hardware_link, false)
}

fn radio_initialized_with_snapshot_service(
    advertised: bool,
) -> Result<(Transport, Endpoint), String> {
    radio_initialized_on_with_snapshot_service(PIPE.boot, 1, advertised)
}

fn radio_initialized_on_with_snapshot_service(
    boot: BootIdentity,
    hardware_link: u16,
    advertised: bool,
) -> Result<(Transport, Endpoint), String> {
    let (mut transport, wmi) = htc_transport(boot, HTC_PIPE.pipe)?;
    if advertised {
        // Original service 372 in a segment at 352, bit 20. It is not
        // the translated host service enum 282.
        let services = vdev_response(
            wmi,
            wireless_ath12k::wmi::MessageId::SERVICE_AVAILABLE,
            559,
            &[352, 1 << 20, 0, 0, 0],
        )?;
        check(transport.receive(boot, 2, &services, None))?;
    }
    radio_initialized_from_on(transport, wmi, boot, hardware_link)
}

fn radio_initialized_with_recovery(recovery: bool) -> Result<(Transport, Endpoint), String> {
    let (mut transport, wmi) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    if recovery {
        // Original WMI service-available event: extension bitmap begins
        // at 256, service 340 is bit 84 (word 2, bit 20).
        let available = [
            3, 0, 0, 0, 16, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0,
        ];
        check(transport.receive(
            PIPE.boot,
            2,
            &wmi_fixture::htc_event(wmi, &available)?,
            None,
        ))?;
    }
    radio_initialized_from(transport, wmi)
}

fn radio_initialized_with_ul(manual_ul: bool) -> Result<(Transport, Endpoint), String> {
    let (transport, wmi) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    radio_initialized_from_with_ul(transport, wmi, manual_ul)
}

fn radio_initialized_from(
    transport: Transport,
    wmi: Endpoint,
) -> Result<(Transport, Endpoint), String> {
    radio_initialized_from_on(transport, wmi, PIPE.boot, 1)
}

fn radio_initialized_from_on(
    transport: Transport,
    wmi: Endpoint,
    boot: BootIdentity,
    hardware_link: u16,
) -> Result<(Transport, Endpoint), String> {
    radio_initialized_with_services(
        transport,
        wmi,
        boot,
        hardware_link,
        FixtureServices::Ordinary,
    )
}

#[derive(Clone, Copy)]
enum FixtureServices {
    Ordinary,
    Wsi,
    ManualUl,
}

fn radio_initialized_with_wsi(
    transport: Transport,
    wmi: Endpoint,
    wsi: bool,
) -> Result<(Transport, Endpoint), String> {
    radio_initialized_with_services(
        transport,
        wmi,
        PIPE.boot,
        1,
        if wsi {
            FixtureServices::Wsi
        } else {
            FixtureServices::Ordinary
        },
    )
}

fn radio_initialized_from_with_ul(
    transport: Transport,
    wmi: Endpoint,
    manual_ul: bool,
) -> Result<(Transport, Endpoint), String> {
    radio_initialized_with_services(
        transport,
        wmi,
        PIPE.boot,
        1,
        if manual_ul {
            FixtureServices::ManualUl
        } else {
            FixtureServices::Ordinary
        },
    )
}

// A separate fixture, so the ordinary startup does not silently gain
// an experimental firmware service.
fn discover_manual_ul(
    transport: &mut wireless_ath12k::transport::Transport,
    boot: BootIdentity,
    endpoint: Endpoint,
    hardware_link: u16,
) -> Result<(), String> {
    use wireless_ath12k::wmi::{MessageId, Tag};
    use wmi_fixture::{discovery_events_with_link, event, htc_event, record};

    let mut fixed = [0; 32];
    fixed[9] = 4;
    let mut base = [0; 32];
    base[24] = 4; // HE service 98
    let base = event(
        MessageId::SERVICE_READY,
        &[
            record(Tag::SERVICE_READY, &fixed)?,
            record(Tag::ARRAY_U32, &base)?,
        ],
    );
    let extended = event(
        MessageId::SERVICE_AVAILABLE,
        &[record(Tag(0x10), &[0, 0, 0, 0x1_0000])?],
    );
    let [_, phy] = discovery_events_with_link(hardware_link)?;
    for payload in [base, extended, phy] {
        check(transport.receive(boot, 2, &htc_event(endpoint, &payload)?, None))?;
    }
    Ok(())
}

fn radio_initialized_with_services(
    mut transport: Transport,
    wmi: Endpoint,
    boot: BootIdentity,
    hardware_link: u16,
    services: FixtureServices,
) -> Result<(Transport, Endpoint), String> {
    use wireless_ath12k::{
        ce_hw::Chip,
        wmi_init::{Decap, MemoryProfile},
    };
    let plan = match services {
        FixtureServices::Wsi => {
            for event in wmi_fixture::discovery_events_with_pdev(hardware_link, 0)? {
                check(transport.receive(boot, 2, &wmi_fixture::htc_event(wmi, &event)?, None))?;
            }
            let service = [
                3, 0, 0, 0, 20, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0,
                0,
            ];
            check(transport.receive(boot, 2, &wmi_fixture::htc_event(wmi, &service)?, None))?;
            check(transport.wmi_plan(Chip::Qcn6432, MemoryProfile::Low256, Decap::NativeWifi))?
                .ok_or("complete WSI discovery")?
        }
        FixtureServices::ManualUl => {
            discover_manual_ul(&mut transport, boot, wmi, hardware_link)?;
            check(transport.wmi_plan(
                wireless_ath12k::ce_hw::Chip::Qcn6432,
                wireless_ath12k::wmi_init::MemoryProfile::Low256,
                wireless_ath12k::wmi_init::Decap::NativeWifi,
            ))?
            .ok_or("manual UL discovery")?
        }
        FixtureServices::Ordinary => wmi_fixture::live_plan_on(
            &mut transport,
            boot,
            wmi,
            MemoryProfile::Low256,
            hardware_link,
        )?,
    };
    radio_initialized_with_plan(transport, wmi, plan)
}

fn radio_initialized_with_plan(
    mut transport: Transport,
    wmi: Endpoint,
    plan: wireless_ath12k::wmi_init::Plan,
) -> Result<(Transport, Endpoint), String> {
    let boot = plan.boot();
    let hardware = wmi_fixture::hardware(plan)?;
    let mut link_slots = [wireless_ath12k::rx_link::State::Vacant; 2];
    let idle = wmi_fixture::idle(&hardware, &mut link_slots)?;
    let lookup = wmi_fixture::lookup(&hardware)?;
    let cookies = programmed_cookies(&hardware)?;
    let init = check(transport.prepare_init(&hardware, &idle, &lookup, &cookies))?;
    check(transport.published(init.into_reservation(), None))?;
    check(transport.receive(boot, 2, &wmi_fixture::ready(wmi, 0)?, None))?;
    let endpoint = transport
        .service_endpoint(Service::HTT)
        .ok_or("HTT endpoint")?;
    Ok((transport, endpoint))
}

#[test]
fn htt_version_is_owned_by_ce_publication_and_direct_receive() -> Result<(), String> {
    use transport::{ControlPhase, Error, Inbound};
    use wireless_ath12k::htt::{MetadataVersion, Version};
    let (mut transport, endpoint) = radio_initialized()?;
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = tx_ring(backend.clone(), &mut slots)?;
    let cancelled = check(transport.prepare_htt_version(MetadataVersion::V1))?;
    check(transport.cancel(cancelled.into_reservation(), None))?;
    let frame = check(transport.prepare_htt_version(MetadataVersion::V2))?;
    assert_eq!(&frame.bytes()[8..], &MetadataVersion::V2.request());
    let ticket = frame.ticket();
    let mut pending = [Some(ce_owner::HtcSend {
        buffer: buffer(1, 16)?.ok_or("buffer")?,
        reservation: frame.into_reservation(),
    })];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert_eq!(transport.control_phase(), ControlPhase::Prepared);
    assert_eq!(transport.htt_version(), None);
    assert_eq!(transport.timeout(ticket), Err(Error::ControlState));
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    assert_eq!(transport.control_phase(), ControlPhase::Awaiting);
    let reply = [0, 7, 3, 0];
    assert_eq!(
        transport.receive(STALE.boot, 5, &reply, None),
        Err(Error::WrongBoot)
    );
    assert_eq!(transport.htt_version(), None);
    assert_eq!(
        check(transport.receive(PIPE.boot, 5, &reply, None))?,
        Inbound::RawHtt(&reply)
    );
    let version = transport.htt_version().ok_or("accepted version")?;
    assert_eq!(version.boot(), PIPE.boot);
    assert_eq!(version.metadata(), MetadataVersion::V2);
    assert_eq!(version.version(), Version { major: 3, minor: 7 });
    assert_eq!(transport.available(endpoint), 0);
    assert_eq!(
        transport.prepare_htt_version(MetadataVersion::V1).err(),
        Some(Error::HttAlreadyReady)
    );
    assert_eq!(
        transport.receive(PIPE.boot, 5, &reply, None),
        Err(Error::ControlState)
    );
    assert_eq!(transport.htt_version(), None);
    Ok(())
}

#[test]
fn htt_version_requires_initialized_radio_and_matching_endpoint() -> Result<(), String> {
    use transport::{Error, Inbound};
    use wireless_ath12k::htt::MetadataVersion;
    let (mut transport, _) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    assert_eq!(
        transport.prepare_htt_version(MetadataVersion::V2).err(),
        Some(Error::RadioNotReady)
    );
    let (mut transport, endpoint) = radio_initialized()?;
    let frame = check(transport.prepare_htt_version(MetadataVersion::V1))?;
    check(transport.published(frame.into_reservation(), None))?;
    let payload = [0, 1, 3, 0];
    let header = check(wireless_ath12k::htc::Header::tx(
        endpoint,
        payload.len(),
        0,
        false,
    ))?;
    let mut reply = header.to_wire().to_vec();
    reply.extend_from_slice(&payload);
    assert_eq!(
        transport.receive(PIPE.boot, 2, &reply, None),
        Err(Error::WrongPipe)
    );
    assert_eq!(transport.htt_version(), None);
    assert_eq!(
        check(transport.receive(PIPE.boot, 1, &reply, None))?,
        Inbound::Service {
            endpoint,
            service: Service::HTT,
            payload: &payload,
            poll_tx_pipe: 4
        }
    );
    assert_eq!(
        transport.htt_version().ok_or("version")?.metadata(),
        MetadataVersion::V1
    );
    Ok(())
}

#[test]
fn unsupported_or_premature_htt_version_faults_the_epoch() -> Result<(), String> {
    use transport::{ControlPhase, Error};
    use wireless_ath12k::htt::{MetadataVersion, Version};
    for published in [false, true] {
        let (mut transport, _) = radio_initialized()?;
        let frame = check(transport.prepare_htt_version(MetadataVersion::V2))?;
        let reply = [0, 2, 4, 0];
        if published {
            check(transport.published(frame.into_reservation(), None))?;
            assert_eq!(
                transport.receive(PIPE.boot, 5, &reply, None),
                Err(Error::UnsupportedHttVersion(Version { major: 4, minor: 2 }))
            );
        } else {
            assert_eq!(
                transport.receive(PIPE.boot, 5, &reply, None),
                Err(Error::ControlState)
            );
            check(transport.cancel(frame.into_reservation(), None))?;
        }
        assert_eq!(transport.control_phase(), ControlPhase::Faulted);
        assert_eq!(transport.radio_ready(), None);
        assert_eq!(transport.htt_version(), None);
    }
    Ok(())
}

#[test]
fn htt_version_timeout_rejects_late_confirmation() -> Result<(), String> {
    use transport::Error;
    use wireless_ath12k::htt::MetadataVersion;
    let (mut transport, _) = radio_initialized()?;
    let frame = check(transport.prepare_htt_version(MetadataVersion::V2))?;
    let ticket = frame.ticket();
    check(transport.published(frame.into_reservation(), None))?;
    check(transport.timeout(ticket))?;
    assert_eq!(
        transport.receive(PIPE.boot, 5, &[0, 0, 3, 0], None),
        Err(Error::ControlState)
    );
    assert_eq!(transport.htt_version(), None);
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DpWrite {
    Register(u32, u32),
    Read(u32),
    Zero(wireless_ath12k::srng_hw::DmaRegion),
    Idle(wireless_ath12k::srng_hw::DmaRegion, [u8; 8]),
    Barrier,
}

#[derive(Default)]
struct DpIo {
    trace: Vec<DpWrite>,
    fail_at: Option<usize>,
}

impl DpIo {
    fn record(&mut self, event: DpWrite) -> Result<(), &'static str> {
        if self.fail_at == Some(self.trace.len()) {
            return Err("bus");
        }
        self.trace.push(event);
        Ok(())
    }
}

impl wireless_ath12k::srng_hw::Io for DpIo {
    type Error = &'static str;
    fn write32(
        &mut self,
        reg: wireless_ath12k::srng_hw::Register,
        value: u32,
    ) -> Result<(), Self::Error> {
        assert_eq!(reg.space, wireless_ath12k::srng_hw::Space::Device);
        self.record(DpWrite::Register(reg.offset, value))
    }
    fn read32(&mut self, reg: wireless_ath12k::srng_hw::Register) -> Result<u32, Self::Error> {
        self.record(DpWrite::Read(reg.offset))?;
        Ok(0x8000_0000)
    }
    fn zero_dma(&mut self, region: wireless_ath12k::srng_hw::DmaRegion) -> Result<(), Self::Error> {
        self.record(DpWrite::Zero(region))
    }
    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        self.record(DpWrite::Barrier)
    }
}

#[test]
fn datapath_configures_exact_wave7_cookie_and_reo_registers() -> Result<(), String> {
    use wireless_ath12k::{
        ce_hw::Chip, dp_hw, qmi_target::DeviceMemory, srng_hw::Direction, wmi_init::MemoryProfile,
    };
    let endpoint = Endpoint::new(1).ok_or("endpoint")?;
    let cmem = check(dp_hw::Cmem::new(
        PIPE.boot,
        DeviceMemory {
            start: 0x0010_0000,
            size: 8192,
        },
    ))?;
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        let init = wmi_fixture::profile_plan(PIPE.boot, endpoint, chip, MemoryProfile::Default)?;
        let memory = wmi_fixture::dp_memory(chip)?;
        let mut io = DpIo::default();
        let hardware =
            wmi_fixture::publish(check(dp_hw::Plan::new(init, cmem, &memory))?, &mut io)?;
        assert_eq!(hardware.init(), &init);
        assert_eq!(hardware.cmem(), cmem);
        assert_eq!(
            &io.trace[..8],
            &[
                DpWrite::Register(0x00a3_806c, 0x0010_0000),
                DpWrite::Register(0x00a3_8070, 0x001d_1310),
                DpWrite::Register(0x00a3_4040, 0x0010_0000),
                DpWrite::Register(0x00a3_4044, 0x0005_1310),
                DpWrite::Read(0x00a3_4090),
                DpWrite::Register(0x00a3_4090, 0x8000_000b),
                DpWrite::Read(0x00a3_4094),
                DpWrite::Register(0x00a3_4094, 0x8000_015e),
            ]
        );
        for (index, ring) in hardware.rings().take(4).enumerate() {
            let ring = check(ring)?;
            let i = check(u32::try_from(index))?;
            let base = 0x00a3_8500 + i * 0x78;
            assert_eq!(u32::from(ring.ring_id), i + 1);
            assert_eq!(ring.geometry.entries(), 2048);
            assert_eq!(ring.geometry.stride_words(), 8);
            assert_eq!(
                ring.remote,
                check(memory.read_pointers.slice((i + 1) * 4, 4))?
            );
            assert_eq!(
                ring.registers.doorbell(Direction::Destination).offset,
                0x00a3_b04c + i * 8
            );
            assert!(io.trace.contains(&DpWrite::Register(base + 4, 0x0040_0000)));
            assert!(
                io.trace
                    .contains(&DpWrite::Register(base + 8, ((i + 1) << 8) | 8))
            );
            assert!(
                io.trace
                    .contains(&DpWrite::Register(base + 0x24, 0x003e_0400))
            );
            assert!(
                io.trace.windows(2).any(
                    |events| events == [DpWrite::Barrier, DpWrite::Register(base + 0x10, 0x40)]
                )
            );
        }
        // Occupied output must remain untouched, even when valid geometry
        // is supplied again. No additional device access may occur.
        let mut occupied = Some(hardware);
        let mut repeat = DpIo::default();
        assert_eq!(
            check(dp_hw::Plan::new(init, cmem, &memory))?.initialize(&mut repeat, &mut occupied),
            Err(dp_hw::InitError::Geometry(dp_hw::Error::OccupiedOutput))
        );
        assert_eq!(repeat.trace, [] as [DpWrite; 0]);
        assert_eq!(occupied.as_ref().map(dp_hw::Initialized::init), Some(&init));
        // Every possible failing operation denies the initialized witness.
        for fail_at in 0..io.trace.len() {
            let mut failed = DpIo {
                trace: Vec::new(),
                fail_at: Some(fail_at),
            };
            let mut output = None;
            assert_eq!(
                check(dp_hw::Plan::new(init, cmem, &memory))?
                    .initialize(&mut failed, &mut output)
                    .err(),
                Some(dp_hw::InitError::Io("bus"))
            );
            assert!(output.is_none());
            assert_eq!(failed.trace, &io.trace[..fail_at]);
        }
    }
    Ok(())
}

#[test]
fn datapath_preflights_every_region_and_boot_before_mmio() -> Result<(), String> {
    use wireless_ath12k::{
        ce_hw::Chip,
        dp_hw::{self, Error},
        qmi_target::DeviceMemory,
        srng_hw::{self, DmaRegion},
    };
    let endpoint = Endpoint::new(1).ok_or("endpoint")?;
    let plan = wmi_fixture::plan(PIPE.boot, endpoint)?;
    let memory = wmi_fixture::dp_memory(Chip::Qcn6432)?;
    let cmem = check(dp_hw::Cmem::new(
        PIPE.boot,
        DeviceMemory {
            start: 0x0010_0000,
            size: 8192,
        },
    ))?;
    let stale = check(dp_hw::Cmem::new(
        STALE.boot,
        DeviceMemory {
            start: 0x0010_0000,
            size: 8192,
        },
    ))?;
    assert_eq!(
        dp_hw::Plan::new(plan, stale, &memory).err(),
        Some(Error::WrongBoot)
    );
    let mut invalid = memory;
    invalid.rings[3] = invalid.rings[0];
    assert_eq!(
        dp_hw::Plan::new(plan, cmem, &invalid).err(),
        Some(Error::Hardware(srng_hw::Error::Overlap))
    );
    invalid = memory;
    invalid.read_pointers = check(DmaRegion::new(0x1004_0000, 16))?;
    assert_eq!(
        dp_hw::Plan::new(plan, cmem, &invalid).err(),
        Some(Error::Hardware(srng_hw::Error::Extent))
    );
    invalid = memory;
    invalid.msi = None;
    assert_eq!(
        dp_hw::Plan::new(plan, cmem, &invalid).err(),
        Some(Error::Interrupt)
    );
    for (start, size) in [
        (0, 8192),
        (1, 8192),
        (0x0010_0000, 4095),
        (0x1_0000_0000, 8192),
        (0xffff_fffc, 8192),
    ] {
        assert_eq!(
            dp_hw::Cmem::new(PIPE.boot, DeviceMemory { start, size }),
            Err(Error::Cmem)
        );
    }
    Ok(())
}

fn lmac_memory() -> Result<wireless_ath12k::dp_lmac::Memory, String> {
    use wireless_ath12k::{dp_lmac::Memory, srng_hw::DmaRegion};
    Ok(Memory {
        rings: [
            check(DmaRegion::new(0x1010_0000, 32768))?,
            check(DmaRegion::new(0x1012_0000, 65536))?,
            check(DmaRegion::new(0x1014_0000, 129_472))?,
        ],
        write_pointers: check(DmaRegion::new(0x1016_0000, 256))?,
    })
}

fn verify_lmac_watermark(
    setup: wireless_ath12k::htt::RingSetup,
    kind: wireless_ath12k::dp_lmac::Kind,
    profile: wireless_ath12k::wmi_init::MemoryProfile,
) -> Result<(), String> {
    let wire = check(setup.encode())?;
    assert_eq!(
        u32::from(u16::from_le_bytes([wire[48], wire[49]])),
        if kind.source() {
            kind.entries(profile) / 8 * (kind.entry_bytes() / 4)
        } else {
            0
        }
    );
    Ok(())
}

#[test]
fn lmac_profiles_preserve_exact_geometry_and_pointer_slots() -> Result<(), String> {
    use wireless_ath12k::{
        ce_hw::Chip,
        dp_lmac::{Kind, Plan},
        wmi_init::MemoryProfile,
    };
    let endpoint = Endpoint::new(1).ok_or("endpoint")?;
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        for profile in [
            MemoryProfile::Default,
            MemoryProfile::Low512,
            MemoryProfile::Low256,
        ] {
            let init = wmi_fixture::profile_plan(PIPE.boot, endpoint, chip, profile)?;
            let hardware = wmi_fixture::hardware(init)?;
            let memory = lmac_memory()?;
            let plan = check(Plan::new(&hardware, memory))?;
            let mut expected = Vec::new();
            for (index, (ring, kind)) in plan
                .rings()
                .iter()
                .zip([Kind::Refill, Kind::MonitorBuffer, Kind::MonitorDestination])
                .enumerate()
            {
                let setup = ring.setup();
                assert_eq!(ring.kind, kind);
                assert_eq!(
                    u32::from(setup.geometry.entries().get()),
                    kind.entries(profile)
                );
                assert_eq!(u32::from(setup.geometry.entry_bytes()), kind.entry_bytes());
                assert_eq!(
                    ring.memory,
                    check(
                        memory.rings[index].slice(0, kind.entries(profile) * kind.entry_bytes())
                    )?
                );
                assert_eq!(
                    ring.remote,
                    check(hardware.read_pointers().slice(kind.id() * 4, 4))?
                );
                assert_eq!(
                    ring.host,
                    check(memory.write_pointers.slice((kind.id() - 160) * 4, 4))?
                );
                let destination = kind == Kind::MonitorDestination;
                let (head, tail) = if destination {
                    (ring.remote, ring.host)
                } else {
                    (ring.host, ring.remote)
                };
                assert_eq!(
                    (setup.addresses.head, setup.addresses.tail),
                    (head.address(), tail.address())
                );
                assert_eq!(setup.route.pdev, 1);
                assert_eq!(setup.interrupt.batch_entries, u32::from(destination));
                assert_eq!(
                    setup.interrupt.timer_us,
                    if destination { 256 } else { 500 }
                );
                assert_eq!(
                    setup.interrupt.low_threshold,
                    if destination {
                        None
                    } else {
                        Some(check(u16::try_from(kind.entries(profile) / 8))?)
                    }
                );
                verify_lmac_watermark(setup, kind, profile)?;
                expected.extend([
                    DpWrite::Zero(ring.memory),
                    DpWrite::Zero(ring.remote),
                    DpWrite::Zero(ring.host),
                ]);
            }
            expected.push(DpWrite::Barrier);
            let mut io = DpIo::default();
            let initialized = check(plan.initialize(&mut io))?;
            assert_eq!(initialized.init(), &init);
            assert_eq!(io.trace, expected);
            for fail_at in 0..expected.len() {
                let mut failed = DpIo {
                    trace: Vec::new(),
                    fail_at: Some(fail_at),
                };
                assert_eq!(
                    check(Plan::new(&hardware, memory))?
                        .initialize(&mut failed)
                        .err(),
                    Some("bus")
                );
                assert_eq!(failed.trace, expected[..fail_at]);
            }
        }
    }
    Ok(())
}

#[test]
fn lmac_preflight_rejects_overlaps_and_short_storage() -> Result<(), String> {
    use wireless_ath12k::{
        dp_lmac::{Error, Plan},
        srng_hw::{self, DmaRegion},
    };
    let init = wmi_fixture::plan(PIPE.boot, Endpoint::new(1).ok_or("endpoint")?)?;
    let hardware = wmi_fixture::hardware(init)?;
    let memory = lmac_memory()?;
    let mut invalid = memory;
    invalid.rings[1] = invalid.rings[0];
    assert_eq!(
        Plan::new(&hardware, invalid).err(),
        Some(Error::Hardware(srng_hw::Error::Overlap))
    );
    invalid = memory;
    invalid.rings[0] = hardware.regions()[0];
    assert_eq!(
        Plan::new(&hardware, invalid).err(),
        Some(Error::Hardware(srng_hw::Error::Overlap))
    );
    invalid = memory;
    invalid.write_pointers = check(DmaRegion::new(0x1016_0000, 96))?;
    assert_eq!(
        Plan::new(&hardware, invalid).err(),
        Some(Error::Hardware(srng_hw::Error::Extent))
    );
    Ok(())
}

#[path = "support/cookie_hw.rs"]
mod cookie_fixture;

struct CookieIo;

impl wireless_ath12k::cookie_hw::Io for CookieIo {
    type Error = core::convert::Infallible;
    fn prepare_spt(
        &mut self,
        _: BootIdentity,
        _: wireless_ath12k::cookie_hw::Page,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn publish_dma(&mut self, _: BootIdentity) -> Result<(), Self::Error> {
        Ok(())
    }
    fn write_ppt(
        &mut self,
        _: BootIdentity,
        entries: impl Iterator<Item = (u32, u32)>,
    ) -> Result<(), Self::Error> {
        for _ in entries {}
        Ok(())
    }
}

fn programmed_cookies(
    hardware: &wireless_ath12k::dp_hw::Initialized,
) -> Result<wireless_ath12k::cookie_hw::Programmed, String> {
    use wireless_ath12k::cookie_hw::{GroupLayout, Member, Table, Tables};
    let init = hardware.init();
    let layout = check(GroupLayout::new(&[Member {
        boot: init.boot(),
        profile: init.profile(),
    }]))?;
    let pages = cookie_fixture::pages(layout.members().next().ok_or("member")?, 0, 1)?;
    let table = [Table {
        cmem: hardware.cmem(),
        pages: &pages,
    }];
    check(check(Tables::new(&layout, &table))?.program(&mut CookieIo))
}

fn begin_lmac_with_cookie_tables(
    transport: &mut Transport,
    rings: &wireless_ath12k::dp_lmac::Initialized,
    status: PhyStatus,
) -> Result<(), String> {
    use wireless_ath12k::{
        cookie_hw::{self, GroupLayout, Member, Table, Tables},
        htt::MetadataVersion,
        wmi_init::MemoryProfile,
    };
    let init = rings.init();
    let layout = check(GroupLayout::new(&[Member {
        boot: init.boot(),
        profile: init.profile(),
    }]))?;
    let member = layout.members().next().ok_or("member")?;
    let pages = cookie_fixture::pages(member, 0, 1)?;
    let table = [Table {
        cmem: rings.cmem(),
        pages: &pages,
    }];
    let cookies = check(check(Tables::new(&layout, &table))?.program(&mut CookieIo))?;
    assert_eq!(
        transport.begin_lmac(rings, &cookies),
        Err(transport::Error::HttNotReady)
    );
    let frame = check(transport.prepare_htt_version(MetadataVersion::V2))?;
    check(transport.published(frame.into_reservation(), None))?;
    check(transport.receive(init.boot(), 5, &[0, 0, 3, 0], None))?;
    let wrong = if init.profile() == MemoryProfile::Default {
        MemoryProfile::Low256
    } else {
        MemoryProfile::Default
    };
    let other = check(GroupLayout::new(&[Member {
        boot: init.boot(),
        profile: wrong,
    }]))?;
    let wrong_pages = cookie_fixture::pages(other.members().next().ok_or("member")?, 0, 1)?;
    let wrong_table = [Table {
        cmem: rings.cmem(),
        pages: &wrong_pages,
    }];
    let wrong_cookies = check(check(Tables::new(&other, &wrong_table))?.program(&mut CookieIo))?;
    assert_eq!(
        transport.begin_lmac(rings, &wrong_cookies),
        Err(transport::Error::CookieTables(cookie_hw::Error::Layout))
    );
    assert_eq!(transport.lmac_step(), None);
    check(transport.begin_lmac_with_status(rings, &cookies, status))?;
    assert_eq!(
        transport.begin_lmac(rings, &cookies),
        Err(transport::Error::LmacAlreadyStarted)
    );
    Ok(())
}

#[test]
fn lmac_publication_advances_only_after_ce_commit() -> Result<(), String> {
    lmac_publication(PhyStatus::Enabled)?;
    lmac_publication(PhyStatus::Disabled)
}

fn lmac_publication(status: PhyStatus) -> Result<(), String> {
    use wireless_ath12k::dp_lmac::{Plan, Step};
    let (mut transport, _) = radio_initialized()?;
    let init = *transport.radio_ready().ok_or("radio")?.plan();
    let hardware = wmi_fixture::hardware(init)?;
    let rings =
        check(check(Plan::new(&hardware, lmac_memory()?))?.initialize(&mut DpIo::default()))?;
    begin_lmac_with_cookie_tables(&mut transport, &rings, status)?;
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = tx_ring(backend.clone(), &mut slots)?;
    for (index, step) in [
        Step::Refill,
        Step::MonitorBuffer,
        Step::CompactFilter,
        Step::MonitorDestination,
        Step::MonitorStatusFilter,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(transport.lmac_step(), Some(step));
        assert!(!transport.lmac_published());
        assert_eq!(transport.monitor_mode(), None);
        let frame = check(transport.prepare_lmac())?.ok_or("frame")?;
        let expected = frame.bytes()[8..].to_vec();
        assert_lmac_payload(step, &expected, &rings, status)?;
        let length = check(u16::try_from(frame.bytes().len()))?;
        let owner = check(u32::try_from(index))? + 1;
        let mut pending = [Some(ce_owner::HtcSend {
            buffer: buffer(owner, length)?.ok_or("buffer")?,
            reservation: frame.into_reservation(),
        })];
        backend.fail(true);
        assert_eq!(
            tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None),
            Err(IoError::Io("write"))
        );
        assert_eq!(transport.lmac_step(), Some(step));
        check(transport.cancel(pending[0].take().ok_or("pending")?.reservation, None))?;
        assert_eq!(transport.monitor_mode(), None);
        let retry = check(transport.prepare_lmac())?.ok_or("retry")?;
        assert_eq!(&retry.bytes()[8..], expected);
        pending[0] = Some(ce_owner::HtcSend {
            buffer: buffer(owner, length)?.ok_or("buffer")?,
            reservation: retry.into_reservation(),
        });
        backend.fail(false);
        assert_eq!(
            check(tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None))?,
            1
        );
        backend.remote((owner % 4) * 4);
        assert_eq!(check(tx.refresh(TX_PIPE))?, 1);
        assert_eq!(
            check(tx.complete(TX_PIPE))?.ok_or("complete")?.into_owner(),
            owner
        );
    }
    assert!(transport.lmac_published());
    assert_eq!(transport.lmac_step(), Some(Step::Complete));
    assert_eq!(
        transport.monitor_mode(),
        Some(match status {
            PhyStatus::Enabled => wireless_ath12k::dp_lmac::MonitorMode::Status,
            PhyStatus::Disabled => wireless_ath12k::dp_lmac::MonitorMode::Disabled,
        })
    );
    assert!(check(transport.prepare_lmac())?.is_none());
    Ok(())
}

fn assert_lmac_payload(
    step: wireless_ath12k::dp_lmac::Step,
    expected: &[u8],
    rings: &wireless_ath12k::dp_lmac::Initialized,
    status: PhyStatus,
) -> Result<(), String> {
    use wireless_ath12k::dp_lmac::Step;
    if step == Step::CompactFilter {
        assert_eq!(
            expected,
            [
                0x1400_010c_u32,
                2048,
                0,
                0,
                0x0100_0000,
                0x0124_0000,
                13,
                128,
                0x0030_0000,
                0,
                0,
                0x0080_0000,
                0,
                0,
                0x0ffc,
                0x0001_3441,
                0
            ]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>()
        );
    } else if step == Step::MonitorStatusFilter {
        if status == PhyStatus::Disabled {
            let mut disabled = [0; 68];
            disabled[..4].copy_from_slice(&0x000c_010c_u32.to_le_bytes());
            disabled[4..8].copy_from_slice(&2048_u32.to_le_bytes());
            assert_eq!(expected, disabled);
            return Ok(());
        }
        assert_eq!(
            expected,
            [
                0x100c_010c_u32,
                2048,
                0x0904_9249,
                0x1249,
                0x0920_0000,
                0x0124_9249,
                0x3201,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>()
        );
    } else {
        let ring_index = match step {
            Step::Refill => 0,
            Step::MonitorBuffer => 1,
            Step::MonitorDestination => 2,
            _ => return Err(format!("unexpected ring step {step:?}")),
        };
        assert_eq!(expected, check(rings.rings()[ring_index].setup().encode())?);
    }
    Ok(())
}

#[test]
fn lmac_worker_inventory_preserves_unclaimed_allocations_and_rejects_rebinding()
-> Result<(), String> {
    use wireless_ath12k::{
        dp_lmac::{Error, Kind, Plan, Workers},
        srng_hw::{self, DmaRegion},
    };
    let init = wmi_fixture::plan(PIPE.boot, Endpoint::new(1).ok_or("endpoint")?)?;
    let hardware = wmi_fixture::hardware(init)?;
    let memory = lmac_memory()?;
    let initialized = check(check(Plan::new(&hardware, memory))?.initialize(&mut DpIo::default()))?;
    let mut workers = Workers::new(initialized);
    assert_eq!(
        workers.initialized().read_pointers(),
        hardware.read_pointers()
    );
    assert_eq!(
        workers.initialized().write_pointers(),
        memory.write_pointers
    );
    assert!(!workers.complete());
    let kinds = [Kind::Refill, Kind::MonitorBuffer, Kind::MonitorDestination];
    for (index, kind) in kinds.into_iter().enumerate() {
        let region = memory.rings[index];
        assert_eq!(
            workers.claim(STALE.boot, kind, region),
            Err(Error::Claim(wireless_ath12k::ring_claim::Error::WrongBoot))
        );
        assert_eq!(
            workers.claim(PIPE.boot, kind, memory.rings[(index + 1) % 3]),
            Err(Error::Claim(
                wireless_ath12k::ring_claim::Error::Unavailable
            ))
        );
        let short = check(DmaRegion::new(region.address(), 4))?;
        assert_eq!(
            workers.claim(PIPE.boot, kind, short),
            Err(Error::Claim(wireless_ath12k::ring_claim::Error::Hardware(
                srng_hw::Error::Extent
            )))
        );
        let expected = check(workers.candidate(PIPE.boot, kind, region))?;
        assert_eq!(check(workers.claim(PIPE.boot, kind, region))?, expected);
        assert_eq!(
            workers.candidate(PIPE.boot, kind, region),
            Err(Error::Claim(
                wireless_ath12k::ring_claim::Error::Unavailable
            ))
        );
        assert_eq!(
            workers.claim(PIPE.boot, kind, region),
            Err(Error::Claim(
                wireless_ath12k::ring_claim::Error::Unavailable
            ))
        );
        assert_eq!(workers.initialized().rings()[index], expected);
    }
    assert!(workers.complete());
    Ok(())
}

// HAL id, default entries, reduced entries, bytes, base, head, MSI group.
type ExpectedRing = (u8, u32, u32, u32, u32, u32, Option<u8>);
const EXPECTED_UMAC: [ExpectedRing; 18] = [
    (1, 2048, 2048, 32, 0x00a3_8500, 0x00a3_b048, Some(4)),
    (2, 2048, 2048, 32, 0x00a3_8578, 0x00a3_b050, Some(5)),
    (3, 2048, 2048, 32, 0x00a3_85f0, 0x00a3_b058, Some(6)),
    (4, 2048, 2048, 32, 0x00a3_8668, 0x00a3_b060, Some(7)),
    (121, 64, 64, 32, 0x00a3_437c, 0x00a3_7010, None),
    (24, 512, 512, 32, 0x00a4_4910, 0x00a4_6000, None),
    (128, 32768, 16384, 32, 0x00a3_4e08, 0x00a3_70c8, Some(0)),
    (25, 512, 512, 32, 0x00a4_4988, 0x00a4_6008, None),
    (129, 32768, 16384, 32, 0x00a3_4e80, 0x00a3_70d0, Some(1)),
    (26, 512, 512, 32, 0x00a4_4a00, 0x00a4_6010, None),
    (130, 32768, 16384, 32, 0x00a3_4ef8, 0x00a3_70d8, Some(2)),
    (27, 512, 512, 32, 0x00a4_4a78, 0x00a4_6018, None),
    (131, 32768, 16384, 32, 0x00a3_4f70, 0x00a3_70e0, Some(11)),
    (16, 32, 32, 32, 0x00a3_8320, 0x00a3_b028, None),
    (133, 16384, 8192, 32, 0x00a3_5060, 0x00a3_70f0, Some(3)),
    (0, 128, 128, 32, 0x00a3_88c0, 0x00a3_b088, Some(3)),
    (20, 256, 256, 48, 0x00a3_82a8, 0x00a3_b020, None),
    (21, 2048, 2048, 112, 0x00a3_8aa0, 0x00a3_b0a8, Some(3)),
];

#[test]
fn common_umac_ring_inventory_matches_both_chips_and_all_profiles() -> Result<(), String> {
    use wireless_ath12k::{
        ce_hw::Chip, dp_hw, qmi_target::DeviceMemory, srng_hw::Direction, wmi_init::MemoryProfile,
    };
    let endpoint = Endpoint::new(1).ok_or("endpoint")?;
    let cmem = check(dp_hw::Cmem::new(
        PIPE.boot,
        DeviceMemory {
            start: 0x0010_0000,
            size: 4096,
        },
    ))?;
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        for profile in [
            MemoryProfile::Default,
            MemoryProfile::Low512,
            MemoryProfile::Low256,
        ] {
            let init = wmi_fixture::profile_plan(PIPE.boot, endpoint, chip, profile)?;
            let memory = wmi_fixture::dp_memory(chip)?;
            let mut io = DpIo::default();
            let hardware =
                wmi_fixture::publish(check(dp_hw::Plan::new(init, cmem, &memory))?, &mut io)?;
            for ((ring, spec), (id, default, low, bytes, base, head, group)) in
                hardware.rings().zip(dp_hw::RINGS).zip(EXPECTED_UMAC)
            {
                let ring = check(ring)?;
                let entries = if profile == MemoryProfile::Default {
                    default
                } else {
                    low
                };
                assert_eq!(ring.ring_id, id);
                assert_eq!(spec.msi_group, group);
                assert_eq!(ring.geometry.entries(), entries);
                assert_eq!(ring.geometry.stride_words(), bytes / 4);
                assert_eq!(
                    ring.remote,
                    check(memory.read_pointers.slice(u32::from(id) * 4, 4))?
                );
                assert_eq!(ring.registers.doorbell(Direction::Source).offset, head);
                assert_eq!(
                    ring.direction,
                    if group.is_some() {
                        Direction::Destination
                    } else {
                        Direction::Source
                    }
                );
                assert_eq!(
                    ring.interrupt.msi,
                    group.and_then(|group| memory.msi.map(|range| range.group(group)))
                );
                let region = check(ring.ring.slice(0, entries * bytes))?;
                assert!(io.trace.contains(&DpWrite::Zero(region)));
                assert!(
                    io.trace
                        .contains(&DpWrite::Register(base + 4, (entries * (bytes / 4)) << 8))
                );
                let irq = if ring.direction == Direction::Source {
                    base + 0x30
                } else {
                    base + 0x24
                };
                let (batch, timer) = if (1..=4).contains(&id) {
                    (128, 62)
                } else if (128..=131).contains(&id) {
                    (256, 125)
                } else if group.is_some() {
                    (1, 32)
                } else {
                    (1, 256)
                };
                assert!(io.trace.contains(&DpWrite::Register(
                    irq,
                    (timer << 16) | (batch * (bytes / 4))
                )));
            }
            assert_reo_routing(&io.trace);
        }
    }
    Ok(())
}

fn assert_reo_routing(trace: &[DpWrite]) {
    let expected = [
        DpWrite::Read(0x00a3_8000),
        DpWrite::Register(0x00a3_8000, 0x8000_000c),
        DpWrite::Read(0x00a3_8b9c),
        DpWrite::Register(0x00a3_8b9c, 0x8000_0000),
        DpWrite::Register(0x00a3_8b28, 100_000),
        DpWrite::Register(0x00a3_8b2c, 100_000),
        DpWrite::Register(0x00a3_8b30, 100_000),
        DpWrite::Register(0x00a3_8b34, 40_000),
        DpWrite::Register(0x00a3_800c, 0x4321_4321),
        DpWrite::Register(0x00a3_8010, 0x4321_4321),
    ];
    assert!(
        trace
            .windows(expected.len())
            .any(|events| events == expected)
    );
}

#[test]
fn dp_msi_vectors_preserve_actual_noncontiguous_messages() -> Result<(), String> {
    use wireless_ath12k::{
        dp_hw::{Error, MsiVectors},
        srng_hw::Msi,
    };
    let messages = [
        Msi {
            address: 0x2000_0000,
            data: 20,
        },
        Msi {
            address: 0x2000_0004,
            data: 0xffff_ffff,
        },
        Msi {
            address: 0x2000_0000,
            data: 7,
        },
        Msi {
            address: 0x2000_0008,
            data: 20,
        },
    ];
    let vectors = check(MsiVectors::new(&messages))?;
    for group in 0..=u8::MAX {
        assert_eq!(
            vectors.group(group),
            messages[usize::from(group) % messages.len()]
        );
    }
    assert_eq!(MsiVectors::new(&[]), Err(Error::Interrupt));
    assert_eq!(MsiVectors::new(&[messages[0]; 17]), Err(Error::Interrupt));
    assert_eq!(MsiVectors::new(&[messages[0]; 2]), Err(Error::Interrupt));
    assert_eq!(
        MsiVectors::new(&[Msi {
            address: 0,
            data: 20
        }]),
        Err(Error::Interrupt)
    );
    assert_eq!(
        MsiVectors::new(&[Msi {
            address: 0x2000_0001,
            data: 20
        }]),
        Err(Error::Interrupt)
    );
    Ok(())
}

#[test]
fn umac_worker_claims_cover_every_ring_without_rebinding() -> Result<(), String> {
    use wireless_ath12k::{
        dp_hw::{Error, RINGS, Role, Workers},
        ring_claim,
        srng_hw::{self, DmaRegion},
    };
    let init = wmi_fixture::plan(PIPE.boot, Endpoint::new(1).ok_or("endpoint")?)?;
    let hardware = wmi_fixture::hardware(init)?;
    let memory = wmi_fixture::dp_memory(init.chip())?;
    let mut workers = Workers::new(hardware);
    let unavailable = Error::Claim(ring_claim::Error::Unavailable);
    assert!(!workers.complete());
    assert_eq!(
        workers.claim(PIPE.boot, Role::Tcl(4), memory.rings[0]),
        Err(unavailable)
    );
    for (index, spec) in RINGS.iter().enumerate() {
        let region = memory.rings[index];
        assert!(!workers.complete());
        assert_eq!(
            workers.claim(STALE.boot, spec.role, region),
            Err(Error::Claim(ring_claim::Error::WrongBoot))
        );
        assert_eq!(
            workers.claim(
                PIPE.boot,
                spec.role,
                memory.rings[(index + 1) % RINGS.len()]
            ),
            Err(unavailable)
        );
        let short = check(DmaRegion::new(region.address(), 4))?;
        assert_eq!(
            workers.claim(PIPE.boot, spec.role, short),
            Err(Error::Claim(ring_claim::Error::Hardware(
                srng_hw::Error::Extent
            )))
        );
        let expected = check(workers.candidate(PIPE.boot, spec.role, region))?;
        assert_eq!(expected, check(workers.initialized().parameters(index))?);
        assert_eq!(
            check(workers.claim(PIPE.boot, spec.role, region))?,
            expected
        );
        assert_eq!(
            workers.claim(PIPE.boot, spec.role, region),
            Err(unavailable)
        );
    }
    assert!(workers.complete());
    Ok(())
}

impl wireless_ath12k::dp_idle::Io for DpIo {
    fn write_entry(
        &mut self,
        region: wireless_ath12k::srng_hw::DmaRegion,
        bytes: [u8; 8],
    ) -> Result<(), Self::Error> {
        self.record(DpWrite::Idle(region, bytes))
    }
}

#[test]
fn full_idle_list_publishes_all_registered_descriptors_once() -> Result<(), String> {
    use wireless_ath12k::{dp_idle, rx_link::State, srng_hw::DmaRegion};
    assert_eq!(dp_idle::DEFAULT_ENTRIES, 32768);
    let hardware = wmi_fixture::hardware(wmi_fixture::plan(
        PIPE.boot,
        Endpoint::new(1).ok_or("endpoint")?,
    )?)?;
    let banks = [
        check(DmaRegion::new(0x7000_0000, 16384 * 128))?,
        check(DmaRegion::new(0x7100_0000, 16383 * 128))?,
    ];
    let ring = check(DmaRegion::new(0x7200_0000, 32768 * 8))?;
    let mut slots = [const { None }; dp_idle::MAX_BANKS];
    slots[0] = Some(vec![State::Vacant; 16384]);
    slots[1] = Some(vec![State::Vacant; 16383]);
    let mut io = DpIo::default();
    let plan = check(dp_idle::Plan::new(&hardware, 2, ring, &banks))?;
    let params = plan.parameters();
    assert_eq!(params.ring_id, 120);
    assert_eq!(
        params.remote.address(),
        hardware.read_pointers().address() + 480
    );
    let mut idle = check(wmi_fixture::prepare_idle(plan, &mut slots)?.initialize(&mut io))?;
    assert!(idle.matches(&hardware));
    assert_eq!(idle.manager(), 3);
    assert!(idle.pool_mut(0).is_some());
    assert!(idle.pool_mut(1).is_some());
    assert!(idle.pool_mut(2).is_none());
    assert_eq!(io.trace.first(), Some(&DpWrite::Zero(banks[0])));
    assert_eq!(io.trace.get(1), Some(&DpWrite::Zero(banks[1])));
    assert!(
        io.trace
            .contains(&DpWrite::Register(0x00a3_4d40, 65536 << 8))
    );
    assert_eq!(
        io.trace[io.trace.len() - 2..],
        [DpWrite::Barrier, DpWrite::Register(0x00a3_70b8, 65534)]
    );
    assert!(io.trace.contains(&DpWrite::Register(0x00a3_4d4c, 0x43)));
    assert!(
        !io.trace
            .iter()
            .any(|write| matches!(write, DpWrite::Register(0x00a3_4d58 | 0x00a3_4d5c, _)))
    );
    let entries = io.trace.iter().filter_map(|write| match write {
        DpWrite::Idle(region, bytes) => Some((*region, u64::from_le_bytes(*bytes))),
        _ => None,
    });
    let expected = banks.iter().enumerate().flat_map(|(bank, region)| {
        let count = region.bytes() / 128;
        (0..count).map(move |index| {
            let cookie = ((0x4000 + u64::from(count - index)) << 3) | bank as u64;
            (region.address() + u64::from(index) * 128) | (3 << 40) | (cookie << 44)
        })
    });
    let mut count = 0;
    for ((region, bytes), expected) in entries.zip(expected) {
        assert_eq!(region, check(ring.slice(count * 8, 8))?);
        assert_eq!(bytes, expected);
        count += 1;
    }
    assert_eq!(count, 32767);
    assert_eq!(
        io.trace
            .iter()
            .filter(|write| matches!(write, DpWrite::Idle(..)))
            .count(),
        32767
    );
    assert!(slots.iter().all(Option::is_none));
    check_idle_retirement(&mut idle, &hardware)
}

fn check_idle_retirement(
    idle: &mut wireless_ath12k::dp_idle::Initialized<Vec<wireless_ath12k::rx_link::State>>,
    hardware: &wireless_ath12k::dp_hw::Initialized,
) -> Result<(), String> {
    use wireless_ath12k::{dp_idle, rx_link::State};
    for bank in 0..2 {
        assert!(
            idle.pool_mut(bank)
                .ok_or("pool")?
                .states()
                .iter()
                .all(|slot| *slot == State::Device)
        );
    }
    let wrong = check(quiescence::fenced(STALE.boot))?;
    assert_eq!(
        idle.retire(wrong.quiesced().ok_or("fence")?),
        Err(dp_idle::Error::Link(
            wireless_ath12k::rx_link::Error::WrongOrigin
        ))
    );
    assert!(idle.matches(hardware));
    let recovery = check(quiescence::fenced(PIPE.boot))?;
    check(idle.retire(recovery.quiesced().ok_or("fence")?))?;
    assert!(!idle.matches(hardware));
    assert!(idle.pool_mut(0).is_none());
    Ok(())
}

#[test]
fn idle_list_validates_storage_and_fails_closed_at_every_io_boundary() -> Result<(), String> {
    use wireless_ath12k::{
        dp_idle::{self, Error},
        rx_link::{self, State},
        srng_hw::{self, DmaRegion},
    };
    let hardware = wmi_fixture::hardware(wmi_fixture::plan(
        PIPE.boot,
        Endpoint::new(1).ok_or("endpoint")?,
    )?)?;
    let banks = [
        check(DmaRegion::new(0x7000_0000, 256))?,
        check(DmaRegion::new(0x7100_0000, 128))?,
    ];
    let ring = check(DmaRegion::new(0x7200_0000, 32))?;
    assert_eq!(
        dp_idle::Plan::new(&hardware, 3, ring, &banks).err(),
        Some(Error::Device)
    );
    assert_eq!(
        dp_idle::Plan::new(&hardware, 0, ring, &[]).err(),
        Some(Error::Banks)
    );
    assert_eq!(
        dp_idle::Plan::new(&hardware, 0, ring, &[banks[0]; 2]).err(),
        Some(Error::Hardware(srng_hw::Error::Overlap))
    );
    assert_eq!(
        dp_idle::Plan::new(&hardware, 0, ring, &[hardware.regions()[0]]).err(),
        Some(Error::Hardware(srng_hw::Error::Overlap))
    );
    assert_eq!(
        dp_idle::Plan::new(&hardware, 0, ring, &banks[..1]).err(),
        Some(Error::Capacity)
    );
    let plan = || dp_idle::Plan::new(&hardware, 0, ring, &banks);
    let mut slots = idle_storage();
    slots[0] = Some(vec![State::Vacant; 1]);
    assert_eq!(
        check(plan())?.prepare(&mut slots, &mut None).err(),
        Some(Error::Link(rx_link::Error::InvalidStorage))
    );
    slots = idle_storage();
    slots[1] = Some(vec![State::Device]);
    assert_eq!(
        check(plan())?.prepare(&mut slots, &mut None).err(),
        Some(Error::Link(rx_link::Error::OccupiedStorage))
    );
    assert_eq!(slots[0].as_deref(), Some([State::Vacant; 2].as_slice()));
    assert_eq!(slots[1].as_deref(), Some([State::Device].as_slice()));
    let mut existing = Some(wmi_fixture::prepare_idle(
        check(plan())?,
        &mut idle_storage(),
    )?);
    let mut replacement = idle_storage();
    assert_eq!(
        check(plan())?.prepare(&mut replacement, &mut existing),
        Err(Error::Attempted)
    );
    assert_eq!(
        replacement[0].as_deref(),
        Some([State::Vacant; 2].as_slice())
    );
    assert_eq!(replacement[1].as_deref(), Some([State::Vacant].as_slice()));
    assert!(existing.as_ref().and_then(|owner| owner.pool(0)).is_some());
    exercise_idle_failures(plan)?;
    Ok(())
}

fn idle_storage()
-> [Option<Vec<wireless_ath12k::rx_link::State>>; wireless_ath12k::dp_idle::MAX_BANKS] {
    use wireless_ath12k::rx_link::State;
    let mut slots = [const { None }; wireless_ath12k::dp_idle::MAX_BANKS];
    slots[0] = Some(vec![State::Vacant; 2]);
    slots[1] = Some(vec![State::Vacant]);
    slots
}

fn exercise_idle_failures(
    plan: impl Fn() -> Result<wireless_ath12k::dp_idle::Plan, wireless_ath12k::dp_idle::Error>,
) -> Result<(), String> {
    use wireless_ath12k::{
        dp_idle::{Error, InitError},
        rx_link::State,
    };
    let mut complete = DpIo::default();
    let mut prepared = wmi_fixture::prepare_idle(check(plan())?, &mut idle_storage())?;
    let _initialized = check(prepared.initialize(&mut complete))?;
    assert!(prepared.pool(0).is_none());
    assert!(matches!(
        prepared.initialize(&mut complete),
        Err(InitError::Invalid(Error::Attempted))
    ));
    let recovery = check(quiescence::fenced(PIPE.boot))?;
    let proof = recovery.quiesced().ok_or("fence")?;
    for failure in 0..complete.trace.len() {
        let mut io = DpIo {
            trace: Vec::new(),
            fail_at: Some(failure),
        };
        let mut slots = idle_storage();
        let mut prepared = wmi_fixture::prepare_idle(check(plan())?, &mut slots)?;
        assert!(slots.iter().all(Option::is_none));
        assert!(matches!(
            prepared.initialize(&mut io),
            Err(InitError::Io("bus"))
        ));
        assert_eq!(io.trace, complete.trace[..failure]);
        assert!(matches!(
            prepared.initialize(&mut io),
            Err(InitError::Invalid(Error::Attempted))
        ));
        for bank in 0..2 {
            assert!(
                prepared
                    .pool(bank)
                    .ok_or("pool")?
                    .states()
                    .iter()
                    .all(|slot| *slot == State::Device)
            );
        }
        check(prepared.retire(proof))?;
        for bank in 0..2 {
            assert!(
                prepared
                    .pool(bank)
                    .ok_or("pool")?
                    .states()
                    .iter()
                    .all(|slot| *slot == State::Vacant)
            );
        }
    }
    Ok(())
}

fn exact_regions<const N: usize>(
    bytes: [u32; N],
    next: &mut u64,
) -> Result<[wireless_ath12k::srng_hw::DmaRegion; N], String> {
    use wireless_ath12k::srng_hw::DmaRegion;
    let mut regions = [check(DmaRegion::new(*next, 4))?; N];
    for (region, bytes) in regions.iter_mut().zip(bytes) {
        *region = check(DmaRegion::new(*next, bytes))?;
        *next += u64::from(bytes).next_multiple_of(4096);
    }
    Ok(regions)
}

#[test]
fn profile_allocation_inventory_matches_every_hardware_plan() -> Result<(), String> {
    use wireless_ath12k::{
        ce_hw::Chip, dp_hw, dp_idle, dp_lmac, dp_resources, qmi_target::DeviceMemory,
        srng_hw::DmaRegion, wmi_init::MemoryProfile,
    };
    let endpoint = Endpoint::new(1).ok_or("endpoint")?;
    let cmem = check(dp_hw::Cmem::new(
        PIPE.boot,
        DeviceMemory {
            start: 0x0010_0000,
            size: 4096,
        },
    ))?;
    assert_eq!(dp_resources::READ_POINTER_BYTES, 828);
    assert_eq!(dp_resources::WRITE_POINTER_BYTES, 188);
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        for profile in [
            MemoryProfile::Default,
            MemoryProfile::Low512,
            MemoryProfile::Low256,
        ] {
            let init = wmi_fixture::profile_plan(PIPE.boot, endpoint, chip, profile)?;
            let layout = check(dp_resources::Layout::new(profile))?;
            assert_eq!(
                layout.coherent_bytes(),
                if profile == MemoryProfile::Default {
                    10_536_444
                } else {
                    7_994_428
                }
            );
            assert_eq!(layout.link_counts, [16384, 16383]);
            assert_eq!(layout.idle, [262_144, 2_097_152, 2_097_024]);
            let mut next = 0x3000_0000;
            let umac = exact_regions(layout.umac, &mut next)?;
            let lmac = exact_regions(layout.lmac, &mut next)?;
            let [write_pointers] = exact_regions([layout.write_pointers], &mut next)?;
            let [idle, first, second] = exact_regions(layout.idle, &mut next)?;
            let lookup = exact_regions(layout.lookup, &mut next)?;
            let memory = dp_hw::Memory {
                rings: umac,
                read_pointers: check(DmaRegion::new(
                    0x1004_0000,
                    dp_resources::READ_POINTER_BYTES,
                ))?,
                msi: wmi_fixture::dp_memory(chip)?.msi,
            };
            let mut io = DpIo::default();
            let hardware =
                wmi_fixture::publish(check(dp_hw::Plan::new(init, cmem, &memory))?, &mut io)?;
            for (ring, region) in hardware.rings().zip(umac) {
                let ring = check(ring)?;
                assert_eq!(ring.ring, region);
                assert_eq!(ring.geometry.words() * 4, region.bytes());
            }
            let lmac = check(dp_lmac::Plan::new(
                &hardware,
                dp_lmac::Memory {
                    rings: lmac,
                    write_pointers,
                },
            ))?;
            for (ring, bytes) in lmac.rings().iter().zip(layout.lmac) {
                assert_eq!(ring.memory.bytes(), bytes);
            }
            let idle = check(dp_idle::Plan::new(&hardware, 0, idle, &[first, second]))?;
            assert_eq!(idle.parameters().geometry.capacity(), 32767);
            assert_eq!(idle.parameters().ring.bytes(), layout.idle[0]);
            check(wireless_ath12k::reo_lookup::Owner::new(
                &hardware,
                lookup,
                vec![None; wireless_ath12k::reo_lookup::SLOTS],
            ))?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LookupWrite {
    Read(u32),
    Register(u32, u32),
    Zero(wireless_ath12k::srng_hw::DmaRegion),
    Entry(wireless_ath12k::srng_hw::DmaRegion, [u32; 2]),
    Barrier,
}

#[derive(Default)]
struct LookupIo {
    control: u32,
    trace: Vec<LookupWrite>,
    fail_at: Option<usize>,
}

impl LookupIo {
    fn record(&mut self, op: LookupWrite) -> Result<(), &'static str> {
        if self.fail_at == Some(self.trace.len()) {
            return Err("bus");
        }
        self.trace.push(op);
        Ok(())
    }
}

impl wireless_ath12k::srng_hw::Io for LookupIo {
    type Error = &'static str;
    fn write32(
        &mut self,
        reg: wireless_ath12k::srng_hw::Register,
        value: u32,
    ) -> Result<(), Self::Error> {
        self.record(LookupWrite::Register(reg.offset, value))?;
        if reg.offset == 0x00a3_807c {
            self.control = value;
        }
        Ok(())
    }
    fn read32(&mut self, reg: wireless_ath12k::srng_hw::Register) -> Result<u32, Self::Error> {
        self.record(LookupWrite::Read(reg.offset))?;
        Ok(self.control)
    }
    fn zero_dma(&mut self, region: wireless_ath12k::srng_hw::DmaRegion) -> Result<(), Self::Error> {
        self.record(LookupWrite::Zero(region))
    }
    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        self.record(LookupWrite::Barrier)
    }
}

impl wireless_ath12k::reo_lookup::Io for LookupIo {
    fn write_entry(
        &mut self,
        region: wireless_ath12k::srng_hw::DmaRegion,
        words: [u32; 2],
    ) -> Result<(), Self::Error> {
        self.record(LookupWrite::Entry(region, words))
    }
}

type LookupOwner =
    wireless_ath12k::reo_lookup::Owner<Vec<Option<wireless_ath12k::reo_lookup::Entry>>>;

fn lookup_regions() -> Result<[wireless_ath12k::srng_hw::DmaRegion; 2], String> {
    use wireless_ath12k::{reo_lookup::TABLE_BYTES, srng_hw::DmaRegion};
    Ok([
        check(DmaRegion::new(0x7200_0000, TABLE_BYTES))?,
        check(DmaRegion::new(0x12_7300_0000, TABLE_BYTES))?,
    ])
}

fn lookup_hardware() -> Result<wireless_ath12k::dp_hw::Initialized, String> {
    wmi_fixture::hardware(wmi_fixture::plan(
        PIPE.boot,
        Endpoint::new(1).ok_or("endpoint")?,
    )?)
}

fn new_lookup(hardware: &wireless_ath12k::dp_hw::Initialized) -> Result<LookupOwner, String> {
    use wireless_ath12k::reo_lookup::{Owner, SLOTS};
    check(Owner::new(hardware, lookup_regions()?, vec![None; SLOTS]))
}

#[test]
fn reo_lookup_bounds_registers_to_allocated_rows_and_faults_on_each_init_operation()
-> Result<(), String> {
    use wireless_ath12k::reo_lookup::{Error, Failure, PEERS, Phase, TABLE_BYTES};
    let hardware = lookup_hardware()?;
    let [link, mld] = lookup_regions()?;
    assert_eq!(TABLE_BYTES, 278_528);
    let mut lookup = new_lookup(&hardware)?;
    let mut io = LookupIo {
        control: 0x8000_00c0,
        ..LookupIo::default()
    };
    assert!(!lookup.matches(&hardware));
    check(lookup.initialize(&mut io))?;
    assert!(lookup.matches(&hardware));
    assert_eq!(
        io.trace,
        [
            LookupWrite::Read(0x00a3_807c),
            LookupWrite::Register(0x00a3_807c, 0x8000_0000),
            LookupWrite::Zero(link),
            LookupWrite::Zero(mld),
            LookupWrite::Barrier,
            LookupWrite::Register(0x00a3_8074, 0x0072_0000),
            LookupWrite::Register(0x00a3_8078, 0x1273_0000),
            LookupWrite::Register(0x00a3_8088, u32::from(PEERS - 1)),
            LookupWrite::Register(0x00a3_807c, 0x8000_00c0),
            LookupWrite::Register(0x00a3_807c, 0x8000_0080)
        ]
    );
    for index in 0..io.trace.len() {
        let mut lookup = new_lookup(&hardware)?;
        let mut failed = LookupIo {
            control: 0x8000_00c0,
            fail_at: Some(index),
            ..LookupIo::default()
        };
        assert_eq!(lookup.initialize(&mut failed), Err(Failure::Io("bus")));
        assert_eq!(lookup.phase(), Phase::Faulted);
        assert!(!lookup.matches(&hardware));
        assert_eq!(failed.trace, io.trace[..index]);
        assert_eq!(
            lookup.initialize(&mut failed),
            Err(Failure::State(Error::State))
        );
    }
    let wrong = check(quiescence::fenced(STALE.boot))?;
    assert_eq!(
        lookup.retire(wrong.quiesced().ok_or("fence")?),
        Err(Error::Boot)
    );
    let retired = check(quiescence::fenced(PIPE.boot))?;
    check(lookup.retire(retired.quiesced().ok_or("fence")?))?;
    assert_eq!(lookup.phase(), Phase::Retired);
    Ok(())
}

fn lookup_queue(
    boot: BootIdentity,
    serial: NonZeroU64,
    peer: wireless_ath12k::reo::Peer,
    tid: wireless_ath12k::reo::Tid,
) -> Result<wireless_ath12k::reo::Queue<()>, String> {
    use wireless_ath12k::reo::{Allocation, AllocationId, Queue};
    Ok(Queue::new(
        check(Allocation::new(
            AllocationId { boot, serial },
            0x12_3456_7800,
            128,
            peer,
            tid,
        ))?,
        (),
    ))
}

#[test]
fn reo_lookup_namespaces_bounds_and_stale_allocation_retirement() -> Result<(), String> {
    use wireless_ath12k::{
        reo::{Peer, Reference, Tid},
        reo_lookup::{Error, Failure, PEERS, TABLE_BYTES},
    };
    let hardware = lookup_hardware()?;
    let mut lookup = new_lookup(&hardware)?;
    let mut io = LookupIo::default();
    check(lookup.initialize(&mut io))?;
    let tid = Tid::NON_QOS;
    let [link, mld] = lookup_regions()?;
    let serial = NonZeroU64::MIN;
    let mut old = lookup_queue(PIPE.boot, serial, Peer::Link(PEERS - 1), tid)?;
    let other = lookup_queue(
        PIPE.boot,
        serial.saturating_add(1),
        Peer::Mld(PEERS - 1),
        tid,
    )?;
    for (queue, table) in [(&old, link), (&other, mld)] {
        io.trace.clear();
        check(lookup.install(queue, &mut io))?;
        assert_eq!(
            io.trace,
            [
                LookupWrite::Entry(
                    check(table.slice(TABLE_BYTES - 8, 8))?,
                    [0x3456_7800, 0x0010_0012]
                ),
                LookupWrite::Barrier,
                LookupWrite::Read(0x00a3_807c),
                LookupWrite::Register(0x00a3_807c, 0xc0),
                LookupWrite::Register(0x00a3_807c, 0x80)
            ]
        );
        assert_eq!(
            check(lookup.reference(queue.allocation().peer(), tid))?,
            Some(Reference::from_allocation(queue.allocation()))
        );
    }
    let replacement = lookup_queue(
        PIPE.boot,
        serial.saturating_add(2),
        old.allocation().peer(),
        tid,
    )?;
    assert_eq!(
        lookup.install(&replacement, &mut io),
        Err(Failure::State(Error::Occupied))
    );
    check(old.detach(0, |allocation| {
        lookup.unlink(allocation, &mut io).map(|_| ())
    }))?;
    check(lookup.install(&replacement, &mut io))?;
    io.trace.clear();
    assert!(!check(lookup.unlink(old.allocation(), &mut io))?);
    assert_eq!(io.trace, [] as [LookupWrite; 0]);
    assert_eq!(
        check(lookup.reference(replacement.allocation().peer(), tid))?,
        Some(Reference::from_allocation(replacement.allocation()))
    );
    let invalid = lookup_queue(PIPE.boot, serial, Peer::Link(PEERS), tid)?;
    assert_eq!(
        lookup.install(&invalid, &mut io),
        Err(Failure::State(Error::Peer))
    );
    let wrong = lookup_queue(STALE.boot, serial, Peer::Link(0), tid)?;
    assert_eq!(
        lookup.install(&wrong, &mut io),
        Err(Failure::State(Error::Boot))
    );
    Ok(())
}

#[test]
fn reo_lookup_partial_updates_fault_admission_and_preserve_queue_retirement() -> Result<(), String>
{
    use wireless_ath12k::{
        reo::{Peer, QueueStageError, State, Tid},
        reo_lookup::{Error, Failure, Phase},
    };
    let hardware = lookup_hardware()?;
    for unlink in [false, true] {
        for fault in 0..5 {
            let mut lookup = new_lookup(&hardware)?;
            let mut io = LookupIo::default();
            check(lookup.initialize(&mut io))?;
            let mut queue = lookup_queue(PIPE.boot, NonZeroU64::MIN, Peer::Link(0), Tid::NON_QOS)?;
            if unlink {
                check(lookup.install(&queue, &mut io))?;
            }
            io.trace.clear();
            io.fail_at = Some(fault);
            if unlink {
                assert!(matches!(
                    queue.detach(0, |allocation| lookup
                        .unlink(allocation, &mut io)
                        .map(|_| ())),
                    Err(QueueStageError::Submit(Failure::Io("bus")))
                ));
            } else {
                assert_eq!(lookup.install(&queue, &mut io), Err(Failure::Io("bus")));
            }
            assert_eq!(queue.state(), State::Live);
            assert_eq!(lookup.phase(), Phase::Faulted);
            assert_eq!(
                lookup.reference(Peer::Link(0), Tid::NON_QOS),
                Err(Error::State)
            );
            assert_eq!(
                lookup.unlink(queue.allocation(), &mut io),
                Err(Failure::State(Error::State))
            );
            assert_eq!(io.trace.len(), fault);
        }
    }
    Ok(())
}

#[test]
fn reo_lookup_rejects_bad_extents_and_unexpected_hardware_disable() -> Result<(), String> {
    use wireless_ath12k::{
        reo::{Peer, Tid},
        reo_lookup::{Error, Failure, Owner, Phase, SLOTS, TABLE_BYTES},
        srng_hw::DmaRegion,
    };
    let hardware = lookup_hardware()?;
    let [link, mld] = lookup_regions()?;
    for wrong in [
        check(DmaRegion::new(link.address() + 4, TABLE_BYTES))?,
        check(DmaRegion::new(link.address(), TABLE_BYTES - 8))?,
        check(DmaRegion::new(0, TABLE_BYTES))?,
    ] {
        assert_eq!(
            Owner::new(&hardware, [wrong, mld], vec![None; SLOTS]).err(),
            Some(Error::Extent)
        );
    }
    assert_eq!(
        Owner::new(&hardware, [link, link], vec![None; SLOTS]).err(),
        Some(Error::Overlap)
    );
    assert_eq!(
        Owner::new(&hardware, [link, mld], vec![None; SLOTS - 1]).err(),
        Some(Error::Extent)
    );
    let mut lookup = new_lookup(&hardware)?;
    let mut io = LookupIo::default();
    check(lookup.initialize(&mut io))?;
    io.control = 0;
    let queue = lookup_queue(PIPE.boot, NonZeroU64::MIN, Peer::Link(0), Tid::NON_QOS)?;
    assert_eq!(
        lookup.install(&queue, &mut io),
        Err(Failure::State(Error::State))
    );
    assert_eq!(lookup.phase(), Phase::Faulted);
    assert!(!lookup.matches(&hardware));
    Ok(())
}

fn vdev_runtime_unprogrammed() -> Result<(Transport, Endpoint), String> {
    vdev_runtime_unprogrammed_on(PIPE.boot, 1)
}
fn vdev_runtime_unprogrammed_on(
    boot: BootIdentity,
    hardware_link: u16,
) -> Result<(Transport, Endpoint), String> {
    let (transport, _) = radio_initialized_on(boot, hardware_link)?;
    vdev_runtime_from(transport)
}

fn vdev_runtime_unprogrammed_with_snapshot_service(
    advertised: bool,
) -> Result<(Transport, Endpoint), String> {
    let (transport, _) = radio_initialized_with_snapshot_service(advertised)?;
    vdev_runtime_from(transport)
}

fn runtime_with_wsi() -> Result<(Transport, Endpoint), String> {
    let (transport, wmi) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let (transport, _) = radio_initialized_with_wsi(transport, wmi, true)?;
    vdev_runtime_from(transport)
}

fn vdev_runtime_unprogrammed_with_ul(manual_ul: bool) -> Result<(Transport, Endpoint), String> {
    let (transport, _) = radio_initialized_with_ul(manual_ul)?;
    vdev_runtime_from(transport)
}

fn vdev_runtime_from(mut transport: Transport) -> Result<(Transport, Endpoint), String> {
    use wireless_ath12k::dp_lmac::Plan;
    assert_eq!(
        transport.allocate_vdev(),
        Err(transport::Error::HttNotReady)
    );
    let init = *transport.radio_ready().ok_or("radio")?.plan();
    let hardware = wmi_fixture::hardware(init)?;
    let rings =
        check(check(Plan::new(&hardware, lmac_memory()?))?.initialize(&mut DpIo::default()))?;
    begin_lmac_with_cookie_tables(&mut transport, &rings, PhyStatus::Enabled)?;
    assert_eq!(
        transport.allocate_vdev(),
        Err(transport::Error::LmacNotReady)
    );
    while let Some(frame) = check(transport.prepare_lmac())? {
        check(transport.published(frame.into_reservation(), None))?;
    }
    Ok((transport, init.endpoint()))
}

fn vdev_runtime() -> Result<(Transport, Endpoint), String> {
    vdev_runtime_with_snapshot_service(false)
}

fn vdev_runtime_with_snapshot_service(advertised: bool) -> Result<(Transport, Endpoint), String> {
    let (transport, endpoint) = vdev_runtime_unprogrammed_with_snapshot_service(advertised)?;
    program_vdev_runtime(transport, endpoint)
}
fn vdev_runtime_on(
    boot: BootIdentity,
    hardware_link: u16,
) -> Result<(Transport, Endpoint), String> {
    let (transport, endpoint) = vdev_runtime_unprogrammed_on(boot, hardware_link)?;
    program_vdev_runtime(transport, endpoint)
}

fn vdev_runtime_with_ul(manual_ul: bool) -> Result<(Transport, Endpoint), String> {
    let (transport, endpoint) = vdev_runtime_unprogrammed_with_ul(manual_ul)?;
    program_vdev_runtime(transport, endpoint)
}

fn program_vdev_runtime(
    mut transport: Transport,
    endpoint: Endpoint,
) -> Result<(Transport, Endpoint), String> {
    use wireless_ath12k::wmi_regulatory::ChannelList;
    let boot = transport.radio_ready().ok_or("radio")?.radio().boot;
    let event = regulatory_fixture::event(endpoint, 0, *b"PL", 0)?;
    check(transport.receive(boot, 2, &event, None))?;
    let revision = transport.regulatory_rules().ok_or("rules")?.revision;
    let host = check(transport.revoke_regulatory(None))?;
    let radio = transport.radio_ready().ok_or("radio")?.radio();
    let channels = [regulatory_fixture::channel(36)];
    let program = check(transport.begin_scan_program(
        host,
        revision,
        wireless_ath12k::regulatory_policy::Policy::MONITOR,
        check(ChannelList::new(radio, &channels))?,
    ))?;
    let mut buffer = [0; 52];
    let frame = check(transport.prepare_scan_batch(&program, &mut buffer))?.ok_or("scan list")?;
    let reservation = frame.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, None))?;
    regulatory_fixture::credits_on(&mut transport, boot, endpoint, credits)?;
    assert!(transport.regulatory_programmed());
    Ok((transport, endpoint))
}

#[path = "support/twt_ingress.rs"]
mod twt_ingress;

#[path = "support/smps_control_integration.rs"]
mod smps_control_integration;

#[path = "support/beacon_owner.rs"]
mod beacon_owner;

#[path = "support/broadcast_ttlm_owner.rs"]
mod broadcast_ttlm_owner;

#[path = "support/mgmt_owner.rs"]
mod mgmt_owner;

#[path = "support/dynamic_link_owner.rs"]
mod dynamic_link_owner;

#[path = "support/ap_removal_owner.rs"]
mod ap_removal_owner;

#[path = "support/key_owner.rs"]
mod key_owner;

#[path = "support/regulatory_owner.rs"]
mod regulatory_fixture;

#[path = "support/ap_power_owner.rs"]
mod ap_power_owner;

const fn vdev_create(target: transport::VifTarget) -> wireless_ath12k::vdev::Command<'static> {
    use wireless_ath12k::{
        vdev::Command,
        wmi_vdev::{Create, Kind, Mbssid, Streams, Subtype},
    };
    Command::Create(Create {
        target,
        kind: Kind::Ap,
        subtype: Subtype::None,
        address: [2, 1, 2, 3, 4, 5],
        streams_2g: Streams { tx: 2, rx: 2 },
        streams_5g: Streams { tx: 2, rx: 2 },
        mbssid: Mbssid {
            flags: 1,
            transmitting_vdev: 0,
        },
        stats_id: None,
        mld: None,
    })
}

const fn vdev_start(target: transport::VifTarget) -> wireless_ath12k::vdev::Command<'static> {
    use wireless_ath12k::{
        vdev::Command,
        wmi_vdev::{Channel, Mbssid, Start, StartKind, Streams},
    };
    Command::Start(Start {
        target,
        kind: StartKind::Initial {
            ssid: b"native",
            hidden: false,
            pmf: true,
            multi_link: None,
        },
        channel: Channel {
            primary_mhz: 5180,
            center_mhz: 5210,
            mode: 18,
            flags: 1 << 17,
            max_power: 24,
            max_reg_power: 30,
            max_antenna_gain: 6,
        },
        beacon_interval: 100,
        dtim_period: 2,
        beacon_tx_rate: 6,
        streams: Streams { tx: 2, rx: 2 },
        he_ops: 0,
        cac_duration_ms: 0,
        regdomain: 0,
        mbssid: Mbssid {
            flags: 1,
            transmitting_vdev: 0,
        },
        punct_bitmap: u32::MAX,
    })
}

fn vdev_packet<const N: usize, T: Copy>(
    frame: transport::CommandFrame<N, T>,
    owner: u32,
) -> Result<Option<ce_owner::HtcSend<u32>>, String> {
    let len = check(u16::try_from(frame.bytes().len()))?;
    Ok(Some(ce_owner::HtcSend {
        buffer: buffer(owner, len)?.ok_or("buffer")?,
        reservation: frame.into_reservation(),
    }))
}

fn vdev_response(
    endpoint: Endpoint,
    id: wireless_ath12k::wmi::MessageId,
    tag: u16,
    words: &[u32],
) -> Result<Vec<u8>, String> {
    let size = check(u16::try_from(words.len() * 4))?;
    let mut payload = id.get().to_le_bytes().to_vec();
    payload.extend_from_slice(&(u32::from(tag) << 16 | u32::from(size)).to_le_bytes());
    for word in words {
        payload.extend_from_slice(&word.to_le_bytes());
    }
    let header = check(wireless_ath12k::htc::Header::tx(
        endpoint,
        payload.len(),
        0,
        false,
    ))?;
    let mut result = header.to_wire().to_vec();
    result.extend_from_slice(&payload);
    Ok(result)
}

#[test]
fn vdev_registry_is_bounded_by_initialized_profile_and_reuse_requires_drain() -> Result<(), String>
{
    use transport::Error;
    use wireless_ath12k::vdev::{self, Command, Phase, State};

    let mut generations = wireless_ath12k::peer::Generations::default();
    let mut stations = [];
    let mut links = [];
    let mut by_link = [None];
    let mut by_mld = [None; wireless_ath12k::peer::MLD_COUNT];
    let mut boots = [None; wireless_ath12k::platform_lifecycle::MAX_DEVICES];
    boots[0] = Some(PIPE.boot);
    let mut peers = check(wireless_ath12k::peer::Registry::new(
        &mut generations,
        boots,
        1,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;
    let (mut pre, _) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    assert_eq!(pre.allocate_vdev(), Err(Error::RadioNotReady));
    let (mut transport, endpoint) = vdev_runtime()?;
    let mut targets = Vec::new();
    for id in 0..9 {
        let target = check(transport.allocate_vdev())?;
        assert_eq!(target.vdev, id);
        assert_eq!(target.radio.firmware_pdev, 42);
        assert_eq!(
            check(transport.vdev_state(target))?,
            State {
                phase: Phase::Vacant,
                busy: false
            }
        );
        targets.push(target);
    }
    assert_eq!(
        transport.allocate_vdev(),
        Err(Error::Vdev(vdev::Error::Full))
    );
    let target = targets[0];
    let create = check(transport.prepare_vdev(vdev_create(target), None))?;
    assert_eq!(
        transport.release_vdev_drained(target, &peers),
        Err(Error::Vdev(vdev::Error::Busy))
    );
    check(transport.published(create.into_reservation(), None))?;
    assert_eq!(
        transport.release_vdev_drained(target, &peers),
        Err(Error::Vdev(vdev::Error::WrongPhase))
    );
    let delete = check(transport.prepare_vdev(Command::Delete(target), Some(&peers)))?;
    let ticket = delete.ticket();
    check(transport.published(delete.into_reservation(), Some(&mut peers)))?;
    assert_eq!(
        transport.allocate_vdev(),
        Err(Error::Vdev(vdev::Error::Full))
    );
    let event = vdev_response(
        endpoint,
        wireless_ath12k::wmi::MessageId::VDEV_DELETED,
        450,
        &[target.vdev],
    )?;
    assert_eq!(
        check(transport.receive(PIPE.boot, 2, &event, None))?,
        transport::Inbound::Vdev {
            receipt: vdev::Receipt {
                ticket,
                completion: vdev::Completion::Deleted
            },
            poll_tx_pipe: HTC_PIPE.pipe
        }
    );
    assert_eq!(
        transport.allocate_vdev(),
        Err(Error::Vdev(vdev::Error::Full))
    );
    check(transport.release_vdev_drained(target, &peers))?;
    let replacement = check(transport.allocate_vdev())?;
    assert_eq!(replacement.vdev, target.vdev);
    assert_ne!(replacement.incarnation, target.incarnation);
    assert_eq!(
        transport.vdev_state(target),
        Err(Error::Vdev(vdev::Error::WrongTarget))
    );
    assert_eq!(
        transport.prepare_vdev(vdev_create(target), None).err(),
        Some(Error::Vdev(vdev::Error::WrongTarget))
    );
    assert_eq!(
        transport.receive(PIPE.boot, 2, &event, None),
        Err(Error::Vdev(vdev::Error::WrongEvent))
    );
    Ok(())
}

#[test]
fn vdev_credit_failure_and_unpublished_cancellation_restore_lane() -> Result<(), String> {
    use transport::Error;
    use wireless_ath12k::vdev::{self, Phase, State};

    let mut generations = wireless_ath12k::peer::Generations::default();
    let mut stations = [];
    let mut links = [];
    let mut by_link = [None];
    let mut by_mld = [None; wireless_ath12k::peer::MLD_COUNT];
    let mut boots = [None; wireless_ath12k::platform_lifecycle::MAX_DEVICES];
    boots[0] = Some(PIPE.boot);
    let peers = check(wireless_ath12k::peer::Registry::new(
        &mut generations,
        boots,
        1,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;

    let (mut transport, endpoint) = vdev_runtime()?;
    let target = check(transport.allocate_vdev())?;
    let available = transport.available(endpoint);
    let raw = wireless_ath12k::wmi_vdev::Simple::Delete.encode(target);
    assert_eq!(
        transport.prepare(endpoint, &raw).err(),
        Some(Error::ControlState)
    );
    assert_eq!(transport.available(endpoint), available);
    let mut credits = Vec::new();
    while transport.available(endpoint) != 0 {
        credits.push(check(transport.prepare(endpoint, &[0]))?);
    }
    assert_eq!(
        transport.prepare_vdev(vdev_create(target), None).err(),
        Some(Error::NoCredits {
            required: 1,
            available: 0
        })
    );
    assert_eq!(
        check(transport.vdev_state(target))?,
        State {
            phase: Phase::Vacant,
            busy: false
        }
    );
    for reservation in credits {
        check(transport.cancel(reservation, None))?;
    }
    let frame = check(transport.prepare_vdev(vdev_create(target), None))?;
    let stale = frame.ticket();
    assert_eq!(
        transport.vdev_timeout(stale),
        Err(Error::Vdev(vdev::Error::NotPublished))
    );
    check(transport.cancel(frame.into_reservation(), None))?;
    let next = check(transport.prepare_vdev(vdev_create(target), None))?;
    assert_ne!(next.ticket(), stale);
    assert_eq!(
        transport.vdev_timeout(stale),
        Err(Error::Vdev(vdev::Error::WrongTicket))
    );
    check(transport.cancel(next.into_reservation(), None))?;
    check(transport.release_vdev_drained(target, &peers))?;
    Ok(())
}

#[test]
fn vdev_batch_doorbell_commits_all_lanes_or_none() -> Result<(), String> {
    use wireless_ath12k::vdev::{Phase, State};
    let (mut transport, endpoint) = vdev_runtime()?;
    let a = check(transport.allocate_vdev())?;
    let b = check(transport.allocate_vdev())?;
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = check(Tx::new(&mut Some((
        initialize(HTC_PIPE)?.tx.ok_or("source")?,
        backend.clone(),
        &mut slots,
    ))))?;
    let mut pending = [
        vdev_packet(check(transport.prepare_vdev(vdev_create(a), None))?, 1)?,
        vdev_packet(check(transport.prepare_vdev(vdev_create(b), None))?, 2)?,
    ];
    let initial_credits = transport.available(endpoint);
    assert_eq!(transport.reserved(endpoint), 2);
    backend.0.borrow_mut().fail_at = Some(1);
    assert_eq!(
        tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert!(pending.iter().all(Option::is_some));
    for target in [a, b] {
        assert_eq!(
            check(transport.vdev_state(target))?,
            State {
                phase: Phase::Vacant,
                busy: true
            }
        );
    }
    assert_eq!(transport.reserved(endpoint), 2);
    assert!(
        !backend
            .0
            .borrow()
            .events
            .iter()
            .any(|event| matches!(event, Event::Head(_)))
    );
    backend.0.borrow_mut().fail_at = None;
    assert_eq!(
        check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
        2
    );
    assert!(pending.iter().all(Option::is_none));
    for target in [a, b] {
        assert_eq!(
            check(transport.vdev_state(target))?,
            State {
                phase: Phase::Created,
                busy: false
            }
        );
    }
    assert_eq!(transport.reserved(endpoint), 0);
    backend.remote(8);
    assert_eq!(check(tx.refresh(HTC_PIPE))?, 2);
    for owner in [1, 2] {
        assert_eq!(
            check(tx.complete(HTC_PIPE))?
                .ok_or("completed")?
                .into_owner(),
            owner
        );
    }
    assert_eq!(transport.available(endpoint), initial_credits);
    Ok(())
}

#[test]
fn vdev_runtime_dispatch_correlates_interleaved_responses_and_faults_on_failure()
-> Result<(), String> {
    use transport::Error;
    use wireless_ath12k::{
        vdev::{self, Completion, Phase, State},
        wmi::MessageId,
    };
    let (mut transport, endpoint) = vdev_runtime()?;
    let a = check(transport.allocate_vdev())?;
    let b = check(transport.allocate_vdev())?;
    for target in [a, b] {
        let frame = check(transport.prepare_vdev(vdev_create(target), None))?;
        check(transport.published(frame.into_reservation(), None))?;
    }
    let first = check(transport.prepare_vdev(vdev_start(a), None))?;
    let second = check(transport.prepare_vdev(vdev_start(b), None))?;
    let ticket_a = first.ticket();
    let ticket_b = second.ticket();
    let success = vdev_response(
        endpoint,
        MessageId::VDEV_STARTED,
        40,
        &[b.vdev, 0, 0, 0, 3, 0, 42, 2, 2, 24],
    )?;
    assert_eq!(
        transport.receive(PIPE.boot, 2, &success, None),
        Err(Error::Vdev(vdev::Error::NotPublished))
    );
    check(transport.published(first.into_reservation(), None))?;
    check(transport.published(second.into_reservation(), None))?;
    assert_eq!(
        transport.receive(STALE.boot, 2, &success, None),
        Err(Error::WrongBoot)
    );
    assert_eq!(
        transport.receive(PIPE.boot, 1, &success, None),
        Err(Error::WrongPipe)
    );
    let wrong = vdev_response(endpoint, MessageId::VDEV_STOPPED, 41, &[b.vdev])?;
    assert_eq!(
        transport.receive(PIPE.boot, 2, &wrong, None),
        Err(Error::Vdev(vdev::Error::WrongEvent))
    );
    assert!(
        matches!(check(transport.receive(PIPE.boot, 2, &success, None))?, transport::Inbound::Vdev { receipt: vdev::Receipt { ticket, completion: Completion::Started(_) }, .. } if ticket == ticket_b)
    );
    assert_eq!(
        check(transport.vdev_state(b))?,
        State {
            phase: Phase::Started,
            busy: false
        }
    );
    assert_eq!(
        check(transport.vdev_state(a))?,
        State {
            phase: Phase::Created,
            busy: true
        }
    );
    assert_eq!(
        transport.receive(PIPE.boot, 2, &success, None),
        Err(Error::Vdev(vdev::Error::WrongEvent))
    );
    let failure = vdev_response(
        endpoint,
        MessageId::VDEV_STARTED,
        40,
        &[a.vdev, 0, 0, 3, 0, 0, 42, 0, 0, 0],
    )?;
    assert!(
        matches!(check(transport.receive(PIPE.boot, 2, &failure, None))?, transport::Inbound::Vdev { receipt: vdev::Receipt { ticket, completion: Completion::StartFailed(_) }, .. } if ticket == ticket_a)
    );
    assert_eq!(
        check(transport.vdev_state(a))?,
        State {
            phase: Phase::Faulted,
            busy: false
        }
    );
    assert_eq!(transport.control_phase(), transport::ControlPhase::Faulted);
    assert_eq!(transport.allocate_vdev(), Err(Error::RadioNotReady));
    Ok(())
}

#[test]
fn exact_vdev_timeout_faults_epoch_and_preserves_other_unpublished_owners() -> Result<(), String> {
    use transport::Error;
    use wireless_ath12k::vdev::{self, Phase};
    let (mut transport, endpoint) = vdev_runtime()?;
    let a = check(transport.allocate_vdev())?;
    let b = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(vdev_create(a), None))?;
    check(transport.published(create.into_reservation(), None))?;
    let start = check(transport.prepare_vdev(vdev_start(a), None))?;
    let ticket = start.ticket();
    check(transport.published(start.into_reservation(), None))?;
    let other = check(transport.prepare_vdev(vdev_create(b), None))?;
    assert_eq!(
        transport.vdev_timeout(other.ticket()),
        Err(Error::Vdev(vdev::Error::NotPublished))
    );
    check(transport.vdev_timeout(ticket))?;
    assert_eq!(check(transport.vdev_state(a))?.phase, Phase::Faulted);
    let before = transport.available(endpoint);
    check(transport.cancel(other.into_reservation(), None))?;
    assert_eq!(transport.available(endpoint), before + 1);
    assert_eq!(transport.reserved(endpoint), 0);
    assert!(!check(transport.vdev_state(b))?.busy);
    Ok(())
}

fn with_peer_registry(
    f: impl FnOnce(&mut wireless_ath12k::peer::Registry<'_>) -> Result<(), String>,
) -> Result<(), String> {
    use wireless_ath12k::peer::{Generations, LinkSlot, MLD_COUNT, Registry, StationSlot};
    use wireless_ath12k::platform_lifecycle::MAX_DEVICES;
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 4];
    let mut links = [LinkSlot::default(); 4];
    let mut by_link = [None; 64];
    let mut by_mld = [None; MLD_COUNT];
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(PIPE.boot);
    let mut peers = check(Registry::new(
        &mut generations,
        boots,
        64,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;
    f(&mut peers)
}

fn reserve_link(
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    vif: transport::VifTarget,
    address: [u8; 6],
) -> Result<wireless_ath12k::peer::LinkId, String> {
    use wireless_ath12k::peer::{LinkSpec, Mode};
    let station = check(peers.create_station(address, Mode::Single))?;
    check(peers.create_link(
        station,
        LinkSpec {
            device: 0,
            pdev: 0,
            hardware_link: 0,
            logical_link: 0,
            ieee_link: 0,
            vif,
            address,
        },
    ))
}

fn peer_map(vif: transport::VifTarget, id: u8, address: [u8; 6]) -> Result<[u8; 12], String> {
    let mut bytes = [0; 12];
    bytes[..4].copy_from_slice(&[3, check(u8::try_from(vif.vdev))?, id, 0]);
    bytes[4..10].copy_from_slice(&address);
    Ok(bytes)
}

fn peer_create_packet(
    transport: &mut transport::Transport,
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    link: wireless_ath12k::peer::LinkId,
    kind: wireless_ath12k::wmi_peer::Kind,
    owner: u32,
) -> Result<Option<ce_owner::HtcSend<u32>>, String> {
    let frame = check(transport.prepare_peer(
        peers,
        wireless_ath12k::peer::Command::Create { link, kind },
        &mut [0; wireless_ath12k::wmi_assoc::MAX_BYTES],
    ))?;
    peer_packet(frame, owner)
}

fn peer_packet(
    frame: transport::PeerFrame,
    owner: u32,
) -> Result<Option<ce_owner::HtcSend<u32>>, String> {
    let len = check(u16::try_from(frame.bytes() + 8))?;
    Ok(Some(ce_owner::HtcSend {
        buffer: buffer(owner, len)?.ok_or("buffer")?,
        reservation: frame.into_reservation(),
    }))
}

#[test]
fn peer_batch_commit_and_ingress_share_the_group_owner() -> Result<(), String> {
    use wireless_ath12k::{
        peer::{self, Phase, Receipt},
        wmi_peer::Kind,
    };
    with_peer_registry(|peers| {
        let (mut transport, endpoint) = vdev_runtime()?;
        let vif = check(transport.allocate_vdev())?;
        let create = check(transport.prepare_vdev(vdev_create(vif), Some(peers)))?;
        check(transport.published(create.into_reservation(), Some(peers)))?;
        let a = [2, 0, 0, 0, 0, 1];
        let b = [2, 0, 0, 0, 0, 2];
        let first = reserve_link(peers, vif, a)?;
        let second = reserve_link(peers, vif, b)?;
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots,
        ))))?;
        let mut pending = [
            peer_create_packet(&mut transport, peers, first, Kind::Default, 1)?,
            peer_create_packet(&mut transport, peers, second, Kind::Bss, 2)?,
        ];
        assert_eq!(transport.reserved(endpoint), 2);
        assert_eq!(
            transport.receive(PIPE.boot, 5, &peer_map(vif, 11, a)?, Some(peers)),
            Err(transport::Error::Peer(peer::Error::WrongPhase))
        );
        assert_eq!(
            tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
            Err(IoError::Owner(ce_owner::Error::Transport(
                transport::Error::PeerRegistryRequired
            )))
        );
        backend.0.borrow_mut().fail_at = Some(1);
        assert_eq!(
            tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, Some(peers)),
            Err(IoError::Io("write"))
        );
        for link in [first, second] {
            assert_eq!(peers.phase(link), Ok(Phase::Reserved));
        }
        assert_eq!(transport.reserved(endpoint), 2);
        assert!(pending.iter().all(Option::is_some));
        assert!(
            !backend
                .0
                .borrow()
                .events
                .iter()
                .any(|e| matches!(e, Event::Head(_)))
        );
        backend.0.borrow_mut().fail_at = None;
        assert_eq!(
            check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, Some(peers)))?,
            2
        );
        assert_eq!(transport.reserved(endpoint), 0);
        for link in [first, second] {
            assert_eq!(peers.phase(link), Ok(Phase::Creating));
        }
        for (link, id, address) in [(first, 11, a), (second, 12, b)] {
            assert_eq!(
                check(transport.receive(PIPE.boot, 5, &peer_map(vif, id, address)?, Some(peers)))?,
                transport::Inbound::Peer {
                    receipt: Receipt::Mapped(link),
                    poll_tx_pipe: None
                }
            );
            assert_eq!(peers.phase(link), Ok(Phase::Mapped));
        }
        backend.remote(8);
        assert_eq!(check(tx.refresh(HTC_PIPE))?, 2);
        for owner in [1, 2] {
            assert_eq!(
                check(tx.complete(HTC_PIPE))?
                    .ok_or("completion")?
                    .into_owner(),
                owner
            );
        }
        Ok(())
    })
}

fn exhaust_peer_credits(
    transport: &mut transport::Transport,
    endpoint: wireless_ath12k::htc::Endpoint,
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    request: wireless_ath12k::peer::Command<'_>,
) -> Result<(), String> {
    let mut credits = Vec::new();
    while transport.available(endpoint) != 0 {
        credits.push(check(transport.prepare(endpoint, &[0]))?);
    }
    assert!(matches!(
        transport
            .prepare_peer(
                peers,
                request,
                &mut [0; wireless_ath12k::wmi_assoc::MAX_BYTES]
            )
            .err(),
        Some(transport::Error::NoCredits { .. })
    ));
    for reservation in credits {
        check(transport.cancel(reservation, Some(peers)))?;
    }
    Ok(())
}

fn check_late_peer_blocks_delete(
    transport: &mut transport::Transport,
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    vif: transport::VifTarget,
) -> Result<(), String> {
    let del =
        check(transport.prepare_vdev(wireless_ath12k::vdev::Command::Delete(vif), Some(peers)))?;
    // A newly retained dependent owner invalidates the previously prepared delete.
    let late = reserve_link(peers, vif, [2, 0, 0, 0, 0, 3])?;
    let error = transport
        .published(del.into_reservation(), Some(peers))
        .err()
        .ok_or("dependency")?;
    assert_eq!(error.reason, transport::Error::DependentPeers);
    check(peers.retire_link_drained(late))?;
    check(transport.published(error.reservation, Some(peers)))?;
    Ok(())
}

#[test]
fn peer_credit_rollback_and_dual_acknowledgements_fence_vdev_reuse() -> Result<(), String> {
    use wireless_ath12k::{
        peer::{self, Command, Phase, Receipt},
        wmi::MessageId,
        wmi_peer::Kind,
    };
    with_peer_registry(|peers| {
        let (mut transport, endpoint) = vdev_runtime()?;
        let vif = check(transport.allocate_vdev())?;
        let mut scratch = [0; wireless_ath12k::wmi_assoc::MAX_BYTES];
        let a = [2, 0, 0, 0, 0, 1];
        let link = reserve_link(peers, vif, a)?;
        let request = Command::Create {
            link,
            kind: Kind::Default,
        };
        assert_eq!(
            transport.prepare_peer(peers, request, &mut scratch).err(),
            Some(transport::Error::Vdev(
                wireless_ath12k::vdev::Error::WrongPhase
            ))
        );
        let create = check(transport.prepare_vdev(vdev_create(vif), Some(peers)))?;
        check(transport.published(create.into_reservation(), Some(peers)))?;
        assert!(
            transport
                .prepare_peer(peers, request, &mut scratch[..1])
                .is_err()
        );
        assert!(!check(peers.snapshot(link))?.busy);
        exhaust_peer_credits(&mut transport, endpoint, peers, request)?;
        let frame = check(transport.prepare_peer(peers, request, &mut scratch))?;
        let first = frame.ticket();
        let error = transport
            .cancel(frame.into_reservation(), None)
            .err()
            .ok_or("registry required")?;
        assert_eq!(error.reason, transport::Error::PeerRegistryRequired);
        check(transport.cancel(error.reservation, Some(peers)))?;
        let frame = check(transport.prepare_peer(peers, request, &mut scratch))?;
        assert_ne!(frame.ticket(), first);
        let ticket = frame.ticket();
        assert_eq!(
            transport.peer_timeout(peers, first),
            Err(transport::Error::Peer(peer::Error::WrongOperation))
        );
        check(transport.published(frame.into_reservation(), Some(peers)))?;
        check(transport.receive(PIPE.boot, 5, &peer_map(vif, 11, a)?, Some(peers)))?;
        assert_eq!(
            transport.peer_timeout(peers, ticket),
            Err(transport::Error::Peer(peer::Error::WrongOperation))
        );
        check(peers.activate(link))?;
        assert_eq!(
            transport
                .prepare_vdev(wireless_ath12k::vdev::Command::Delete(vif), Some(peers))
                .err(),
            Some(transport::Error::DependentPeers)
        );
        check(peers.begin_delete(link))?;
        let del = check(transport.prepare_peer(peers, Command::Delete(link), &mut scratch))?;
        check(transport.published(del.into_reservation(), Some(peers)))?;
        let deleted = vdev_response(
            endpoint,
            MessageId::PEER_DELETED,
            451,
            &[vif.vdev, 2, 0x0100],
        )?;
        assert_eq!(
            check(transport.receive(PIPE.boot, 2, &deleted, Some(peers)))?,
            transport::Inbound::Peer {
                receipt: Receipt::Deleted(link),
                poll_tx_pipe: Some(HTC_PIPE.pipe)
            }
        );
        assert_eq!(peers.phase(link), Ok(Phase::Deleting));
        assert_eq!(
            peers.retire_link_drained(link),
            Err(peer::Error::WrongPhase)
        );
        assert_eq!(
            transport
                .prepare_vdev(wireless_ath12k::vdev::Command::Delete(vif), Some(peers))
                .err(),
            Some(transport::Error::DependentPeers)
        );
        assert_eq!(
            check(transport.receive(PIPE.boot, 5, &[4, 0, 11, 0], Some(peers)))?,
            transport::Inbound::Peer {
                receipt: Receipt::Unmapped(peer::Unmap {
                    link,
                    recovery_required: false
                }),
                poll_tx_pipe: None
            }
        );
        check(peers.retire_link_drained(link))?;
        check_late_peer_blocks_delete(&mut transport, peers, vif)?;
        Ok(())
    })
}

#[test]
fn unexpected_peer_unmap_or_exact_timeout_faults_the_producer() -> Result<(), String> {
    use wireless_ath12k::{
        peer::{self, Command, Phase, Receipt},
        wmi_peer::Kind,
    };
    for mapped in [false, true] {
        with_peer_registry(|peers| {
            let (mut transport, _) = vdev_runtime()?;
            let vif = check(transport.allocate_vdev())?;
            let create = check(transport.prepare_vdev(vdev_create(vif), Some(peers)))?;
            check(transport.published(create.into_reservation(), Some(peers)))?;
            let a = [2, 0, 0, 0, 0, 1];
            let link = reserve_link(peers, vif, a)?;
            let create = check(transport.prepare_peer(
                peers,
                Command::Create {
                    link,
                    kind: Kind::Default,
                },
                &mut [0; wireless_ath12k::wmi_assoc::MAX_BYTES],
            ))?;
            let ticket = create.ticket();
            check(transport.published(create.into_reservation(), Some(peers)))?;
            if mapped {
                check(transport.receive(PIPE.boot, 5, &peer_map(vif, 11, a)?, Some(peers)))?;
                check(peers.activate(link))?;
                assert_eq!(
                    check(transport.receive(PIPE.boot, 5, &[4, 0, 11, 0], Some(peers)))?,
                    transport::Inbound::Peer {
                        receipt: Receipt::Unmapped(peer::Unmap {
                            link,
                            recovery_required: true
                        }),
                        poll_tx_pipe: None
                    }
                );
            } else {
                check(transport.peer_timeout(peers, ticket))?;
            }
            assert_eq!(transport.control_phase(), transport::ControlPhase::Faulted);
            assert_eq!(peers.phase(link), Ok(Phase::Faulted));
            assert_eq!(
                peers.retire_link_drained(link),
                Err(peer::Error::WrongPhase)
            );
            Ok(())
        })?;
    }
    Ok(())
}

fn mapped_association_peer(
    transport: &mut Transport,
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    vif: wireless_ath12k::transport::VifTarget,
) -> Result<wireless_ath12k::peer::LinkId, String> {
    use wireless_ath12k::{peer::Command, wmi_peer::Kind};
    let address = [2, 0, 0, 0, 0, 1];
    let link = reserve_link(peers, vif, address)?;
    let create = check(transport.prepare_peer(
        peers,
        Command::Create {
            link,
            kind: Kind::Default,
        },
        &mut [0; wireless_ath12k::wmi_assoc::MAX_BYTES],
    ))?;
    check(transport.published(create.into_reservation(), Some(peers)))?;
    check(transport.receive(PIPE.boot, 5, &peer_map(vif, 11, address)?, Some(peers)))?;
    Ok(link)
}

#[test]
fn peer_association_confirmation_is_owned_by_ce_publication() -> Result<(), String> {
    use wireless_ath12k::{
        peer::{self, Command, Phase, Receipt},
        wmi::{Header, MessageId},
        wmi_assoc::Association,
    };
    with_peer_registry(|peers| {
        let (mut transport, endpoint) = vdev_runtime()?;
        let vif = check(transport.allocate_vdev())?;
        let create = check(transport.prepare_vdev(vdev_create(vif), Some(peers)))?;
        check(transport.published(create.into_reservation(), Some(peers)))?;
        let link = mapped_association_peer(&mut transport, peers, vif)?;
        let parameters = Association {
            nss: 2,
            new_assoc: true,
            legacy_rates: &[2, 4, 11, 22],
            ..Association::default()
        };
        let request = Command::Associate {
            link,
            parameters: &parameters,
        };
        assert_eq!(
            transport
                .prepare(
                    endpoint,
                    &Header {
                        id: MessageId::PEER_ASSOC,
                        upper: 0
                    }
                    .to_wire()
                )
                .err(),
            Some(transport::Error::ControlState)
        );
        let confirmation = vdev_response(
            endpoint,
            MessageId::PEER_ASSOCIATED,
            434,
            &[vif.vdev, 2, 0x0100],
        )?;
        let mut scratch = [0; wireless_ath12k::wmi_assoc::MAX_BYTES];
        let frame = check(transport.prepare_peer(peers, request, &mut scratch))?;
        let ticket = frame.ticket();
        assert_eq!(
            scratch.get(..4),
            Some(MessageId::PEER_ASSOC.get().to_le_bytes().as_slice())
        );
        assert_eq!(
            transport.receive(PIPE.boot, 2, &confirmation, Some(peers)),
            Err(transport::Error::Peer(peer::Error::WrongOperation))
        );
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots,
        ))))?;
        let mut pending = [peer_packet(frame, 1)?];
        let credits = transport.reserved(endpoint);
        assert!(credits > 0);
        backend.0.borrow_mut().fail_at = Some(0);
        assert_eq!(
            tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, Some(peers)),
            Err(IoError::Io("write"))
        );
        assert_eq!(transport.reserved(endpoint), credits);
        assert_eq!(
            transport.receive(PIPE.boot, 2, &confirmation, Some(peers)),
            Err(transport::Error::Peer(peer::Error::WrongOperation))
        );
        assert_eq!(peers.phase(link), Ok(Phase::Mapped));
        backend.0.borrow_mut().fail_at = None;
        assert_eq!(
            check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, Some(peers)))?,
            1
        );
        assert_eq!(transport.reserved(endpoint), 0);
        assert_eq!(
            check(transport.receive(PIPE.boot, 2, &confirmation, Some(peers)))?,
            transport::Inbound::Peer {
                receipt: Receipt::Associated(ticket),
                poll_tx_pipe: Some(HTC_PIPE.pipe)
            }
        );
        assert_eq!(peers.associated(link), Ok(true));
        assert_eq!(
            transport.peer_timeout(peers, ticket),
            Err(transport::Error::Peer(peer::Error::WrongOperation))
        );
        check(peers.activate(link))?;
        Ok(())
    })
}

// Exercise the actual Ready parser and acknowledged INIT plan, rather than
// manufacturing a Member with unqualified capacity.
fn ready_peer_member(
    boot: BootIdentity,
    profile: wireless_ath12k::wmi_init::MemoryProfile,
    peers: u32,
) -> Result<wireless_ath12k::peer::Member, String> {
    let (mut transport, endpoint) = htc_transport(boot, HTC_PIPE.pipe)?;
    let plan = wmi_fixture::live_plan(&mut transport, boot, endpoint, profile)?;
    let hardware = wmi_fixture::hardware(plan)?;
    let mut slots = [wireless_ath12k::rx_link::State::Vacant; 2];
    let idle = wmi_fixture::idle(&hardware, &mut slots)?;
    let lookup = wmi_fixture::lookup(&hardware)?;
    let cookies = programmed_cookies(&hardware)?;
    let init = check(transport.prepare_init(&hardware, &idle, &lookup, &cookies))?;
    check(transport.published(init.into_reservation(), None))?;
    check(transport.receive(
        boot,
        2,
        &wmi_fixture::ready_with_peers(endpoint, 0, peers)?,
        None,
    ))?;
    check(wireless_ath12k::peer::Member::from_ready(
        &transport.radio_ready().ok_or("ready")?,
    ))
}

mod group_registry {
    use super::{PIPE, check, ready_peer_member};
    use core::num::{NonZeroU16, NonZeroU64};
    use wireless_ath12k::{
        htt::PeerMap,
        peer::{
            self, Capacity, Group, LinkId, LinkSlot, LinkSpec, MLD_COUNT, Member, Mode, Registry,
            StationId, StationSlot, Storage,
        },
        platform_lifecycle::{
            self, DevicesDrained, GroupDrained, Inventory, MAX_DEVICES, Ops, Phase, Quiesced,
            Recovery, Shutdown,
        },
        rx_route::Origin,
        transport::{BootIdentity, Radio, VifTarget},
        wmi_init::MemoryProfile,
        wmi_peer::Kind,
    };
    type Buffers = Storage<Vec<StationSlot>, Vec<LinkSlot>, Vec<Option<NonZeroU16>>>;
    type Owner = Group<Vec<StationSlot>, Vec<LinkSlot>, Vec<Option<NonZeroU16>>>;
    const B: BootIdentity = BootIdentity {
        device: NonZeroU64::MIN.saturating_add(5),
        ..PIPE.boot
    };
    const fn next(boot: BootIdentity) -> BootIdentity {
        BootIdentity {
            generation: boot.generation.saturating_add(1),
            ..boot
        }
    }
    fn inventory(a: BootIdentity, b: BootIdentity) -> Result<Inventory, String> {
        let mut boots = [None; MAX_DEVICES];
        boots[0] = Some(a);
        boots[2] = Some(b);
        check(Inventory::new(&boots))
    }
    fn members(
        a: BootIdentity,
        b: BootIdentity,
        budgets: [u32; 2],
    ) -> Result<[Option<Member>; MAX_DEVICES], String> {
        let mut members = [None; MAX_DEVICES];
        members[0] = Some(ready_peer_member(a, MemoryProfile::Low256, budgets[0])?);
        members[2] = Some(ready_peer_member(b, MemoryProfile::Default, budgets[1])?);
        Ok(members)
    }
    fn allocate(capacity: Capacity) -> Buffers {
        Storage::new(
            vec![StationSlot::default(); capacity.peers],
            vec![LinkSlot::default(); capacity.peers],
            vec![None; capacity.lookup_entries()],
        )
    }
    struct Fences;
    impl Ops for Fences {
        type Error = String;
        fn shutdown_group(
            &mut self,
            _: &wireless_ath12k::platform_lifecycle::Inventory,
            _: wireless_ath12k::platform_lifecycle::GroupShutdown,
        ) -> Result<(), Self::Error> {
            Ok(())
        }
        fn shutdown(&mut self, _: BootIdentity, _: Shutdown) -> Result<(), String> {
            Ok(())
        }
        fn drain(&mut self, _: BootIdentity, _: &Quiesced) -> Result<(), String> {
            Ok(())
        }
        fn join_producers(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
        fn join_group_callbacks(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
        fn drain_group(&mut self, _: &DevicesDrained<'_>) -> Result<(), String> {
            Ok(())
        }
        fn release(&mut self, _: BootIdentity, _: &GroupDrained<'_>) -> Result<(), String> {
            Ok(())
        }
    }
    struct GroupOps<'a> {
        owner: &'a mut Owner,
        released: usize,
    }

    impl Ops for GroupOps<'_> {
        type Error = peer::Error;
        fn shutdown_group(
            &mut self,
            _: &wireless_ath12k::platform_lifecycle::Inventory,
            _: wireless_ath12k::platform_lifecycle::GroupShutdown,
        ) -> Result<(), Self::Error> {
            Ok(())
        }
        fn shutdown(&mut self, _: BootIdentity, _: Shutdown) -> Result<(), Self::Error> {
            Ok(())
        }
        fn drain(&mut self, _: BootIdentity, _: &Quiesced) -> Result<(), Self::Error> {
            Ok(())
        }
        fn join_producers(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
        fn join_group_callbacks(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
        fn drain_group(&mut self, proof: &DevicesDrained<'_>) -> Result<(), Self::Error> {
            self.owner.retire(proof)
        }
        fn release(
            &mut self,
            boot: BootIdentity,
            proof: &GroupDrained<'_>,
        ) -> Result<(), Self::Error> {
            assert!(proof.quiesced().contains(boot));
            assert!(self.owner.registry().is_none());
            self.released += 1;
            Ok(())
        }
    }

    #[test]
    fn recovery_cannot_release_resources_while_a_shared_peer_owner_survives() -> Result<(), String>
    {
        let inventory = inventory(PIPE.boot, B)?;
        let mut group = Owner::new(&inventory);
        let ready = members(PIPE.boot, B, [1, 1])?;
        let capacity = check(group.allocation_required(&ready))?.ok_or("allocation")?;
        check(group.install(&ready, &mut Some(allocate(capacity))))?;
        let (station, link) = register(
            &mut group.registry().ok_or("registry")?,
            spec(PIPE.boot, 0, 1),
        )?;
        let mut recovery = drained(&inventory)?;
        let mut ops = GroupOps {
            owner: &mut group,
            released: 0,
        };
        let failure = recovery
            .advance(&mut ops)
            .err()
            .ok_or("premature retirement")?;
        assert_eq!(
            failure.step,
            platform_lifecycle::Progress::Group {
                phase: Phase::DrainGroup
            }
        );
        assert_eq!(failure.reason, peer::Error::Busy);
        assert_eq!(recovery.phase(), Phase::DrainGroup);
        assert_eq!(ops.released, 0);
        assert!(recovery.restart().is_err());
        let proof = recovery.devices_drained().ok_or("device drain proof")?;
        retire(ops.owner, proof.quiesced(), &[(station, link)])?;
        assert_eq!(
            check(recovery.advance(&mut ops))?,
            Some(platform_lifecycle::Progress::Group {
                phase: Phase::DrainGroup
            })
        );
        assert_eq!(ops.released, 0);
        while recovery.phase() != Phase::Retired {
            check(recovery.advance(&mut ops))?;
        }
        assert_eq!(ops.released, 2);
        let restart = check(recovery.restart())?;
        check(ops.owner.begin_restart(&restart))?;
        assert!(!ops.owner.contains(PIPE.boot));
        assert!(ops.owner.contains(next(PIPE.boot)));
        assert_eq!(
            ops.owner.begin_restart(&restart),
            Err(peer::Error::WrongPhase)
        );
        Ok(())
    }

    fn drained(inventory: &Inventory) -> Result<Recovery, String> {
        let mut recovery = Recovery::new(inventory);
        while recovery.devices_drained().is_none() {
            check(recovery.advance(&mut Fences))?;
        }
        Ok(recovery)
    }

    fn finish(recovery: &mut Recovery) -> Result<platform_lifecycle::Restart, String> {
        while recovery.phase() != Phase::Retired {
            check(recovery.advance(&mut Fences))?;
        }
        check(recovery.restart())
    }
    const fn spec(boot: BootIdentity, device: u8, ordinal: u8) -> LinkSpec {
        LinkSpec {
            device,
            pdev: 0,
            hardware_link: device,
            logical_link: 0,
            ieee_link: 0,
            vif: VifTarget {
                radio: Radio {
                    boot,
                    firmware_pdev: 42,
                },
                vdev: 0,
                incarnation: NonZeroU64::MIN,
            },
            address: [2, 0, 0, 0, device, ordinal],
        }
    }
    fn register(table: &mut Registry<'_>, spec: LinkSpec) -> Result<(StationId, LinkId), String> {
        let station = check(table.create_station(spec.address, Mode::Single))?;
        let link = check(table.create_link(station, spec))?;
        let command = check(table.prepare_create(link, Kind::Default, &mut [0; 36]))?;
        check(table.publication(command.ticket()))?.commit();
        Ok((station, link))
    }
    fn map(
        table: &mut Registry<'_>,
        spec: LinkSpec,
        link: LinkId,
        peer: u16,
    ) -> Result<(), String> {
        let event = PeerMap {
            vdev: 0,
            peer,
            address: spec.address,
            hardware: None,
        };
        assert_eq!(
            table.map_link(spec.device, spec.vif.radio.boot, event),
            Ok(link)
        );
        check(table.activate(link))?;
        let origin = Origin {
            device: spec.device,
            boot: spec.vif.radio.boot,
            link: Some(spec.hardware_link),
            pdev: Some(spec.pdev),
        };
        assert_eq!(check(table.resolve(origin, peer))?.link, link);
        Ok(())
    }
    fn retire(
        group: &mut Owner,
        proof: &Quiesced,
        entries: &[(StationId, LinkId)],
    ) -> Result<(), String> {
        let mut table = group.registry().ok_or("registry")?;
        for (station, link) in entries {
            check(table.begin_station_delete(*station))?;
            check(table.retire_link_after_reset(*link, proof))?;
            check(table.retire_station_quiesced(*station))?;
        }
        Ok(())
    }

    #[test]
    fn physical_inventory_and_ready_budget_are_validated() -> Result<(), String> {
        let mut boots = [None; MAX_DEVICES];
        assert_eq!(
            Inventory::new(&boots),
            Err(platform_lifecycle::Error::Inventory)
        );
        boots[0] = Some(PIPE.boot);
        boots[2] = Some(next(PIPE.boot));
        assert_eq!(
            Inventory::new(&boots),
            Err(platform_lifecycle::Error::DuplicateDevice)
        );
        let inventory = inventory(PIPE.boot, B)?;
        let mut group = Owner::new(&inventory);
        assert!(group.contains(PIPE.boot));
        assert!(!group.contains(next(PIPE.boot)));
        assert!(group.registry().is_none());
        let ready = members(PIPE.boot, B, [2, 1000])?;
        let mut missing = ready;
        missing[2] = None;
        assert_eq!(
            group.allocation_required(&missing),
            Err(peer::Error::WrongBoot)
        );
        let capacity = check(group.allocation_required(&ready))?.ok_or("allocation")?;
        assert_eq!(capacity.peers, 275);
        assert_eq!(capacity.indices, 4096);
        assert_eq!(capacity.lookup_entries(), 4096 + MLD_COUNT);
        let mut invalid = Some(Storage::new(vec![], vec![], vec![]));
        assert_eq!(
            group.install(&ready, &mut invalid),
            Err(peer::Error::InvalidLayout)
        );
        assert!(invalid.is_some());
        assert!(group.registry().is_none());
        let mut allocation = Some(allocate(capacity));
        check(group.install(&ready, &mut allocation))?;
        assert!(allocation.is_none());
        assert_eq!(
            group.install(&ready, &mut allocation),
            Err(peer::Error::WrongPhase)
        );
        assert!(ready_peer_member(PIPE.boot, MemoryProfile::Default, 0).is_err());
        Ok(())
    }

    #[test]
    fn all_radios_share_live_state_and_each_has_its_own_budget() -> Result<(), String> {
        let mut group = Owner::new(&inventory(PIPE.boot, B)?);
        let ready = members(PIPE.boot, B, [2, 3])?;
        let capacity = check(group.allocation_required(&ready))?.ok_or("allocation")?;
        check(group.install(&ready, &mut Some(allocate(capacity))))?;
        let a = spec(PIPE.boot, 0, 1);
        let a2 = spec(PIPE.boot, 0, 2);
        let b = spec(B, 2, 1);
        let (s0, l0) = register(&mut group.registry().ok_or("registry")?, a)?;
        let (s1, l1) = register(&mut group.registry().ok_or("registry")?, a2)?;
        let (s2, l2) = register(&mut group.registry().ok_or("registry")?, b)?;
        let mut table = group.registry().ok_or("registry")?;
        let overflow = spec(PIPE.boot, 0, 3);
        let station = check(table.create_station(overflow.address, Mode::Single))?;
        assert_eq!(table.create_link(station, overflow), Err(peer::Error::Full));
        check(table.begin_station_delete(station))?;
        check(table.retire_station_quiesced(station))?;
        let out_of_range = PeerMap {
            vdev: 0,
            peer: 2048,
            address: a.address,
            hardware: None,
        };
        assert_eq!(
            table.map_link(0, PIPE.boot, out_of_range),
            Err(peer::Error::InvalidPeer)
        );
        map(&mut table, a, l0, 2047)?;
        map(&mut table, a2, l1, 42)?;
        map(&mut table, b, l2, 2047)?;
        let mut incomplete_slots = [None; MAX_DEVICES];
        incomplete_slots[0] = Some(PIPE.boot);
        let mut incomplete = drained(&check(Inventory::new(&incomplete_slots))?)?;
        assert_eq!(
            group.retire(&incomplete.devices_drained().ok_or("proof")?),
            Err(peer::Error::WrongBoot)
        );
        let mut recovery = drained(&inventory(PIPE.boot, B)?)?;
        let proof = recovery.devices_drained().ok_or("proof")?;
        assert_eq!(group.retire(&proof), Err(peer::Error::Busy));
        retire(
            &mut group,
            proof.quiesced(),
            &[(s0, l0), (s1, l1), (s2, l2)],
        )?;
        check(group.retire(&proof))?;
        assert!(group.registry().is_none());
        assert!(!group.contains(PIPE.boot));
        assert_eq!(
            group.begin_restart(&finish(&mut incomplete)?),
            Err(peer::Error::WrongBoot)
        );
        assert!(recovery.restart().is_err());
        let a_new = next(PIPE.boot);
        let b_new = next(B);
        check(group.begin_restart(&finish(&mut recovery)?))?;
        assert!(group.contains(a_new));
        assert!(group.registry().is_none());
        let smaller = members(a_new, b_new, [1, 1])?;
        assert_eq!(group.allocation_required(&smaller), Ok(None));
        check(group.install(&smaller, &mut None))?;
        let (new_station, new_link) =
            register(&mut group.registry().ok_or("registry")?, spec(a_new, 0, 1))?;
        assert!(new_station.generation() > s2.generation());
        assert!(new_link.generation() > l2.generation());
        assert_eq!(
            group.registry().ok_or("registry")?.phase(l0),
            Err(peer::Error::UnknownLink)
        );
        Ok(())
    }

    #[test]
    fn failed_initial_boot_and_larger_profile_replacement_keep_generation_authority()
    -> Result<(), String> {
        let mut group = Owner::new(&inventory(PIPE.boot, B)?);
        let mut failed = drained(&inventory(PIPE.boot, B)?)?;
        check(group.retire(&failed.devices_drained().ok_or("proof")?))?;
        let a = next(PIPE.boot);
        let b = next(B);
        check(group.begin_restart(&finish(&mut failed)?))?;
        let ready = members(a, b, [1, 1])?;
        let capacity = check(group.allocation_required(&ready))?.ok_or("allocation")?;
        check(group.install(&ready, &mut Some(allocate(capacity))))?;
        let (station, link) = register(&mut group.registry().ok_or("registry")?, spec(a, 0, 1))?;
        let mut recovery = drained(&inventory(a, b)?)?;
        let proof = recovery.devices_drained().ok_or("proof")?;
        retire(&mut group, proof.quiesced(), &[(station, link)])?;
        check(group.retire(&proof))?;
        let a = next(a);
        let b = next(b);
        check(group.begin_restart(&finish(&mut recovery)?))?;
        let larger = members(a, b, [137, 273])?;
        let capacity = check(group.allocation_required(&larger))?.ok_or("allocation")?;
        assert_eq!(capacity.peers, 410);
        assert_eq!(
            group.install(&larger, &mut None),
            Err(peer::Error::InvalidLayout)
        );
        let mut replacement = Some(allocate(capacity));
        check(group.install(&larger, &mut replacement))?;
        assert!(replacement.is_some());
        let (new_station, new_link) =
            register(&mut group.registry().ok_or("registry")?, spec(a, 0, 1))?;
        assert!(new_station.generation() > station.generation());
        assert!(new_link.generation() > link.generation());
        Ok(())
    }
}

#[test]
fn live_wmi_discovery_seals_exact_plan_and_rejects_replacement() -> Result<(), String> {
    use wireless_ath12k::{
        ce_hw::Chip,
        wmi_init::{Decap, MemoryProfile},
    };
    let (mut transport, endpoint) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let profile = MemoryProfile::Low256;
    assert_eq!(
        check(transport.wmi_plan(Chip::Qcn6432, profile, Decap::NativeWifi))?,
        None
    );
    let detached = wmi_fixture::hardware(wmi_fixture::plan(PIPE.boot, endpoint)?)?;
    let mut link_slots = [wireless_ath12k::rx_link::State::Vacant; 2];
    let idle = wmi_fixture::idle(&detached, &mut link_slots)?;
    let lookup = wmi_fixture::lookup(&detached)?;
    let cookies = programmed_cookies(&detached)?;
    // A perfectly initialized hardware plan from a different discovery
    // owner does not authorize INIT on the live transport.
    assert_eq!(
        transport
            .prepare_init(&detached, &idle, &lookup, &cookies)
            .err(),
        Some(transport::Error::WrongRadioPlan)
    );
    let [base, ext] = wmi_fixture::discovery_events()?;
    check(transport.receive(
        PIPE.boot,
        2,
        &wmi_fixture::htc_event(endpoint, &base)?,
        None,
    ))?;
    assert_eq!(
        check(transport.wmi_plan(Chip::Qcn6432, profile, Decap::NativeWifi))?,
        None
    );
    check(transport.receive(PIPE.boot, 2, &wmi_fixture::htc_event(endpoint, &ext)?, None))?;
    assert_eq!(
        check(transport.wmi_plan(Chip::Qcn6432, profile, Decap::NativeWifi))?,
        Some(*detached.init())
    );
    assert_eq!(
        transport.wmi_plan(Chip::Ipq5332, profile, Decap::NativeWifi),
        Err(transport::Error::WrongRadioPlan)
    );
    assert_eq!(
        transport.wmi_plan(Chip::Qcn6432, MemoryProfile::Default, Decap::NativeWifi),
        Err(transport::Error::WrongRadioPlan)
    );
    assert_eq!(
        transport.wmi_plan(Chip::Qcn6432, profile, Decap::Raw),
        Err(transport::Error::WrongRadioPlan)
    );
    let frame = check(transport.prepare_init(&detached, &idle, &lookup, &cookies))?;
    check(transport.cancel(frame.into_reservation(), None))?;
    // Duplicate discovery data must not replace the initialized hardware plan.
    assert!(matches!(
        transport.receive(
            PIPE.boot,
            2,
            &wmi_fixture::htc_event(endpoint, &base)?,
            None
        ),
        Err(transport::Error::WmiDiscovery(_))
    ));
    assert_eq!(transport.control_phase(), transport::ControlPhase::Faulted);
    Ok(())
}

#[test]
fn primary_wmi_discovery_survives_other_connections_but_rejects_secondary_events()
-> Result<(), String> {
    use wireless_ath12k::{
        ce_hw::Chip,
        wmi_init::{self, Decap, MemoryProfile},
        wmi_startup,
    };
    let mut slot = TransportSlot::EMPTY;
    let transport = check(slot.configure(
        PIPE.boot,
        Ready {
            credits: 32,
            credit_size: 256,
            max_endpoints: 9,
            extended: None,
        },
        2,
        htc_fixture::configuration(HTC_PIPE.pipe),
    ))?;
    check(htc_fixture::install(
        transport,
        PIPE.boot,
        Service::HTT,
        1,
        2048,
    ))?;
    let primary = check(htc_fixture::install(
        transport,
        PIPE.boot,
        Service::WMI,
        2,
        2048,
    ))?;
    let secondary = check(transport.prepare_connect(Service::WMI_MAC1))?;
    let ticket = secondary.ticket();
    check(transport.published(secondary.into_reservation(), None))?;
    let [base, ext] = wmi_fixture::discovery_events()?;
    let base = wmi_fixture::htc_event(primary, &base)?;
    assert_eq!(
        transport.receive(PIPE.boot, 1, &base, None),
        Err(transport::Error::WrongPipe)
    );
    check(transport.receive(PIPE.boot, 2, &base, None))?;
    assert_eq!(transport.awaiting_control(), Some(ticket));
    assert_eq!(
        check(transport.wmi_plan(Chip::Qcn6432, MemoryProfile::Low256, Decap::NativeWifi))?,
        None
    );
    check(transport.receive(PIPE.boot, 2, &wmi_fixture::htc_event(primary, &ext)?, None))?;
    assert_eq!(transport.awaiting_control(), Some(ticket));
    check(transport.receive(
        PIPE.boot,
        1,
        &htc_fixture::response(Service::WMI_MAC1, 3, 2048),
        None,
    ))?;
    check(htc_fixture::finish(transport, PIPE.boot))?;
    let plan = check(transport.wmi_plan(Chip::Qcn6432, MemoryProfile::Low256, Decap::NativeWifi))?
        .ok_or("early discovery")?;
    assert_eq!(plan, wmi_fixture::plan(PIPE.boot, primary)?);
    let secondary = Endpoint::new(3).ok_or("secondary endpoint")?;
    let mut regulatory = vec![0; 320];
    regulatory[..4].copy_from_slice(
        &wireless_ath12k::wmi::MessageId::REG_CHAN_LIST_EXT
            .get()
            .to_le_bytes(),
    );
    regulatory[4..8].copy_from_slice(&0x03aa_0138u32.to_le_bytes());
    regulatory[8] = 3;
    assert_eq!(
        transport.receive(
            PIPE.boot,
            2,
            &wmi_fixture::htc_event(secondary, &regulatory)?,
            None
        ),
        Err(transport::Error::InvalidService)
    );
    assert_eq!(
        transport.receive(
            PIPE.boot,
            2,
            &wmi_fixture::htc_event(secondary, &ext)?,
            None
        ),
        Err(transport::Error::WmiDiscovery(wmi_init::Error::Discovery(
            wmi_startup::Error::WrongEndpoint
        )))
    );
    assert_eq!(transport.control_phase(), transport::ControlPhase::Faulted);
    Ok(())
}

#[test]
fn wmi_and_htt_response_intervals_start_at_their_actual_publication() -> Result<(), String> {
    use wireless_ath12k::{
        htc_startup::{Clock, Due, Response},
        htt::MetadataVersion,
    };
    let (mut transport, endpoint) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let plan = wmi_fixture::live_plan(
        &mut transport,
        PIPE.boot,
        endpoint,
        wireless_ath12k::wmi_init::MemoryProfile::Low256,
    )?;
    let hardware = wmi_fixture::hardware(plan)?;
    let mut link_slots = [wireless_ath12k::rx_link::State::Vacant; 2];
    let idle = wmi_fixture::idle(&hardware, &mut link_slots)?;
    let lookup = wmi_fixture::lookup(&hardware)?;
    let cookies = programmed_cookies(&hardware)?;
    let mut clock = Clock::new();
    check(clock.start(0))?;
    check(clock.ready())?;
    let init = check(transport.prepare_init(&hardware, &idle, &lookup, &cookies))?;
    let ticket = init.ticket();
    check(clock.prepared(ticket, 100))?;
    check(clock.retry(ticket, 100))?;
    check(transport.published(init.into_reservation(), None))?;
    check(clock.published(ticket, 900, Some(Response::WmiInit)))?;
    assert_eq!(clock.deadline(), Some(5900));
    assert_eq!(clock.due(5899), Due::Wait);
    assert_eq!(clock.due(5900), Due::ResponseTimeout(ticket));
    check(transport.receive(PIPE.boot, 2, &wmi_fixture::ready(endpoint, 0)?, None))?;
    check(clock.completed(ticket))?;
    let version = check(transport.prepare_htt_version(MetadataVersion::V2))?;
    let ticket = version.ticket();
    check(clock.prepared(ticket, 5900))?;
    check(transport.published(version.into_reservation(), None))?;
    check(clock.published(ticket, 6000, Some(Response::HttVersion)))?;
    assert_eq!(clock.deadline(), Some(9000));
    assert_eq!(clock.due(8999), Due::Wait);
    assert_eq!(clock.due(9000), Due::ResponseTimeout(ticket));
    check(transport.timeout(ticket))?;
    assert_eq!(transport.htt_version(), None);
    Ok(())
}

#[test]
fn hardware_source_links_preserve_sparse_physical_origins_and_reject_aliases() -> Result<(), String>
{
    use wireless_ath12k::{
        ce_hw::Chip,
        platform_lifecycle::Inventory,
        rx_route::{Error, Link, Links},
        wmi_init::MemoryProfile,
    };
    let second = BootIdentity {
        device: NonZeroU64::new(71).ok_or("device")?,
        generation: PIPE.boot.generation,
    };
    let inventory = check(Inventory::new(&[Some(PIPE.boot), None, Some(second)]))?;
    let endpoint = Endpoint::new(1).ok_or("endpoint")?;
    let plan = |boot, chip, link| {
        wmi_fixture::profile_plan_with_link(boot, endpoint, chip, MemoryProfile::Low256, link)
    };
    let first = plan(PIPE.boot, Chip::Ipq5332, 6)?;
    let partner = plan(second, Chip::Qcn6432, 2)?;
    let mut links = Links::new(&inventory);
    assert_eq!(links.complete(), Err(Error::InventoryMismatch));
    assert_eq!(
        links.observe(&plan(STALE.boot, Chip::Ipq5332, 4)?),
        Err(Error::UnknownRingBoot)
    );
    // Arrival order differs from both WSI order and source-link order.
    check(links.observe(&partner))?;
    assert_eq!(links.observe(&partner), Err(Error::DuplicateDevice));
    assert_eq!(
        links.observe(&plan(PIPE.boot, Chip::Ipq5332, 2)?),
        Err(Error::DuplicateDevice)
    );
    assert_eq!(
        links.observe(&plan(PIPE.boot, Chip::Ipq5332, 8)?),
        Err(Error::UnknownLink)
    );
    assert_eq!(links.complete(), Err(Error::InventoryMismatch));
    check(links.observe(&first))?;
    let mut expected = [None; 8];
    expected[2] = Some(Link { device: 2, pdev: 0 });
    expected[6] = Some(Link { device: 0, pdev: 0 });
    assert_eq!(check(links.complete())?, expected);
    assert_eq!(first.radio().pdev(), 42);
    assert_eq!(
        links.observe(&plan(PIPE.boot, Chip::Ipq5332, 5)?),
        Err(Error::DuplicateDevice)
    );
    assert_eq!(check(links.complete())?, expected);
    Ok(())
}

fn monitor_create(
    target: transport::VifTarget,
) -> Result<wireless_ath12k::vdev::Command<'static>, String> {
    use wireless_ath12k::{vdev::Command, wmi_vdev::Kind};
    let Command::Create(mut create) = vdev_create(target) else {
        return Err("create fixture".into());
    };
    create.kind = Kind::Monitor;
    create.mbssid.flags = 0;
    Ok(Command::Create(create))
}

fn publish_vdev_start(
    transport: &mut Transport,
    target: transport::VifTarget,
    endpoint: Endpoint,
) -> Result<(), String> {
    use wireless_ath12k::wmi::MessageId;
    let start = check(transport.prepare_vdev(vdev_start(target), None))?;
    check(transport.published(start.into_reservation(), None))?;
    let event = vdev_response(
        endpoint,
        MessageId::VDEV_STARTED,
        40,
        &[
            target.vdev,
            0,
            0,
            0,
            3,
            0,
            target.radio.firmware_pdev,
            2,
            2,
            24,
        ],
    )?;
    check(transport.receive(PIPE.boot, 2, &event, None))?;
    Ok(())
}

fn publish_vdev_up(transport: &mut Transport, target: transport::VifTarget) -> Result<(), String> {
    let up = check(transport.prepare_vdev(
        wireless_ath12k::vdev::Command::Up(wireless_ath12k::wmi_vdev::Up {
            target,
            aid: 0,
            bssid: [2, 1, 2, 3, 4, 5],
            non_transmitting: None,
        }),
        None,
    ))?;
    check(transport.published(up.into_reservation(), None))
}

fn publish_monitor_with_ce_retry(
    transport: &mut Transport,
    frame: transport::LmacFrame,
    capture: wireless_ath12k::dp_lmac::MonitorMode,
    expected: &[u8],
) -> Result<(), String> {
    use wireless_ath12k::dp_lmac::MonitorMode;
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = tx_ring(backend.clone(), &mut slots)?;
    let ticket = frame.ticket();
    let mut pending = [vdev_packet(frame, 1)?];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(TX_PIPE, transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert_eq!(transport.monitor_mode(), Some(MonitorMode::Status));
    check(transport.cancel(pending[0].take().ok_or("pending")?.reservation, None))?;
    let retry = check(transport.prepare_monitor(capture))?.ok_or("retry")?;
    assert_ne!(retry.ticket(), ticket);
    assert_eq!(&retry.bytes()[8..], expected);
    pending[0] = vdev_packet(retry, 1)?;
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(TX_PIPE, transport, &mut pending, None))?,
        1
    );
    backend.remote(4);
    assert_eq!(check(tx.refresh(TX_PIPE))?, 1);
    assert_eq!(
        check(tx.complete(TX_PIPE))?.ok_or("complete")?.into_owner(),
        1
    );
    Ok(())
}

#[test]
fn monitor_filter_is_owned_by_ce_publication_and_exact_up_monitor_vdev() -> Result<(), String> {
    use transport::{ControlPhase, Error};
    use wireless_ath12k::{
        dp_lmac::MonitorMode,
        htt::{MonitorFilter, Role, Route, Swaps},
        vdev::{Command, Error as VdevError},
    };
    let (mut transport, endpoint) = vdev_runtime()?;
    let htt = transport
        .service_endpoint(Service::HTT)
        .ok_or("HTT endpoint")?;
    for opcode in [0, 0xb, 0xc] {
        assert_eq!(
            transport.prepare(htt, &[opcode, 0, 0, 0]).err(),
            Some(Error::ControlState)
        );
    }
    assert!(check(transport.prepare_monitor(MonitorMode::Status))?.is_none());
    let owner = check(transport.allocate_vdev())?;
    let capture = MonitorMode::Capture(owner);
    assert_eq!(
        transport.prepare_monitor(capture).err(),
        Some(Error::Vdev(VdevError::WrongPhase))
    );
    let cancelled = check(transport.prepare_vdev(vdev_create(owner), None))?;
    check(transport.cancel(cancelled.into_reservation(), None))?;
    let create = check(transport.prepare_vdev(monitor_create(owner)?, None))?;
    check(transport.published(create.into_reservation(), None))?;
    assert_eq!(
        transport.prepare_monitor(capture).err(),
        Some(Error::Vdev(VdevError::WrongPhase))
    );
    publish_vdev_start(&mut transport, owner, endpoint)?;
    assert_eq!(
        transport.prepare_monitor(capture).err(),
        Some(Error::Vdev(VdevError::WrongPhase))
    );
    publish_vdev_up(&mut transport, owner)?;
    let other = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(vdev_create(other), None))?;
    check(transport.published(create.into_reservation(), None))?;
    let start = check(transport.prepare_vdev(vdev_start(other), None))?;
    check(transport.published(start.into_reservation(), None))?;
    let frame = check(transport.prepare_monitor(capture))?.ok_or("capture frame")?;
    let expected = check(MonitorFilter::Capture.encode(
        check(Route::lmac(Role::MonitorDestination, 0))?,
        Swaps::default(),
    ))?;
    assert_eq!(&frame.bytes()[8..], expected);
    assert_eq!(transport.monitor_mode(), Some(MonitorMode::Status));
    assert_eq!(transport.control_phase(), ControlPhase::Running);
    assert!(transport.lmac_published());
    assert_eq!(
        transport.prepare_monitor(MonitorMode::Disabled).err(),
        Some(Error::MonitorBusy)
    );
    // An unrelated asynchronous VDEV completion arrives before the HTT
    // filter publication; the independent monitor reservation must not
    // hide the ready transport or reject this event.
    let event = vdev_response(
        endpoint,
        wireless_ath12k::wmi::MessageId::VDEV_STARTED,
        40,
        &[other.vdev, 0, 0, 0, 3, 0, 42, 2, 2, 24],
    )?;
    check(transport.receive(PIPE.boot, 2, &event, None))?;
    beacon_owner::publish_fixture(&mut transport, other)?;
    publish_vdev_up(&mut transport, other)?;
    publish_monitor_with_ce_retry(&mut transport, frame, capture, &expected)?;
    assert_eq!(transport.monitor_mode(), Some(capture));
    assert!(check(transport.prepare_monitor(capture))?.is_none());
    assert_eq!(
        transport.prepare_monitor(MonitorMode::Capture(other)).err(),
        Some(Error::Vdev(VdevError::WrongPhase))
    );
    assert_eq!(
        transport.prepare_vdev(Command::Delete(owner), None).err(),
        Some(Error::MonitorOwned)
    );
    let status = check(transport.prepare_monitor(MonitorMode::Status))?.ok_or("reset")?;
    assert_eq!(transport.monitor_mode(), Some(capture));
    check(transport.published(status.into_reservation(), None))?;
    assert_eq!(transport.monitor_mode(), Some(MonitorMode::Status));
    let disabled = check(transport.prepare_monitor(MonitorMode::Disabled))?.ok_or("disable")?;
    assert_eq!(
        &disabled.bytes()[8..],
        check(MonitorFilter::Disabled.encode(
            check(Route::lmac(Role::MonitorDestination, 0))?,
            Swaps::default()
        ))?
    );
    check(transport.published(disabled.into_reservation(), None))?;
    assert_eq!(transport.monitor_mode(), Some(MonitorMode::Disabled));
    let second = check(transport.prepare_monitor(capture))?.ok_or("second")?;
    check(transport.published(second.into_reservation(), None))?;
    assert_eq!(transport.monitor_mode(), Some(capture));
    Ok(())
}

#[test]
fn monitor_activation_revalidates_vdev_and_preserves_pending_owner_on_fault() -> Result<(), String>
{
    use transport::{ControlPhase, Error};
    use wireless_ath12k::{
        dp_lmac::MonitorMode,
        vdev::{Command, Error as VdevError},
        wmi::MessageId,
    };
    let (mut transport, endpoint) = vdev_runtime()?;
    // A canceled monitor create may not authorize a subsequently created AP.
    let ap = check(transport.allocate_vdev())?;
    let cancelled = check(transport.prepare_vdev(monitor_create(ap)?, None))?;
    check(transport.cancel(cancelled.into_reservation(), None))?;
    let create = check(transport.prepare_vdev(vdev_create(ap), None))?;
    check(transport.published(create.into_reservation(), None))?;
    publish_vdev_start(&mut transport, ap, endpoint)?;
    beacon_owner::publish_fixture(&mut transport, ap)?;
    publish_vdev_up(&mut transport, ap)?;
    assert_eq!(
        transport.prepare_monitor(MonitorMode::Capture(ap)).err(),
        Some(Error::Vdev(VdevError::WrongPhase))
    );
    let target = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(monitor_create(target)?, None))?;
    check(transport.published(create.into_reservation(), None))?;
    publish_vdev_start(&mut transport, target, endpoint)?;
    publish_vdev_up(&mut transport, target)?;
    let capture =
        check(transport.prepare_monitor(MonitorMode::Capture(target)))?.ok_or("capture")?;
    let stop = check(transport.prepare_vdev(Command::Stop(target), None))?;
    // A VDEV transition reserved after filter preparation invalidates the
    // activation at CE publication, but does not consume its reservation.
    let failure = transport
        .published(capture.into_reservation(), None)
        .err()
        .ok_or("expected failure")?;
    assert_eq!(failure.reason, Error::Vdev(VdevError::Busy));
    check(transport.published(stop.into_reservation(), None))?;
    let stopped = vdev_response(endpoint, MessageId::VDEV_STOPPED, 41, &[target.vdev])?;
    check(transport.receive(PIPE.boot, 2, &stopped, None))?;
    let failure = transport
        .published(failure.reservation, None)
        .err()
        .ok_or("expected wrong phase")?;
    assert_eq!(failure.reason, Error::Vdev(VdevError::WrongPhase));
    check(transport.cancel(failure.reservation, None))?;
    assert_eq!(transport.monitor_mode(), Some(MonitorMode::Status));
    let disabled = check(transport.prepare_monitor(MonitorMode::Disabled))?.ok_or("disable")?;
    let stop = check(transport.prepare_vdev(Command::Stop(ap), None))?;
    let ticket = stop.ticket();
    check(transport.published(stop.into_reservation(), None))?;
    check(transport.vdev_timeout(ticket))?;
    assert_eq!(transport.control_phase(), ControlPhase::Faulted);
    assert_eq!(transport.monitor_mode(), None);
    let failure = transport
        .published(disabled.into_reservation(), None)
        .err()
        .ok_or("expected closed transport")?;
    assert_eq!(failure.reason, Error::ControlState);
    check(transport.cancel(failure.reservation, None))?;
    assert_eq!(transport.control_phase(), ControlPhase::Faulted);
    assert_eq!(transport.monitor_mode(), None);
    Ok(())
}

#[test]
fn monitor_capture_route_is_a_publication_not_a_vdev_number() -> Result<(), String> {
    use wireless_ath12k::{dp_lmac::MonitorMode, vdev::Command};
    let (mut transport, endpoint) = vdev_runtime()?;
    let owner = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(monitor_create(owner)?, None))?;
    check(transport.published(create.into_reservation(), None))?;
    publish_vdev_start(&mut transport, owner, endpoint)?;
    publish_vdev_up(&mut transport, owner)?;
    let capture = MonitorMode::Capture(owner);
    assert_eq!(transport.capture_route(), None);
    let initial = check(transport.prepare_monitor(capture))?.ok_or("initial capture")?;
    let publication = initial.ticket();
    assert_eq!(transport.capture_route(), None);
    check(transport.published(initial.into_reservation(), None))?;
    let first = transport.capture_route().ok_or("first route")?;
    assert_eq!(first.target, owner);
    assert_eq!(first.publication, publication);
    assert!(check(transport.prepare_monitor(capture))?.is_none());

    let pending = check(transport.prepare_monitor(MonitorMode::Status))?.ok_or("status")?;
    assert_eq!(transport.capture_route(), None);
    check(transport.cancel(pending.into_reservation(), None))?;
    assert_eq!(transport.capture_route(), Some(first));

    let down = check(transport.prepare_vdev(Command::Down(owner), None))?;
    assert_eq!(transport.capture_route(), None);
    check(transport.cancel(down.into_reservation(), None))?;
    assert_eq!(transport.capture_route(), Some(first));
    let down = check(transport.prepare_vdev(Command::Down(owner), None))?;
    check(transport.published(down.into_reservation(), None))?;
    assert_eq!(transport.capture_route(), None);
    assert_eq!(transport.monitor_mode(), Some(capture));
    publish_vdev_up(&mut transport, owner)?;
    assert_eq!(transport.capture_route(), None);
    let again = check(transport.prepare_monitor(capture))?.ok_or("fresh activation")?;
    let ticket = again.ticket();
    check(transport.published(again.into_reservation(), None))?;
    let second = transport.capture_route().ok_or("second route")?;
    assert_eq!(second.target, first.target);
    assert_ne!(second.publication, first.publication);
    assert_eq!(second.publication, ticket);

    let status = check(transport.prepare_monitor(MonitorMode::Status))?.ok_or("status")?;
    check(transport.published(status.into_reservation(), None))?;
    assert_eq!(transport.capture_route(), None);
    let third = check(transport.prepare_monitor(capture))?.ok_or("third activation")?;
    check(transport.published(third.into_reservation(), None))?;
    let third = transport.capture_route().ok_or("third route")?;
    assert_ne!(third, second);
    assert_ne!(third, first);
    Ok(())
}

#[test]
fn monitor_route_is_invalidated_only_at_successful_vdev_ce_doorbell() -> Result<(), String> {
    use wireless_ath12k::{dp_lmac::MonitorMode, vdev::Command};
    let (mut transport, endpoint) = vdev_runtime()?;
    let owner = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(monitor_create(owner)?, None))?;
    check(transport.published(create.into_reservation(), None))?;
    publish_vdev_start(&mut transport, owner, endpoint)?;
    publish_vdev_up(&mut transport, owner)?;
    let capture = MonitorMode::Capture(owner);
    let initial = check(transport.prepare_monitor(capture))?.ok_or("capture")?;
    check(transport.published(initial.into_reservation(), None))?;
    let first = transport.capture_route().ok_or("first route")?;

    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = check(Tx::new(&mut Some((
        initialize(HTC_PIPE)?.tx.ok_or("source")?,
        backend.clone(),
        &mut slots,
    ))))?;
    let down = check(transport.prepare_vdev(Command::Down(owner), None))?;
    let mut pending = [vdev_packet(down, 7)?];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert_eq!(transport.capture_route(), None);
    check(transport.cancel(pending[0].take().ok_or("pending")?.reservation, None))?;
    assert_eq!(transport.capture_route(), Some(first));

    let down = check(transport.prepare_vdev(Command::Down(owner), None))?;
    pending[0] = vdev_packet(down, 7)?;
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    assert_eq!(transport.capture_route(), None);
    publish_vdev_up(&mut transport, owner)?;
    assert_eq!(transport.capture_route(), None);
    let reactivation = check(transport.prepare_monitor(capture))?.ok_or("reactivation")?;
    check(transport.published(reactivation.into_reservation(), None))?;
    assert_ne!(transport.capture_route(), Some(first));
    backend.remote(4);
    assert_eq!(check(tx.refresh(HTC_PIPE))?, 1);
    assert_eq!(
        check(tx.complete(HTC_PIPE))?
            .ok_or("complete")?
            .into_owner(),
        7
    );
    Ok(())
}

#[path = "support/monitor_control.rs"]
mod monitor_control_cases;

#[test]
fn regulatory_ingress_validates_primary_wmi_even_before_unified_ready() -> Result<(), String> {
    use wireless_ath12k::{wmi::MessageId, wmi_regulatory};
    let (mut transport, primary) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let mut payload = vec![0; 320];
    payload[..4].copy_from_slice(&MessageId::REG_CHAN_LIST_EXT.get().to_le_bytes());
    payload[4..8].copy_from_slice(&0x03aa_0138u32.to_le_bytes());
    payload[8..12].copy_from_slice(&3u32.to_le_bytes());
    payload[12..16].copy_from_slice(&2u32.to_le_bytes());
    payload[16..18].copy_from_slice(b"PL");
    let frame = wmi_fixture::htc_event(primary, &payload)?;
    assert!(transport.radio_ready().is_none());
    assert_eq!(
        transport.receive(STALE.boot, 2, &frame, None),
        Err(transport::Error::WrongBoot)
    );
    assert_eq!(
        transport.receive(PIPE.boot, 1, &frame, None),
        Err(transport::Error::WrongPipe)
    );
    assert_eq!(
        check(transport.receive(PIPE.boot, 2, &frame, None))?,
        transport::Inbound::Regulatory {
            notice: wmi_regulatory::Notice {
                phy: 2,
                alpha2: *b"PL",
                status: 3
            },
            payload: &payload,
            poll_tx_pipe: HTC_PIPE.pipe,
        }
    );
    // A successful event with no rule array is malformed rather than a
    // permission change. The parser must never dispatch it to the frontend.
    payload[8..12].fill(0);
    let malformed = wmi_fixture::htc_event(primary, &payload)?;
    assert_eq!(
        transport.receive(PIPE.boot, 2, &malformed, None),
        Err(transport::Error::Regulatory(
            wmi_regulatory::Error::RuleCount
        ))
    );
    Ok(())
}

#[path = "support/tx_bank.rs"]
mod tx_bank_cases;

#[path = "support/data_vdev.rs"]
mod data_vdev_cases;

fn wsi_owner(
    transport: &Transport,
    identity: NonZeroU64,
) -> Result<wireless_ath12k::wsi_load::Owner, String> {
    use wireless_ath12k::{
        platform_lifecycle::{Inventory, MAX_DEVICES},
        wsi_load::{Member, Owner, Profile},
    };
    let radio = transport.radio_ready().ok_or("radio")?.radio();
    let caps = transport.phy_capabilities().ok_or("capabilities")?;
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(radio.boot);
    check(Owner::new(
        identity,
        check(Inventory::new(&boots))?,
        &[Member {
            boot: radio.boot,
            radios: &[radio],
            services: &caps.services,
            profile: Profile::Wbe14,
        }],
    ))
}

#[test]
fn wsi_load_is_committed_only_by_the_original_ce_publication() -> Result<(), String> {
    use wireless_ath12k::wsi_load::Load;
    with_peer_registry(|peers| {
        let (mut transport, endpoint) = runtime_with_wsi()?;
        let radio = transport.radio_ready().ok_or("radio")?.radio();
        let mut owner = wsi_owner(&transport, NonZeroU64::MIN)?;
        check(owner.observe(NonZeroU64::MIN, peers, &[]))?;
        let stale = check(transport.prepare_wsi_load(&mut owner))?.ok_or("stale frame")?;
        let ticket = stale.ticket();
        let mut pending = [vdev_packet(stale, 1)?];
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots,
        ))))?;
        assert!(
            tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None)
                .is_err()
        );
        assert_eq!(owner.submitted(radio), None);
        let revision = NonZeroU64::new(2).ok_or("revision")?;
        check(owner.observe(revision, peers, &[]))?;
        assert!(
            transport
                .publish_wsi_load(&mut owner, peers, &[], ticket, |_, _| ())
                .is_err()
        );
        let stale = pending[0].take().ok_or("retained frame")?;
        let credits = transport.available(endpoint);
        let rejected = transport
            .cancel(stale.reservation, None)
            .err()
            .ok_or("generic cancellation split owners")?;
        assert_eq!(transport.available(endpoint), credits);
        assert!(owner.validate_pending(ticket).is_ok());
        let mut foreign = wsi_owner(&transport, revision)?;
        let rejected = transport
            .cancel_wsi_load(&mut foreign, rejected.reservation)
            .err()
            .ok_or("foreign owner retired reservation")?;
        assert_eq!(transport.available(endpoint), credits);
        assert!(owner.validate_pending(ticket).is_ok());
        check(transport.cancel_wsi_load(&mut owner, rejected.reservation))?;
        assert_eq!(transport.available(endpoint), credits + 1);
        assert!(owner.validate_pending(ticket).is_err());
        let frame = check(transport.prepare_wsi_load(&mut owner))?.ok_or("new frame")?;
        let ticket = frame.ticket();
        assert_eq!(
            &frame.bytes()[8..],
            &[
                0x51, 0x40, 0, 0, 0x0c, 0, 0xb1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        );
        assert!(transport.prepare(endpoint, &frame.bytes()[8..]).is_err());
        let mut pending = [vdev_packet(frame, 2)?];
        backend.fail(true);
        assert_eq!(
            check(transport.publish_wsi_load(
                &mut owner,
                peers,
                &[],
                ticket,
                |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers))
            ))?,
            Err(IoError::Io("write")),
        );
        assert_eq!(owner.submitted(radio), None);
        assert!(pending[0].is_some());
        backend.fail(false);
        assert_eq!(
            check(check(transport.publish_wsi_load(
                &mut owner,
                peers,
                &[],
                ticket,
                |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers))
            ))?)?,
            1
        );
        assert_eq!(owner.submitted(radio), Some(Load::default()));
        assert_eq!(owner.submitted_revision(), Some(revision));
        assert!(pending[0].is_none());
        assert!(check(transport.prepare_wsi_load(&mut owner))?.is_none());
        Ok(())
    })
}

#[test]
fn wsi_scope_excludes_unrelated_publication_through_receipt_consumption() -> Result<(), String> {
    use wireless_ath12k::wmi_echo::State;
    with_peer_registry(|peers| {
        let (mut transport, endpoint) = runtime_with_wsi()?;
        let radio = transport.radio_ready().ok_or("radio")?.radio();
        let mut owner = wsi_owner(&transport, NonZeroU64::MIN)?;
        check(owner.observe(NonZeroU64::MIN, peers, &[]))?;
        let frame = check(transport.prepare_wsi_load(&mut owner))?.ok_or("WSI")?;
        let ticket = frame.ticket();
        let echo = check(transport.prepare_echo())?;
        let echo_ticket = echo.ticket();
        let mut pending = [vdev_packet(frame, 1)?, vdev_packet(echo, 2)?];
        let credits = transport.reserved(endpoint);
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            Backend::default(),
            &mut slots,
        ))))?;
        let rejected = Err(IoError::Owner(ce_owner::Error::Transport(
            transport::Error::InvalidReservation,
        )));
        check(transport.publish_wsi_load(
            &mut owner,
            peers,
            &[],
            ticket,
            |transport, peers| -> Result<(), String> {
                assert_eq!(
                    tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers)),
                    rejected
                );
                assert!(pending.iter().all(Option::is_some));
                assert_eq!(transport.reserved(endpoint), credits);
                assert_eq!(transport.echo_state(echo_ticket), State::Prepared);
                assert_eq!(
                    check(tx.submit_htc(HTC_PIPE, transport, &mut pending[..1], Some(peers)))?,
                    1
                );
                assert!(pending[0].is_none());
                assert_eq!(
                    tx.submit_htc(HTC_PIPE, transport, &mut pending[1..], Some(peers)),
                    rejected
                );
                assert_eq!(transport.echo_state(echo_ticket), State::Prepared);
                Ok(())
            },
        ))??;
        assert_eq!(
            owner.submitted(radio),
            Some(wireless_ath12k::wsi_load::Load::default())
        );
        assert_eq!(
            check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending[1..], Some(peers)))?,
            1
        );
        assert!(pending.iter().all(Option::is_none));
        assert_eq!(transport.reserved(endpoint), 0);
        assert_eq!(transport.echo_state(echo_ticket), State::Awaiting);
        Ok(())
    })
}

#[path = "support/ul_ofdma_owner.rs"]
mod ul_ofdma_owner;

#[test]
fn htt_clock_observations_keep_the_original_boot_and_credit_progress() -> Result<(), String> {
    use wireless_ath12k::clock_telemetry::{self, MloOffset, Origin, ReceivedOffset};
    let (mut transport, wmi) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let htt = transport
        .service_endpoint(Service::HTT)
        .ok_or("HTT endpoint")?;
    let mut report = [0; 32];
    report[0] = 0x28;
    report[1] = 1; // Not evidence for an independently acknowledged radio.
    let parsed = check(MloOffset::parse(&report))?;
    let before = transport.available(wmi);
    for payload in [&report[..], &report[..31]] {
        let expected = if payload.len() == 32 {
            Ok(ReceivedOffset::new(Origin::Boot(PIPE.boot), parsed))
        } else {
            Err(clock_telemetry::Error::Length)
        };
        let mut frame = vec![
            htt.get(),
            2,
            u8::try_from(payload.len() + 8).map_err(|e| e.to_string())?,
            0,
            8,
            0,
            0,
            0,
        ];
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&[1, 4, 0, 0, wmi.get(), 2, 0, 0]);
        let length = u16::try_from(frame.len()).map_err(|e| e.to_string())?;
        let cpu = check(
            receive_frame(PIPE, frame, length)?
                .sync(|owner, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(owner)),
        )?;
        let delivered = cpu.dispatch(
            &mut transport,
            Vec::as_slice,
            |event| {
                assert_eq!(
                    event,
                    transport::Inbound::MloOffset {
                        report: expected,
                        poll_tx_pipe: Some(4)
                    }
                );
            },
            None,
        );
        check(delivered.result)?;
        assert_eq!(delivered.owner.len(), 2048);

        let length = u16::try_from(payload.len()).map_err(|e| e.to_string())?;
        let cpu = check(
            receive_frame(Identity { pipe: 5, ..PIPE }, payload.to_vec(), length)?
                .sync(|owner, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(owner)),
        )?;
        let delivered = cpu.dispatch(
            &mut transport,
            Vec::as_slice,
            |event| {
                assert_eq!(
                    event,
                    transport::Inbound::MloOffset {
                        report: expected,
                        poll_tx_pipe: None
                    }
                );
            },
            None,
        );
        check(delivered.result)?;
        assert_eq!(delivered.owner.len(), 2048);
    }
    assert_eq!(transport.available(wmi), before + 4);
    assert_eq!(transport.control_phase(), transport::ControlPhase::Running);
    let unrelated = wmi_fixture::htc_event(wmi, &report)?;
    assert!(matches!(
        check(transport.receive(PIPE.boot, 2, &unrelated, None))?,
        transport::Inbound::Service {
            service: Service::WMI,
            ..
        }
    ));
    assert_eq!(
        transport.receive(STALE.boot, 5, &report, None),
        Err(transport::Error::WrongBoot)
    );
    Ok(())
}

#[test]
fn htt_clock_observations_preserve_acknowledged_radio_during_commands() -> Result<(), String> {
    use wireless_ath12k::{
        clock_telemetry::{MloOffset, Origin, ReceivedOffset},
        htt::MetadataVersion,
    };
    let (mut transport, endpoint) = radio_initialized()?;
    let radio = transport.radio_ready().ok_or("acknowledged radio")?.radio();
    let mut report = [0; 32];
    report[0] = 0x28;
    report[1] = 1;
    let expected = ReceivedOffset::new(Origin::Radio(radio), check(MloOffset::parse(&report))?);
    let frame = check(transport.prepare_htt_version(MetadataVersion::V2))?;
    assert_eq!(transport.control_phase(), transport::ControlPhase::Prepared);
    let wrapped = wmi_fixture::htc_event(endpoint, &report)?;
    assert_eq!(
        check(transport.receive(PIPE.boot, 1, &wrapped, None))?,
        transport::Inbound::MloOffset {
            report: Ok(expected),
            poll_tx_pipe: Some(4)
        },
    );
    check(transport.published(frame.into_reservation(), None))?;
    assert_eq!(transport.control_phase(), transport::ControlPhase::Awaiting);
    assert_eq!(
        check(transport.receive(PIPE.boot, 5, &report, None))?,
        transport::Inbound::MloOffset {
            report: Ok(expected),
            poll_tx_pipe: None
        },
    );
    assert_eq!(transport.control_phase(), transport::ControlPhase::Awaiting);
    Ok(())
}

#[test]
fn wmi_snapshots_preserve_origin_credits_and_unrelated_control() -> Result<(), String> {
    use wireless_ath12k::{
        clock_telemetry::{self, Origin, ReceivedSnapshot, Snapshot},
        htt::MetadataVersion,
    };
    let (mut transport, htt) = radio_initialized()?;
    let ready = transport.radio_ready().ok_or("acknowledged radio")?;
    let primary = ready.plan().endpoint();
    let radio = ready.radio();
    let pending = check(transport.prepare_htt_version(MetadataVersion::V2))?;
    let mut report = [0; 64];
    report[..8].copy_from_slice(&[5, 0x50, 0, 0x7f, 56, 0, 0x8b, 1]);
    // The WMI VDEV and MAC words cannot establish a VIF or MAC identity.
    report[8] = 99;
    report[36] = 7;
    let expected = ReceivedSnapshot::new(
        Origin::Radio(radio),
        primary,
        check(Snapshot::parse(&report))?,
    );
    let before = transport.available(primary);
    for payload in [&report[..], &report[..63]] {
        let expected = if payload.len() == 64 {
            Ok(expected)
        } else {
            Err(clock_telemetry::Error::Wmi(
                wireless_ath12k::wmi::Error::TruncatedValue {
                    tag: wireless_ath12k::wmi::Tag(0x18b),
                    declared: 56,
                    remaining: 55,
                },
            ))
        };
        let mut frame = vec![
            primary.get(),
            2,
            u8::try_from(payload.len() + 8).map_err(|e| e.to_string())?,
            0,
            8,
            0,
            0,
            0,
        ];
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&[1, 4, 0, 0, primary.get(), 2, 0, 0]);
        let length = u16::try_from(frame.len()).map_err(|e| e.to_string())?;
        let cpu = check(
            receive_frame(Identity { pipe: 2, ..PIPE }, frame, length)?
                .sync(|owner, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(owner)),
        )?;
        let delivered = cpu.dispatch(
            &mut transport,
            Vec::as_slice,
            |event| {
                assert_eq!(
                    event,
                    transport::Inbound::ClockSnapshot {
                        report: expected,
                        poll_tx_pipe: HTC_PIPE.pipe,
                    }
                );
            },
            None,
        );
        check(delivered.result)?;
        assert_eq!(delivered.owner.len(), 2048);
        assert_eq!(transport.control_phase(), transport::ControlPhase::Prepared);
    }
    assert_eq!(transport.available(primary), before + 4);
    check(transport.published(pending.into_reservation(), None))?;
    assert_eq!(transport.control_phase(), transport::ControlPhase::Awaiting);
    let wrapped = wmi_fixture::htc_event(primary, &report)?;
    assert_eq!(
        check(transport.receive(PIPE.boot, 2, &wrapped, None))?,
        transport::Inbound::ClockSnapshot {
            report: Ok(expected),
            poll_tx_pipe: HTC_PIPE.pipe,
        }
    );
    assert_eq!(
        transport.receive(STALE.boot, 2, &wrapped, None),
        Err(transport::Error::WrongBoot)
    );
    assert_eq!(
        transport.receive(PIPE.boot, 1, &wrapped, None),
        Err(transport::Error::WrongPipe)
    );
    let unrelated = wmi_fixture::htc_event(htt, &report)?;
    assert!(matches!(
        check(transport.receive(PIPE.boot, 1, &unrelated, None))?,
        transport::Inbound::Service {
            service: Service::HTT,
            ..
        }
    ));
    assert_eq!(transport.control_phase(), transport::ControlPhase::Awaiting);

    Ok(())
}

#[test]
fn wmi_snapshots_before_radio_ack_are_only_boot_bound() -> Result<(), String> {
    use wireless_ath12k::clock_telemetry::{Origin, ReceivedSnapshot, Snapshot};
    let mut report = [0; 64];
    report[..8].copy_from_slice(&[5, 0x50, 0, 0x7f, 56, 0, 0x8b, 1]);
    let (mut early, primary) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let wrapped = wmi_fixture::htc_event(primary, &report)?;
    assert_eq!(
        check(early.receive(PIPE.boot, 2, &wrapped, None))?,
        transport::Inbound::ClockSnapshot {
            report: Ok(ReceivedSnapshot::new(
                Origin::Boot(PIPE.boot),
                primary,
                check(Snapshot::parse(&report))?,
            )),
            poll_tx_pipe: HTC_PIPE.pipe,
        }
    );
    Ok(())
}

#[test]
fn explicit_clock_snapshot_requires_live_vdev_and_advertised_service() -> Result<(), String> {
    use transport::Error;
    use wireless_ath12k::{
        clock_telemetry,
        vdev::{Error as VdevError, Phase},
    };
    for advertised in [false, true] {
        let (mut transport, endpoint) = vdev_runtime_with_snapshot_service(advertised)?;
        let target = check(transport.allocate_vdev())?;
        let initial = transport.available(endpoint);
        assert_eq!(
            transport
                .prepare(endpoint, &clock_telemetry::snapshot_request(target))
                .err(),
            Some(Error::ControlState)
        );
        assert_eq!(
            transport.prepare_clock_snapshot(target).err(),
            Some(Error::Vdev(VdevError::WrongPhase))
        );
        assert_eq!(transport.available(endpoint), initial);
        let create = check(transport.prepare_vdev(vdev_create(target), None))?;
        check(transport.published(create.into_reservation(), None))?;
        assert_eq!(
            transport.prepare_clock_snapshot(target).err(),
            Some(Error::Vdev(VdevError::WrongPhase))
        );
        publish_vdev_start(&mut transport, target, endpoint)?;
        assert_eq!(check(transport.vdev_state(target))?.phase, Phase::Started);
        let available = transport.available(endpoint);
        if advertised {
            let frame = check(transport.prepare_clock_snapshot(target))?;
            assert_eq!(frame.ticket(), target);
            // Independent recovered WMI action-4 wire fixture, not an ACK.
            assert_eq!(
                &frame.bytes()[8..],
                &[
                    0x12, 0x50, 0, 0, 0x10, 0, 0x8a, 1, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0,
                ]
            );
            assert_eq!(transport.available(endpoint), available - 1);
            check(transport.cancel(frame.into_reservation(), None))?;
        } else {
            assert_eq!(
                transport.prepare_clock_snapshot(target).err(),
                Some(Error::SnapshotUnsupported)
            );
        }
        assert_eq!(transport.available(endpoint), available);
        assert_eq!(transport.control_phase(), transport::ControlPhase::Running);
    }
    Ok(())
}

#[test]
fn clock_snapshot_ce_publication_revalidates_exact_live_target() -> Result<(), String> {
    use transport::Error;
    use wireless_ath12k::vdev::{Command, Error as VdevError};
    let (mut transport, endpoint) = vdev_runtime_with_snapshot_service(true)?;
    let target = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(vdev_create(target), None))?;
    check(transport.published(create.into_reservation(), None))?;
    publish_vdev_start(&mut transport, target, endpoint)?;
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = check(Tx::new(&mut Some((
        initialize(HTC_PIPE)?.tx.ok_or("source")?,
        backend.clone(),
        &mut slots,
    ))))?;
    let available = transport.available(endpoint);
    let frame = check(transport.prepare_clock_snapshot(target))?;
    let mut pending = [vdev_packet(frame, 1)?];
    let stop = check(transport.prepare_vdev(Command::Stop(target), None))?;
    // Even a combined batch cannot publish a request against an outstanding
    // VDEV transition, and failed admission must preserve the owners.
    assert_eq!(
        tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Owner(ce_owner::Error::Transport(Error::Vdev(
            VdevError::WrongPhase
        ))))
    );
    assert!(pending[0].is_some());
    assert_eq!(transport.reserved(endpoint), 2);
    assert!(
        !backend
            .0
            .borrow()
            .events
            .iter()
            .any(|e| matches!(e, Event::Head(_)))
    );
    check(transport.cancel(stop.into_reservation(), None))?;
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert!(pending[0].is_some());
    assert_eq!(transport.reserved(endpoint), 1);
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    assert!(pending[0].is_none());
    assert_eq!(transport.available(endpoint), available - 1);
    assert_eq!(transport.reserved(endpoint), 0);
    assert_eq!(transport.control_phase(), transport::ControlPhase::Running);
    // No response ownership is installed, even when the observed VDEV
    // number matches the published request.
    let mut words = [0; 14];
    words[0] = target.vdev;
    let event = vdev_response(
        endpoint,
        check(wireless_ath12k::wmi::MessageId::new(0x5005).ok_or("event ID"))?,
        0x18b,
        &words,
    )?;
    assert!(matches!(
        check(transport.receive(PIPE.boot, 2, &event, None))?,
        transport::Inbound::ClockSnapshot { report: Ok(_), .. }
    ));
    assert_eq!(transport.control_phase(), transport::ControlPhase::Running);
    let stale = transport::VifTarget {
        incarnation: core::num::NonZeroU64::new(target.incarnation.get() + 1)
            .ok_or("incarnation")?,
        ..target
    };
    assert_eq!(
        transport.prepare_clock_snapshot(stale).err(),
        Some(Error::Vdev(VdevError::WrongTarget))
    );
    let late = check(transport.prepare_clock_snapshot(target))?;
    let stop = check(transport.prepare_vdev(Command::Stop(target), None))?;
    check(transport.published(stop.into_reservation(), None))?;
    let stopped = vdev_response(
        endpoint,
        wireless_ath12k::wmi::MessageId::VDEV_STOPPED,
        41,
        &[target.vdev],
    )?;
    check(transport.receive(PIPE.boot, 2, &stopped, None))?;
    let failure = transport
        .published(late.into_reservation(), None)
        .err()
        .ok_or("stale publication")?;
    assert_eq!(failure.reason, Error::Vdev(VdevError::WrongPhase));
    check(transport.cancel(failure.reservation, None))?;
    assert_eq!(transport.control_phase(), transport::ControlPhase::Running);
    assert_eq!(transport.reserved(endpoint), 0);
    Ok(())
}

#[test]
fn original_ppdu_ingress_preserves_packet_and_independent_htc_credit_progress() -> Result<(), String>
{
    use transport::{ControlPhase, Inbound};
    use wireless_ath12k::ppdu_telemetry::{Error, Header};
    let (mut transport, endpoint) = radio_initialized()?;
    let payload = [
        0x1d, 0x09, 8, 0, 0x78, 0x56, 0x34, 0x12, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0x40, 0, 0, 1, 2, 3,
        4, 0xbb,
    ];
    let header = Header {
        info: 0x0008_091d,
        ppdu: 0x1234_5678,
        timestamp_us: 1,
        reserved: 0,
    };
    let wmi = transport
        .service_endpoint(Service::WMI)
        .ok_or("missing WMI")?;
    let initial_credit = transport.available(wmi);
    let initial_phase = transport.control_phase();
    assert_ne!(initial_phase, ControlPhase::Faulted);

    for (bytes, expected) in [
        (payload.as_slice(), Ok(header)),
        (&payload[..12], Err(Error::Truncated)),
    ] {
        let direct = check(transport.receive(PIPE.boot, 5, bytes, None))?;
        assert_eq!(
            direct,
            Inbound::Ppdu {
                bytes,
                header: expected,
                poll_tx_pipe: None
            }
        );
        assert_eq!(transport.control_phase(), initial_phase);
        // Both valid and malformed optional telemetry carry a real credit
        // report for the WMI endpoint. Its progress must not be discarded.
        let len = check(u16::try_from(bytes.len() + 8))?;
        let [lo, hi] = len.to_le_bytes();
        let mut htc = vec![endpoint.get(), 2, lo, hi, 8, 0, 0, 0];
        htc.extend_from_slice(bytes);
        htc.extend_from_slice(&[1, 4, 0, 0, wmi.get(), 1, 0, 0]);
        let cpu = check(
            receive_frame(
                Identity { pipe: 1, ..PIPE },
                htc.clone(),
                check(u16::try_from(htc.len()))?,
            )?
            .sync(|owner, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(owner)),
        )?;
        let delivered = cpu.dispatch(
            &mut transport,
            Vec::as_slice,
            |event| {
                assert_eq!(
                    event,
                    Inbound::Ppdu {
                        bytes,
                        header: expected,
                        poll_tx_pipe: Some(4)
                    }
                );
            },
            None,
        );
        check(delivered.result)?;
        assert_eq!(delivered.owner.get(..htc.len()), Some(htc.as_slice()));
        assert_eq!(transport.control_phase(), initial_phase);
    }
    assert_eq!(transport.available(wmi), initial_credit + 2);
    Ok(())
}

#[test]
fn ppdu_subscription_tracks_actual_ce_publication_and_cancellation() -> Result<(), String> {
    use wireless_ath12k::{htt::PPDU_STATS_DEFAULT, transport::PpduSubscription};
    let (mut transport, _) = radio_initialized()?;
    let radio = transport.radio_ready().ok_or("radio")?.radio();
    assert_eq!(
        transport
            .prepare_ppdu_stats(radio, PPDU_STATS_DEFAULT)
            .err(),
        Some(transport::Error::HttNotReady)
    );
    let (mut transport, _) = vdev_runtime_unprogrammed()?;
    let radio = transport.radio_ready().ok_or("radio")?.radio();
    assert_eq!(transport.ppdu_subscription(), None);
    assert_eq!(
        transport
            .prepare_ppdu_stats(
                transport::Radio {
                    boot: STALE.boot,
                    ..radio
                },
                PPDU_STATS_DEFAULT
            )
            .err(),
        Some(transport::Error::WrongRadioPlan)
    );
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = tx_ring(backend.clone(), &mut slots)?;
    let frame = check(transport.prepare_ppdu_stats(radio, PPDU_STATS_DEFAULT))?.ok_or("frame")?;
    // The WMI PDEV is not the local subscription bit index.
    assert_eq!(&frame.bytes()[8..], &[0x11, 0x02, 0x67, 0x0e]);
    assert_eq!(transport.ppdu_subscription(), None);
    let len = check(u16::try_from(frame.bytes().len()))?;
    let mut pending = [Some(ce_owner::HtcSend {
        buffer: buffer(1, len)?.ok_or("buffer")?,
        reservation: frame.into_reservation(),
    })];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert_eq!(transport.ppdu_subscription(), None);
    check(transport.cancel(pending[0].take().ok_or("pending")?.reservation, None))?;
    let frame = check(transport.prepare_ppdu_stats(radio, PPDU_STATS_DEFAULT))?.ok_or("retry")?;
    let ticket = frame.ticket();
    pending[0] = Some(ce_owner::HtcSend {
        buffer: buffer(1, len)?.ok_or("buffer")?,
        reservation: frame.into_reservation(),
    });
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    let active = PpduSubscription {
        radio,
        tags: PPDU_STATS_DEFAULT,
        publication: ticket,
    };
    assert_eq!(transport.ppdu_subscription(), Some(active));
    assert!(check(transport.prepare_ppdu_stats(radio, PPDU_STATS_DEFAULT))?.is_none());
    let disable = check(transport.prepare_ppdu_stats(radio, 0))?.ok_or("disable")?;
    assert_eq!(&disable.bytes()[8..], &[0x11, 2, 0, 0]);
    assert_eq!(transport.ppdu_subscription(), Some(active));
    check(transport.cancel(disable.into_reservation(), None))?;
    assert_eq!(transport.ppdu_subscription(), Some(active));
    let disable = check(transport.prepare_ppdu_stats(radio, 0))?.ok_or("disable")?;
    let ticket = disable.ticket();
    check(transport.published(disable.into_reservation(), None))?;
    assert_eq!(
        transport.ppdu_subscription(),
        Some(PpduSubscription {
            radio,
            tags: 0,
            publication: ticket
        })
    );
    assert!(check(transport.prepare_ppdu_stats(radio, 0))?.is_none());
    Ok(())
}

#[test]
fn ppdu_inspection_requires_committed_subscription_and_current_boot() -> Result<(), String> {
    use wireless_ath12k::{
        htt::PPDU_STATS_DEFAULT,
        ppdu_telemetry::{PeerTid, Profile, Report, local::Error},
    };

    let (mut transport, _) = vdev_runtime_unprogrammed()?;
    let radio = transport.radio_ready().ok_or("radio")?.radio();
    let report = check(Report::parse(
        Profile::Wave7Wbe,
        include_bytes!("fixtures/wbe-ppdu-ipq5332-mlo-ack.bin"),
    ))?;
    let wire = PeerTid { peer: 5, tid: 0 };
    with_peer_registry(|peers| {
        assert_eq!(
            transport.inspect_wbe_ppdu_user(PIPE.boot, report, wire, peers),
            Err(Error::Unavailable)
        );
        let enable =
            check(transport.prepare_ppdu_stats(radio, PPDU_STATS_DEFAULT))?.ok_or("enable")?;
        assert_eq!(
            transport.inspect_wbe_ppdu_user(PIPE.boot, report, wire, peers),
            Err(Error::Unavailable)
        );
        check(transport.published(enable.into_reservation(), None))?;
        assert_eq!(
            transport.inspect_wbe_ppdu_user(STALE.boot, report, wire, peers),
            Err(Error::Route)
        );
        // A valid active subscription is not an anchor for a standalone ACK.
        assert_eq!(
            transport.inspect_wbe_ppdu_user(PIPE.boot, report, wire, peers),
            Ok(None)
        );
        let disable = check(transport.prepare_ppdu_stats(radio, 0))?.ok_or("disable")?;
        assert_eq!(
            transport.inspect_wbe_ppdu_user(PIPE.boot, report, wire, peers),
            Ok(None)
        );
        check(transport.published(disable.into_reservation(), None))?;
        assert_eq!(
            transport.inspect_wbe_ppdu_user(PIPE.boot, report, wire, peers),
            Err(Error::Unavailable)
        );
        Ok(())
    })
}

#[test]
fn umac_recovery_setup_follows_original_ce_publication_and_survives_fault() -> Result<(), String> {
    use wireless_ath12k::{
        ce_hw::Chip,
        htt::{MetadataVersion, umac_recovery::Setup},
        srng_hw::DmaRegion,
    };
    let (mut transport, endpoint) = radio_initialized_with_recovery(true)?;
    let region = check(DmaRegion::new(0x1234_8000, 12))?;
    let setup = check(Setup::new(PIPE.boot, region, Chip::Qcn6432))?;
    let other = check(Setup::new(STALE.boot, region, Chip::Qcn6432))?;
    assert_eq!(
        transport.prepare_umac_recovery_setup(setup).err(),
        Some(transport::Error::HttNotReady)
    );
    let version = check(transport.prepare_htt_version(MetadataVersion::V2))?;
    check(transport.published(version.into_reservation(), None))?;
    check(transport.receive(PIPE.boot, 5, &[0, 7, 3, 0], None))?;
    assert_eq!(
        transport.prepare_umac_recovery_setup(other).err(),
        Some(transport::Error::WrongBoot)
    );
    let wrong_chip = check(Setup::new(PIPE.boot, region, Chip::Ipq5332))?;
    assert_eq!(
        transport.prepare_umac_recovery_setup(wrong_chip).err(),
        Some(transport::Error::UmacRecoveryWrongChip)
    );
    for command in [0x21, 0x22] {
        assert_eq!(
            transport.prepare(endpoint, &[command, 0, 0, 0]).err(),
            Some(transport::Error::ControlState)
        );
    }
    let frame = check(transport.prepare_umac_recovery_setup(setup))?;
    assert_eq!(transport.published_umac_recovery_setup(), None);
    check(transport.cancel(frame.into_reservation(), None))?;

    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = tx_ring(backend.clone(), &mut slots)?;
    let frame = check(transport.prepare_umac_recovery_setup(setup))?;
    assert_eq!(&frame.bytes()[8..], &setup.encode());
    let mut pending = [Some(ce_owner::HtcSend {
        buffer: buffer(1, 28)?.ok_or("recovery setup buffer")?,
        reservation: frame.into_reservation(),
    })];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert_eq!(transport.published_umac_recovery_setup(), None);
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    assert_eq!(transport.published_umac_recovery_setup(), Some(setup));
    assert_eq!(transport.control_phase(), transport::ControlPhase::Running);
    assert_eq!(
        transport.prepare_umac_recovery_setup(setup).err(),
        Some(transport::Error::UmacRecoveryAlreadyPublished)
    );
    // An unsolicited duplicate version response faults the boot, but the
    // original DMA extent is still exposed to the retirement owner.
    assert_eq!(
        transport.receive(PIPE.boot, 5, &[0, 7, 3, 0], None),
        Err(transport::Error::ControlState)
    );
    assert_eq!(transport.control_phase(), transport::ControlPhase::Faulted);
    assert_eq!(transport.published_umac_recovery_setup(), Some(setup));
    Ok(())
}

#[test]
fn umac_recovery_setup_requires_original_firmware_service() -> Result<(), String> {
    use wireless_ath12k::{
        ce_hw::Chip,
        htt::{MetadataVersion, umac_recovery::Setup},
        srng_hw::DmaRegion,
    };
    let (mut transport, _) = radio_initialized()?;
    let version = check(transport.prepare_htt_version(MetadataVersion::V2))?;
    check(transport.published(version.into_reservation(), None))?;
    check(transport.receive(PIPE.boot, 5, &[0, 7, 3, 0], None))?;
    let setup = check(Setup::new(
        PIPE.boot,
        check(DmaRegion::new(0x1234_8000, 12))?,
        Chip::Qcn6432,
    ))?;
    assert_eq!(
        transport.prepare_umac_recovery_setup(setup).err(),
        Some(transport::Error::UmacRecoveryUnsupported)
    );
    assert_eq!(transport.published_umac_recovery_setup(), None);
    assert_eq!(transport.control_phase(), transport::ControlPhase::Running);
    Ok(())
}

#[path = "support/umac_recovery.rs"]
mod recovery_fixture;

#[test]
fn paired_umac_start_reaches_original_ce_only_once_after_setup() -> Result<(), String> {
    use recovery_fixture::{Event as RecoveryEvent, Firmware};
    use wireless_ath12k::{
        ce_hw::Chip,
        htt::{
            MetadataVersion,
            umac_recovery::{Pair, PairProgress, Setup},
        },
        srng_hw::DmaRegion,
    };
    let (mut transport, endpoint) = radio_initialized_with_recovery(true)?;
    let version = check(transport.prepare_htt_version(MetadataVersion::V2))?;
    check(transport.published(version.into_reservation(), None))?;
    check(transport.receive(PIPE.boot, 5, &[0, 7, 3, 0], None))?;
    let hybrid = check(Setup::new(
        PIPE.boot,
        check(DmaRegion::new(0x1234_8000, 12))?,
        Chip::Qcn6432,
    ))?;
    let integrated = check(Setup::new(
        BootIdentity {
            device: PIPE.boot.device.saturating_add(1),
            ..PIPE.boot
        },
        check(DmaRegion::new(0x1234_9000, 12))?,
        Chip::Ipq5332,
    ))?;
    let mut pair = check(Pair::new(integrated, hybrid, core::num::NonZeroU64::MIN))?;
    let mut fw = Firmware::new([integrated, hybrid]);
    fw.request(0, 16);
    assert_eq!(check(pair.advance(&mut fw))?, PairProgress::Started);
    let [RecoveryEvent::Start(foreign), RecoveryEvent::Start(start)] = fw.events[1..3] else {
        return Err("missing paired starts".into());
    };
    assert_eq!(start.encode(), [0x22, 0, 0, 0]);
    assert_eq!(
        transport.prepare_umac_recovery_start(start).err(),
        Some(transport::Error::UmacRecoverySetupMismatch)
    );
    let setup = check(transport.prepare_umac_recovery_setup(hybrid))?;
    check(transport.published(setup.into_reservation(), None))?;
    assert_eq!(
        transport.prepare_umac_recovery_start(foreign).err(),
        Some(transport::Error::UmacRecoverySetupMismatch)
    );
    assert_eq!(
        transport.prepare(endpoint, &start.encode()).err(),
        Some(transport::Error::ControlState)
    );

    let frame = check(transport.prepare_umac_recovery_start(start))?;
    assert_eq!(&frame.bytes()[8..], &[0x22, 0, 0, 0]);
    assert_eq!(transport.published_umac_recovery_start(), None);
    check(transport.cancel(frame.into_reservation(), None))?;
    let frame = check(transport.prepare_umac_recovery_start(start))?;
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = tx_ring(backend.clone(), &mut slots)?;
    let mut pending = [Some(ce_owner::HtcSend {
        buffer: buffer(1, 12)?.ok_or("recovery start buffer")?,
        reservation: frame.into_reservation(),
    })];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert_eq!(transport.published_umac_recovery_start(), None);
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    assert_eq!(transport.published_umac_recovery_start(), Some(start));
    assert_eq!(
        transport.prepare_umac_recovery_start(start).err(),
        Some(transport::Error::UmacRecoveryStartReplay)
    );
    Ok(())
}

#[test]
fn wmi_echo_receipt_requires_real_ce_publication_and_firmware_reply() -> Result<(), String> {
    use wireless_ath12k::{transport::Inbound, wmi_echo::State};

    let (mut transport, _) = radio_initialized()?;
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
    let mut tx = check(Tx::new(&mut Some((
        initialized,
        backend.clone(),
        &mut slots,
    ))))?;
    let frame = check(transport.prepare_echo())?;
    let ticket = frame.ticket();
    let endpoint = ticket.endpoint();
    let mut payload = [1, 0xd0, 1, 0, 4, 0, 0x36, 0, 0, 0, 0, 0];
    payload[8..].copy_from_slice(&ticket.cookie().get().to_le_bytes());
    let reply = wmi_fixture::htc_event(endpoint, &payload)?;
    let mut pending = [vdev_packet(frame, 42)?];
    let initial = transport.reserved(endpoint);
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert!(pending[0].is_some());
    assert_eq!(transport.reserved(endpoint), initial);
    assert_eq!(transport.echo_state(ticket), State::Prepared);
    assert_eq!(
        check(transport.receive(PIPE.boot, 2, &reply, None))?,
        Inbound::Echo {
            receipt: None,
            poll_tx_pipe: 3
        }
    );
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    assert!(pending[0].is_none());
    assert_eq!(transport.reserved(endpoint), 0);
    assert_eq!(transport.echo_state(ticket), State::Awaiting);
    backend.remote(4);
    check(tx.refresh(HTC_PIPE))?;
    assert_eq!(
        check(tx.complete(HTC_PIPE))?
            .ok_or("completed echo packet")?
            .into_owner(),
        42
    );
    // Returning the original DMA owner is not a firmware receipt.
    assert_eq!(transport.echo_state(ticket), State::Awaiting);
    let Inbound::Echo {
        receipt: Some(receipt),
        ..
    } = check(transport.receive(PIPE.boot, 2, &reply, None))?
    else {
        return Err("firmware echo receipt".into());
    };
    assert_eq!(receipt.ticket(), ticket);
    assert_eq!(transport.echo_state(ticket), State::Received(receipt));
    Ok(())
}

#[path = "support/sawf.rs"]
mod sawf_fixture;

fn sawf_associated_binding(
    transport: &mut Transport,
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    endpoint: Endpoint,
) -> Result<wireless_ath12k::sawf::Binding, String> {
    sawf_associated_binding_with(transport, peers, endpoint, |_, _, _| Ok(()))
}

fn sawf_associated_binding_with(
    transport: &mut Transport,
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    endpoint: Endpoint,
    mapped: impl FnOnce(
        &mut Transport,
        &mut wireless_ath12k::peer::Registry<'_>,
        wireless_ath12k::peer::LinkId,
    ) -> Result<(), String>,
) -> Result<wireless_ath12k::sawf::Binding, String> {
    use wireless_ath12k::{peer::Command, wmi::MessageId, wmi_assoc::Association};
    let vif = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(vdev_create(vif), Some(peers)))?;
    check(transport.published(create.into_reservation(), Some(peers)))?;
    let link = mapped_association_peer(transport, peers, vif)?;
    mapped(transport, peers, link)?;
    let parameters = Association {
        nss: 2,
        new_assoc: true,
        legacy_rates: &[2, 4, 11, 22],
        ..Association::default()
    };
    let frame = check(transport.prepare_peer(
        peers,
        Command::Associate {
            link,
            parameters: &parameters,
        },
        &mut [0; wireless_ath12k::wmi_assoc::MAX_BYTES],
    ))?;
    check(transport.published(frame.into_reservation(), Some(peers)))?;
    let confirmation = vdev_response(
        endpoint,
        MessageId::PEER_ASSOCIATED,
        434,
        &[vif.vdev, 2, 0x0100],
    )?;
    check(transport.receive(PIPE.boot, 2, &confirmation, Some(peers)))?;
    check(peers.activate(link))?;
    Ok(wireless_ath12k::sawf::Binding {
        route: check(peers.live_link(link))?,
        interface: vif.incarnation,
        peer: NonZeroU64::MIN.saturating_add(57),
    })
}

fn reject_foreign_class_publication(
    transport: &mut Transport,
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    endpoint: Endpoint,
    table: &mut sawf_fixture::ClassTable,
    consumer: wireless_ath12k::sawf::class_owner::Consumer,
) -> Result<(), String> {
    use wireless_ath12k::sawf::class_owner;
    for command in [0x49001u32, 0x49002] {
        assert_eq!(
            transport.prepare(endpoint, &command.to_le_bytes()).err(),
            Some(transport::Error::ControlState)
        );
    }
    let available = transport.available(endpoint);
    let frame =
        check(transport.prepare_sawf_class(table, consumer.class()))?.ok_or("class frame")?;
    let ticket = frame.ticket();
    assert_eq!(
        &frame.bytes()[8..20],
        &[1, 0x90, 4, 0, 0x38, 0, 0x0a, 4, 127, 0, 0, 0]
    );
    let rejected = transport
        .published(frame.into_reservation(), Some(peers))
        .err()
        .ok_or("generic publication")?;
    assert_eq!(rejected.reason, transport::Error::InvalidReservation);
    let rejected = transport
        .cancel(rejected.reservation, Some(peers))
        .err()
        .ok_or("generic cancellation")?;
    assert_eq!(rejected.reason, transport::Error::InvalidReservation);
    let mut foreign = sawf_fixture::class_table(NonZeroU64::MIN.saturating_add(1), PIPE.boot)?;
    let rejected = transport
        .cancel_sawf_class(&mut foreign, rejected.reservation)
        .err()
        .ok_or("foreign cancellation")?;
    assert_eq!(
        rejected.reason,
        transport::Error::SawfClass(class_owner::Error::Identity)
    );
    check(table.validate(ticket))?;
    assert!(transport.available(endpoint) < available);
    check(transport.cancel_sawf_class(table, rejected.reservation))?;
    assert_eq!(transport.available(endpoint), available);
    assert_eq!(table.submitted(consumer), Ok(false));

    Ok(())
}

// A scoped publication is a single original command, even when another
// ordinary service reservation has valid credits and the same CE pipe.
fn reject_mixed_sawf_batch(
    transport: &mut Transport,
    endpoint: Endpoint,
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    table: &mut sawf_fixture::ClassTable,
    ticket: wireless_ath12k::sawf::class_owner::Ticket,
    original: ce_owner::HtcSend<u32>,
) -> Result<ce_owner::HtcSend<u32>, String> {
    let extra = check(transport.prepare(endpoint, &[0]))?;
    let before = (transport.available(endpoint), transport.reserved(endpoint));
    let extra = check(transport.publish_sawf_class(table, ticket, |transport| {
        let rejected = transport
            .published(extra, None)
            .err()
            .ok_or("direct publish")?;
        assert_eq!(rejected.reason, transport::Error::InvalidReservation);
        let rejected = transport
            .cancel(rejected.reservation, None)
            .err()
            .ok_or("direct cancel")?;
        assert_eq!(rejected.reason, transport::Error::InvalidReservation);
        Ok::<_, String>(rejected.reservation)
    }))??;
    assert_eq!(
        (transport.available(endpoint), transport.reserved(endpoint)),
        before
    );
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = check(Tx::new(&mut Some((
        initialize(HTC_PIPE)?.tx.ok_or("source")?,
        backend,
        &mut slots,
    ))))?;
    let mut batch = [
        Some(original),
        Some(ce_owner::HtcSend {
            buffer: buffer(2, 9)?.ok_or("buffer")?,
            reservation: extra,
        }),
    ];
    for _ in 0..2 {
        let result = check(transport.publish_sawf_class(table, ticket, |transport| {
            tx.submit_htc(HTC_PIPE, transport, &mut batch, Some(peers))
        }))?;
        assert_eq!(
            result,
            Err(IoError::Owner(ce_owner::Error::Transport(
                transport::Error::InvalidReservation
            )))
        );
        assert_eq!(
            (transport.available(endpoint), transport.reserved(endpoint)),
            before
        );
        assert!(batch.iter().all(Option::is_some));
        check(table.validate(ticket))?;
        batch.swap(0, 1);
    }
    let [original, extra] = batch;
    check(transport.cancel(extra.ok_or("extra")?.reservation, None))?;
    original.ok_or_else(|| "original SAWF owner".into())
}

#[test]
fn wsi_and_sawf_reject_each_others_original_publication_authority() -> Result<(), String> {
    use wireless_ath12k::sawf;
    with_peer_registry(|peers| {
        let (transport, endpoint) = runtime_with_wsi()?;
        let (mut transport, endpoint) = program_vdev_runtime(transport, endpoint)?;
        let binding = sawf_associated_binding(&mut transport, peers, endpoint)?;
        let (policy, install) = sawf_fixture::admit(binding)?;
        let entry = sawf_fixture::entry(&policy, install)?;
        let mut classes = sawf_fixture::class_table(NonZeroU64::MIN, PIPE.boot)?;
        let consumer = check(classes.attach(peers, binding, entry, sawf::Extras::default()))?;
        let class_frame = check(transport.prepare_sawf_class(&mut classes, consumer.class()))?
            .ok_or("class frame")?;
        let class_ticket = class_frame.ticket();

        let mut owner = wsi_owner(&transport, NonZeroU64::MIN)?;
        check(owner.observe(NonZeroU64::MIN, peers, &[]))?;
        let frame = check(transport.prepare_wsi_load(&mut owner))?.ok_or("WSI frame")?;
        let ticket = frame.ticket();
        let radio = ticket.radio;
        let before = (transport.available(endpoint), transport.reserved(endpoint));

        let mut nested_called = false;
        check(
            transport.publish_wsi_load(&mut owner, peers, &[], ticket, |transport, _| {
                assert_eq!(
                    transport.publish_sawf_class(&mut classes, class_ticket, |_| {
                        nested_called = true;
                    }),
                    Err(transport::Error::InvalidReservation)
                );
            }),
        )?;
        check(
            transport.publish_sawf_class(&mut classes, class_ticket, |transport| {
                assert_eq!(
                    transport.publish_wsi_load(&mut owner, peers, &[], ticket, |_, _| {
                        nested_called = true;
                    }),
                    Err(transport::Error::InvalidReservation)
                );
            }),
        )?;
        assert!(!nested_called);
        assert_eq!(
            (transport.available(endpoint), transport.reserved(endpoint)),
            before
        );
        assert_eq!(owner.submitted(radio), None);
        assert_eq!(classes.submitted(consumer), Ok(false));

        check(transport.cancel_wsi_load(&mut owner, frame.into_reservation()))?;
        check(transport.cancel_sawf_class(&mut classes, class_frame.into_reservation()))?;
        assert_eq!(transport.reserved(endpoint), 0);
        Ok(())
    })
}

#[test]
fn sawf_class_transport_preserves_credits_and_class_owner_until_real_doorbell() -> Result<(), String>
{
    use wireless_ath12k::sawf::{self, class_owner};
    with_peer_registry(|peers| {
        let (mut transport, endpoint) = vdev_runtime()?;
        let binding = sawf_associated_binding(&mut transport, peers, endpoint)?;
        let (mut authority, install) = sawf_fixture::admit(binding)?;
        let entry = sawf_fixture::entry(&authority, install)?;
        let mut table = sawf_fixture::class_table(NonZeroU64::MIN, PIPE.boot)?;
        let consumer = check(table.attach(peers, binding, entry, sawf::Extras::default()))?;
        reject_foreign_class_publication(&mut transport, peers, endpoint, &mut table, consumer)?;

        let frame =
            check(transport.prepare_sawf_class(&mut table, consumer.class()))?.ok_or("retry")?;
        let ticket = frame.ticket();
        let length = check(u16::try_from(frame.bytes().len()))?;
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots,
        ))))?;
        let mut pending = [Some(ce_owner::HtcSend {
            buffer: buffer(1, length)?.ok_or("buffer")?,
            reservation: frame.into_reservation(),
        })];
        pending[0] = Some(reject_mixed_sawf_batch(
            &mut transport,
            endpoint,
            peers,
            &mut table,
            ticket,
            pending[0].take().ok_or("original")?,
        )?);
        let credits = transport.reserved(endpoint);
        assert!(
            tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, Some(peers))
                .is_err()
        );
        assert_eq!(transport.reserved(endpoint), credits);
        backend.0.borrow_mut().fail_at = Some(0);
        let failed = check(
            transport.publish_sawf_class(&mut table, ticket, |transport| {
                tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers))
            }),
        )?;
        assert_eq!(failed, Err(IoError::Io("write")));
        assert_eq!(transport.reserved(endpoint), credits);
        assert_eq!(table.submitted(consumer), Ok(false));
        backend.0.borrow_mut().fail_at = None;
        let submitted = check(
            transport.publish_sawf_class(&mut table, ticket, |transport| {
                tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers))
            }),
        )?;
        assert_eq!(check(submitted)?, 1);
        assert_eq!(transport.reserved(endpoint), 0);
        assert_eq!(table.submitted(consumer), Ok(true));
        assert_eq!(sawf_fixture::entry(&authority, install)?.accepted, None);
        // No queue mapping or peer latency was installed by this transaction.
        check(authority.finish_install(
            install,
            wireless_mac80211::service_policy::Install::Rejected,
            sawf_fixture::stamp(100_001),
        ))?;
        check(table.retire_consumer(consumer))?;
        let disable =
            check(transport.prepare_sawf_class(&mut table, consumer.class()))?.ok_or("disable")?;
        assert_eq!(disable.ticket().action(), class_owner::Action::Disable);
        assert_eq!(
            &disable.bytes()[8..],
            &[2, 0x90, 4, 0, 4, 0, 0x0b, 4, 127, 0, 0, 0]
        );
        check(transport.cancel_sawf_class(&mut table, disable.into_reservation()))?;
        let retry = check(transport.prepare_sawf_class(&mut table, consumer.class()))?
            .ok_or("disable retry")?;
        assert_eq!(retry.ticket().action(), class_owner::Action::Disable);
        check(transport.cancel_sawf_class(&mut table, retry.into_reservation()))?;
        Ok(())
    })
}

#[test]
fn sawf_relative_latency_owns_exact_peer_and_shared_attempt_until_actual_effect()
-> Result<(), String> {
    sawf_latency_case::run()
}

mod sawf_latency_case {
    use super::*;
    use wireless_ath12k::{
        peer,
        platform_lifecycle::{Inventory, MAX_DEVICES},
        sawf::peer_owner::{Effect, Error, LatencySlot, State, Table, Ticket},
        wmi_assoc::Association,
    };
    use wireless_mac80211::service_policy::{Contract, Install, Removal, Targets};

    struct Case {
        transport: Transport,
        endpoint: Endpoint,
        authority: sawf_fixture::Owner,
        table: Table<Vec<LatencySlot>>,
        binding: wireless_ath12k::sawf::Binding,
        install: wireless_mac80211::service_policy::Operation,
    }
    impl Case {
        fn cancel_add(&mut self, peers: &mut peer::Registry<'_>) -> Result<Ticket, String> {
            let Self {
                transport,
                authority,
                table,
                binding,
                install,
                endpoint,
                ..
            } = self;
            let binding = *binding;
            let install = *install;
            let endpoint = *endpoint;
            let link = binding.route.link;
            let policy = install.ticket();
            assert_eq!(
                transport.prepare(endpoint, &0x47002u32.to_le_bytes()).err(),
                Some(transport::Error::ControlState)
            );
            let before = transport.available(endpoint);
            let first =
                check(transport.prepare_sawf_latency(table, authority, peers, binding, install))?;
            let first_ticket = first.ticket();
            assert_eq!(table.state(policy), State::Prepared);
            assert!(table.blocks_peer(link));
            assert!(table.blocks_vif(binding.route.spec.vif));
            assert_eq!(peers.begin_delete(link), Err(peer::Error::Busy));
            assert_eq!(
                peers.begin_station_delete(binding.route.station),
                Err(peer::Error::Busy)
            );
            assert_eq!(
                table.complete(
                    authority,
                    peers,
                    first_ticket,
                    Effect::Added(sawf_fixture::target()?)
                ),
                Err(Error::Busy)
            );
            let reservation = transport
                .cancel(first.into_reservation(), Some(peers))
                .err()
                .ok_or("generic cancellation")?
                .reservation;
            check(transport.cancel_sawf_latency(table, reservation, peers))?;
            assert_eq!(transport.available(endpoint), before);
            assert_eq!(table.state(policy), State::Absent);
            assert!(!table.blocks_peer(link));
            let reassociate = check(peers.prepare_associate(
                link,
                &Association {
                    nss: 1,
                    new_assoc: false,
                    ..Association::default()
                },
                &mut [0; wireless_ath12k::wmi_assoc::MAX_BYTES],
            ))?;
            check(peers.cancel(reassociate.ticket()))?;

            Ok(first_ticket)
        }
        fn publish_add(
            &mut self,
            peers: &mut peer::Registry<'_>,
            first_ticket: Ticket,
            backend: &Backend,
            tx: &mut Tx<u32, Backend, &mut [OwnerSlot<u32>]>,
        ) -> Result<Contract, String> {
            let Self {
                transport,
                authority,
                table,
                binding,
                install,
                endpoint,
                ..
            } = self;
            let binding = *binding;
            let install = *install;
            let endpoint = *endpoint;
            let link = binding.route.link;
            let policy = install.ticket();
            let add =
                check(transport.prepare_sawf_latency(table, authority, peers, binding, install))?;
            let ticket = add.ticket();
            assert_ne!(ticket, first_ticket);
            assert_eq!(&add.bytes()[8..12], &0x47002u32.to_le_bytes());
            assert_eq!(
                &add.bytes()[36..48],
                &[10, 0, 0, 0, 0xdc, 5, 0, 0, 25, 0, 0, 0]
            );
            assert_eq!(
                table.complete(authority, peers, first_ticket, Effect::Unchanged),
                Err(Error::Identity)
            );
            let length = check(u16::try_from(add.bytes().len()))?;
            let mut pending = [Some(ce_owner::HtcSend {
                buffer: buffer(1, length)?.ok_or("buffer")?,
                reservation: add.into_reservation(),
            })];
            let credits = transport.reserved(endpoint);
            assert!(
                tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers))
                    .is_err()
            );
            backend.0.borrow_mut().fail_at = Some(0);
            let failed = check(transport.publish_sawf_latency(
                table,
                authority,
                peers,
                ticket,
                |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers)),
            ))?;
            assert_eq!(failed, Err(IoError::Io("write")));
            assert_eq!(transport.reserved(endpoint), credits);
            assert_eq!(table.state(policy), State::Prepared);
            backend.0.borrow_mut().fail_at = None;
            let submitted = check(transport.publish_sawf_latency(
                table,
                authority,
                peers,
                ticket,
                |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers)),
            ))?;
            assert_eq!(check(submitted)?, 1);
            assert_eq!(table.state(policy), State::Awaiting);
            assert_eq!(transport.reserved(endpoint), 0);
            assert_eq!(peers.begin_delete(link), Err(peer::Error::Busy));
            assert_eq!(sawf_fixture::entry(authority, install)?.accepted, None);
            let actual = Contract::new(
                NonZeroU64::MIN.saturating_add(1_999_999),
                Targets {
                    minimum_bps: 2_000_000,
                    interval_us: Some(sawf_fixture::nz(15_000)?),
                    burst_bytes: Some(sawf_fixture::nz(2000)?),
                    delay_us: Some(sawf_fixture::nz(30_000)?),
                },
            )
            .ok_or("actual contribution")?;
            check(table.complete(authority, peers, ticket, Effect::Added(actual)))?;
            assert_eq!(table.state(policy), State::Installed(actual));
            Ok(actual)
        }
        fn remove(
            &mut self,
            peers: &mut peer::Registry<'_>,
            actual: Contract,
            tx: &mut Tx<u32, Backend, &mut [OwnerSlot<u32>]>,
        ) -> Result<(), String> {
            let Self {
                transport,
                authority,
                table,
                binding,
                install,
                ..
            } = self;
            let binding = *binding;
            let install = *install;
            let link = binding.route.link;
            let policy = install.ticket();
            // Other programming owners can establish a different aggregate
            // acceptance. Removal must use the original latency contribution.
            check(authority.finish_install(
                install,
                Install::Accepted(sawf_fixture::target()?),
                sawf_fixture::stamp(100_001),
            ))?;
            let remove = check(authority.remove(policy, sawf_fixture::stamp(100_002)))?;
            let sub =
                check(transport.prepare_sawf_latency(table, authority, peers, binding, remove))?;
            let sub_ticket = sub.ticket();
            assert_eq!(
                &sub.bytes()[36..48],
                &[15, 0, 0, 0, 0xd0, 7, 0, 0, 30, 0, 0, 0]
            );
            assert_eq!(&sub.bytes()[52..60], &[0xd0, 7, 0, 0, 5, 0x2a, 0x10, 0]);
            check(transport.cancel_sawf_latency(table, sub.into_reservation(), peers))?;
            assert_eq!(table.state(policy), State::Installed(actual));
            check(authority.finish_remove(
                remove,
                Removal::Rejected,
                sawf_fixture::stamp(100_003),
            ))?;
            let remove_again = check(authority.remove(policy, sawf_fixture::stamp(100_004)))?;
            assert_eq!(
                transport
                    .prepare_sawf_latency(table, authority, peers, binding, remove)
                    .err(),
                Some(transport::Error::SawfLatency(Error::Policy(
                    wireless_mac80211::service_policy::Error::Stale
                )))
            );
            let sub = check(transport.prepare_sawf_latency(
                table,
                authority,
                peers,
                binding,
                remove_again,
            ))?;
            let ticket = sub.ticket();
            assert_ne!(ticket, sub_ticket);
            let length = check(u16::try_from(sub.bytes().len()))?;
            let mut pending = [Some(ce_owner::HtcSend {
                buffer: buffer(2, length)?.ok_or("buffer")?,
                reservation: sub.into_reservation(),
            })];
            let result = check(transport.publish_sawf_latency(
                table,
                authority,
                peers,
                ticket,
                |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers)),
            ))?;
            assert_eq!(check(result)?, 1);
            check(table.complete(authority, peers, ticket, Effect::Removed))?;
            assert_eq!(table.state(policy), State::Absent);
            check(authority.finish_remove(
                remove_again,
                Removal::Removed,
                sawf_fixture::stamp(100_005),
            ))?;
            check(peers.begin_delete(link))?;
            Ok(())
        }
    }
    pub fn run() -> Result<(), String> {
        with_peer_registry(|peers| {
            let (mut transport, endpoint) = vdev_runtime()?;
            let binding = sawf_associated_binding(&mut transport, peers, endpoint)?;
            publish_vdev_start(&mut transport, binding.route.spec.vif, endpoint)?;
            let (authority, install) = sawf_fixture::admit(binding)?;
            let mut boots = [None; MAX_DEVICES];
            boots[0] = Some(PIPE.boot);
            let table = check(Table::new(
                NonZeroU64::MIN,
                sawf_fixture::qualification(PIPE.boot)?,
                check(Inventory::new(&boots))?,
                (0..4).map(|_| LatencySlot::default()).collect::<Vec<_>>(),
            ))?;
            let mut case = Case {
                transport,
                endpoint,
                authority,
                table,
                binding,
                install,
            };
            let first = case.cancel_add(peers)?;
            let backend = Backend::default();
            let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
            let mut tx = check(Tx::new(&mut Some((
                initialize(HTC_PIPE)?.tx.ok_or("source")?,
                backend.clone(),
                &mut slots[..],
            ))))?;
            let actual = case.publish_add(peers, first, &backend, &mut tx)?;
            case.remove(peers, actual, &mut tx)
        })
    }
}

type SawfQueues =
    wireless_ath12k::sawf::queue_owner::Table<Vec<wireless_ath12k::sawf::queue_owner::PeerSlot>>;

fn sawf_queues(
    local: bool,
    ordered: bool,
) -> Result<SawfQueues, wireless_ath12k::sawf::queue_owner::Error> {
    use wireless_ath12k::{
        platform_lifecycle::{Inventory, MAX_DEVICES},
        sawf::queue_owner::{Error, PeerSlot, Profile, Table},
    };
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(PIPE.boot);
    Table::new(
        NonZeroU64::MIN,
        Profile {
            qualification: sawf_fixture::qualification(PIPE.boot).map_err(|_| Error::Identity)?,
            ordered_report: ordered,
            class_local_mutation: local,
        },
        Inventory::new(&boots).map_err(|_| Error::Identity)?,
        (0..4).map(|_| PeerSlot::default()).collect(),
    )
}

fn install_sawf_class(
    transport: &mut Transport,
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    table: &mut sawf_fixture::ClassTable,
    binding: wireless_ath12k::sawf::Binding,
    authority: &sawf_fixture::Owner,
    op: wireless_mac80211::service_policy::Operation,
) -> Result<wireless_ath12k::sawf::class_owner::Consumer, String> {
    let consumer = check(table.attach(
        peers,
        binding,
        sawf_fixture::entry(authority, op)?,
        wireless_ath12k::sawf::Extras::default(),
    ))?;
    let frame =
        check(transport.prepare_sawf_class(table, consumer.class()))?.ok_or("class frame")?;
    let ticket = frame.ticket();
    let length = check(u16::try_from(frame.bytes().len()))?;
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = check(Tx::new(&mut Some((
        initialize(HTC_PIPE)?.tx.ok_or("source")?,
        Backend::default(),
        &mut slots,
    ))))?;
    let mut pending = [Some(ce_owner::HtcSend {
        buffer: buffer(1, length)?.ok_or("buffer")?,
        reservation: frame.into_reservation(),
    })];
    let result = check(transport.publish_sawf_class(table, ticket, |transport| {
        tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers))
    }))?;
    assert_eq!(check(result)?, 1);
    Ok(consumer)
}

fn publish_sawf_queue(
    transport: &mut Transport,
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    queues: &mut SawfQueues,
    authority: &sawf_fixture::Owner,
    frame: transport::SawfQueueFrame,
) -> Result<(), String> {
    let ticket = frame.ticket();
    let length = check(u16::try_from(frame.bytes().len()))?;
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = tx_ring(backend.clone(), &mut slots)?;
    let mut pending = [Some(ce_owner::HtcSend {
        buffer: buffer(1, length)?.ok_or("buffer")?,
        reservation: frame.into_reservation(),
    })];
    assert!(
        tx.submit_htc(TX_PIPE, transport, &mut pending, Some(peers))
            .is_err()
    );
    backend.0.borrow_mut().fail_at = Some(0);
    let failed = check(transport.publish_sawf_queue(
        queues,
        authority,
        peers,
        ticket,
        |transport, peers| tx.submit_htc(TX_PIPE, transport, &mut pending, Some(peers)),
    ))?;
    assert_eq!(failed, Err(IoError::Io("write")));
    backend.0.borrow_mut().fail_at = None;
    let result = check(transport.publish_sawf_queue(
        queues,
        authority,
        peers,
        ticket,
        |transport, peers| tx.submit_htc(TX_PIPE, transport, &mut pending, Some(peers)),
    ))?;
    assert_eq!(check(result)?, 1);
    Ok(())
}

fn sawf_report(
    transport: &mut Transport,
    binding: wireless_ath12k::sawf::Binding,
    records: &[(u8, u8)],
) -> Result<wireless_ath12k::sawf::queue_owner::Observation, String> {
    let [p0, p1] = binding.route.peer.peer.to_le_bytes();
    let mut bytes = vec![0x2d, 0, p0, p1];
    for &(tid, class) in records {
        bytes.extend_from_slice(&[tid, class, 0, 0]);
    }
    let transport::Inbound::SawfQueue {
        observation,
        poll_tx_pipe: None,
    } = check(transport.receive(PIPE.boot, 5, &bytes, None))?
    else {
        return Err("unqualified report route".into());
    };
    Ok(observation)
}

fn sawf_map_records(mapped: &[(u8, u8)]) -> [(u8, u8); 8] {
    core::array::from_fn(|tid| {
        let tid = u8::try_from(tid).unwrap_or_default();
        (
            tid,
            mapped
                .iter()
                .find(|&(key, _)| *key == tid)
                .map_or(255, |&(_, class)| class),
        )
    })
}

fn sawf_queue_step(
    transport: &mut Transport,
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    queues: &mut SawfQueues,
    authority: &sawf_fixture::Owner,
    binding: wireless_ath12k::sawf::Binding,
    expected: &[u8],
) -> Result<(), String> {
    let frame = check(transport.prepare_sawf_queue(queues, authority, peers, binding))?;
    assert_eq!(&frame.bytes()[8..], expected);
    publish_sawf_queue(transport, peers, queues, authority, frame)
}

struct SawfClassPair<Q> {
    transport: Transport,
    authority: sawf_fixture::Owner,
    classes: sawf_fixture::ClassTable,
    queues: Q,
    binding: wireless_ath12k::sawf::Binding,
    install: wireless_mac80211::service_policy::Operation,
    other: wireless_mac80211::service_policy::Operation,
    first: wireless_ath12k::sawf::class_owner::Consumer,
    second: wireless_ath12k::sawf::class_owner::Consumer,
}

impl SawfClassPair<SawfQueues> {
    fn discover_baseline(
        &mut self,
        peers: &mut wireless_ath12k::peer::Registry<'_>,
    ) -> Result<(), String> {
        use wireless_ath12k::sawf::class_owner;
        use wireless_ath12k::sawf::queue_owner::Error;
        use wireless_ath12k::sawf::queue_owner::State;
        let Self {
            transport,
            authority,
            classes,
            queues,
            binding,
            install,
            first,
            ..
        } = self;
        let binding = *binding;
        let [p0, p1] = binding.route.peer.peer.to_le_bytes();
        let install = *install;
        let first = *first;
        let htt = transport.service_endpoint(Service::HTT).ok_or("HTT")?;
        for command in [0x1c, 0x1d, 0x1e] {
            assert_eq!(
                transport.prepare(htt, &[command, 0, p0, p1]).err(),
                Some(transport::Error::ControlState)
            );
        }
        let query = [0x1e, 255, p0, p1, 0, 0, 0, 0];
        let empty = sawf_map_records(&[]);
        assert_eq!(
            check(queues.begin(authority, classes, peers, binding, install, first))?,
            State::Baseline
        );
        assert_eq!(
            classes.retire_consumer(first),
            Err(class_owner::Error::Busy)
        );
        assert_eq!(
            peers.begin_delete(binding.route.link),
            Err(wireless_ath12k::peer::Error::Busy)
        );
        let frame = check(transport.prepare_sawf_queue(queues, authority, peers, binding))?;
        assert_eq!(&frame.bytes()[8..], &query);
        let reservation = transport
            .cancel(frame.into_reservation(), Some(peers))
            .err()
            .ok_or("generic cancel")?
            .reservation;
        check(transport.cancel_sawf_queue(queues, reservation))?;
        assert_eq!(queues.state(binding), State::Baseline);
        // Reports already received before the query must not become its
        // response just because deferred processing happens later.
        let early = sawf_report(transport, binding, &empty)?;
        sawf_queue_step(transport, peers, queues, authority, binding, &query)?;
        assert_eq!(
            queues.observe(authority, classes, peers, early),
            Err(Error::Identity)
        );
        let baseline = sawf_report(transport, binding, &empty)?;
        assert_eq!(
            check(queues.observe(authority, classes, peers, baseline))?,
            State::Change
        );
        Ok(())
    }

    fn install_first(
        &mut self,
        peers: &mut wireless_ath12k::peer::Registry<'_>,
    ) -> Result<wireless_ath12k::sawf::queue_owner::DefaultTx, String> {
        use wireless_ath12k::sawf::queue_owner::{Error, State};
        use wireless_ieee80211::qos::Tid;
        use wireless_mac80211::service_policy::Install;
        self.discover_baseline(peers)?;
        let Self {
            transport,
            authority,
            classes,
            queues,
            binding,
            install,
            first,
            ..
        } = self;
        let binding = *binding;
        let install = *install;
        let first = *first;
        let [p0, p1] = binding.route.peer.peer.to_le_bytes();
        let query = [0x1e, 255, p0, p1, 0, 0, 0, 0];
        let tid = Tid::new(5).ok_or("tid")?;
        sawf_queue_step(
            transport,
            peers,
            queues,
            authority,
            binding,
            &[0x1c, 127, p0, p1],
        )?;
        assert_eq!(queues.state(binding), State::Query);
        assert_eq!(queues.mapped(peers, binding, tid, install.ticket()), None);
        sawf_queue_step(transport, peers, queues, authority, binding, &query)?;
        let mapped = sawf_map_records(&[(5, 127)]);
        let report = sawf_report(transport, binding, &mapped)?;
        assert_eq!(
            check(queues.observe(authority, classes, peers, report))?,
            State::Observed
        );
        assert_eq!(
            queues.mapped(peers, binding, tid, install.ticket()),
            Some(first.class())
        );
        assert_eq!(sawf_fixture::entry(authority, install)?.accepted, None);
        assert_eq!(
            queues.select_tx(authority, peers, binding, install.ticket()),
            Err(Error::Busy)
        );
        check(authority.finish_install(
            install,
            Install::Accepted(sawf_fixture::target()?),
            sawf_fixture::stamp(100_001),
        ))?;

        let selected = check(queues.select_tx(authority, peers, binding, install.ticket()))?;
        assert_eq!(selected.tid(), tid);
        assert_eq!(selected.class(), first.class());
        // Dropping preflight models a failed descriptor publication.
        drop(check(
            queues.authorize_tx(authority, peers, binding, selected),
        )?);

        Ok(selected)
    }
    fn install_second(
        &mut self,
        peers: &mut wireless_ath12k::peer::Registry<'_>,
    ) -> Result<(), String> {
        use wireless_ath12k::sawf::queue_owner::State;
        use wireless_ieee80211::qos::Tid;
        use wireless_mac80211::service_policy::Install;
        let Self {
            transport,
            authority,
            classes,
            queues,
            binding,
            install,
            other,
            first,
            second,
            ..
        } = self;
        let binding = *binding;
        let [p0, p1] = binding.route.peer.peer.to_le_bytes();
        let query = [0x1e, 255, p0, p1, 0, 0, 0, 0];
        let tid = Tid::new(5).ok_or("tid")?;
        let tid2 = Tid::new(6).ok_or("tid")?;
        let install = *install;
        let other = *other;
        let first = *first;
        let second = *second;
        // Independently qualified class-local mutation permits another
        // class without forgetting the first class's observed mapping.
        assert_eq!(
            check(queues.begin(authority, classes, peers, binding, other, second))?,
            State::Change
        );
        sawf_queue_step(
            transport,
            peers,
            queues,
            authority,
            binding,
            &[0x1c, 126, p0, p1],
        )?;
        sawf_queue_step(transport, peers, queues, authority, binding, &query)?;
        let both = sawf_report(transport, binding, &sawf_map_records(&[(5, 127), (6, 126)]))?;
        assert_eq!(
            check(queues.observe(authority, classes, peers, both))?,
            State::Observed
        );
        assert_eq!(
            queues.mapped(peers, binding, tid, install.ticket()),
            Some(first.class())
        );
        assert_eq!(
            queues.mapped(peers, binding, tid2, other.ticket()),
            Some(second.class())
        );
        check(authority.finish_install(
            other,
            Install::Accepted(sawf_fixture::target()?),
            sawf_fixture::stamp(100_002),
        ))?;

        Ok(())
    }
    fn remove_both(
        &mut self,
        peers: &mut wireless_ath12k::peer::Registry<'_>,
        selected: wireless_ath12k::sawf::queue_owner::DefaultTx,
    ) -> Result<(), String> {
        use wireless_ath12k::sawf::class_owner;
        use wireless_ath12k::sawf::queue_owner::Error;
        use wireless_ath12k::sawf::queue_owner::State;
        use wireless_ieee80211::qos::Tid;
        use wireless_mac80211::service_policy::Removal;
        let Self {
            transport,
            authority,
            classes,
            queues,
            binding,
            install,
            other,
            first,
            second,
            ..
        } = self;
        let binding = *binding;
        let [p0, p1] = binding.route.peer.peer.to_le_bytes();
        let query = [0x1e, 255, p0, p1, 0, 0, 0, 0];
        let tid = Tid::new(5).ok_or("tid")?;
        let tid2 = Tid::new(6).ok_or("tid")?;
        let empty = sawf_map_records(&[]);
        let install = *install;
        let other = *other;
        let first = *first;
        let second = *second;
        assert_eq!(
            queues
                .authorize_tx(authority, peers, binding, selected)
                .err(),
            Some(Error::Identity)
        );
        let current = check(queues.select_tx(authority, peers, binding, install.ticket()))?;
        let receipt = check(queues.authorize_tx(authority, peers, binding, current))?.commit();
        let remove = check(authority.remove(install.ticket(), sawf_fixture::stamp(100_003)))?;
        assert_eq!(
            queues.begin(authority, classes, peers, binding, remove, first),
            Err(Error::Busy)
        );
        assert_eq!(
            queues.select_tx(authority, peers, binding, install.ticket()),
            Err(Error::Busy)
        );
        check(queues.retire_tx(receipt))?;
        assert_eq!(
            check(queues.begin(authority, classes, peers, binding, remove, first))?,
            State::Change
        );
        sawf_queue_step(
            transport,
            peers,
            queues,
            authority,
            binding,
            &[0x1d, 127, p0, p1],
        )?;
        sawf_queue_step(transport, peers, queues, authority, binding, &query)?;
        let report = sawf_report(transport, binding, &sawf_map_records(&[(6, 126)]))?;
        assert_eq!(
            check(queues.observe(authority, classes, peers, report))?,
            State::Observed
        );
        assert_eq!(queues.mapped(peers, binding, tid, install.ticket()), None);
        assert_eq!(
            queues.mapped(peers, binding, tid2, other.ticket()),
            Some(second.class())
        );
        check(classes.retire_consumer(first))?;
        assert_eq!(
            classes.retire_consumer(second),
            Err(class_owner::Error::Busy)
        );
        check(authority.finish_remove(remove, Removal::Removed, sawf_fixture::stamp(100_004)))?;
        let remove = check(authority.remove(other.ticket(), sawf_fixture::stamp(100_005)))?;
        assert_eq!(
            check(queues.begin(authority, classes, peers, binding, remove, second))?,
            State::Change
        );
        sawf_queue_step(
            transport,
            peers,
            queues,
            authority,
            binding,
            &[0x1d, 126, p0, p1],
        )?;
        sawf_queue_step(transport, peers, queues, authority, binding, &query)?;
        let report = sawf_report(transport, binding, &empty)?;
        assert_eq!(
            check(queues.observe(authority, classes, peers, report))?,
            State::Absent
        );
        check(classes.retire_consumer(second))?;
        check(authority.finish_remove(remove, Removal::Removed, sawf_fixture::stamp(100_006)))?;
        check(peers.begin_delete(binding.route.link))?;
        Ok(())
    }
}

#[test]
fn sawf_peer_queue_map_retains_classes_and_uses_full_ingress_reports() -> Result<(), String> {
    use wireless_ath12k::sawf::queue_owner::Error;
    with_peer_registry(|peers| {
        let (mut transport, endpoint) = vdev_runtime()?;
        let binding = sawf_associated_binding(&mut transport, peers, endpoint)?;
        let (mut authority, install) = sawf_fixture::admit(binding)?;
        let other = sawf_fixture::request_for(&mut authority, binding, 6, 127)?;
        let mut classes = sawf_fixture::class_table(NonZeroU64::MIN, PIPE.boot)?;
        let first = install_sawf_class(
            &mut transport,
            peers,
            &mut classes,
            binding,
            &authority,
            install,
        )?;
        let second = install_sawf_class(
            &mut transport,
            peers,
            &mut classes,
            binding,
            &authority,
            other,
        )?;
        assert_eq!(sawf_queues(true, false).err(), Some(Error::Unsupported));
        let queues = check(sawf_queues(true, true))?;
        let mut case = SawfClassPair {
            transport,
            authority,
            classes,
            queues,
            binding,
            install,
            other,
            first,
            second,
        };
        let selected = case.install_first(peers)?;
        case.install_second(peers)?;
        case.remove_both(peers, selected)
    })
}

#[test]
fn sawf_incomplete_query_quarantines_original_peer_and_class() -> Result<(), String> {
    use wireless_ath12k::sawf::{
        class_owner,
        queue_owner::{Error, State},
    };
    with_peer_registry(|peers| {
        let (mut transport, endpoint) = vdev_runtime()?;
        let binding = sawf_associated_binding(&mut transport, peers, endpoint)?;
        let (authority, install) = sawf_fixture::admit(binding)?;
        let mut classes = sawf_fixture::class_table(NonZeroU64::MIN, PIPE.boot)?;
        let consumer = install_sawf_class(
            &mut transport,
            peers,
            &mut classes,
            binding,
            &authority,
            install,
        )?;
        let mut queues = check(sawf_queues(false, true))?;
        check(queues.begin(&authority, &mut classes, peers, binding, install, consumer))?;
        check(queues.abandon_unmapped(&mut classes, peers, binding))?;
        assert_eq!(queues.state(binding), State::Absent);
        check(queues.begin(&authority, &mut classes, peers, binding, install, consumer))?;
        let [p0, p1] = binding.route.peer.peer.to_le_bytes();
        sawf_queue_step(
            &mut transport,
            peers,
            &mut queues,
            &authority,
            binding,
            &[0x1e, 255, p0, p1, 0, 0, 0, 0],
        )?;
        let incomplete = sawf_report(&mut transport, binding, &[(5, 255)])?;
        assert_eq!(
            queues.observe(&authority, &mut classes, peers, incomplete),
            Err(Error::Uncertain)
        );
        assert_eq!(queues.state(binding), State::Uncertain);
        assert_eq!(
            queues.abandon_unmapped(&mut classes, peers, binding),
            Err(Error::Busy)
        );
        assert_eq!(
            classes.retire_consumer(consumer),
            Err(class_owner::Error::Busy)
        );
        assert_eq!(
            peers.begin_delete(binding.route.link),
            Err(wireless_ath12k::peer::Error::Busy)
        );
        assert_eq!(
            transport
                .prepare_sawf_queue(&mut queues, &authority, peers, binding)
                .err(),
            Some(transport::Error::SawfQueue(Error::Busy))
        );
        Ok(())
    })
}

type DynamicAssignments = wireless_ath12k::sawf::dynamic_owner::Table<
    Vec<wireless_ath12k::sawf::dynamic_owner::AssignmentSlot>,
>;

fn dynamic_profile() -> Result<wireless_ath12k::sawf::dynamic_owner::Profile, String> {
    use wireless_ath12k::sawf::{
        QueueLayout,
        dynamic_owner::{Profile, TidRouting},
    };
    Ok(Profile {
        qualification: sawf_fixture::qualification(PIPE.boot)?,
        layout: QueueLayout::Group,
        ordered_geometry: true,
        terminal_reuse: true,
        tid_routing: TidRouting::Mapped,
    })
}

fn dynamic_assignments(
    profile: wireless_ath12k::sawf::dynamic_owner::Profile,
) -> Result<DynamicAssignments, String> {
    use wireless_ath12k::platform_lifecycle::{Inventory, MAX_DEVICES};
    use wireless_ath12k::sawf::dynamic_owner::{AssignmentSlot, Table};
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(PIPE.boot);
    check(Table::new(
        NonZeroU64::MIN,
        profile,
        check(Inventory::new(&boots))?,
        (0..4).map(|_| AssignmentSlot::default()).collect(),
    ))
}

fn dynamic_mapping(
    transport: &mut Transport,
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    link: wireless_ath12k::peer::LinkId,
    host_queue: u8,
    mapped_tid: u8,
) -> Result<(), String> {
    let peer = check(peers.mapped_link(link))?.peer.peer;
    let header = 0x2e | u32::from(host_queue / 8) << 8 | u32::from(peer) << 16;
    let info =
        u32::from(mapped_tid) | u32::from(host_queue % 8) << 4 | u32::from(host_queue / 8) << 11;
    let mut bytes = header.to_le_bytes().to_vec();
    bytes.extend_from_slice(&info.to_le_bytes());
    let transport::Inbound::SawfDynamic {
        link: observed,
        mapping,
        poll_tx_pipe: None,
    } = check(transport.receive(PIPE.boot, 5, &bytes, Some(peers)))?
    else {
        return Err("dynamic queue ingress".into());
    };
    assert_eq!(observed, link);
    assert_eq!(mapping.host_queue, host_queue);
    assert_eq!(mapping.mapped_tid.get(), mapped_tid);
    Ok(())
}

fn dynamic_runtime() -> Result<(Transport, Endpoint), String> {
    let (transport, endpoint) = vdev_runtime_from(dynamic_discovery()?)?;
    program_vdev_runtime(transport, endpoint)
}

fn dynamic_discovery() -> Result<Transport, String> {
    use wireless_ath12k::{
        ce_hw::Chip,
        wmi_init::{Decap, MemoryProfile},
    };
    let (mut transport, wmi) = htc_transport_with_credits(PIPE.boot, HTC_PIPE.pipe, 32)?;
    for bytes in wmi_fixture::discovery_events_with_pdev(1, 2)? {
        check(transport.receive(PIPE.boot, 2, &wmi_fixture::htc_event(wmi, &bytes)?, None))?;
    }
    let plan = check(transport.wmi_plan(Chip::Qcn6432, MemoryProfile::Low256, Decap::NativeWifi))?
        .ok_or("discovery")?;
    let (transport, _) = radio_initialized_with_plan(transport, wmi, plan)?;
    Ok(transport)
}

fn dynamic_tx_descriptor(
    transport: &Transport,
    peers: &wireless_ath12k::peer::Registry<'_>,
    binding: wireless_ath12k::sawf::Binding,
    selection: wireless_ath12k::sawf::dynamic_owner::Selection,
) -> Result<(), String> {
    use wireless_ath12k::{
        cookie::Cookie,
        tcl::{Checksums, CommandBuffer, Mapping},
        tx_bank::{self, Packet, Route},
    };
    let plan = transport.radio_ready().ok_or("radio")?;
    let table = tx_bank_cases::initialize(plan.plan())?;
    let route = check(Route::capture(
        peers,
        check(transport.tx_config(binding.route.spec.vif))?,
        binding.route.link,
    ))?;
    let packet = Packet {
        tid: selection.tid().get(),
        checksums: Checksums::IPV4,
        raw_encryption: None,
    };
    assert_eq!(
        table.qualify_dynamic(route, Packet { tid: 4, ..packet }, selection),
        Err(tx_bank::Error::Foreign)
    );
    let qualified = check(table.qualify_dynamic(route, packet, selection))?;
    let command = check(qualified.policy().command(
        0,
        CommandBuffer::Direct {
            mapping: check(Mapping::new(0x1000, sawf_fixture::nz(128)?))?,
            packet_offset: 0,
            data_length: NonZeroU16::new(128).ok_or("length")?,
        },
    ))?;
    let wire = check(command.encode(check(Cookie::from_raw(1))?))?;
    let words = wire.as_chunks::<4>().0;
    let metadata = u32::from_le_bytes(words[3]) >> 16;
    let classification = u32::from_le_bytes(words[5]);
    assert_eq!(metadata, 0x1002 | selection.class().wire() << 3);
    assert_ne!(classification & 2, 0);
    // Reconstruct the physical queue index from actual TCL wire fields.
    let queue = ((classification >> 4) & 7)
        | ((classification >> 8) & 1) << 3
        | ((classification >> 2) & 3) << 4;
    assert_eq!(queue, u32::from(selection.host_queue()));
    Ok(())
}

impl SawfClassPair<DynamicAssignments> {
    fn allocate_and_check(
        &mut self,
        peers: &mut wireless_ath12k::peer::Registry<'_>,
    ) -> Result<
        (
            wireless_ath12k::sawf::dynamic_owner::Assignment,
            wireless_ath12k::sawf::dynamic_owner::Assignment,
            wireless_ath12k::sawf::dynamic_owner::Selection,
        ),
        String,
    > {
        use wireless_ath12k::sawf::class_owner;
        use wireless_ath12k::sawf::queue_owner::Error;
        use wireless_mac80211::service_policy::Install;
        let Self {
            transport,
            authority,
            classes,
            queues,
            binding,
            install,
            other,
            first,
            second,
            ..
        } = self;
        let binding = *binding;
        let install = *install;
        let other = *other;
        let first = *first;
        let second = *second;
        let a = check(queues.assign(authority, classes, peers, binding, install, first))?;
        let b = check(queues.assign(authority, classes, peers, binding, other, second))?;
        assert_eq!(queues.select(authority, peers, a), Err(Error::Busy));
        assert_eq!(
            classes.retire_consumer(first),
            Err(class_owner::Error::Busy)
        );
        assert_eq!(
            peers.begin_delete(binding.route.link),
            Err(wireless_ath12k::peer::Error::Busy)
        );
        check(authority.finish_install(
            install,
            Install::Accepted(sawf_fixture::target()?),
            sawf_fixture::stamp(100_001),
        ))?;
        check(authority.finish_install(
            other,
            Install::Accepted(sawf_fixture::target()?),
            sawf_fixture::stamp(100_002),
        ))?;
        let first_selection = check(queues.select(authority, peers, a))?;
        let second_selection = check(queues.select(authority, peers, b))?;
        assert_eq!(first_selection.host_queue(), 21);
        assert_eq!(second_selection.host_queue(), 31);
        dynamic_tx_descriptor(transport, peers, binding, second_selection)?;
        dynamic_tx_descriptor(transport, peers, binding, first_selection)?;
        {
            let _failed = check(queues.authorize_tx(authority, peers, second_selection))?;
        }
        Ok((a, b, first_selection))
    }
    fn retire_and_reuse(
        &mut self,
        peers: &mut wireless_ath12k::peer::Registry<'_>,
        a: wireless_ath12k::sawf::dynamic_owner::Assignment,
        b: wireless_ath12k::sawf::dynamic_owner::Assignment,
        first_selection: wireless_ath12k::sawf::dynamic_owner::Selection,
    ) -> Result<(), String> {
        use wireless_ath12k::sawf::queue_owner::Error;
        use wireless_mac80211::service_policy::Install;
        use wireless_mac80211::service_policy::Removal;
        let Self {
            transport,
            authority,
            classes,
            queues,
            binding,
            install,
            other,
            first,
            second,
            ..
        } = self;
        let binding = *binding;
        let install = *install;
        let other = *other;
        let first = *first;
        let second = *second;
        let receipt = check(queues.authorize_tx(authority, peers, first_selection))?.commit();
        let remove = check(authority.remove(install.ticket(), sawf_fixture::stamp(100_003)))?;
        assert_eq!(
            queues.release(authority, classes, peers, remove, a),
            Err(Error::Busy)
        );
        assert_eq!(queues.select(authority, peers, a), Err(Error::Busy));
        check(queues.retire_tx(receipt))?;
        check(queues.release(authority, classes, peers, remove, a))?;
        check(classes.retire_consumer(first))?;
        check(authority.finish_remove(remove, Removal::Removed, sawf_fixture::stamp(100_004)))?;
        let replacement = sawf_fixture::request_at(authority, binding, 5, 126, 100_005)?;
        let class = install_sawf_class(transport, peers, classes, binding, authority, replacement)?;
        let new = check(queues.assign(authority, classes, peers, binding, replacement, class))?;
        assert_ne!(new, a);
        check(authority.finish_install(
            replacement,
            Install::Accepted(sawf_fixture::target()?),
            sawf_fixture::stamp(100_006),
        ))?;
        let new_selection = check(queues.select(authority, peers, new))?;
        assert_eq!(new_selection.host_queue(), first_selection.host_queue());
        assert_eq!(
            queues.authorize_tx(authority, peers, first_selection).err(),
            Some(Error::Identity)
        );
        dynamic_tx_descriptor(transport, peers, binding, new_selection)?;
        let remove = check(authority.remove(other.ticket(), sawf_fixture::stamp(100_007)))?;
        check(queues.release(authority, classes, peers, remove, b))?;
        check(classes.retire_consumer(second))?;
        check(authority.finish_remove(remove, Removal::Removed, sawf_fixture::stamp(100_008)))?;
        assert_eq!(
            peers.begin_delete(binding.route.link),
            Err(wireless_ath12k::peer::Error::Busy)
        );
        let remove = check(authority.remove(replacement.ticket(), sawf_fixture::stamp(100_009)))?;
        check(queues.release(authority, classes, peers, remove, new))?;
        check(classes.retire_consumer(class))?;
        check(authority.finish_remove(remove, Removal::Removed, sawf_fixture::stamp(100_010)))?;
        check(peers.begin_delete(binding.route.link))?;
        Ok(())
    }
}

#[test]
fn sawf_dynamic_geometry_precedes_class_assignment_and_slot_reuse_waits_for_terminal_packet()
-> Result<(), String> {
    use wireless_ath12k::{
        sawf::{dynamic_owner::TidRouting, queue_owner::Error},
        vdev::Command,
        wmi_vdev::{DataFormat, Parameter, SetParam},
    };
    with_peer_registry(|peers| {
        let (mut transport, endpoint) = dynamic_runtime()?;
        let profile = dynamic_profile()?;
        let unsupported = wireless_ath12k::sawf::dynamic_owner::Profile {
            terminal_reuse: false,
            ..profile
        };
        assert_eq!(
            transport.configure_sawf_dynamic(peers, unsupported),
            Err(transport::Error::SawfQueue(Error::Unsupported))
        );
        check(transport.configure_sawf_dynamic(peers, profile))?;
        let binding = sawf_associated_binding_with(
            &mut transport,
            peers,
            endpoint,
            |transport, peers, link| {
                // Geometry is received before the association is active and
                // before the host service class or contract exists.
                dynamic_mapping(transport, peers, link, 21, 5)?;
                dynamic_mapping(transport, peers, link, 30, 5)?;
                dynamic_mapping(transport, peers, link, 31, 6)?;
                dynamic_mapping(transport, peers, link, 21, 5)
            },
        )?;
        let target = binding.route.spec.vif;
        publish_vdev_start(&mut transport, target, endpoint)?;
        beacon_owner::publish_fixture(&mut transport, target)?;
        publish_vdev_up(&mut transport, target)?;
        let frame = check(transport.prepare_vdev(
            Command::SetParam(SetParam {
                target,
                parameter: Parameter::TxEncap(DataFormat::Ethernet),
            }),
            Some(peers),
        ))?;
        check(transport.published(frame.into_reservation(), Some(peers)))?;
        let (mut authority, install) = sawf_fixture::admit(binding)?;
        let other = sawf_fixture::request_for(&mut authority, binding, 6, 127)?;
        let mut classes = sawf_fixture::class_table(NonZeroU64::MIN, PIPE.boot)?;
        let first = install_sawf_class(
            &mut transport,
            peers,
            &mut classes,
            binding,
            &authority,
            install,
        )?;
        let second = install_sawf_class(
            &mut transport,
            peers,
            &mut classes,
            binding,
            &authority,
            other,
        )?;
        let mut incompatible =
            dynamic_assignments(wireless_ath12k::sawf::dynamic_owner::Profile {
                tid_routing: TidRouting::Host,
                ..profile
            })?;
        assert_eq!(
            incompatible.assign(&authority, &mut classes, peers, binding, install, first),
            Err(Error::Full)
        );
        let queues = dynamic_assignments(profile)?;
        let mut case = SawfClassPair {
            transport,
            authority,
            classes,
            queues,
            binding,
            install,
            other,
            first,
            second,
        };
        let (a, b, selection) = case.allocate_and_check(peers)?;
        case.retire_and_reuse(peers, a, b, selection)
    })
}

#[test]
fn sawf_dynamic_conflicting_geometry_quarantines_only_original_slot_and_preserves_receipt()
-> Result<(), String> {
    use wireless_ath12k::sawf::{class_owner, queue_owner::Error};
    use wireless_mac80211::service_policy::Install;
    with_peer_registry(|peers| {
        let (mut transport, endpoint) = vdev_runtime()?;
        let profile = dynamic_profile()?;
        check(transport.configure_sawf_dynamic(peers, profile))?;
        let binding = sawf_associated_binding(&mut transport, peers, endpoint)?;
        dynamic_mapping(&mut transport, peers, binding.route.link, 29, 5)?;
        dynamic_mapping(&mut transport, peers, binding.route.link, 22, 6)?;
        let (mut authority, install) = sawf_fixture::admit(binding)?;
        let mut classes = sawf_fixture::class_table(NonZeroU64::MIN, PIPE.boot)?;
        let class = install_sawf_class(
            &mut transport,
            peers,
            &mut classes,
            binding,
            &authority,
            install,
        )?;
        let mut queues = dynamic_assignments(profile)?;
        let a = check(queues.assign(&authority, &mut classes, peers, binding, install, class))?;
        check(authority.finish_install(
            install,
            Install::Accepted(sawf_fixture::target()?),
            sawf_fixture::stamp(100_001),
        ))?;
        let selection = check(queues.select(&authority, peers, a))?;
        let receipt = check(queues.authorize_tx(&authority, peers, selection))?.commit();
        assert!(dynamic_mapping(&mut transport, peers, binding.route.link, 30, 5).is_err());
        assert!(dynamic_mapping(&mut transport, peers, binding.route.link, 29, 7).is_err());
        assert!(dynamic_mapping(&mut transport, peers, binding.route.link, 31, 7).is_err());
        assert!(dynamic_mapping(&mut transport, peers, binding.route.link, 29, 5).is_err());
        assert_eq!(queues.select(&authority, peers, a), Err(Error::Identity));
        check(queues.retire_tx(receipt))?;
        let removal = check(authority.remove(install.ticket(), sawf_fixture::stamp(100_002)))?;
        assert_eq!(
            queues.release(&authority, &mut classes, peers, removal, a),
            Err(Error::Uncertain)
        );
        assert_eq!(
            classes.retire_consumer(class),
            Err(class_owner::Error::Busy)
        );
        assert_eq!(
            peers.begin_delete(binding.route.link),
            Err(wireless_ath12k::peer::Error::Busy)
        );
        Ok(())
    })
}

#[test]
fn tx_monitor_selection_requires_original_tx_monitor_dma_owner() -> Result<(), String> {
    use wireless_ath12k::{
        htt::{Direction, RingId, Route},
        tx_monitor::{Config, Filter},
    };
    let (mut transport, _) = vdev_runtime()?;
    let endpoint = transport
        .service_endpoint(Service::HTT)
        .ok_or("HTT endpoint")?;
    let before = (transport.available(endpoint), transport.reserved(endpoint));
    for filter in [Filter::PowerEvidence, Filter::Disabled] {
        let wire = check(
            Config {
                route: Route {
                    id: RingId::TxMonitorHostDestination,
                    direction: Direction::HardwareToSoftware,
                    pdev: 1,
                },
                buffer_bytes: NonZeroU16::new(2048).ok_or("buffer")?,
                filter,
            }
            .encode(),
        )?;
        // A live ordinary RX/monitor runtime does not own TX-monitor DMA.
        // Neither the complete request nor any truncated version can enter
        // the generic command reservation path.
        for len in 1..=wire.len() {
            assert_eq!(
                transport.prepare(endpoint, &wire[..len]).err(),
                Some(transport::Error::ControlState)
            );
            assert_eq!(
                (transport.available(endpoint), transport.reserved(endpoint)),
                before
            );
        }
    }
    Ok(())
}

#[path = "support/tx_monitor_transport.rs"]
mod tx_monitor_transport;
#[test]
fn terminal_suspend_requires_ce_doorbell_and_original_control_receive() -> Result<(), String> {
    use wireless_ath12k::{
        htc::Control,
        transport::{ControlPhase, Inbound},
    };

    let (mut transport, endpoint) = mlo_initialized(PIPE.boot, 1, 1)?;
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
    let mut tx = check(Tx::new(&mut Some((
        initialized,
        backend.clone(),
        &mut slots,
    ))))?;
    let frame = check(transport.prepare_pdev_suspend())?;
    let ticket = frame.ticket();
    let mut pending = [vdev_packet(frame, 42)?];
    let reserved = transport.reserved(endpoint);

    backend.fail(true);
    assert_eq!(
        tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert!(pending[0].is_some());
    assert_eq!(transport.reserved(endpoint), reserved);
    assert_eq!(transport.control_phase(), ControlPhase::Prepared);
    assert!(!transport.suspend_acknowledged(ticket));

    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    assert!(pending[0].is_none());
    assert_eq!(transport.reserved(endpoint), 0);
    assert_eq!(transport.awaiting_control(), Some(ticket));
    backend.remote(4);
    check(tx.refresh(HTC_PIPE))?;
    assert_eq!(
        check(tx.complete(HTC_PIPE))?
            .ok_or("completed suspend packet")?
            .into_owner(),
        42
    );
    assert!(!transport.suspend_acknowledged(ticket));

    // Independently encoded four-byte HTC control notification with
    // unspecified upper halfword, received on the actual control CE.
    let bytes = vec![0, 0, 4, 0, 0, 0, 0, 0, 6, 0, 0x9a, 0x56];
    let cpu = check(
        receive_frame(PIPE, bytes, 12)?
            .sync(|owner, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(owner)),
    )?;
    let result = cpu.dispatch(
        &mut transport,
        Vec::as_slice,
        |event| {
            assert_eq!(event, Inbound::Control(Control::SuspendAck));
        },
        None,
    );
    check(result.result)?;
    assert!(transport.suspend_acknowledged(ticket));
    assert_eq!(transport.control_phase(), ControlPhase::Suspended);
    assert!(transport.prepare_pdev_suspend().is_err());
    Ok(())
}

#[test]
fn lost_original_control_completion_invalidates_suspend_receipt() -> Result<(), String> {
    use wireless_ath12k::transport::ControlPhase;

    for phase in [
        ControlPhase::Prepared,
        ControlPhase::Awaiting,
        ControlPhase::Suspended,
    ] {
        let (mut transport, _) = mlo_initialized(PIPE.boot, 1, 1)?;
        let frame = check(transport.prepare_pdev_suspend())?;
        let ticket = frame.ticket();
        let reservation = if phase == ControlPhase::Prepared {
            Some(frame.into_reservation())
        } else {
            check(transport.published(frame.into_reservation(), None))?;
            None
        };
        if phase == ControlPhase::Suspended {
            check(transport.receive(
                PIPE.boot,
                PIPE.pipe,
                &[0, 0, 4, 0, 0, 0, 0, 0, 6, 0, 0, 0],
                None,
            ))?;
            assert!(transport.suspend_acknowledged(ticket));
        }
        // Bad lengths on unrelated origins must not change this receipt.
        for origin in [
            Identity {
                boot: STALE.boot,
                ..PIPE
            },
            Identity { pipe: 2, ..PIPE },
            PIPE,
        ] {
            let received = receive_frame(origin, Vec::new(), 2049)?;
            let cpu = check(received.sync(|owner, _, length| {
                assert!(length.is_none());
                Ok::<_, ce_owner::SyncFailure<_, String>>(owner)
            }))?;
            let delivered = cpu.dispatch(&mut transport, Vec::as_slice, |_| (), None);
            assert_eq!(delivered.result, Err(ce_owner::Error::Length));
            assert_eq!(delivered.owner.len(), 2048);
            assert_eq!(
                transport.control_phase(),
                if origin == PIPE {
                    ControlPhase::Faulted
                } else {
                    phase
                }
            );
        }
        assert!(!transport.suspend_acknowledged(ticket));
        if let Some(reservation) = reservation {
            check(transport.cancel(reservation, None))?;
        }
        assert!(transport.prepare_pdev_suspend().is_err());
    }
    Ok(())
}

fn mlo_initialized(
    boot: BootIdentity,
    link: u16,
    pdev: u16,
) -> Result<(Transport, Endpoint), String> {
    use wireless_ath12k::{
        ce_hw::Chip,
        htt::MetadataVersion,
        wmi_init::{Decap, MemoryProfile},
    };
    let (mut transport, endpoint) = htc_transport(boot, HTC_PIPE.pipe)?;
    for payload in wmi_fixture::discovery_events_with_pdev(link, pdev)? {
        check(transport.receive(boot, 2, &wmi_fixture::htc_event(endpoint, &payload)?, None))?;
    }
    let plan = check(transport.wmi_plan(Chip::Qcn6432, MemoryProfile::Low256, Decap::NativeWifi))?
        .ok_or("discovery")?;
    let hardware = wmi_fixture::hardware(plan)?;
    let mut link_slots = [wireless_ath12k::rx_link::State::Vacant; 2];
    let idle = wmi_fixture::idle(&hardware, &mut link_slots)?;
    let lookup = wmi_fixture::lookup(&hardware)?;
    let cookies = programmed_cookies(&hardware)?;
    let init = check(transport.prepare_init(&hardware, &idle, &lookup, &cookies))?;
    check(transport.published(init.into_reservation(), None))?;
    check(transport.receive(boot, 2, &wmi_fixture::ready(endpoint, 0)?, None))?;
    let version = check(transport.prepare_htt_version(MetadataVersion::V2))?;
    check(transport.published(version.into_reservation(), None))?;
    check(transport.receive(boot, 5, &[0, 7, 3, 0], None))?;
    Ok((transport, endpoint))
}

fn mlo_group(
    a: &Transport,
    b: &Transport,
) -> Result<wireless_ath12k::wmi_mlo_setup::Group, String> {
    use wireless_ath12k::{
        platform_lifecycle::{Inventory, MAX_DEVICES},
        wmi_mlo_setup::Group,
    };
    let a = a.radio_ready().ok_or("radio A")?;
    let b = b.radio_ready().ok_or("radio B")?;
    let mut boots = [None; MAX_DEVICES];
    let mut links = [None; MAX_DEVICES];
    boots[0] = Some(a.radio().boot);
    boots[1] = Some(b.radio().boot);
    links[0] = Some(a.plan().radio().hw_link());
    links[1] = Some(b.plan().radio().hw_link());
    let mut group = check(Group::new(&check(Inventory::new(&boots))?, 7, links))?;
    check(group.observe(a.radio(), a.plan().radio().hw_link()))?;
    assert!(group.command(a.radio().boot).is_err());
    check(group.observe(b.radio(), b.plan().radio().hw_link()))?;
    Ok(group)
}

const MLO_PEER_BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN.saturating_add(1),
    generation: NonZeroU64::MIN,
};

fn mlo_setup_reply(endpoint: Endpoint, pdev: u32, status: u32) -> Result<Vec<u8>, String> {
    let payload: Vec<u8> = [0x48002_u32, 0x03ca_000c, pdev, status, 137]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    wmi_fixture::htc_event(endpoint, &payload)
}

fn assert_raw_mlo_commands_rejected(transport: &mut Transport, endpoint: Endpoint) {
    let before = (transport.available(endpoint), transport.reserved(endpoint));
    for id in [0x48002_u32, 0x48003, 0x48004] {
        assert_eq!(
            transport.prepare(endpoint, &id.to_le_bytes()).err(),
            Some(transport::Error::ControlState)
        );
        assert_eq!(
            (transport.available(endpoint), transport.reserved(endpoint)),
            before
        );
    }
}

#[test]
fn mlo_ready_requires_both_original_setup_replies_and_ce_publication() -> Result<(), String> {
    use wireless_ath12k::wmi_mlo_setup::Phase;
    let (mut a, endpoint_a) = mlo_initialized(PIPE.boot, 0, 42)?;
    let (mut b, endpoint_b) = mlo_initialized(MLO_PEER_BOOT, 1, 21)?;
    let mut group = mlo_group(&a, &b)?;
    let setup_a = check(group.command(PIPE.boot))?;
    let setup_b = check(group.command(MLO_PEER_BOOT))?;
    assert_eq!(group.phase(), Phase::Setup);
    assert!(group.ready(PIPE.boot).is_err());
    assert!(a.prepare_mlo_setup(setup_b).is_err());
    assert_raw_mlo_commands_rejected(&mut a, endpoint_a);
    let frame = check(a.prepare_mlo_setup(setup_a))?;
    // Installed stock encoder: 8-byte fixed TLV + partner hardware-link array.
    assert_eq!(
        &frame.bytes()[8..],
        &[
            2, 128, 4, 0, 8, 0, 201, 3, 7, 0, 0, 0, 42, 0, 0, 0, 4, 0, 16, 0, 1, 0, 0, 0
        ]
    );
    check(a.cancel(frame.into_reservation(), None))?;
    let frame = check(a.prepare_mlo_setup(setup_a))?;
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
    let mut tx = check(Tx::new(&mut Some((
        initialized,
        backend.clone(),
        &mut slots,
    ))))?;
    let mut pending = [Some(ce_owner::HtcSend {
        buffer: buffer(1, check(u16::try_from(frame.bytes().len()))?)?.ok_or("buffer")?,
        reservation: frame.into_reservation(),
    })];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(HTC_PIPE, &mut a, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert_eq!(a.mlo_setup(), None);
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(HTC_PIPE, &mut a, &mut pending, None))?,
        1
    );
    let response = mlo_setup_reply(endpoint_a, 42, 0)?;
    assert_eq!(
        a.receive(STALE.boot, 2, &response, None),
        Err(transport::Error::WrongBoot)
    );
    check(a.receive(PIPE.boot, 2, &response, None))?;
    let receipt = a.mlo_setup().ok_or("setup A")?;
    assert_eq!(receipt.max_ml_peer_ids(), 137);
    check(group.complete_setup(receipt))?;
    assert!(group.complete_setup(receipt).is_err());
    assert!(group.ready(PIPE.boot).is_err());

    let frame = check(b.prepare_mlo_setup(setup_b))?;
    assert_eq!(
        &frame.bytes()[8..],
        &[
            2, 128, 4, 0, 8, 0, 201, 3, 7, 0, 0, 0, 21, 0, 0, 0, 4, 0, 16, 0, 0, 0, 0, 0
        ]
    );
    check(b.published(frame.into_reservation(), None))?;
    check(b.receive(MLO_PEER_BOOT, 2, &mlo_setup_reply(endpoint_b, 21, 0)?, None))?;
    check(group.complete_setup(b.mlo_setup().ok_or("setup B")?))?;
    assert_eq!(group.phase(), Phase::Ready);
    let permit = check(group.ready(PIPE.boot))?;
    assert!(b.prepare_mlo_ready(permit).is_err());
    let ready = check(a.prepare_mlo_ready(permit))?;
    assert_eq!(
        &ready.bytes()[8..],
        &[3, 128, 4, 0, 4, 0, 203, 3, 42, 0, 0, 0]
    );
    check(a.cancel(ready.into_reservation(), None))?;
    assert_eq!(a.mlo_ready(), None);
    let ready = check(a.prepare_mlo_ready(permit))?;
    let mut pending = [Some(ce_owner::HtcSend {
        buffer: buffer(2, check(u16::try_from(ready.bytes().len()))?)?.ok_or("buffer")?,
        reservation: ready.into_reservation(),
    })];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(HTC_PIPE, &mut a, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert_eq!(a.mlo_ready(), None);
    assert_eq!(group.phase(), Phase::Ready);
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(HTC_PIPE, &mut a, &mut pending, None))?,
        1
    );
    let published = a.mlo_ready().ok_or("READY A")?;
    check(group.published(published))?;
    assert!(group.published(published).is_err());
    assert!(a.prepare_mlo_ready(permit).is_err());
    assert_eq!(group.phase(), Phase::Ready);
    let ready = check(b.prepare_mlo_ready(check(group.ready(MLO_PEER_BOOT))?))?;
    check(b.published(ready.into_reservation(), None))?;
    check(group.published(b.mlo_ready().ok_or("READY B")?))?;
    assert_eq!(group.phase(), Phase::Published);
    Ok(())
}

#[test]
fn mlo_setup_rejects_unsolicited_rejected_wrong_pdev_and_late_receipts() -> Result<(), String> {
    use wireless_ath12k::wmi_mlo_setup;
    for (mode, expected) in [
        (0, transport::Error::ControlState),
        (1, transport::Error::MloSetup(wmi_mlo_setup::Error::Foreign)),
        (
            2,
            transport::Error::MloSetup(wmi_mlo_setup::Error::Rejected(9)),
        ),
        (3, transport::Error::MloSetup(wmi_mlo_setup::Error::Wire)),
        (4, transport::Error::ControlState),
    ] {
        let (mut a, endpoint) = mlo_initialized(PIPE.boot, 0, 42)?;
        let (b, _) = mlo_initialized(MLO_PEER_BOOT, 1, 21)?;
        let group = mlo_group(&a, &b)?;
        let frame = check(a.prepare_mlo_setup(check(group.command(PIPE.boot))?))?;
        let ticket = frame.ticket();
        if mode != 0 {
            check(a.published(frame.into_reservation(), None))?;
        }
        if mode == 4 {
            check(a.timeout(ticket))?;
        }
        let mut reply = mlo_setup_reply(
            endpoint,
            if mode == 1 { 21 } else { 42 },
            if mode == 2 { 9 } else { 0 },
        )?;
        if mode == 3 {
            reply[14] = 0xff;
        }
        assert_eq!(a.receive(PIPE.boot, 2, &reply, None), Err(expected));
        assert_eq!(a.mlo_setup(), None);
        assert!(group.ready(PIPE.boot).is_err());
    }
    Ok(())
}

fn mlo_member(boot: BootIdentity, link: u16) -> Result<(Box<Transport>, Endpoint), String> {
    let (transport, endpoint) = mlo_initialized(boot, link, 1)?;
    Ok((Box::new(transport), endpoint))
}

fn mlo_running_pair() -> Result<[(Box<Transport>, Endpoint); 2], String> {
    let a = mlo_member(PIPE.boot, 0)?;
    let b = mlo_member(MLO_PEER_BOOT, 1)?;
    let mut group = mlo_group(&a.0, &b.0)?;
    let mut members = [a, b];
    for (transport, endpoint) in &mut members {
        let boot = transport.radio_ready().ok_or("radio")?.radio().boot;
        let setup = check(transport.prepare_mlo_setup(check(group.command(boot))?))?;
        check(transport.published(setup.into_reservation(), None))?;
        check(transport.receive(boot, 2, &mlo_setup_reply(*endpoint, 1, 0)?, None))?;
        check(group.complete_setup(transport.mlo_setup().ok_or("setup")?))?;
    }
    for (transport, _) in &mut members {
        let boot = transport.radio_ready().ok_or("radio")?.radio().boot;
        let ready = check(transport.prepare_mlo_ready(check(group.ready(boot))?))?;
        check(transport.published(ready.into_reservation(), None))?;
        check(group.published(transport.mlo_ready().ok_or("ready")?))?;
    }
    Ok(members)
}

fn mlo_teardown_reply(endpoint: Endpoint, pdev: u32, status: u32) -> Result<Vec<u8>, String> {
    let payload: Vec<u8> = [0x48003_u32, 0x03cd_0008, pdev, status]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    wmi_fixture::htc_event(endpoint, &payload)
}

#[test]
fn mlo_retirement_requires_original_teardown_before_suspend() -> Result<(), String> {
    let mut members = mlo_running_pair()?;
    for (transport, endpoint) in &mut members {
        assert!(transport.prepare_pdev_suspend().is_err());
        let frame = check(transport.prepare_mlo_teardown())?;
        assert_eq!(
            &frame.bytes()[8..],
            &[
                4, 128, 4, 0, 16, 0, 204, 3, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        );
        let ticket = frame.ticket();
        assert!(!transport.mlo_teardown_acknowledged(ticket));
        assert!(transport.prepare_echo().is_err());
        check(transport.published(frame.into_reservation(), None))?;
        assert_eq!(transport.awaiting_control(), Some(ticket));
        assert_eq!(
            transport.receive(STALE.boot, 2, &mlo_teardown_reply(*endpoint, 1, 0)?, None),
            Err(transport::Error::WrongBoot)
        );
        check(transport.receive(
            ticket.boot(),
            2,
            &mlo_teardown_reply(*endpoint, 1, 0)?,
            None,
        ))?;
        assert!(transport.mlo_teardown_acknowledged(ticket));
        assert_eq!(
            transport.control_phase(),
            transport::ControlPhase::MloTornDown
        );
        assert!(transport.radio_ready().is_none());
        assert!(transport.prepare_echo().is_err());
        assert!(transport.prepare_mlo_teardown().is_err());
        let suspend = check(transport.prepare_pdev_suspend())?;
        check(transport.cancel(suspend.into_reservation(), None))?;
        assert!(transport.mlo_teardown_acknowledged(ticket));
        let suspend = check(transport.prepare_pdev_suspend())?;
        let suspend_ticket = suspend.ticket();
        check(transport.published(suspend.into_reservation(), None))?;
        check(transport.receive(
            ticket.boot(),
            1,
            &[0, 0, 4, 0, 0, 0, 0, 0, 6, 0, 0, 0],
            None,
        ))?;
        assert!(transport.suspend_acknowledged(suspend_ticket));
    }
    Ok(())
}

#[test]
fn mlo_retirement_faults_on_unpublished_rejected_malformed_or_duplicate_completion()
-> Result<(), String> {
    use wireless_ath12k::wmi_mlo_setup;
    for (mode, expected) in [
        (0, transport::Error::ControlState),
        (1, transport::Error::MloSetup(wmi_mlo_setup::Error::Foreign)),
        (
            2,
            transport::Error::MloSetup(wmi_mlo_setup::Error::Rejected(9)),
        ),
        (3, transport::Error::MloSetup(wmi_mlo_setup::Error::Wire)),
        (4, transport::Error::ControlState),
        (5, transport::Error::ControlState),
    ] {
        let [(mut transport, endpoint), _] = mlo_running_pair()?;
        let frame = check(transport.prepare_mlo_teardown())?;
        let ticket = frame.ticket();
        if mode != 0 {
            check(transport.published(frame.into_reservation(), None))?;
        }
        let mut reply = mlo_teardown_reply(
            endpoint,
            if mode == 1 { 2 } else { 1 },
            if mode == 2 { 9 } else { 0 },
        )?;
        if mode == 3 {
            reply[14] = 0xff;
        }
        if mode == 4 {
            check(transport.timeout(ticket))?;
        }
        if mode == 5 {
            check(transport.receive(ticket.boot(), 2, &reply, None))?;
        }
        assert_eq!(
            transport.receive(ticket.boot(), 2, &reply, None),
            Err(expected)
        );
        assert_eq!(transport.control_phase(), transport::ControlPhase::Faulted);
        assert!(!transport.mlo_teardown_acknowledged(ticket));
        assert!(transport.prepare_pdev_suspend().is_err());
        assert!(transport.prepare_mlo_teardown().is_err());
    }
    Ok(())
}
