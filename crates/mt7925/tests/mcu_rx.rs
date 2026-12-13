// SPDX-License-Identifier: GPL-2.0-only
use std::{
    collections::VecDeque,
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
};
use wireless_ieee80211::fifo::Fifo;
use wireless_mac80211::telemetry::Clock;
use wireless_mt7925::{
    descriptor::RxCompletion,
    inbox::Message,
    mcu::{Command, Destination, LegacyKind, Operation, Response},
    mcu_rx::{self, Boundary, Origin, Sequencer},
    pci::RingKind,
    rx::{Assembler, Fragment},
    session::{Epoch, Session},
    transport::{Link, Observation, Publication, Received, Routed, SessionTransport},
};

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const CLOCK: Clock = Clock {
    domain: NonZeroU64::MIN,
    hz: NonZeroU64::MIN.saturating_add(999),
};

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn packet(id: u8, seq: u8, options: u8) -> Vec<u8> {
    let mut bytes = vec![0; 45];
    bytes[36] = id;
    bytes[37] = seq;
    bytes[38] = options;
    bytes[44] = 42;
    bytes
}

#[test]
fn original_fragment_owner_and_admission_survive_fifo_and_deferred_decode() -> Result<(), String> {
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let initial = ingress.boundary();
    assert_eq!(
        ingress.stamp(RingKind::TxMcu, 5),
        Err(mcu_rx::Error::Source)
    );
    assert_eq!(initial, ingress.boundary());
    let first = check(ingress.stamp(RingKind::RxData, 11))?;
    let boundary = ingress.boundary();
    let second = check(ingress.stamp(RingKind::RxMcu, 13))?;
    assert_eq!(first.serial().get(), 1);
    assert_eq!(second.serial().get(), 2);
    assert!(initial.precedes(first));
    assert!(!boundary.precedes(first));
    assert!(boundary.precedes(second));

    let raw = packet(0x29, 0, 6);
    let mut assembler = check(Assembler::new(
        [None, None],
        NonZeroUsize::new(100).ok_or("extent")?,
    ))?;
    for (bytes, last) in [(&raw[..17], false), (&raw[17..], true)] {
        check(
            assembler.push(Fragment {
                owner: bytes.to_vec(),
                completion: RxCompletion {
                    len: NonZeroU16::new(u16::try_from(bytes.len()).map_err(|e| e.to_string())?)
                        .ok_or("zero fragment")?
                        .get(),
                    last,
                    drop: false,
                    info: 0,
                },
            }),
        )?;
    }
    let mut frame = assembler.take_ready().ok_or("frame")?;
    let mut message = check(Message::new([None, None]))?;
    check(message.fill(first, &mut frame))?;
    assert_eq!(frame.fragments().count(), 0);
    let mut fifo = check(Fifo::new([None, None]))?;
    check(fifo.push(message))?;

    // Later admissions must not change the original queued observation.
    check(ingress.stamp(RingKind::RxMcu, 500))?;
    let mut message = fifo.pop().ok_or("queued frame")?;
    let mut bytes = [0xff; 64];
    let len = check(message.copy_into(&mut bytes, Vec::as_slice))?;
    let received = Received {
        origin: message.origin().ok_or("missing origin")?,
        len,
    };
    message.clear();
    assert_eq!(message.origin(), None);
    let mut session = Session::new(EPOCH);
    let Routed::Event(observation) = check(received.route(&mut session, &bytes))? else {
        return Err("unrelated frame".into());
    };
    assert_eq!(*observation.origin(), first);
    assert_eq!(observation.event().ring, RingKind::RxData);
    assert_eq!(observation.event().payload, [42]);
    assert_eq!(observation.origin().stamp().ticks, 11);
    assert!(!boundary.precedes(*observation.origin()));
    assert!(received.route(&mut session, &bytes[..len - 1]).is_err());

    let other_epoch = Epoch {
        generation: NonZeroU64::MIN.saturating_add(1),
        ..EPOCH
    };
    let other = check(Sequencer::new(other_epoch, CLOCK).stamp(RingKind::RxMcu, 600))?;
    assert!(!initial.precedes(other));
    let other_clock = Clock {
        domain: NonZeroU64::MIN.saturating_add(1),
        ..CLOCK
    };
    let other = check(Sequencer::new(EPOCH, other_clock).stamp(RingKind::RxMcu, 600))?;
    assert!(!initial.precedes(other));
    Ok(())
}

#[test]
fn invalid_dequeued_records_fault_even_without_a_command() -> Result<(), String> {
    use wireless_mt7925::transport::Error;
    let other_epoch = Epoch {
        generation: NonZeroU64::MIN.saturating_add(1),
        ..EPOCH
    };
    let bytes = packet(0x29, 0, 6);
    for (epoch, len) in [
        (other_epoch, bytes.len()),
        (EPOCH, bytes.len() + 1),
        (EPOCH, 20),
    ] {
        let origin = check(Sequencer::new(epoch, CLOCK).stamp(RingKind::RxMcu, 1))?;
        let frame = Received { origin, len };
        let mut session = Session::new(EPOCH);
        let mut delivered = false;
        assert!(matches!(
            frame.dispatch_idle(&mut session, &bytes, |_| {
                delivered = true;
                Ok::<_, ()>(())
            }),
            Err(Error::Session(_))
        ));
        assert!(!delivered && !session.is_idle());
    }
    Ok(())
}

#[derive(Debug)]
struct DelayedLink {
    clock: u64,
    queue: VecDeque<(Origin, Vec<u8>)>,
    publications: VecDeque<Boundary>,
    events: Vec<(Origin, u8)>,
}

impl Link for DelayedLink {
    type Error = String;

    fn publish(
        &mut self,
        _: RingKind,
        _: &[u8],
        _: &[u8],
    ) -> Result<Boundary, Publication<Self::Error>> {
        self.publications
            .pop_front()
            .ok_or_else(|| Publication::Unpublished("unexpected publication".into()))
    }

    fn now_ms(&self) -> u64 {
        self.clock
    }

    fn receive(&mut self, scratch: &mut [u8], _: u64) -> Result<Option<Received>, Self::Error> {
        self.clock += 100;
        let Some((origin, bytes)) = self.queue.pop_front() else {
            return Ok(None);
        };
        scratch
            .get_mut(..bytes.len())
            .ok_or("short scratch")?
            .copy_from_slice(&bytes);
        Ok(Some(Received {
            origin,
            len: bytes.len(),
        }))
    }

    fn event(&mut self, observation: Observation<'_>) -> Result<(), Self::Error> {
        self.events
            .push((*observation.origin(), observation.event().id));
        Ok(())
    }

    fn flush_firmware(&mut self, _: u64) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[test]
fn synchronous_wait_and_dedicated_event_deliver_original_queued_receipts() -> Result<(), String> {
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let first = check(ingress.stamp(RingKind::RxData, 7))?;
    let first_boundary = ingress.boundary();
    let response = check(ingress.stamp(RingKind::RxMcu, 8))?;
    let second = check(ingress.stamp(RingKind::RxMcu, 9))?;
    let second_boundary = ingress.boundary();
    let dedicated = check(ingress.stamp(RingKind::RxMcu, 10))?;
    let mut link = DelayedLink {
        clock: 50,
        publications: VecDeque::from([first_boundary, second_boundary]),
        queue: VecDeque::from([
            (first, packet(0x29, 0, 6)),
            (response, packet(9, 1, 0)),
            (second, packet(0x29, 0, 6)),
            (dedicated, packet(0x0d, 2, 6)),
        ]),
        events: Vec::new(),
    };
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 64];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    assert_eq!(
        check(transport.transact(
            Command::Legacy {
                id: 1,
                kind: LegacyKind::Basic,
                destination: Destination::Network,
            },
            wireless_mt7925::session::Reply::Expected,
            &[]
        ))?,
        Response::Data(&[42])
    );
    let observed = check(transport.send_and_wait_unified_mcu_event(
        Command::Unified {
            id: 3,
            operation: Operation::Set,
        },
        &[],
        0x0d,
        |observation| Ok::<_, String>(*observation.origin()),
    ))?;
    assert_eq!(observed, dedicated);
    assert_eq!(link.events, [(first, 0x29), (second, 0x29)]);
    assert_eq!(link.clock, 450);
    Ok(())
}
