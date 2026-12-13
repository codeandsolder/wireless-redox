// SPDX-License-Identifier: GPL-2.0-only
#[path = "support/mcu_rx.rs"]
mod mcu_rx;
use std::collections::VecDeque;
use std::num::NonZeroU64;
use wireless_mt7925::{
    firmware::Transport,
    mcu::{Command, Destination, LegacyKind, Response},
    pci::RingKind,
    session::{self, Epoch, Session},
    transport::{Error, Link, Observation, Publication, Received, SessionTransport},
};

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const CMD: Command = Command::Legacy {
    id: 1,
    kind: LegacyKind::Basic,
    destination: Destination::Network,
};

#[derive(Clone, Debug, Eq, PartialEq)]
struct Frame {
    epoch: Epoch,
    ring: RingKind,
    origin: Option<wireless_mt7925::mcu_rx::Origin>,
    data: Vec<u8>,
    delay: u64,
}

fn packet(seq: u8, option: u8) -> Frame {
    let mut data = vec![0; 45];
    data[36] = 9;
    data[37] = seq;
    data[38] = option;
    data[44] = 42;
    Frame {
        epoch: EPOCH,
        ring: RingKind::RxMcu,
        origin: None,
        data,
        delay: 1,
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
enum Fault {
    #[default]
    None,
    Flush,
    Extent,
    Event,
    Receive,
}

#[derive(Debug, Default)]
struct Mock {
    ingress: mcu_rx::Fixture,
    clock: u64,
    queue: VecDeque<Frame>,
    writes: Vec<(RingKind, Vec<u8>, Vec<u8>)>,
    events: Vec<u8>,
    origins: Vec<wireless_mt7925::mcu_rx::Origin>,
    deadlines: Vec<u64>,
    publication: Option<Publication<u8>>,
    publication_boundary: Option<wireless_mt7925::mcu_rx::Boundary>,
    script: VecDeque<Option<Publication<u8>>>,
    fault: Fault,
}

impl Link for Mock {
    type Error = u8;
    fn publish(
        &mut self,
        ring: RingKind,
        header: &[u8],
        payload: &[u8],
    ) -> Result<wireless_mt7925::mcu_rx::Boundary, Publication<u8>> {
        self.writes.push((ring, header.to_vec(), payload.to_vec()));
        self.script
            .pop_front()
            .unwrap_or_else(|| self.publication.take())
            .map_or_else(
                || {
                    Ok(self
                        .publication_boundary
                        .unwrap_or_else(|| self.ingress.boundary()))
                },
                Err,
            )
    }

    fn now_ms(&self) -> u64 {
        self.clock
    }

    fn receive(&mut self, scratch: &mut [u8], deadline_ms: u64) -> Result<Option<Received>, u8> {
        self.deadlines.push(deadline_ms);
        if self.fault == Fault::Receive {
            return Err(4);
        }
        let Some(frame) = self.queue.pop_front() else {
            self.clock = deadline_ms;
            return Ok(None);
        };
        self.clock += frame.delay;
        let origin = if let Some(origin) = frame.origin {
            Ok(origin)
        } else if frame.epoch == EPOCH {
            self.ingress.stamp(frame.ring, self.clock)
        } else {
            mcu_rx::Fixture::new(frame.epoch).stamp(frame.ring, self.clock)
        }
        .map_err(|_| 1_u8)?;
        if self.fault == Fault::Extent {
            return Ok(Some(Received {
                origin,
                len: scratch.len() + 1,
            }));
        }
        let len = frame.data.len();
        scratch
            .get_mut(..len)
            .ok_or(8_u8)?
            .copy_from_slice(&frame.data);
        Ok(Some(Received { origin, len }))
    }

    fn event(&mut self, event: Observation<'_>) -> Result<(), u8> {
        if self.fault == Fault::Event {
            return Err(3);
        }
        self.events.push(event.event().id);
        self.origins.push(*event.origin());
        Ok(())
    }

    fn flush_firmware(&mut self, deadline_ms: u64) -> Result<(), u8> {
        self.deadlines.push(deadline_ms);
        if self.fault == Fault::Flush {
            Err(2)
        } else {
            Ok(())
        }
    }
}

#[test]
fn routes_and_matches_without_extending_deadline() -> Result<(), Error<u8>> {
    let mut link = Mock::default();
    let mut stale = packet(1, 0);
    stale.epoch.generation = NonZeroU64::MIN.saturating_add(1);
    link.queue
        .extend([stale, packet(2, 0), packet(1, 4), packet(1, 0)]);
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 64];
    {
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert_eq!(transport.request(CMD, &[1, 2])?, Response::Data(&[42]));
        transport.scatter(&[3, 4])?;
        transport.flush_scatter()?;
    }
    assert_eq!(link.events, [9]);
    assert_eq!(link.deadlines, [3000, 3000, 3000, 3000, 3004]);
    assert_eq!(link.writes[0].0, RingKind::TxMcu);
    assert_eq!(link.writes[0].1.len(), 64);
    assert_eq!(link.writes[0].1[39], 1);
    assert_eq!(link.writes[0].2, [1, 2]);
    assert_eq!(link.writes[1], (RingKind::TxFirmware, vec![], vec![3, 4]));
    Ok(())
}

#[test]
fn definite_publication_can_retry_ambiguous_cannot() -> Result<(), Error<u8>> {
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 64];
    let mut link = Mock {
        publication: Some(Publication::Unpublished(7)),
        ..Mock::default()
    };
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    assert_eq!(
        transport.send(CMD, &[]),
        Err(Error::Publication(Publication::Unpublished(7)))
    );
    transport.send(CMD, &[])?;
    link.publication = Some(Publication::Ambiguous(9));
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    assert_eq!(
        transport.scatter(&[1]),
        Err(Error::Publication(Publication::Ambiguous(9)))
    );
    assert_eq!(
        transport.send(CMD, &[]),
        Err(Error::Session(session::Error::RecoveryRequired))
    );
    assert_eq!(link.writes.len(), 3);
    assert_eq!(link.writes[1].1[39], 2);
    Ok(())
}

#[test]
fn deadline_not_extended_by_events() {
    let mut link = Mock::default();
    let mut event = packet(0, 4);
    event.delay = 1000;
    link.queue
        .extend([event.clone(), event.clone(), event, packet(1, 0)]);
    let mut scratch = [0; 64];
    let mut session = Session::new(EPOCH);
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    assert_eq!(transport.request(CMD, &[]), Err(Error::Timeout));
    assert_eq!(
        transport.send(CMD, &[]),
        Err(Error::Session(session::Error::RecoveryRequired))
    );
    assert_eq!(link.events, [9, 9]);
    assert_eq!(link.deadlines, [3000; 3]);
    assert_eq!(link.queue.len(), 1);
}

#[test]
fn ingress_errors_invalidate_session() {
    for case in 0..5 {
        let mut link = Mock::default();
        link.queue
            .push_back(packet(1, if case == 2 { 4 } else { 0 }));
        let expected = match case {
            0 => {
                link.fault = Fault::Extent;
                Error::FrameExtent
            }
            1 => {
                link.fault = Fault::Receive;
                Error::Receive(4)
            }
            2 => {
                link.fault = Fault::Event;
                Error::Event(3)
            }
            3 => {
                if let Some(frame) = link.queue.front_mut() {
                    frame.data.truncate(20);
                }
                Error::Session(session::Error::Wire(
                    wireless_mt7925::mcu::Error::TruncatedResponse,
                ))
            }
            _ => {
                link.queue.clear();
                Error::Timeout
            }
        };
        let mut session = Session::new(EPOCH);
        let mut scratch = [0; 64];
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert_eq!(transport.request(CMD, &[]), Err(expected));
        assert_eq!(
            transport.send(CMD, &[]),
            Err(Error::Session(session::Error::RecoveryRequired))
        );
    }
}

#[test]
fn failed_firmware_fence_faults_even_idle_session() -> Result<(), Error<u8>> {
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 64];
    let mut link = Mock {
        fault: Fault::Flush,
        ..Mock::default()
    };
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    transport.scatter(&[1, 2])?;
    assert_eq!(transport.flush_scatter(), Err(Error::Flush(2)));
    assert_eq!(
        transport.request(CMD, &[]),
        Err(Error::Session(session::Error::RecoveryRequired))
    );
    Ok(())
}

#[path = "support/recovery_guard.rs"]
mod recovery_guard;

mod hif {
    use super::*;
    use wireless_mt7925::hif::{self, Basic, Failure, Interface, Owner, State};
    use wireless_mt7925::transport::EventFailure;

    fn body(suspended: bool, tx: u8, rx: u8) -> [u8; 24] {
        let mut bytes = [0; 24];
        bytes[6] = 20;
        bytes[8] = 7;
        bytes[16] = 2;
        bytes[17] = tx;
        bytes[18] = rx;
        bytes[19] = u8::from(suspended);
        bytes
    }

    fn result(sequence: u8, payload: &[u8]) -> Frame {
        let mut frame = packet(sequence, 6);
        frame.data.truncate(44);
        frame.data[36] = hif::EVENT;
        frame.data.extend_from_slice(payload);
        frame
    }

    fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
        result.map_err(|error| format!("{error:?}"))
    }

    mod execution {
        use super::*;
        use std::collections::BTreeMap;
        use wireless_mt7925::{
            board_policy::Digests,
            hif::{ExecutionTrace, GateObservation, PcieGateLayout, TraceFailure, TraceProgress},
        };

        const INNER: u32 = 0x8106_0068;
        const OUTER: u32 = 0x8106_0034;
        const INNER_BASE: u32 = 0x0220_ca88;
        const OUTER_BASE: u32 = 0x0223_0458;
        const INNER_CURSOR: u32 = 0x0220_89a8;
        const OUTER_CURSOR: u32 = 0x0221_bce0;

        #[derive(Clone, Debug)]
        struct Capture {
            suspended: bool,
            sequence: u8,
            elapsed: u64,
            baseline: [u32; 2],
            floor: [u32; 2],
            clocks: [u32; 3],
            expected: [u32; 5],
            registers: BTreeMap<u32, u32>,
        }

        fn hex<const N: usize>(words: &[&str]) -> Result<[u32; N], String> {
            if words.len() != N {
                return Err("fixture extent".into());
            }
            let mut values = [0; N];
            for (slot, word) in values.iter_mut().zip(words) {
                *slot = check(u32::from_str_radix(word, 16))?;
            }
            Ok(values)
        }

        fn captures() -> Result<Vec<Capture>, String> {
            let mut identities = BTreeMap::new();
            let mut current = None;
            let mut output = Vec::new();
            for line in include_str!("fixtures/hif-execution-wyse.txt").lines() {
                if line.starts_with('#') {
                    continue;
                }
                let words = line.split_whitespace().collect::<Vec<_>>();
                match words.as_slice() {
                    ["ID", rest @ ..] => {
                        let [address, value] = hex(rest)?;
                        identities.insert(address, value);
                    }
                    ["CASE", direction, _, sequence, elapsed] => {
                        if current.is_some() {
                            return Err("nested fixture".into());
                        }
                        current = Some(Capture {
                            suspended: *direction == "suspend",
                            sequence: check(sequence.parse())?,
                            elapsed: check(elapsed.parse())?,
                            baseline: [0; 2],
                            floor: [0; 2],
                            clocks: [0; 3],
                            expected: [0; 5],
                            registers: identities.clone(),
                        });
                    }
                    ["END"] => output.push(current.take().ok_or("case end")?),
                    [label, rest @ ..] => {
                        let capture = current.as_mut().ok_or("case data")?;
                        match *label {
                            "BASE" => capture.baseline = hex(rest)?,
                            "FLOOR" => capture.floor = hex(rest)?,
                            "CLOCKS" => capture.clocks = hex(rest)?,
                            "EXPECTED" => capture.expected = hex(rest)?,
                            "REG" => {
                                let [address, value] = hex(rest)?;
                                capture.registers.insert(address, value);
                            }
                            _ => return Err(format!("unknown fixture {label}")),
                        }
                    }
                    _ => return Err("empty fixture line".into()),
                }
            }
            if current.is_some() {
                return Err("unterminated fixture".into());
            }
            Ok(output)
        }

        struct View<'a> {
            capture: &'a Capture,
            inner: VecDeque<u32>,
            outer: VecDeque<u32>,
        }

        impl Capture {
            fn register(&self, address: u32) -> Result<u32, u32> {
                self.registers.get(&address).copied().ok_or(address)
            }

            fn baseline(&self, address: u32) -> Result<u32, u32> {
                match address {
                    INNER => Ok(self.baseline[0]),
                    OUTER => Ok(self.baseline[1]),
                    _ => self.register(address),
                }
            }

            fn view(&self) -> View<'_> {
                // Model coherent instantaneous scans at the end of the
                // actual inner and outer acquisition windows, following
                // the physically ordered anchor captured before them.
                let [inner_scan, inner_end, outer_end] = self.clocks;
                View {
                    capture: self,
                    inner: [self.floor[0], inner_scan, inner_scan, inner_end].into(),
                    outer: [self.floor[1], outer_end, outer_end, outer_end, outer_end].into(),
                }
            }

            fn record(&self, base: u32, words: u32, slot: u32) -> Vec<u32> {
                (0..words)
                    .map(|index| self.registers[&(base + slot * words * 4 + index * 4)])
                    .collect()
            }

            fn slot(&self, base: u32, words: u32, count: u32, kind: u32, tick: u32) -> Option<u32> {
                (0..count).find(|slot| {
                    let address = base + slot * words * 4;
                    self.registers.get(&address) == Some(&kind)
                        && self.registers.get(&(address + 4)) == Some(&tick)
                })
            }
        }

        impl View<'_> {
            fn read(&mut self, address: u32) -> Result<u32, u32> {
                match address {
                    INNER => Ok(self.inner.pop_front().unwrap_or(self.capture.clocks[1])),
                    OUTER => Ok(self.outer.pop_front().unwrap_or(self.capture.clocks[2])),
                    _ => self.capture.register(address),
                }
            }
        }

        struct Harness {
            session: Session,
            link: Mock,
            scratch: [u8; 128],
            owner: Owner,
            trace: ExecutionTrace,
        }

        impl Harness {
            fn new(capture: &Capture, wraps: usize) -> Result<Self, String> {
                let mut session = Session::new(EPOCH);
                let mut link = Mock::default();
                let mut scratch = [0; 128];
                let mut owner = Owner::new(EPOCH, Interface::Pcie);
                let before = if capture.suspended {
                    capture.sequence - 1
                } else if capture.sequence == 1 {
                    14
                } else {
                    capture.sequence - 2
                };
                for _ in 0..usize::from(before) + wraps * 15 {
                    let mut transport =
                        SessionTransport::new(&mut session, &mut link, &mut scratch);
                    check(transport.send(CMD, &[]))?;
                }
                if !capture.suspended {
                    let previous = if capture.sequence == 1 {
                        15
                    } else {
                        capture.sequence - 1
                    };
                    link.queue.push_back(result(previous, &body(true, 2, 2)));
                    let mut transport =
                        SessionTransport::new(&mut session, &mut link, &mut scratch);
                    check(owner.transition(&mut transport, true))?;
                }
                let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("layout")?;
                let trace = {
                    let transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
                    check(check(
                        layout.begin_execution(&transport, |a| capture.baseline(a)),
                    )?)?
                };
                let direction = capture.suspended;
                // The original typed HIF path admits the exact expected
                // ticket. No synthetic public completion constructor.
                link.queue
                    .push_back(result(capture.sequence, &body(direction, 2, 2)));
                let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
                check(owner.transition(&mut transport, direction))?;
                assert_eq!(
                    owner
                        .completion()
                        .ok_or("accepted result")?
                        .ticket()
                        .sequence()
                        .get(),
                    capture.sequence
                );
                link.clock += capture.elapsed;
                Ok(Self {
                    session,
                    link,
                    scratch,
                    owner,
                    trace,
                })
            }

            fn poll(
                &mut self,
                read: impl FnMut(u32) -> Result<u32, u32>,
            ) -> Result<Result<TraceProgress, TraceFailure>, u32> {
                let transport =
                    SessionTransport::new(&mut self.session, &mut self.link, &mut self.scratch);
                self.trace.observe(&transport, &self.owner, read)
            }
        }

        #[test]
        fn actual_stock_return_observations_replay_without_clock_conversion() -> Result<(), String>
        {
            let data = captures()?;
            assert_eq!(data.len(), 9);
            assert!(data.iter().any(|c| c.sequence == 1));
            for capture in data {
                let mut harness = Harness::new(&capture, 0)?;
                let mut view = capture.view();
                let observed = check(check(harness.poll(|a| view.read(a)))?)?;
                let TraceProgress::ReturnObserved(receipt) = observed else {
                    return Err(format!(
                        "missing original return for sequence {} suspended={}",
                        capture.sequence, capture.suspended
                    ));
                };
                assert_eq!(
                    receipt.ticket(),
                    harness.owner.completion().ok_or("receipt")?.ticket()
                );
                assert_eq!(receipt.command_return(), capture.expected[0]);
                assert_eq!(receipt.outer_floor(), capture.floor[1]);
                assert!(
                    receipt
                        .dispatcher_return()
                        .wrapping_sub(receipt.outer_floor())
                        < (1 << 31)
                );
                assert_ne!(receipt.dispatcher_return(), receipt.outer_floor());
                // The observer can choose a newer actual dispatcher
                // return than the candidate selected during analysis.
                let slot = capture
                    .slot(OUTER_BASE, 5, 64, 0x0e03, receipt.dispatcher_return())
                    .ok_or("actual outer return")?;
                assert_eq!(capture.record(OUTER_BASE, 5, slot)[2..], receipt.message());
            }
            Ok(())
        }

        #[test]
        fn stale_and_incomplete_command_records_do_not_confirm_execution() -> Result<(), String> {
            let capture = captures()?.into_iter().next().ok_or("capture")?;
            let command_slot = capture
                .slot(INNER_BASE, 3, 200, 0x5003_8674, capture.expected[0])
                .ok_or("command return slot")?;
            let address = INNER_BASE + command_slot * 12;
            // Original task identity and length are both part of the
            // command-return semantics. A retry or a different context
            // must not be interpreted as the accepted handler return.
            for (address, value) in [
                (address, 0x5003_1001),
                (address + 8, 0x0007_0024),
                (address, 0x5002_8674),
            ] {
                let mut changed = capture.clone();
                changed.registers.insert(address, value);
                let mut harness = Harness::new(&changed, 0)?;
                let mut view = changed.view();
                assert_eq!(
                    harness.poll(|a| view.read(a)),
                    Ok(Ok(TraceProgress::Pending))
                );
            }
            // Same wire sequence after a complete host sequence cycle
            // is not the unique host transaction reserved at baseline.
            let mut original = Harness::new(&capture, 0)?;
            let mut other = Harness::new(&capture, 1)?;
            let transport =
                SessionTransport::new(&mut other.session, &mut other.link, &mut other.scratch);
            let mut view = capture.view();
            assert_eq!(
                original
                    .trace
                    .observe(&transport, &other.owner, |a| view.read(a)),
                Ok(Err(TraceFailure::Admission))
            );
            Ok(())
        }

        #[test]
        fn cursor_wrap_torn_records_and_recovery_cannot_supply_a_return() -> Result<(), String> {
            let capture = captures()?.into_iter().next().ok_or("capture")?;
            let mut harness = Harness::new(&capture, 0)?;
            let mut view = capture.view();
            let cursor = capture.registers[&INNER_CURSOR];
            let anchor = INNER_BASE + ((cursor + 197) % 200) * 12 + 4;
            let mut visits = 0;
            // Same cursor, but a committed anchor was replaced by a
            // fresh record. This models a complete wrap, not merely a
            // cursor change.
            assert_eq!(
                harness.poll(|a| {
                    if a == anchor {
                        visits += 1;
                        if visits > 1 {
                            return Ok(capture.clocks[0]);
                        }
                    }
                    view.read(a)
                }),
                Ok(Ok(TraceProgress::Pending))
            );
            let mut harness = Harness::new(&capture, 0)?;
            let mut view = capture.view();
            let mut visits = 0;
            assert_eq!(
                harness.poll(|a| {
                    if a == INNER_CURSOR {
                        visits += 1;
                        if visits > 1 {
                            return Ok((cursor + 1) % 200);
                        }
                    }
                    view.read(a)
                }),
                Ok(Ok(TraceProgress::Pending))
            );
            let mut harness = Harness::new(&capture, 0)?;
            let mut view = capture.view();
            let mut visits = 0;
            assert_eq!(
                harness.poll(|a| {
                    if a == 0x0223_00c8 {
                        visits += 1;
                        if visits == 2 {
                            return Ok(1);
                        }
                    }
                    view.read(a)
                }),
                Ok(Err(TraceFailure::Gate(GateObservation::Recovery)))
            );
            let mut view = capture.view();
            assert_eq!(
                harness.poll(|a| view.read(a)),
                Ok(Err(TraceFailure::Admission))
            );
            Ok(())
        }

        #[test]
        fn outer_writer_reserved_slot_is_never_consumed() -> Result<(), String> {
            for capture in captures()? {
                let cursor = capture.registers[&OUTER_CURSOR];
                let reserved = OUTER_BASE + ((cursor + 63) % 64) * 20;
                let mut harness = Harness::new(&capture, 0)?;
                let mut view = capture.view();
                assert!(matches!(
                    harness.poll(|a| {
                        if (reserved..reserved + 20).contains(&a) {
                            Err(a)
                        } else {
                            view.read(a)
                        }
                    }),
                    Ok(Ok(TraceProgress::ReturnObserved(_)))
                ));
            }
            Ok(())
        }

        #[test]
        fn clock_wrap_is_bounded_and_failed_reads_invalidate_the_baseline() -> Result<(), String> {
            let mut capture = captures()?.into_iter().next().ok_or("capture")?;
            // Translate each clock domain independently to cross its
            // wrapping boundary during this actual captured interval.
            let inner_shift = (u32::MAX - 100).wrapping_sub(capture.baseline[0]);
            let outer_shift = (u32::MAX - 10).wrapping_sub(capture.baseline[1]);
            capture.baseline[0] = capture.baseline[0].wrapping_add(inner_shift);
            capture.baseline[1] = capture.baseline[1].wrapping_add(outer_shift);
            capture.floor[0] = capture.floor[0].wrapping_add(inner_shift);
            capture.floor[1] = capture.floor[1].wrapping_add(outer_shift);
            for tick in &mut capture.clocks[..2] {
                *tick = tick.wrapping_add(inner_shift);
            }
            capture.clocks[2] = capture.clocks[2].wrapping_add(outer_shift);
            capture.expected[0] = capture.expected[0].wrapping_add(inner_shift);
            for (address, value) in &mut capture.registers {
                if (INNER_BASE..INNER_BASE + 200 * 12).contains(address)
                    && (*address - INNER_BASE) % 12 == 4
                {
                    *value = value.wrapping_add(inner_shift);
                } else if (OUTER_BASE..OUTER_BASE + 64 * 20).contains(address)
                    && (*address - OUTER_BASE) % 20 == 4
                {
                    *value = value.wrapping_add(outer_shift);
                }
            }
            let mut harness = Harness::new(&capture, 0)?;
            let mut view = capture.view();
            assert!(matches!(
                harness.poll(|a| view.read(a)),
                Ok(Ok(TraceProgress::ReturnObserved(_)))
            ));
            let mut harness = Harness::new(&capture, 0)?;
            harness.link.clock += 3101;
            let mut view = capture.view();
            assert_eq!(
                harness.poll(|a| view.read(a)),
                Ok(Err(TraceFailure::Expired))
            );
            let mut harness = Harness::new(&capture, 0)?;
            let mut view = capture.view();
            assert_eq!(
                harness.poll(|a| if a == INNER { Err(a) } else { view.read(a) }),
                Err(INNER)
            );
            let mut view = capture.view();
            assert_eq!(
                harness.poll(|a| view.read(a)),
                Ok(Err(TraceFailure::Admission))
            );
            Ok(())
        }
    }

    #[test]
    fn exact_requests_and_complete_event_geometry() {
        for interface in [Interface::Sdio, Interface::Usb, Interface::Pcie] {
            for suspend in [false, true] {
                assert_eq!(
                    hif::request(interface, suspend),
                    [
                        interface as u8,
                        0,
                        0,
                        0,
                        0,
                        0,
                        12,
                        0,
                        u8::from(suspend),
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0
                    ]
                );
            }
        }
        let bytes = body(true, 2, 2);
        let expected = Basic {
            cid: 7,
            status: 0,
            interface: 2,
            tx: 2,
            rx: 2,
            suspended: true,
        };
        assert_eq!(hif::decode(&bytes), Ok(expected));
        for n in 0..bytes.len() {
            assert!(hif::decode(&bytes[..n]).is_err());
        }
        let mut extended = bytes.to_vec();
        extended.extend([1, 0, 6, 0, 17, 18]);
        assert_eq!(hif::decode(&extended), Ok(expected));
        extended.extend_from_slice(&bytes[4..]);
        assert_eq!(hif::decode(&extended), Err(hif::Error::BasicCount));
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        assert!(hif::decode(&trailing).is_err());
        let mut flag = bytes;
        flag[19] = 2;
        assert_eq!(hif::decode(&flag), Err(hif::Error::Flag));
    }

    #[test]
    fn raw_publication_cannot_bypass_the_typed_hif_owner() -> Result<(), String> {
        let mut link = Mock::default();
        let mut session = Session::new(EPOCH);
        let mut scratch = [0; 128];
        let mut owner = Owner::new(EPOCH, Interface::Pcie);
        let request = hif::request(Interface::Pcie, true);
        link.queue.push_back(result(1, &body(true, 2, 2)));
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert_eq!(
            transport.send(hif::COMMAND, &request),
            Err(Error::Session(session::Error::ReplyPolicy))
        );
        assert_eq!(
            transport.transact(hif::COMMAND, session::Reply::Expected, &request),
            Err(Error::Session(session::Error::ReplyPolicy))
        );
        assert_eq!(
            transport.send_and_wait_unified_mcu_event(
                hif::COMMAND,
                &request,
                hif::EVENT,
                |_| Ok::<_, u8>(())
            ),
            Err(EventFailure::Transport(Error::InvalidCommand))
        );
        assert!(transport.is_idle());
        check(owner.transition(&mut transport, true))?;
        assert_eq!(owner.state(), State::Suspended);
        assert!(transport.is_idle());
        assert_eq!(link.writes.len(), 1);
        assert_eq!(link.writes[0].1[39], 1);
        assert_eq!(link.writes[0].2, request);
        Ok(())
    }

    #[test]
    fn qualified_suspend_and_resume_preserve_other_events() -> Result<(), String> {
        let mut link = Mock::default();
        let mut old = result(1, &body(true, 2, 2));
        old.epoch.generation = NonZeroU64::MIN.saturating_add(1);
        let mut solicited = result(1, &body(true, 2, 2));
        solicited.data[38] = 0;
        let mut legacy_collision = result(1, &body(false, 0, 0));
        legacy_collision.data[38] = 4;
        let mut wrong_ring = result(1, &body(false, 0, 0));
        wrong_ring.ring = RingKind::RxData;
        link.queue.extend([
            old,
            solicited,
            packet(0, 4),
            wrong_ring,
            legacy_collision,
            result(15, &body(false, 0, 0)),
            result(1, &body(true, 2, 2)),
        ]);
        let mut session = Session::new(EPOCH);
        let mut owner = Owner::new(EPOCH, Interface::Pcie);
        let mut scratch = [0; 128];
        {
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
            check(owner.transition(&mut transport, true))?;
            assert_eq!(owner.state(), State::Suspended);
            assert!(transport.is_idle());
            assert_eq!(
                owner.transition(&mut transport, true),
                Err(Failure::Admission(hif::Error::State))
            );
        }
        link.queue.push_back(result(2, &body(false, 1, 0)));
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        check(owner.transition(&mut transport, false))?;
        assert_eq!(owner.state(), State::Active);
        assert_eq!(link.events, [9, hif::EVENT, hif::EVENT, hif::EVENT]);
        assert_eq!(
            link.deadlines,
            [3000, 3000, 3000, 3000, 3000, 3000, 3000, 3007]
        );
        assert_eq!(link.writes.len(), 2);
        assert_eq!(link.writes[0].0, RingKind::TxMcu);
        assert_eq!(link.writes[0].1[34], 7);
        assert_eq!(link.writes[0].2, hif::request(Interface::Pcie, true));
        assert_eq!(link.writes[1].2, hif::request(Interface::Pcie, false));
        Ok(())
    }

    #[test]
    fn captured_hif_events_cross_sequence_wrap() -> Result<(), String> {
        // Literal body from the 2026-12-10 Wyse firmware capture.
        let suspended = [
            0, 0, 0, 0, 0, 0, 0x14, 0, 7, 0, 0, 0, 0, 0, 0, 0, 2, 2, 2, 1, 0, 0, 0, 0,
        ];
        let mut resumed = suspended;
        resumed[19] = 0;
        let mut link = Mock::default();
        let mut session = Session::new(EPOCH);
        let mut owner = Owner::new(EPOCH, Interface::Pcie);
        let mut scratch = [0; 128];
        // Advance the actual session to the first captured HIF sequence.
        for _ in 0..9 {
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
            check(transport.send(CMD, &[]))?;
        }
        let sequences = [
            10, 11, 12, 13, 14, 15, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
        ];
        assert_eq!(owner.completion(), None);
        let mut receipts = Vec::new();
        for (i, sequence) in sequences.into_iter().enumerate() {
            let suspend = i % 2 == 0;
            let payload = if suspend { &suspended } else { &resumed };
            link.publication_boundary = Some(link.ingress.boundary());
            let mut frame = result(sequence, payload);
            let origin = link
                .ingress
                .stamp(RingKind::RxMcu, link.clock + 1)
                .map_err(|error| format!("{error:?}"))?;
            frame.origin = Some(origin);
            link.queue.push_back(frame);
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
            check(owner.transition(&mut transport, suspend))?;
            let receipt = owner.completion().ok_or("accepted original result")?;
            assert_eq!(receipt.ticket().sequence().get(), sequence);
            assert_eq!(receipt.origin(), origin);
            assert_eq!(receipt.suspended(), suspend);
            assert!(
                receipts
                    .iter()
                    .all(|previous| *previous != receipt.ticket())
            );
            receipts.push(receipt.ticket());
            assert_eq!(
                owner.state(),
                if suspend {
                    State::Suspended
                } else {
                    State::Active
                }
            );
            assert!(transport.is_idle());
        }
        assert_eq!(
            link.writes[9..]
                .iter()
                .map(|(_, header, _)| header[39])
                .collect::<Vec<_>>(),
            sequences
        );
        assert_eq!(link.events, [] as [u8; 0]);
        Ok(())
    }

    #[test]
    fn physical_gate_requires_both_mac_owners_and_firmware_flag() -> Result<(), String> {
        use wireless_mt7925::{
            board_policy::Digests,
            hif::{GateObservation, PcieGateLayout},
        };
        let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("qualified image")?;
        let mut unrelated = Digests::WYSE;
        unrelated.ram[0] ^= 1;
        assert!(PcieGateLayout::qualify(unrelated).is_none());
        // Actual suspended/after words in all five ARB readback cycles.
        for (reasons, effective, flag, arb, reset, expected) in [
            (0, 0, 0x10000, 0xf000_7700, 0, true),
            (0x101, 0x0101_0101, 0, 0xf000_7400, 1, false),
        ] {
            let sample = |addr| -> Result<u32, u32> {
                match addr {
                    0x0221_bf74 => Ok(7),
                    0x0221_bf78 => Ok(0xe003_08c4),
                    0x0221_8aa8 => Ok(0xe007_a81e),
                    0x0221_8aac => Ok(0xe007_a8ee),
                    0x0225_fef4 => Ok(reasons),
                    0x0225_ff00 => Ok(effective),
                    0x0223_01a4 => Ok(flag),
                    0x820e_3000 | 0x820f_3000 => Ok(arb),
                    0x820e_3014 | 0x820f_3014 => Ok(reset),
                    _ => crate::recovery_guard::read(addr).ok_or(addr),
                }
            };
            assert_eq!(
                layout.observe(expected, sample),
                Ok(GateObservation::Confirmed)
            );
            assert_eq!(
                layout.observe(!expected, sample),
                Ok(GateObservation::Pending)
            );
            check_gate_access(layout, expected, sample);
            check_arb_owner(layout, expected, sample);
            assert_eq!(
                layout.observe(expected, |addr| if addr == 0x0221_bf78 {
                    Ok(0xe003_08c0)
                } else {
                    sample(addr)
                }),
                Ok(GateObservation::LayoutMismatch)
            );
            // Either original SER word being nonzero invalidates the
            // transition. The full word must be checked at either read.
            for address in [0x0223_009c, 0x0223_00c8] {
                for bit in 0..32 {
                    for changed_sample in [1, 2] {
                        let mut seen = 0;
                        assert_eq!(
                            layout.observe(expected, |addr| {
                                if addr == address {
                                    seen += 1;
                                    if seen == changed_sample {
                                        return Ok(1 << bit);
                                    }
                                }
                                sample(addr)
                            }),
                            Ok(GateObservation::Recovery)
                        );
                    }
                }
            }
            check_arb_transition(layout, expected, arb, reset, sample);
            let mut seen = 0;
            assert_eq!(
                layout.observe(expected, |addr| {
                    if addr == 0x0223_01a4 {
                        seen += 1;
                        if seen == 2 {
                            return Ok(flag ^ 0x10000);
                        }
                    }
                    sample(addr)
                }),
                Ok(GateObservation::Pending)
            );
        }
        Ok(())
    }

    fn check_arb_owner(
        layout: wireless_mt7925::hif::PcieGateLayout,
        expected: bool,
        sample: impl Fn(u32) -> Result<u32, u32>,
    ) {
        use wireless_mt7925::hif::GateObservation;
        for (address, count) in [(0x0225_fef4, 2), (0x0225_ff00, 4)] {
            for byte in 0..count {
                for changed_sample in [1, 2] {
                    let mut seen = 0;
                    assert_eq!(
                        layout.observe(expected, |addr| -> Result<u32, u32> {
                            let value = sample(addr)?;
                            if addr == address {
                                seen += 1;
                                if seen == changed_sample {
                                    return Ok(value ^ (1 << (byte * 8)));
                                }
                            }
                            Ok(value)
                        }),
                        Ok(GateObservation::Pending)
                    );
                }
                assert_eq!(
                    layout.observe(expected, |addr| -> Result<u32, u32> {
                        let value = sample(addr)?;
                        Ok(if addr == address {
                            value | (2 << (byte * 8))
                        } else {
                            value
                        })
                    }),
                    Ok(GateObservation::LayoutMismatch)
                );
            }
        }
        // The high two bytes are separate inhibit reasons, not HIF.
        assert_eq!(
            layout.observe(expected, |addr| -> Result<u32, u32> {
                let value = sample(addr)?;
                Ok(if addr == 0x0225_fef4 {
                    value | 0x0101_0000
                } else {
                    value
                })
            }),
            Ok(GateObservation::Confirmed)
        );
        for address in [0x0221_8aa8, 0x0221_8aac] {
            assert_eq!(
                layout.observe(expected, |addr| if addr == address {
                    Ok(0)
                } else {
                    sample(addr)
                }),
                Ok(GateObservation::LayoutMismatch)
            );
        }
    }

    fn check_gate_access(
        layout: wireless_mt7925::hif::PcieGateLayout,
        expected: bool,
        sample: impl Fn(u32) -> Result<u32, u32>,
    ) {
        use wireless_mt7925::hif::GateObservation;
        for address in [
            0x0221_bf74,
            0x0221_bf78,
            0x0221_bfbc,
            0x0221_bfc0,
            0x0223_009c,
            0x0223_00c8,
            0x0221_8aa8,
            0x0221_8aac,
            0x0225_fef4,
            0x0225_ff00,
            0x0223_01a4,
            0x820e_3000,
            0x820f_3000,
            0x820e_3014,
            0x820f_3014,
        ] {
            assert_eq!(
                layout.observe(expected, |addr| if addr == address {
                    Ok(u32::MAX)
                } else {
                    sample(addr)
                }),
                Ok(GateObservation::Unavailable)
            );
            assert_eq!(
                layout.observe(expected, |addr| if addr == address {
                    Err(addr)
                } else {
                    sample(addr)
                }),
                Err(address)
            );
        }
    }

    fn check_arb_transition(
        layout: wireless_mt7925::hif::PcieGateLayout,
        expected: bool,
        arb: u32,
        reset: u32,
        sample: impl Fn(u32) -> Result<u32, u32>,
    ) {
        use wireless_mt7925::hif::GateObservation;
        for address in [0x820e_3000, 0x820f_3000] {
            for bad in [0, arb ^ (1 << 8), arb ^ (1 << 9)] {
                for changed_sample in [1, 2] {
                    let mut seen = 0;
                    assert_eq!(
                        layout.observe(expected, |addr| {
                            if addr == address {
                                seen += 1;
                                if seen == changed_sample {
                                    return Ok(bad);
                                }
                            }
                            sample(addr)
                        }),
                        Ok(GateObservation::Pending)
                    );
                }
            }
        }
        for address in [0x820e_3014, 0x820f_3014] {
            for changed_sample in [1, 2] {
                let mut seen = 0;
                assert_eq!(
                    layout.observe(expected, |addr| {
                        if addr == address {
                            seen += 1;
                            if seen == changed_sample {
                                return Ok(reset | 4);
                            }
                        }
                        sample(addr)
                    }),
                    Ok(GateObservation::Pending)
                );
            }
        }
    }

    #[test]
    fn every_traffic_status_must_report_idle_for_suspend() {
        for tx in 0..=u8::MAX {
            for rx in 0..=u8::MAX {
                let basic = Basic {
                    cid: 7,
                    status: 0,
                    interface: 2,
                    tx,
                    rx,
                    suspended: true,
                };
                let expected = if tx == 2 && rx == 2 {
                    Ok(())
                } else {
                    Err(hif::Error::Traffic { tx, rx })
                };
                assert_eq!(basic.confirm(Interface::Pcie, true), expected);
                assert_eq!(
                    Basic {
                        suspended: false,
                        ..basic
                    }
                    .confirm(Interface::Pcie, false),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn rejected_hif_evidence_faults_owner_and_transport() {
        let idle = body(true, 2, 2);
        for (index, value, expected) in [
            (8, 0, hif::Error::Identity),
            (12, 1, hif::Error::Status(1)),
            (16, 1, hif::Error::Identity),
            (17, 1, hif::Error::Traffic { tx: 1, rx: 2 }),
            (18, 1, hif::Error::Traffic { tx: 2, rx: 1 }),
            (19, 0, hif::Error::Direction),
            (19, 2, hif::Error::Flag),
        ] {
            let mut bytes = idle;
            bytes[index] = value;
            let mut link = Mock::default();
            link.queue.push_back(result(1, &bytes));
            let mut owner = Owner::new(EPOCH, Interface::Pcie);
            let mut session = Session::new(EPOCH);
            let mut scratch = [0; 128];
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
            assert_eq!(
                owner.transition(&mut transport, true),
                Err(Failure::Transaction(EventFailure::Rejected(expected)))
            );
            assert_eq!(owner.state(), State::Faulted);
            assert!(!transport.is_idle());
            assert_eq!(
                transport.send(CMD, &[]),
                Err(Error::Session(session::Error::RecoveryRequired))
            );
        }
    }

    #[test]
    fn unpublished_hif_retry_and_ambiguous_fault() -> Result<(), String> {
        let mut owner = Owner::new(EPOCH, Interface::Pcie);
        let mut session = Session::new(EPOCH);
        let mut scratch = [0; 128];
        let mut link = Mock {
            publication: Some(Publication::Unpublished(7)),
            ..Mock::default()
        };
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert_eq!(
            owner.transition(&mut transport, true),
            Err(Failure::Transaction(EventFailure::Transport(
                Error::Publication(Publication::Unpublished(7))
            )))
        );
        assert_eq!(owner.state(), State::Active);
        assert_eq!(owner.completion(), None);
        assert!(transport.is_idle());
        link.queue.push_back(result(2, &body(true, 2, 2)));
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        check(owner.transition(&mut transport, true))?;
        let suspended = owner.completion().ok_or("accepted suspend")?;
        link.publication = Some(Publication::Unpublished(8));
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert!(owner.transition(&mut transport, false).is_err());
        assert_eq!(owner.state(), State::Suspended);
        assert_eq!(owner.completion(), Some(suspended));
        assert!(transport.is_idle());
        link.publication = Some(Publication::Ambiguous(9));
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert_eq!(
            owner.transition(&mut transport, false),
            Err(Failure::Transaction(EventFailure::Transport(
                Error::Publication(Publication::Ambiguous(9))
            )))
        );
        assert_eq!(owner.state(), State::Faulted);
        assert_eq!(owner.completion(), None);
        assert!(!transport.is_idle());
        Ok(())
    }

    #[test]
    fn timeout_and_wrong_epoch_do_not_admit_hif() {
        let mut owner = Owner::new(EPOCH, Interface::Pcie);
        let mut scratch = [0; 128];
        let mut link = Mock::default();
        let mut session = Session::new(Epoch {
            generation: NonZeroU64::MIN.saturating_add(1),
            ..EPOCH
        });
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert_eq!(
            owner.transition(&mut transport, true),
            Err(Failure::Admission(hif::Error::Epoch))
        );
        assert_eq!(link.writes.len(), 0);
        let mut session = Session::new(EPOCH);
        let mut unrelated = packet(0, 4);
        unrelated.delay = 1500;
        let mut late = result(1, &body(true, 2, 2));
        late.delay = 1500;
        link.queue.extend([unrelated, late]);
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert_eq!(
            owner.transition(&mut transport, true),
            Err(Failure::Transaction(EventFailure::Transport(
                Error::Timeout
            )))
        );
        assert_eq!(owner.state(), State::Faulted);
        assert!(!transport.is_idle());
        assert_eq!(link.deadlines, [3000, 3000]);
        assert_eq!(link.events, [9]);
    }

    #[test]
    fn held_hif_dispatches_original_events_without_ordinary_publication() -> Result<(), String> {
        use wireless_mt7925::pm::{self, Policy};
        let mut policy = pm::Owner::new(EPOCH, Policy::AllowDeepSleep);
        let mut hif = Owner::new(EPOCH, Interface::Pcie);
        let mut link = Mock::default();
        let mut session = Session::new(EPOCH);
        let mut scratch = [0; 128];
        let other_epoch = Epoch {
            generation: NonZeroU64::MIN.saturating_add(1),
            ..EPOCH
        };
        let runtime = policy.event_window(&hif, EPOCH).ok_or("runtime window")?;
        assert!(runtime.admits(&session, true));
        assert!(!runtime.admits(&session, false));
        assert!(!runtime.admits(&Session::new(other_epoch), true));
        assert!(policy.event_window(&hif, other_epoch).is_none());
        assert!(
            policy
                .event_window(&Owner::new(other_epoch, Interface::Pcie), EPOCH)
                .is_none()
        );

        link.queue.push_back(result(2, &body(true, 2, 2)));
        {
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
            check(policy.suspend(&mut transport, &mut hif))?;
        }
        let held = policy.event_window(&hif, EPOCH).ok_or("held window")?;
        assert_eq!(held.held(), hif.completion());
        assert!(held.admits(&session, false));
        assert!(!held.admits(&session, true));
        let mut waiting = Session::new(EPOCH);
        let mut header = [0; 64];
        check(waiting.prepare(CMD, session::Reply::Expected, 0, &mut header))?;
        assert!(!held.admits(&waiting, false));

        // Original event admission and unrelated solicited output share
        // the same idle consumer. No new firmware request is published.
        link.queue.extend([packet(0, 6), packet(1, 0)]);
        let event = check(link.receive(&mut scratch, 3000))?.ok_or("event")?;
        check(event.dispatch_idle(&mut session, &scratch, |observation| {
            link.event(observation)
        }))?;
        let unmatched = check(link.receive(&mut scratch, 3000))?.ok_or("unmatched")?;
        check(
            unmatched.dispatch_idle(&mut session, &scratch, |observation| {
                link.event(observation)
            }),
        )?;
        assert_eq!(link.events, [9]);
        assert_eq!(link.origins, [event.origin]);
        assert_eq!(link.writes.len(), 2);
        assert!(held.admits(&session, false));

        // A callback failure after dequeue cannot become a successful
        // finite-prefix join on retry, even if HIF remains confirmed.
        link.queue.push_back(packet(0, 6));
        let lost = check(link.receive(&mut scratch, 3000))?.ok_or("lost event")?;
        link.fault = Fault::Event;
        assert_eq!(
            lost.dispatch_idle(&mut session, &scratch, |observation| link
                .event(observation)),
            Err(Error::Event(3))
        );
        assert!(!held.admits(&session, false));
        assert!(!session.is_idle());
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert_eq!(
            transport.send(CMD, &[]),
            Err(Error::Session(session::Error::RecoveryRequired))
        );
        assert_eq!(link.writes.len(), 2);
        Ok(())
    }

    #[test]
    fn sleep_policy_override_restores_runtime_without_repeating_hif() -> Result<(), String> {
        use wireless_mt7925::pm::{self, Policy, State as PowerState};
        let mut policy = pm::Owner::new(EPOCH, Policy::FullPower);
        let mut hif = Owner::new(EPOCH, Interface::Pcie);
        let mut link = Mock::default();
        let mut session = Session::new(EPOCH);
        let mut scratch = [0; 128];
        assert_eq!(policy.submitted(), None);
        {
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
            check(policy.set(&mut transport, Policy::FullPower))?;
            check(policy.set(&mut transport, Policy::FullPower))?;
        }
        assert_eq!(link.writes.len(), 1);
        assert_eq!(link.writes[0].1[34], 14);
        assert_eq!(link.writes[0].2, pm::deep_sleep(Policy::FullPower));
        assert_eq!(
            &link.writes[0].2[..30],
            &[
                0, 0, 0, 0, 2, 0, 0x4c, 1, 0, 0, 0, 0, 14, 0, 0, 0, b'K', b'e', b'e', b'p', b'F',
                b'u', b'l', b'l', b'P', b'w', b'r', b' ', b'1', 0
            ]
        );
        assert!(link.writes[0].2[30..].iter().all(|&b| b == 0));
        link.queue.push_back(result(3, &body(true, 2, 2)));
        {
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
            check(policy.suspend(&mut transport, &mut hif))?;
            assert_eq!(policy.state(), PowerState::Override);
            assert_eq!(
                policy
                    .event_window(&hif, EPOCH)
                    .and_then(pm::EventWindow::held),
                hif.completion()
            );
            assert_eq!(policy.desired(), Policy::FullPower);
            assert_eq!(policy.submitted(), Some(Policy::AllowDeepSleep));
            assert_eq!(
                policy.set(&mut transport, Policy::FullPower),
                Err(pm::Failure::Admission)
            );
        }
        link.publication = Some(Publication::Unpublished(5));
        {
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
            let failure = policy
                .resume_awake(&mut transport, &mut hif)
                .err()
                .ok_or("unpublished HIF")?;
            assert!(failure.resume_retryable());
            assert!(policy.resume_pending(&hif));
            assert_eq!(hif.state(), State::Suspended);
            assert_eq!(
                policy
                    .event_window(&hif, EPOCH)
                    .and_then(pm::EventWindow::held),
                hif.completion()
            );
        }
        link.queue.push_back(result(5, &body(false, 1, 0)));
        link.script
            .extend([None, Some(Publication::Unpublished(6))]);
        {
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
            let failure = policy
                .resume_awake(&mut transport, &mut hif)
                .err()
                .ok_or("unpublished full-power request")?;
            assert!(failure.resume_retryable());
            assert_eq!(policy.state(), PowerState::Waking);
            assert!(policy.event_window(&hif, EPOCH).is_none());
            assert_eq!(hif.state(), State::Active);
            assert!(policy.resume_pending(&hif));
            check(policy.resume_awake(&mut transport, &mut hif))?;
            assert_eq!(policy.state(), PowerState::Validating);
            assert!(policy.event_window(&hif, EPOCH).is_none());
            assert_eq!(policy.submitted(), Some(Policy::FullPower));
            assert_eq!(
                policy.set(&mut transport, Policy::AllowDeepSleep),
                Err(pm::Failure::Admission)
            );
            check(policy.finish_resume(&mut transport, &hif))?;
            assert_eq!(policy.state(), PowerState::Runtime);
            assert_eq!(policy.submitted(), Some(Policy::FullPower));
            assert!(transport.is_idle());
        }
        assert_eq!(
            link.writes
                .iter()
                .map(|(_, header, _)| header[34])
                .collect::<Vec<_>>(),
            [14, 14, 7, 7, 7, 14, 14]
        );
        assert_eq!(link.writes[1].2, pm::deep_sleep(Policy::AllowDeepSleep));
        assert_eq!(link.writes[6].2, pm::deep_sleep(Policy::FullPower));
        Ok(())
    }

    #[test]
    fn suspend_rollback_preserves_original_preference_or_faults() {
        use wireless_mt7925::pm::{self, Policy, State as PowerState};
        for case in 0..3 {
            let restore = || match case {
                1 => Some(Publication::Unpublished(8)),
                2 => Some(Publication::Ambiguous(9)),
                _ => None,
            };
            let mut policy = pm::Owner::new(EPOCH, Policy::FullPower);
            let mut hif = Owner::new(EPOCH, Interface::Pcie);
            let mut link = Mock::default();
            let mut session = Session::new(EPOCH);
            let mut scratch = [0; 128];
            link.script
                .extend([None, Some(Publication::Unpublished(7)), restore()]);
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
            let original = Failure::Transaction(EventFailure::Transport(Error::Publication(
                Publication::Unpublished(7),
            )));
            let expected = match restore() {
                None => pm::Failure::Hif(original),
                Some(error) => pm::Failure::Rollback {
                    hif: original,
                    restore: Error::Publication(error),
                },
            };
            assert_eq!(policy.suspend(&mut transport, &mut hif), Err(expected));
            assert_eq!(policy.desired(), Policy::FullPower);
            assert_eq!(hif.state(), State::Active);
            assert_eq!(
                policy.state(),
                if restore().is_none() {
                    PowerState::Runtime
                } else {
                    PowerState::Faulted
                }
            );
            assert_eq!(
                policy.submitted(),
                match restore() {
                    None => Some(Policy::FullPower),
                    Some(Publication::Unpublished(_)) => Some(Policy::AllowDeepSleep),
                    Some(Publication::Ambiguous(_)) => None,
                }
            );
            assert_eq!(
                transport.is_idle(),
                !matches!(restore(), Some(Publication::Ambiguous(_)))
            );
            assert_eq!(
                link.writes
                    .iter()
                    .map(|(_, header, _)| header[34])
                    .collect::<Vec<_>>(),
                [14, 7, 14]
            );
        }
    }

    #[test]
    fn runtime_deep_sleep_is_restored_only_after_awake_validation() -> Result<(), String> {
        use wireless_mt7925::pm::{self, Policy, State as PowerState};
        let mut policy = pm::Owner::new(EPOCH, Policy::AllowDeepSleep);
        let mut hif = Owner::new(EPOCH, Interface::Pcie);
        let mut link = Mock::default();
        let mut session = Session::new(EPOCH);
        let mut scratch = [0; 128];
        link.queue
            .extend([result(2, &body(true, 2, 2)), result(3, &body(false, 1, 0))]);
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        check(policy.set(&mut transport, Policy::AllowDeepSleep))?;
        check(policy.suspend(&mut transport, &mut hif))?;
        check(policy.resume_awake(&mut transport, &mut hif))?;
        assert_eq!(policy.state(), PowerState::Validating);
        assert_eq!(policy.submitted(), Some(Policy::FullPower));
        assert_eq!(policy.desired(), Policy::AllowDeepSleep);
        link.publication = Some(Publication::Unpublished(6));
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        let failure = policy
            .finish_resume(&mut transport, &hif)
            .err()
            .ok_or("unpublished restore")?;
        assert!(failure.resume_retryable());
        assert_eq!(policy.state(), PowerState::Restoring);
        assert!(policy.event_window(&hif, EPOCH).is_none());
        assert_eq!(policy.submitted(), Some(Policy::FullPower));
        assert!(policy.resume_pending(&hif));
        check(policy.resume_awake(&mut transport, &mut hif))?;
        check(policy.finish_resume(&mut transport, &hif))?;
        assert_eq!(policy.state(), PowerState::Runtime);
        assert_eq!(policy.submitted(), Some(Policy::AllowDeepSleep));
        assert_eq!(
            link.writes
                .iter()
                .map(|(_, header, _)| header[34])
                .collect::<Vec<_>>(),
            [14, 7, 7, 14, 14, 14]
        );
        assert_eq!(link.writes[3].2, pm::deep_sleep(Policy::FullPower));
        assert_eq!(link.writes[5].2, pm::deep_sleep(Policy::AllowDeepSleep));
        Ok(())
    }

    #[test]
    fn ambiguous_resume_policy_publication_requires_recovery() -> Result<(), String> {
        use wireless_mt7925::pm::{self, Policy, State as PowerState};
        for waking in [true, false] {
            let mut policy = pm::Owner::new(EPOCH, Policy::AllowDeepSleep);
            let mut hif = Owner::new(EPOCH, Interface::Pcie);
            let mut link = Mock::default();
            let mut session = Session::new(EPOCH);
            let mut scratch = [0; 128];
            link.queue
                .extend([result(2, &body(true, 2, 2)), result(3, &body(false, 1, 0))]);
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
            check(policy.set(&mut transport, Policy::AllowDeepSleep))?;
            check(policy.suspend(&mut transport, &mut hif))?;
            assert_eq!(
                policy.finish_resume(&mut transport, &hif),
                Err(pm::Failure::Admission)
            );
            if waking {
                link.script.extend([None, Some(Publication::Ambiguous(9))]);
            } else {
                check(policy.resume_awake(&mut transport, &mut hif))?;
                link.publication = Some(Publication::Ambiguous(9));
            }
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
            let failure = if waking {
                policy.resume_awake(&mut transport, &mut hif)
            } else {
                policy.finish_resume(&mut transport, &hif)
            };
            assert_eq!(
                failure,
                Err(pm::Failure::Transport(Error::Publication(
                    Publication::Ambiguous(9)
                )))
            );
            assert_eq!(policy.state(), PowerState::Faulted);
            assert_eq!(policy.desired(), Policy::AllowDeepSleep);
            assert_eq!(policy.submitted(), None);
            assert!(!transport.is_idle());
            assert!(!policy.resume_pending(&hif));
            assert_eq!(
                policy.resume_awake(&mut transport, &mut hif),
                Err(pm::Failure::Admission)
            );
        }
        Ok(())
    }

    #[test]
    fn uncertain_policy_or_hif_publication_cannot_reopen() {
        use wireless_mt7925::pm::{self, Policy, State as PowerState};
        for first in [true, false] {
            let mut policy = pm::Owner::new(EPOCH, Policy::FullPower);
            let mut hif = Owner::new(EPOCH, Interface::Pcie);
            let mut link = Mock::default();
            if !first {
                link.script.push_back(None);
            }
            link.script.push_back(Some(Publication::Ambiguous(1)));
            let mut session = Session::new(EPOCH);
            let mut scratch = [0; 128];
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
            assert!(policy.suspend(&mut transport, &mut hif).is_err());
            assert_eq!(policy.state(), PowerState::Faulted);
            assert!(!transport.is_idle());
            assert_eq!(
                policy.set(&mut transport, Policy::FullPower),
                Err(pm::Failure::Admission)
            );
        }
    }

    #[test]
    fn known_unpublished_runtime_policy_retains_previous_request() -> Result<(), String> {
        use wireless_mt7925::pm::{self, Policy, State as PowerState};
        let mut policy = pm::Owner::new(EPOCH, Policy::FullPower);
        let mut hif = Owner::new(EPOCH, Interface::Pcie);
        let mut link = Mock::default();
        let mut session = Session::new(EPOCH);
        let mut scratch = [0; 128];
        link.script.extend([
            None,
            Some(Publication::Unpublished(1)),
            Some(Publication::Unpublished(2)),
        ]);
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        check(policy.set(&mut transport, Policy::FullPower))?;
        assert_eq!(
            policy.set(&mut transport, Policy::AllowDeepSleep),
            Err(pm::Failure::Transport(Error::Publication(
                Publication::Unpublished(1)
            )))
        );
        assert_eq!(
            policy.suspend(&mut transport, &mut hif),
            Err(pm::Failure::Transport(Error::Publication(
                Publication::Unpublished(2)
            )))
        );
        assert_eq!(policy.state(), PowerState::Runtime);
        assert_eq!(policy.desired(), Policy::FullPower);
        assert_eq!(policy.submitted(), Some(Policy::FullPower));
        assert!(transport.is_idle());
        Ok(())
    }
}

fn diagnostic(seq: u8, data: Option<&[u8]>) -> Frame {
    // Exact captured control descriptor, with the synthetic test session's
    // sequence substituted; other responses use the recovered text format.
    let mut frame = packet(seq, 2);
    frame.data = include_bytes!("fixtures/chip-config-test0.bin")[4..].to_vec();
    frame.data[37] = seq;
    if let Some(data) = data {
        let length = u16::try_from(data.len()).unwrap_or_default();
        frame.data[56..58].copy_from_slice(&length.to_le_bytes());
        frame.data[60..].fill(0);
        frame.data[60..60 + data.len()].copy_from_slice(data);
    }
    frame
}

#[test]
fn diagnostic_exchange_uses_original_ticket_and_admission_not_queued_sequence() -> Result<(), String>
{
    use wireless_mt7925::hminfo::{self, Probe};
    let mut link = Mock::default();
    let mut old = diagnostic(1, Some(b"wrong old diagnostic\0"));
    let old_origin = link
        .ingress
        .stamp(RingKind::RxMcu, 1)
        .map_err(|e| format!("{e:?}"))?;
    old.origin = Some(old_origin);
    let mut event = packet(1, 6);
    event.origin = Some(
        link.ingress
            .stamp(RingKind::RxData, 2)
            .map_err(|e| format!("{e:?}"))?,
    );

    link.clock = 2;
    let mut wrong_id = diagnostic(1, None);
    wrong_id.data[36] = 8;
    let mut fresh = diagnostic(1, None);
    fresh.ring = RingKind::RxData;
    link.queue
        .extend([old, event, wrong_id, diagnostic(2, None), fresh.clone()]);
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 512];
    let mut output = [0xab; hminfo::RESPONSE_LEN];
    let mut capture = hminfo::Capture::new(&mut output);
    {
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        let receipt = Probe::Control
            .exchange(&mut transport, &mut capture)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(receipt.matched().probe(), Probe::Control);
        assert_eq!(receipt.matched().ticket().sequence().get(), 1);
        assert_eq!(receipt.matched().origin().serial().get(), 5);
        assert_eq!(receipt.matched().origin().ring(), RingKind::RxData);
        assert_eq!(receipt.matched().origin().stamp().ticks, 7);
        assert_eq!(receipt.packet().as_slice(), fresh.data);
        assert_eq!(
            receipt.record().map_err(|e| format!("{e:?}"))?.data,
            b"string\0"
        );
        assert!(transport.is_idle());
    }
    assert_eq!(link.events, [9]);
    assert_eq!(link.origins[0].serial().get(), 2);
    assert_eq!(link.writes.len(), 1);
    assert_eq!(link.writes[0].0, RingKind::TxMcu);
    assert_eq!(link.writes[0].1[34], 0x0e);
    assert_eq!(link.writes[0].1[39], 1);
    assert_eq!(link.writes[0].1[43], 6);
    assert_eq!(link.writes[0].2, Probe::Control.encode());
    assert_eq!(link.deadlines, [3002; 5]);
    Ok(())
}

#[test]
fn diagnostic_exchange_validates_complete_selected_snapshot_and_faults_on_rejection()
-> Result<(), String> {
    use wireless_mt7925::{
        hminfo::{self, Probe, ProbeBand},
        transport::CheckedFailure,
    };
    let cases: [(Probe, &[u8], bool); 5] = [
        (Probe::Control, b"string\0", true),
        (Probe::Control, b"not control\0", false),
        (Probe::Station(ProbeBand::Zero), b"", true),
        (Probe::Throughput, b"2gAirTimeRatio=1, 2gRxPhyRate=2, 2gTput=3\n", false),
        (Probe::Throughput, b"2gAirTimeRatio=1, 2gRxPhyRate=2, 2gTput=3\n5gAirTimeRatio=4, 5gRxPhyRate=5, 5gTput=6\n6gAirTimeRatio=7, 6gRxPhyRate=8, 6gTput=9\n", true),
    ];
    for (probe, data, expected) in cases {
        let mut link = Mock::default();

        let mut session = Session::new(EPOCH);
        let mut scratch = [0; 512];
        let mut output = [0xab; hminfo::RESPONSE_LEN];
        let mut capture = hminfo::Capture::new(&mut output);
        let frame = diagnostic(1, Some(data));
        link.queue.push_back(frame.clone());
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        let result = probe.exchange(&mut transport, &mut capture);
        if expected {
            let receipt = result.map_err(|e| format!("{e:?}"))?;
            assert_eq!(receipt.matched().probe(), probe);
            assert_eq!(receipt.packet().as_slice(), frame.data);
            assert!(transport.is_idle());
        } else {
            assert_eq!(
                result,
                Err(CheckedFailure::Rejected(hminfo::Error::Snapshot))
            );
            assert_eq!(capture.packet(), Some(frame.data.as_slice()));
            assert_eq!(capture.qualified(), Err(hminfo::Error::Snapshot));
            assert_eq!(
                transport.send(CMD, &[]),
                Err(Error::Session(session::Error::RecoveryRequired))
            );
        }
        assert_eq!(link.writes.len(), 1);
    }
    Ok(())
}

#[test]
fn diagnostic_boundary_epoch_clock_timeout_and_malformed_envelope() -> Result<(), String> {
    use wireless_mac80211::telemetry::Clock;
    use wireless_mt7925::{
        hminfo::{self, Probe},
        mcu_rx::Sequencer,
        transport::CheckedFailure,
    };
    for case in 0..4 {
        let mut link = Mock::default();
        let boundary = match case {
            0 => mcu_rx::Fixture::new(Epoch {
                generation: NonZeroU64::MIN.saturating_add(1),
                ..EPOCH
            })
            .boundary(),
            1 => Sequencer::new(
                EPOCH,
                Clock {
                    domain: EPOCH.device,
                    hz: NonZeroU64::MIN,
                },
            )
            .boundary(),
            2 => {
                let mut old = diagnostic(1, None);
                old.origin = Some(
                    link.ingress
                        .stamp(RingKind::RxMcu, 1)
                        .map_err(|e| format!("{e:?}"))?,
                );
                link.queue.push_back(old);
                link.ingress.boundary()
            }
            _ => link.ingress.boundary(),
        };
        link.publication_boundary = Some(boundary);
        if case == 1 || case == 3 {
            let mut frame = diagnostic(1, None);
            if case == 3 {
                frame.data[0] = 0;
            }
            link.queue.push_back(frame);
        }
        let mut scratch = [0; 512];
        let mut output = [0xab; hminfo::RESPONSE_LEN];
        let mut capture = hminfo::Capture::new(&mut output);
        let mut session = Session::new(EPOCH);
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        let result = Probe::Control.exchange(&mut transport, &mut capture);
        match case {
            0 | 1 => assert_eq!(
                result,
                Err(CheckedFailure::Transport(Error::InvalidBoundary))
            ),
            2 => assert_eq!(result, Err(CheckedFailure::Transport(Error::Timeout))),
            _ => assert_eq!(
                result,
                Err(CheckedFailure::Rejected(hminfo::Error::Envelope))
            ),
        }
        if case == 3 {
            assert_eq!(capture.packet().map(|bytes| bytes[0]), Some(0));
            assert_eq!(capture.qualified(), Err(hminfo::Error::Envelope));
        } else {
            assert_eq!(capture.packet(), None);
            assert_eq!(capture.matched(), None);
        }
        assert!(!transport.is_idle());
        assert_eq!(link.writes.len(), 1);
    }
    Ok(())
}

#[test]
fn diagnostic_capture_retains_exact_rejected_extent_and_clears_previous_evidence()
-> Result<(), String> {
    use wireless_mt7925::{
        hminfo::{self, Probe},
        transport::CheckedFailure,
    };
    let mut link = Mock::default();

    let first = diagnostic(1, None);
    let mut oversized = diagnostic(2, None);
    oversized.data.extend_from_slice(&[0x5a; 32]);
    link.queue.extend([first, oversized.clone()]);
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 512];
    let mut storage = [0xab; hminfo::RESPONSE_LEN];
    let mut capture = hminfo::Capture::new(&mut storage);
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    Probe::Control
        .exchange(&mut transport, &mut capture)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        capture
            .qualified()
            .map_err(|e| format!("{e:?}"))?
            .matched()
            .ticket()
            .sequence()
            .get(),
        1
    );
    // Original admission boundary for the next command. This test has
    // exclusive producer ownership; no old response can arrive later.

    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    let needed = oversized.data.len();
    assert_eq!(
        Probe::Control.exchange(&mut transport, &mut capture),
        Err(CheckedFailure::Rejected(hminfo::Error::CaptureCapacity {
            needed
        }))
    );
    assert_eq!(capture.packet(), None);
    let matched = capture.matched().ok_or("lost oversize reply identity")?;
    assert_eq!(matched.extent(), needed);
    assert_eq!(matched.ticket().sequence().get(), 2);
    assert_eq!(
        capture.qualified(),
        Err(hminfo::Error::CaptureCapacity { needed })
    );
    assert!(!transport.is_idle());
    // The failed new invocation must not accidentally expose the prior
    // accepted packet as its own response.
    assert_eq!(
        Probe::Control.exchange(&mut transport, &mut capture),
        Err(CheckedFailure::Transport(Error::Session(
            session::Error::RecoveryRequired
        )))
    );
    assert_eq!(capture.matched(), None);
    assert_eq!(capture.packet(), None);
    assert_eq!(capture.qualified(), Err(hminfo::Error::NoCapture));
    Ok(())
}

#[test]
fn diagnostic_reused_wire_sequence_cannot_match_preexisting_reply() -> Result<(), String> {
    use wireless_mt7925::hminfo::{self, Probe};

    let mut link = Mock::default();
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 512];
    let mut storage = [0; hminfo::RESPONSE_LEN];
    let mut capture = hminfo::Capture::new(&mut storage);

    link.queue.push_back(diagnostic(1, None));
    let first = {
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        let receipt = Probe::Control
            .exchange(&mut transport, &mut capture)
            .map_err(|e| format!("{e:?}"))?;
        let first = receipt.matched();
        for _ in 0..14 {
            transport.send(CMD, &[]).map_err(|e| format!("{e:?}"))?;
        }
        first
    };
    let mut previous = diagnostic(1, Some(b"stale\0"));
    previous.origin = Some(
        link.ingress
            .stamp(RingKind::RxMcu, link.clock)
            .map_err(|e| format!("{e:?}"))?,
    );

    link.queue.extend([previous, diagnostic(1, None)]);
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    let second = Probe::Control
        .exchange(&mut transport, &mut capture)
        .map_err(|e| format!("{e:?}"))?
        .matched();
    assert_eq!(first.ticket().sequence(), second.ticket().sequence());
    assert_ne!(first.ticket(), second.ticket());
    assert_ne!(first.origin(), second.origin());
    assert!(transport.is_idle());
    capture.clear();
    assert_eq!(capture.qualified(), Err(hminfo::Error::NoCapture));
    assert_eq!(capture.packet(), None);
    Ok(())
}

#[test]
fn ordinary_exchange_ignores_response_admitted_before_publication() -> Result<(), String> {
    let mut link = Mock::default();
    let mut stale = packet(1, 0);
    stale.data[44] = 17;
    stale.origin = Some(
        link.ingress
            .stamp(RingKind::RxMcu, 0)
            .map_err(|e| format!("{e:?}"))?,
    );
    let mut unsolicited = packet(0, 6);
    unsolicited.origin = Some(
        link.ingress
            .stamp(RingKind::RxData, 0)
            .map_err(|e| format!("{e:?}"))?,
    );
    link.queue.extend([stale, unsolicited, packet(1, 0)]);
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 64];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    assert_eq!(
        transport
            .transact(CMD, session::Reply::Expected, &[])
            .map_err(|e| format!("{e:?}"))?,
        Response::Data(&[42])
    );
    assert!(transport.is_idle());
    assert_eq!(link.events, [9]);
    assert_eq!(link.deadlines, [3000; 3]);
    Ok(())
}

#[test]
fn sequence_echo_wait_delivers_prepublication_events_without_completing() -> Result<(), String> {
    let mut link = Mock::default();
    let mut stale = packet(1, 6);
    stale.data[36] = 0x0d;
    stale.data[44] = 17;
    stale.origin = Some(
        link.ingress
            .stamp(RingKind::RxMcu, 0)
            .map_err(|e| format!("{e:?}"))?,
    );
    let mut fresh = packet(1, 6);
    fresh.data[36] = 0x0d;
    link.queue.extend([stale, fresh]);
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 64];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    let observed = transport
        .send_and_wait_unified_mcu_event(
            Command::Unified {
                id: 3,
                operation: wireless_mt7925::mcu::Operation::Set,
            },
            &[],
            0x0d,
            |event| Ok::<_, u8>(event.event().payload[0]),
        )
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(observed, 42);
    assert!(transport.is_idle());
    assert_eq!(link.events, [0x0d]);
    assert_eq!(link.deadlines, [3000; 2]);
    Ok(())
}

// Exact-length two-register request, derived from the stock query ABI
// and the successful batch experiments. The response values are captured
// retired WTBL DW7/DW33 values; no artificial 1536-byte padding is added.
const REGISTER_ADDRESSES: [u32; 2] = [0x820d_811c, 0x820d_8184];
const REGISTER_REQUEST: [u8; 28] = [
    0, 0, 0, 0, 0, 0, 12, 0, 0x1c, 0x81, 0x0d, 0x82, 0, 0, 0, 0, 0, 0, 12, 0, 0x84, 0x81, 0x0d,
    0x82, 0, 0, 0, 0,
];
const REGISTER_VALUES: [u32; 2] = [u32::MAX, 0x7eff];

fn register_frame(sequence: u8) -> Frame {
    let mut frame = packet(sequence, 2);
    frame.data = vec![0; 72];
    frame.data[..4].copy_from_slice(&0x3800_0048_u32.to_le_bytes());
    frame.data[32..36].copy_from_slice(&0x3800_0028_u32.to_le_bytes());
    frame.data[36] = 6;
    frame.data[37] = sequence;
    frame.data[38] = 2;
    frame.data[44..].copy_from_slice(&REGISTER_REQUEST);
    frame.data[56..60].copy_from_slice(&REGISTER_VALUES[0].to_le_bytes());
    frame.data[68..72].copy_from_slice(&REGISTER_VALUES[1].to_le_bytes());
    frame
}

#[test]
fn register_batch_matches_every_address_before_retiring() -> Result<(), Error<u8>> {
    use wireless_mt7925::mcu::RegisterQuery;
    let mut request = [0; 28];
    let query = RegisterQuery::encode(&REGISTER_ADDRESSES, &mut request).map_err(Error::Wire)?;
    let mut link = Mock::default();
    let mut wrong_address = register_frame(1);
    // The first register is correct but the second is stale.
    wrong_address.data[64..68].copy_from_slice(&0x820d_8108u32.to_le_bytes());
    let mut wrong_event = register_frame(1);
    wrong_event.data[36] = 7;
    let mut wrong_namespace = register_frame(1);
    wrong_namespace.data[38] = 0;
    let mut event = register_frame(1);
    event.data[38] = 6;
    link.queue.extend([
        wrong_address,
        wrong_event,
        wrong_namespace,
        register_frame(2),
        event,
        register_frame(1),
    ]);
    let mut session = Session::new(EPOCH);
    let mut scratch = vec![0; 1536];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    assert_eq!(
        transport.read_registers(query)?.iter().collect::<Vec<_>>(),
        REGISTER_VALUES
    );
    assert!(transport.is_idle());
    assert_eq!(link.events, [6]);
    assert_eq!(link.writes.len(), 1);
    assert_eq!(link.writes[0].0, RingKind::TxMcu);
    let mut expected = [0; 48];
    expected[..8].copy_from_slice(&[76, 0, 0, 0x41, 0, 0x40, 0, 0]);
    expected[32..40].copy_from_slice(&[44, 0, 0x0d, 0, 0, 0xa0, 0, 1]);
    expected[43] = 3;
    assert_eq!(link.writes[0].1, expected);
    assert_eq!(link.writes[0].2, REGISTER_REQUEST);
    Ok(())
}

#[test]
fn invalid_register_batches_fault_the_original_session() -> Result<(), Error<u8>> {
    use wireless_mt7925::mcu::{Error as WireError, RegisterQuery};
    let mut request = [0; 28];
    let query = RegisterQuery::encode(&REGISTER_ADDRESSES, &mut request).map_err(Error::Wire)?;
    for (frame, expected) in [
        (
            {
                let mut frame = register_frame(1);
                frame.data[60..64].fill(0);
                frame
            },
            session::Error::Wire(WireError::InvalidRegisterResponse),
        ),
        (
            {
                let mut frame = register_frame(1);
                frame.data.truncate(71);
                frame
            },
            session::Error::Wire(WireError::TruncatedResponse),
        ),
        (
            {
                let mut frame = register_frame(1);
                frame.data.push(0);
                frame
            },
            session::Error::Wire(WireError::InvalidRegisterResponse),
        ),
        (
            {
                let mut frame = register_frame(1);
                frame.ring = RingKind::RxData;
                frame
            },
            session::Error::WrongRing,
        ),
    ] {
        let mut link = Mock::default();
        link.queue.push_back(frame);
        let mut session = Session::new(EPOCH);
        let mut scratch = vec![0; 1536];
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert_eq!(
            transport.read_registers(query),
            Err(Error::Session(expected))
        );
        assert_eq!(
            transport.read_registers(query),
            Err(Error::Session(session::Error::RecoveryRequired))
        );
    }
    Ok(())
}

#[test]
fn register_batch_rejects_bad_request_before_publication() -> Result<(), Error<u8>> {
    use wireless_mt7925::{
        mcu::{Error as WireError, RegisterQuery},
        session::Reply,
    };
    let mut request = [0; 28];
    let query = RegisterQuery::encode(&REGISTER_ADDRESSES, &mut request).map_err(Error::Wire)?;
    let mut link = Mock::default();
    let mut session = Session::new(EPOCH);
    let mut scratch = vec![0; 1536];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    let mut bad = REGISTER_REQUEST;
    bad[16..20].fill(0);
    assert_eq!(
        transport.transact(RegisterQuery::COMMAND, Reply::Registers, &bad),
        Err(Error::Wire(WireError::InvalidRegisterRequest))
    );
    assert_eq!(
        transport.transact(CMD, Reply::Registers, query.request()),
        Err(Error::Session(session::Error::ReplyPolicy))
    );
    assert_eq!(
        transport.transact(RegisterQuery::COMMAND, Reply::Expected, query.request()),
        Err(Error::Session(session::Error::ReplyPolicy))
    );
    assert!(transport.is_idle());
    assert_eq!(link.writes.len(), 0);
    Ok(())
}

// Register addresses used by the physical observer on WCID 1. This list
// comes from the independent stock-kernel batch probe, not the native
// address generator.
const PEER_TABLE_ADDRESSES: [u32; 25] = [
    0x820d_4370,
    0x820c_4104,
    0x820d_4374,
    0x820d_4380,
    0x820d_8100,
    0x820d_8104,
    0x820d_8108,
    0x820d_810c,
    0x820d_8110,
    0x820d_8114,
    0x820d_8118,
    0x820d_811c,
    0x820d_8120,
    0x820d_8124,
    0x820d_8174,
    0x820d_8178,
    0x820d_817c,
    0x820d_8180,
    0x820d_8184,
    0x820c_6058,
    0x820c_605c,
    0x820d_4370,
    0x820c_4104,
    0x820d_4374,
    0x820d_4380,
];

fn table_reply(sequence: u8, addresses: &[u32], values: &[u32]) -> Frame {
    let mut frame = packet(sequence, 2);
    frame.data = vec![0; 48];
    frame.data[36] = 6;
    frame.data[37] = sequence;
    frame.data[38] = 2;
    for (address, value) in addresses.iter().zip(values) {
        frame.data.extend_from_slice(&[0, 0, 12, 0]);
        frame.data.extend_from_slice(&address.to_le_bytes());
        frame.data.extend_from_slice(&value.to_le_bytes());
    }
    frame
}

fn table_fixture() -> Result<Vec<(&'static str, Vec<u32>)>, String> {
    include_str!("fixtures/wtbl-retirement-wyse.txt")
        .lines()
        .map(|line| {
            let mut words = line.split_whitespace();
            let phase = words.next().ok_or("missing capture phase")?;
            let values = words
                .map(|word| u32::from_str_radix(word, 16).map_err(|error| error.to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            if values.len() != PEER_TABLE_ADDRESSES.len() {
                return Err("wrong capture extent".into());
            }
            Ok((phase, values))
        })
        .collect()
}

fn observe_table(
    banks: [u32; 2],
    values: &[u32],
) -> Result<(wireless_mt7925::station::retirement::Observation, usize), String> {
    use wireless_mt7925::{board_policy::Digests, station::retirement::Layout, status::Station};
    let station = Station {
        epoch: EPOCH,
        wlan: 1,
        incarnation: NonZeroU64::MIN,
    };
    let layout = Layout::qualify(Digests::WYSE).ok_or("layout")?;
    let wtbl = layout.wtbl(station).ok_or("station")?;
    let mut link = Mock::default();
    link.queue.extend([
        table_reply(1, &PEER_TABLE_ADDRESSES[..2], &banks),
        table_reply(2, &PEER_TABLE_ADDRESSES, values),
    ]);
    let mut session = Session::new(EPOCH);
    let mut scratch = vec![0; 1536];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    let observed = wtbl
        .observe(&mut transport)
        .map_err(|error| format!("{error:?}"))?;
    assert!(transport.is_idle());
    Ok((observed, link.writes.len()))
}

#[test]
fn actual_station_table_batches_distinguish_associated_and_removed_peers() -> Result<(), String> {
    use wireless_mt7925::station::retirement::Observation;
    let captures = table_fixture()?;
    assert_eq!(captures.len(), 10);
    for (phase, values) in captures {
        let expected = if phase == "ASSOCIATED" {
            Observation::Pending
        } else {
            Observation::Clean
        };
        assert_eq!(observe_table([0, 0], &values)?, (expected, 2), "{phase}");
    }
    Ok(())
}

#[test]
fn station_table_rejects_unavailable_or_retained_hardware_owners() -> Result<(), String> {
    use wireless_mt7925::station::retirement::Observation;
    let captures = table_fixture()?;
    let (_, clean) = captures.first().ok_or("missing retired capture")?;
    assert_eq!(observe_table([0, 0], &[0; 25])?, (Observation::Pending, 2));
    assert_eq!(
        observe_table([0, 0x80000], clean)?,
        (Observation::Pending, 1)
    );
    assert_eq!(
        observe_table([u32::MAX, 0], clean)?,
        (Observation::Unavailable, 1)
    );
    // Independently mutate each observed MAC/table/key/control field.
    // These are failures of real captured cleanup state, not synthetic
    // "expected" snapshots generated by the implementation.
    for (index, word) in [
        (0, 1),
        (1, 0x80000),
        (2, 0x1110_1001),
        (3, 1 << 31),
        (4, 1),
        (5, 1),
        (6, 1),
        (7, 1),
        (8, 1),
        (9, 0x10000),
        (10, 1),
        (11, 0),
        (12, 1),
        (13, 1),
        (14, 1),
        (15, 1),
        (16, 1),
        (17, 1),
        (18, 0),
        (19, 0),
        (20, 0x1fff_0000),
        (21, 1),
        (22, 0x80000),
        (23, 0x1110_1001),
        (24, 1 << 31),
    ] {
        let mut retained = clean.clone();
        retained[index] = word;
        assert_eq!(
            observe_table([0, 0], &retained)?,
            (Observation::Pending, 2),
            "word {index}"
        );
    }
    let mut inaccessible = clean.clone();
    inaccessible[24] = u32::MAX;
    assert_eq!(
        observe_table([0, 0], &inaccessible)?,
        (Observation::Unavailable, 2)
    );
    Ok(())
}

#[test]
fn stale_wtbl_owner_cannot_query_a_new_firmware_generation() -> Result<(), String> {
    use wireless_mt7925::{board_policy::Digests, station::retirement::Layout, status::Station};
    let station = Station {
        epoch: EPOCH,
        wlan: 1,
        incarnation: NonZeroU64::MIN,
    };
    let layout = Layout::qualify(Digests::WYSE).ok_or("layout")?;
    let wtbl = layout.wtbl(station).ok_or("station")?;
    let epoch = Epoch {
        generation: NonZeroU64::new(2).ok_or("generation")?,
        ..EPOCH
    };
    let mut link = Mock::default();
    let mut session = Session::new(epoch);
    let mut scratch = vec![0; 1536];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    assert_eq!(
        wtbl.observe(&mut transport),
        Err(Error::Session(session::Error::WrongEpoch))
    );
    assert!(transport.is_idle());
    assert_eq!(link.writes.len(), 0);
    Ok(())
}

#[test]
fn register_batch_requires_postpublication_response_even_with_matching_addresses()
-> Result<(), String> {
    use wireless_mt7925::mcu::RegisterQuery;
    let mut request = [0; 28];
    let query = RegisterQuery::encode(&REGISTER_ADDRESSES, &mut request)
        .map_err(|error| format!("{error:?}"))?;
    let mut link = Mock::default();
    let mut stale = register_frame(1);
    stale.data[56..60].copy_from_slice(&0u32.to_le_bytes());
    stale.origin = Some(
        link.ingress
            .stamp(RingKind::RxMcu, 0)
            .map_err(|error| format!("{error:?}"))?,
    );
    let mut event = register_frame(0);
    event.data[38] = 6;
    event.origin = Some(
        link.ingress
            .stamp(RingKind::RxMcu, 0)
            .map_err(|error| format!("{error:?}"))?,
    );
    link.queue.extend([stale, event, register_frame(1)]);
    let mut session = Session::new(EPOCH);
    let mut scratch = vec![0; 1536];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    assert_eq!(
        transport
            .read_registers(query)
            .map_err(|error| format!("{error:?}"))?
            .iter()
            .collect::<Vec<_>>(),
        REGISTER_VALUES
    );
    assert!(transport.is_idle());
    assert_eq!(link.events, [6]);
    assert_eq!(link.deadlines, [3000; 3]);
    Ok(())
}

#[test]
fn unowned_rx_commands_cannot_publish_or_consume_the_session() -> Result<(), Error<u8>> {
    use wireless_mt7925::{mcu::Operation, session::Reply};
    let mut link = Mock::default();
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 128];
    // Exact stock WoW control and GPIO TLVs for a PCIe magic wake.
    let request = [
        0, 0, 0, 0, 1, 0, 12, 0, 1, 1, 2, 0, 0, 0, 0, 0, 2, 0, 16, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0,
    ];
    {
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        for (id, operation) in [5, 0x60]
            .into_iter()
            .flat_map(|id| [Operation::Set, Operation::Query].map(|operation| (id, operation)))
        {
            let command = Command::Unified { id, operation };
            assert_eq!(
                transport.send(command, &request),
                Err(Error::Session(session::Error::UnsupportedCommand))
            );
            for reply in [
                Reply::Expected,
                Reply::UnifiedResult,
                Reply::UnifiedMcuResult,
            ] {
                assert_eq!(
                    transport.transact(command, reply, &request),
                    Err(Error::Session(session::Error::UnsupportedCommand))
                );
            }
            assert_eq!(
                transport.send_and_wait_unified_mcu_event(
                    command,
                    &request,
                    3,
                    |_| Ok::<_, ()>(())
                ),
                Err(wireless_mt7925::transport::EventFailure::Transport(
                    Error::Session(session::Error::UnsupportedCommand)
                ))
            );
            assert!(transport.is_idle());
        }
    }
    assert_eq!(link.writes.len(), 0);
    // Numeric CID 5 in the independent legacy namespace is not WoW.
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    transport.send(
        Command::Legacy {
            id: 5,
            kind: LegacyKind::Basic,
            destination: Destination::Network,
        },
        &[],
    )?;
    assert_eq!(link.writes.len(), 1);
    Ok(())
}
