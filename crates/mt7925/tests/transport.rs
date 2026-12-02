// SPDX-License-Identifier: GPL-2.0-only
use std::collections::VecDeque;
use std::num::NonZeroU64;
use wireless_mt7925::{
    firmware::Transport,
    mcu::{Command, Destination, LegacyKind, Response},
    pci::RingKind,
    session::{self, Epoch, Event, Session},
    transport::{Error, Link, Publication, Received, SessionTransport},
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
    clock: u64,
    queue: VecDeque<Frame>,
    writes: Vec<(RingKind, Vec<u8>, Vec<u8>)>,
    events: Vec<u8>,
    deadlines: Vec<u64>,
    publication: Option<Publication<u8>>,
    fault: Fault,
}

impl Link for Mock {
    type Error = u8;
    fn publish(
        &mut self,
        ring: RingKind,
        header: &[u8],
        payload: &[u8],
    ) -> Result<(), Publication<u8>> {
        self.writes.push((ring, header.to_vec(), payload.to_vec()));
        self.publication.take().map_or(Ok(()), Err)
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
        if self.fault == Fault::Extent {
            return Ok(Some(Received {
                epoch: frame.epoch,
                len: scratch.len() + 1,
            }));
        }
        let len = frame.data.len();
        scratch
            .get_mut(..len)
            .ok_or(8_u8)?
            .copy_from_slice(&frame.data);
        Ok(Some(Received {
            epoch: frame.epoch,
            len,
        }))
    }

    fn event(&mut self, event: Event<'_>) -> Result<(), u8> {
        if self.fault == Fault::Event {
            return Err(3);
        }
        self.events.push(event.id);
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
