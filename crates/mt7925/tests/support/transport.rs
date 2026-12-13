// SPDX-License-Identifier: GPL-2.0-only
//! Scripted DMA transport used by command and original association tests.

use super::{EPOCH, mcu_rx};
use std::collections::VecDeque;
use wireless_mt7925::{
    pci::RingKind,
    session::Epoch,
    transport::{Link, Observation, Publication, Received},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Frame {
    pub(super) epoch: Epoch,
    pub(super) ring: RingKind,
    pub(super) origin: Option<wireless_mt7925::mcu_rx::Origin>,
    pub(super) data: Vec<u8>,
    pub(super) delay: u64,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) enum Fault {
    #[default]
    None,
    Flush,
    Extent,
    Event,
    Receive,
}

#[derive(Debug, Default)]
pub(super) struct Mock {
    pub(super) ingress: mcu_rx::Fixture,
    pub(super) clock: u64,
    pub(super) queue: VecDeque<Frame>,
    pub(super) writes: Vec<(RingKind, Vec<u8>, Vec<u8>)>,
    pub(super) events: Vec<u8>,
    pub(super) origins: Vec<wireless_mt7925::mcu_rx::Origin>,
    pub(super) deadlines: Vec<u64>,
    pub(super) publication: Option<Publication<u8>>,
    pub(super) publication_boundary: Option<wireless_mt7925::mcu_rx::Boundary>,
    pub(super) script: VecDeque<Option<Publication<u8>>>,
    pub(super) fault: Fault,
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
