// SPDX-License-Identifier: GPL-2.0-only
//! Bounded coefficient preinitialization under the same retained route owner.
//!
//! The idle observations and terminal selector are guards, not producer
//! exclusion. The upper driver must continuously exclude all MCU/PHY
//! writers from reservation through negotiation and report service.

use core::{iter, num::NonZeroU32};

use super::{Error, READY, ROUTE, STATE, STATUS, STOCK, WorkError, fields, physical, read};
use crate::{
    ftm::engine::{
        Coefficient, CoefficientImage, CoefficientIo, CoefficientSequence, CoefficientUpload,
        EngineFault,
    },
    mmio::{self, Registers},
};

const SELECTOR: u32 = 0x830a_5e64;
const BUSY: u32 = 0x830a_5e88;
const AVAILABLE: u32 = 1 << 27;
const BUSY_MASK: u32 = 0x1ff;
const GATES: [u32; 11] = [
    0x8308_0004,
    0x8308_0008,
    0x8309_0004,
    0x8309_0008,
    0x8308_0ca4,
    0x8309_0ca4,
    0x830a_3050,
    0x830a_3054,
    0x830a_481c,
    0x830a_5bc4,
    0x830a_5e60,
];

// Independent stock-firmware witnesses for the alternate CSI report
// producer. The two callback slots are used by e009e1ec; e009e2de
// skips hardware disable while either remains occupied. The two
// fourteen-byte band records and five-address filter are shared with
// unified command 0x4a. This check is deliberately only a rejection
// witness; zero observations cannot grant continuous producer exclusion.
const PRODUCERS: [u32; 6] = [
    0x0226_4f88,
    0x0226_4f8c,
    0x0223_9d60,
    0x0223_9d6c,
    0x0225_d93c,
    0x0225_d95c,
];

pub(super) fn check_producers<B: mmio::Io>(regs: &mut Registers<B>) -> Result<(), Error<B::Error>> {
    let [first, second, band0, band1, mask, count] = fields(regs, PRODUCERS)?;
    if first != 0
        || second != 0
        || band0 & 0xff != 0
        || band1 & 0x00ff_0000 != 0
        || mask != 0
        || count & 0x00ff_0000 != 0
    {
        return Err(Error::Identity);
    }
    Ok(())
}

/// The two physically observed pre-command ready encodings are both
/// admissible, but any change during the program invalidates its owner.
fn guard<B: mmio::Io>(regs: &mut Registers<B>) -> Result<u32, Error<B::Error>> {
    let route = read(regs, ROUTE)?;
    let ready = read(regs, READY)? & STATUS;
    let state = physical(regs, STATE)?;
    let peer = physical(regs, STATE + 4)?;
    if route != STOCK
        || !matches!(ready, 0x2000_0000 | 0x4000_0000)
        || state != 1
        || peer != 255
        || read(regs, ROUTE)? != route
        || read(regs, READY)? & STATUS != ready
    {
        return Err(Error::Identity);
    }
    Ok(ready)
}

pub(super) fn idle_gates<B: mmio::Io>(
    regs: &mut Registers<B>,
) -> Result<[u32; 11], Error<B::Error>> {
    let g = fields(regs, GATES)?;
    if g[..4].iter().any(|word| word & 0x2000_0002 != 0)
        || (g[4] | g[5]) & 0x1_c000 != 0
        || (g[6] | g[7]) & 0xc != 0
        || g[8] & 1 != 0
        || g[9] & (1 << 17) != 0
        || g[10] & 3 != 0
    {
        return Err(Error::Identity);
    }
    Ok(g)
}

fn status<B: mmio::Io>(regs: &mut Registers<B>) -> Result<u32, Error<B::Error>> {
    let value = physical(regs, BUSY)?;
    if value & AVAILABLE == 0 {
        return Err(Error::Identity);
    }
    Ok(value)
}

#[derive(Debug)]
struct Witness {
    ready: u32,
    gates: [u32; 11],
    selector: u32,
}

impl Witness {
    fn capture<B: mmio::Io>(regs: &mut Registers<B>) -> Result<Self, Error<B::Error>> {
        let ready = guard(regs)?;
        check_producers(regs)?;
        let gates = idle_gates(regs)?;
        let selector = physical(regs, SELECTOR)?;
        if status(regs)? & BUSY_MASK != 0 || guard(regs)? != ready {
            return Err(Error::Identity);
        }
        Ok(Self {
            ready,
            gates,
            selector,
        })
    }

    fn guard<B: mmio::Io>(&self, regs: &mut Registers<B>) -> Result<(), Error<B::Error>> {
        if guard(regs)? != self.ready {
            return Err(Error::Identity);
        }
        Ok(())
    }

    fn verify<B: mmio::Io>(
        &self,
        regs: &mut Registers<B>,
        boundary: bool,
    ) -> Result<(), Error<B::Error>> {
        self.guard(regs)?;
        check_producers(regs)?;
        if idle_gates(regs)? != self.gates
            || physical(regs, SELECTOR)? != self.selector
            || (status(regs)? & BUSY_MASK != 0 && boundary)
        {
            return Err(Error::Identity);
        }
        self.guard(regs)
    }
}

// The full original stream plus its idempotent terminal witness. No other
// register write is available to this backend.
type Commands = iter::Chain<CoefficientUpload, iter::Once<Coefficient>>;

#[derive(Debug)]
pub(super) struct Preload {
    witness: Witness,
    commands: Option<CoefficientSequence<Commands>>,
    image: CoefficientImage,
    marker: u32,
    polls: u32,
    cancelling: bool,
}

impl Preload {
    pub(super) fn new<B: mmio::Io>(
        regs: &mut Registers<B>,
        width: u8,
        primary: u8,
        polls: NonZeroU32,
    ) -> Result<Self, Error<B::Error>> {
        let upload = CoefficientUpload::new(width, primary).ok_or(Error::Input)?;
        let marker = upload.marker().ok_or(Error::Input)?;
        let image = upload.image();
        let witness = regs.scoped(Witness::capture)?;
        Ok(Self {
            witness,
            commands: Some(CoefficientSequence::new(upload.chain(iter::once(marker)))),
            image,
            marker: marker.selector_word(0) & !0x10,
            polls: polls.get(),
            cancelling: false,
        })
    }

    /// Advance or cancel only at a completely finished command boundary.
    /// Cancellation never starts a fresh coefficient and cannot be undone.
    pub(super) fn advance<B: mmio::Io>(
        &mut self,
        regs: &mut Registers<B>,
        units: NonZeroU32,
        delay: impl FnMut(u32),
        cancel: bool,
    ) -> Result<bool, WorkError<B::Error>> {
        self.cancelling |= cancel;
        let done = regs.scoped(|regs| {
            self.witness
                .verify(
                    regs,
                    self.commands
                        .as_ref()
                        .is_none_or(CoefficientSequence::between_commands),
                )
                .map_err(WorkError::Route)?;
            let mut io = Port {
                regs,
                witness: &mut self.witness,
                delay,
            };
            let mut done = self.commands.is_none();
            if let Some(commands) = &mut self.commands {
                for _ in 0..units.get() {
                    if self.cancelling && commands.between_commands() {
                        done = true;
                        break;
                    }
                    if commands
                        .step(&mut io, &mut self.polls)
                        .map_err(WorkError::Coefficient)?
                    {
                        done = true;
                        break;
                    }
                }
            }
            // Completing the clear poll can be exactly the last unit.
            if self.cancelling
                && self
                    .commands
                    .as_ref()
                    .is_some_and(CoefficientSequence::between_commands)
            {
                done = true;
            }
            self.witness
                .verify(
                    regs,
                    done || self
                        .commands
                        .as_ref()
                        .is_some_and(CoefficientSequence::between_commands),
                )
                .map_err(WorkError::Route)?;
            if done && !self.cancelling && self.witness.selector != self.marker {
                return Err(WorkError::Route(Error::Readback));
            }
            Ok(done)
        })?;
        if done {
            self.commands = None;
        }
        Ok(done)
    }

    pub(super) const fn completed(&self) -> Option<(CoefficientImage, u32)> {
        if self.commands.is_none() && !self.cancelling {
            Some((self.image, self.marker))
        } else {
            None
        }
    }

    pub(super) const fn cancelling(&self) -> bool {
        self.cancelling
    }
}

struct Port<'a, B, D> {
    regs: &'a mut Registers<B>,
    witness: &'a mut Witness,
    delay: D,
}

impl<B: mmio::Io, D: FnMut(u32)> CoefficientIo for Port<'_, B, D> {
    type Error = Error<B::Error>;

    fn selector(&mut self) -> Result<u32, EngineFault<Self::Error>> {
        self.witness
            .guard(self.regs)
            .map_err(EngineFault::Ownership)?;
        let value = physical(self.regs, SELECTOR).map_err(EngineFault::Io)?;
        if value != self.witness.selector {
            return Err(EngineFault::SelectorChanged);
        }
        Ok(value)
    }

    fn write_selector(&mut self, value: u32) -> Result<(), EngineFault<Self::Error>> {
        // A fresh physical observation immediately precedes each write,
        // including a command whose state was retained across a batch.
        self.selector()?;
        if !matches!(value & 0x1e, 0x14 | 4) {
            return Err(EngineFault::Input);
        }
        self.regs
            .write(mmio::Address::Physical(SELECTOR), value)
            .map_err(|error| EngineFault::Io(error.into()))?;
        let actual = physical(self.regs, SELECTOR).map_err(EngineFault::Io)?;
        if actual != value & !0x10 {
            return Err(EngineFault::SelectorChanged);
        }
        self.witness.selector = actual;
        self.witness
            .guard(self.regs)
            .map_err(EngineFault::Ownership)
    }

    fn busy(&mut self) -> Result<bool, EngineFault<Self::Error>> {
        self.witness
            .guard(self.regs)
            .map_err(EngineFault::Ownership)?;
        Ok(status(self.regs).map_err(EngineFault::Io)? & BUSY_MASK != 0)
    }

    fn delay(&mut self, microseconds: u32) {
        (self.delay)(microseconds);
    }
}

// During negotiation the firmware state and ready nibble legitimately
// change. The caller retains independent producer exclusion throughout;
// this marker check cannot confer that exclusion or prove the RAM image.
pub(super) fn verify_marker<B: mmio::Io>(
    regs: &mut Registers<B>,
    marker: u32,
) -> Result<(), Error<B::Error>> {
    check_producers(regs)?;
    if physical(regs, SELECTOR)? != marker || status(regs)? & BUSY_MASK != 0 {
        return Err(Error::Identity);
    }
    Ok(())
}
