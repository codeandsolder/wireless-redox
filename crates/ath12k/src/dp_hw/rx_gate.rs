// SPDX-License-Identifier: GPL-2.0-only
//! Retained RXDMA0/WBM/REO receive gates of the original Wave7 group.
//!
//! The deployed WBE1.4 firmware disables link supply, then release input,
//! then the REO receive gate and RXDMA2REO0 SRNG. Neither the gates nor local
//! idle prove that descriptor storage is empty or the interconnect drained.

use super::{REO_BASE, WBM_BASE, device};
use crate::{
    ce_hw::Chip,
    srng_hw::{DmaRegion, ReadError, Register, stop::Io},
    transport::BootIdentity,
};

const ENABLE: u32 = 1 << 6;
const IDLE: u32 = 1 << 7;

/// Ordering recovered independently from both deployed user PDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    /// Stop new WBM link descriptor supply to RXDMA0.
    LinkSupply,
    /// Stop RXDMA0 release consumption by WBM.
    ReleaseInput,
    /// Stop REO receive consumption and its local RXDMA2REO0 SRNG.
    ReoReceive,
}

impl Stage {
    /// Both members advance each stage before either enters the next.
    pub const ALL: [Self; 3] = [Self::LinkSupply, Self::ReleaseInput, Self::ReoReceive];

    const fn index(self) -> usize {
        self as usize
    }

    const fn layout(self, chip: Chip) -> Layout {
        match self {
            Self::LinkSupply => Layout {
                gate: device(WBM_BASE + 0x20),
                mask: 1 << 4,
                status: device(WBM_BASE + 0x50),
                active: 1 << 4,
                base: WBM_BASE + 0xb74,
                writeback: WBM_BASE + 0xb88,
                cursor: WBM_BASE + 0x3098,
                polls: 1000,
                delay: 4,
            },
            Self::ReleaseInput => Layout {
                gate: device(WBM_BASE + 0x14),
                mask: 1 << 5,
                status: device(WBM_BASE + 0x34),
                active: 1 << 5,
                base: WBM_BASE + 0x55c,
                writeback: WBM_BASE + 0x578,
                cursor: WBM_BASE + 0x3030,
                polls: 80,
                delay: 50,
            },
            Self::ReoReceive => Layout {
                gate: device(REO_BASE),
                mask: 0xe00,
                status: device(
                    REO_BASE
                        + match chip {
                            Chip::Ipq5332 => 0x20a4,
                            Chip::Qcn6432 => 0x20ac,
                        },
                ),
                active: 1 << 2,
                base: REO_BASE + 0x98,
                writeback: REO_BASE + 0xb4,
                cursor: REO_BASE + 0x3000,
                polls: 80,
                delay: 50,
            },
        }
    }
}

#[derive(Clone, Copy)]
struct Layout {
    gate: Register,
    mask: u32,
    status: Register,
    active: u32,
    base: u32,
    writeback: u32,
    cursor: u32,
    polls: usize,
    delay: u32,
}

/// A local receive gate cannot be established.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Original register access failed or returned all ones.
    Read(ReadError<E>),
    /// A disable publication failed or may be partial.
    Write(E),
    /// The original boot changed.
    Foreign,
    /// Missing, malformed or changed original ring geometry.
    Geometry(Stage),
    /// A retained disabled gate or local enable was restored.
    Reenabled(Stage),
    /// The original preflight or a prerequisite stage is missing.
    Order(Stage),
    /// The disabled gate or local ring did not reach idle.
    Timeout(Stage),
    /// A previously acknowledged gate is active again.
    Busy(Stage),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Geometry {
    base: u32,
    msb: u32,
    id: u32,
    writeback: u64,
}

impl Geometry {
    const fn words(self) -> u32 {
        (self.msb >> 8) & 0xffff
    }

    const fn stride(self) -> u32 {
        self.id & 0xff
    }

    fn valid(self, misc: u32, head: u32, tail: u32, gate: u32, active: u32) -> bool {
        let address = u64::from(self.base) | (u64::from(self.msb & 0xff) << 32);
        let words = self.words();
        if address == 0 && words == 0 && self.writeback == 0 {
            return misc & ENABLE == 0 && head == 0 && tail == 0 && gate == 0 && active == 0;
        }
        let stride = self.stride();
        address != 0
            && address.is_multiple_of(4)
            && self.writeback != 0
            && self.writeback.is_multiple_of(4)
            && DmaRegion::new(address, words * 4).is_ok()
            && DmaRegion::new(self.writeback, 4).is_ok()
            && stride != 0
            && words.is_multiple_of(stride)
            && [head, tail]
                .into_iter()
                .all(|cursor| cursor < words && cursor.is_multiple_of(stride))
    }
}

#[derive(Clone, Copy)]
struct Sample {
    geometry: Geometry,
    gate: u32,
    status: u32,
    misc: u32,
}

fn word<I: Io>(io: &mut I, register: Register) -> Result<u32, Error<I::Error>> {
    let value = io
        .read(register)
        .map_err(|error| Error::Read(ReadError::Access(error)))?;
    if value == u32::MAX {
        return Err(Error::Read(ReadError::Unavailable(register)));
    }
    Ok(value)
}

/// Retained local receive-gate owner. All original storage stays armed.
/// A failure or partial write does not create a replacement owner.
#[derive(Debug)]
pub struct Session {
    boot: BootIdentity,
    chip: Chip,
    original: Option<[Geometry; 3]>,
    prepared: bool,
    cleared: [u32; 3],
    reo_disabled: bool,
    completed: usize,
}

impl Session {
    /// Initialize against the original powered mapping.
    #[must_use = "retain this original RX gate session across every request and restoration"]
    pub const fn new(boot: BootIdentity, chip: Chip) -> Self {
        Self {
            boot,
            chip,
            original: None,
            prepared: false,
            cleared: [0; 3],
            reo_disabled: false,
            completed: 0,
        }
    }

    /// Original powered epoch.
    #[must_use = "correlate observations and operations with the original physical boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Original chip profile.
    #[must_use = "select the original chip register and routing layout"]
    pub const fn chip(&self) -> Chip {
        self.chip
    }

    fn sample<I: Io>(&self, io: &mut I, stage: Stage) -> Result<Sample, Error<I::Error>> {
        if io.boot() != self.boot {
            return Err(Error::Foreign);
        }
        let layout = stage.layout(self.chip);
        let geometry = Geometry {
            base: word(io, device(layout.base))?,
            msb: word(io, device(layout.base + 4))?,
            id: word(io, device(layout.base + 8))?,
            writeback: u64::from(word(io, device(layout.writeback))?)
                | (u64::from(word(io, device(layout.writeback + 4))?) << 32),
        };
        let gate = word(io, layout.gate)?;
        let status = word(io, layout.status)?;
        let misc = word(io, device(layout.base + 0x10))?;
        let head = word(io, device(layout.cursor))?;
        let tail = word(io, device(layout.cursor + 4))?;
        if io.boot() != self.boot {
            return Err(Error::Foreign);
        }
        if !geometry.valid(misc, head, tail, gate & layout.mask, status & layout.active)
            || self
                .original
                .is_some_and(|original| original[stage.index()] != geometry)
        {
            return Err(Error::Geometry(stage));
        }
        if gate & self.cleared[stage.index()] != 0
            || (stage == Stage::ReoReceive && self.reo_disabled && misc & ENABLE != 0)
        {
            return Err(Error::Reenabled(stage));
        }
        Ok(Sample {
            geometry,
            gate,
            status,
            misc,
        })
    }

    fn idle(&self, stage: Stage, sample: Sample) -> bool {
        let layout = stage.layout(self.chip);
        sample.gate & layout.mask == 0
            && sample.status & layout.active == 0
            && (stage != Stage::ReoReceive
                || (sample.misc & ENABLE == 0
                    && (sample.geometry.words() == 0 || sample.misc & IDLE != 0)))
    }

    /// Read and retain all three original geometries before either member
    /// writes. Disabled gates and previously completed stages stay retained.
    /// # Errors
    /// A foreign, unavailable, inconsistent or re-enabled original gate.
    pub fn prepare<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        self.prepared = false;
        let mut original = [Geometry::default(); 3];
        for stage in Stage::ALL {
            let sample = self.sample(io, stage)?;
            original[stage.index()] = sample.geometry;
            self.cleared[stage.index()] |= !sample.gate & stage.layout(self.chip).mask;
            if stage == Stage::ReoReceive && sample.misc & ENABLE == 0 {
                self.reo_disabled = true;
            }
            if stage.index() < self.completed && !self.idle(stage, sample) {
                return Err(Error::Busy(stage));
            }
        }
        self.original = Some(original);
        self.prepared = true;
        Ok(())
    }

    /// Hold one gate in firmware order. Rechecking an earlier stage is
    /// idempotent. Nonempty firmware-owned rings are retained, never reset.
    /// # Errors
    /// Missing prerequisite, changed geometry, lost disable or timeout.
    pub fn stop<I: Io>(&mut self, io: &mut I, stage: Stage) -> Result<(), Error<I::Error>> {
        if !self.prepared || stage.index() > self.completed {
            return Err(Error::Order(stage));
        }
        for earlier in Stage::ALL.into_iter().take(stage.index()) {
            if !self.idle(earlier, self.sample(io, earlier)?) {
                return Err(Error::Busy(earlier));
            }
        }
        let layout = stage.layout(self.chip);
        let original = self.sample(io, stage)?;
        if stage.index() < self.completed {
            return if self.idle(stage, original) {
                Ok(())
            } else {
                Err(Error::Busy(stage))
            };
        }
        if original.gate & layout.mask != 0 {
            io.write(layout.gate, original.gate & !layout.mask)
                .map_err(Error::Write)?;
        }
        let observed = self.sample(io, stage)?;
        self.cleared[stage.index()] |= !observed.gate & layout.mask;
        if observed.gate & layout.mask != 0 {
            return Err(Error::Reenabled(stage));
        }
        if stage == Stage::ReoReceive {
            if observed.misc & ENABLE != 0 {
                io.write(device(layout.base + 0x10), observed.misc & !ENABLE)
                    .map_err(Error::Write)?;
            }
            let observed = self.sample(io, stage)?;
            if observed.misc & ENABLE != 0 {
                return Err(Error::Reenabled(stage));
            }
            self.reo_disabled = true;
        }
        for poll in 0..layout.polls {
            if self.idle(stage, self.sample(io, stage)?) {
                self.completed += 1;
                return Ok(());
            }
            if poll + 1 != layout.polls {
                io.wait(layout.delay);
            }
        }
        Err(Error::Timeout(stage))
    }

    /// Recheck the completed prefix after a peer operation, before
    /// either original member advances to the following stage.
    /// # Errors
    /// A prerequisite is missing, active, foreign or has changed geometry.
    pub fn verify_through<I: Io>(&self, io: &mut I, through: Stage) -> Result<(), Error<I::Error>> {
        for stage in Stage::ALL.into_iter().take(through.index() + 1) {
            if !self.prepared || stage.index() >= self.completed {
                return Err(Error::Order(stage));
            }
            if !self.idle(stage, self.sample(io, stage)?) {
                return Err(Error::Busy(stage));
            }
        }
        Ok(())
    }

    /// Verify all held receive gates, including the local REO SRNG.
    /// # Errors
    /// A stage is missing, active, foreign or has changed geometry.
    pub fn verify_held<I: Io>(&self, io: &mut I) -> Result<(), Error<I::Error>> {
        self.verify_through(io, Stage::ReoReceive)
    }
}
