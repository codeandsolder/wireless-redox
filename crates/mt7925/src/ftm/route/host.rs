// SPDX-License-Identifier: GPL-2.0-only
//! Host-owned band-0 arming on the qualified Wyse firmware and board.
//!
//! The cold and warm physical controls establish this exact register
//! sequence. They do not establish continuous producer exclusion. The
//! upper owner must keep the original device awake and exclude competing
//! producers and RF transitions until the complete reverse journal joins.

use super::{Error, HOST, IDLE, READY, ROUTE, STATE, STATUS, STOCK, fields, physical, read};
use crate::mmio::{self, Address, Registers};

const RECEIVE: u32 = 0x820e_506c;
const RECEIVE_STATUS: u32 = 0x0101_0000;
const MODE: u32 = 0x8308_f114;
const BASEBAND: u32 = 0x8300_7254;
const RX_MODE: u32 = 0x8308_0018;
const RMAC_CONTROL: u32 = 0x820e_5600;
const TOAE: u32 = 0x830a_4448;
const RMAC_OTHER: u32 = 0x820e_53e4;
const BUSY: u32 = 0x830a_5e88;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Profile {
    Cold,
    Warm,
}

impl Profile {
    const fn original_ready(self) -> u32 {
        match self {
            Self::Cold => 0x2000_0000,
            Self::Warm => 0x40d3_4d34,
        }
    }

    const fn steps(self) -> &'static [Step] {
        match self {
            Self::Cold => &COLD,
            Self::Warm => &WARM,
        }
    }
}

#[derive(Clone, Copy)]
struct Step {
    address: Address,
    before: u32,
    after: u32,
}

impl Step {
    const fn physical(address: u32, before: u32, after: u32) -> Self {
        Self {
            address: Address::Physical(address),
            before,
            after,
        }
    }

    const fn mask(self) -> u32 {
        match self.address {
            Address::Physical(RECEIVE) => !RECEIVE_STATUS,
            _ => u32::MAX,
        }
    }
}

const ROUTE_STEP: Step = Step {
    address: ROUTE,
    before: STOCK,
    after: HOST,
};
const MODE_FIRST: Step = Step::physical(MODE, 0x0800_0000, 0x0800_0004);
const MODE_SECOND: Step = Step::physical(MODE, 0x0800_0004, 0x0800_0084);
const RX_STEP: Step = Step::physical(RX_MODE, 0x200, 0x201);
const COLD: [Step; 8] = [
    ROUTE_STEP,
    Step::physical(RECEIVE, 0x40, 0x43),
    MODE_FIRST,
    Step::physical(BASEBAND, 0x80000, 0x800f0),
    RX_STEP,
    MODE_SECOND,
    Step::physical(RMAC_CONTROL, 0x0b0f_0f0f, 0x0b0f_0d0f),
    Step {
        address: READY,
        before: 0x2000_0000,
        after: 0xe0d3_4d34,
    },
];
const WARM: [Step; 5] = [
    ROUTE_STEP,
    MODE_FIRST,
    RX_STEP,
    MODE_SECOND,
    Step {
        address: READY,
        before: 0x40d3_4d34,
        after: 0xe0d3_4d34,
    },
];

/// The original cold/warm control values and the attempted physical prefix.
/// Retain this journal even after an uncertain posted write.
#[derive(Debug)]
pub(super) struct Arm {
    profile: Profile,
    attempted: usize,
}

fn producer<B: mmio::Io>(regs: &mut Registers<B>) -> Result<(), Error<B::Error>> {
    super::preload::check_producers(regs)?;
    if physical(regs, STATE)? != 1
        || physical(regs, STATE + 4)? != 255
        || physical(regs, super::TABLE)? != 0
    {
        return Err(Error::Identity);
    }
    Ok(())
}

fn controls<B: mmio::Io>(
    regs: &mut Registers<B>,
    profile: Profile,
    armed: bool,
) -> Result<(), Error<B::Error>> {
    let [toae, mode, bb, rx, receive, rmac, other] = fields(
        regs,
        [
            TOAE,
            MODE,
            BASEBAND,
            RX_MODE,
            RECEIVE,
            RMAC_CONTROL,
            RMAC_OTHER,
        ],
    )?;
    let cold = profile == Profile::Cold && !armed;
    if toae != 0x7de
        || other != 0xfffe_7eff
        || mode != if armed { 0x0800_0084 } else { 0x0800_0000 }
        || rx != if armed { 0x201 } else { 0x200 }
        || bb != if cold { 0x80000 } else { 0x800f0 }
        || receive & !RECEIVE_STATUS != if cold { 0x40 } else { 0x43 }
        || rmac != if cold { 0x0b0f_0f0f } else { 0x0b0f_0d0f }
    {
        return Err(Error::Identity);
    }
    Ok(())
}

fn transition<B: mmio::Io>(
    regs: &mut Registers<B>,
    step: Step,
    reverse: bool,
) -> Result<(), Error<B::Error>> {
    let (before, after) = if reverse {
        (step.after, step.before)
    } else {
        (step.before, step.after)
    };
    let mask = step.mask();
    let value = read(regs, step.address)?;
    if value & mask != before {
        return Err(Error::Identity);
    }
    // Preserve independently observed receive status. Neither RMAC ready
    // value writes the latch's W1C bit.
    regs.write(step.address, (value & !mask) | after)?;
    if read(regs, step.address)? & mask != after {
        return Err(Error::Readback);
    }
    Ok(())
}

impl Arm {
    pub(super) fn capture<B: mmio::Io>(regs: &mut Registers<B>) -> Result<Self, Error<B::Error>> {
        producer(regs)?;
        let ready = read(regs, READY)?;
        let profile = match ready {
            0x2000_0000 => Profile::Cold,
            0x40d3_4d34 => Profile::Warm,
            _ => return Err(Error::State),
        };
        controls(regs, profile, false)?;
        super::preload::idle_gates(regs)?;
        if physical(regs, BUSY)? != 0x0800_0000
            || read(regs, ROUTE)? != STOCK
            || read(regs, READY)? != ready
        {
            return Err(Error::State);
        }
        Ok(Self {
            profile,
            attempted: 0,
        })
    }

    #[inline(never)]
    pub(super) fn activate<B: mmio::Io>(
        &mut self,
        regs: &mut Registers<B>,
    ) -> Result<(), Error<B::Error>> {
        for (index, step) in self.profile.steps().iter().copied().enumerate() {
            producer(regs)?;
            if read(regs, ROUTE)? != if index == 0 { STOCK } else { HOST }
                || read(regs, READY)? != self.profile.original_ready()
            {
                return Err(Error::Identity);
            }
            // Retain attempted ownership before the physical publication.
            self.attempted = index + 1;
            transition(regs, step, false)?;
        }
        self.verify(regs, IDLE)
    }

    /// Check the exact armed mode, independent of any stale firmware scratch.
    #[inline(never)]
    pub(super) fn verify<B: mmio::Io>(
        &self,
        regs: &mut Registers<B>,
        status: u32,
    ) -> Result<(), Error<B::Error>> {
        if self.attempted != self.profile.steps().len()
            || !matches!(status, IDLE | STATUS)
            || read(regs, ROUTE)? != HOST
            || read(regs, READY)? != status | 0x00d3_4d34
        {
            return Err(Error::Identity);
        }
        producer(regs)?;
        controls(regs, self.profile, true)?;
        if read(regs, ROUTE)? != HOST || read(regs, READY)? != status | 0x00d3_4d34 {
            return Err(Error::Identity);
        }
        Ok(())
    }

    #[inline(never)]
    pub(super) fn restore<B: mmio::Io>(
        &mut self,
        regs: &mut Registers<B>,
    ) -> Result<(), Error<B::Error>> {
        self.verify(regs, IDLE)?;
        super::preload::idle_gates(regs)?;
        if physical(regs, BUSY)? != 0x0800_0000 {
            return Err(Error::Identity);
        }
        while self.attempted != 0 {
            producer(regs)?;
            let index = self.attempted - 1;
            if read(regs, ROUTE)? != HOST
                || read(regs, READY)?
                    != if self.attempted == self.profile.steps().len() {
                        0xe0d3_4d34
                    } else {
                        self.profile.original_ready()
                    }
            {
                return Err(Error::Identity);
            }
            transition(regs, self.profile.steps()[index], true)?;
            self.attempted = index;
        }
        controls(regs, self.profile, false)?;
        producer(regs)?;
        if read(regs, ROUTE)? != STOCK || read(regs, READY)? != self.profile.original_ready() {
            return Err(Error::Readback);
        }
        Ok(())
    }
}
