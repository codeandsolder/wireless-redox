// SPDX-License-Identifier: GPL-2.0-only
//! Physical Wave 7 interrupt allocation and exact hardware message routing.
//!
//! The hybrid profile follows downstream patch 701: 32 allocated GIC
//! vectors, CE indices 1..6 and DP indices 6..21. Unused allocations are
//! retained with the original domain, not invented as additional workers.

use core::num::NonZeroU32;

use crate::{
    ce_hw::PIPE_COUNT,
    ce_irq::{self, Lines},
    dp_hw::{self, MsiVectors},
    dp_irq::{self, Inventory},
    srng_hw::{DmaRegion, Msi},
};

/// Complete hybrid domain allocation count, including reserved vectors.
pub const HYBRID_COUNT: usize = 32;
const CE_START: usize = 1;
const DP_START: usize = CE_START + ce_irq::HYBRID_VECTORS;
const DP_COUNT: usize = 15;

/// One actually allocated Linux IRQ and its hardware MSI message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Vector {
    /// Linux IRQ number, not an SPI or MSI data value.
    pub irq: NonZeroU32,
    /// Exact doorbell address and data returned by the interrupt domain.
    pub message: Msi,
}

/// Rejected physical IRQ allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Distinct vectors alias an IRQ or hardware message.
    Alias,
    /// A message has an invalid device-visible address.
    Message,
    /// CE line inventory is invalid.
    Ce(ce_irq::Error),
    /// DP interrupt inventory is invalid.
    Dp(dp_irq::Error),
    /// DP vector messages are invalid.
    Vectors(dp_hw::Error),
}

/// One resolved physical allocation used by both ring programming and
/// interrupt registration. The kernel retains its original domain owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Routing {
    ce: Lines,
    ce_messages: [Option<Msi>; PIPE_COUNT],
    dp: Inventory,
    dp_messages: Option<MsiVectors>,
    umac_reset: Option<NonZeroU32>,
}

impl Routing {
    /// Resolve direct IPQ5332 interrupt resources.
    /// # Errors
    /// Invalid line inventory or alias across CE, DP and the optional
    /// separate recovery notification candidate.
    pub fn direct(
        ce: [Option<NonZeroU32>; PIPE_COUNT],
        dp: dp_irq::Direct,
        umac_reset: Option<NonZeroU32>,
    ) -> Result<Self, Error> {
        let ce = Lines::direct(ce).map_err(Error::Ce)?;
        let dp = Inventory::direct(dp).map_err(Error::Dp)?;
        if ce.iter().any(|irq| dp.lines().any(|line| line == irq))
            || umac_reset.is_some_and(|irq| {
                ce.iter().any(|line| line == irq) || dp.lines().any(|line| line == irq)
            })
        {
            return Err(Error::Alias);
        }
        Ok(Self {
            ce,
            ce_messages: [None; PIPE_COUNT],
            dp,
            dp_messages: None,
            umac_reset,
        })
    }

    /// Resolve QCN6432 from the entire original GIC allocation in MSI
    /// descriptor-index order. CE0 and CE9 share index 1. No arithmetic
    /// is performed on Linux IRQ numbers, hardware addresses or MSI data.
    /// # Errors
    /// Invalid or aliased vector/message, invalid derived routing, or
    /// a separate recovery notification candidate aliasing any MSI.
    pub fn hybrid(
        vectors: &[Vector; HYBRID_COUNT],
        umac_reset: Option<NonZeroU32>,
    ) -> Result<Self, Error> {
        for (index, vector) in vectors.iter().enumerate() {
            if vector.message.address == 0
                || !vector.message.address.is_multiple_of(4)
                || DmaRegion::new(vector.message.address, 4).is_err()
            {
                return Err(Error::Message);
            }
            if umac_reset == Some(vector.irq)
                || vectors[..index]
                    .iter()
                    .any(|other| other.irq == vector.irq || other.message == vector.message)
            {
                return Err(Error::Alias);
            }
        }
        let ce_vectors: [Vector; ce_irq::HYBRID_VECTORS] =
            core::array::from_fn(|index| vectors[CE_START + index]);
        let ce = Lines::hybrid(ce_vectors.map(|vector| vector.irq)).map_err(Error::Ce)?;
        let mut ce_messages = [None; PIPE_COUNT];
        for (pipe, slot) in (0u8..).zip(&mut ce_messages) {
            *slot = ce.line(pipe).and_then(|irq| {
                ce_vectors
                    .iter()
                    .find(|vector| vector.irq == irq)
                    .map(|vector| vector.message)
            });
        }
        let dp_vectors: [Vector; DP_COUNT] =
            core::array::from_fn(|index| vectors[DP_START + index]);
        let messages =
            MsiVectors::new(&dp_vectors.map(|vector| vector.message)).map_err(Error::Vectors)?;
        let dp = Inventory::hybrid(&messages, &dp_vectors.map(|vector| vector.irq))
            .map_err(Error::Dp)?;
        Ok(Self {
            ce,
            ce_messages,
            dp,
            dp_messages: Some(messages),
            umac_reset,
        })
    }

    /// The original named direct recovery interrupt, if declared.
    /// This is a separate candidate on both Wave7 chips, not an MSI
    /// descriptor, firmware selector, registered handler or proof of
    /// physical delivery.
    #[must_use]
    pub const fn umac_reset_irq(&self) -> Option<NonZeroU32> {
        self.umac_reset
    }

    /// Exact CE Linux registration inventory.
    #[must_use = "register the physical lines assigned to the CE messages"]
    pub const fn ce(&self) -> Lines {
        self.ce
    }

    /// Exact CE messages indexed by physical pipe; direct pipes use none.
    #[must_use = "program the hardware messages from the original allocation"]
    pub const fn ce_messages(&self) -> &[Option<Msi>; PIPE_COUNT] {
        &self.ce_messages
    }

    /// Exact DP Linux registration inventory.
    #[must_use = "register the physical lines assigned to the DP messages"]
    pub const fn dp(&self) -> Inventory {
        self.dp
    }

    /// DP hardware messages from the same original allocation.
    #[must_use = "program the hardware messages from the original allocation"]
    pub const fn dp_messages(&self) -> Option<&MsiVectors> {
        self.dp_messages.as_ref()
    }
}
