// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave7 coherent UMAC recovery mailbox. The mailbox handshake
//! is not a physical DMA fence. Only the complete original GroupDrained
//! proof can release an advertised allocation.

use core::{mem::ManuallyDrop, num::NonZeroU32, ptr};
use kernel::{
    device::{Bound, Device},
    dma::CoherentAllocation,
    prelude::*,
};
use wireless_ath12k::{
    htt::umac_recovery::{self, Acknowledgement, Observation, Setup, State},
    platform_lifecycle::GroupDrained,
    srng_hw::DmaRegion,
};

use super::platform_irq;

unsafe extern "C" {
    fn wireless_redox_dma_rmb();
    fn wireless_redox_dma_wmb();
}

const WORDS: usize = umac_recovery::MAILBOX_BYTES / size_of::<u32>();
const REQUEST: usize = umac_recovery::REQUEST_OFFSET as usize / size_of::<u32>();
const ACK: usize = umac_recovery::ACK_OFFSET as usize / size_of::<u32>();

/// The private original coherent region, not yet advertised to firmware.
pub(crate) struct Prepared {
    setup: Setup,
    irq: NonZeroU32,
    allocation: CoherentAllocation<u32>,
}

impl Prepared {
    /// Match the exact retained physical IRQ allocation and original
    /// bound device. Initialization can roll back before publication.
    pub(crate) fn allocate(
        device: &Device<Bound>,
        interrupts: &platform_irq::Armed,
    ) -> Result<Self> {
        if ptr::from_ref(device).cast::<c_void>()
            != interrupts.device().raw().cast::<c_void>().cast_const()
        {
            return Err(EINVAL);
        }
        let irq = interrupts.routing().umac_reset_irq().ok_or(ENODEV)?;
        let allocation =
            CoherentAllocation::<u32>::alloc_coherent(device, WORDS, GFP_KERNEL)?;
        let region = DmaRegion::new(
            allocation.dma_handle() as u64,
            umac_recovery::MAILBOX_BYTES as u32,
        )
        .map_err(|_| EINVAL)?;
        let setup = Setup::new(interrupts.boot(), region, interrupts.chip()).map_err(|_| EINVAL)?;
        for (index, word) in umac_recovery::initial_mailbox().chunks_exact(4).enumerate() {
            let word = u32::from_le_bytes(word.try_into().map_err(|_| EINVAL)?);
            kernel::dma_write!(&allocation, index, = word.to_le())?;
        }
        // SAFETY: publish initialization to the coherent DMA observer
        // before any later transport setup doorbell can expose this region.
        unsafe { wireless_redox_dma_wmb() };
        Ok(Self {
            setup,
            irq,
            allocation,
        })
    }

    /// The exact named, validated Linux IRQ; not an MSI descriptor or
    /// firmware notification selector. Register the real handler before setup.
    pub(crate) const fn irq(&self) -> NonZeroU32 {
        self.irq
    }

    /// Retain the original memory before preparing the HTT command,
    /// including on uncertain CE publication. The caller must retain this
    /// armed owner and the original notification registration together.
    pub(crate) fn arm(self) -> Armed {
        Armed {
            setup: self.setup,
            irq: self.irq,
            allocation: ManuallyDrop::new(self.allocation),
        }
    }
}

/// A mailbox that may have been published. An ordinary Drop must never
/// return its coherent address to Linux while the device may still write.
#[must_use = "retain through the original physical fence and release"]
pub(crate) struct Armed {
    setup: Setup,
    irq: NonZeroU32,
    allocation: ManuallyDrop<CoherentAllocation<u32>>,
}

impl Armed {
    /// Exact HTT setup bound to this original allocation. Only submit it
    /// after the matching notification registration is retained.
    pub(crate) const fn setup(&self) -> Setup {
        self.setup
    }

    pub(crate) const fn irq(&self) -> NonZeroU32 {
        self.irq
    }

    fn sample(&self) -> Result<[u8; umac_recovery::MAILBOX_BYTES]> {
        // SAFETY: this is an ordered observation of the original coherent
        // mailbox. Each load uses the DMA word accessor, not a CPU slice
        // or a purported atomic snapshot of firmware's entire transfer.
        unsafe { wireless_redox_dma_rmb() };
        let mut bytes = [0; umac_recovery::MAILBOX_BYTES];
        for (index, output) in bytes.chunks_exact_mut(4).enumerate() {
            let word = kernel::dma_read!(&*self.allocation, index,)?;
            output.copy_from_slice(&word.to_ne_bytes());
        }
        Ok(bytes)
    }

    /// Sample only within the serialized original group notification
    /// owner, after notification delivery. A changing sample requires
    /// another observation, never an acknowledgement.
    pub(crate) fn observe(&mut self) -> Result<Observation> {
        let first = self.sample()?;
        let second = self.sample()?;
        if first != second {
            return Err(EAGAIN);
        }
        self.setup
            .observe(self.setup.boot(), self.setup.region(), &second)
            .map_err(|_| EIO)
    }

    /// Publish an acknowledgement generated for the completed original
    /// host stage. Revalidate the live words and exact allocation before
    /// writing the ACK, then clear the request with explicit DMA ordering.
    /// No whole-mailbox write is permitted after initialization.
    pub(crate) fn acknowledge(&mut self, acknowledgement: Acknowledgement) -> Result {
        if acknowledgement.setup() != self.setup {
            return Err(EINVAL);
        }
        let observation = self.observe()?;
        let State::Pending(stage) = observation.state() else {
            return Err(EAGAIN);
        };
        let expected = observation
            .acknowledgement(self.setup, stage)
            .map_err(|_| EINVAL)?;
        if acknowledgement != expected {
            return Err(EINVAL);
        }
        let ack = u32::from_le_bytes(acknowledgement.ack_word()).to_le();
        let request = u32::from_le_bytes(acknowledgement.request_word()).to_le();
        kernel::dma_write!(&*self.allocation, ACK, = ack)?;
        // SAFETY: the firmware must observe ACK before the request clears.
        unsafe { wireless_redox_dma_wmb() };
        kernel::dma_write!(&*self.allocation, REQUEST, = request)?;
        // SAFETY: order the final coherent write before notification clear
        // or any subsequent platform/firmware operation.
        unsafe { wireless_redox_dma_wmb() };
        Ok(())
    }

    /// A recovery ACK or successful reset never licenses release. The
    /// exact group DMA and producer retirement proof remains mandatory.
    pub(crate) fn release(self, proof: &GroupDrained<'_>) -> core::result::Result<(), Self> {
        if !proof.quiesced().contains(self.setup.boot()) {
            return Err(self);
        }
        drop(ManuallyDrop::into_inner(self.allocation));
        Ok(())
    }
}
