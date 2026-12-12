// SPDX-License-Identifier: GPL-2.0-only
//! Live transport-idle predicates of the qualified `PCIe` HIF firmware.

use super::{GateObservation, PcieGateLayout, classify_identity};
use crate::pci::RingKind;

const TX_STATUS: u32 = 0x8102_1104;
const TX_BUSY: u32 = 0x000f_0000;
const HIF_BUSY: [u32; 2] = [0x5700_0044, 0x7c02_7044];
const IRQ_STATUS: u32 = 0x7c02_4200;
const IRQ_ENABLE: u32 = 0x7c02_4204;
const RX_BASE: u32 = 0x7c02_4500;

// Connac3 MT7925 PSE queue status, not QUEUE_EMPTY_MASK at +0xb4.
// The two status words include overlapping HIF queues, distinct extended
// MDP queues, CPU, LMAC, security, and release queues.
const PSE_EMPTY: [(u32, u32); 2] = [(0x820c_80b0, 0x9fff_ffff), (0x820c_80bc, 0x3fff_8fbf)];
// HIF0/1, CPU, PLE0/1, LMAC0..3, MDP0..2, HIF2.
// The lower field counts reserved pages, not occupied source pages.
// MDP3 (+0x184) is not an implemented group on this chip.
const PSE_PAGE_GROUPS: core::ops::RangeInclusive<u32> = 0x820c_8150..=0x820c_8180;
const PSE_SOURCE_PAGES: u32 = 0x0fff_0000;

fn pse_idle<E>(read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<GateObservation, E> {
    let mut pending = false;
    for (address, mask) in PSE_EMPTY {
        let value = read(address)?;
        if value == u32::MAX {
            return Ok(GateObservation::Unavailable);
        }
        pending |= value & mask != mask;
    }
    for address in PSE_PAGE_GROUPS.step_by(4) {
        let value = read(address)?;
        if value == u32::MAX {
            return Ok(GateObservation::Unavailable);
        }
        pending |= value & PSE_SOURCE_PAGES != 0;
    }
    Ok(if pending {
        GateObservation::Pending
    } else {
        GateObservation::Confirmed
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Ring {
    base: u32,
    count: u32,
    cpu: u32,
    dma: u32,
}

impl Ring {
    fn read<E>(base: u32, read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<Self, E> {
        Ok(Self {
            base: read(base)?,
            count: read(base + 4)?,
            cpu: read(base + 8)?,
            dma: read(base + 12)?,
        })
    }

    fn observe(self, expected: Option<usize>) -> GateObservation {
        if [self.base, self.count, self.cpu, self.dma].contains(&u32::MAX) {
            return GateObservation::Unavailable;
        }
        let count = self.count & 0xfff;
        let Some(expected) = expected else {
            // The firmware ignores unprogrammed rings. A nonzero size alone
            // does not activate a ring (observed on stock rings 1 and 3).
            return if self.base == 0 {
                GateObservation::Confirmed
            } else {
                GateObservation::LayoutMismatch
            };
        };
        if self.base == 0
            || !self.base.is_multiple_of(16)
            || count as usize != expected
            || self.cpu >= count
            || self.dma >= count
        {
            return GateObservation::LayoutMismatch;
        }
        if (self.cpu + 1) % count == self.dma {
            GateObservation::Confirmed
        } else {
            GateObservation::Pending
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Traffic {
    tx: u32,
    hif: [u32; 2],
    irq: u32,
    enabled: u32,
    rings: [Ring; 4],
}

impl Traffic {
    fn read<E>(read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<Self, E> {
        Ok(Self {
            tx: read(TX_STATUS)?,
            hif: [read(HIF_BUSY[0])?, read(HIF_BUSY[1])?],
            irq: read(IRQ_STATUS)?,
            enabled: read(IRQ_ENABLE)?,
            rings: [
                Ring::read(RX_BASE, read)?,
                Ring::read(RX_BASE + 16, read)?,
                Ring::read(RX_BASE + 32, read)?,
                Ring::read(RX_BASE + 48, read)?,
            ],
        })
    }

    fn observe(self) -> GateObservation {
        if [self.tx, self.hif[0], self.hif[1], self.irq, self.enabled].contains(&u32::MAX) {
            return GateObservation::Unavailable;
        }
        let rings = [
            self.rings[0].observe(Some(RingKind::RxMcu.spec().count)),
            self.rings[1].observe(None),
            self.rings[2].observe(Some(RingKind::RxData.spec().count)),
            self.rings[3].observe(None),
        ];
        for result in [
            GateObservation::Unavailable,
            GateObservation::LayoutMismatch,
        ] {
            if rings.contains(&result) {
                return result;
            }
        }
        if self.tx & TX_BUSY != 0
            || (self.hif[0] | self.hif[1]) & 1 != 0
            || self.irq & self.enabled != 0
            || rings.contains(&GateObservation::Pending)
        {
            GateObservation::Pending
        } else {
            GateObservation::Confirmed
        }
    }
}

impl PcieGateLayout {
    /// Observe the transport idle condition used by the qualified firmware's
    /// `PCIe` HIF handler. Its TX predicate checks four busy bits; its RX
    /// predicate checks both wrap/extended CSR busy bits, enabled pending
    /// interrupts, and all four RX ring cursors. Additionally require the
    /// actual PSE queue-empty status and zero occupied source pages, not
    /// merely the firmware's selected six-bit predicate or empty mask.
    ///
    /// Require the two native RX rings to retain their profile geometry,
    /// exclude unexpected additional ring owners, and bracket two idle
    /// samples by live firmware identity and recovery checks. A cursor
    /// change between samples requires another observation. The caller
    /// must serialize host register access and check latched recovery.
    ///
    /// This does not exclude MAC producers or attest that prior RX/TXS
    /// packets were delivered. The host still needs its own ordered joins.
    ///
    /// # Errors
    /// A checked physical register read failed.
    pub fn observe_transport_idle<E>(
        self,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<GateObservation, E> {
        if let Some(fault) = self.traffic_identity(&mut read)? {
            return Ok(fault);
        }
        let pse_before = pse_idle(&mut read)?;
        let first = Traffic::read(&mut read)?;
        let second = Traffic::read(&mut read)?;
        let pse_after = pse_idle(&mut read)?;
        if let Some(fault) = self.traffic_identity(&mut read)? {
            return Ok(fault);
        }
        let observations = [pse_before, first.observe(), second.observe(), pse_after];
        for result in [
            GateObservation::Unavailable,
            GateObservation::LayoutMismatch,
            GateObservation::Pending,
        ] {
            if observations.contains(&result) {
                return Ok(result);
            }
        }
        if first.rings != second.rings {
            return Ok(GateObservation::Pending);
        }
        Ok(GateObservation::Confirmed)
    }
    fn traffic_identity<E>(
        self,
        read: &mut impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Option<GateObservation>, E> {
        let mut words = [0; 6];
        for (word, address) in words.iter_mut().zip(self.0.iter().copied()) {
            *word = read(address)?;
        }
        Ok(classify_identity(words))
    }
}
