// SPDX-License-Identifier: GPL-2.0-only
//! Immediate scan cleanup on a qualified firmware layout.
//!
//! The August 2026 Wyse image retains the last wire sequence after
//! releasing the scan state machine, pending work list and completion
//! callback. This is autonomous-work retirement evidence, not proof
//! that the downstream event/DMA pipeline is drained.

use crate::{board_policy::Digests, pci::RingKind};

const BASE: u32 = 0x0224_ace0;
const HEAD: u32 = BASE + 0x18c;
const ACTIVE: u32 = 0x0222_ff80;
// Firmware 0xe00518d4 reserves one of two retry records and increments
// byte 0x0222ff7e; 0xe0051870 clears the record and decrements that byte.
const RETRY_COUNT: u32 = 0x0222_ff7c;
const RETRY_SLOTS: u32 = 0x0224_b468;

/// Firmware data layout, admitted only for the exact downloaded images.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Layout(());

/// Observed autonomous scan cleanup state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    /// Original scan is still active, the sample changed, or another
    /// request identity is retained. The caller must not release it.
    Pending,
    /// The exact scan's work list, callback, retry records and state are retired.
    /// A separate publication fence and host drain are still required.
    Clean,
    /// The running dispatch table does not match the admitted image.
    LayoutMismatch,
    /// A device register returned an unavailable all-ones value.
    Unavailable,
}

impl Layout {
    /// Select the known layout from the actual uncompressed image digests.
    #[must_use = "do not use an unqualified firmware memory layout"]
    pub fn qualify(digests: Digests) -> Option<Self> {
        (digests == Digests::WYSE).then_some(Self(()))
    }

    /// Admit discovery observations only from the qualified firmware
    /// forwarding stream. Ordinary hardware RX belongs to the MAC path,
    /// not to the scan result receipt. Software-frame override type 7,
    /// flag 1 is the observed report encoding for this image.
    #[must_use = "do not attribute other RX streams to the scan"]
    pub const fn report_source(self, ring: RingKind, rxd0: u32) -> bool {
        matches!(ring, RingKind::RxMcu) && (rxd0 >> 16) & 0xf87f == 0x3801
    }

    /// Read the live scan state within the original serialized control
    /// transaction. The MCU is not paused by that transaction, so bracket
    /// the mutable fields with the scan state, identity and active word.
    /// The caller excludes new off-channel publication throughout.
    ///
    /// # Errors
    /// A checked physical register read failed.
    pub fn observe<E>(
        self,
        wire_sequence: u8,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Observation, E> {
        let guards = [read(0x0221_62b8)?, read(0x0221_62bc)?];
        if guards.contains(&u32::MAX) {
            return Ok(Observation::Unavailable);
        }
        if guards != [0xe005_201a, 0xe005_2096] {
            return Ok(Observation::LayoutMismatch);
        }
        // An empty slot has a valid all-ones reason sentinel, not a bus
        // failure. Check the count independently of adjacent scan counters.
        let retry_before = read(RETRY_COUNT)?;
        if retry_before == u32::MAX {
            return Ok(Observation::Unavailable);
        }
        let addresses = [
            ACTIVE,
            BASE + 0xc,
            BASE + 0x1b8,
            BASE + 4,
            BASE + 0x10,
            HEAD,
            HEAD + 4,
            BASE + 0x194,
            BASE + 0x5e0,
            BASE + 0x5e4,
            BASE + 0x5e8,
            BASE + 0xc,
            BASE + 0x1b8,
            ACTIVE,
        ];
        let mut words = [0; 14];
        for (word, address) in words.iter_mut().zip(addresses) {
            *word = read(address)?;
        }
        if words.contains(&u32::MAX) {
            return Ok(Observation::Unavailable);
        }
        let [
            active,
            state,
            sequence,
            kind,
            previous,
            next,
            prev,
            count,
            callback_arg,
            callback,
            callback_context,
            state_after,
            sequence_after,
            active_after,
        ] = words;
        let mut retry_empty = true;
        for offset in [0, 12] {
            let kind = read(RETRY_SLOTS + offset)?;
            let reason = read(RETRY_SLOTS + offset + 4)?;
            let length = read(RETRY_SLOTS + offset + 8)?;
            if kind == u32::MAX || length == u32::MAX {
                return Ok(Observation::Unavailable);
            }
            retry_empty &= (kind, reason, length) == (2, u32::MAX, 0);
        }
        let retry_after = read(RETRY_COUNT)?;
        let final_active = read(ACTIVE)?;
        if retry_after == u32::MAX || final_active == u32::MAX {
            return Ok(Observation::Unavailable);
        }
        let clean = retry_before.to_le_bytes()[2] == 0
            && retry_after.to_le_bytes()[2] == 0
            && retry_empty
            && active == final_active
            && active == active_after
            && active & 0xffff == u32::from(wire_sequence) << 8
            && state == 0
            && state_after == state
            && sequence_after == sequence
            && sequence.to_le_bytes()[0] == 0
            && kind == 6
            && previous == 0
            && next == HEAD
            && prev == HEAD
            && count == 0
            && callback_arg == 0
            && callback == 0
            && callback_context == 0;
        Ok(if clean {
            Observation::Clean
        } else {
            Observation::Pending
        })
    }
}
