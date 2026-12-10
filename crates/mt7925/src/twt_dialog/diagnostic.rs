// SPDX-License-Identifier: GPL-2.0-only
//! Read-only observations of the exact August 2026 Wyse firmware's
//! diagnostic BSS state.
//!
//! This is not a hardware agreement table or a completion/fence provider:
//! the raw fields do not encode all parameters.

use crate::{board_policy::Digests, session::Epoch};

use super::{Diagnostic, TsfBinding};

const GUARDS: [(u32, u32); 5] = [
    (0x0221_bfc4, 0x14),
    (0x0221_bfc8, 0xe002_e834),
    (0x0222_8858, 0x5f74_7774), // twt_
    (0x0222_885c, 0x0061_7473), // sta
    (0x0222_8878, 0xe009_bebc),
];
const BASE: u32 = 0x0226_4e38;
const STRIDE: u32 = 40;

/// Layout selected from actual downloaded image digests, in one boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Layout(Epoch);

/// Two observations of the original BSS's raw state, bracketed by the
/// live command and diagnostic dispatch identities. These are not an
/// atomic read of autonomous firmware memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    binding: TsfBinding,
    before: Diagnostic,
    after: Diagnostic,
}

impl Sample {
    /// Original acknowledged BSS revision, not a recycled BSS index.
    #[must_use]
    pub const fn binding(self) -> TsfBinding {
        self.binding
    }

    /// Retain both actual reads, including changing opaque fields.
    #[must_use]
    pub const fn entries(self) -> [Diagnostic; 2] {
        [self.before, self.after]
    }

    /// The observed flag, flow selectors and count match in both reads.
    /// This does not prove that the values stayed constant between reads,
    /// that an agreement was installed, or that RF was awake.
    #[must_use]
    pub fn fields_match(self) -> bool {
        self.before.agreement_flag() == self.after.agreement_flag()
            && self.before.flow_ids() == self.after.flow_ids()
            && self.before.flow_count() == self.after.flow_count()
    }
}

/// Read-only diagnostic outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    /// Raw paired observation with both live guards matched.
    Sample(Sample),
    /// Original layout and BSS belong to different boots.
    ForeignEpoch,
    /// Actual dispatch identity differs from the qualified image.
    LayoutMismatch,
    /// The device returned an unavailable guard or entire record.
    Unavailable,
}

fn guard<E>(read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<Option<Observation>, E> {
    let mut matched = true;
    for (address, expected) in GUARDS {
        let value = read(address)?;
        if value == u32::MAX {
            return Ok(Some(Observation::Unavailable));
        }
        matched &= value == expected;
    }
    Ok((!matched).then_some(Observation::LayoutMismatch))
}

fn entry<E>(read: &mut impl FnMut(u32) -> Result<u32, E>, bss: u8) -> Result<Diagnostic, E> {
    let base = BASE + u32::from(bss) * STRIDE;
    let mut bytes = [0; 40];
    for (index, word) in (0..10_u32).zip(bytes.as_chunks_mut::<4>().0) {
        word.copy_from_slice(&read(base + index * 4)?.to_le_bytes());
    }
    Ok(Diagnostic(bytes))
}

impl Layout {
    /// Qualify only the exact retained firmware images of this boot.
    #[must_use]
    pub fn qualify(epoch: Epoch, digests: Digests) -> Option<Self> {
        (digests == Digests::WYSE).then_some(Self(epoch))
    }

    /// Original physical boot identity.
    #[must_use]
    pub const fn epoch(self) -> Epoch {
        self.0
    }

    /// Read the original acknowledged BSS index, not its hardware-BSSID
    /// selector. The platform serializes this observation with the same
    /// station and control owners and revalidates the binding before/after.
    /// No register is written except by the original remap access backend.
    /// # Errors
    /// A physical register read failed.
    pub fn observe<E>(
        self,
        binding: TsfBinding,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Observation, E> {
        if binding.interface.epoch != self.0 {
            return Ok(Observation::ForeignEpoch);
        }
        if let Some(failure) = guard(&mut read)? {
            return Ok(failure);
        }
        let before = entry(&mut read, binding.query.bss)?;
        let after = entry(&mut read, binding.query.bss)?;
        if let Some(failure) = guard(&mut read)? {
            return Ok(failure);
        }
        if before.bytes() == &[u8::MAX; 40] || after.bytes() == &[u8::MAX; 40] {
            return Ok(Observation::Unavailable);
        }
        Ok(Observation::Sample(Sample {
            binding,
            before,
            after,
        }))
    }
}
