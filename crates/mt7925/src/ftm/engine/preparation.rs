// SPDX-License-Identifier: GPL-2.0-only
//! Recovered TOAE initialization and per-pass configuration.

use super::{CoefficientUpload, EngineInput, RegisterChange};

// Original five 16-entry gain-compensation rows at DLM 0x2217d98.
const GAIN: [[u16; 16]; 5] = [
    [
        256, 256, 248, 263, 217, 276, 266, 260, 171, 256, 280, 272, 267, 266, 263, 257,
    ],
    [
        256, 256, 267, 245, 263, 271, 259, 229, 230, 292, 281, 261, 261, 258, 239, 218,
    ],
    [
        256, 256, 245, 266, 229, 260, 277, 255, 197, 258, 260, 260, 274, 280, 265, 245,
    ],
    [
        256, 256, 194, 306, 79, 263, 315, 297, 32, 107, 216, 302, 324, 305, 294, 299,
    ],
    [
        256, 256, 208, 296, 110, 273, 304, 288, 56, 145, 242, 301, 311, 297, 288, 288,
    ],
];

fn gain_index(width: u8, mode: u8, primary: u8) -> usize {
    let row: &[u8] = match (width, mode) {
        (1, 0) | (2, 1) | (3, 2) | (4, 3) => &[1, 1],
        (2, 0) | (3, 1) | (4, 2) => &[2, 3, 3, 2],
        (3, 0) | (4, 1) => &[4, 5, 6, 7, 7, 6, 5, 4, 0],
        (4, 0) => &[8, 9, 10, 11, 12, 13, 14, 15, 15, 14, 13, 12, 11, 10, 9, 8],
        _ => &[],
    };
    usize::from(row.get(usize::from(primary)).copied().unwrap_or(0))
}

/// Validated input geometry and original preparation constants.
///
/// This does not confer ownership of the live PHY. It is an allocation-free
/// plan that a separately qualified hardware transaction can consume.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Preparation {
    input: EngineInput,
    mapped: u8,
    gain_class: u8,
    pass_count: u8,
}

/// Original pass-specific gain, path map and two pairs of cyclic-shift delays.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PassConfig {
    /// Gain-compensation coefficient before its eleven-bit placement.
    pub gain: u16,
    /// Four packed path selector nibbles.
    pub paths: u16,
    /// Two ordered CSD register argument pairs (upper, lower).
    pub csd: [[u16; 2]; 2],
}

impl Preparation {
    /// Validate the domains used by the original preparation and pass loops.
    ///
    /// Reject zero-chain inputs instead of reproducing division by zero and
    /// reading outside the original initialized CSD table.
    #[must_use = "use only a validated preparation with the owned PHY latch"]
    pub fn new(input: EngineInput) -> Option<Self> {
        if input.mode > 4
            || input.request == 0
            || input.request > 15
            || input.signal_class > 7
            || input.noise_signal > 0x3_ffff
            || !(1..=4).contains(&input.chains)
            || !(1..=8).contains(&input.groups)
            || input.paths != input.groups * input.chains
        {
            return None;
        }
        Some(Self {
            mapped: input.filter_index()?,
            gain_class: input.gain_compensation_class()?,
            pass_count: (input.paths >> 2) + 1,
            input,
        })
    }

    /// The original outer loop executes paths/4 + 1 passes.
    #[must_use = "complete every pass before averaging the estimate"]
    pub const fn pass_count(self) -> u8 {
        self.pass_count
    }

    /// The original indexed coefficient upload follows initial register setup.
    #[must_use = "upload every coefficient in the original order"]
    pub fn coefficients(self) -> Option<CoefficientUpload> {
        CoefficientUpload::new(self.input.width, self.input.primary)
    }

    /// Exact gain/path/CSD arguments of firmware e0061944.
    #[must_use = "use the configuration of this specific pass"]
    pub fn pass(self, index: u8) -> Option<PassConfig> {
        if index >= self.pass_count {
            return None;
        }
        let gain = *GAIN.get(usize::from(self.gain_class))?.get(gain_index(
            self.input.width,
            self.input.mode,
            self.input.primary,
        ))?;
        let paths = match self.input.paths {
            1 => 0,
            2 => 0x1010,
            3 => 0x0210,
            4 => 0x3210,
            _ => 0x3210_u16.wrapping_add(u16::from(index).wrapping_mul(0x4444)),
        };
        let csd = [0, 0x3c00, 0x3e00, 0x3a00];
        let lookup = |shift: u32| {
            let path = (paths >> shift) & 0xf_u16;
            let position = usize::from(path / u16::from(self.input.chains));
            // The original CSD halfwords immediately precede the gain
            // rows in the initialized stack frame. For larger quotients
            // the firmware reads the first gain row, not zero padding.
            if position < csd.len() {
                csd.get(position).copied()
            } else {
                GAIN[0].get(position - csd.len()).copied()
            }
        };
        Some(PassConfig {
            gain,
            paths,
            csd: [[lookup(0)?, lookup(4)?], [lookup(8)?, lookup(12)?]],
        })
    }

    const fn phy(self, offset: u32) -> u32 {
        self.input.banks.phy_register(offset)
    }

    // e00ac82c preserves all fields other than the original TOAE configuration
    // bits. The signal class contributes its low bit, not all three bits.
    const fn config(self, operation: u32) -> RegisterChange {
        let mask = (1 << 22) | (7 << 19) | (1 << 18) | (1 << 16) | (15 << 8) | (7 << 5) | 7;
        let value = ((self.input.signal_class as u32 & 1) << 22)
            | ((self.input.primary as u32 & 7) << 19)
            | (operation << 8)
            | ((self.input.width as u32) << 5)
            | (self.input.request as u32 & 7);
        RegisterChange::new(self.phy(0x830a_5bc4), mask, value)
    }

    const fn bandwidth(self) -> RegisterChange {
        RegisterChange::new(
            self.phy(0x830a_5e10),
            0x7000_0000,
            (self.input.mode as u32) << 28,
        )
    }

    const fn noise(self) -> RegisterChange {
        RegisterChange::new(
            self.phy(0x830a_5e50),
            u32::MAX,
            (self.input.noise_signal << 14) | 0x802,
        )
    }

    const fn gain(self, coefficient: u16) -> RegisterChange {
        let value =
            ((coefficient as u32) << 11) | ((self.gain_class as u32) << 8) | self.mapped as u32;
        RegisterChange::new(self.phy(0x830a_5e54), 0x00ff_ffff, value)
    }

    const fn edge(self) -> RegisterChange {
        RegisterChange::new(self.phy(0x830a_5e54), (1 << 25) | (1 << 26), 0)
    }

    /// Ordered initialization writes before the coefficient upload.
    ///
    /// The repeated bandwidth write is present in the original initializer.
    #[must_use = "do not execute without owning the still-latched report"]
    pub const fn initial_writes(self) -> [RegisterChange; 7] {
        [
            self.config(4),
            self.bandwidth(),
            self.bandwidth(),
            self.noise(),
            self.edge(),
            RegisterChange::new(self.phy(0x830a_5e54), 1 << 24, 0),
            self.gain(256),
        ]
    }

    /// Ordered register writes of the original per-pass preparation.
    #[must_use = "apply only to the corresponding owned hardware pass"]
    pub fn pass_writes(self, index: u8) -> Option<[RegisterChange; 9]> {
        let pass = self.pass(index)?;
        let csd = |pair: [u16; 2], offset| {
            RegisterChange::new(
                self.phy(offset),
                0x0fff_ffff,
                (u32::from(pair[0]) << 14) | u32::from(pair[1]),
            )
        };
        Some([
            self.config(2),
            self.bandwidth(),
            self.bandwidth(),
            self.noise(),
            self.gain(pass.gain),
            self.edge(),
            RegisterChange::new(
                self.phy(0x830a_5e60),
                0x7fff_f000,
                (u32::from(pass.paths) << 15) | (4 << 12),
            ),
            csd(pass.csd[0], 0x830a_5e58),
            csd(pass.csd[1], 0x830a_5e5c),
        ])
    }
}
