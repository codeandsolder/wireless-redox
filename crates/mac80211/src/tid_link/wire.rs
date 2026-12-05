// SPDX-License-Identifier: GPL-2.0-only
//! Checked TTLM extension payload (excluding the extension identifier).

use core::num::NonZeroU16;
use wireless_ieee80211::element::{Element as Ie, ElementId};

/// The eight `QoS` data traffic identifiers.
pub const TIDS: usize = 8;
/// Valid MLD link ID bits; ID 15 is reserved.
pub const LINK_MASK: u16 = 0x7fff;
/// Extension element identifier for TID-to-link mapping.
pub const EXTENSION_ID: u8 = 109;
/// Longest TTLM payload.
pub const MAX_LEN: usize = 23;

/// Direction relative to the AP MLD, not local transmit/receive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    /// AP to non-AP MLD.
    Downlink,
    /// Non-AP to AP MLD.
    Uplink,
    /// Both directions.
    Both,
}

impl Direction {
    const fn bits(self) -> u8 {
        match self {
            Self::Downlink => 0,
            Self::Uplink => 1,
            Self::Both => 2,
        }
    }

    /// Whether this includes downlink traffic.
    #[must_use = "use the decoded mapping field"]
    pub const fn downlink(self) -> bool {
        !matches!(self, Self::Uplink)
    }

    /// Whether this includes uplink traffic.
    #[must_use = "use the decoded mapping field"]
    pub const fn uplink(self) -> bool {
        !matches!(self, Self::Downlink)
    }
}

/// Width of each explicitly present link bitmap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Width {
    /// Eight bits.
    One,
    /// Sixteen bits, with the highest bit reserved.
    Two,
}

/// The default mapping or sparse explicit TID mappings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mapping {
    /// No presence bitmap follows the control octet.
    Default,
    /// Absent entries are not included in this element.
    Explicit([Option<NonZeroU16>; TIDS]),
}

/// Invalid wire data or insufficient encoding space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    /// Truncated field.
    Truncated,
    /// Not a TTLM extension element.
    Identifier,
    /// Reserved direction or control bits.
    Control,
    /// Zero, reserved, or too-wide link bitmap.
    Links,
    /// Duration does not fit its 24-bit field.
    Duration,
    /// Unexpected trailing bytes.
    Trailing,
    /// Output is too short.
    Space,
}

/// One validated mapping element. Times are in TU (1024 microseconds).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Element {
    direction: Direction,
    mapping: Mapping,
    width: Width,
    switch: Option<u16>,
    duration: Option<u32>,
}

impl Element {
    /// Construct a checked payload without losing sparse/default semantics.
    ///
    /// # Errors
    /// Invalid bitmap width or reserved bits, or duration outside 24 bits.
    pub fn new(
        direction: Direction,
        mapping: Mapping,
        width: Width,
        switch: Option<u16>,
        duration: Option<u32>,
    ) -> Result<Self, WireError> {
        if duration.is_some_and(|value| value > 0xff_ffff) {
            return Err(WireError::Duration);
        }
        if let Mapping::Explicit(maps) = mapping {
            for map in maps.into_iter().flatten() {
                let allowed = match width {
                    Width::One => 0xff,
                    Width::Two => LINK_MASK,
                };
                if map.get() & !allowed != 0 {
                    return Err(WireError::Links);
                }
            }
        }
        Ok(Self {
            direction,
            mapping,
            width,
            switch,
            duration,
        })
    }

    /// Decode a borrowed extension element from the shared IE iterator.
    ///
    /// # Errors
    /// Wrong identifier or malformed mapping payload.
    pub fn from_ie(element: Ie<'_>) -> Result<Self, WireError> {
        if element.id != ElementId::Extension(EXTENSION_ID) {
            return Err(WireError::Identifier);
        }
        Self::decode(element.payload)
    }

    /// Encode the complete information element including identifier and length.
    ///
    /// # Errors
    /// Insufficient output space; output remains unchanged.
    pub fn encode_ie(self, output: &mut [u8]) -> Result<usize, WireError> {
        let mut storage = [0; MAX_LEN + 3];
        let payload = self.encode(&mut storage[3..])?;
        storage[0] = 255;
        storage[1] = u8::try_from(payload + 1).map_err(|_| WireError::Space)?;
        storage[2] = EXTENSION_ID;
        let length = payload + 3;
        output
            .get_mut(..length)
            .ok_or(WireError::Space)?
            .copy_from_slice(&storage[..length]);
        Ok(length)
    }

    /// Decode exactly one payload.
    ///
    /// # Errors
    /// Malformed, truncated, reserved or trailing fields.
    pub fn decode(mut bytes: &[u8]) -> Result<Self, WireError> {
        let control = take::<1>(&mut bytes)?[0];
        let direction = match control & 3 {
            0 => Direction::Downlink,
            1 => Direction::Uplink,
            2 => Direction::Both,
            _ => return Err(WireError::Control),
        };
        if control & 0xc0 != 0 {
            return Err(WireError::Control);
        }
        let default = control & 4 != 0;
        let width = if control & 32 != 0 {
            Width::One
        } else {
            Width::Two
        };
        let presence = if default {
            0
        } else {
            take::<1>(&mut bytes)?[0]
        };
        let switch = if control & 8 != 0 {
            Some(u16::from_le_bytes(take(&mut bytes)?))
        } else {
            None
        };
        let duration = if control & 16 != 0 {
            let [a, b, c] = take(&mut bytes)?;
            Some(u32::from_le_bytes([a, b, c, 0]))
        } else {
            None
        };
        let mut maps = [None; TIDS];
        for (tid, map) in maps.iter_mut().enumerate() {
            if presence & (1 << tid) != 0 {
                let raw = match width {
                    Width::One => u16::from(take::<1>(&mut bytes)?[0]),
                    Width::Two => u16::from_le_bytes(take(&mut bytes)?),
                };
                *map = Some(NonZeroU16::new(raw).ok_or(WireError::Links)?);
            }
        }
        if !bytes.is_empty() {
            return Err(WireError::Trailing);
        }
        Self::new(
            direction,
            if default {
                Mapping::Default
            } else {
                Mapping::Explicit(maps)
            },
            width,
            switch,
            duration,
        )
    }

    /// Direction indicated on the wire.
    #[must_use = "use the decoded mapping field"]
    pub const fn direction(self) -> Direction {
        self.direction
    }

    /// Mapping with original presence information.
    #[must_use = "use the decoded mapping field"]
    pub const fn mapping(self) -> Mapping {
        self.mapping
    }

    /// Explicit bitmap width.
    #[must_use = "use the decoded mapping field"]
    pub const fn width(self) -> Width {
        self.width
    }

    /// Optional switch time, TSF bits 10 through 25.
    #[must_use = "use the decoded mapping field"]
    pub const fn switch(self) -> Option<u16> {
        self.switch
    }

    /// Optional expected duration in TU.
    #[must_use = "use the decoded mapping field"]
    pub const fn duration(self) -> Option<u32> {
        self.duration
    }

    /// Encode transactionally into caller storage; return written bytes.
    ///
    /// # Errors
    /// Insufficient output space; output remains unchanged.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, WireError> {
        let mut storage = [0; MAX_LEN];
        let mut control = self.direction.bits();
        if self.width == Width::One {
            control |= 32;
        }
        if self.switch.is_some() {
            control |= 8;
        }
        if self.duration.is_some() {
            control |= 16;
        }
        let mut cursor = 1;
        if let Mapping::Explicit(maps) = self.mapping {
            for (tid, map) in maps.iter().enumerate() {
                if map.is_some() {
                    storage[1] |= 1 << tid;
                }
            }
            cursor += 1;
        } else {
            control |= 4;
        }
        storage[0] = control;
        if let Some(switch) = self.switch {
            storage[cursor..cursor + 2].copy_from_slice(&switch.to_le_bytes());
            cursor += 2;
        }
        if let Some(duration) = self.duration {
            storage[cursor..cursor + 3].copy_from_slice(&duration.to_le_bytes()[..3]);
            cursor += 3;
        }
        if let Mapping::Explicit(maps) = self.mapping {
            for map in maps.into_iter().flatten() {
                let width = if self.width == Width::One { 1 } else { 2 };
                storage[cursor..cursor + width].copy_from_slice(&map.get().to_le_bytes()[..width]);
                cursor += width;
            }
        }
        output
            .get_mut(..cursor)
            .ok_or(WireError::Space)?
            .copy_from_slice(&storage[..cursor]);
        Ok(cursor)
    }
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], WireError> {
    let (field, rest) = bytes.split_at_checked(N).ok_or(WireError::Truncated)?;
    *bytes = rest;
    field.try_into().map_err(|_| WireError::Truncated)
}
