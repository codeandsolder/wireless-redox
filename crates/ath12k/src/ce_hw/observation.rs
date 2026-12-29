// SPDX-License-Identifier: GPL-2.0-only
//! Powered CE register observations, independent of DMA reclamation.
//!
//! The source and destination halt handshakes are independent. The
//! destination halt covers the receive-buffer and completion-status rings.
//! Acknowledgement is not proof of interconnect drainage or isolation.

use super::{Chip, Kind, engine_base};
use crate::{ce_profile, srng_hw::Register, transport::BootIdentity};

/// All hardware engines, including firmware-only and currently unused ones.
pub const ENGINE_COUNT: usize = ce_profile::TARGET.len();

/// One direction's observed halt request and acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Halt {
    /// Neither request nor acknowledgement asserted.
    Clear,
    /// Request asserted, acknowledgement not yet observed.
    Requested,
    /// Both request and acknowledgement asserted.
    Acknowledged,
    /// Acknowledgement without a matching request.
    UnexpectedAck,
}

impl Halt {
    const fn decode(word: u32, request: u32, ack: u32) -> Self {
        match (word & request != 0, word & ack != 0) {
            (false, false) => Self::Clear,
            (true, false) => Self::Requested,
            (true, true) => Self::Acknowledged,
            (false, true) => Self::UnexpectedAck,
        }
    }
}

/// The two independently halted sides of a physical engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Side {
    Source,
    Destination,
}

impl Side {
    pub(super) const fn offset(self) -> u32 {
        match self {
            Self::Source => 0x58,
            Self::Destination => 0x10b8,
        }
    }

    pub(super) const fn decode(self, word: u32) -> Halt {
        match self {
            Self::Source => Halt::decode(word, 4, 8),
            Self::Destination => Halt::decode(word, 1, 2),
        }
    }

    pub(super) const fn request(self, word: u32) -> u32 {
        // Exact masks used by the firmware's respective halt routines.
        match self {
            Self::Source => (word & 0x1b) | 4,
            Self::Destination => (word & 0xe) | 1,
        }
    }

    pub(super) const fn pending(self, directions: Directions, index: u8) -> bool {
        let mask = match self {
            Self::Source => directions.source,
            Self::Destination => directions.destination,
        };
        mask & (1 << index) != 0
    }

    pub(super) const fn control(self, engine: Engine) -> u32 {
        match self {
            Self::Source => engine.source_control,
            Self::Destination => engine.destination_control,
        }
    }
}

/// A ring's observed geometry and enable control.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ring {
    /// The base-address high word, including the ring size field.
    pub base_msb: u32,
    /// The ring MISC register, including the enable bit.
    pub misc: u32,
}

impl Ring {
    /// Configured descriptor words, independent of the enable state.
    #[must_use = "use the programmed descriptor extent when validating ring geometry"]
    pub const fn words(self) -> u32 {
        (self.base_msb >> 8) & 0xffff
    }

    /// The ring enable request is set.
    #[must_use = "include the observed enabled directions or rings in ownership checks"]
    pub const fn enabled(self) -> bool {
        self.misc & 0x40 != 0
    }

    /// The geometry or enable state indicates a potentially live ring.
    #[must_use = "retain rings that still name storage even when disabled"]
    pub const fn configured(self) -> bool {
        self.base_msb != 0 || self.enabled()
    }
}

/// Source and destination controls and all three SRNGs of one CE.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Engine {
    /// Source halt control readback.
    pub source_control: u32,
    /// Destination halt control readback.
    pub destination_control: u32,
    /// Transmit source descriptors.
    pub source: Ring,
    /// Receive-buffer descriptors.
    pub destination: Ring,
    /// Receive completion descriptors.
    pub status: Ring,
}

impl Engine {
    /// Decode the source-side handshake.
    #[must_use = "validate the original source halt request and acknowledgement"]
    pub const fn source_halt(self) -> Halt {
        Side::Source.decode(self.source_control)
    }

    /// Decode the destination-side handshake.
    #[must_use = "validate the original destination halt request and acknowledgement"]
    pub const fn destination_halt(self) -> Halt {
        Side::Destination.decode(self.destination_control)
    }
}

/// Engine masks, with source and receive sides represented independently.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Directions {
    /// Source directions, one bit per physical engine.
    pub source: u16,
    /// Destination/status directions, one bit per physical engine.
    pub destination: u16,
}

/// A failed or inaccessible observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// The original MMIO mapping rejected a read.
    Access(E),
    /// An all-ones value cannot establish the ring or halt state.
    Unavailable(Register),
}

/// Complete readback tied to the original device epoch.
/// This is intentionally not a DMA-release witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    boot: BootIdentity,
    chip: Chip,
    engines: [Engine; ENGINE_COUNT],
}

impl Observation {
    /// Read all physical CE engines through the caller's original mapping.
    ///
    /// The caller must serialize this operation with power/reset transitions
    /// and other register users. This is a sequential observation, not an
    /// atomic hardware snapshot.
    ///
    /// # Errors
    /// A missing read or all-ones word invalidates the entire observation.
    pub fn read<E>(
        boot: BootIdentity,
        chip: Chip,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, Error<E>> {
        let mut engines = [Engine::default(); ENGINE_COUNT];
        for (index, engine) in (0u8..).zip(&mut engines) {
            let (space, base) = engine_base(chip, index);
            let mut word = |offset| {
                let reg = Register {
                    space,
                    offset: base + offset,
                };
                let value = read(reg).map_err(Error::Access)?;
                if value == u32::MAX {
                    return Err(Error::Unavailable(reg));
                }
                Ok(value)
            };
            let source_control = word(Side::Source.offset())?;
            let destination_control = word(Side::Destination.offset())?;
            let mut ring = |kind: Kind| {
                let base = kind.ring_base();
                Ok(Ring {
                    base_msb: word(base + 4)?,
                    misc: word(base + 0x10)?,
                })
            };
            *engine = Engine {
                source_control,
                destination_control,
                source: ring(Kind::Source)?,
                destination: ring(Kind::Destination)?,
                status: ring(Kind::Status)?,
            };
        }
        Ok(Self {
            boot,
            chip,
            engines,
        })
    }

    /// Original epoch of the register owner.
    #[must_use = "correlate observations and operations with the original physical boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Physical chip from which these registers were read.
    #[must_use = "select the original chip register and routing layout"]
    pub const fn chip(&self) -> Chip {
        self.chip
    }

    /// All original raw engine readbacks.
    #[must_use = "inspect the original raw engine readbacks before retirement"]
    pub const fn engines(&self) -> &[Engine; ENGINE_COUNT] {
        &self.engines
    }

    /// Directions with at least one enabled ring.
    #[must_use = "include the observed enabled directions or rings in ownership checks"]
    pub fn enabled(&self) -> Directions {
        self.directions(|engine| {
            (
                engine.source.enabled(),
                engine.destination.enabled() || engine.status.enabled(),
            )
        })
    }

    /// Directions requiring a halt acknowledgement, including disabled
    /// configured rings and any outstanding or inconsistent control state.
    #[must_use = "account for every potentially live or inconsistent direction"]
    pub fn required_halts(&self) -> Directions {
        self.directions(|engine| {
            (
                engine.source.configured() || engine.source_halt() != Halt::Clear,
                engine.destination.configured()
                    || engine.status.configured()
                    || engine.destination_halt() != Halt::Clear,
            )
        })
    }

    /// Directions with both a halt request and its acknowledgement.
    #[must_use = "compare the acknowledged directions against the required halt set"]
    pub fn acknowledged(&self) -> Directions {
        self.directions(|engine| {
            (
                engine.source_halt() == Halt::Acknowledged,
                engine.destination_halt() == Halt::Acknowledged,
            )
        })
    }

    /// Configured directions lacking a matching halt request and ack.
    ///
    /// Disabled-but-configured rings and status-only receive directions
    /// are included. A pending or inconsistent request on an otherwise
    /// unconfigured direction is also included. An empty mask does not
    /// authorize DMA reclamation.
    #[must_use = "retain ownership of directions that lack a halt acknowledgement"]
    pub fn unacknowledged(&self) -> Directions {
        let required = self.required_halts();
        let acknowledged = self.acknowledged();
        Directions {
            source: required.source & !acknowledged.source,
            destination: required.destination & !acknowledged.destination,
        }
    }

    fn directions(&self, mut predicate: impl FnMut(Engine) -> (bool, bool)) -> Directions {
        let mut result = Directions::default();
        for (index, engine) in self.engines.iter().copied().enumerate() {
            let (source, destination) = predicate(engine);
            if source {
                result.source |= 1 << index;
            }
            if destination {
                result.destination |= 1 << index;
            }
        }
        result
    }
}
