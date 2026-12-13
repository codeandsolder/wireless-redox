// SPDX-License-Identifier: GPL-2.0-only
//! Powered host CE halt after acknowledged WLAN OFF.
//!
//! This operation belongs before remoteproc shutdown and after the
//! original host producers have stopped. It never resets rings, clears
//! requests, retires resources or grants the group DMA fence.

use super::{
    Chip, engine_base,
    observation::{self, Directions, Halt, Observation, Side},
};
use crate::{
    ce_profile,
    srng_hw::{Register, stop::Io},
    transport::BootIdentity,
};

const POLLS: usize = 10;

/// The powered CE stage could not establish the requested readback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Failed or inaccessible original register observation.
    Observe(observation::Error<E>),
    /// A firmware-owned side is still enabled or lacks its halt ack.
    FirmwareActive(Directions),
    /// No checked post-OFF inventory was retained.
    NotPrepared,
    /// The original epoch changed during the operation.
    Foreign,
    /// An acknowledgement exists without its corresponding request.
    UnexpectedAck(Register),
    /// An asserted request disappeared during polling.
    RequestLost(Register),
    /// A bounded acknowledgement poll did not converge.
    Timeout(Register),
    /// An attempted request write failed; ownership must be retained.
    Write(E),
    /// The final full inventory contains unacknowledged directions.
    Incomplete(Directions),
}

fn host_directions() -> Directions {
    let mut result = Directions::default();
    for (index, profile) in ce_profile::HOST.iter().enumerate() {
        if profile.source_entries != 0 {
            result.source |= 1 << index;
        }
        if profile.destination_entries != 0 {
            result.destination |= 1 << index;
        }
    }
    result
}

fn verify_firmware_off<E>(observation: &Observation, host: Directions) -> Result<(), Error<E>> {
    let enabled = observation.enabled();
    let pending = observation.unacknowledged();
    let active = Directions {
        source: (enabled.source | pending.source) & !host.source,
        destination: (enabled.destination | pending.destination) & !host.destination,
    };
    if active != Directions::default() {
        return Err(Error::FirmwareActive(active));
    }
    Ok(())
}

fn read_word<I: Io>(io: &mut I, register: Register) -> Result<u32, Error<I::Error>> {
    let value = io
        .read(register)
        .map_err(|error| Error::Observe(observation::Error::Access(error)))?;
    if value == u32::MAX {
        return Err(Error::Observe(observation::Error::Unavailable(register)));
    }
    Ok(value)
}

fn halt_one<I: Io>(io: &mut I, register: Register, side: Side) -> Result<(), Error<I::Error>> {
    let word = read_word(io, register)?;
    match side.decode(word) {
        Halt::Acknowledged => return Ok(()),
        Halt::UnexpectedAck => return Err(Error::UnexpectedAck(register)),
        Halt::Requested => {}
        Halt::Clear => {
            io.write(register, side.request(word))
                .map_err(Error::Write)?;
        }
    }
    for poll in 0..POLLS {
        match side.decode(read_word(io, register)?) {
            Halt::Acknowledged => return Ok(()),
            Halt::UnexpectedAck => return Err(Error::UnexpectedAck(register)),
            Halt::Clear => return Err(Error::RequestLost(register)),
            Halt::Requested => {
                if poll + 1 != POLLS {
                    io.wait(1_000);
                }
            }
        }
    }
    Err(Error::Timeout(register))
}

/// Retained shutdown state for one original physical CE owner.
/// Never reconstruct this state after a failed or partial halt.
#[derive(Debug)]
pub struct Session {
    boot: BootIdentity,
    chip: Chip,
    required: Directions,
    prepared: bool,
}

impl Session {
    /// Create the state for the original boot, before the first halt.
    #[must_use = "retain this original CE halt session across every request and restoration"]
    pub const fn new(boot: BootIdentity, chip: Chip) -> Self {
        Self {
            boot,
            chip,
            required: Directions {
                source: 0,
                destination: 0,
            },
            prepared: false,
        }
    }

    /// Original boot of this halt owner.
    #[must_use = "correlate observations and operations with the original physical boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Original hardware routing profile.
    #[must_use = "select the original chip register and routing layout"]
    pub const fn chip(&self) -> Chip {
        self.chip
    }

    const fn retain(&mut self, observed: Directions) {
        self.required.source |= observed.source;
        self.required.destination |= observed.destination;
    }

    /// Validate and retain this member's post-OFF inventory without writes.
    /// The original group owner checks both members before starting a halt.
    /// # Errors
    /// Foreign or incomplete geometry, inaccessible registers, active
    /// firmware directions, or inconsistent host acknowledgements.
    pub fn prepare_after_off<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        self.checked_before(io).map(|_| ())
    }

    #[inline(never)]
    fn checked_before<I: Io>(&mut self, io: &mut I) -> Result<Observation, Error<I::Error>> {
        let boot = self.boot;
        let chip = self.chip;
        if io.boot() != boot {
            return Err(Error::Foreign);
        }
        let before =
            Observation::read(boot, chip, |register| io.read(register)).map_err(Error::Observe)?;
        if io.boot() != boot {
            return Err(Error::Foreign);
        }
        let required = before.required_halts();
        let missing = Directions {
            source: self.required.source & !required.source,
            destination: self.required.destination & !required.destination,
        };
        self.retain(required);
        if missing != Directions::default() {
            return Err(Error::Incomplete(missing));
        }
        let host = host_directions();
        verify_firmware_off(&before, host)?;
        // Reject inconsistent host acknowledgements before any write.
        for (index, engine) in (0u8..).zip(before.engines()) {
            let (space, base) = engine_base(chip, index);
            for side in [Side::Source, Side::Destination] {
                if side.pending(host, index)
                    && side.decode(side.control(*engine)) == Halt::UnexpectedAck
                {
                    return Err(Error::UnexpectedAck(Register {
                        space,
                        offset: base + side.offset(),
                    }));
                }
            }
        }

        self.prepared = true;
        Ok(before)
    }

    /// Halt every configured host direction after firmware OFF.
    ///
    /// The caller must own the original powered mapping, have received the
    /// original WLFW OFF acknowledgement, and have joined all original host
    /// producers. Serialize against firmware restart and power transitions.
    /// Firmware-owned directions must be disabled and acknowledged (or
    /// unconfigured). All host requests remain asserted, including on failure.
    ///
    /// Success completes only the powered CE portion of shutdown.
    /// It does not certify WBM/REO/TCL, interconnect drainage, or isolation.
    ///
    /// # Errors
    /// Missing register observations, firmware still active, inconsistent
    /// handshakes, write or polling failure, foreign epoch or incomplete
    /// final readback. Never release resources based on an error or this
    /// successful CE observation alone.
    // Keep the full hardware observations out of the platform owner's
    // resource-lock frame on the target kernel.
    #[inline(never)]
    pub fn after_off<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        let before = self.checked_before(io)?;
        let boot = self.boot;
        let chip = self.chip;
        let host = host_directions();
        let pending = before.unacknowledged();
        for (index, _) in (0u8..).zip(before.engines()) {
            let (space, base) = engine_base(chip, index);
            for side in [Side::Source, Side::Destination] {
                if side.pending(host, index) && side.pending(pending, index) {
                    if io.boot() != boot {
                        return Err(Error::Foreign);
                    }
                    halt_one(
                        io,
                        Register {
                            space,
                            offset: base + side.offset(),
                        },
                        side,
                    )?;
                }
            }
        }

        self.verify_held(io)
    }

    /// Recheck all original required directions without issuing any write.
    ///
    /// Call after the original host halt and again after peer operations
    /// that could invalidate it. Retain newly observed directions even on
    /// failure; only a fresh successful halt attempt can restore a lost ACK.
    ///
    /// # Errors
    /// A foreign epoch, missing/inaccessible observation, active firmware
    /// side, or any missing request/acknowledgement rejects the readback.
    #[inline(never)]
    pub fn verify_held<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        if !self.prepared {
            return Err(Error::NotPrepared);
        }
        if io.boot() != self.boot {
            return Err(Error::Foreign);
        }
        let after = Observation::read(self.boot, self.chip, |register| io.read(register))
            .map_err(Error::Observe)?;
        if io.boot() != self.boot {
            return Err(Error::Foreign);
        }
        self.retain(after.required_halts());
        verify_firmware_off(&after, host_directions())?;
        // Keep every original direction in the final check. An unexpected
        // loss of ring geometry cannot make an earlier request disappear
        // from the required acknowledgement set.
        let acknowledged = after.acknowledged();
        let pending = after.unacknowledged();
        let pending = Directions {
            source: pending.source | (self.required.source & !acknowledged.source),
            destination: pending.destination
                | (self.required.destination & !acknowledged.destination),
        };
        if pending != Directions::default() {
            return Err(Error::Incomplete(pending));
        }
        Ok(())
    }
}
