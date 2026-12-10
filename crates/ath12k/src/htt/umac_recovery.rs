// SPDX-License-Identifier: GPL-2.0-only
//! WBE1.4 IPQ5332/QCN6432 UMAC recovery mailbox wire contract.
//!
//! The firmware transfers the entire mailbox using its own DMA path.
//! Recovery completion is not an interconnect drain. The platform must
//! retain the original coherent allocation for the firmware incarnation.

use crate::{srng_hw::DmaRegion, transport::BootIdentity};

/// Exact length of the HTT host-to-target setup message.
pub const SETUP_BYTES: usize = 20;
/// Exact firmware DMA transfer extent.
pub const MAILBOX_BYTES: usize = 12;
const MAILBOX_WIRE_BYTES: u32 = 12;
/// Firmware-checked mailbox signature.
pub const MAGIC: u32 = 0xdead_beef;
/// Firmware-to-host request word offset.
pub const REQUEST_OFFSET: u32 = 4;
/// Host-to-firmware acknowledgement word offset.
pub const ACK_OFFSET: u32 = 8;

/// Invalid setup geometry, sample, or acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Mailbox must be an aligned, nonzero 12-byte device-visible extent.
    Geometry,
    /// Notification data would index outside the representable interrupt mask.
    MsiData,
    /// Mailbox does not have the exact wire extent.
    Extent,
    /// Firmware magic assertion would fail.
    Magic,
    /// Observation does not belong to this original boot and allocation.
    Ownership,
    /// Mailbox does not contain exactly the requested stage and no acknowledgement.
    NotPending,
}

/// Recovery setup bound to the original firmware boot and mailbox region.
///
/// MSI data must be resolved from the actual interrupt route, not a Linux
/// IRQ number. QCN6432 shifts a 32-bit mask by data + 1 and indexes a
/// register array with the same data. The bound is necessary but does not
/// qualify that physical route. IPQ5332 does not consume this word.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Setup {
    boot: BootIdentity,
    region: DmaRegion,
    msi_data: u32,
}

impl Setup {
    /// Prepare a setup description for the original coherent allocation.
    ///
    /// # Errors
    /// The mailbox must be nonzero, word-aligned, and exactly 12 bytes.
    /// The notification data must be representable by the QCN6432 mask.
    pub const fn new(boot: BootIdentity, region: DmaRegion, msi_data: u32) -> Result<Self, Error> {
        if region.address() == 0
            || !region.address().is_multiple_of(4)
            || region.bytes() != MAILBOX_WIRE_BYTES
        {
            return Err(Error::Geometry);
        }
        if msi_data > 30 {
            return Err(Error::MsiData);
        }
        Ok(Self {
            boot,
            region,
            msi_data,
        })
    }

    /// Original coherent storage that must remain owned after setup.
    #[must_use = "retain the original recovery mailbox"]
    pub const fn region(self) -> DmaRegion {
        self.region
    }

    /// Original firmware incarnation.
    #[must_use = "match the original firmware incarnation"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }

    /// Encode the five original setup words.
    #[must_use = "submit only after retaining the mailbox and resolving the interrupt route"]
    pub fn encode(self) -> [u8; SETUP_BYTES] {
        let address = self.region.address().to_le_bytes();
        let mut bytes = [0; SETUP_BYTES];
        bytes[..4].copy_from_slice(&0x21_u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.msi_data.to_le_bytes());
        bytes[8..12].copy_from_slice(&(MAILBOX_WIRE_BYTES).to_le_bytes());
        bytes[12..].copy_from_slice(&address);
        bytes
    }

    /// Decode a copy of the original coherent mailbox, after platform DMA
    /// read ordering. This is not an atomic DMA witness.
    ///
    /// # Errors
    /// Rejects mismatched boot or allocation, malformed extent, or bad magic.
    pub fn observe(
        self,
        boot: BootIdentity,
        region: DmaRegion,
        bytes: &[u8],
    ) -> Result<Observation, Error> {
        if boot != self.boot || region != self.region {
            return Err(Error::Ownership);
        }
        let words: &[u8; MAILBOX_BYTES] = bytes.try_into().map_err(|_| Error::Extent)?;
        let (magic, tail) = words.split_first_chunk::<4>().ok_or(Error::Extent)?;
        let (request, ack) = tail.split_first_chunk::<4>().ok_or(Error::Extent)?;
        if u32::from_le_bytes(*magic) != MAGIC {
            return Err(Error::Magic);
        }
        Ok(Observation {
            setup: self,
            request: u32::from_le_bytes(*request),
            ack: u32::from_le_bytes(ack.try_into().map_err(|_| Error::Extent)?),
        })
    }
}

/// Three handshake stages named by the exact firmware timeout assertions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Stage {
    /// Host must quiesce its data path before reset.
    PreReset = 1,
    /// Host must participate in post-reset start.
    PostResetStart = 2,
    /// Host must participate in post-reset completion.
    PostResetComplete = 4,
}

/// Interpretation of one sample; other notification bits are preserved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// No request or acknowledgement remains visible.
    Idle,
    /// Exactly one named firmware request is pending.
    Pending(Stage),
    /// Host acknowledgement remains visible and the request is clear.
    AwaitingFirmware(Stage),
    /// Other combinations require explicit handling; do not acknowledge them.
    Other,
}

/// Boot- and allocation-qualified raw snapshot, not an atomic DMA witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    setup: Setup,
    request: u32,
    ack: u32,
}

const fn stage(mask: u32) -> Option<Stage> {
    match mask {
        1 => Some(Stage::PreReset),
        2 => Some(Stage::PostResetStart),
        4 => Some(Stage::PostResetComplete),
        _ => None,
    }
}

impl Observation {
    /// Raw target-to-host request mask.
    #[must_use = "preserve all firmware notification bits"]
    pub const fn request(self) -> u32 {
        self.request
    }

    /// Raw host-to-target acknowledgement mask.
    #[must_use = "check the original acknowledgement word"]
    pub const fn ack(self) -> u32 {
        self.ack
    }

    /// Classify only unambiguous single-stage exchanges.
    #[must_use = "distinguish pending, acknowledged and unrelated states"]
    pub const fn state(self) -> State {
        match (self.request, self.ack) {
            (0, 0) => State::Idle,
            (request, 0) => match stage(request) {
                Some(stage) => State::Pending(stage),
                None => State::Other,
            },
            (0, ack) => match stage(ack) {
                Some(stage) => State::AwaitingFirmware(stage),
                None => State::Other,
            },
            _ => State::Other,
        }
    }

    /// Describe the host acknowledgement after the named host operation.
    /// The live mailbox must be revalidated and the acknowledgement word
    /// published before clearing the request word, with DMA ordering.
    /// Firmware checks its acknowledgement bit and a clear request, then
    /// clears the acknowledgement itself.
    ///
    /// # Errors
    /// Rejects another owner or a mixed or wrong-stage sample.
    pub fn acknowledgement(self, setup: Setup, completed: Stage) -> Result<Acknowledgement, Error> {
        if self.setup != setup {
            return Err(Error::Ownership);
        }
        if self.state() != State::Pending(completed) {
            return Err(Error::NotPending);
        }
        Ok(Acknowledgement {
            setup,
            stage: completed,
        })
    }
}

/// Write description for a single qualified pending stage.
/// Not a completion token or a DMA-fence witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Acknowledgement {
    setup: Setup,
    stage: Stage,
}

impl Acknowledgement {
    /// Original setup whose mailbox must still be retained.
    #[must_use = "validate the live owner before publishing"]
    pub const fn setup(self) -> Setup {
        self.setup
    }

    /// First write: host-to-firmware acknowledgement at `ACK_OFFSET`.
    #[must_use = "publish the named acknowledgement before clearing the request"]
    pub const fn ack_word(self) -> [u8; 4] {
        (self.stage as u32).to_le_bytes()
    }

    /// Second write, after the DMA write barrier: clear `REQUEST_OFFSET`.
    /// Never overwrite the signature or the entire mailbox.
    #[must_use = "clear the request after publishing the acknowledgement"]
    pub const fn request_word(self) -> [u8; 4] {
        [0; 4]
    }
}

/// Initial mailbox bytes, to be written before firmware setup.
#[must_use = "initialize the original coherent mailbox before firmware setup"]
pub const fn initial_mailbox() -> [u8; MAILBOX_BYTES] {
    let [a, b, c, d] = MAGIC.to_le_bytes();
    [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0]
}
