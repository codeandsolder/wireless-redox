// SPDX-License-Identifier: GPL-2.0-only
//! Wave 7 firmware calibration-version query and report.
//!
//! The request targets the `SoC` (PDEV zero), not the negotiated radio ID.
//! The response has neither a PDEV nor an operation cookie. Its owner must
//! issue it at most once in the original physical firmware boot.

use crate::{
    transport::{BootIdentity, ControlTicket},
    wmi::{self, Message, MessageId, Tag},
};

/// Encode the vendor host's read-only, `SoC`-wide query.
#[must_use = "publish the exact typed firmware command"]
pub const fn query() -> [u8; 12] {
    [0x2a, 0x40, 0, 0, 4, 0, 0x73, 2, 0, 0, 0, 0]
}

/// Invalid calibration-version response or correlation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed enclosing WMI message.
    Wire(wmi::Error),
    /// Message is not a calibration-version response.
    Message,
    /// Missing, repeated or incorrectly sized fixed record.
    Record,
    /// No published query owns this response, or it is a duplicate.
    Unexpected,
}

/// Status interpretation recovered from the original host event handler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// Board was not calibrated with this feature; versions are unavailable.
    NotCalibrated,
    /// Firmware reports its calibration check succeeded.
    Ok,
    /// Firmware reports its calibration check failed; retain the raw status.
    NotOk(u32),
}

/// Version and MCN fields reported by firmware, not the original file header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Versions {
    /// Firmware's current calibration metadata version.
    pub current_meta: u32,
    /// Firmware's board calibration version.
    pub board: u32,
    mcn: [u8; 19],
}

impl Versions {
    /// Original MCN text bytes, bounded to the 19 bytes written by firmware.
    /// No UTF-8 conversion or padding-dependent interpretation.
    #[must_use = "preserve firmware-provided MCN bytes"]
    pub fn mcn(&self) -> &[u8] {
        let end = self
            .mcn
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(self.mcn.len());
        &self.mcn[..end]
    }
}

/// Firmware result. A successful check is not independent RF qualification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    status: Status,
    versions: Option<Versions>,
}

impl Report {
    /// Decode the fixed Wave 7 record emitted by stock and WBE PD1/PD2.
    /// The five trailing bytes are not qualified fields and are not exposed.
    ///
    /// # Errors
    /// Rejects malformed framing, the wrong event, missing or duplicate
    /// records, or a record not matching the recovered Wave 7 extent.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let message = Message::parse(bytes).map_err(Error::Wire)?;
        if message.header.id != MessageId::CAL_VERSION_REPORT {
            return Err(Error::Message);
        }
        let mut records = message
            .tlvs
            .iter()
            .filter(|tlv| tlv.tag == Tag::CAL_VERSION_REPORT);
        let value: &[u8; 36] = records
            .next()
            .ok_or(Error::Record)?
            .value
            .try_into()
            .map_err(|_| Error::Record)?;
        if records.next().is_some() {
            return Err(Error::Record);
        }
        let (words, _) = value.as_chunks::<4>();
        let [meta, board, status, ..] = words else {
            return Err(Error::Record);
        };
        let status = match u32::from_le_bytes(*status) {
            0 => Status::NotCalibrated,
            1 => Status::Ok,
            other => Status::NotOk(other),
        };
        let versions = if status == Status::NotCalibrated {
            None
        } else {
            Some(Versions {
                current_meta: u32::from_le_bytes(*meta),
                board: u32::from_le_bytes(*board),
                mcn: value[12..31].try_into().map_err(|_| Error::Record)?,
            })
        };
        Ok(Self { status, versions })
    }

    /// Firmware's own status, without inferring an RF qualification.
    #[must_use = "distinguish unavailable and failed calibration checks"]
    pub const fn status(self) -> Status {
        self.status
    }

    /// Versions are meaningful only when firmware reports a nonzero status.
    #[must_use = "never substitute a board-file version for an unavailable report"]
    pub const fn versions(self) -> Option<Versions> {
        self.versions
    }
}

/// Report attributed to the original single `SoC` query, not an echoed PDEV.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    boot: BootIdentity,
    publication: ControlTicket,
    report: Report,
}

impl Observation {
    pub(crate) const fn new(
        boot: BootIdentity,
        publication: ControlTicket,
        report: Report,
    ) -> Self {
        Self {
            boot,
            publication,
            report,
        }
    }

    /// Physical firmware epoch owning the response.
    #[must_use = "validate the original firmware boot"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }

    /// Exact host publication that reserved the one-shot query.
    #[must_use = "retain the original query identity"]
    pub const fn publication(self) -> ControlTicket {
        self.publication
    }

    /// Original firmware report.
    #[must_use = "use the firmware report rather than the stored version"]
    pub const fn report(self) -> Report {
        self.report
    }
}

/// Read-only state of the optional query for the acknowledged firmware boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Firmware did not advertise the query service.
    NotAdvertised,
    /// Service available, but no command has been published.
    NotSent,
    /// Published once; no attributable reply yet. Does not gate radio use.
    Awaiting(ControlTicket),
    /// Exactly one response was accepted from the original WMI endpoint.
    Reported(Observation),
}

/// Exact boot-bound query disposition, minted only by the live transport.
/// A missing report is not sufficient to distinguish unsupported service,
/// unpublished request, and an outstanding published request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    boot: BootIdentity,
    state: State,
}

impl Snapshot {
    pub(crate) const fn new(boot: BootIdentity, state: State) -> Self {
        Self { boot, state }
    }

    /// Original firmware epoch, including states without a publication.
    #[must_use = "do not reuse calibration provenance across boots"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }

    /// Current disposition of the original optional query.
    #[must_use = "distinguish absence, no publication and an outstanding reply"]
    pub const fn state(self) -> State {
        self.state
    }

    /// Observations may skip intermediate states but never regress or
    /// replace the original publication. A repeated snapshot is harmless.
    pub(crate) fn follows(self, previous: Self) -> bool {
        if self.boot != previous.boot {
            return false;
        }
        if self == previous {
            return true;
        }
        match (previous.state, self.state) {
            (State::NotSent, State::Awaiting(_) | State::Reported(_)) => true,
            (State::Awaiting(ticket), State::Reported(report)) => report.publication() == ticket,
            _ => false,
        }
    }
}
