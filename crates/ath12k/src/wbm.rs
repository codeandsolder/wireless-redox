// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
//! Wi-Fi 7 WBM TX completion decoding and cookie conversion geometry.
//!
//! Layouts from `ath12k/wifi7/hal_desc.h`, `dp.h` and `hal.h`; terminal release
//! classification follows Wave 7 patch 752. Hardware-returned virtual
//! addresses are numeric identities, never dereferenced here.

use core::num::NonZeroU16;
use wireless_ieee80211::phy::Guard;

use crate::{
    cookie::{self, Cookie, Directory, Reference},
    legacy_data_bitrate,
    transport::BootIdentity,
};

/// Byte extent of a hardware TX completion.
pub const COMPLETION_BYTES: usize = 32;
/// Completion decoding failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Input does not contain a complete descriptor.
    Truncated,
}

/// Hardware block that released or reported the buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    /// Transmit queue manager.
    Tqm,
    /// Receive DMA.
    Rxdma,
    /// Receive reorder engine.
    Reo,
    /// Firmware.
    Firmware,
    /// Host software.
    Software,
    /// Unrecognized source value.
    Unknown(u8),
}

impl Source {
    const fn decode(value: u8) -> Self {
        match value {
            0 => Self::Tqm,
            1 => Self::Rxdma,
            2 => Self::Reo,
            3 => Self::Firmware,
            4 => Self::Software,
            _ => Self::Unknown(value),
        }
    }
}

/// Firmware completion or notification code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirmwareStatus {
    /// Transmission succeeded.
    Ok,
    /// Packet dropped.
    Drop,
    /// Packet lifetime expired.
    Ttl,
    /// Reinject request.
    Reinject,
    /// Inspect request.
    Inspect,
    /// Nonterminal multicast echo notification.
    MecNotify,
    /// Firmware virtual-device mismatch.
    VdevMismatch,
    /// Unrecognized firmware code.
    Unknown(u8),
}

impl FirmwareStatus {
    const fn decode(value: u8) -> Self {
        match value {
            0 => Self::Ok,
            1 => Self::Drop,
            2 => Self::Ttl,
            3 => Self::Reinject,
            4 => Self::Inspect,
            5 => Self::MecNotify,
            6 => Self::VdevMismatch,
            _ => Self::Unknown(value),
        }
    }
}

/// Terminal ownership evidence. Unknown TQM reasons still release the buffer
/// but do not describe a valid TX status (patch 752).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Release {
    /// Terminal release from the transmit queue manager.
    Tqm {
        /// Original TQM release reason.
        reason: u8,
    },
    /// Terminal firmware release.
    Firmware(FirmwareStatus),
}

impl Release {
    /// Whether the terminal result reports acknowledgment.
    #[must_use = "distinguish successful TX from a terminal drop"]
    pub const fn acknowledged(self) -> bool {
        matches!(
            self,
            Self::Tqm { reason: 0 } | Self::Firmware(FirmwareStatus::Ok)
        )
    }

    /// Whether the completion reason is suitable for reporting TX status.
    #[must_use = "a reserved TQM reason must not be reported as valid rate/status"]
    pub const fn known_status(self) -> bool {
        !matches!(self, Self::Tqm { reason: 15 })
    }
}

/// Rate evidence for one acknowledged TX frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckRate {
    /// Validated CCK or OFDM bitrate in 100-kbit/s units.
    Legacy(NonZeroU16),
    /// HE20 rate fields. TQM supplies neither NSS nor DCM.
    He20 {
        /// Observed HE modulation and coding scheme.
        mcs: u8,
        /// Observed HE guard interval.
        gi: Guard,
    },
}

/// Raw rate fields; interpretation into mac80211 rates is a separate step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rate {
    /// Hardware bandwidth selector.
    pub bandwidth: u8,
    /// Hardware packet type selector.
    pub packet_type: u8,
    /// Space-time block coding enabled.
    pub stbc: bool,
    /// Low-density parity-check coding enabled.
    pub ldpc: bool,
    /// Guard interval selector.
    pub guard_interval: u8,
    /// Modulation and coding scheme index.
    pub mcs: u8,
    /// Whether the transmission used OFDMA.
    pub ofdma: bool,
    /// Reported OFDMA tone count.
    pub tones: u16,
    /// Low 32 bits of the PPDU transmission TSF. HWSCH configuration
    /// selects capture at PPDU start or finish; this field alone does
    /// not identify the reference point.
    pub tsf: u32,
}

/// Transmit queue manager completion fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TqmStatus {
    /// Reported PPDU identifier.
    pub ppdu: u32,
    /// Transmission attempt count.
    pub transmit_count: u8,
    /// Whether the detail fields are valid.
    pub details_valid: bool,
    /// Raw acknowledgment RSSI field.
    pub ack_rssi: u8,
    /// First MSDU indication.
    pub first_msdu: bool,
    /// Last MSDU indication.
    pub last_msdu: bool,
    /// Raw notification field.
    pub notification: u8,
    /// Original 19-bit `TX_MSDU_DETAILS` buffer timestamp carried by WBM.
    /// UMCMN selects the resolution. This is not a completion-time sample.
    pub buffer_timestamp: u32,
    /// Hardware peer identifier.
    pub peer: u16,
    /// Traffic identifier.
    pub tid: u8,
    /// Rate information when hardware marks it valid.
    pub rate: Option<Rate>,
}

/// Firmware-specific completion fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FirmwareDetails {
    /// Raw reinjection reason.
    pub reinject_reason: u8,
    /// Whether the frame followed the exception path.
    pub exception_frame: bool,
    /// Raw acknowledgment RSSI from the firmware overlay.
    pub ack_rssi: u8,
    /// Hardware peer identifier.
    pub peer: u16,
}

/// A borrowed hardware entry has been copied into this small value before
/// the destination ring releases its descriptor back to the device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion {
    words: [u32; 8],
}

impl Completion {
    /// # Errors
    /// Rejects truncated entries. Any enclosing ring stride is not consumed.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let bytes = bytes
            .first_chunk::<COMPLETION_BYTES>()
            .ok_or(Error::Truncated)?;
        let mut words = [0; 8];
        for (word, chunk) in words.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*chunk);
        }
        Ok(Self { words })
    }

    /// Decode the releasing hardware block.
    #[must_use = "classify the source before resolving an owner"]
    pub const fn source(self) -> Source {
        Source::decode((self.words[2] & 7) as u8)
    }

    /// Raw source-dependent reason field.
    #[must_use = "the release/status field is source dependent"]
    pub const fn reason(self) -> u8 {
        ((self.words[2] >> 13) & 15) as u8
    }

    /// Terminal ownership evidence, if this entry releases a packet.
    #[must_use = "only terminal releases may transfer DMA ownership"]
    pub const fn release(self) -> Option<Release> {
        match self.source() {
            Source::Tqm => Some(Release::Tqm {
                reason: self.reason(),
            }),
            Source::Firmware => match FirmwareStatus::decode(self.reason()) {
                FirmwareStatus::MecNotify | FirmwareStatus::Unknown(_) => None,
                status => Some(Release::Firmware(status)),
            },
            _ => None,
        }
    }

    /// Converted identity or original hardware cookie.
    #[must_use = "choose hardware conversion or the original cookie"]
    pub const fn reference(self) -> Reference {
        if self.words[2] & (1 << 30) != 0 {
            Reference::Converted(((self.words[1] as u64) << 32) | self.words[0] as u64)
        } else {
            Reference::Unconverted(Cookie::from_field(self.words[1] >> 12))
        }
    }

    /// Separate cookie fields in the completion overlay, not the software
    /// lookup cookie. In particular do not assume they are valid in FW events.
    #[must_use = "retain split fields for diagnostics"]
    pub const fn overlay_cookie(self) -> Cookie {
        Cookie::from_field(((self.words[7] >> 20) & 255) << 12 | ((self.words[2] >> 18) & 4095))
    }

    /// Whether hardware reports an internal error.
    #[must_use = "expose hardware error separately from release classification"]
    pub const fn internal_error(self) -> bool {
        self.words[2] & (1 << 31) != 0
    }

    /// Nominal rate in 100-kbit/s units from an acknowledged legacy frame.
    /// TQM completion has no spatial-stream count for HT and newer modes.
    #[must_use = "use only a validated legacy rate from a real completion"]
    pub fn legacy_ack_bitrate(self) -> Option<NonZeroU16> {
        match self.ack_rate()? {
            AckRate::Legacy(rate) => Some(rate),
            AckRate::He20 { .. } => None,
        }
    }

    /// Rate fields observed on an acknowledged TQM release. Restrict
    /// incomplete HE observations to 20 MHz without a resource allocation.
    #[must_use = "report only the fields supplied by this completion"]
    pub fn ack_rate(self) -> Option<AckRate> {
        if self.internal_error() || self.release() != Some(Release::Tqm { reason: 0 }) {
            return None;
        }
        let status = self.tqm()?;
        if !status.details_valid {
            return None;
        }
        let rate = status.rate?;
        if rate.bandwidth != 0 || rate.ofdma {
            return None;
        }
        if rate.packet_type == 4 {
            let (mcs, gi) = crate::he_mcs_gi(rate.mcs, rate.guard_interval)?;
            return Some(AckRate::He20 { mcs, gi });
        }
        legacy_data_bitrate(rate.packet_type, rate.mcs).map(AckRate::Legacy)
    }

    /// Decode the TQM-specific overlay when applicable.
    #[must_use = "the TQM and firmware status layouts differ"]
    pub const fn tqm(self) -> Option<TqmStatus> {
        if !matches!(self.source(), Source::Tqm) {
            return None;
        }
        let info1 = self.words[3];
        let info2 = self.words[4];
        let rate = self.words[5];
        Some(TqmStatus {
            ppdu: info1 & 0x00ff_ffff,
            transmit_count: ((info1 >> 24) & 127) as u8,
            details_valid: info1 >> 31 != 0,
            ack_rssi: (info2 & 255) as u8,
            first_msdu: info2 & (1 << 8) != 0,
            last_msdu: info2 & (1 << 9) != 0,
            notification: ((info2 >> 10) & 7) as u8,
            buffer_timestamp: info2 >> 13,
            peer: (self.words[7] & 0xffff) as u16,
            tid: ((self.words[7] >> 16) & 15) as u8,
            rate: if rate & 1 == 0 {
                None
            } else {
                Some(Rate {
                    bandwidth: ((rate >> 1) & 7) as u8,
                    packet_type: ((rate >> 4) & 15) as u8,
                    stbc: rate & (1 << 8) != 0,
                    ldpc: rate & (1 << 9) != 0,
                    guard_interval: ((rate >> 10) & 3) as u8,
                    mcs: ((rate >> 12) & 15) as u8,
                    ofdma: rate & (1 << 16) != 0,
                    tones: ((rate >> 17) & 4095) as u16,
                    tsf: self.words[6],
                })
            },
        })
    }

    /// Decode the firmware-specific overlay when applicable.
    #[must_use = "firmware uses the high RSSI byte, not the TQM field"]
    pub const fn firmware(self) -> Option<FirmwareDetails> {
        if !matches!(self.source(), Source::Firmware) {
            return None;
        }
        Some(FirmwareDetails {
            reinject_reason: (self.words[3] & 15) as u8,
            exception_frame: self.words[3] & (1 << 4) != 0,
            ack_rssi: (self.words[4] >> 24) as u8,
            peer: (self.words[7] & 0xffff) as u16,
        })
    }
}

impl<P: AsRef<[cookie::ConversionPage]>> Directory<P> {
    /// Resolve only terminal completions. A nonterminal notification is not
    /// an invalid cookie, and is intentionally not looked up at all.
    ///
    /// # Errors
    /// Rejects a wrong ring epoch or a terminal completion whose cookie is not registered.
    pub fn terminal(
        &self,
        boot: BootIdentity,
        completion: Completion,
    ) -> Result<Option<Terminal>, cookie::Error> {
        if boot != self.boot() {
            return Err(cookie::Error::WrongBoot);
        }
        let Some(release) = completion.release() else {
            return Ok(None);
        };
        let cookie = self.resolve(completion.reference())?;
        Ok(Some(Terminal {
            boot,
            cookie,
            release,
            completion,
        }))
    }
}

/// Resolved terminal release; construction is restricted to the directory.
#[derive(Debug, Eq, PartialEq)]
pub struct Terminal {
    boot: BootIdentity,
    cookie: Cookie,
    release: Release,
    completion: Completion,
}

impl Terminal {
    /// Original boot epoch of the completion ring.
    #[must_use = "preserve the completion ring epoch"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Validated ownership cookie.
    #[must_use = "select the owner pool"]
    pub const fn cookie(&self) -> Cookie {
        self.cookie
    }

    /// Terminal release outcome.
    #[must_use = "report the terminal outcome"]
    pub const fn release(&self) -> Release {
        self.release
    }

    /// Original hardware completion.
    #[must_use = "retain the original status for delivery outside the pool lock"]
    pub const fn completion(&self) -> Completion {
        self.completion
    }
}

/// Ring-local diagnostics. The caller serializes the completion poll; no
/// per-packet atomic operation is needed to maintain these counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Statistics {
    /// Counts indexed by recognized completion source.
    pub sources: [u64; 5],
    /// Counts indexed by recognized TQM reason.
    pub tqm_reasons: [u64; 15],
    /// Counts indexed by recognized firmware status.
    pub firmware_statuses: [u64; 7],
    /// Entries with unknown completion source.
    pub invalid_sources: u64,
    /// Entries with reserved TQM reason.
    pub invalid_tqm_reasons: u64,
    /// Entries from sources not expected on this ring.
    pub unexpected_sources: u64,
    /// Entries with unknown firmware status.
    pub unknown_firmware_statuses: u64,
    /// Entries with the internal error indication.
    pub internal_errors: u64,
    /// Terminal release count before owner lookup.
    pub terminal: u64,
}

impl Statistics {
    /// Count a hardware entry exactly once before owner lookup.
    pub const fn observe(&mut self, completion: Completion) {
        let source = (completion.words[2] & 7) as usize;
        let reason = completion.reason() as usize;
        if source < self.sources.len() {
            self.sources[source] = self.sources[source].wrapping_add(1);
            match completion.source() {
                Source::Tqm => {
                    if reason < self.tqm_reasons.len() {
                        self.tqm_reasons[reason] = self.tqm_reasons[reason].wrapping_add(1);
                    } else {
                        self.invalid_tqm_reasons = self.invalid_tqm_reasons.wrapping_add(1);
                    }
                }
                Source::Firmware => {
                    if reason < self.firmware_statuses.len() {
                        self.firmware_statuses[reason] =
                            self.firmware_statuses[reason].wrapping_add(1);
                    } else {
                        self.unknown_firmware_statuses =
                            self.unknown_firmware_statuses.wrapping_add(1);
                    }
                }
                _ => self.unexpected_sources = self.unexpected_sources.wrapping_add(1),
            }
        } else {
            self.invalid_sources = self.invalid_sources.wrapping_add(1);
        }
        if completion.internal_error() {
            self.internal_errors = self.internal_errors.wrapping_add(1);
        }
        if completion.release().is_some() {
            self.terminal = self.terminal.wrapping_add(1);
        }
    }
}
