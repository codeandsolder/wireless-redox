// SPDX-License-Identifier: GPL-2.0-only
//! Extended WBE producer records observed on both Wave7 physical members.
//!
//! Layouts cross-checked against the archived Qualcomm 2024
//! `htt_ppdu_stats.h` and original captures. MLO scheduling coordinates are
//! not PPDU identities, peer identities, or terminal accounting receipts.

use super::{Error, PeerTid, word};

/// Extended common timing. FES and actual PHY transmit airtime are distinct;
/// neither is automatically per-user airtime in MU or multi-link operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timing {
    /// Time spent waiting for CCA, in microseconds.
    pub cca_wait_us: u32,
    /// Time spent waiting for receive traffic, in microseconds.
    pub rx_wait_us: u32,
    /// Enqueue-to-transmit-completion interval, in microseconds.
    pub tx_completion_us: u32,
    /// Duration of the actual transmitted PPDU, without response time.
    pub phy_tx_us: u16,
    /// Original upper flags of the PHY transmit-duration word.
    pub phy_flags: u16,
    /// Upper half of the firmware PPDU start timestamp.
    pub start_high: u32,
}

impl Timing {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let phy = word(bytes, 48)?;
        Ok(Self {
            cca_wait_us: word(bytes, 36)?,
            rx_wait_us: word(bytes, 40)?,
            tx_completion_us: word(bytes, 44)?,
            phy_tx_us: (phy & 0xffff) as u16,
            phy_flags: (phy >> 16) as u16,
            start_high: word(bytes, 52)?,
        })
    }

    /// The producer's full 64-bit PPDU start timestamp; its clock domain is
    /// still local to the physical member, not the host capture clock.
    #[must_use = "the reconstructed timestamp identifies the original local clock observation"]
    pub const fn start(self, low: u32) -> u64 {
        (self.start_high as u64) << 32 | low as u64
    }
}

/// Extended user common prefix, including explicit TID and deferred-BA metadata.
/// Original buffer-address and cookie fields are not packet ownership tokens.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserCommon {
    /// Wire peer and traffic selector.
    pub user: PeerTid,
    /// Original firmware VDEV.
    pub vdev: u8,
    /// Raw multicast, attempts, bandwidth, delayed BA and sequence flags.
    pub flags: u32,
    /// IEEE 802.11 frame control.
    pub frame_control: u16,
    /// Original QoS-control word.
    pub qos_control: u16,
    /// Original data-frame PPDU reference word. Only valid for qualified
    /// delayed-BA/BAR cases, not a general-purpose correlation key.
    pub data_ppdu_raw: u32,
}

impl UserCommon {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let first = word(bytes, 0)?;
        let frame = word(bytes, 8)?;
        Ok(Self {
            user: PeerTid {
                peer: (first >> 16) as u16,
                tid: (first & 255) as u8,
            },
            vdev: ((first >> 8) & 255) as u8,
            flags: word(bytes, 4)?,
            frame_control: (frame & 0xffff) as u16,
            qos_control: (frame >> 16) as u16,
            data_ppdu_raw: word(bytes, 32)?,
        })
    }

    /// Firmware marks delayed block acknowledgement, not completion.
    #[must_use = "delayed acknowledgement is a reported flag, not an ownership transition"]
    pub const fn delayed_ba(self) -> bool {
        self.flags & (1 << 14) != 0
    }

    /// Firmware reports a multicast transmission.
    #[must_use = "the multicast flag must be consumed to classify the transmission"]
    pub const fn multicast(self) -> bool {
        self.flags & 1 != 0
    }

    /// Original scheduler-attempted MPDUs, not necessarily actual OTA attempts.
    #[must_use = "the scheduler count must be consumed separately from actual transmission attempts"]
    pub const fn scheduled_mpdus(self) -> u16 {
        ((self.flags >> 1) & 0x1ff) as u16
    }

    /// Data-frame reference only for a delayed-BA BAR (control subtype 8).
    /// The returned identifier still needs physical/peer/occurrence validation.
    #[must_use = "the optional data reference requires independent identity validation"]
    pub const fn delayed_data_ppdu(self) -> Option<u32> {
        if self.delayed_ba() && self.frame_control & 0x00fc == 0x0084 {
            Some(self.data_ppdu_raw)
        } else {
            None
        }
    }
}

/// Scheduler coordinates, not firmware PPDU numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Schedule {
    /// Raw scheduler-local command identifier.
    pub id: u16,
    /// Raw command ring selector.
    pub ring: u8,
}

/// MLO transmit-response record, tag 19. Durations are in microseconds.
/// Neither partner validity nor a response reason authorizes TX retirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MloResponse {
    /// Original response reason, timing changes and partner validity flags.
    pub flags: u32,
    /// Original schedule ID / TX-RX overlap word.
    pub partner_overlap: u32,
    /// CTS-to-self and PPDU duration word.
    pub tx_durations: u32,
    /// Response and response-to-response duration word.
    pub response_durations: u32,
    /// Self-link schedule ID and HLS branch code.
    pub self_schedule_debug: u32,
    /// HLS decision debug information.
    pub debug: u32,
}

impl MloResponse {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            flags: word(bytes, 0)?,
            partner_overlap: word(bytes, 4)?,
            tx_durations: word(bytes, 8)?,
            response_durations: word(bytes, 12)?,
            self_schedule_debug: word(bytes, 16)?,
            debug: word(bytes, 20)?,
        })
    }

    /// Optional partner-link selector and scheduler coordinates.
    #[must_use = "the optional partner coordinates must be consumed to correlate the report"]
    pub const fn partner(self) -> Option<(u8, Schedule)> {
        if self.flags & (1 << 19) == 0 {
            return None;
        }
        Some((
            ((self.flags >> 20) & 7) as u8,
            Schedule {
                id: (self.partner_overlap & 0xffff) as u16,
                ring: ((self.flags >> 23) & 31) as u8,
            },
        ))
    }

    /// Raw self-link schedule ID.
    #[must_use = "the scheduler-local identifier is returned without changing state"]
    pub const fn self_schedule(self) -> u16 {
        (self.self_schedule_debug & 0xffff) as u16
    }

    /// PHY PPDU duration, separate from CTS-to-self.
    #[must_use = "the reported PPDU duration is needed for timing analysis"]
    pub const fn ppdu_us(self) -> u16 {
        (self.tx_durations >> 16) as u16
    }

    /// Reported response duration.
    #[must_use = "the reported response duration is needed for timing analysis"]
    pub const fn response_us(self) -> u16 {
        (self.response_durations & 0xffff) as u16
    }
}

/// MLO transmit-notification record, tag 20. A single outer PPDU ID may
/// carry multiple distinct notifications; never collapse by that ID alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MloNotification {
    /// Original reason, user count, synchronization and validity flags.
    pub flags: u32,
    /// PDG and MLO PPDU duration adjustments, in microseconds.
    pub adjustments: u32,
    /// Response and response-to-response duration word.
    pub response_durations: u32,
    /// Original schedule ID, command ring and reserved bits.
    pub schedule_word: u32,
    /// Original MLO reference timestamp in microseconds.
    pub reference_us: u32,
    /// CTS-to-self and PPDU duration word.
    pub tx_durations: u32,
}

impl MloNotification {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            flags: word(bytes, 0)?,
            adjustments: word(bytes, 4)?,
            response_durations: word(bytes, 8)?,
            schedule_word: word(bytes, 12)?,
            reference_us: word(bytes, 16)?,
            tx_durations: word(bytes, 20)?,
        })
    }

    /// Scheduler-local coordinates; do not interpret as a masked PPDU ID.
    #[must_use = "the original scheduler coordinates must be retained for correlation"]
    pub const fn schedule(self) -> Schedule {
        Schedule {
            id: (self.schedule_word & 0xffff) as u16,
            ring: ((self.schedule_word >> 16) & 31) as u8,
        }
    }

    /// Optional original NSTR station selector, not a peer incarnation.
    #[must_use = "the optional selector is not a validated peer identity"]
    pub const fn nstr_station(self) -> Option<u16> {
        if self.flags & (1 << 27) == 0 {
            None
        } else {
            Some(((self.flags >> 15) & 0x3ff) as u16)
        }
    }

    /// Reported PHY PPDU duration in microseconds.
    #[must_use = "the reported PPDU duration is needed for timing analysis"]
    pub const fn ppdu_us(self) -> u16 {
        (self.tx_durations >> 16) as u16
    }

    /// Original response duration.
    #[must_use = "the reported response duration is needed for timing analysis"]
    pub const fn response_us(self) -> u16 {
        (self.response_durations & 0xffff) as u16
    }
}

/// Failure to represent a reported rate in the shared PHY namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RateError {
    /// This projection is specific to the WBE producer layout.
    Profile,
    /// Unrecognized PHY family or legacy/MCS code.
    Encoding,
    /// Invalid reported spatial stream count.
    Streams,
    /// Indexed RU size is not legal for the reported PHY or width.
    Allocation,
}

use core::num::NonZeroU32;
use wireless_ieee80211::phy::Ru as PhyRu;
use wireless_mac80211::rate_quality::{Allocation, Format, Index, Mode, Phy, Rate};

fn legacy(code: u8, phy: Phy) -> Result<(Index, Option<Format>), RateError> {
    // Original ath12k hardware rate-code order, not an ordered bitrate index.
    let (bitrate, format) = match phy {
        Phy::Ofdm => (
            [480, 240, 120, 60, 540, 360, 180, 90]
                .get(usize::from(code))
                .copied(),
            None,
        ),
        Phy::Dsss => (
            [110, 55, 20, 10, 110, 55, 20]
                .get(usize::from(code))
                .copied(),
            Some(if code < 4 {
                Format::LegacyLong
            } else {
                Format::LegacyShort
            }),
        ),
        _ => return Err(RateError::Encoding),
    };
    Ok((
        Index::Legacy(
            bitrate
                .and_then(NonZeroU32::new)
                .ok_or(RateError::Encoding)?,
        ),
        format,
    ))
}

fn indexed_ru(size: u16) -> Option<PhyRu> {
    // Qualcomm HTT_PPDU_STATS_RU_SIZE, not nl80211's enumeration.
    [
        PhyRu::R26,
        PhyRu::R52,
        PhyRu::R52Plus26,
        PhyRu::R106,
        PhyRu::R106Plus26,
        PhyRu::R242,
        PhyRu::R484,
        PhyRu::R484Plus242,
        PhyRu::R996,
        PhyRu::R996Plus484,
        PhyRu::R996Plus484Plus242,
        PhyRu::Two996,
        PhyRu::Two996Plus484,
        PhyRu::Three996,
        PhyRu::Three996Plus484,
        PhyRu::Four996,
    ]
    .get(usize::from(size))
    .copied()
}

impl super::UserRate {
    /// Project WBE's explicit rate fields into the shared measurement key.
    ///
    /// The vendor bandwidth enum distinguishes dynamic widths from explicit
    /// 320 MHz. An unqualified range, raw puncture pattern or unknown GI
    /// stays absent rather than being converted to a guessed allocation.
    /// This projects a reported rate only, not a measured outcome, PHY
    /// legality, host rate-control authority or an accounting receipt.
    ///
    /// # Errors
    /// Unsupported profile, PHY/index, stream count or inconsistent
    /// indexed allocation.
    pub fn quality_rate(self) -> Result<Rate, RateError> {
        if self.profile != super::Profile::Wave7Wbe {
            return Err(RateError::Profile);
        }
        let raw = self.rate;
        let phy = match raw.preamble() {
            0 => Phy::Ofdm,
            1 => Phy::Dsss,
            2 => Phy::Ht,
            3 => Phy::Vht,
            4 => Phy::He,
            5 => Phy::Eht,
            _ => return Err(RateError::Encoding),
        };
        let legacy_phy = matches!(phy, Phy::Ofdm | Phy::Dsss);
        let streams = raw.nss();
        if streams > 8 || (legacy_phy && streams != 1) {
            return Err(RateError::Streams);
        }
        let mode = match self.ppdu_type() {
            0 => Some(Mode::Su),
            1 => Some(Mode::MuMimo),
            2 => Some(Mode::Ofdma),
            3 => Some(Mode::Combined),
            // These include AP-generated trigger frames, not necessarily
            // trigger-based data PPDUs. Preserve raw context independently.
            _ => None,
        };
        let (index, format) = if legacy_phy {
            legacy(raw.mcs(), phy)?
        } else {
            let format = match (phy, mode) {
                (Phy::Vht, _) => Some(Format::Vht),
                (Phy::He, Some(Mode::Su)) if raw.extended_range() => Some(Format::HeExtended),
                (Phy::He, Some(Mode::Su)) => Some(Format::HeSu),
                (Phy::He, Some(Mode::MuMimo | Mode::Ofdma | Mode::Combined)) => Some(Format::HeMu),
                (Phy::Eht, Some(Mode::Su | Mode::MuMimo | Mode::Ofdma | Mode::Combined)) => {
                    Some(Format::EhtMu)
                }
                _ => None,
            };
            (Index::Mcs(raw.mcs()), format)
        };
        let width_mhz = NonZeroU32::new(match raw.bandwidth() {
            0 => 5,
            1 => 10,
            2 => 20,
            3 => 40,
            4 => 80,
            5 => 160,
            8 => 320,
            _ => 0,
        });
        let gi_ns = NonZeroU32::new(match (phy, raw.gi()) {
            (Phy::Ht | Phy::Vht | Phy::He | Phy::Eht, 0) => 800,
            (Phy::Ht | Phy::Vht, 1) => 400,
            (Phy::He | Phy::Eht, 2) => 1600,
            (Phy::He | Phy::Eht, 3) => 3200,
            _ => 0,
        });
        let allocation = if matches!(mode, Some(Mode::Ofdma | Mode::Combined))
            && self.ru_encoding() == Some(1)
        {
            let ru = indexed_ru(self.ru.start).ok_or(RateError::Allocation)?;
            if width_mhz
                .is_some_and(|width| width.get() < ru.minimum_bandwidth().subchannels() * 20)
            {
                return Err(RateError::Allocation);
            }
            Some(Allocation::Ru(ru))
        } else {
            None
        };
        let result = Rate {
            format,
            phy,
            index,
            nss: NonZeroU32::new(u32::from(streams)),
            gi_ns,
            width_mhz,
            allocation,
            mode,
            ldpc: (!legacy_phy).then_some(raw.ldpc()),
            stbc: (!legacy_phy).then_some(raw.stbc()),
            dcm: matches!(phy, Phy::He | Phy::Eht).then_some(raw.dcm()),
            beamformed: if legacy_phy {
                None
            } else {
                match raw.txbf() {
                    0 => Some(false),
                    1 | 2 => Some(true),
                    _ => None,
                }
            },
        };
        if !result.valid() {
            return Err(RateError::Encoding);
        }
        Ok(result)
    }
}
