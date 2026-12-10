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
    #[must_use]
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
    #[must_use]
    pub const fn delayed_ba(self) -> bool {
        self.flags & (1 << 14) != 0
    }

    /// Firmware reports a multicast transmission.
    #[must_use]
    pub const fn multicast(self) -> bool {
        self.flags & 1 != 0
    }

    /// Original scheduler-attempted MPDUs, not necessarily actual OTA attempts.
    #[must_use]
    pub const fn scheduled_mpdus(self) -> u16 {
        ((self.flags >> 1) & 0x1ff) as u16
    }

    /// Data-frame reference only for a delayed-BA BAR (control subtype 8).
    /// The returned identifier still needs physical/peer/occurrence validation.
    #[must_use]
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
    #[must_use]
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
    #[must_use]
    pub const fn self_schedule(self) -> u16 {
        (self.self_schedule_debug & 0xffff) as u16
    }

    /// PHY PPDU duration, separate from CTS-to-self.
    #[must_use]
    pub const fn ppdu_us(self) -> u16 {
        (self.tx_durations >> 16) as u16
    }

    /// Reported response duration.
    #[must_use]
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
    #[must_use]
    pub const fn schedule(self) -> Schedule {
        Schedule {
            id: (self.schedule_word & 0xffff) as u16,
            ring: ((self.schedule_word >> 16) & 31) as u8,
        }
    }

    /// Optional original NSTR station selector, not a peer incarnation.
    #[must_use]
    pub const fn nstr_station(self) -> Option<u16> {
        if self.flags & (1 << 27) == 0 {
            None
        } else {
            Some(((self.flags >> 15) & 0x3ff) as u16)
        }
    }

    /// Reported PHY PPDU duration in microseconds.
    #[must_use]
    pub const fn ppdu_us(self) -> u16 {
        (self.tx_durations >> 16) as u16
    }

    /// Original response duration.
    #[must_use]
    pub const fn response_us(self) -> u16 {
        (self.response_durations & 0xffff) as u16
    }
}
