// SPDX-License-Identifier: GPL-2.0-only
//! Full-width Wave 7 TX monitor FES metadata and HTT configuration.
//!
//! The target's TX monitor DMA ownership is separate from RX monitor and
//! normal TX completion. These codecs neither publish a ring nor authorize
//! RF operation. Power values are digital reports, not calibrated EIRP.

/// Original DMA buffer ownership and retirement.
pub mod owner;
/// Seeded raw status windows and explicitly qualified extent decoding.
pub mod status;

use crate::htt::{Direction, RingId, Route};
use core::num::NonZeroU16;

/// HTT TX-monitor configuration message length, including all word masks.
pub const CONFIG_BYTES: usize = 52;

/// Invalid routing, buffer geometry or status record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Configuration does not address a TX-monitor destination ring.
    Route,
    /// Buffer cannot contain the largest selected full-width record.
    Buffer,
    /// Incomplete 64-bit TLV header.
    Header,
    /// Incomplete TLV value or alignment padding.
    Extent,
    /// Known TLV does not match the selected uncompacted hardware layout.
    Length(u16),
}

/// Metadata-only filter with full-width TX FES status and PHY power fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Filter {
    /// Stop global TX monitor capture, with no selected records.
    Disabled,
    /// FES setup, start, PPDU start, end and PHY descriptor.
    PowerEvidence,
}

/// Configuration for an already provisioned TX monitor destination.
///
/// The caller retains independent DMA ownership and performs ordered
/// publication and shutdown. An encoded disable is not a DMA fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    /// Physical firmware destination-ring route.
    pub route: Route,
    /// Original DMA buffer extent, in bytes.
    pub buffer_bytes: NonZeroU16,
    /// Capture selection.
    pub filter: Filter,
}

impl Config {
    /// Encode HTT H2T 0x1b with packet capture and compaction disabled.
    ///
    /// # Errors
    /// Rejects wrong direction/ring/PDEV or insufficient aligned capacity.
    pub fn encode(self) -> Result<[u8; CONFIG_BYTES], Error> {
        if self.route.id != RingId::TxMonitorHostDestination
            || self.route.direction != Direction::HardwareToSoftware
            || !(1..=3).contains(&self.route.pdev)
        {
            return Err(Error::Route);
        }
        let size = self.buffer_bytes.get();
        if !(96..=4088).contains(&size) || !size.is_multiple_of(8) {
            return Err(Error::Buffer);
        }
        // HTT filter positions are distinct from the HAL TLV tag numbers.
        let mut words = [0_u32; CONFIG_BYTES / 4];
        words[0] = 0x1b | (u32::from(self.route.pdev) << 8) | (10 << 16);
        words[1] = u32::from(size);
        if self.filter == Filter::PowerEvidence {
            words[0] |= 1 << 26;
            words[3] = 1; // TX_FES_SETUP
            // START, END, START_PPDU, MACTX_PHY_DESC.
            words[4] = 0x0800_0038;
            // Keep the entire setup and end records, even on targets
            // that consult the masks with word compaction disabled.
            words[7] = 0xff;
            words[11] = 0xffff;
        }
        let mut bytes = [0; CONFIG_BYTES];
        for (dst, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        Ok(bytes)
    }
}

/// Full-width hardware TLV tags common to IPQ5332 and QCN6432.
pub mod tag {
    /// Original MAC-to-PHY descriptor.
    pub const PHY_DESC: u16 = 72;
    /// Original downstream FES setup.
    pub const FES_SETUP: u16 = 157;
    /// Upstream FES start.
    pub const FES_START: u16 = 182;
    /// Upstream FES terminal status.
    pub const FES_END: u16 = 185;
    /// Upstream PPDU start with coexistence grant.
    pub const PPDU_START: u16 = 237;
    /// Embedded packet buffer reference, not metadata-only evidence.
    pub const PACKET_REFERENCE: u16 = 442;
}

/// One original little-endian 64-bit TX monitor TLV.
///
/// Unlike the RX monitor stream, there is no RX `PPDU_END` classification
/// exception. Unknown tags retain their original bytes for other consumers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tlv<'a> {
    header: u64,
    value: &'a [u8],
}

impl<'a> Tlv<'a> {
    /// Split one complete aligned record from a CPU-owned status extent.
    ///
    /// # Errors
    /// Rejects a short header, truncated value or absent alignment padding.
    pub fn split(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let (header, tail) = bytes.split_first_chunk::<8>().ok_or(Error::Header)?;
        let header = u64::from_le_bytes(*header);
        let len = ((header >> 10) & 0xfff) as usize;
        let value = tail.get(..len).ok_or(Error::Extent)?;
        let rest = tail.get(len.next_multiple_of(8)..).ok_or(Error::Extent)?;
        Ok((Self { header, value }, rest))
    }

    /// Entire original hardware header.
    #[must_use = "retain original hardware header bits"]
    pub const fn header(self) -> u64 {
        self.header
    }

    /// Numeric hardware tag, not the HTT filter bit.
    #[must_use = "dispatch the exact original HAL tag"]
    pub const fn tag(self) -> u16 {
        ((self.header >> 1) & 0x1ff) as u16
    }

    /// Original six-bit hardware user index.
    #[must_use = "preserve the original hardware user index"]
    pub const fn user(self) -> u8 {
        ((self.header >> 26) & 0x3f) as u8
    }

    /// Original value excluding alignment padding.
    #[must_use = "use only the checked TLV payload extent"]
    pub const fn value(self) -> &'a [u8] {
        self.value
    }

    /// Decode a known full-width record, preserving other TLVs.
    ///
    /// # Errors
    /// A known tag with the wrong full-width length is not accepted.
    pub fn decode(self) -> Result<Record<'a>, Error> {
        fn exact<const N: usize>(tlv: Tlv<'_>) -> Result<&[u8; N], Error> {
            tlv.value.try_into().map_err(|_| Error::Length(tlv.tag()))
        }
        Ok(match self.tag() {
            tag::FES_SETUP => Record::Setup(Setup(exact(self)?)),
            tag::PHY_DESC => Record::Phy(Phy(exact(self)?)),
            tag::FES_START => Record::Start(Start(exact(self)?)),
            tag::PPDU_START => Record::Ppdu(Ppdu(exact(self)?)),
            tag::FES_END => Record::End(End(exact(self)?)),
            tag::PACKET_REFERENCE => Record::Packet(PacketReference(exact(self)?)),
            _ => Record::Other(self),
        })
    }
}

/// Supported TX monitor status records. Each view borrows the raw payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Record<'a> {
    /// Original downstream schedule setup.
    Setup(Setup<'a>),
    /// Original upstream schedule start.
    Start(Start<'a>),
    /// A PPDU start, not necessarily the only PPDU in this FES.
    Ppdu(Ppdu<'a>),
    /// MAC-to-PHY descriptor containing programmed digital power.
    Phy(Phy<'a>),
    /// Terminal FES status; schedule identity is provided by its DMA owner.
    End(End<'a>),
    /// An unexpected packet-buffer reference in metadata-only capture.
    /// The original owner must account for it; it cannot be ignored.
    Packet(PacketReference<'a>),
    /// Other original TLV, with no invented interpretation.
    Other(Tlv<'a>),
}

/// Original scheduler ID and scheduler command-ring selector.
///
/// These are not globally unique across devices or epochs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Schedule {
    /// Raw 32-bit schedule ID.
    pub id: u32,
    /// Hardware command-ring ID.
    pub ring: u8,
}

const fn schedule(a: u8, b: u8, c: u8, d: u8, ring: u8) -> Schedule {
    Schedule {
        id: u32::from_le_bytes([a, b, c, d]),
        ring: ring & 0x1f,
    }
}

/// OBSS-PD opportunity classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Obss {
    /// Spatial reuse group member.
    Srg,
    /// Outside the spatial reuse group.
    NonSrg,
}

/// Reported scheduler reuse and power-mode status.
///
/// Preserve SRP and OBSS-PD independently: neither flag proves the actual
/// received BSS identity, applied threshold, RF power or policy admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reuse {
    /// Alternate rather than primary/default transmit power selected.
    pub alternate_power: bool,
    /// Static two-power mode status.
    pub static_two_power: bool,
    /// OBSS-PD class, only meaningful when the OBSS-PD status flag is set.
    pub obss: Option<Obss>,
    /// SRP-based transmit initiation status.
    pub srp: bool,
}

const fn reuse(bits: u8) -> Reuse {
    Reuse {
        alternate_power: bits & 1 != 0,
        static_two_power: bits & 2 != 0,
        obss: if bits & 16 == 0 {
            None
        } else if bits & 4 == 0 {
            Some(Obss::Srg)
        } else {
            Some(Obss::NonSrg)
        },
        srp: bits & 8 != 0,
    }
}

/// Signed hardware power in quarter-dBm units, not an RF measurement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Power(i8);

impl Power {
    /// Original signed quarter-dBm field.
    #[must_use = "retain the original signed digital power"]
    pub const fn quarter_dbm(self) -> i8 {
        self.0
    }

    /// Exact conversion to signed mBm without floating point.
    #[must_use = "use the exact signed power conversion, not an RF measurement"]
    pub const fn mbm(self) -> i16 {
        self.0 as i16 * 25
    }
}

/// Power fields for shared and unshared antenna paths.
///
/// These fields are neither a per-chain vector nor a total EIRP estimate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerPair {
    /// Shared-antenna field.
    pub shared: Power,
    /// Unshared-antenna field.
    pub unshared: Power,
}

const fn power_pair(shared: u8, unshared: u8) -> PowerPair {
    PowerPair {
        shared: Power(i8::from_ne_bytes([shared])),
        unshared: Power(i8::from_ne_bytes([unshared])),
    }
}

/// Original 40-byte FES setup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Setup<'a>(&'a [u8; 40]);

impl<'a> Setup<'a> {
    /// Original full payload.
    #[must_use = "retain the entire original wire record"]
    pub const fn raw(self) -> &'a [u8; 40] {
        self.0
    }
    /// Schedule identity.
    #[must_use = "correlate the original scheduler identity"]
    pub const fn schedule(self) -> Schedule {
        schedule(self.0[0], self.0[1], self.0[2], self.0[3], self.0[6])
    }
    /// Reported reuse state at setup, not an observed transmit outcome.
    #[must_use = "distinguish the reported spatial reuse class from applied policy"]
    pub const fn reuse(self) -> Reuse {
        reuse(self.0[5] >> 2)
    }
}

/// Original 16-byte FES start.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Start<'a>(&'a [u8; 16]);

impl<'a> Start<'a> {
    /// Original full payload.
    #[must_use = "retain the entire original wire record"]
    pub const fn raw(self) -> &'a [u8; 16] {
        self.0
    }
    /// Schedule identity.
    #[must_use = "correlate the original scheduler identity"]
    pub const fn schedule(self) -> Schedule {
        schedule(self.0[0], self.0[1], self.0[2], self.0[3], self.0[6])
    }
    /// Raw scheduler transmit-start reason.
    #[must_use = "retain the original scheduler start reason"]
    pub const fn reason(self) -> u8 {
        self.0[5] & 7
    }
}

/// Original 16-byte PPDU start status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ppdu<'a>(&'a [u8; 16]);

impl<'a> Ppdu<'a> {
    /// Original full payload.
    #[must_use = "retain the entire original wire record"]
    pub const fn raw(self) -> &'a [u8; 16] {
        self.0
    }
    /// Raw hardware PPDU timestamp; no clock-domain conversion is assumed.
    #[must_use = "preserve the original unconverted hardware timestamp"]
    pub const fn timestamp(self) -> u64 {
        u64::from_le_bytes([
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7],
        ])
    }
    /// Coexistence-granted power, not a measured TX result.
    #[must_use = "distinguish coexistence grant from commanded or measured power"]
    pub const fn granted_power(self) -> PowerPair {
        power_pair(self.0[12], self.0[13])
    }
    /// Raw subband mask.
    #[must_use = "retain the original subband selection"]
    pub const fn subbands(self) -> u16 {
        u16::from_le_bytes([self.0[8], self.0[9]])
    }
    /// Coexistence-granted antenna mask.
    #[must_use = "retain the actual coexistence antenna selection"]
    pub const fn antennas(self) -> u8 {
        (self.0[10] >> 7) | (self.0[11] << 1)
    }
    /// Raw coexistence-granted bandwidth code.
    #[must_use = "retain the raw coexistence bandwidth code"]
    pub const fn bandwidth(self) -> u8 {
        (self.0[10] >> 4) & 7
    }
    /// Coexistence selected alternate parameters.
    #[must_use = "distinguish the alternate coexistence grant"]
    pub const fn alternate_grant(self) -> bool {
        self.0[14] & 0x80 != 0
    }
}

/// Original 88-byte FES terminal status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct End<'a>(&'a [u8; 88]);

impl<'a> End<'a> {
    /// Original full payload.
    #[must_use = "retain the entire original wire record"]
    pub const fn raw(self) -> &'a [u8; 88] {
        self.0
    }
    /// Raw global exchange result (not per-user or per-packet completion).
    #[must_use = "retain the global FES result without inferring packet delivery"]
    pub const fn result(self) -> u8 {
        (self.0[1] >> 5) | ((self.0[2] & 1) << 3)
    }
    /// Whether the exchange sent only null delimiters.
    #[must_use = "do not infer payload transmission from null-only exchange"]
    pub const fn only_null_delimiters(self) -> bool {
        self.0[7] & 0x80 != 0
    }
    /// Whether PHY TX packet-end data is valid.
    #[must_use = "validate PHY-end fields before using them"]
    pub const fn phy_end_valid(self) -> bool {
        self.0[7] & 8 != 0
    }
    /// Whether PHY abort-request information is valid.
    #[must_use = "validate PHY abort information before using it"]
    pub const fn phy_abort_valid(self) -> bool {
        self.0[7] & 16 != 0
    }
    /// Original PHY microcode software-info bits, only with their valid flag.
    #[must_use = "do not interpret an invalid PHY-end report"]
    pub const fn phy_info(self) -> Option<u64> {
        let info = [
            self.0[48], self.0[49], self.0[50], self.0[51], self.0[52], self.0[53], self.0[54],
            self.0[55],
        ];
        if self.phy_end_valid() {
            Some(u64::from_le_bytes(info))
        } else {
            None
        }
    }
    /// Raw start/end frame timestamps in the original hardware clock.
    #[must_use = "retain original frame timestamps without guessing the clock domain"]
    pub const fn timestamps(self) -> (u32, u32) {
        (
            u32::from_le_bytes([self.0[8], self.0[9], self.0[10], self.0[11]]),
            u32::from_le_bytes([self.0[12], self.0[13], self.0[14], self.0[15]]),
        )
    }
    /// Reported reuse state at the terminal status.
    #[must_use = "distinguish the reported spatial reuse class from applied policy"]
    pub const fn reuse(self) -> Reuse {
        reuse((self.0[62] >> 5) | (self.0[63] << 3))
    }
    /// Digital TX power copied from `PCU_PPDU_SETUP_END`, not RF measurement.
    #[must_use = "distinguish commanded from granted or measured power"]
    pub const fn commanded_power(self) -> PowerPair {
        power_pair(self.0[78], self.0[79])
    }
}

/// Original 16-byte MAC-to-PHY descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Phy<'a>(&'a [u8; 16]);

impl<'a> Phy<'a> {
    /// Original full payload.
    #[must_use = "retain the entire original wire record"]
    pub const fn raw(self) -> &'a [u8; 16] {
        self.0
    }
    /// Power programmed in the descriptor; not the granted or measured power.
    #[must_use = "retain programmed descriptor power separately from measured power"]
    pub const fn programmed_power(self) -> PowerPair {
        power_pair(
            (self.0[5] >> 1) | (self.0[6] << 7),
            (self.0[6] >> 1) | (self.0[7] << 7),
        )
    }
    /// TPC requested a measurement latch for closed-loop adjustment.
    /// This does not indicate that a measurement result was returned.
    #[must_use = "distinguish measurement request from measurement result"]
    pub const fn measurement_latch(self) -> bool {
        self.0[7] & 2 != 0
    }
}

/// Original full-width `MON_BUFFER_ADDR` record. A reference is not
/// authority to release or access a packet; the actual TX-monitor DMA
/// owner must resolve its original cookie and mapped extent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketReference<'a>(&'a [u8; 16]);

impl<'a> PacketReference<'a> {
    /// Entire original reference, including reserved and padding bits.
    #[must_use = "retain the original packet reference for diagnosis"]
    pub const fn raw(self) -> &'a [u8; 16] {
        self.0
    }

    /// The original full-width cookie, never a dereferenceable address.
    #[must_use = "resolve the original TX monitor buffer owner"]
    pub const fn cookie(self) -> u64 {
        u64::from_le_bytes([
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7],
        ])
    }

    /// Hardware DMA length in bytes (12-bit field stores length minus one).
    /// Still requires validation against the original mapped buffer extent.
    #[must_use = "validate the reported length against the original mapping"]
    pub const fn dma_bytes(self) -> u16 {
        u16::from_le_bytes([self.0[8], self.0[9] & 15]) + 1
    }

    /// More packet bytes follow in a separate buffer.
    #[must_use = "do not mistake an incomplete packet for a complete one"]
    pub const fn continuation(self) -> bool {
        self.0[10] & 1 != 0
    }

    /// Hardware marked this reference as part of a truncated MPDU.
    #[must_use = "retain the original truncation indication"]
    pub const fn truncated(self) -> bool {
        self.0[10] & 2 != 0
    }

    /// Reserved or alignment padding bits are nonzero. Retain the raw
    /// cookie for diagnosis, but do not grant any buffer-access authority.
    #[must_use = "reject malformed packet metadata without losing the cookie"]
    pub const fn has_reserved_bits(self) -> bool {
        self.0[9] & 0xf0 != 0
            || self.0[10] & 0xfc != 0
            || self.0[11] != 0
            || u32::from_le_bytes([self.0[12], self.0[13], self.0[14], self.0[15]]) != 0
    }
}

/// Identity namespace of a TX-monitor window.
///
/// A response's PHY PPDU ID is not a scheduler ID, even when their numeric
/// values coincide. Both are scoped to the original device and ring owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowId {
    /// Initiator: schedule ID from `TX_FES_SETUP`.
    Initiator(u32),
    /// Responder: PHY PPDU ID from `RX_RESPONSE_REQUIRED_INFO`.
    Response(u32),
}

/// Why the original monitor status buffer ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndReason {
    /// Status buffer filled; another buffer may follow.
    Full,
    /// Hardware flush.
    Flush,
    /// Terminal FES or response status observed.
    Terminal,
    /// Hardware reported truncation.
    Truncated,
}

/// Original destination ring entry, retaining all hardware bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Destination([u8; 16]);

/// Distinct data and loss completions on the same destination ring.
///
/// A loss notification has no buffer cookie and must never retire a
/// buffer. Neither variant supplies a new DMA owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    /// A status buffer.
    Buffer {
        /// Full original software cookie, not a dereferenceable address.
        cookie: u64,
        /// Original twelve-bit `END_OFFSET` field; see qualification record.
        /// Not a validated CPU-visible byte extent.
        end_offset: u16,
        /// Original hardware termination reason.
        reason: EndReason,
    },
    /// Backpressure loss notification.
    Drop {
        /// Number of dropped PPDUs, saturates at 1023.
        ppdus: u16,
        /// Number of MPDUs lost in the first affected PPDU.
        mpdus: u16,
        /// Number of global/per-user TLVs lost in that PPDU.
        tlvs: u16,
        /// Terminal marker seen for a partially dropped window, valid only
        /// when an MPDU or TLV was lost.
        terminal_seen: Option<bool>,
    },
}

impl Destination {
    /// Interpret one original fixed-width little-endian ring entry.
    #[must_use = "retain the original destination ring record"]
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Complete original ring entry.
    #[must_use = "retain the entire original wire record"]
    pub const fn raw(self) -> [u8; 16] {
        self.0
    }

    /// Original initiator or response identity, without namespace aliasing.
    #[must_use = "keep scheduler and response identity namespaces distinct"]
    pub const fn window(self) -> WindowId {
        let id = u32::from_le_bytes([self.0[8], self.0[9], self.0[10], self.0[11]]);
        if self.0[14] & 4 != 0 {
            WindowId::Initiator(id)
        } else {
            WindowId::Response(id)
        }
    }

    /// Original hardware ring identifier (debug field).
    #[must_use = "retain the original hardware ring selector"]
    pub const fn ring(self) -> u8 {
        (self.0[14] >> 4) | (self.0[15] << 4)
    }

    /// Four-bit producer loop counter, not a monotonic ownership epoch.
    #[must_use = "retain raw loop count without treating it as an epoch"]
    pub const fn loops(self) -> u8 {
        self.0[15] >> 4
    }

    /// Decode the original completion without fabricating a buffer owner.
    #[must_use = "do not alias loss records with original buffer owners"]
    pub const fn completion(self) -> Completion {
        let [a, b, c, d, _, _, _, _, _, _, _, _, lo, hi, flags, _] = self.0;
        if flags & 8 != 0 {
            let ppdus = u16::from_le_bytes([a, b & 3]);
            let mpdus = u16::from_le_bytes([(b >> 2) | (c << 6), (c >> 2) & 3]);
            let tlvs = u16::from_le_bytes([(c >> 4) | (d << 4), (d >> 4) & 3]);
            Completion::Drop {
                ppdus,
                mpdus,
                tlvs,
                terminal_seen: if mpdus != 0 || tlvs != 0 {
                    Some(d & 0x40 != 0)
                } else {
                    None
                },
            }
        } else {
            Completion::Buffer {
                cookie: u64::from_le_bytes([
                    a, b, c, d, self.0[4], self.0[5], self.0[6], self.0[7],
                ]),
                end_offset: u16::from_le_bytes([lo, hi & 0xf]),
                reason: match flags & 3 {
                    0 => EndReason::Full,
                    1 => EndReason::Flush,
                    2 => EndReason::Terminal,
                    _ => EndReason::Truncated,
                },
            }
        }
    }
}
