// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2023 MediaTek Inc.
// Wire fields: mt76_connac3_mac.h; mt7925_mac_fill_rx in mt7925/mac.c.
//! Checked Connac3 receive metadata and payload geometry, independent of skb.
use crate::rx::{self, PacketKind};
use wireless_ieee80211::scatter::Cursor;
use wireless_ieee80211::{
    channel::{Band, Channel},
    frame::FrameControl,
};

/// Receive descriptor or payload is malformed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Descriptor, group or payload is truncated.
    Truncated,
    /// Packet is not an ordinary receive frame.
    PacketType,
    /// Hardware reported an invalid frame or translation/cipher mismatch.
    Hardware,
    /// Unsupported or inconsistent optional group layout.
    Groups,
    /// Invalid PHY mode, rate, or bandwidth.
    Rate,
    /// Invalid channel encoding.
    Channel,
    /// Station/BSS context required to recover a translated fragment is unavailable.
    Context,
    /// Hardware security metadata cannot describe the required IV.
    Security,
}

impl From<wireless_ieee80211::scatter::Error> for Error {
    fn from(_: wireless_ieee80211::scatter::Error) -> Self {
        Self::Truncated
    }
}

/// Receive PHY format. Preserve the exact HE/EHT subtype.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Legacy CCK.
    Cck,
    /// Legacy OFDM.
    Ofdm,
    /// HT mixed format.
    Ht,
    /// HT greenfield.
    HtGreenfield,
    /// VHT.
    Vht,
    /// HE single-user.
    HeSu,
    /// HE extended-range single-user.
    HeExtended,
    /// HE trigger-based.
    HeTrigger,
    /// HE multi-user.
    HeMu,
    /// EHT single-user.
    EhtSu,
    /// EHT trigger-based.
    EhtTrigger,
    /// EHT multi-user.
    EhtMu,
}

impl Mode {
    pub(crate) const fn decode(value: u8) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::Cck),
            1 => Ok(Self::Ofdm),
            2 => Ok(Self::Ht),
            3 => Ok(Self::HtGreenfield),
            4 => Ok(Self::Vht),
            8 => Ok(Self::HeSu),
            9 => Ok(Self::HeExtended),
            10 => Ok(Self::HeTrigger),
            11 => Ok(Self::HeMu),
            13 => Ok(Self::EhtSu),
            14 => Ok(Self::EhtTrigger),
            15 => Ok(Self::EhtMu),
            _ => Err(Error::Rate),
        }
    }
}

/// Bandwidth as encoded by the primary RX vector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Width {
    /// 20 MHz.
    Mhz20,
    /// 40 MHz.
    Mhz40,
    /// 80 MHz.
    Mhz80,
    /// 160 MHz.
    Mhz160,
    /// 320 MHz (both wire encodings).
    Mhz320,
    /// HE extended-range 106-tone allocation.
    HeRu106,
}

impl Width {
    pub(crate) const fn decode(value: u8) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::Mhz20),
            1 => Ok(Self::Mhz40),
            2 => Ok(Self::Mhz80),
            3 => Ok(Self::Mhz160),
            4 | 5 => Ok(Self::Mhz320),
            _ => Err(Error::Rate),
        }
    }
}

const fn bits(word: u32, shift: u32, mask: u32) -> u8 {
    // All callers select fields <= 8 bits.
    ((word >> shift) & mask).to_le_bytes()[0]
}

/// Decoded P-RXV. Legacy rates retain the hardware index, allowing the
/// shared MAC owner to resolve its negotiated band-specific rate table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Phy {
    /// Exact PHY format.
    pub mode: Mode,
    /// Raw rate code or decoded MCS.
    pub rate: u8,
    /// Number of space-time streams as encoded by hardware.
    pub streams: u8,
    /// Channel width or resource-unit indication.
    pub width: Width,
    /// Raw guard interval encoding (3 is reserved for HE/EHT).
    pub gi: u8,
    /// Space-time block coding count.
    pub stbc: u8,
    /// Raw DCM flag.
    pub dcm: bool,
    /// Four antenna RCPI values in half-dB units relative to -110 dBm.
    pub rcpi: [u8; 4],
    /// Original primary vector for monitor/radiotap interpretation.
    pub raw: [u32; 4],
}

impl Phy {
    /// Decode the four-word primary vector.
    ///
    /// # Errors
    /// Reserved PHY mode, impossible HT/VHT rate or unsupported bandwidth.
    pub fn decode(raw: [u32; 4]) -> Result<Self, Error> {
        let [v0, _, v2, v3] = raw;
        let mode = Mode::decode(bits(v2, 11, 0xf))?;
        let index = bits(v0, 0, 0x7f);
        let rate = match mode {
            Mode::Ht | Mode::HtGreenfield if index > 31 => return Err(Error::Rate),
            Mode::Vht if index > 11 => return Err(Error::Rate),
            Mode::HeSu
            | Mode::HeExtended
            | Mode::HeTrigger
            | Mode::HeMu
            | Mode::EhtSu
            | Mode::EhtTrigger
            | Mode::EhtMu => index & 0xf,
            _ => index,
        };
        let mut width = Width::decode(bits(v2, 0, 7))?;
        // mt76 uses a bit test, not an equality test, in this branch.
        // Preserve the actual extended-range indication only for HE ER SU.
        if width == Width::Mhz40 && mode == Mode::HeExtended && index & 0x20 != 0 {
            width = Width::HeRu106;
        }
        Ok(Self {
            mode,
            rate,
            streams: bits(v0, 7, 0xf) + 1,
            width,
            gi: bits(v2, 3, 3),
            stbc: bits(v2, 9, 3),
            dcm: v2 & (1 << 5) != 0,
            rcpi: v3.to_le_bytes(),
            raw,
        })
    }

    /// Convert one raw RCPI sample to integral dBm using mt76's convention.
    #[must_use = "use the signal estimate for the selected antenna"]
    pub fn signal_dbm(rcpi: u8) -> i16 {
        (i16::from(rcpi) - 220) / 2
    }
}

/// Group 4's original MAC header metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MacHeader {
    /// Original native frame control.
    pub control: FrameControl,
    /// Original sequence-control field.
    pub sequence: u16,
    /// Original QoS-control field.
    pub qos: u16,
    /// HT control word.
    pub ht: u32,
}

/// Hardware payload format and A-MSDU chain position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Aggregate {
    /// Ordinary frame.
    None,
    /// First subframe.
    First,
    /// Middle subframe.
    Middle,
    /// Last subframe.
    Last,
}

/// Hardware security state; do not infer successful authentication from
/// the mere presence of a cipher ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Security {
    /// Hardware cipher ID.
    pub cipher: u8,
    /// Key index.
    pub key: u8,
    /// Hardware reports successful cipher processing (CM/CLM clear).
    pub decrypted: bool,
    /// ICV/MIC error: monitor-only delivery.
    pub icv_error: bool,
    /// TKIP MIC failure.
    pub tkip_mic_error: bool,
    /// Six-byte packet number in mt76 receive-status order when present.
    pub pn: Option<[u8; 6]>,
}

/// Required payload normalization before passing to the MAC owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Payload {
    /// Native 802.11 frame. Optional two-byte padding follows the MAC header.
    Native {
        /// Offset of the internal pad relative to the payload start.
        pad: Option<usize>,
        /// CCMP IV must be reconstructed for a fragmented decrypted frame.
        ccmp_iv: bool,
    },
    /// Translated Ethernet frame. Optional two-byte extra length field.
    Ethernet {
        /// Offset of the extra length field for VLAN translation failure.
        pad: Option<usize>,
    },
    /// Translated first fragment needs reverse header translation using
    /// station and BSS context; not safe to deliver directly as Ethernet.
    ReverseTranslation {
        /// Restore the stripped extended IV after reconstructing the MAC header.
        ccmp_iv: bool,
    },
}

/// Complete validated receive descriptor and exact original payload span.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata {
    /// Device RXD's declared byte count, retained independently of DMA extent.
    pub wire_bytes: u16,
    /// Original station index.
    pub wlan: u16,
    /// Hardware band index.
    pub band_index: u8,
    /// Channel decoded from the firmware numbering convention.
    pub channel: Channel,
    /// Original address-type field.
    pub address_type: u8,
    /// Cipher state and packet number.
    pub security: Security,
    /// Raw base descriptor, including FCS and checksum flags.
    pub raw: [u32; 8],
    /// Original MAC header from optional group 4.
    pub header: Option<MacHeader>,
    /// Group 2 timestamp.
    pub timestamp: Option<u32>,
    /// Primary RX vector.
    pub phy: Option<Phy>,
    /// Complete group 5 vector, for HE/EHT monitor metadata.
    pub channel_vector: Option<[u32; 24]>,
    /// A-MSDU position.
    pub aggregate: Aggregate,
    /// Required payload normalization.
    pub payload: Payload,
    /// Offset of first payload byte in the original DMA chain.
    pub offset: usize,
    /// Actual synchronized payload bytes before normalization.
    pub length: usize,
}

impl Metadata {
    /// Original RX-vector sequence (RXD3 bits 0..7), not the WLAN index.
    /// This eight-bit value wraps and is not a session or exchange identity.
    /// In particular, do not assume equality with a separate location-report
    /// selector; that relationship must be qualified for the hardware path.
    #[must_use = "retain the original receive-vector sequence for correlation"]
    pub const fn rx_vector_sequence(&self) -> u8 {
        self.raw[3].to_le_bytes()[0]
    }

    /// Hardware marked the receive FCS invalid.
    #[must_use = "preserve FCS errors for monitor-only handling"]
    pub const fn fcs_error(&self) -> bool {
        self.raw[3] & (1 << 24) != 0
    }

    /// Hardware unicast-to-me address classification.
    #[must_use = "resolve the correct station/BSS context"]
    pub const fn unicast(&self) -> bool {
        self.address_type == 1
    }

    /// Timestamp is valid and frame belongs to an A-MPDU.
    #[must_use = "group subframes using the original timestamp"]
    pub const fn ampdu(&self) -> bool {
        self.timestamp.is_some() && self.raw[2] & (1 << 30) == 0
    }

    /// Both checksum fields and the WFDMA completion info indicate success.
    #[must_use = "do not trust a failed hardware checksum"]
    pub const fn checksum_valid(&self, info: u32) -> bool {
        self.raw[3] & (3 << 26) == 3 << 26 && info & 0xd == 0
    }

    /// Interpret the firmware channel code, without granting regulatory permission.
    ///
    /// # Errors
    /// Invalid channel number.
    pub fn channel_from_code(code: u8) -> Result<Channel, Error> {
        let code = u16::from(code);
        let (band, number) = if code > 180 {
            (Band::Ghz6, (code - 181) * 4 + 1)
        } else if code > 14 {
            (Band::Ghz5, code)
        } else {
            (Band::Ghz2, code)
        };
        let channel = Channel { band, number };
        channel.frequency_khz().ok_or(Error::Channel)?;
        Ok(channel)
    }
}

fn payload<'a>(
    mut cursor: Cursor<'a, impl Iterator<Item = &'a [u8]>>,
    translated: bool,
    translation_error: bool,
    header: Option<MacHeader>,
    aggregate: Aggregate,
    ccmp_iv: bool,
    length: usize,
) -> Result<Payload, Error> {
    Ok(if translated {
        if length < 14 {
            return Err(Error::Truncated);
        }
        if header.is_some_and(|header| header.control.more_fragments()) {
            Payload::ReverseTranslation { ccmp_iv }
        } else {
            cursor.skip(12)?;
            let ethertype = u16::from_be_bytes(cursor.read()?);
            let pad = if translation_error && ethertype == 0x8100 {
                if length < 20 {
                    return Err(Error::Truncated);
                }
                Some(16)
            } else {
                None
            };
            Payload::Ethernet { pad }
        }
    } else {
        let fc = FrameControl::from_wire(cursor.read()?);
        let header_len = fc.fixed_header_len();
        let pad = (aggregate != Aggregate::None).then_some(header_len);
        if fc.version() != 0 || length < header_len + if pad.is_some() { 2 } else { 0 } {
            return Err(Error::Truncated);
        }
        Payload::Native { pad, ccmp_iv }
    })
}

fn fragmented_payload(
    translated: bool,
    two: u32,
    header: Option<MacHeader>,
    decrypted: bool,
    cipher: u8,
    pn: Option<[u8; 6]>,
) -> Result<bool, Error> {
    let ccmp_iv = decrypted && matches!(cipher, 4 | 9 | 10) && two & (1 << 27) != 0;
    if ccmp_iv && pn.is_none() {
        return Err(Error::Security);
    }
    // Translation can recover only fragment zero, which contains LLC
    // encapsulation. Do not silently classify a fragmented packet with
    // missing/inconsistent group 4 metadata as ordinary Ethernet.
    if translated
        && (header.is_some_and(|header| header.sequence & 0xf != 0)
            || two & (1 << 27) != 0
                && !header.is_some_and(|header| header.control.more_fragments()))
    {
        return Err(Error::Hardware);
    }
    Ok(ccmp_iv)
}

/// Parse all optional groups and validate the native/translated payload
/// geometry before exposing metadata. No frame payload is copied.
///
/// # Errors
/// Truncated groups/padding/header, invalid hardware flags, rate or channel.
pub fn parse<'a, I: Iterator<Item = &'a [u8]> + Clone>(fragments: I) -> Result<Metadata, Error> {
    let mut cursor = Cursor::new(fragments);
    let raw = cursor.words::<8>()?;
    let [first, one, two, three, four, ..] = raw;
    if rx::classify(first) != PacketKind::Normal {
        return Err(Error::PacketType);
    }
    let translated = two & (1 << 7) != 0;
    if two & ((1 << 23) | (1 << 24)) != 0 || translated && one & (1 << 23) != 0 {
        return Err(Error::Hardware);
    }
    let cipher = bits(two, 16, 0x1f);
    let decrypted = cipher != 0 && one & ((1 << 23) | (1 << 24)) == 0;
    let header = if one & (1 << 19) != 0 {
        let [v0, _, v2, v3] = cursor.words::<4>()?;
        let bytes = v0.to_le_bytes();
        let sequence = v2.to_le_bytes();
        Some(MacHeader {
            control: FrameControl::from_wire([bytes[0], bytes[1]]),
            sequence: u16::from_le_bytes([sequence[0], sequence[1]]),
            qos: u16::from_le_bytes([sequence[2], sequence[3]]),
            ht: v3,
        })
    } else {
        None
    };
    let pn = if one & (1 << 16) != 0 {
        let group = cursor.read::<16>()?;
        if decrypted && matches!(cipher, 2 | 3 | 4 | 9 | 10 | 11 | 12) {
            Some([group[5], group[4], group[3], group[2], group[1], group[0]])
        } else {
            None
        }
    } else {
        None
    };
    let timestamp = if one & (1 << 17) != 0 {
        let group = cursor.words::<4>()?;
        Some(group[0])
    } else {
        None
    };
    let phy = if one & (1 << 18) != 0 {
        Some(Phy::decode(cursor.words()?)?)
    } else {
        None
    };
    let channel_vector = if one & (1 << 20) != 0 {
        if phy.is_none() {
            return Err(Error::Groups);
        }
        Some(cursor.words::<24>()?)
    } else {
        None
    };
    let aggregate = match four & 3 {
        0 => Aggregate::None,
        1 => Aggregate::Last,
        2 => Aggregate::Middle,
        _ => Aggregate::First,
    };
    cursor.skip(usize::from(bits(two, 13, 7)) * 2)?;
    let offset = cursor.offset();
    let length = cursor.clone().remaining()?;
    let ccmp_iv = fragmented_payload(translated, two, header, decrypted, cipher, pn)?;
    let payload = payload(
        cursor,
        translated,
        two & (1 << 25) != 0,
        header,
        aggregate,
        ccmp_iv,
        length,
    )?;
    Ok(Metadata {
        wire_bytes: u16::from_le_bytes([first.to_le_bytes()[0], first.to_le_bytes()[1]]),
        wlan: (one & 0x0fff) as u16,
        band_index: bits(one, 27, 3),
        channel: Metadata::channel_from_code(bits(three, 8, 0xff))?,
        address_type: bits(three, 16, 3),
        security: Security {
            cipher,
            key: bits(one, 21, 3),
            decrypted,
            icv_error: one & (1 << 25) != 0,
            tkip_mic_error: one & (1 << 26) != 0,
            pn,
        },
        raw,
        header,
        timestamp,
        phy,
        channel_vector,
        aggregate,
        payload,
        offset,
        length,
    })
}
