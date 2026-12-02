// SPDX-License-Identifier: GPL-2.0-only
//! IEEE 802.11 protocol-version-zero frame control and fixed MAC headers.
//!
//! Header lengths and address routing follow Linux's `ieee80211_hdrlen`,
//! `ieee80211_get_SA` and `ieee80211_get_DA` (see docs/reference.md).
//! Control and extension frame payloads have subtype-specific layouts and
//! are deliberately not interpreted as management or data headers.

use crate::{
    qos::{QosControl, Tid},
    sequence::SequenceControl,
};

/// The protocol-version-zero frame type field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameType {
    /// Management frame type.
    Management,
    /// Control frame type.
    Control,
    /// Data frame type.
    Data,
    /// Extension frame type.
    Extension,
}

/// Frame control is represented as a host-endian integer with wire bit positions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameControl(u16);

impl FrameControl {
    /// Decode the complete little-endian Frame Control field.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn from_wire(bytes: [u8; 2]) -> Self {
        Self(u16::from_le_bytes(bytes))
    }

    /// Return the original two Frame Control octets.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn to_wire(self) -> [u8; 2] {
        self.0.to_le_bytes()
    }

    /// Protocol version field.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn version(self) -> u8 {
        self.0.to_le_bytes()[0] & 3
    }

    /// Decode the two-bit frame type.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn frame_type(self) -> FrameType {
        match (self.0 >> 2) & 3 {
            0 => FrameType::Management,
            1 => FrameType::Control,
            2 => FrameType::Data,
            _ => FrameType::Extension,
        }
    }

    /// Four-bit subtype within the frame type.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn subtype(self) -> u8 {
        self.0.to_le_bytes()[0] >> 4
    }

    /// Whether the To DS bit is set.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn is_to_ds(self) -> bool {
        self.0 & 0x0100 != 0
    }

    /// Whether the From DS bit is set.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn is_from_ds(self) -> bool {
        self.0 & 0x0200 != 0
    }

    /// Whether both DS bits select a four-address header.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn four_address(self) -> bool {
        self.is_to_ds() && self.is_from_ds()
    }

    /// Whether further fragments of this frame follow.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn more_fragments(self) -> bool {
        self.0 & 0x0400 != 0
    }

    /// Whether the sender marked the frame as a retransmission.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn retry(self) -> bool {
        self.0 & 0x0800 != 0
    }

    /// Whether the protected frame indication is set.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn protected(self) -> bool {
        self.0 & 0x4000 != 0
    }

    /// Whether the Order/HT Control indication is set.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn order(self) -> bool {
        self.0 & 0x8000 != 0
    }

    /// Whether the subtype selects the data `QoS` control field.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn qos_data(self) -> bool {
        matches!(self.frame_type(), FrameType::Data) && self.subtype() & 8 != 0
    }

    /// Linux fixed header-length convention (does not include the frame body,
    /// FCS, mesh control, or variable-length control payload).
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn fixed_header_len(self) -> usize {
        match self.frame_type() {
            FrameType::Management => 24 + if self.order() { 4 } else { 0 },
            FrameType::Data => {
                let base = if self.four_address() { 30 } else { 24 };
                if self.qos_data() {
                    base + 2 + if self.order() { 4 } else { 0 }
                } else {
                    base
                }
            }
            FrameType::Control => {
                if self.subtype() & 0x0e == 0x0c {
                    10
                } else {
                    16
                }
            }
            FrameType::Extension => 4,
        }
    }
}

/// Errors encountered while validating a fixed MAC header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderError {
    /// Frame does not contain its required header fields.
    Truncated,
    /// Frame uses an unsupported protocol version.
    UnsupportedVersion(u8),
    /// Header fields contradict their frame-control layout.
    InvalidLayout,
}

/// A borrowed, length-checked version-zero MAC frame.
#[derive(Clone, Copy, Debug)]
pub struct Frame<'a> {
    control: FrameControl,
    header: &'a [u8],
    body: &'a [u8],
}

/// MAC address roles for a management or data frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Addresses {
    /// Immediate receiver address.
    pub receiver: [u8; 6],
    /// Immediate transmitter address.
    pub transmitter: [u8; 6],
    /// Final destination address after distribution-system role decoding.
    pub destination: [u8; 6],
    /// Original source address after distribution-system role decoding.
    pub source: [u8; 6],
    /// BSS identifier, absent for four-address distribution frames.
    pub bssid: Option<[u8; 6]>,
}

impl<'a> Frame<'a> {
    /// Split a frame into its checked fixed header and remaining bytes.
    ///
    /// The caller determines whether the received bytes include an FCS.
    ///
    /// # Errors
    /// Rejects truncated headers and nonzero protocol versions.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, HeaderError> {
        let control =
            FrameControl::from_wire(*bytes.first_chunk::<2>().ok_or(HeaderError::Truncated)?);
        if control.version() != 0 {
            return Err(HeaderError::UnsupportedVersion(control.version()));
        }
        let (header, body) = bytes
            .split_at_checked(control.fixed_header_len())
            .ok_or(HeaderError::Truncated)?;
        Ok(Self {
            control,
            header,
            body,
        })
    }

    /// Decoded Frame Control of this validated frame.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn control(self) -> FrameControl {
        self.control
    }

    /// Borrow the complete validated MAC header.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn header(self) -> &'a [u8] {
        self.header
    }

    /// Borrow bytes following the MAC header.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn body(self) -> &'a [u8] {
        self.body
    }

    fn address_at(self, offset: usize) -> Option<[u8; 6]> {
        self.header.get(offset..)?.first_chunk().copied()
    }

    /// Parse the three- or four-address mapping for data and management.
    /// Other frame types have different semantics.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub fn addresses(self) -> Option<Addresses> {
        let receiver = self.address_at(4)?;
        let transmitter = self.address_at(10)?;
        let third = self.address_at(16)?;
        let (destination, source, bssid) = match self.control.frame_type() {
            FrameType::Management => (receiver, transmitter, Some(third)),
            FrameType::Data => match (self.control.is_to_ds(), self.control.is_from_ds()) {
                (false, false) => (receiver, transmitter, Some(third)),
                (true, false) => (third, transmitter, Some(receiver)),
                (false, true) => (receiver, third, Some(transmitter)),
                (true, true) => (third, self.address_at(24)?, None),
            },
            _ => return None,
        };
        Some(Addresses {
            receiver,
            transmitter,
            destination,
            source,
            bssid,
        })
    }

    /// Sequence Control where the frame layout supplies it.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub fn sequence_control(self) -> Option<SequenceControl> {
        if !matches!(
            self.control.frame_type(),
            FrameType::Management | FrameType::Data
        ) {
            return None;
        }
        let bytes = self.header.get(22..)?.first_chunk().copied()?;
        Some(SequenceControl::from_wire(bytes))
    }

    /// `QoS` Control where the frame layout supplies it.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub fn qos_control(self) -> Option<QosControl> {
        if !self.control.qos_data() {
            return None;
        }
        let offset = if self.control.four_address() { 30 } else { 24 };
        let bytes = self.header.get(offset..)?.first_chunk().copied()?;
        Some(QosControl::from_wire(bytes))
    }

    /// Traffic identifier from the `QoS` Control, when present.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub fn tid(self) -> Option<Tid> {
        self.qos_control().map(QosControl::tid)
    }
}

/// Maximum fixed data-header extent: four addresses, `QoS` and HT control.
pub const MAX_DATA_HEADER_BYTES: usize = 36;

/// Fields of a native data header, in wire address order.
///
/// This is also useful when recovering a hardware-translated MSDU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataHeader {
    /// Original frame control.
    pub control: FrameControl,
    /// Duration/ID.
    pub duration: u16,
    /// Immediate receiver.
    pub receiver: [u8; 6],
    /// Immediate transmitter.
    pub transmitter: [u8; 6],
    /// Third address, whose role depends on the DS bits.
    pub third: [u8; 6],
    /// Fourth address, exactly when both DS bits are set.
    pub fourth: Option<[u8; 6]>,
    /// Original sequence and fragment control.
    pub sequence: SequenceControl,
    /// `QoS` control, exactly when the subtype has it.
    pub qos: Option<QosControl>,
    /// HT control, exactly when `QoS` and Order select it.
    pub ht: Option<u32>,
}

impl DataHeader {
    /// Encode the checked fixed data header, without modifying its body.
    ///
    /// # Errors
    /// Invalid version, non-data control, inconsistent optional fields or
    /// insufficient output space. Invalid input leaves the output untouched.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, HeaderError> {
        let control = self.control;
        if control.version() != 0 {
            return Err(HeaderError::UnsupportedVersion(control.version()));
        }
        if control.frame_type() != FrameType::Data
            || self.fourth.is_some() != control.four_address()
            || self.qos.is_some() != control.qos_data()
            || self.ht.is_some() != (control.qos_data() && control.order())
        {
            return Err(HeaderError::InvalidLayout);
        }
        let length = control.fixed_header_len();
        let header = output.get_mut(..length).ok_or(HeaderError::Truncated)?;
        header[..2].copy_from_slice(&control.to_wire());
        header[2..4].copy_from_slice(&self.duration.to_le_bytes());
        header[4..10].copy_from_slice(&self.receiver);
        header[10..16].copy_from_slice(&self.transmitter);
        header[16..22].copy_from_slice(&self.third);
        header[22..24].copy_from_slice(&self.sequence.to_wire());
        let mut offset = 24;
        if let Some(address) = self.fourth {
            header[offset..offset + 6].copy_from_slice(&address);
            offset += 6;
        }
        if let Some(qos) = self.qos {
            header[offset..offset + 2].copy_from_slice(&qos.to_wire());
            offset += 2;
        }
        if let Some(ht) = self.ht {
            header[offset..offset + 4].copy_from_slice(&ht.to_le_bytes());
        }
        Ok(length)
    }
}
