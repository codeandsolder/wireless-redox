// SPDX-License-Identifier: GPL-2.0-only
//! Exact original netlink extended ACK text and generated policy identity.

use core::{fmt, num::NonZeroU32};

/// Linux `NETLINK_MAX_FMTMSG_LEN`, including the terminating NUL.
pub const ACK_TEXT_LEN: usize = 80;

/// An original family policy entry, identified without retaining a kernel
/// pointer or rewalking the request. Zero is reserved for absent policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyRef(NonZeroU32);

impl PolicyRef {
    pub(super) const fn new(table: u16, attribute: u16) -> Option<Self> {
        match NonZeroU32::new(((table as u32) << 16) | attribute as u32) {
            Some(id) if table != 0 => Some(Self(id)),
            _ => None,
        }
    }

    /// Stable generated table/entry identity for the kernel adapter.
    #[must_use = "locate the original static policy descriptor"]
    pub const fn wire(self) -> u32 {
        self.0.get()
    }
}

/// Extended ACK message semantics. Absence of a message is represented by
/// `Option::None`, not an invented error string. Dynamic values come from the
/// already-checked attribute payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Diagnostic {
    /// Reserved generic netlink header field is not zero.
    Reserved,
    /// Unsupported netlink flag combination.
    Flags,
    /// Unknown attribute ID.
    Unknown,
    /// Attribute has no input policy.
    Unspecified,
    /// Attribute length does not match the policy.
    Length,
    /// Required `NLA_F_NESTED` flag is absent.
    NestedMissing,
    /// Unexpected `NLA_F_NESTED` flag.
    NestedUnexpected,
    /// Attribute fails general policy validation.
    Policy,
    /// Integer is outside the permitted range.
    IntegerRange,
    /// Binary attribute size is outside the permitted range.
    BinaryRange,
    /// Malformed information elements.
    InformationElements,
    /// Malformed beacon head.
    BeaconHead,
    /// NAN cluster ID has incorrect length.
    ClusterLength,
    /// NAN cluster ID has incorrect prefix.
    ClusterPrefix,
    /// NAN Availability is shorter than its three-byte header.
    AvailabilityShort(u16),
    /// NAN Availability has an unexpected attribute ID.
    AvailabilityId(u8),
    /// NAN Availability declared and actual payload lengths differ.
    AvailabilityLength(u16, u16),
    /// ULW header has insufficient remaining bytes.
    UlwHeader(u16),
    /// ULW has an unexpected attribute ID.
    UlwId(u8),
    /// ULW declared length is not one of the four original lengths.
    UlwLength(u16),
    /// ULW declared length exceeds remaining bytes.
    UlwTruncated(u16, u16),
    /// Positive bytes remain after the last well-formed attribute.
    Trailing,
    /// Nested array entry cannot contain an attribute header.
    ArrayEntry,
    /// Maximum policy recursion depth exceeded.
    Recursion,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Reserved => f.write_str("genlmsghdr.reserved field is not 0"),
            Self::Flags => f.write_str("ambiguous or reserved bits set in nlmsg_flags"),
            Self::Unknown => f.write_str("Unknown attribute type"),
            Self::Unspecified => f.write_str("Unsupported attribute"),
            Self::Length => f.write_str("invalid attribute length"),
            Self::NestedMissing => f.write_str("NLA_F_NESTED is missing"),
            Self::NestedUnexpected => f.write_str("NLA_F_NESTED not expected"),
            Self::Policy => f.write_str("Attribute failed policy validation"),
            Self::IntegerRange => f.write_str("integer out of range"),
            Self::BinaryRange => f.write_str("binary attribute size out of range"),
            Self::InformationElements => f.write_str("malformed information elements"),
            Self::BeaconHead => f.write_str("malformed beacon head"),
            Self::ClusterLength => f.write_str("bad cluster id length"),
            Self::ClusterPrefix => f.write_str("invalid cluster id prefix"),
            Self::AvailabilityShort(n) => write!(
                f,
                "NAN Availability: Too short (need at least 3 bytes, have {n})"
            ),
            Self::AvailabilityId(id) => write!(
                f,
                "NAN Availability: Invalid Attribute ID 0x{id:02x} (expected 0x12)"
            ),
            Self::AvailabilityLength(declared, actual) => write!(
                f,
                "NAN Availability: Length field ({declared}) doesn't match data length ({actual})"
            ),
            Self::UlwHeader(n) => write!(f, "ULW: Incomplete header (need 3 bytes, have {n})"),
            Self::UlwId(id) => write!(f, "ULW: Invalid Attribute ID 0x{id:02x} (expected 0x17)"),
            Self::UlwLength(n) => write!(f, "ULW: Invalid length {n} (must be 16, 18, 21, or 23)"),
            Self::UlwTruncated(declared, remaining) => write!(
                f,
                "ULW: Length field ({declared}) exceeds remaining data ({remaining})"
            ),
            Self::Trailing => f.write_str("bytes leftover after parsing attributes"),
            Self::ArrayEntry => f.write_str("Array element too short"),
            Self::Recursion => f.write_str("allowed policy recursion depth exceeded"),
        }
    }
}

/// Fixed-size, NUL-terminated wire diagnostic. All source messages and
/// formatting arguments are ASCII. The writer deliberately matches the
/// truncation of the kernel's `NETLINK_MAX_FMTMSG_LEN` buffer.
#[derive(Debug)]
pub struct AckText {
    bytes: [u8; ACK_TEXT_LEN],
    len: usize,
}

impl fmt::Write for AckText {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let n = text.len().min(ACK_TEXT_LEN - 1 - self.len);
        self.bytes[self.len..self.len + n].copy_from_slice(&text.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

impl AckText {
    /// Complete message as bytes, excluding its NUL terminator.
    #[must_use = "compare or send the exact wire diagnostic"]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Fixed-size backing storage with its NUL terminator and zero padding.
    #[must_use = "pass the bounded message to the kernel ABI bridge"]
    pub const fn nul_terminated(&self) -> &[u8; ACK_TEXT_LEN] {
        &self.bytes
    }
}

impl Diagnostic {
    /// Format once into the exact bounded Linux ACK message representation.
    #[must_use = "retain the original diagnostic text"]
    pub fn text(self) -> AckText {
        let mut text = AckText {
            bytes: [0; ACK_TEXT_LEN],
            len: 0,
        };
        // This writer never fails: it truncates rather than overflowing,
        // like snprintf into the kernel's extack storage.
        let _ = fmt::write(&mut text, format_args!("{self}"));
        text
    }
}
