// SPDX-License-Identifier: GPL-2.0-only
//! Traffic identifiers and the common `QoS` Control wire field.

/// A four-bit traffic identifier (TID).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Tid(u8);

impl Tid {
    /// The ordinary best-effort traffic identifier.
    pub const ZERO: Self = Self(0);
    /// Network-control priority used by the shared traffic classifier.
    pub const NETWORK_CONTROL: Self = Self(7);

    /// Construct a TID only when it fits the four-bit field.
    #[must_use = "validate the TID before using it as a traffic-domain identifier"]
    pub const fn new(value: u8) -> Option<Self> {
        if value < 16 { Some(Self(value)) } else { None }
    }

    pub(crate) const fn from_field(field: u8) -> Self {
        Self(field & 15)
    }

    /// Return the validated traffic identifier.
    #[must_use = "the numeric TID identifies the negotiated traffic domain"]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Common `QoS` acknowledgement policy bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckPolicy {
    /// Normal per-frame acknowledgement.
    Normal,
    /// No acknowledgement requested.
    NoAck,
    /// No explicit acknowledgement requested.
    NoExplicitAck,
    /// Block acknowledgement requested.
    BlockAck,
}

/// `QoS` Control. Interpretation of its high octet depends on the frame and
/// station role (mesh control, TXOP, queue size, etc.); retain it verbatim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QosControl(u16);

impl QosControl {
    /// Decode the complete little-endian `QoS` Control field.
    #[must_use = "the returned QoS field carries packet classification"]
    pub const fn from_wire(bytes: [u8; 2]) -> Self {
        Self(u16::from_le_bytes(bytes))
    }

    /// Encode the original `QoS` Control octets.
    #[must_use = "the returned octets are the encoded wire field"]
    pub const fn to_wire(self) -> [u8; 2] {
        self.0.to_le_bytes()
    }

    /// Traffic identifier carried by `QoS` Control.
    #[must_use = "the traffic identifier selects the MAC traffic domain"]
    pub const fn tid(self) -> Tid {
        Tid::from_field(self.to_wire()[0])
    }

    /// Decode the two-bit acknowledgement policy.
    #[must_use = "the acknowledgement policy controls BA eligibility"]
    pub const fn ack_policy(self) -> AckPolicy {
        match (self.0 >> 5) & 3 {
            0 => AckPolicy::Normal,
            1 => AckPolicy::NoAck,
            2 => AckPolicy::NoExplicitAck,
            _ => AckPolicy::BlockAck,
        }
    }

    /// Whether the End of Service Period bit is set.
    #[must_use = "the EOSP bit indicates the end of a service period"]
    pub const fn end_of_service_period(self) -> bool {
        self.0 & 0x0010 != 0
    }

    /// Whether the payload contains an A-MSDU.
    #[must_use = "the A-MSDU bit determines the payload layout"]
    pub const fn amsdu_present(self) -> bool {
        self.0 & 0x0080 != 0
    }

    /// Raw second octet whose interpretation depends on frame context.
    #[must_use = "the upper octet requires frame-context interpretation"]
    pub const fn contextual_octet(self) -> u8 {
        self.to_wire()[1]
    }
}
