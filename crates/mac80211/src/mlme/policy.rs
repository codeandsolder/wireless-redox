// SPDX-License-Identifier: GPL-2.0-only
// Reference: OpenWrt backports 7.2 net/mac80211/mlme.c (auth, assoc, sta_work).
//! Station exchange timing and authentication transaction policy.

/// Authentication algorithm on the wire, including algorithms whose
/// cryptographic exchange must be driven by userspace or firmware.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Algorithm(u16);

impl Algorithm {
    /// Open system.
    pub const OPEN: Self = Self(0);
    /// Legacy WEP shared-key authentication.
    pub const SHARED: Self = Self(1);
    /// Fast transition.
    pub const FT: Self = Self(2);
    /// Simultaneous authentication of equals.
    pub const SAE: Self = Self(3);
    /// EAP-over-authentication (802.11bi).
    pub const IEEE8021X: Self = Self(8);
    /// Enhanced privacy protection key establishment.
    pub const EPPKE: Self = Self(9);

    /// Preserve the original wire algorithm number.
    #[must_use = "retain the wire authentication algorithm"]
    pub const fn from_wire(value: u16) -> Self {
        Self(value)
    }

    /// Original wire algorithm number.
    #[must_use = "encode the original algorithm number"]
    pub const fn wire(self) -> u16 {
        self.0
    }

    /// Authentication algorithm known to the pinned Linux reference.
    #[must_use = "reject unknown algorithms before publication"]
    pub const fn supported(self) -> bool {
        matches!(self.0, 0..=6 | 8 | 9 | 128)
    }

    /// Algorithms with an implemented split userspace transport.
    /// Legacy WEP challenge encryption is not a qualified split transport.
    #[must_use = "do not advertise unsupported authentication exchanges"]
    pub const fn split_supported(self) -> bool {
        matches!(self.0, 2..=6 | 8 | 9 | 128)
    }

    /// Open authentication needs no userspace cryptographic continuation.
    #[must_use = "select the appropriate authentication owner"]
    pub const fn native_open(self) -> bool {
        self.0 == Self::OPEN.0
    }
}

/// Authentication TX fixed fields and expected response transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthFields {
    /// Transaction encoded on air.
    pub transaction: u16,
    /// Status encoded on air.
    pub status: u16,
    /// Expected response transaction before algorithm-specific continuation.
    pub expected: u16,
}

/// Original managed-auth transaction selection from mac80211.
/// Ordinary algorithms send transaction one/status zero; SAE, EPPKE and
/// 802.1X use the original userspace fields.
#[must_use = "use the original authentication transaction policy"]
pub const fn authentication_fields(
    algorithm: Algorithm,
    transaction: u16,
    status: u16,
) -> AuthFields {
    match algorithm {
        Algorithm::SAE => AuthFields {
            transaction,
            status,
            expected: transaction,
        },
        Algorithm::EPPKE => AuthFields {
            transaction,
            status,
            expected: 2,
        },
        Algorithm::IEEE8021X => AuthFields {
            transaction,
            status,
            expected: transaction.wrapping_add(1),
        },
        _ => AuthFields {
            transaction: 1,
            status: 0,
            expected: 2,
        },
    }
}

/// Maximum number of transmissions for one authentication or association step.
pub const MAX_TRIES: u8 = 3;
/// Wait after successful standalone authentication for association.
pub const AUTH_WAIT_ASSOC_MS: u64 = 5_000;
/// Wait for userspace SAE continuation.
pub const AUTH_WAIT_SAE_MS: u64 = 2_000;

/// Exchange whose reply is currently awaited.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exchange {
    /// Authentication using the selected algorithm.
    Authentication(Algorithm),
    /// Association or reassociation.
    Association,
}

impl Exchange {
    /// Initial response timeout. A TX-status capable device first has a
    /// longer budget for scheduling/completing the transmission.
    #[must_use = "arm the correct initial exchange timer"]
    pub const fn initial_timeout(self, reports_ack: bool) -> u64 {
        if reports_ack {
            500
        } else if matches!(self, Self::Authentication(Algorithm::SAE)) {
            2_000
        } else {
            200
        }
    }

    /// Response budget after a confirmed TX acknowledgment.
    #[must_use = "arm the response timer after acknowledgment"]
    pub const fn acknowledged_timeout(self) -> u64 {
        if matches!(self, Self::Authentication(Algorithm::SAE)) {
            2_000
        } else {
            100
        }
    }
}

/// IEEE authentication transaction classification. This is only transport
/// policy; no cryptographic algorithm is implemented here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Authentication {
    /// Unexpected algorithm or transaction; ignore without advancing state.
    Ignore,
    /// Peer rejected authentication with the original status code.
    Rejected(u16),
    /// Continue the exchange through the selected cryptographic owner.
    Continue,
    /// Peer accepted the terminal transaction. Cryptographic protocols still
    /// require the owner's explicit verification before MAC authorization.
    Accepted,
}

/// Classify a received authentication response against the expected
/// transaction. The 802.1X encapsulation length must be parsed by the caller.
#[must_use = "apply the classified authentication result"]
pub const fn authentication(
    algorithm: Algorithm,
    expected: u16,
    received: Algorithm,
    transaction: u16,
    status: u16,
    encapsulated: u16,
) -> Authentication {
    if algorithm.0 != received.0
        || if algorithm.0 == Algorithm::SAE.0 {
            transaction < expected || transaction > 2
        } else {
            transaction != expected
        }
    {
        return Authentication::Ignore;
    }
    if status != 0 && !(algorithm.0 == Algorithm::IEEE8021X.0 && status == 153) {
        return if algorithm.0 == Algorithm::SAE.0
            && (status == 76 || (transaction == 1 && matches!(status, 126 | 127)))
        {
            Authentication::Continue
        } else {
            Authentication::Rejected(status)
        };
    }
    match algorithm {
        Algorithm::SHARED if expected != 4 => Authentication::Continue,
        Algorithm::SAE if transaction != 2 || expected != 2 => Authentication::Continue,
        Algorithm::IEEE8021X if status != 153 && encapsulated != 0 => Authentication::Continue,
        _ => Authentication::Accepted,
    }
}

/// Decode a non-S1G association identifier.
///
/// The Linux managed
/// station policy. Invalid AIDs disable power-save rather than aborting
/// association. S1G has a different wire layout and is not a target band.
#[must_use = "enable power saving only for a valid association ID"]
pub const fn aid(raw: u16) -> Option<core::num::NonZeroU16> {
    let value = raw & 0x07ff;
    if value > 2007 {
        None
    } else {
        core::num::NonZeroU16::new(value)
    }
}

/// Convert association comeback time.
///
/// Convert from 1024-us TUs into
/// milliseconds, rounding upward so the retry is never sent prematurely.
/// The full 32-bit wire range is representable without intermediate overflow.
#[must_use = "do not retry association before the comeback interval"]
pub const fn comeback_ms(tu: u32) -> u64 {
    (tu as u64 * 1024).div_ceil(1000)
}

/// Whether a wrapping monotonic-millisecond deadline has been reached.
/// All intervals owned by MLME are less than half the counter range.
#[must_use = "recheck the deadline before processing timer work"]
pub const fn reached(now: u64, deadline: u64) -> bool {
    now.wrapping_sub(deadline) < (1u64 << 63)
}

/// Milliseconds until an original wrapping MLME deadline (zero when due).
#[must_use = "schedule the earliest original deadline without polling"]
pub const fn remaining_ms(now: u64, deadline: u64) -> u64 {
    if reached(now, deadline) {
        0
    } else {
        deadline.wrapping_sub(now)
    }
}
