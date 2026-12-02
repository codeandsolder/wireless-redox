// SPDX-License-Identifier: GPL-2.0-only
//! Transactional hardware-split MPDU admission shared by device adapters.
//!
//! The platform retains the actual packet owners. A complete MPDU must
//! pass this boundary before entering a Block Ack window or replay commit.

use core::num::{NonZeroU16, NonZeroU32};

/// Bounds of one hardware-split MPDU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Maximum number of hardware-delivered MSDUs.
    pub parts: NonZeroU16,
    /// Maximum combined normalized byte extent.
    pub bytes: NonZeroU32,
}

/// Boundary of the incoming hardware-delivered MSDU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Boundary {
    /// Entire MPDU represented by one packet owner.
    Single,
    /// First part of a hardware-split MPDU.
    First,
    /// Interior part.
    Middle,
    /// Terminal part.
    Last,
}

impl Boundary {
    /// Translate independent first/last bits into the common boundary.
    #[must_use = "preserve hardware MPDU boundaries"]
    pub const fn from_bits(first: bool, last: bool) -> Self {
        match (first, last) {
            (true, true) => Self::Single,
            (true, false) => Self::First,
            (false, true) => Self::Last,
            (false, false) => Self::Middle,
        }
    }

    /// Whether this starts a new MPDU.
    #[must_use = "establish a complete MPDU before admitting its parts"]
    pub const fn first(self) -> bool {
        matches!(self, Self::First | Self::Single)
    }

    /// Whether this terminates the current MPDU.
    #[must_use = "do not release incomplete MPDUs"]
    pub const fn last(self) -> bool {
        matches!(self, Self::Last | Self::Single)
    }
}

/// Assembly validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// First/last boundary does not match the retained state.
    Boundary,
    /// Part has incompatible original station, key or MPDU identity.
    Binding,
    /// Empty or inconsistent normalized byte extent.
    Length,
    /// Aggregate exceeds negotiated/storage limits.
    Limit,
    /// Previous completed MPDU has not been consumed.
    Complete,
}

/// State following successful part admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// More parts are required.
    Pending,
    /// A complete MPDU is ready.
    Ready,
}

/// Shared validation state; never owns or silently discards a packet.
#[derive(Debug)]
pub struct Assembly<B> {
    limits: Limits,
    first: Option<B>,
    parts: u16,
    bytes: u32,
    ready: bool,
}

impl<B> Assembly<B> {
    /// Create an empty assembly in one hardware RX domain.
    #[must_use = "retain state until all owners are consumed"]
    pub const fn new(limits: Limits) -> Self {
        Self {
            limits,
            first: None,
            parts: 0,
            bytes: 0,
            ready: false,
        }
    }

    /// Count of currently retained parts.
    #[must_use = "account retained packet owners"]
    pub const fn parts(&self) -> u16 {
        self.parts
    }

    /// Clear only when all original owners have been released/transferred.
    pub fn clear(&mut self) {
        self.first = None;
        self.parts = 0;
        self.bytes = 0;
        self.ready = false;
    }

    /// Validate boundaries, original identity and capacity transactionally.
    ///
    /// The caller validates device-specific evidence before invoking this
    /// routine. Failure leaves retained state untouched.
    ///
    /// # Errors
    /// Invalid boundary, incompatible identity, empty extent or exceeded limit.
    pub fn push(
        &mut self,
        binding: B,
        boundary: Boundary,
        length: u32,
        compatible: impl FnOnce(&B, &B) -> bool,
    ) -> Result<Progress, Error> {
        if self.ready {
            return Err(Error::Complete);
        }
        if length == 0 {
            return Err(Error::Length);
        }
        if boundary.first() != self.first.is_none() {
            return Err(Error::Boundary);
        }
        if self
            .first
            .as_ref()
            .is_some_and(|first| !compatible(first, &binding))
        {
            return Err(Error::Binding);
        }
        let parts = self
            .parts
            .checked_add(1)
            .filter(|parts| *parts <= self.limits.parts.get())
            .ok_or(Error::Limit)?;
        let bytes = self
            .bytes
            .checked_add(length)
            .filter(|bytes| *bytes <= self.limits.bytes.get())
            .ok_or(Error::Limit)?;
        if self.first.is_none() {
            self.first = Some(binding);
        }
        self.parts = parts;
        self.bytes = bytes;
        self.ready = boundary.last();
        Ok(if self.ready {
            Progress::Ready
        } else {
            Progress::Pending
        })
    }
}
