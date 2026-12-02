// SPDX-License-Identifier: GPL-2.0-only
//! Shared Qualcomm PPT/SPT cookie conversion and checked descriptor identities.
//! A converted address is a numeric identity, not a dereferenceable pointer.

use crate::transport::BootIdentity;
use core::num::{NonZeroU32, NonZeroU64};

pub const SPT_ENTRIES: u16 = 512;
pub const COOKIE_PAGES: u16 = 2048;
/// Actual Wave 7 CMEM allocation; the cookie wire field is wider.
pub const PPT_ENTRIES: u16 = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Cookie(u32);

impl Cookie {
    /// Decode a field already masked to the 20-bit wire domain.
    pub(crate) const fn from_field(field: u32) -> Self {
        Self(field & 0x000f_ffff)
    }

    /// # Errors
    /// Rejects page/entry indices that do not fit the wire fields.
    pub const fn new(page: u16, entry: u16) -> Result<Self, Error> {
        if page >= COOKIE_PAGES || entry >= SPT_ENTRIES {
            return Err(Error::InvalidCookie);
        }
        Ok(Self(((page as u32) << 9) | entry as u32))
    }

    /// # Errors
    /// Rejects nonzero bits above the 20-bit cookie.
    pub const fn from_raw(raw: u32) -> Result<Self, Error> {
        if raw >= 1 << 20 {
            return Err(Error::InvalidCookie);
        }
        Ok(Self(raw))
    }

    #[must_use = "encode the cookie into the DMA descriptor"]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[must_use = "select the registered primary page"]
    pub const fn page(self) -> u16 {
        ((self.0 >> 9) & 2047) as u16
    }

    #[must_use = "select the secondary-table entry"]
    pub const fn entry(self) -> u16 {
        (self.0 & 511) as u16
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidCookie,
    InvalidPage,
    OverlappingPages,
    DuplicatePage,
    UnknownCookie,
    UnknownConversion,
    WrongBoot,
    ConversionMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reference {
    Unconverted(Cookie),
    Converted(u64),
}

/// One SPT page maps 512 descriptors in a contiguous host allocation.
/// The base and stride describe the exact values programmed into the SPT.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConversionPage {
    page: u16,
    base: NonZeroU64,
    stride: NonZeroU32,
    end: u64,
}

impl ConversionPage {
    /// # Errors
    /// Rejects out-of-range page numbers and overflowing address ranges.
    pub const fn new(page: u16, base: NonZeroU64, stride: NonZeroU32) -> Result<Self, Error> {
        if page >= COOKIE_PAGES {
            return Err(Error::InvalidPage);
        }
        let Some(end) = base
            .get()
            .checked_add(stride.get() as u64 * SPT_ENTRIES as u64)
        else {
            return Err(Error::InvalidPage);
        };
        Ok(Self {
            page,
            base,
            stride,
            end,
        })
    }

    #[must_use = "identify the PPT entry that owns this conversion page"]
    pub const fn page(self) -> u16 {
        self.page
    }

    /// The numeric descriptor identities stored in the SPT, in entry order.
    pub fn entries(self) -> impl Iterator<Item = u64> {
        (0..SPT_ENTRIES)
            .map(move |entry| self.base.get() + u64::from(entry) * u64::from(self.stride.get()))
    }

    #[must_use = "reject ambiguous converted descriptor identities"]
    pub const fn overlaps(self, other: Self) -> bool {
        self.base.get() < other.end && other.base.get() < self.end
    }

    /// # Errors
    /// Rejects a cookie belonging to a different primary page.
    pub const fn address(self, cookie: Cookie) -> Result<u64, Error> {
        if cookie.page() != self.page {
            return Err(Error::UnknownCookie);
        }
        Ok(self.base.get() + cookie.entry() as u64 * self.stride.get() as u64)
    }
}

/// Validated, immutable map of the SPT values for one device boot.
///
/// Register pages belonging to one descriptor class and device boot,
/// sorted by numeric base.
/// Binary search keeps the converted fast path independent of packet count.
#[derive(Clone, Debug)]
pub struct Directory<P> {
    boot: BootIdentity,
    pages: P,
    registered: [u64; 32],
}

impl<P: AsRef<[ConversionPage]>> Directory<P> {
    /// # Errors
    /// Rejects duplicate primary pages and unsorted/overlapping ranges.
    pub fn new(boot: BootIdentity, pages: P) -> Result<Self, Error> {
        let mut registered = [0u64; 32];
        let mut previous_end = 0;
        for page in pages.as_ref() {
            if page.base.get() < previous_end {
                return Err(Error::OverlappingPages);
            }
            let word = &mut registered[usize::from(page.page / 64)];
            let bit = 1u64 << (page.page % 64);
            if *word & bit != 0 {
                return Err(Error::DuplicatePage);
            }
            *word |= bit;
            previous_end = page.end;
        }
        Ok(Self {
            boot,
            pages,
            registered,
        })
    }

    #[must_use = "associate conversion with its original device boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    #[must_use = "route cookie pages to their registered device"]
    pub const fn owns_page(&self, page: u16) -> bool {
        page < COOKIE_PAGES && self.registered[(page / 64) as usize] & (1u64 << (page % 64)) != 0
    }

    #[must_use = "register only the validated conversion pages"]
    pub fn pages(&self) -> &[ConversionPage] {
        self.pages.as_ref()
    }

    /// Check cross-directory numeric identities with a linear merge of the
    /// two already sorted page lists.
    #[must_use = "reject ambiguous converted identities across devices"]
    pub fn overlaps<Q: AsRef<[ConversionPage]>>(&self, other: &Directory<Q>) -> bool {
        let mut a = self.pages().iter().peekable();
        let mut b = other.pages().iter().peekable();
        while let (Some(left), Some(right)) = (a.peek(), b.peek()) {
            if left.overlaps(**right) {
                return true;
            }
            if left.end <= right.base.get() {
                a.next();
            } else {
                b.next();
            }
        }
        false
    }

    /// # Errors
    /// Rejects unregistered raw cookies, unknown converted addresses and
    /// addresses inside a registered range but not at a descriptor boundary.
    pub fn resolve(&self, reference: Reference) -> Result<Cookie, Error> {
        match reference {
            Reference::Unconverted(cookie) => {
                if !self.owns_page(cookie.page()) {
                    return Err(Error::UnknownCookie);
                }
                Ok(cookie)
            }
            Reference::Converted(address) => {
                let index = self
                    .pages
                    .as_ref()
                    .partition_point(|page| page.base.get() <= address);
                let page = index
                    .checked_sub(1)
                    .and_then(|i| self.pages.as_ref().get(i))
                    .ok_or(Error::UnknownConversion)?;
                if address >= page.end {
                    return Err(Error::UnknownConversion);
                }
                let delta = address - page.base.get();
                let stride = u64::from(page.stride.get());
                if !delta.is_multiple_of(stride) {
                    return Err(Error::UnknownConversion);
                }
                Cookie::new(
                    page.page,
                    u16::try_from(delta / stride).map_err(|_| Error::UnknownConversion)?,
                )
            }
        }
    }

    /// Validate both forms of the same identity, when hardware supplies both.
    ///
    /// # Errors
    /// Rejects an unknown cookie, unknown converted address, or disagreement.
    pub fn resolve_pair(&self, cookie: Cookie, converted: Option<u64>) -> Result<Cookie, Error> {
        self.resolve(Reference::Unconverted(cookie))?;
        if let Some(address) = converted
            && self.resolve(Reference::Converted(address))? != cookie
        {
            return Err(Error::ConversionMismatch);
        }
        Ok(cookie)
    }
}
