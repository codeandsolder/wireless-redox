// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
//! Wi-Fi 7 WBM TX completion decoding and cookie conversion geometry.
//!
//! Layouts from `ath12k/wifi7/hal_desc.h`, `dp.h` and `hal.h`; terminal release
//! classification follows Wave 7 patch 752. Hardware-returned virtual
//! addresses are numeric identities, never dereferenced here.

use core::num::{NonZeroU32, NonZeroU64};

use crate::transport::BootIdentity;

pub const COMPLETION_BYTES: usize = 32;
pub const SPT_ENTRIES: u16 = 512;
pub const COOKIE_PAGES: u16 = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Cookie(u32);

impl Cookie {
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
    Truncated,
    InvalidCookie,
    InvalidPage,
    OverlappingPages,
    DuplicatePage,
    UnknownCookie,
    UnknownConversion,
    WrongBoot,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reference {
    Unconverted(Cookie),
    Converted(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    Tqm,
    Rxdma,
    Reo,
    Firmware,
    Software,
    Unknown(u8),
}

impl Source {
    const fn decode(value: u8) -> Self {
        match value {
            0 => Self::Tqm,
            1 => Self::Rxdma,
            2 => Self::Reo,
            3 => Self::Firmware,
            4 => Self::Software,
            _ => Self::Unknown(value),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirmwareStatus {
    Ok,
    Drop,
    Ttl,
    Reinject,
    Inspect,
    MecNotify,
    VdevMismatch,
    Unknown(u8),
}

impl FirmwareStatus {
    const fn decode(value: u8) -> Self {
        match value {
            0 => Self::Ok,
            1 => Self::Drop,
            2 => Self::Ttl,
            3 => Self::Reinject,
            4 => Self::Inspect,
            5 => Self::MecNotify,
            6 => Self::VdevMismatch,
            _ => Self::Unknown(value),
        }
    }
}

/// Terminal ownership evidence. Unknown TQM reasons still release the buffer
/// but do not describe a valid TX status (patch 752).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Release {
    Tqm { reason: u8 },
    Firmware(FirmwareStatus),
}

impl Release {
    #[must_use = "distinguish successful TX from a terminal drop"]
    pub const fn acknowledged(self) -> bool {
        matches!(
            self,
            Self::Tqm { reason: 0 } | Self::Firmware(FirmwareStatus::Ok)
        )
    }

    #[must_use = "a reserved TQM reason must not be reported as valid rate/status"]
    pub const fn known_status(self) -> bool {
        !matches!(self, Self::Tqm { reason: 15 })
    }
}

/// Raw rate fields; interpretation into mac80211 rates is a separate step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rate {
    pub bandwidth: u8,
    pub packet_type: u8,
    pub stbc: bool,
    pub ldpc: bool,
    pub guard_interval: u8,
    pub mcs: u8,
    pub ofdma: bool,
    pub tones: u16,
    pub tsf: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TqmStatus {
    pub ppdu: u32,
    pub transmit_count: u8,
    pub details_valid: bool,
    pub ack_rssi: u8,
    pub first_msdu: bool,
    pub last_msdu: bool,
    pub notification: u8,
    pub timestamp: u32,
    pub peer: u16,
    pub tid: u8,
    pub rate: Option<Rate>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FirmwareDetails {
    pub reinject_reason: u8,
    pub exception_frame: bool,
    pub ack_rssi: u8,
    pub peer: u16,
}

/// A borrowed hardware entry has been copied into this small value before
/// the destination ring releases its descriptor back to the device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion {
    words: [u32; 8],
}

impl Completion {
    /// # Errors
    /// Rejects truncated entries. Any enclosing ring stride is not consumed.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let bytes = bytes
            .first_chunk::<COMPLETION_BYTES>()
            .ok_or(Error::Truncated)?;
        let mut words = [0; 8];
        for (word, chunk) in words.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*chunk);
        }
        Ok(Self { words })
    }

    #[must_use = "classify the source before resolving an owner"]
    pub const fn source(self) -> Source {
        Source::decode((self.words[2] & 7) as u8)
    }

    #[must_use = "the release/status field is source dependent"]
    pub const fn reason(self) -> u8 {
        ((self.words[2] >> 13) & 15) as u8
    }

    #[must_use = "only terminal releases may transfer DMA ownership"]
    pub const fn release(self) -> Option<Release> {
        match self.source() {
            Source::Tqm => Some(Release::Tqm {
                reason: self.reason(),
            }),
            Source::Firmware => match FirmwareStatus::decode(self.reason()) {
                FirmwareStatus::MecNotify | FirmwareStatus::Unknown(_) => None,
                status => Some(Release::Firmware(status)),
            },
            _ => None,
        }
    }

    #[must_use = "choose hardware conversion or the original cookie"]
    pub const fn reference(self) -> Reference {
        if self.words[2] & (1 << 30) != 0 {
            Reference::Converted(((self.words[1] as u64) << 32) | self.words[0] as u64)
        } else {
            Reference::Unconverted(Cookie(self.words[1] >> 12))
        }
    }

    /// Separate cookie fields in the completion overlay, not the software
    /// lookup cookie. In particular do not assume they are valid in FW events.
    #[must_use = "retain split fields for diagnostics"]
    pub const fn overlay_cookie(self) -> Cookie {
        Cookie(((self.words[7] >> 20) & 255) << 12 | ((self.words[2] >> 18) & 4095))
    }

    #[must_use = "expose hardware error separately from release classification"]
    pub const fn internal_error(self) -> bool {
        self.words[2] & (1 << 31) != 0
    }

    #[must_use = "the TQM and firmware status layouts differ"]
    pub const fn tqm(self) -> Option<TqmStatus> {
        if !matches!(self.source(), Source::Tqm) {
            return None;
        }
        let info1 = self.words[3];
        let info2 = self.words[4];
        let rate = self.words[5];
        Some(TqmStatus {
            ppdu: info1 & 0x00ff_ffff,
            transmit_count: ((info1 >> 24) & 127) as u8,
            details_valid: info1 >> 31 != 0,
            ack_rssi: (info2 & 255) as u8,
            first_msdu: info2 & (1 << 8) != 0,
            last_msdu: info2 & (1 << 9) != 0,
            notification: ((info2 >> 10) & 7) as u8,
            timestamp: info2 >> 13,
            peer: (self.words[7] & 0xffff) as u16,
            tid: ((self.words[7] >> 16) & 15) as u8,
            rate: if rate & 1 == 0 {
                None
            } else {
                Some(Rate {
                    bandwidth: ((rate >> 1) & 7) as u8,
                    packet_type: ((rate >> 4) & 15) as u8,
                    stbc: rate & (1 << 8) != 0,
                    ldpc: rate & (1 << 9) != 0,
                    guard_interval: ((rate >> 10) & 3) as u8,
                    mcs: ((rate >> 12) & 15) as u8,
                    ofdma: rate & (1 << 16) != 0,
                    tones: ((rate >> 17) & 4095) as u16,
                    tsf: self.words[6],
                })
            },
        })
    }

    #[must_use = "firmware uses the high RSSI byte, not the TQM field"]
    pub const fn firmware(self) -> Option<FirmwareDetails> {
        if !matches!(self.source(), Source::Firmware) {
            return None;
        }
        Some(FirmwareDetails {
            reinject_reason: (self.words[3] & 15) as u8,
            exception_frame: self.words[3] & (1 << 4) != 0,
            ack_rssi: (self.words[4] >> 24) as u8,
            peer: (self.words[7] & 0xffff) as u16,
        })
    }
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
/// Register
/// only TX pages, sorted by numeric base; RX conversions must not resolve.
/// Binary search keeps the converted fast path independent of packet count.
#[derive(Debug)]
pub struct Directory<'a> {
    boot: BootIdentity,
    pages: &'a [ConversionPage],
    registered: [u64; 32],
}

impl<'a> Directory<'a> {
    /// # Errors
    /// Rejects duplicate primary pages and unsorted/overlapping ranges.
    pub fn new(boot: BootIdentity, pages: &'a [ConversionPage]) -> Result<Self, Error> {
        let mut registered = [0u64; 32];
        let mut previous_end = 0;
        for page in pages {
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

    /// # Errors
    /// Rejects unregistered raw cookies, unknown converted addresses and
    /// addresses inside a registered range but not at a descriptor boundary.
    pub fn resolve(&self, reference: Reference) -> Result<Cookie, Error> {
        match reference {
            Reference::Unconverted(cookie) => {
                if self.registered[usize::from(cookie.page() / 64)] & (1u64 << (cookie.page() % 64))
                    == 0
                {
                    return Err(Error::UnknownCookie);
                }
                Ok(cookie)
            }
            Reference::Converted(address) => {
                let index = self
                    .pages
                    .partition_point(|page| page.base.get() <= address);
                let page = index
                    .checked_sub(1)
                    .and_then(|i| self.pages.get(i))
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

    /// Resolve only terminal completions. A nonterminal notification is not
    /// an invalid cookie, and is intentionally not looked up at all.
    ///
    /// # Errors
    /// Rejects a wrong ring epoch or a terminal completion whose cookie is not registered.
    pub fn terminal(
        &self,
        boot: BootIdentity,
        completion: Completion,
    ) -> Result<Option<Terminal>, Error> {
        if boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let Some(release) = completion.release() else {
            return Ok(None);
        };
        let cookie = self.resolve(completion.reference())?;
        Ok(Some(Terminal {
            boot,
            cookie,
            release,
            completion,
        }))
    }
}

/// Resolved terminal release; construction is restricted to the directory.
#[derive(Debug, Eq, PartialEq)]
pub struct Terminal {
    boot: BootIdentity,
    cookie: Cookie,
    release: Release,
    completion: Completion,
}

impl Terminal {
    #[must_use = "preserve the completion ring epoch"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    #[must_use = "select the owner pool"]
    pub const fn cookie(&self) -> Cookie {
        self.cookie
    }

    #[must_use = "report the terminal outcome"]
    pub const fn release(&self) -> Release {
        self.release
    }

    #[must_use = "retain the original status for delivery outside the pool lock"]
    pub const fn completion(&self) -> Completion {
        self.completion
    }
}

/// Ring-local diagnostics. The caller serializes the completion poll; no
/// per-packet atomic operation is needed to maintain these counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Statistics {
    pub sources: [u64; 5],
    pub tqm_reasons: [u64; 15],
    pub firmware_statuses: [u64; 7],
    pub invalid_sources: u64,
    pub invalid_tqm_reasons: u64,
    pub unexpected_sources: u64,
    pub unknown_firmware_statuses: u64,
    pub internal_errors: u64,
    pub terminal: u64,
}

impl Statistics {
    /// Count a hardware entry exactly once before owner lookup.
    pub const fn observe(&mut self, completion: Completion) {
        let source = (completion.words[2] & 7) as usize;
        let reason = completion.reason() as usize;
        if source < self.sources.len() {
            self.sources[source] = self.sources[source].wrapping_add(1);
            match completion.source() {
                Source::Tqm => {
                    if reason < self.tqm_reasons.len() {
                        self.tqm_reasons[reason] = self.tqm_reasons[reason].wrapping_add(1);
                    } else {
                        self.invalid_tqm_reasons = self.invalid_tqm_reasons.wrapping_add(1);
                    }
                }
                Source::Firmware => {
                    if reason < self.firmware_statuses.len() {
                        self.firmware_statuses[reason] =
                            self.firmware_statuses[reason].wrapping_add(1);
                    } else {
                        self.unknown_firmware_statuses =
                            self.unknown_firmware_statuses.wrapping_add(1);
                    }
                }
                _ => self.unexpected_sources = self.unexpected_sources.wrapping_add(1),
            }
        } else {
            self.invalid_sources = self.invalid_sources.wrapping_add(1);
        }
        if completion.internal_error() {
            self.internal_errors = self.internal_errors.wrapping_add(1);
        }
        if completion.release().is_some() {
            self.terminal = self.terminal.wrapping_add(1);
        }
    }
}
