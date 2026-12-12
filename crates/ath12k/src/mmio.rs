// SPDX-License-Identifier: GPL-2.0-only
//! IPQ5332 direct resources and QCN6432 windowed BAR address routing.
//!
//! The hybrid window selector is shared by the entire device. The adapter
//! must serialize the selector write, readback and subsequent access with
//! every other user of that selector.

use crate::srng_hw::{Register, Space};

/// Size in bytes of each hybrid BAR aperture window.
pub const WINDOW_BYTES: u32 = 0x8_0000;
/// Total required extent of the hybrid BAR mapping.
pub const BAR_BYTES: u32 = 4 * WINDOW_BYTES;
/// BAR offset of the shared window selector register.
pub const SELECTOR: u32 = 0x310c;
const ENABLE: u32 = 0x4000_0000;
const PAGE_MASK: u32 = 0x3f;
const OFFSET_MASK: u32 = WINDOW_BYTES - 1;
const DEVICE_BYTES: u32 = 64 * WINDOW_BYTES;
/// Device register base routed through the fixed CE window.
pub const CE_BASE: u32 = 0x01b8_0000;
/// Device register base routed through the fixed UMAC window.
pub const UMAC_BASE: u32 = 0x00a0_0000;
const STATIC_SELECTOR: u32 =
    ENABLE | ((UMAC_BASE / WINDOW_BYTES) << 12) | ((CE_BASE / WINDOW_BYTES) << 6);

/// Register addressing, window selection or MMIO access failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Address is unaligned or outside the device address domain.
    Address,
    /// Register access extends beyond the mapped resource.
    Extent,
    /// Register space is not available through this routing mode.
    Space,
    /// Access would bypass the exclusive selector owner.
    SelectorAccess,
    /// Fixed window selector is not correctly configured.
    NotConfigured,
    /// Selector readback did not converge within the retry limit.
    SelectorTimeout,
    /// Adapter MMIO access failed.
    Access,
}

/// Direct resources are already mapped by the platform. Offsets in the
/// copy-engine resource are relative to that resource, not device offsets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Direct {
    /// Length of the direct device register mapping in bytes.
    pub device_bytes: u32,
    /// Length of the separate direct CE mapping in bytes.
    pub ce_bytes: u32,
}

impl Direct {
    /// Resolve a host-owned CE or UMAC register, not an arbitrary DSP address.
    /// A valid resource extent does not establish AP access permission.
    ///
    /// # Errors
    /// Rejects unaligned, unqualified or out-of-resource register accesses.
    pub const fn resolve(self, register: Register) -> Result<Register, Error> {
        let bytes = match register.space {
            Space::Device => {
                if register.offset < UMAC_BASE || register.offset >= UMAC_BASE + WINDOW_BYTES {
                    return Err(Error::Space);
                }
                self.device_bytes
            }
            Space::CopyEngine => self.ce_bytes,
        };
        match complete_word(register.offset, bytes) {
            Ok(()) => Ok(register),
            Err(error) => Err(error),
        }
    }

    /// Check the separate firmware-granted CMEM aperture extent. The adapter
    /// must obtain this address from the validated original QMI memory grant;
    /// it is not a general host register route.
    ///
    /// # Errors
    /// Rejects unaligned or out-of-resource addresses.
    pub const fn resolve_cmem(self, offset: u32) -> Result<(), Error> {
        complete_word(offset, self.device_bytes)
    }
}

const fn complete_word(offset: u32, bytes: u32) -> Result<(), Error> {
    if !offset.is_multiple_of(4) {
        return Err(Error::Address);
    }
    if bytes < 4 || offset > bytes - 4 {
        return Err(Error::Extent);
    }
    Ok(())
}

/// A resolved BAR access, optionally requiring the first window's page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    /// Resolved byte offset within the mapped BAR.
    pub bar_offset: u32,
    page: Option<u32>,
}

impl Route {
    /// Required dynamic window page, or none for an already accessible aperture.
    #[must_use = "dynamic accesses need selector serialization"]
    pub const fn dynamic_page(self) -> Option<u32> {
        self.page
    }
}

const fn aligned(offset: u32) -> Result<(), Error> {
    if !offset.is_multiple_of(4) || offset >= DEVICE_BYTES {
        return Err(Error::Address);
    }
    Ok(())
}

/// Resolve a normal QCN6432 device register.
///
/// The CE and UMAC windows are fixed; all other register pages use window one. The direct BAR
/// aperture is not the normal device-register address space.
///
/// # Errors
/// Rejects invalid offsets and use of the separate IPQ5332 CE resource.
pub const fn hybrid_register(register: Register) -> Result<Route, Error> {
    if !matches!(register.space, Space::Device) {
        return Err(Error::Space);
    }
    if let Err(error) = aligned(register.offset) {
        return Err(error);
    }
    let page = register.offset / WINDOW_BYTES;
    let (window, page) = if page == UMAC_BASE / WINDOW_BYTES {
        (3, None)
    } else if page == CE_BASE / WINDOW_BYTES {
        (2, None)
    } else {
        (1, Some(page))
    };
    Ok(Route {
        bar_offset: window * WINDOW_BYTES + (register.offset & OFFSET_MASK),
        page,
    })
}

/// Verified fixed BAR windows for CE and UMAC register access.
///
/// This witness is valid only while the caller owns the same configured
/// mapping and boot epoch. Dynamic selector updates must preserve its fixed
/// fields; reset invalidates the witness.
#[derive(Debug)]
pub struct FixedWindows {
    bar_bytes: u32,
}

impl FixedWindows {
    /// # Errors
    /// Rejects a short BAR or incorrect selector readback.
    pub const fn verify(bar_bytes: u32, selector: u32) -> Result<Self, Error> {
        if bar_bytes < BAR_BYTES {
            return Err(Error::Extent);
        }
        if selector & !PAGE_MASK != STATIC_SELECTOR {
            return Err(Error::NotConfigured);
        }
        Ok(Self { bar_bytes })
    }

    /// # Errors
    /// Rejects addresses outside the two fixed windows.
    pub const fn resolve(&self, register: Register) -> Result<u32, Error> {
        let route = match hybrid_register(register) {
            Ok(route) => route,
            Err(error) => return Err(error),
        };
        if route.dynamic_page().is_some() {
            return Err(Error::Space);
        }
        if route.bar_offset > self.bar_bytes - 4 {
            return Err(Error::Extent);
        }
        Ok(route.bar_offset)
    }
}

/// CMEM uses the direct aperture below 512 KiB, and the dynamic window
/// above it, including addresses which would normally use a fixed window.
///
/// # Errors
/// Rejects invalid addresses and attempts to bypass selector ownership.
pub const fn hybrid_cmem(offset: u32) -> Result<Route, Error> {
    if let Err(error) = aligned(offset) {
        return Err(error);
    }
    if offset == SELECTOR {
        return Err(Error::SelectorAccess);
    }
    if offset < WINDOW_BYTES {
        Ok(Route {
            bar_offset: offset,
            page: None,
        })
    } else {
        Ok(Route {
            bar_offset: WINDOW_BYTES + (offset & OFFSET_MASK),
            page: Some(offset / WINDOW_BYTES),
        })
    }
}

/// Ordered accesses to the mapped BAR.
///
/// The owning kernel adapter supplies
/// the lock and the actual MMIO operations; delay must not sleep under a
/// spinlock. Readback is required before accessing a newly selected page.
pub trait BarIo {
    /// # Errors
    /// Reports an adapter MMIO access failure.
    fn read32(&mut self, offset: u32) -> Result<u32, Error>;
    /// # Errors
    /// Reports an adapter MMIO access failure.
    fn write32(&mut self, offset: u32, value: u32) -> Result<(), Error>;
    /// Wait one millisecond without sleeping while the selector lock is held.
    fn delay_millisecond(&mut self);
}

/// Exclusive selector state for a single initialized hybrid device.
#[derive(Debug)]
pub struct Hybrid<B> {
    io: B,
    selected: Option<u32>,
}

impl<B: BarIo> Hybrid<B> {
    /// # Errors
    /// Requires the complete 2 MiB device BAR.
    pub fn new(io: B, bytes: u32) -> Result<Self, Error> {
        if bytes < BAR_BYTES {
            return Err(Error::Extent);
        }
        Ok(Self { io, selected: None })
    }

    /// Attach to an already configured BAR without changing its windows.
    ///
    /// The caller exclusively owns the dynamic selector for this lifetime.
    /// # Errors
    /// Reports an invalid BAR, selector readback, or MMIO access failure.
    pub fn attach(io: B, bytes: u32) -> Result<Self, Error> {
        let mut bar = Self::new(io, bytes)?;
        let selector = bar.io.read32(SELECTOR)?;
        FixedWindows::verify(bytes, selector)?;
        bar.selected = Some(selector & PAGE_MASK);
        Ok(bar)
    }

    fn select(&mut self, page: u32) -> Result<(), Error> {
        let expected = STATIC_SELECTOR | (page & PAGE_MASK);
        self.selected = None;
        self.io.write32(SELECTOR, expected)?;
        for attempt in 0..=10 {
            if self.io.read32(SELECTOR)? == expected {
                self.selected = Some(page);
                return Ok(());
            }
            if attempt != 10 {
                self.io.delay_millisecond();
            }
        }
        Err(Error::SelectorTimeout)
    }

    /// Program and verify both fixed windows and dynamic page zero.
    ///
    /// # Errors
    /// Reports selector readback timeout without authorizing accesses.
    pub fn configure(&mut self) -> Result<(), Error> {
        self.select(0)
    }

    /// Call on reset or loss of the device's register state.
    pub const fn invalidate(&mut self) {
        self.selected = None;
    }

    fn prepare(&mut self, route: Route) -> Result<u32, Error> {
        let current = self.selected.ok_or(Error::NotConfigured)?;
        if let Some(page) = route.page
            && page != current
        {
            self.select(page)?;
        }
        Ok(route.bar_offset)
    }

    /// # Errors
    /// Invalid addresses, unconfigured windows and selector timeouts.
    pub fn read(&mut self, register: Register) -> Result<u32, Error> {
        let offset = self.prepare(hybrid_register(register)?)?;
        self.io.read32(offset)
    }

    /// # Errors
    /// Invalid addresses, unconfigured windows and selector timeouts.
    pub fn write(&mut self, register: Register, value: u32) -> Result<(), Error> {
        let offset = self.prepare(hybrid_register(register)?)?;
        self.io.write32(offset, value)
    }

    /// # Errors
    /// Invalid CMEM addresses, unconfigured windows and selector timeouts.
    pub fn read_cmem(&mut self, address: u32) -> Result<u32, Error> {
        let offset = self.prepare(hybrid_cmem(address)?)?;
        self.io.read32(offset)
    }

    /// # Errors
    /// Invalid CMEM addresses, unconfigured windows and selector timeouts.
    pub fn write_cmem(&mut self, address: u32, value: u32) -> Result<(), Error> {
        let offset = self.prepare(hybrid_cmem(address)?)?;
        self.io.write32(offset, value)
    }

    /// Recover the owned platform mapping after quiescing its users.
    #[must_use = "retain the platform mapping for release"]
    pub fn into_inner(self) -> B {
        self.io
    }
}
