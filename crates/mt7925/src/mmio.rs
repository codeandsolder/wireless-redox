// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2023 MediaTek Inc.
// Fixed ranges and remap selectors: mt7925/pci.c and mt7925/regs.h.
//! Checked MT7925 BAR and physical register addressing.
//!
//! The owner serializes the whole remap and target transaction. No other
//! context may access the remap registers or aperture behind its back.

const L1_SELECTOR: u32 = 0x15_5024;
const L2_SELECTOR: u32 = 0x0120;
const APERTURE: u32 = 0x13_0000;
const APERTURE_BYTES: u32 = 0x1_0000;
const L1_MASK: u32 = 0xffff_0000;
const L2_L1_VALUE: u32 = 0x1850_0000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Region {
    physical: u32,
    bar: u32,
    bytes: u32,
}

const fn region(physical: u32, bar: u32, bytes: u32) -> Region {
    Region {
        physical,
        bar,
        bytes,
    }
}

const FIXED: &[Region] = &[
    region(0x830c_0000, 0x0, 0x1000),         // WF_MCU_BUS_CR_REMAP
    region(0x5400_0000, 0x2000, 0x1000),      // WFDMA PCIE0 MCU DMA0
    region(0x5500_0000, 0x3000, 0x1000),      // WFDMA PCIE0 MCU DMA1
    region(0x5600_0000, 0x4000, 0x1000),      // WFDMA reserved
    region(0x5700_0000, 0x5000, 0x1000),      // WFDMA MCU wrap CR
    region(0x5800_0000, 0x6000, 0x1000),      // WFDMA PCIE1 MCU DMA0 (MEM_DMA)
    region(0x5900_0000, 0x7000, 0x1000),      // WFDMA PCIE1 MCU DMA1
    region(0x820c_0000, 0x8000, 0x4000),      // WF_UMAC_TOP (PLE)
    region(0x820c_8000, 0xc000, 0x2000),      // WF_UMAC_TOP (PSE)
    region(0x820c_c000, 0xe000, 0x2000),      // WF_UMAC_TOP (PP)
    region(0x7403_0000, 0x1_0000, 0x1000),    // PCIe MAC
    region(0x820e_0000, 0x2_0000, 0x400),     // WF_LMAC_TOP BN0 (WF_CFG)
    region(0x820e_1000, 0x2_0400, 0x200),     // WF_LMAC_TOP BN0 (WF_TRB)
    region(0x820e_2000, 0x2_0800, 0x400),     // WF_LMAC_TOP BN0 (WF_AGG)
    region(0x820e_3000, 0x2_0c00, 0x400),     // WF_LMAC_TOP BN0 (WF_ARB)
    region(0x820e_4000, 0x2_1000, 0x400),     // WF_LMAC_TOP BN0 (WF_TMAC)
    region(0x820e_5000, 0x2_1400, 0x800),     // WF_LMAC_TOP BN0 (WF_RMAC)
    region(0x820c_e000, 0x2_1c00, 0x200),     // WF_LMAC_TOP (WF_SEC)
    region(0x820e_7000, 0x2_1e00, 0x200),     // WF_LMAC_TOP BN0 (WF_DMA)
    region(0x820c_f000, 0x2_2000, 0x1000),    // WF_LMAC_TOP (WF_PF)
    region(0x820e_9000, 0x2_3400, 0x200),     // WF_LMAC_TOP BN0 (WF_WTBLOFF)
    region(0x820e_a000, 0x2_4000, 0x200),     // WF_LMAC_TOP BN0 (WF_ETBF)
    region(0x820e_b000, 0x2_4200, 0x400),     // WF_LMAC_TOP BN0 (WF_LPON)
    region(0x820e_c000, 0x2_4600, 0x200),     // WF_LMAC_TOP BN0 (WF_INT)
    region(0x820e_d000, 0x2_4800, 0x800),     // WF_LMAC_TOP BN0 (WF_MIB)
    region(0x820c_a000, 0x2_6000, 0x2000),    // WF_LMAC_TOP BN0 (WF_MUCOP)
    region(0x820d_0000, 0x3_0000, 0x1_0000),  // WF_LMAC_TOP (WF_WTBLON)
    region(0x4000_0000, 0x7_0000, 0x1_0000),  // WF_UMAC_SYSRAM
    region(0x40_0000, 0x8_0000, 0x1_0000),    // WF_MCU_SYSRAM
    region(0x41_0000, 0x9_0000, 0x1_0000),    // WF_MCU_SYSRAM (configure register)
    region(0x820f_0000, 0xa_0000, 0x400),     // WF_LMAC_TOP BN1 (WF_CFG)
    region(0x820f_1000, 0xa_0600, 0x200),     // WF_LMAC_TOP BN1 (WF_TRB)
    region(0x820f_2000, 0xa_0800, 0x400),     // WF_LMAC_TOP BN1 (WF_AGG)
    region(0x820f_3000, 0xa_0c00, 0x400),     // WF_LMAC_TOP BN1 (WF_ARB)
    region(0x820f_4000, 0xa_1000, 0x400),     // WF_LMAC_TOP BN1 (WF_TMAC)
    region(0x820f_5000, 0xa_1400, 0x800),     // WF_LMAC_TOP BN1 (WF_RMAC)
    region(0x820f_7000, 0xa_1e00, 0x200),     // WF_LMAC_TOP BN1 (WF_DMA)
    region(0x820f_9000, 0xa_3400, 0x200),     // WF_LMAC_TOP BN1 (WF_WTBLOFF)
    region(0x820f_a000, 0xa_4000, 0x200),     // WF_LMAC_TOP BN1 (WF_ETBF)
    region(0x820f_b000, 0xa_4200, 0x400),     // WF_LMAC_TOP BN1 (WF_LPON)
    region(0x820f_c000, 0xa_4600, 0x200),     // WF_LMAC_TOP BN1 (WF_INT)
    region(0x820f_d000, 0xa_4800, 0x800),     // WF_LMAC_TOP BN1 (WF_MIB)
    region(0x820c_4000, 0xa_8000, 0x4000),    // WF_LMAC_TOP BN1 (WF_MUCOP)
    region(0x820b_0000, 0xa_e000, 0x1000),    // [APB2] WFSYS_ON
    region(0x8002_0000, 0xb_0000, 0x1_0000),  // WF_TOP_MISC_OFF
    region(0x8102_0000, 0xc_0000, 0x1_0000),  // WF_TOP_MISC_ON
    region(0x7c02_0000, 0xd_0000, 0x1_0000),  // CONN_INFRA, wfdma
    region(0x7c06_0000, 0xe_0000, 0x1_0000),  // CONN_INFRA, conn_host_csr_top
    region(0x7c00_0000, 0xf_0000, 0x1_0000),  // CONN_INFRA
    region(0x7002_0000, 0x1f_0000, 0x1_0000), // Reserved for CBTOP, can't switch
    region(0x7c50_0000, 0x6_0000, 0x20_0000), // remap
];

/// Keep device physical addresses distinct from BAR-relative offsets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Address {
    /// Register offset relative to the mapped BAR.
    Bar(u32),
    /// Device physical register address requiring translation.
    Physical(u32),
}

/// Complete translation of a single aligned 32-bit access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mapping {
    /// Fixed BAR offset; no remap selector change is required.
    Direct(u32),
    /// Level-one remap through a selected 64 KiB aperture.
    Level1 {
        /// High address bits programmed into the L1 selector.
        selector: u32,
        /// BAR offset inside the remap aperture.
        offset: u32,
    },
    /// Level-two remap of a full device register address.
    Level2 {
        /// Full physical address programmed into the L2 selector.
        address: u32,
    },
}

/// Address cannot be translated into an exclusive aligned BAR access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MappingError {
    /// The requested 32-bit register is not aligned.
    Alignment,
    /// Register or required remap aperture exceeds the actual BAR extent.
    OutsideBar,
    /// Direct access would interfere with the reserved remap owner.
    RemapOwned,
}

fn check_bar(offset: u32, bar_bytes: u64) -> Result<(), MappingError> {
    let end = u64::from(offset) + 4;
    if end > bar_bytes {
        return Err(MappingError::OutsideBar);
    }
    Ok(())
}

fn direct(offset: u32, bar_bytes: u64) -> Result<Mapping, MappingError> {
    check_bar(offset, bar_bytes)?;
    if offset == L1_SELECTOR
        || offset == L2_SELECTOR
        || (APERTURE..APERTURE + APERTURE_BYTES).contains(&offset)
    {
        return Err(MappingError::RemapOwned);
    }
    Ok(Mapping::Direct(offset))
}

/// Translate one register without touching device state.
///
/// # Errors
/// The address is unaligned, outside the actual BAR, or aliases a register
/// or aperture reserved for remap ownership.
pub fn map(address: Address, bar_bytes: u64) -> Result<Mapping, MappingError> {
    let raw = match address {
        Address::Bar(raw) | Address::Physical(raw) => raw,
    };
    if !raw.is_multiple_of(4) {
        return Err(MappingError::Alignment);
    }
    if matches!(address, Address::Bar(_)) {
        return direct(raw, bar_bytes);
    }
    for entry in FIXED {
        if let Some(delta) = raw.checked_sub(entry.physical)
            && delta < entry.bytes
        {
            return direct(entry.bar + delta, bar_bytes);
        }
    }
    check_bar(L1_SELECTOR, bar_bytes)?;
    if (0x1800_0000..0x18c0_0000).contains(&raw)
        || (0x7000_0000..0x7800_0000).contains(&raw)
        || (0x7c00_0000..0x7c40_0000).contains(&raw)
    {
        let offset = APERTURE + (raw & !L1_MASK);
        check_bar(offset, bar_bytes)?;
        Ok(Mapping::Level1 {
            selector: raw & L1_MASK,
            offset,
        })
    } else {
        check_bar(L2_SELECTOR, bar_bytes)?;
        check_bar(APERTURE, bar_bytes)?;
        Ok(Mapping::Level2 { address: raw })
    }
}

/// Exclusive BAR backend.
///
/// Reads must order prior posted writes to this device.
/// The kernel adapter must guarantee exclusive ownership across CPU and IRQ
/// contexts; in particular, both remap selectors must be readable.
pub trait Io {
    /// Backend failure while reading or writing a BAR register.
    type Error;

    /// Read an aligned little-endian 32-bit BAR register.
    ///
    /// # Errors
    /// Device or bus access failed.
    fn read32(&mut self, offset: u32) -> Result<u32, Self::Error>;

    /// Write an aligned little-endian 32-bit BAR register.
    ///
    /// # Errors
    /// Device or bus access failed; a failed write may have reached hardware.
    fn write32(&mut self, offset: u32, value: u32) -> Result<(), Self::Error>;
}

/// Checked register transaction or remap restoration failure.
#[derive(Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Address validation failed before touching the device.
    Mapping(MappingError),
    /// Previous remap restoration failed; recovery is required.
    Faulted,
    /// A bounded mapping scope already owns the selectors.
    ScopeActive,
    /// Bus access failed during selector setup or the target operation.
    Io(E),
    /// Selector readback does not match the requested mapping.
    SelectMismatch {
        /// Selector bits requested by the transaction.
        expected: u32,
        /// Selector bits actually read back.
        observed: u32,
    },
    /// Bus access failed while restoring an original selector.
    RestoreIo(E),
    /// Selector readback does not match the saved original value.
    RestoreMismatch {
        /// Saved selector value to restore.
        expected: u32,
        /// Selector value observed after restoration.
        observed: u32,
    },
    /// Read-modify-write value sets bits outside the supplied mask.
    ValueOutsideMask,
    /// A page aperture did not reproduce distinct, stable exact register reads.
    PageMismatch,
}

#[derive(Debug, Default)]
struct Selector {
    original: Option<u32>,
    selected: Option<u32>,
    dirty: bool,
}

impl Selector {
    fn save<B: Io>(&mut self, io: &mut B, offset: u32) -> Result<u32, Error<B::Error>> {
        if let Some(value) = self.original {
            return Ok(value);
        }
        let value = io.read32(offset).map_err(Error::Io)?;
        self.original = Some(value);
        Ok(value)
    }

    fn select<B: Io>(
        &mut self,
        io: &mut B,
        offset: u32,
        value: u32,
        mask: u32,
    ) -> Result<(), Error<B::Error>> {
        if self.selected == Some(value) {
            return Ok(());
        }
        // An unsuccessful write can have reached the device. Retain the
        // original and invalidate the selection before attempting it.
        self.dirty = true;
        self.selected = None;
        io.write32(offset, value).map_err(Error::Io)?;
        let observed = io.read32(offset).map_err(Error::Io)?;
        if observed & mask != value & mask {
            return Err(Error::SelectMismatch {
                expected: value & mask,
                observed: observed & mask,
            });
        }
        self.selected = Some(value);
        Ok(())
    }

    fn restoration(&self) -> Option<u32> {
        self.original.filter(|_| self.dirty)
    }
}

/// Read-only qualification of the page aperture under the original
/// serialized register owner. Only the owning physical session may retain
/// this token; a new session must qualify its own aperture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct L2Page(u32);

#[derive(Debug, Default)]
struct Scope {
    l1: Selector,
    l2: Selector,
    page: Option<L2Page>,
}

impl Scope {
    fn offset<B: Io>(&mut self, io: &mut B, mapping: Mapping) -> Result<u32, Error<B::Error>> {
        let (selector, offset, l2) = match mapping {
            Mapping::Direct(offset) => return Ok(offset),
            Mapping::Level1 { selector, offset } => (selector, offset, None),
            Mapping::Level2 { address } => {
                if let Some(L2Page(base)) = self.page
                    && address & L1_MASK == base
                {
                    (L2_L1_VALUE, APERTURE + (address & !L1_MASK), Some(base))
                } else {
                    (L2_L1_VALUE, APERTURE, Some(address))
                }
            }
        };
        let original = self.l1.save(io, L1_SELECTOR)?;
        if l2.is_some() {
            self.l2.save(io, L2_SELECTOR)?;
        }
        self.l1
            .select(io, L1_SELECTOR, (original & !L1_MASK) | selector, L1_MASK)?;
        if let Some(address) = l2 {
            self.l2.select(io, L2_SELECTOR, address, u32::MAX)?;
        }
        Ok(offset)
    }
}

// On hosted unwinding, restore the selectors as well. If restoration
// itself fails, Registers retains its sticky physical fault.
struct RestoreScope<'a, B: Io>(&'a mut Registers<B>);

impl<B: Io> Drop for RestoreScope<'_, B> {
    fn drop(&mut self) {
        let _ = self.0.finish_scope();
    }
}

/// Exclusive register owner; dynamic remaps restore after each ordinary
/// access or at the end of one explicitly bounded scope.
#[derive(Debug)]
pub struct Registers<B> {
    io: B,
    bar_bytes: u64,
    faulted: bool,
    scope: Option<Scope>,
}

impl<B: Io> Registers<B> {
    /// Bind an exclusively owned BAR backend.
    #[must_use = "use one owner for each device BAR"]
    pub const fn new(io: B, bar_bytes: u64) -> Self {
        Self {
            io,
            bar_bytes,
            faulted: false,
            scope: None,
        }
    }

    /// Whether a failed remap restoration has faulted the register owner.
    #[must_use = "a remap restore failure requires device recovery"]
    pub const fn is_faulted(&self) -> bool {
        self.faulted
    }

    /// Return the backend for platform reset and reinitialization.
    #[must_use = "retain the platform BAR owner during recovery"]
    pub fn into_backend(self) -> B {
        self.io
    }

    fn restore(&mut self, l1: u32, l2: Option<u32>) -> Result<(), Error<B::Error>> {
        // Always attempt both restores even if restoring L2 fails.
        let l2_result = if let Some(value) = l2 {
            self.io
                .write32(L2_SELECTOR, value)
                .map_err(Error::RestoreIo)
                .and_then(|()| self.io.read32(L2_SELECTOR).map_err(Error::RestoreIo))
                .and_then(|observed| {
                    if observed == value {
                        Ok(())
                    } else {
                        Err(Error::RestoreMismatch {
                            expected: value,
                            observed,
                        })
                    }
                })
        } else {
            Ok(())
        };
        let l1_result = self
            .io
            .write32(L1_SELECTOR, l1)
            .map_err(Error::RestoreIo)
            .and_then(|()| self.io.read32(L1_SELECTOR).map_err(Error::RestoreIo))
            .and_then(|observed| {
                if observed == l1 {
                    Ok(())
                } else {
                    Err(Error::RestoreMismatch {
                        expected: l1,
                        observed,
                    })
                }
            });
        let result = l2_result.and(l1_result);
        if result.is_err() {
            self.faulted = true;
        }
        result
    }

    fn finish_scope(&mut self) -> Result<(), Error<B::Error>> {
        let Some(scope) = self.scope.take() else {
            return Ok(());
        };
        if let Some(l1) = scope.l1.restoration() {
            self.restore(l1, scope.l2.restoration())?;
        }
        Ok(())
    }

    /// Retain the verified dynamic mappings only during one bounded,
    /// exclusively serialized operation. Direct registers remain available;
    /// every changed selector is verified before accessing its aperture.
    /// Restore the exact original selectors on success or error, and
    /// override an operation result with any restoration failure. No lock
    /// or device ownership may be released inside the operation.
    ///
    /// # Errors
    /// A nested scope, previously faulted owner, operation error or
    /// failed restoration. Restoration failure requires device recovery.
    pub fn scoped<R, E: From<Error<B::Error>>>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> Result<R, E>,
    ) -> Result<R, E> {
        self.scoped_with_page(None, operation)
    }

    /// Use a previously qualified page only within this serialized scope.
    /// The caller retains the original device and physical session.
    pub(crate) fn scoped_with_page<R, E: From<Error<B::Error>>>(
        &mut self,
        page: Option<L2Page>,
        operation: impl FnOnce(&mut Self) -> Result<R, E>,
    ) -> Result<R, E> {
        if self.faulted {
            return Err(Error::Faulted.into());
        }
        if self.scope.is_some() {
            return Err(Error::ScopeActive.into());
        }
        if page.is_some() {
            check_bar(APERTURE + APERTURE_BYTES - 4, self.bar_bytes)
                .map_err(|error| E::from(Error::Mapping(error)))?;
        }
        self.scope = Some(Scope {
            page,
            ..Scope::default()
        });
        let scope = RestoreScope(self);
        let result = operation(scope.0);
        scope.0.finish_scope().map_err(E::from)?;
        result
    }

    /// Establish a page mapping using two independently addressed,
    /// distinct, stable read-only witnesses. Compare exact reads before
    /// and after the offset reads; never write through an unproven alias.
    /// The owning session must still verify the original physical latch
    /// before and after this probe. The caller already owns a bounded
    /// scope, which restores selectors even when qualification fails.
    pub(crate) fn qualify_l2_page(
        &mut self,
        witnesses: [u32; 2],
    ) -> Result<L2Page, Error<B::Error>> {
        let [a, b] = witnesses;
        let base = a & L1_MASK;
        if a == b
            || b & L1_MASK != base
            || witnesses.iter().any(|&address| {
                map(Address::Physical(address), self.bar_bytes) != Ok(Mapping::Level2 { address })
            })
            || !self
                .scope
                .as_ref()
                .is_some_and(|scope| scope.page.is_none())
        {
            return Err(Error::PageMismatch);
        }
        check_bar(APERTURE + APERTURE_BYTES - 4, self.bar_bytes).map_err(Error::Mapping)?;
        let read_witnesses = |registers: &mut Self| {
            Ok::<_, Error<B::Error>>([
                registers.read(Address::Physical(a))?,
                registers.read(Address::Physical(b))?,
            ])
        };
        let exact = read_witnesses(self)?;
        if exact[0] == exact[1] || exact.contains(&u32::MAX) {
            return Err(Error::PageMismatch);
        }
        let page = L2Page(base);
        self.scope.as_mut().ok_or(Error::ScopeActive)?.page = Some(page);
        let offset = read_witnesses(self);
        // Never keep a candidate page on a failed or incomplete probe.
        self.scope.as_mut().ok_or(Error::ScopeActive)?.page = None;
        let offset = offset?;
        let after = read_witnesses(self)?;
        if exact != offset || exact != after {
            return Err(Error::PageMismatch);
        }
        self.scope.as_mut().ok_or(Error::ScopeActive)?.page = Some(page);
        Ok(page)
    }

    fn access<R>(
        &mut self,
        address: Address,
        operation: impl FnOnce(&mut B, u32) -> Result<R, B::Error>,
    ) -> Result<R, Error<B::Error>> {
        if self.faulted {
            return Err(Error::Faulted);
        }
        let mapping = map(address, self.bar_bytes).map_err(Error::Mapping)?;
        if let Mapping::Direct(offset) = mapping {
            return operation(&mut self.io, offset).map_err(Error::Io);
        }
        if let Some(scope) = &mut self.scope {
            let offset = scope.offset(&mut self.io, mapping)?;
            return operation(&mut self.io, offset).map_err(Error::Io);
        }
        self.scoped(|registers| {
            let scope = registers.scope.as_mut().ok_or(Error::ScopeActive)?;
            let offset = scope.offset(&mut registers.io, mapping)?;
            operation(&mut registers.io, offset).map_err(Error::Io)
        })
    }

    /// Read through a checked fixed or scoped dynamic mapping.
    ///
    /// # Errors
    /// Invalid address, failed bus access, or failed remap restoration.
    pub fn read(&mut self, address: Address) -> Result<u32, Error<B::Error>> {
        self.access(address, B::read32)
    }

    /// Write through a checked fixed or scoped dynamic mapping.
    ///
    /// # Errors
    /// Invalid address, failed bus access, or failed remap restoration.
    pub fn write(&mut self, address: Address, value: u32) -> Result<(), Error<B::Error>> {
        self.access(address, |io, offset| io.write32(offset, value))
    }

    /// Perform one read-modify-write within the same remap transaction.
    ///
    /// # Errors
    /// Value contains bits outside the mask, the mapping is invalid, or the
    /// device access/remap restoration fails.
    pub fn update(
        &mut self,
        address: Address,
        mask: u32,
        value: u32,
    ) -> Result<u32, Error<B::Error>> {
        if value & !mask != 0 {
            return Err(Error::ValueOutsideMask);
        }
        self.access(address, |io, offset| {
            let new = (io.read32(offset)? & !mask) | value;
            io.write32(offset, new)?;
            Ok(new)
        })
    }
}
