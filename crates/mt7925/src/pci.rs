// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2023 MediaTek Inc.
// Hardware constants: mt7925/pci.c, mt7925/mt7925.h, mt792x_regs.h.
//! MT7925 `PCIe` identity and WFDMA ring inventory.

/// `MediaTek` PCI vendor identifier.
pub const VENDOR_ID: u16 = 0x14c3;
/// Linux firmware request path for the MT7925 WM RAM image.
pub const RAM_FIRMWARE: &core::ffi::CStr = c"mediatek/mt7925/WIFI_RAM_CODE_MT7925_1_1.bin";
/// Linux firmware request path for the MT7925 ROM patch.
pub const ROM_PATCH: &core::ffi::CStr = c"mediatek/mt7925/WIFI_MT7925_PATCH_MCU_1_1_hdr.bin";
/// Complete MT7925 BAR0 register aperture required by the fixed map.
pub const BAR_BYTES: usize = 0x20_0000;
/// Supported DMA address width for both coherent and streaming mappings.
pub const DMA_ADDRESS_BITS: u32 = 32;
/// Reference allocation size of each receive buffer before host metadata.
pub const RX_ALLOCATION_BYTES: usize = 2048;
/// Number of firmware-owned TX token identifiers.
pub const TX_TOKEN_COUNT: u16 = 8192;
/// BAR-relative base of the WFDMA register block.
pub const WFDMA_BASE: u32 = 0xd_4000;

/// Match the two supported MT7925 PCI device identifiers.
#[must_use = "bind only PCI functions qualified for the MT7925 profile"]
pub const fn matches(vendor: u16, device: u16) -> bool {
    vendor == VENDOR_ID && matches!(device, 0x7925 | 0x0717)
}

/// Physical hardware ring, independent of logical MAC queue aliases.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RingKind {
    /// Data transmit ring, hardware index zero.
    TxData,
    /// Normal MCU command ring, hardware index fifteen.
    TxMcu,
    /// Raw firmware download ring, hardware index sixteen.
    TxFirmware,
    /// MCU response and event receive ring, hardware index zero.
    RxMcu,
    /// Data receive ring, hardware index two.
    RxData,
}

/// Complete physical ring inventory in profile initialization order.
pub const RINGS: [RingKind; 5] = [
    RingKind::TxData,
    RingKind::TxMcu,
    RingKind::TxFirmware,
    RingKind::RxMcu,
    RingKind::RxData,
];

/// BAR-relative WFDMA register offsets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RingRegisters {
    /// Register holding the coherent descriptor DMA base address.
    pub descriptor_base: u32,
    /// Register holding the ring descriptor count.
    pub count: u32,
    /// CPU producer index register.
    pub cpu_index: u32,
    /// DMA consumer index register.
    pub dma_index: u32,
}

/// Profile-specific geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RingSpec {
    /// Number of coherent descriptors required by the ring profile.
    pub count: usize,
    /// Fixed BAR offsets of this physical ring.
    pub registers: RingRegisters,
}

impl RingKind {
    /// Whether this ring transfers data from host to device.
    #[must_use = "select the hardware TX or RX direction"]
    pub const fn is_tx(self) -> bool {
        matches!(self, Self::TxData | Self::TxMcu | Self::TxFirmware)
    }

    /// Return the required descriptor count and fixed register block.
    #[must_use = "allocate the exact hardware ring geometry"]
    pub const fn spec(self) -> RingSpec {
        let (index, count) = match self {
            Self::TxData => (0, 2048),
            Self::TxMcu => (15, 256),
            Self::TxFirmware => (16, 128),
            Self::RxMcu => (0, 512),
            Self::RxData => (2, 1536),
        };
        let direction_base = if self.is_tx() { 0x300 } else { 0x500 };
        let base = WFDMA_BASE + direction_base + 16 * index;
        RingSpec {
            count,
            registers: RingRegisters {
                descriptor_base: base,
                count: base + 4,
                cpu_index: base + 8,
                dma_index: base + 12,
            },
        }
    }

    /// The reference reserves two TX entries and one RX entry.
    #[must_use = "never make the producer indistinguishable from the consumer"]
    pub const fn capacity(self) -> usize {
        self.spec().count - if self.is_tx() { 2 } else { 1 }
    }
}

/// Checked coherent descriptor allocation, below the 32-bit DMA aperture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RingMemory {
    base: u32,
    kind: RingKind,
}

/// Invalid coherent ring allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryError {
    /// Descriptor base is not aligned to a 16-byte descriptor.
    Misaligned,
    /// Allocation cannot contain the complete profile ring.
    TooShort,
    /// Descriptor extent crosses the 32-bit DMA aperture.
    AddressWidth,
}

impl RingMemory {
    /// Validate the complete descriptor extent and the ring base alignment.
    ///
    /// # Errors
    /// The allocation is too short, unaligned or outside the device aperture.
    pub fn new(kind: RingKind, base: u64, bytes: usize) -> Result<Self, MemoryError> {
        if !base.is_multiple_of(16) {
            return Err(MemoryError::Misaligned);
        }
        let required = kind.spec().count * 16;
        if bytes < required {
            return Err(MemoryError::TooShort);
        }
        let end = base
            .checked_add(u64::try_from(required - 1).map_err(|_| MemoryError::AddressWidth)?)
            .ok_or(MemoryError::AddressWidth)?;
        u32::try_from(end).map_err(|_| MemoryError::AddressWidth)?;
        Ok(Self {
            base: u32::try_from(base).map_err(|_| MemoryError::AddressWidth)?,
            kind,
        })
    }

    /// Validated 32-bit coherent descriptor base.
    #[must_use = "program the validated descriptor base"]
    pub const fn base(self) -> u32 {
        self.base
    }

    /// Physical ring associated with this allocation.
    #[must_use = "bind memory to the intended hardware ring"]
    pub const fn kind(self) -> RingKind {
        self.kind
    }
}
