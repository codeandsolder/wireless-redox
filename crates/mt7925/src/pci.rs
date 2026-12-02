// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2023 MediaTek Inc.
// Hardware constants: mt7925/pci.c, mt7925/mt7925.h, mt792x_regs.h.
//! MT7925 `PCIe` identity and WFDMA ring inventory.

pub const VENDOR_ID: u16 = 0x14c3;
pub const RAM_FIRMWARE: &str = "mediatek/mt7925/WIFI_RAM_CODE_MT7925_1_1.bin";
pub const ROM_PATCH: &str = "mediatek/mt7925/WIFI_MT7925_PATCH_MCU_1_1_hdr.bin";
pub const DMA_ADDRESS_BITS: u32 = 32;
pub const RX_ALLOCATION_BYTES: usize = 2048;
pub const TX_TOKEN_COUNT: u16 = 8192;
pub const WFDMA_BASE: u32 = 0xd_4000;

#[must_use = "bind only PCI functions qualified for the MT7925 profile"]
pub const fn matches(vendor: u16, device: u16) -> bool {
    vendor == VENDOR_ID && matches!(device, 0x7925 | 0x0717)
}

/// Physical hardware ring, independent of logical MAC queue aliases.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RingKind {
    TxData,
    TxMcu,
    TxFirmware,
    RxMcu,
    RxData,
}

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
    pub descriptor_base: u32,
    pub count: u32,
    pub cpu_index: u32,
    pub dma_index: u32,
}

/// Profile-specific geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RingSpec {
    pub count: usize,
    pub registers: RingRegisters,
}

impl RingKind {
    #[must_use = "select the hardware TX or RX direction"]
    pub const fn is_tx(self) -> bool {
        matches!(self, Self::TxData | Self::TxMcu | Self::TxFirmware)
    }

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryError {
    Misaligned,
    TooShort,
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

    #[must_use = "program the validated descriptor base"]
    pub const fn base(self) -> u32 {
        self.base
    }

    #[must_use = "bind memory to the intended hardware ring"]
    pub const fn kind(self) -> RingKind {
        self.kind
    }
}
