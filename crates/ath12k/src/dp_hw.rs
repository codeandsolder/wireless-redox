// SPDX-License-Identifier: GPL-2.0-only
//! Wave 7 datapath configuration before WMI INIT.
//!
//! Register geometry follows backports 7.2 `wifi7/hal.c`, `wifi7/hal.h`,
//! `wifi7/hal_qcn9274.c`, `dp.c`, `dp_rx.c` and downstream patches 701/733.
//! Both chips use the IPQ5332 WBM release profile and four REO rings.

use crate::{
    qmi_target::DeviceMemory,
    srng::{self, Geometry},
    srng_hw::{
        self, Direction, DmaRegion, Interrupt, Io, Msi, Parameters, Register, Registers, Space,
    },
    transport::BootIdentity,
    wmi_init,
};

pub const REO_COUNT: usize = 4;
pub const REO_ENTRIES: u32 = 2048;
pub const REO_DESCRIPTOR_BYTES: u32 = 32;
pub const PPT_BYTES: u32 = 4 * crate::cookie::COOKIE_PAGES as u32;

const REO_BASE: u32 = 0x00a3_8000;
const WBM_BASE: u32 = 0x00a3_4000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Cmem,
    WrongBoot,
    Ring(srng::Error),
    Hardware(srng_hw::Error),
    Interrupt,
}

impl From<srng::Error> for Error {
    fn from(error: srng::Error) -> Self {
        Self::Ring(error)
    }
}

impl From<srng_hw::Error> for Error {
    fn from(error: srng_hw::Error) -> Self {
        Self::Hardware(error)
    }
}

/// QMI-reported CMEM base, with room for the hardware's entire PPT.
/// CMEM uses a device register aperture, not a host DMA address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cmem {
    boot: BootIdentity,
    base: u32,
}

impl Cmem {
    /// # Errors
    /// Requires an aligned, nonzero 32-bit device offset and complete PPT.
    pub fn new(boot: BootIdentity, memory: DeviceMemory) -> Result<Self, Error> {
        let start = u32::try_from(memory.start).map_err(|_| Error::Cmem)?;
        if start == 0
            || !start.is_multiple_of(4)
            || memory.size < u64::from(PPT_BYTES)
            || start.checked_add(PPT_BYTES - 4).is_none()
        {
            return Err(Error::Cmem);
        }
        Ok(Self { boot, base: start })
    }

    #[must_use = "bind the CMEM aperture to the same hardware boot"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }

    #[must_use = "use the validated device aperture for PPT programming"]
    pub const fn base(self) -> u32 {
        self.base
    }

    fn configure<I: Io>(self, io: &mut I) -> Result<(), I::Error> {
        // CMEM upper address field = 0x10; cookie bits 0..8 SPT, 9..19 PPT.
        const COMMON: u32 = 0x10 | (19 << 8) | (8 << 13) | (1 << 18);
        io.write32(device(REO_BASE + 0x6c), self.base)?;
        io.write32(device(REO_BASE + 0x70), COMMON | (1 << 19) | (1 << 20))?;
        io.write32(device(WBM_BASE + 0x40), self.base)?;
        io.write32(device(WBM_BASE + 0x44), COMMON)?;
        let indication = device(WBM_BASE + 0x90);
        let old = io.read32(indication)?;
        io.write32(indication, old | 0xb)?;
        let conversion = device(WBM_BASE + 0x94);
        let old = io.read32(conversion)?;
        // Patch 733: rings 0,1,2,3,5. Preserve unrelated register bits.
        io.write32(conversion, old | 0x15e)
    }
}

const fn device(offset: u32) -> Register {
    Register {
        space: Space::Device,
        offset,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Memory {
    pub rings: [DmaRegion; REO_COUNT],
    /// The same device-wide RDP table used by CE.
    pub read_pointers: DmaRegion,
    /// Real MSI assignments on QCN6432; direct IRQs on IPQ5332.
    pub msi: [Option<Msi>; REO_COUNT],
}

/// Validate the entire configuration before changing hardware. Platform
/// retains ownership of every DMA allocation, including on partial failure.
#[derive(Debug)]
pub struct Plan {
    init: wmi_init::Plan,
    cmem: Cmem,
    read_pointers: DmaRegion,
    rings: [srng_hw::Plan; REO_COUNT],
}

impl Plan {
    /// # Errors
    /// Rejects overlapping regions, missing pointer slots, invalid geometry
    /// and MSI assignments inconsistent with the physical chip.
    pub fn new(init: wmi_init::Plan, cmem: Cmem, memory: Memory) -> Result<Self, Error> {
        if cmem.boot != init.boot {
            return Err(Error::WrongBoot);
        }
        for (index, ring) in memory.rings.iter().enumerate() {
            if ring.overlaps(memory.read_pointers)
                || memory.rings[..index]
                    .iter()
                    .any(|other| ring.overlaps(*other))
            {
                return Err(Error::Hardware(srng_hw::Error::Overlap));
            }
        }
        let [first, second, third, fourth] = memory.rings;
        let [irq0, irq1, irq2, irq3] = memory.msi;
        let build =
            |index, ring, msi| reo_plan(init.chip(), memory.read_pointers, index, ring, msi);
        Ok(Self {
            init,
            cmem,
            read_pointers: memory.read_pointers,
            rings: [
                build(0, first, irq0)?,
                build(1, second, irq1)?,
                build(2, third, irq2)?,
                build(3, fourth, irq3)?,
            ],
        })
    }

    /// Initialize cookie-conversion registers and every REO destination ring
    /// in reference order. No descriptor or pointer storage may be released
    /// on failure until the platform fences the hardware.
    ///
    /// # Errors
    /// Propagates the first failed MMIO or DMA operation; no witness escapes.
    pub fn initialize<I: Io>(self, io: &mut I) -> Result<Initialized, I::Error> {
        self.cmem.configure(io)?;
        let parameters = self.rings.each_ref().map(srng_hw::Plan::parameters);
        for ring in self.rings {
            ring.initialize(io)?;
        }
        Ok(Initialized {
            init: self.init,
            cmem: self.cmem,
            read_pointers: self.read_pointers,
            rings: parameters,
        })
    }
}

fn reo_plan(
    chip: crate::ce_hw::Chip,
    pointers: DmaRegion,
    index: u8,
    ring: DmaRegion,
    msi: Option<Msi>,
) -> Result<srng_hw::Plan, Error> {
    if (chip == crate::ce_hw::Chip::Qcn6432) != msi.is_some() {
        return Err(Error::Interrupt);
    }
    // Both chips' REO1 base = 0x500, stride = 0x78; HP stride = 8.
    let index = u32::from(index);
    let id = u8::try_from(index + 1).map_err(|_| Error::Hardware(srng_hw::Error::Field))?;
    let geometry = Geometry::new(REO_ENTRIES, REO_DESCRIPTOR_BYTES)?;
    Ok(srng_hw::Plan::new(Parameters {
        registers: Registers::new(
            Space::Device,
            REO_BASE + 0x500 + index * 0x78,
            REO_BASE + 0x3048 + index * 8,
        )?,
        direction: Direction::Destination,
        ring_id: id,
        geometry,
        ring,
        remote: pointers.slice(u32::from(id) * 4, 4)?,
        interrupt: Interrupt {
            msi,
            batch_entries: 128,
            timer_us: 500,
            low_entries: 0,
        },
    })?)
}

/// Witness for initialized pre-INIT hardware. It does not claim that the
/// PPT/SPT contents, remaining datapath rings or HTT setup are operational.
#[derive(Debug)]
pub struct Initialized {
    init: wmi_init::Plan,
    cmem: Cmem,
    read_pointers: DmaRegion,
    rings: [Parameters; REO_COUNT],
}

impl Initialized {
    #[must_use = "publish INIT only for this exact discovered radio plan"]
    pub const fn init(&self) -> &wmi_init::Plan {
        &self.init
    }

    #[must_use = "use the configured CMEM aperture for cookie page setup"]
    pub const fn cmem(&self) -> Cmem {
        self.cmem
    }

    #[must_use = "reuse the same device-wide pointer table for LMAC rings"]
    pub const fn read_pointers(&self) -> DmaRegion {
        self.read_pointers
    }

    #[must_use = "construct consumers with the actual initialized DMA geometry"]
    pub const fn rings(&self) -> &[Parameters; REO_COUNT] {
        &self.rings
    }
}
