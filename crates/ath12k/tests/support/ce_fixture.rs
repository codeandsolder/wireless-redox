// SPDX-License-Identifier: GPL-2.0-only
//! Synthetic coherent allocation inventory, no actual device accesses.
use wireless_ath12k::{
    ce_hw::{Chip, DeviceSetup, Memory, PIPE_COUNT},
    ce_profile,
    srng_hw::{DmaRegion, Error, Msi},
    transport::BootIdentity,
};

pub fn device_setup(boot: BootIdentity, chip: Chip) -> Result<DeviceSetup, Error> {
    let mut memory = [Memory::default(); PIPE_COUNT];
    let mut msi = [None; PIPE_COUNT];
    for (index, (profile, regions)) in ce_profile::HOST.iter().zip(&mut memory).enumerate() {
        let base = 0x10_0000 + u64::try_from(index).map_err(|_| Error::Extent)? * 0x10_0000;
        if profile.source_entries != 0 {
            regions.source = Some(DmaRegion::new(base, profile.source_entries * 16)?);
        }
        if profile.destination_entries != 0 {
            regions.destination = Some(DmaRegion::new(
                base + 0x1_0000,
                profile.destination_entries * 8,
            )?);
            regions.status = Some(DmaRegion::new(
                base + 0x2_0000,
                profile.destination_entries * 16,
            )?);
        }
        if chip == Chip::Qcn6432 && profile.flags & ce_profile::DISABLE_INTERRUPT == 0 {
            msi[index] = Some(Msi {
                address: 0x8000_0000,
                data: u32::try_from(index).map_err(|_| Error::Extent)?,
            });
        }
    }
    Ok(DeviceSetup {
        chip,
        boot,
        profiles: ce_profile::HOST,
        memory,
        read_pointers: DmaRegion::new(0x10000, 512)?,
        msi,
    })
}
