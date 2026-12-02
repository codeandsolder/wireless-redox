// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    cookie::ConversionPage,
    cookie_hw::{DeviceLayout, Page, SPT_BYTES, SptAddress},
    srng_hw::DmaRegion,
};
fn checked<T, E: core::fmt::Debug>(value: Result<T, E>) -> Result<T, String> {
    value.map_err(|error| format!("{error:?}"))
}
pub fn spt(address: u64) -> Result<SptAddress, String> {
    checked(SptAddress::new(checked(DmaRegion::new(
        address, SPT_BYTES,
    ))?))
}

pub fn pages(layout: DeviceLayout, source: usize, count: usize) -> Result<Vec<Page>, String> {
    let source_base = u64::try_from(source).map_err(|error| format!("{error:?}"))? * 0x0100_0000;
    (0..layout.pages())
        .map(|index| {
            let slot = layout.ppt_slot(index).ok_or("invalid slot")?;
            let identity = NonZeroU64::new(0x1000_0000 + source_base + u64::from(index) * 4096)
                .ok_or("identity")?;
            let local = spt(0x0010_0000 + source_base + u64::from(index) * 4096)?;
            let conversion = checked(ConversionPage::new(
                slot,
                identity,
                NonZeroU32::MIN.saturating_add(7),
            ))?;
            let mut partners = [None; 3];
            if layout.rx.first_page(0).is_ok_and(|first| slot >= first) {
                for (target, view) in partners[..count].iter_mut().enumerate() {
                    if target != source {
                        *view = Some(spt(local.region().address() + 0x0800_0000)?);
                    }
                }
            }
            Ok(Page {
                conversion,
                local,
                partners,
            })
        })
        .collect()
}
