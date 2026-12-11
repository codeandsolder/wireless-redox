// SPDX-License-Identifier: GPL-2.0-only
//! Station-local deferred ownership retired by the qualified WM image.
//! These checks do not establish host event publication or a DMA fence.

use super::{Layout, Observation};

const PRIVATE_STRIDE: u32 = 0x124;
const PRIVATE_POINTER: u32 = 0x14;
const TIMER_HEAD_MAGIC: u32 = 0x0223_0e98;

impl Layout {
    pub(super) fn observe_private<E>(
        self,
        wlan: u16,
        station_base: u32,
        read: &mut impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Observation, E> {
        let base = self.private_base + u32::from(wlan) * PRIVATE_STRIDE;
        let identity = read(station_base)?;
        let pointer = read(station_base + PRIVATE_POINTER)?;
        let timer_head = read(TIMER_HEAD_MAGIC)?;
        if [identity, pointer, timer_head].contains(&u32::MAX) {
            return Ok(Observation::Unavailable);
        }
        // Never follow a runtime pointer into an unqualified address.
        if identity & 0xffff != u32::from(wlan) || pointer != base || timer_head != 0xfedc_ba98 {
            return Ok(Observation::LayoutMismatch);
        }
        // e00856a0 clears eighteen halfword indices and eighteen byte flags.
        let mut clean = true;
        for offset in (0x0c..0x30).step_by(4) {
            clean &= read(base + offset)? == u32::MAX;
        }
        for offset in (0x30..0x40).step_by(4) {
            clean &= read(base + offset)? == 0;
        }
        let [first, second, ..] = read(base + 0x40)?.to_le_bytes();
        clean &= first == 0 && second == 0;
        // The three callback handles and intrusive timer nodes are retired
        // via e0086572 and e0028e58. e0028ddc clears both link words, but
        // the timer state word can retain its cancellation marker.
        for slot in 0..3 {
            for offset in [0x4c + slot * 12, 0x68 + slot * 28, 0x6c + slot * 28] {
                let value = read(base + offset)?;
                if value == u32::MAX {
                    return Ok(Observation::Unavailable);
                }
                clean &= value == 0;
            }
        }
        let pointer_after = read(station_base + PRIVATE_POINTER)?;
        let identity_after = read(station_base)?;
        let timer_head_after = read(TIMER_HEAD_MAGIC)?;
        if [pointer_after, identity_after, timer_head_after].contains(&u32::MAX) {
            return Ok(Observation::Unavailable);
        }
        if pointer_after != pointer
            || identity_after & 0xffff != u32::from(wlan)
            || timer_head_after != timer_head
        {
            return Ok(Observation::LayoutMismatch);
        }
        Ok(if clean {
            Observation::Clean
        } else {
            Observation::Pending
        })
    }
}
