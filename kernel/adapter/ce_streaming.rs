// SPDX-License-Identifier: GPL-2.0-only
//! CE-specific streaming geometry over shared Linux DMA ownership.

use core::num::NonZeroU16;
use kernel::prelude::*;
use wireless_ath12k::{
    ce_owner::{Buffer, SyncFailure},
    ce_wire::Window,
    rx_fragment::ReplaySlot,
    rx_reinject,
};

use super::streaming::{CpuPacket, DeviceRef, Reassembled, Rx, RxExtent, Tx};

impl Tx {
    pub(crate) fn prepare(
        device: DeviceRef,
        bytes: NonZeroU16,
        encode: impl FnOnce(&mut [u8]) -> Result,
    ) -> Result<Buffer<Self>> {
        Self::ce_buffer(Self::prepare_raw(device, bytes, encode)?)
    }

    /// Sensitive WMI command storage is erased after unmap on every exit.
    pub(crate) fn prepare_ce_sensitive(
        device: DeviceRef,
        bytes: NonZeroU16,
        encode: impl FnOnce(&mut [u8]) -> Result,
    ) -> Result<Buffer<Self>> {
        Self::ce_buffer(Self::prepare_sensitive(device, bytes, encode)?)
    }

    fn ce_buffer(owner: Self) -> Result<Buffer<Self>> {
        let (address, bytes) = owner.extent();
        let window = Window::new(address, bytes).map_err(|_| EOVERFLOW)?;
        Ok(Buffer::new(window, owner))
    }
}

impl Rx {
    /// CE posts the actual linear tailroom returned by the skb allocator.
    pub(crate) fn prepare(device: DeviceRef, bytes: NonZeroU16) -> Result<Buffer<Self>> {
        let owner = Self::prepare_raw(device, bytes, RxExtent::Tailroom)?;
        let (address, bytes) = owner.extent();
        let window = Window::new(address, bytes).map_err(|_| EOVERFLOW)?;
        Ok(Buffer::new(window, owner))
    }

    /// Retire the exact original mapping even when the completion is empty.
    pub(crate) fn complete(
        self,
        window: Window,
        length: Option<NonZeroU16>,
    ) -> core::result::Result<CpuPacket, SyncFailure<Self, Error>> {
        self.complete_raw(
            window.address(),
            window.bytes(),
            length.map_or(0, NonZeroU16::get),
        )
        .map_err(|failure| SyncFailure {
            reason: failure.reason,
            owner: failure.owner,
        })
    }
}

impl Reassembled<ReplaySlot> {
    pub(crate) fn map(&mut self, device: DeviceRef, frame: u16) -> Result<rx_reinject::Window> {
        let bytes = wireless_ath12k::rx_compact::DESCRIPTOR_BYTES_U16
            .checked_add(frame)
            .and_then(NonZeroU16::new)
            .ok_or(EOVERFLOW)?;
        self.map_raw(device, bytes, |address, extent| {
            rx_reinject::Window::new(address, extent, frame).map_err(|_| EINVAL)
        })
    }

    pub(super) fn sync(&mut self, window: rx_reinject::Window) -> Result {
        self.sync_raw(window.address(), window.mapped_bytes())
    }
}
