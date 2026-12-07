// SPDX-License-Identifier: GPL-2.0-only
//! Original Linux netdev transmit skb reference before native DMA admission.
//! Linux retains ownership only on NETDEV_TX_BUSY; the caller must not
//! modify the skb before it has committed to consuming it.

use core::ptr::NonNull;
use kernel::{bindings::sk_buff, prelude::*};
use wireless_cfg80211::runtime::control_port::Transmit;
use wireless_ieee80211::msdu::EthernetHeader;

unsafe extern "C" {
    fn wireless_redox_skb_free(packet: *mut sk_buff);
    fn wireless_redox_skb_length(packet: *const sk_buff) -> u32;
    fn wireless_redox_host_control_skb(
        header: *const u8,
        payload: *const u8,
        len: u32,
    ) -> *mut sk_buff;
    fn wireless_redox_host_skb_header(packet: *const sk_buff, header: *mut u8) -> c_int;
    fn wireless_redox_host_skb_prepare(packet: *mut sk_buff, output: *mut *mut sk_buff) -> c_int;
}

pub(crate) struct HostSkb(NonNull<sk_buff>);

// SAFETY: exactly one skb reference, with exclusive metadata access after
// ndo_start_xmit transfers ownership. The kernel supports cross-CPU free.
unsafe impl Send for HostSkb {}

impl HostSkb {
    /// # Safety
    /// The caller transfers one live skb reference, retaining no access
    /// that can mutate its metadata or payload. Any shared data must
    /// remain immutable for the lifetime of a direct DMA mapping;
    /// prepare() establishes exclusive linear data before mutable use.
    pub(crate) unsafe fn from_raw(raw: *mut sk_buff) -> Result<Self> {
        Ok(Self(NonNull::new(raw).ok_or(EINVAL)?))
    }

    /// Reconstitute the original exclusively owned prepared CPU skb.
    ///
    /// # Safety
    /// Caller transfers the one live skb reference, without a DMA mapping
    /// or any retained borrows.
    pub(super) unsafe fn from_prepared(raw: NonNull<sk_buff>) -> Self {
        Self(raw)
    }

    /// Construct exactly one original skb for the accepted netlink payload.
    /// No intermediate contiguous Ethernet buffer is allocated.
    pub(crate) fn control(request: &Transmit<'_>) -> Result<Self> {
        let header = request.header().to_wire();
        let payload = request.payload();
        let len = u32::try_from(payload.len()).map_err(|_| EINVAL)?;
        // SAFETY: both immutable slices remain live for the complete
        // allocating copy; the returned skb carries one owned reference.
        let raw =
            unsafe { wireless_redox_host_control_skb(header.as_ptr(), payload.as_ptr(), len) };
        Ok(Self(NonNull::new(raw).ok_or(ENOMEM)?))
    }

    /// Read the original 14-byte Ethernet header without linearizing or
    /// modifying a potentially fragmented skb. Suitable before TX admission.
    pub(crate) fn header(&self) -> Option<EthernetHeader> {
        let mut bytes = [0; 14];
        // SAFETY: the live skb reference is immutable and the helper writes
        // at most the fixed initialized Ethernet header buffer.
        if unsafe { wireless_redox_host_skb_header(self.0.as_ptr(), bytes.as_mut_ptr()) } != 0 {
            return None;
        }
        let [d0, d1, d2, d3, d4, d5, s0, s1, s2, s3, s4, s5, hi, lo] = bytes;
        Some(EthernetHeader {
            destination: [d0, d1, d2, d3, d4, d5],
            source: [s0, s1, s2, s3, s4, s5],
            protocol: u16::from_be_bytes([hi, lo]),
        })
    }

    pub(crate) fn len(&self) -> u32 {
        // SAFETY: the skb reference is live and metadata is not mutated.
        unsafe { wireless_redox_skb_length(self.0.as_ptr()) }
    }

    pub(super) fn raw(&self) -> *mut sk_buff {
        self.0.as_ptr()
    }

    pub(crate) fn into_raw(self) -> *mut sk_buff {
        let raw = self.0.as_ptr();
        core::mem::forget(self);
        raw
    }

    /// Process-context shape and checksum qualification. Preserve the
    /// original allocation in the common linear, unshared case.
    /// The helper consumes the skb on every return.
    pub(crate) fn prepare(self) -> Result<Self> {
        let mut output = core::ptr::null_mut();
        // SAFETY: transfer the unique original skb reference and a writable
        // out pointer. The helper owns and frees the input on failure.
        kernel::error::to_result(unsafe {
            wireless_redox_host_skb_prepare(self.into_raw(), &mut output)
        })?;
        Ok(Self(NonNull::new(output).ok_or(EIO)?))
    }
}

impl Drop for HostSkb {
    fn drop(&mut self) {
        // SAFETY: the original reference has not been consumed or DMA mapped.
        unsafe { wireless_redox_skb_free(self.0.as_ptr()) };
    }
}
