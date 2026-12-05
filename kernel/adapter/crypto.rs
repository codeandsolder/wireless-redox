// SPDX-License-Identifier: GPL-2.0-only
//! Shared native crypto provider. Kernel C helpers expose generic transform
//! allocation and scatterlist APIs; all protocol policy remains in Rust.

use core::{ffi::c_void, ptr::NonNull};
use kernel::{
    alloc::{KBox, flags::GFP_KERNEL},
    error::{Error, Result, to_result},
};
use wireless_mac80211::{
    bip,
    crypto::{Direction, Provider, aead},
    rx_security::{Algorithm, BipAlgorithm},
};

use super::streaming::erase;

unsafe extern "C" {
    fn wireless_redox_crypto_key_new(
        primitive: u32,
        key: *const u8,
        len: usize,
        tag: u32,
        out: *mut *mut c_void,
        request_size: *mut usize,
    ) -> i32;
    fn wireless_redox_crypto_key_free(primitive: u32, tfm: *mut c_void);
    fn wireless_redox_crypto_workspace_new(
        request_size: usize,
        capacity: u32,
        out: *mut *mut c_void,
    ) -> i32;
    fn wireless_redox_crypto_workspace_free(work: *mut c_void);
    fn wireless_redox_crypto_reset(work: *mut c_void);
    fn wireless_redox_crypto_append(work: *mut c_void, bytes: *const u8, len: usize) -> i32;
    fn wireless_redox_crypto_aead(
        work: *mut c_void,
        tfm: *mut c_void,
        iv: *const u8,
        iv_len: usize,
        assoc_len: u32,
        body_len: u32,
        decrypt: bool,
    ) -> i32;
    fn wireless_redox_crypto_hash_start(work: *mut c_void, tfm: *mut c_void) -> i32;
    fn wireless_redox_crypto_hash_update(work: *mut c_void, bytes: *const u8, len: usize) -> i32;
    fn wireless_redox_crypto_hash_finish(work: *mut c_void, tag: *mut u8) -> i32;
    fn wireless_redox_crypto_arc4_start(work: *mut c_void, seed: *const u8) -> i32;
    fn wireless_redox_crypto_arc4_update(work: *mut c_void, bytes: *mut u8, len: usize) -> i32;
    fn wireless_redox_crypto_crc32(state: u32, bytes: *const u8, len: usize) -> u32;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Suite {
    Data(Algorithm),
    Management(BipAlgorithm),
}

impl Suite {
    fn bytes(self) -> usize {
        match self {
            Self::Data(a) => a.key_bytes(),
            Self::Management(a) => a.key_bytes(),
        }
    }

    fn primitive(self) -> (u32, u32) {
        match self {
            Self::Data(Algorithm::Ccmp128) => (0, 8),
            Self::Data(Algorithm::Ccmp256) => (0, 16),
            Self::Data(Algorithm::Gcmp128 | Algorithm::Gcmp256)
            | Self::Management(BipAlgorithm::Gmac128 | BipAlgorithm::Gmac256) => (1, 16),
            Self::Management(BipAlgorithm::Cmac128 | BipAlgorithm::Cmac256) => (2, 16),
            Self::Data(Algorithm::Tkip) => (3, 4),
        }
    }
}

struct Material {
    bytes: KBox<[u8; 32]>,
    len: usize,
}

impl Drop for Material {
    fn drop(&mut self) {
        erase(&mut self.bytes[..]);
    }
}

/// Prepared transform and securely owned original key. Never clone or log
/// the material. KeyTable retains it through retirement and recovery.
pub(crate) struct Key {
    material: Material,
    suite: Suite,
    transform: *mut c_void,
    request_size: usize,
}

impl Key {
    pub(crate) fn new(suite: Suite, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != suite.bytes() {
            return Err(kernel::error::code::EINVAL);
        }
        let mut material = Material {
            bytes: KBox::new([0; 32], GFP_KERNEL)?,
            len: bytes.len(),
        };
        material.bytes[..bytes.len()].copy_from_slice(bytes);
        let (primitive, tag) = suite.primitive();
        let mut transform = core::ptr::null_mut();
        let mut request_size = 0;
        // SAFETY: input and exclusive output locations live through this
        // process-context allocation. On success we own the transform.
        to_result(unsafe {
            wireless_redox_crypto_key_new(
                primitive,
                material.bytes.as_ptr(),
                bytes.len(),
                tag,
                &mut transform,
                &mut request_size,
            )
        })?;
        Ok(Self {
            material,
            suite,
            transform,
            request_size,
        })
    }

    pub(crate) fn request_size(&self) -> usize {
        self.request_size
    }
}

impl AsRef<[u8]> for Key {
    fn as_ref(&self) -> &[u8] {
        &self.material.bytes[..self.material.len]
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the unique transform owner has no outstanding borrowed
        // operations; null represents the ARC4 library's per-request state.
        unsafe { wireless_redox_crypto_key_free(self.suite.primitive().0, self.transform) };
    }
}

// SAFETY: the key owns an immutable prepared synchronous transform. Linux
// supports concurrent requests using separate request state. Drop occurs
// only after the final borrow, and setkey is never called on a live key.
unsafe impl Send for Key {}
// SAFETY: no transform mutation or request-state sharing is exposed.
unsafe impl Sync for Key {}

/// Per-execution-context request storage. Allocate or grow during key
/// preparation; no packet-path allocation or transform-global lock.
pub(crate) struct Workspace {
    raw: NonNull<c_void>,
    request_size: usize,
    capacity: u32,
}

impl Workspace {
    pub(crate) fn new(request_size: usize, capacity: u32) -> Result<Self> {
        let mut raw = core::ptr::null_mut();
        // SAFETY: exclusive output is initialized on successful allocation.
        to_result(unsafe {
            wireless_redox_crypto_workspace_new(request_size, capacity, &mut raw)
        })?;
        Ok(Self {
            raw: NonNull::new(raw).ok_or(kernel::error::code::ENOMEM)?,
            request_size,
            capacity,
        })
    }

    /// Ensure a key's request fits before publishing it. Existing workspaces
    /// are reusable across keys and suites; replace only when larger.
    pub(crate) fn prepare(&mut self, key: &Key, capacity: u32) -> Result<()> {
        if key.request_size > self.request_size || capacity > self.capacity {
            *self = Self::new(
                self.request_size.max(key.request_size),
                self.capacity.max(capacity),
            )?;
        }
        Ok(())
    }

    fn operation<T>(&mut self, f: impl FnOnce(*mut c_void) -> Result<T>) -> Result<T> {
        let raw = self.raw.as_ptr();
        let result = f(raw);
        // SAFETY: every primitive is synchronous, even when it fails. Clear
        // descriptors and sensitive request context before borrows end.
        unsafe { wireless_redox_crypto_reset(raw) };
        result
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        // SAFETY: unique workspace, no synchronous operation outstanding.
        unsafe { wireless_redox_crypto_workspace_free(self.raw.as_ptr()) };
    }
}

// SAFETY: all operations borrow the uniquely owned request workspace.
unsafe impl Send for Workspace {}

fn size(bytes: usize) -> Result<u32> {
    u32::try_from(bytes).map_err(|_| kernel::error::code::EOVERFLOW)
}

impl Provider<Key> for Workspace {
    type Error = Error;

    fn aead(
        &mut self,
        key: &Key,
        algorithm: Algorithm,
        input: &aead::Input,
        body: &mut [&mut [u8]],
        tag: &mut [u8],
        direction: Direction,
    ) -> Result<()> {
        if key.suite != Suite::Data(algorithm) || aead::tag_bytes(algorithm) != Some(tag.len()) {
            return Err(kernel::error::code::EINVAL);
        }
        let body_len = body.iter().try_fold(0u32, |total, chunk| {
            total
                .checked_add(size(chunk.len())?)
                .ok_or(kernel::error::code::EOVERFLOW)
        })?;
        let assoc_len = size(input.aad().len())?;
        self.operation(|raw| {
            // SAFETY: read-only AAD and disjoint exclusive packet/tag spans
            // remain live through synchronous in-place AEAD. The C helper
            // maps each virtual page to an SG entry, including vmapped data.
            unsafe {
                to_result(wireless_redox_crypto_append(
                    raw,
                    input.aad().as_ptr(),
                    input.aad().len(),
                ))?;
                for chunk in body {
                    to_result(wireless_redox_crypto_append(
                        raw,
                        chunk.as_mut_ptr().cast_const(),
                        chunk.len(),
                    ))?;
                }
                to_result(wireless_redox_crypto_append(
                    raw,
                    tag.as_mut_ptr().cast_const(),
                    tag.len(),
                ))?;
                to_result(wireless_redox_crypto_aead(
                    raw,
                    key.transform,
                    input.nonce.bytes().as_ptr(),
                    input.nonce.bytes().len(),
                    assoc_len,
                    body_len,
                    direction == Direction::Open,
                ))
            }
        })
    }

    fn bip(
        &mut self,
        key: &Key,
        algorithm: BipAlgorithm,
        input: &bip::Input<'_>,
    ) -> Result<[u8; 16]> {
        if key.suite != Suite::Management(algorithm) || input.nonce.is_some() != algorithm.gmac() {
            return Err(kernel::error::code::EINVAL);
        }
        let mut tag = [0; 16];
        self.operation(|raw| {
            let spans = input.spans();
            // SAFETY: transform and all transcript slices remain borrowed
            // until the synchronous operation finishes. GMAC's associated
            // data is read-only and the only writable extent is the tag.
            unsafe {
                if let Some(nonce) = input.nonce {
                    let mut total = 0u32;
                    for span in spans {
                        total = total
                            .checked_add(size(span.len())?)
                            .ok_or(kernel::error::code::EOVERFLOW)?;
                        to_result(wireless_redox_crypto_append(raw, span.as_ptr(), span.len()))?;
                    }
                    to_result(wireless_redox_crypto_append(
                        raw,
                        tag.as_mut_ptr().cast_const(),
                        tag.len(),
                    ))?;
                    to_result(wireless_redox_crypto_aead(
                        raw,
                        key.transform,
                        nonce.as_ptr(),
                        nonce.len(),
                        total,
                        0,
                        false,
                    ))?;
                } else {
                    to_result(wireless_redox_crypto_hash_start(raw, key.transform))?;
                    for span in spans {
                        to_result(wireless_redox_crypto_hash_update(
                            raw,
                            span.as_ptr(),
                            span.len(),
                        ))?;
                    }
                    to_result(wireless_redox_crypto_hash_finish(raw, tag.as_mut_ptr()))?;
                }
            }
            Ok(tag)
        })
    }

    fn arc4(&mut self, seed: &[u8; 16], body: &mut [&mut [u8]], icv: &mut [u8; 4]) -> Result<()> {
        self.operation(|raw| {
            // SAFETY: seed and writable disjoint spans remain live. A single
            // initialized ARC4 context covers the payload and encrypted ICV.
            unsafe {
                to_result(wireless_redox_crypto_arc4_start(raw, seed.as_ptr()))?;
                for chunk in body {
                    to_result(wireless_redox_crypto_arc4_update(
                        raw,
                        chunk.as_mut_ptr(),
                        chunk.len(),
                    ))?;
                }
                to_result(wireless_redox_crypto_arc4_update(
                    raw,
                    icv.as_mut_ptr(),
                    icv.len(),
                ))
            }
        })
    }

    fn crc32(&mut self, state: u32, bytes: &[u8]) -> u32 {
        // SAFETY: read-only initialized bytes remain valid for the call.
        unsafe { wireless_redox_crypto_crc32(state, bytes.as_ptr(), bytes.len()) }
    }

    fn erase(&mut self, bytes: &mut [u8]) {
        erase(bytes);
    }
}

#[path = "crypto/kat.rs"]
mod kat;

// Both diagnostic composites link their own copy. Production owners never
// run this routine during packet processing or hardware initialization.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn wireless_redox_crypto_probe() -> i32 {
    kat::known_answers().map_or_else(|error| error.to_errno(), |()| 0)
}
