// SPDX-License-Identifier: GPL-2.0-only
//! Concrete skb and DMA ownership for ordinary TCL data transmission.
//!
//! Every successful map is retained before validating its wire address.
//! Failed preparation leaves the original skb unmapped and with its caller.
//! No mapped payload is copied; only the hardware extension is allocated.

use super::{ce, completions, packets, streaming};
use core::{
    num::{NonZeroU16, NonZeroU32},
    ptr::NonNull,
};
use kernel::{
    bindings::{device, sk_buff},
    prelude::*,
};
use wireless_ath12k::{
    cookie_pool::{self, Identity},
    dp_hw::{self, Role},
    platform_lifecycle::Quiesced,
    srng,
    tcl::{self, Checksums, CommandBuffer, ExtensionMode, Mapping},
    transport::BootIdentity,
    tx_owner::{Submission, SubmitError},
    tx_packet::{Admission, Payload, Policy},
};

unsafe extern "C" {
    fn wireless_redox_skb_free(packet: *mut sk_buff);
    fn wireless_redox_tx_shape(
        packet: *const sk_buff,
        head: *mut u32,
        total: *mut u32,
        fragments: *mut u32,
        partial: *mut bool,
        gso: *mut bool,
    ) -> c_int;
    fn wireless_redox_tx_fragment(packet: *const sk_buff, index: u32, bytes: *mut u32) -> c_int;
    fn wireless_redox_tx_map(
        dev: *mut device,
        packet: *mut sk_buff,
        piece: u32,
        bytes: u32,
        address: *mut u64,
    ) -> c_int;
    fn wireless_redox_tx_unmap(dev: *mut device, address: u64, bytes: u32, fragment: bool);
}

/// One owned kernel skb reference. No operation exposes mutable packet
/// storage while a prepared or published transmission owns its DMA maps.
pub struct Skb(NonNull<sk_buff>);

// SAFETY: the unique skb reference is transferred, not shared mutably;
// the kernel permits freeing and consuming an skb on any CPU.
unsafe impl Send for Skb {}

impl Skb {
    /// # Safety
    /// The caller transfers one live skb reference, exclusive metadata
    /// access, and immutable payload for the full lifetime of its DMA.
    /// No other producer may modify the packet or its fragment list.
    pub unsafe fn from_raw(raw: *mut sk_buff) -> Result<Self> {
        Ok(Self(NonNull::new(raw).ok_or(EINVAL)?))
    }

    /// Transfer the unmapped skb back to its upper-layer owner.
    pub fn into_raw(self) -> *mut sk_buff {
        let raw = self.0.as_ptr();
        core::mem::forget(self);
        raw
    }
}

impl Drop for Skb {
    fn drop(&mut self) {
        // SAFETY: this is the original owned, never-mapped or unmapped skb.
        unsafe { wireless_redox_skb_free(self.0.as_ptr()) };
    }
}

struct Shape {
    head: u32,
    total: u32,
    fragments: [u32; tcl::EXTENSION_BUFFERS],
    count: usize,
    partial: bool,
}

impl Shape {
    fn read(packet: &Skb) -> Result<Self> {
        let mut shape = Self {
            head: 0,
            total: 0,
            fragments: [0; tcl::EXTENSION_BUFFERS],
            count: 0,
            partial: false,
        };
        let mut count = 0;
        let mut gso = false;
        // SAFETY: unique live immutable packet; out parameters are valid.
        kernel::error::to_result(unsafe {
            wireless_redox_tx_shape(
                packet.0.as_ptr(),
                &mut shape.head,
                &mut shape.total,
                &mut count,
                &mut shape.partial,
                &mut gso,
            )
        })?;
        if gso {
            return Err(EOPNOTSUPP);
        }
        shape.count = usize::try_from(count).map_err(|_| EOVERFLOW)?;
        let fragments = shape.fragments.get_mut(..shape.count).ok_or(EOPNOTSUPP)?;
        for (index, length) in (0u32..).zip(fragments) {
            // SAFETY: immutable fragment table and checked index.
            kernel::error::to_result(unsafe {
                wireless_redox_tx_fragment(packet.0.as_ptr(), index, length)
            })?;
        }
        Ok(shape)
    }
}

#[derive(Clone, Copy)]
struct RawMap {
    address: u64,
    bytes: NonZeroU32,
    fragment: bool,
}

struct Maps {
    device: streaming::DeviceRef,
    raw: [Option<RawMap>; tcl::EXTENSION_BUFFERS],
    count: usize,
}

impl Maps {
    fn new(device: streaming::DeviceRef) -> Self {
        Self {
            device,
            raw: [None; tcl::EXTENSION_BUFFERS],
            count: 0,
        }
    }

    fn map(&mut self, packet: &Skb, piece: usize, bytes: NonZeroU32) -> Result<Mapping> {
        let slot = self.raw.get_mut(self.count).ok_or(EINVAL)?;
        let piece = u32::try_from(piece).map_err(|_| EOVERFLOW)?;
        let mut address = 0;
        // SAFETY: exclusive skb metadata and immutable payload, exactly
        // the previously checked piece. Maps owns the original DMA device.
        kernel::error::to_result(unsafe {
            wireless_redox_tx_map(
                self.device.raw(),
                packet.0.as_ptr(),
                piece,
                bytes.get(),
                &mut address,
            )
        })?;
        *slot = Some(RawMap {
            address,
            bytes,
            fragment: piece != 0,
        });
        self.count += 1;
        Mapping::new(address, bytes).map_err(|_| EOVERFLOW)
    }
}

impl Drop for Maps {
    fn drop(&mut self) {
        for map in self.raw.iter().rev().flatten() {
            // SAFETY: each record represents one successful map; the
            // original extent, device and mapping API are retained.
            unsafe {
                wireless_redox_tx_unmap(
                    self.device.raw(),
                    map.address,
                    map.bytes.get(),
                    map.fragment,
                )
            };
        }
    }
}

// Keep the preallocated cookie slots small. Only an actual SG/override
// packet allocates the larger extension owner. The usual one-buffer
// transmission stores just its original mapping and DMA device inline.
struct Single {
    device: streaming::DeviceRef,
    raw: RawMap,
}

impl Drop for Single {
    fn drop(&mut self) {
        // SAFETY: this is the sole transferred original DMA map.
        unsafe {
            wireless_redox_tx_unmap(
                self.device.raw(),
                self.raw.address,
                self.raw.bytes.get(),
                self.raw.fragment,
            )
        };
    }
}

struct Extended {
    _extension: streaming::Tx,
    _maps: Maps,
}

enum Dma {
    Direct(Single),
    Extended(KBox<Extended>),
}

/// Upper-layer identity/accounting travels with the original skb, not
/// the completion ring or current vdev selection.
#[derive(Clone, Copy)]
pub struct Charge<M> {
    pub context: M,
    pub bytes: NonZeroU16,
}

/// Field order also guarantees unmap-before-skb-free on aborted preparation.
pub struct Mapped<M> {
    dma: Dma,
    packet: Skb,
    charge: Charge<M>,
}

impl<M> Mapped<M> {
    pub fn charge(&self) -> &Charge<M> {
        &self.charge
    }

    /// After terminal WBM ownership or a group fence, unmap both the
    /// extension and packet before handing the original skb back.
    pub fn complete(self) -> (Skb, Charge<M>) {
        let Self {
            dma,
            packet,
            charge,
        } = self;
        match dma {
            Dma::Direct(map) => drop(map),
            Dma::Extended(owner) => drop(owner),
        }
        (packet, charge)
    }
}

/// One original bound DMA device and its boot.
pub struct Device {
    dma: streaming::DeviceRef,
    boot: BootIdentity,
}

impl Device {
    /// # Safety
    /// The bound device is the original DMA producer for initialized and
    /// remains configured until every packet owner is retired.
    pub unsafe fn new(
        device: &kernel::device::Device<kernel::device::Bound>,
        initialized: &dp_hw::Initialized,
    ) -> Self {
        // SAFETY: the caller guarantees the original DMA configuration.
        Self {
            dma: unsafe { streaming::DeviceRef::from_bound(device) },
            boot: initialized.init().boot(),
        }
    }

    /// No ownership is transferred until shape, policy, DMA and extension
    /// encoding have succeeded. On failure input remains the original skb.
    pub fn prepare<M: Copy>(
        &self,
        input: &mut Option<Skb>,
        context: M,
        policy: Policy,
        mode: ExtensionMode,
    ) -> Result<Prepared<M>> {
        let packet = input.as_ref().ok_or(EINVAL)?;
        let shape = Shape::read(packet)?;
        if shape.partial != (policy.checksums != Checksums::default()) {
            return Err(EINVAL);
        }
        let admission = Admission::new(shape.head, &shape.fragments[..shape.count], shape.total)
            .map_err(|_| EOPNOTSUPP)?;
        let mut maps = Maps::new(self.dma.clone());
        // The small native map array lives on the stack, not on the heap.
        let mut geometry = [None; tcl::EXTENSION_BUFFERS];
        for ((piece, bytes), slot) in admission.pieces().zip(&mut geometry) {
            *slot = Some(maps.map(packet, piece, bytes)?);
        }
        let first = geometry[0].ok_or(EINVAL)?;
        let mut actual = [first; tcl::EXTENSION_BUFFERS];
        for (slot, mapping) in actual.iter_mut().zip(geometry.into_iter().flatten()) {
            *slot = mapping;
        }
        let payload = admission
            .mapped(&actual[..maps.count], mode)
            .map_err(|_| EINVAL)?;
        let (dma, buffer) = match payload {
            Payload::Direct(_) => {
                let buffer = payload.buffer(None).map_err(|_| EINVAL)?;
                let raw = maps.raw[0].take().ok_or(EINVAL)?;
                (
                    Dma::Direct(Single {
                        device: self.dma.clone(),
                        raw,
                    }),
                    buffer,
                )
            }
            Payload::Extension(bytes) => {
                let size = NonZeroU16::new(tcl::EXTENSION_BYTES_U16).ok_or(EINVAL)?;
                let extension = streaming::Tx::prepare(self.dma.clone(), size, |target| {
                    target.copy_from_slice(&bytes);
                    Ok(())
                })?;
                let window = extension.window();
                let mapping = Mapping::new(window.address(), NonZeroU32::from(size))
                    .map_err(|_| EOVERFLOW)?;
                let buffer = payload.buffer(Some(mapping)).map_err(|_| EINVAL)?;
                let extended = KBox::new(
                    Extended {
                        _extension: extension.into_owner(),
                        _maps: maps,
                    },
                    GFP_ATOMIC,
                )?;
                (Dma::Extended(extended), buffer)
            }
        };
        policy.command(0, buffer).map_err(|_| EINVAL)?;
        Ok(Prepared {
            boot: self.boot,
            buffer,
            policy,
            owner: Some(Mapped {
                dma,
                packet: input.take().ok_or(EINVAL)?,
                charge: Charge {
                    context,
                    bytes: admission.total(),
                },
            }),
        })
    }
}

/// Retryable preparation, independent of the selected TCL ring. Failed
/// ring capacity checks and descriptor writes leave the same DMA owner
/// here. A successful submission leaves no caller-owned packet.
pub struct Prepared<M> {
    boot: BootIdentity,
    buffer: CommandBuffer,
    policy: Policy,
    owner: Option<Mapped<M>>,
}

impl<M> Prepared<M> {
    pub fn cancel(mut self) -> Option<(Skb, Charge<M>)> {
        self.owner.take().map(Mapped::complete)
    }
}

/// The unique source cursor for a physical TCL ring.
pub struct Tcl {
    boot: BootIdentity,
    index: u8,
    ring: Option<srng::Source<ce::Source>>,
}

impl Tcl {
    pub fn bind(
        bindings: &mut ce::UmacBindings<'_>,
        index: u8,
        allocation: &mut Option<ce::Armed>,
    ) -> Result<Self> {
        let role = Role::Tcl(index);
        let geometry = completions::geometry(bindings, role)?;
        let boot = bindings.initialized().init().boot();
        let io = bindings.source(role, allocation)?;
        Ok(Self {
            boot,
            index,
            ring: Some(srng::Source::new(geometry, io)),
        })
    }

    pub const fn identity(&self) -> (BootIdentity, u8) {
        (self.boot, self.index)
    }

    /// The caller holds only this ring lease and the original TX cookie
    /// lock. Account is nonfallible, nonblocking and must not reenter them.
    pub fn submit<M: Copy>(
        &mut self,
        owners: &mut packets::Tx<Mapped<M>>,
        prepared: &mut Prepared<M>,
        account: impl FnOnce(Charge<M>, Identity),
    ) -> Result<Identity> {
        if prepared.boot != self.boot || owners.boot() != self.boot {
            return Err(EINVAL);
        }
        let ring = self.ring.as_mut().ok_or(EINVAL)?;
        let pool = owners.pool(u16::from(self.index))?;
        ring.refresh().map_err(|_| EIO)?;
        ring.reclaim_consumed();
        let command = prepared
            .policy
            .command(self.index, prepared.buffer)
            .map_err(|_| EINVAL)?;
        let owner = prepared.owner.take().ok_or(EINVAL)?;
        let charge = owner.charge;
        let mut entry = [Submission::new(owner, command)];
        let result = pool.submit_batch(
            ring,
            &mut entry,
            |io, slot, bytes| io.write(slot, 0, bytes),
            |entries| {
                if let Some(identity) = entries.first().and_then(Submission::identity) {
                    account(charge, identity);
                }
            },
        );
        let [entry] = entry;
        match result {
            Ok(1) => entry.identity().ok_or(EIO),
            Ok(_) => {
                prepared.owner = entry.into_owner();
                Err(EIO)
            }
            Err(error) => {
                prepared.owner = entry.into_owner();
                Err(match error {
                    SubmitError::RingFull
                    | SubmitError::RingBusy
                    | SubmitError::Pool(cookie_pool::Error::Exhausted) => EBUSY,
                    _ => EIO,
                })
            }
        }
    }

    pub fn release(&mut self, proof: &Quiesced) -> Result {
        if !proof.contains(self.boot) {
            return Err(EINVAL);
        }
        if let Some(ring) = self.ring.take() {
            let (words, _) = ring.into_io().into_parts();
            words.into_storage().release(proof).map_err(|_| EINVAL)?;
        }
        Ok(())
    }
}
