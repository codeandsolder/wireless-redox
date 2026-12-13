// SPDX-License-Identifier: GPL-2.0-only
//! Retained paired MLO admission control for the original powered group.
//!
//! The caller joins producers and holds the group and remoteproc locks.
//! Success means request readback only: it is not a hardware idle or DMA
//! retirement witness. Peer route and descriptor addresses remain live.

use super::{GroupProgress, Progress, RINGS, TopologyError, WBM_BASE, device};
use crate::{srng_hw::Register, transport::BootIdentity};

/// Access to the two original powered mappings, in group order.
pub trait Io {
    /// Platform error, including uncertain or partial writes.
    type Error;

    /// Read a complete original member sample.
    /// # Errors
    /// The original mapping or register read is unavailable.
    fn sample(&mut self, member: usize) -> Result<Progress, Self::Error>;

    /// Clear only the selected bits of a freshly read register. The masked
    /// bits must match `expected` immediately before the write; return the
    /// actual ordered readback. Never modify other writable controls.
    /// # Errors
    /// A mismatch, mapping failure or uncertain write/readback.
    fn clear(
        &mut self,
        member: usize,
        register: Register,
        mask: u32,
        expected: u32,
    ) -> Result<u32, Self::Error>;
}

/// Failure to hold the original admission controls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Original powered register access failed or may be partial.
    Access(E),
    /// Malformed or foreign group geometry.
    Topology(TopologyError),
    /// The original descriptor, cursor or peer route state changed.
    Changed,
    /// At least one originally empty queue is now occupied.
    Busy,
    /// A confirmed cleared request was observed enabled again.
    Reenabled,
    /// A requested clear did not read back.
    Readback,
}

/// Retained state of both original members. A failed operation does not
/// create a new owner or authorize replacing the original mappings.
#[derive(Debug)]
pub struct Session {
    boots: [BootIdentity; 2],
    original: Option<[Progress; 2]>,
    closed: [u8; 2],
}

// Compact enable mask: inputs [0,1], outputs [2,3], local SRNGs [4..7].
fn closed(sample: &Progress) -> u8 {
    let mut bits = (((!sample.input_enable >> 1) & 3) | (((!sample.output_enable >> 9) & 3) << 2))
        .to_le_bytes()[0];
    for (index, ring) in sample.rings.iter().enumerate() {
        if !ring.state.enabled() {
            bits |= 1 << (index + 4);
        }
    }
    bits
}

fn same_original(original: &Progress, sample: &Progress) -> bool {
    original.boot == sample.boot
        && original.rings.iter().zip(&sample.rings).all(|(a, b)| {
            a.base_lsb == b.base_lsb
                && a.state.base_msb == b.state.base_msb
                && a.writeback == b.writeback
                && a.state.head == b.state.head
                && a.state.tail == b.state.tail
        })
        && original
            .endpoints
            .iter()
            .zip(&sample.endpoints)
            .all(|(a, b)| a.id == b.id && a.route == b.route)
        && original.posted_write == sample.posted_write
}

impl Session {
    /// Construct against the original physical incarnations.
    #[must_use = "retain this original paired WBM admission session across every request and restoration"]
    pub const fn new(boots: [BootIdentity; 2]) -> Self {
        Self {
            boots,
            original: None,
            closed: [0; 2],
        }
    }

    /// Retained original boot identities.
    #[must_use = "bind the paired operation and samples to the original physical epochs"]
    pub const fn boots(&self) -> [BootIdentity; 2] {
        self.boots
    }

    // Sample both before the first write and after every individual clear.
    // Previously confirmed closure is checked even when another member
    // fails; latch local readback before attempting the peer.
    #[inline(never)]
    fn check<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        let first = io.sample(0).map_err(Error::Access)?;
        self.check_member(0, &first)?;
        let second = io.sample(1).map_err(Error::Access)?;
        self.check_member(1, &second)?;
        let topology =
            GroupProgress::validate_pair(self.boots, [&first, &second]).map_err(Error::Topology)?;
        if !GroupProgress::empty_pair(&topology, [&first, &second]) {
            return Err(Error::Busy);
        }
        if self.original.is_none() {
            self.closed = [closed(&first), closed(&second)];
            self.original = Some([first, second]);
        }
        Ok(())
    }

    fn check_member<E>(&mut self, member: usize, sample: &Progress) -> Result<(), Error<E>> {
        if sample.boot != self.boots[member] {
            return Err(Error::Topology(TopologyError::Foreign));
        }
        if let Some(original) = &self.original {
            if !same_original(&original[member], sample) {
                return Err(Error::Changed);
            }
            let now = closed(sample);
            if now & self.closed[member] != self.closed[member] {
                return Err(Error::Reenabled);
            }
            self.closed[member] = now;
        }
        Ok(())
    }

    fn clear<I: Io>(
        &mut self,
        io: &mut I,
        member: usize,
        register: Register,
        hardware_mask: u32,
        shift: u32,
        flags: u8,
    ) -> Result<(), Error<I::Error>> {
        let pending = flags & !self.closed[member];
        if pending == 0 {
            return Ok(());
        }
        let expected = u32::from(pending) << shift;
        let observed = io
            .clear(member, register, hardware_mask, expected)
            .map_err(Error::Access)?;
        if observed == u32::MAX || observed == 0xdead_c0de {
            return Err(Error::Readback);
        }
        // Verify geometry and both members after the write; remember any
        // confirmed clears even when the peer read subsequently fails.
        self.closed[member] |= (!observed >> shift).to_le_bytes()[0] & flags;
        self.check(io)?;
        if self.closed[member] & flags != flags {
            return Err(Error::Readback);
        }
        Ok(())
    }

    /// Close all paired output gates, then all paired input gates, then
    /// disable the original local endpoints. Never clear or replace
    /// descriptor, cursor, doorbell or writeback addresses.
    ///
    /// Repeating the operation on the same retained owner rechecks all
    /// prior clears without rewriting confirmed controls. A successful
    /// result is only admission readback, not local idle.
    ///
    /// # Errors
    /// Original geometry changed, a queue became nonempty, a held gate
    /// was lost, or an MMIO operation failed or was uncertain.
    #[inline(never)]
    pub fn close<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        self.check(io)?;
        // Both output requests before either input request.
        for member in 0..2 {
            self.clear(io, member, device(WBM_BASE + 0x30), 0x600, 7, 0x0c)?;
        }
        for member in 0..2 {
            self.clear(io, member, device(WBM_BASE + 0x18), 6, 1, 3)?;
        }
        for member in 0..2 {
            for (index, (base, _, _)) in RINGS.into_iter().enumerate() {
                // Local enable bit 6 maps to compact bit index+4.
                // Handle the two higher compact bits directly instead of
                // shifting them backwards into a register mask.
                let flag = 1 << (index + 4);
                if self.closed[member] & flag == 0 {
                    let observed = io
                        .clear(member, device(WBM_BASE + base + 0x10), 0x40, 0x40)
                        .map_err(Error::Access)?;
                    if observed == u32::MAX || observed == 0xdead_c0de {
                        return Err(Error::Readback);
                    }
                    if observed & 0x40 == 0 {
                        self.closed[member] |= flag;
                    }
                    self.check(io)?;
                    if self.closed[member] & flag == 0 {
                        return Err(Error::Readback);
                    }
                }
            }
        }
        self.verify_closed(io)
    }

    /// Recheck both original members' geometry, empty queues and all
    /// admission and local disable requests without writing hardware.
    ///
    /// # Errors
    /// Missing or lost closure, changed geometry or unavailable hardware.
    pub fn verify_closed<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        if self.original.is_none() || self.closed != [u8::MAX; 2] {
            return Err(Error::Readback);
        }
        self.check(io)
    }
}
