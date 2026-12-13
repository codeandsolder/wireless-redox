// SPDX-License-Identifier: GPL-2.0-only
//! QCN6432 local TCL VP and AST search registers. External PPE allocation
//! and forwarding policy remain with the original platform owner.

use super::{Port, SEARCH_COUNT, VP_COUNT, wlan_control::Io};
use crate::srng_hw::{Register, Space};

const VP_BASE: u32 = 0xa4_4194;
const AST_BASE: u32 = 0xa4_4214;
const VP_MASK: u32 = 0x3fff_ffff;
const AST_MASK: u32 = 0x00ff_ffff;

/// A mapped AST override, derived from the exact live peer by the caller.
/// Stock QCN6432 packs a 16-bit AST index and a four-bit hash.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AstOverride(u32);

impl AstOverride {
    /// Encode the qualified AST index and hash.
    /// # Errors
    /// The hash is wider than its four-bit field.
    pub const fn new(index: u16, hash: u8) -> Result<Self, super::Error> {
        if hash > 15 {
            return Err(super::Error::Wire);
        }
        Ok(Self((index as u32) | ((hash as u32) << 20)))
    }
}

/// A local register operation failed. A write error is ambiguous.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Invalid extent, stale port, or unexpected ownership state.
    State,
    /// Hardware access failed.
    Io(E),
    /// The intended field was not observed after writing.
    Readback,
}

#[derive(Debug)]
struct Entry {
    port: Port,
    vp_original: u32,
    ast_original: Option<u32>,
    vp_touched: bool,
    ast_touched: bool,
    installed: bool,
    word: u32,
}

/// One register restoration journal slot, not a second VP allocator.
/// Storage belongs to the single physical WLAN register owner.
#[derive(Debug)]
pub struct Slot(Option<Entry>);

impl Slot {
    /// Vacant register journal.
    #[must_use = "initialize the retained register journal"]
    pub const fn vacant() -> Self {
        Self(None)
    }
}

fn vp(index: u8) -> Register {
    Register {
        space: Space::Device,
        offset: VP_BASE + u32::from(index) * 4,
    }
}

fn ast(index: u8) -> Register {
    Register {
        space: Space::Device,
        offset: AST_BASE + u32::from(index) * 4,
    }
}

fn write<I: Io>(
    io: &mut I,
    register: Register,
    mask: u32,
    value: u32,
) -> Result<(), Error<I::Error>> {
    let old = io.read(register).map_err(Error::Io)?;
    let next = (old & !mask) | (value & mask);
    if next != old {
        io.write(register, next).map_err(Error::Io)?;
    }
    if io.read(register).map_err(Error::Io)? & mask != next & mask {
        return Err(Error::Readback);
    }
    Ok(())
}

fn checked_index<E>(slots: &[Slot], port: Port) -> Result<usize, Error<E>> {
    let index = usize::from(port.index());
    if slots.len() != VP_COUNT
        || index >= VP_COUNT
        || port
            .search()
            .is_some_and(|s| usize::from(s) >= SEARCH_COUNT)
    {
        return Err(Error::State);
    }
    Ok(index)
}

/// All register restoration obligations have been joined.
#[must_use = "verify all register restoration obligations have been joined"]
pub fn empty(slots: &[Slot]) -> bool {
    slots.iter().all(|slot| slot.0.is_none())
}

/// Program the already allocated original local slot while both
/// ingress directions for the external VP are closed.
///
/// The caller
/// serializes all access to this boot's table and retains the original
/// external allocation until restore succeeds. AST is initially clear;
/// the caller must program qualified peer metadata before enabling any
/// route which uses it. No enable or forwarding authority is conveyed.
/// # Errors
/// Invalid identity, aliasing slot, access or readback failure. Any
/// attempted writes remain journaled for exact fenced restoration.
pub fn install<I: Io>(
    slots: &mut [Slot],
    io: &mut I,
    port: Port,
    word: u32,
) -> Result<(), Error<I::Error>> {
    let index = checked_index(slots, port)?;
    if word & !VP_MASK != 0
        || word & 0xff != u32::from(port.ppe_vp())
        || word >> 16 & 0xff != port.vif().vdev
        || word >> 24 & 7 != u32::from(port.search().unwrap_or(0))
        || port.ppe_vp() < super::FIRST_EXTERNAL_VP
        || slots[index].0.is_some()
        || slots.iter().filter_map(|s| s.0.as_ref()).any(|entry| {
            entry.port.ppe_vp() == port.ppe_vp()
                || entry.port.vif().vdev == port.vif().vdev
                || port
                    .search()
                    .is_some_and(|s| entry.port.search() == Some(s))
        })
    {
        return Err(Error::State);
    }
    let vp_original = io.read(vp(port.index())).map_err(Error::Io)?;
    let ast_original = port
        .search()
        .map(|s| io.read(ast(s)))
        .transpose()
        .map_err(Error::Io)?;
    // The full journal exists before any potentially posted write.
    let entry = slots[index].0.insert(Entry {
        port,
        vp_original,
        ast_original,
        vp_touched: false,
        ast_touched: false,
        installed: false,
        word,
    });
    if let Some(search) = port.search() {
        entry.ast_touched = true;
        write(io, ast(search), AST_MASK, 0)?;
    }
    entry.vp_touched = true;
    write(io, vp(port.index()), VP_MASK, word)?;
    entry.installed = true;
    Ok(())
}

/// Set or clear only the original port's assigned search register.
/// The caller has stopped the corresponding ingress and revalidated
/// the exact live peer/AST evidence under the original route lock.
/// # Errors
/// Stale port, uninstalled state, absent search slot or failed access.
/// After an ambiguous write the entry is no longer usable until fenced.
pub fn set_ast<I: Io>(
    slots: &mut [Slot],
    io: &mut I,
    port: Port,
    value: Option<AstOverride>,
) -> Result<(), Error<I::Error>> {
    let index = checked_index(slots, port)?;
    let entry = slots[index].0.as_mut().ok_or(Error::State)?;
    if entry.port != port || !entry.installed {
        return Err(Error::State);
    }
    let search = port.search().ok_or(Error::State)?;
    // A changed VP cannot authorize a search register update.
    entry.installed = false;
    if io.read(vp(port.index())).map_err(Error::Io)? & VP_MASK != entry.word {
        return Err(Error::State);
    }
    write(io, ast(search), AST_MASK, value.map_or(0, |v| v.0))?;
    entry.installed = true;
    Ok(())
}

/// Restore the exact original register fields after the real port fence
/// and host callback join. Absence is an idempotent retry; a different
/// incarnation occupying the same slot is never touched.
/// # Errors
/// Stale port or failed access/readback. Any unfinished restore remains
/// journaled and blocks slot reuse.
pub fn restore<I: Io>(slots: &mut [Slot], io: &mut I, port: Port) -> Result<(), Error<I::Error>> {
    let index = checked_index(slots, port)?;
    let Some(entry) = slots[index].0.as_mut() else {
        return Ok(());
    };
    if entry.port != port {
        return Err(Error::State);
    }
    entry.installed = false;
    if entry.vp_touched {
        write(io, vp(port.index()), VP_MASK, entry.vp_original)?;
        entry.vp_touched = false;
    }
    if entry.ast_touched {
        let search = port.search().ok_or(Error::State)?;
        let original = entry.ast_original.ok_or(Error::State)?;
        write(io, ast(search), AST_MASK, original)?;
        entry.ast_touched = false;
    }
    slots[index].0 = None;
    Ok(())
}

/// Reconstruct all retained original VP fields and clear stale AST
/// overrides after the paired physical exclusion and shared-owner join.
///
/// Never capture a new undo baseline or allocate another port. The caller
/// retains all external VP identities and keeps ingress closed.
///
/// # Errors
/// Incomplete original installation or uncertain access. An incomplete
/// recovery cannot be replayed; terminal restore still owns its journal.
pub fn recover_all<I: Io>(slots: &mut [Slot], io: &mut I) -> Result<(), Error<I::Error>> {
    if slots.len() != VP_COUNT
        || slots
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .any(|entry| {
                !entry.installed
                    || !entry.vp_touched
                    || entry.ast_touched != entry.port.search().is_some()
                    || entry.ast_original.is_some() != entry.ast_touched
            })
    {
        return Err(Error::State);
    }
    for entry in slots.iter_mut().filter_map(|slot| slot.0.as_mut()) {
        entry.installed = false;
        if let Some(search) = entry.port.search() {
            write(io, ast(search), AST_MASK, 0)?;
        }
        write(io, vp(entry.port.index()), VP_MASK, entry.word)?;
        entry.installed = true;
    }
    Ok(())
}

/// Restore every remaining register obligation after the complete
/// bilateral fence, including ambiguous partial installations.
/// # Errors
/// Invalid storage or failed hardware access. Retry preserves all
/// outstanding obligations.
pub fn restore_all<I: Io>(slots: &mut [Slot], io: &mut I) -> Result<(), Error<I::Error>> {
    if slots.len() != VP_COUNT {
        return Err(Error::State);
    }
    for index in 0..slots.len() {
        if let Some(port) = slots[index].0.as_ref().map(|entry| entry.port) {
            restore(slots, io, port)?;
        }
    }
    Ok(())
}
