// SPDX-License-Identifier: GPL-2.0-only
//! Live system-error-recovery guard for the qualified Wyse firmware.
//! SER command 0x13 dispatches to e0065404. e0064e96 sets the full
//! state word to one; e006523e advances states 1/2/3 using the stage
//! word and finally clears both. e0082162 and e0084fb6 exclude normal
//! PSE gate programming and event publication while state is nonzero.
//! A reset may erase otherwise apparently clean station/BSS/scan
//! state without retiring the original host owners.

pub(crate) const REGISTERS: [u32; 4] = [0x0221_bfbc, 0x0221_bfc0, 0x0223_009c, 0x0223_00c8];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Fault {
    LayoutMismatch,
    Unavailable,
    Active,
}

pub(crate) fn classify(words: [u32; 4]) -> Option<Fault> {
    let [command, handler, state, stage] = words;
    if words.contains(&u32::MAX) {
        Some(Fault::Unavailable)
    } else if [command, handler] != [0x13, 0xe006_5404] {
        Some(Fault::LayoutMismatch)
    } else if state != 0 || stage != 0 {
        Some(Fault::Active)
    } else {
        None
    }
}

pub(crate) fn observe<E>(read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<Option<Fault>, E> {
    let mut words = [0; 4];
    for (word, address) in words.iter_mut().zip(REGISTERS) {
        *word = read(address)?;
    }
    Ok(classify(words))
}
