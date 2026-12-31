// SPDX-License-Identifier: GPL-2.0-only
//! Initial Wi-Fi 7 REO queue storage, before any device owns it.
//!
//! Layout evidence: backports 7.2 `wifi7/hal_desc.h`, `hal_rx.c` and Wave 7
//! patch 763. The bitmap descriptor has type 9, MPDU-link extensions
//! type 10. A small-window allocation reserves capacity for later BA
//! changes, but a layout change must never rewrite a live descriptor.

use crate::reo::{Replay, Tid};
use wireless_ieee80211::sequence::Sequence;

/// Size of each base, bitmap and extension descriptor.
pub const LINE_BYTES: u32 = 128;
/// Maximum Wi-Fi 7 BA window.
pub const MAX_WINDOW: u16 = 1024;
/// Complete `QoS` allocation: base, bitmap capacity and ten extensions.
pub const QOS_BYTES: u32 = 12 * LINE_BYTES;
const LINE_WORDS: usize = LINE_BYTES as usize / 4;

/// Invalid initial queue geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A zero, excessive, or non-QoS aggregation window.
    Window,
}

/// Immutable initial descriptor specification. The first accepted MPDU
/// establishes sequence validity; the initial sequence is only a hint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Initial {
    tid: Tid,
    window: u16,
    sequence: Option<Sequence>,
    replay: Replay,
}

impl Initial {
    /// Prepare a queue without a negotiated BA agreement.
    #[must_use = "retain the initial queue specification until publication"]
    pub const fn unaggregated(tid: Tid) -> Self {
        Self {
            tid,
            window: if tid.get() == Tid::NON_QOS.get() {
                1
            } else {
                2
            },
            sequence: None,
            replay: Replay::Disable,
        }
    }

    /// Prepare a fresh queue for an existing agreement. The `QoS` minimum
    /// effective window is two; non-QoS supports only a single MPDU.
    ///
    /// # Errors
    /// Rejects invalid window geometry.
    pub fn new(
        tid: Tid,
        window: u16,
        sequence: Option<Sequence>,
        replay: Replay,
    ) -> Result<Self, Error> {
        if window == 0 || window > MAX_WINDOW || (tid == Tid::NON_QOS && window != 1) {
            return Err(Error::Window);
        }
        let window = if tid == Tid::NON_QOS {
            window
        } else {
            window.max(2)
        };
        Ok(Self {
            tid,
            window,
            sequence,
            replay,
        })
    }

    /// Original queue traffic identifier.
    #[must_use = "bind the same TID in the lookup table"]
    pub const fn tid(self) -> Tid {
        self.tid
    }

    /// Exact initial programmed receive window.
    #[must_use = "distinguish the descriptor's window from its capacity"]
    pub const fn window(self) -> u16 {
        self.window
    }

    /// Full coherent allocation size, including reserved future capacity.
    #[must_use = "allocate and retire the complete descriptor extent"]
    pub const fn bytes(self) -> u32 {
        if self.tid.get() == Tid::NON_QOS.get() {
            LINE_BYTES
        } else {
            QOS_BYTES
        }
    }

    /// Whether this fresh descriptor uses the large-window bitmap layout.
    #[must_use = "do not change bitmap geometry by rewriting live DMA storage"]
    pub const fn large(self) -> bool {
        self.window > 256
    }

    const fn access_category(self) -> u32 {
        // Hardware WME enum BE=0, BK=1, VI=2, VO=3; not Linux AC order.
        // TID 8..16 use the firmware's nonordinary-priority selector.
        match self.tid.get() {
            0 | 3 => 0,
            1 | 2 => 1,
            4 | 5 => 2,
            _ => 3,
        }
    }

    const fn info0(self) -> u32 {
        let replay = match self.replay {
            Replay::Disable => 0,
            Replay::Enable48 => (1 << 21) | (1 << 25),
        };
        1 | (1 << 1)
            | (self.access_category() << 5)
            | if self.window == 1 { 1 << 8 } else { 0 }
            | ((self.window as u32 - 1) << 11)
            | replay
            | (1 << 27)
    }

    const fn header(line: usize, large: bool) -> u32 {
        if line == 0 {
            return 0xddbe_ef84;
        }
        if large && line == 1 {
            return 0x94;
        }
        let extension = line - if large { 2 } else { 1 };
        if !large && extension >= 3 {
            return 0;
        }
        match extension {
            0 => 0xadbe_efa4,
            1 => 0xbdbe_efa4,
            2 => 0xcdbe_efa4,
            _ => 0xa4,
        }
    }

    /// Iterate over the complete initial allocation in host-native words.
    /// The DMA writer converts each word to little endian. Reserved words,
    /// counters, link pointers, bitmap bits and PN state start at zero.
    pub fn words(self) -> impl ExactSizeIterator<Item = u32> {
        (0..self.bytes() as usize / 4).map(move |word| match word {
            1 => u32::from(self.tid.get()),
            2 => self.info0(),
            3 => self.sequence.map_or(0, |seq| u32::from(seq.get()) << 1),
            _ if word.is_multiple_of(LINE_WORDS) => Self::header(word / LINE_WORDS, self.large()),
            _ => 0,
        })
    }
}

/// Failure during selective same-boot queue reconstruction.
#[derive(Debug, Eq, PartialEq)]
pub enum ResetError<E> {
    /// Not the original initialized small-window `QoS` layout.
    Layout,
    /// Original coherent memory access failed.
    Access(E),
}

/// Reset only the mutable sequence, PN, aging, bitmap, count and link
/// fields of the original small-window `QoS` queue. The reserved capacity
/// for a future 1K layout is not initialized and is never touched.
///
/// This is the QCA5332/QCN6432 vendor post-reset TID operation, not
/// ordinary live descriptor programming. Both firmware producers and
/// host readers must already be excluded, and all old packets joined.
/// The caller retains the original allocation and orders DMA writes
/// before acknowledging the paired reset. Preserve configuration,
/// counters, descriptor headers and host authenticated replay state.
///
/// # Errors
/// Invalid original layout or failed coherent memory access. No writes
/// occur on a layout mismatch; an access failure may have modified an
/// earlier word, requiring the original recovery owner to fail closed.
pub fn reset_qos<W: crate::ring_io::Words>(
    memory: &mut W,
    start: u32,
    tid: Tid,
    expected_window: Option<u16>,
) -> Result<(), ResetError<W::Error>> {
    const LINE: u32 = LINE_BYTES / 4;
    if tid == Tid::NON_QOS
        || !start.is_multiple_of(LINE)
        || start
            .checked_add(QOS_BYTES / 4)
            .is_none_or(|end| end > memory.words())
    {
        return Err(ResetError::Layout);
    }
    let base_header = memory.read_word(start).map_err(ResetError::Access)?;
    let queue_number = memory.read_word(start + 1).map_err(ResetError::Access)?;
    let config = memory.read_word(start + 2).map_err(ResetError::Access)?;
    let window = ((config >> 11) & 0x3ff) + 1;
    if base_header & 0xf0 != 0x80
        || queue_number & 0xffff != u32::from(tid.get())
        || window > 256
        || expected_window.is_some_and(|expected| u32::from(expected) != window)
    {
        return Err(ResetError::Layout);
    }
    for line in 1..=3 {
        if memory
            .read_word(start + line * LINE)
            .map_err(ResetError::Access)?
            & 0xf0
            != 0xa0
        {
            return Err(ResetError::Layout);
        }
    }

    // Generated rx_reo_queue.h: only selected bitfields are mutable.
    for (word, mask) in [(3, 0x807f_ffff), (11, 0xff), (13, 0xff), (24, 0xf)] {
        let index = start + word;
        let old = memory.read_word(index).map_err(ResetError::Access)?;
        memory
            .write_word(index, old & !mask)
            .map_err(ResetError::Access)?;
    }
    for word in (4..=10).chain(core::iter::once(12)).chain(14..=23) {
        memory
            .write_word(start + word, 0)
            .map_err(ResetError::Access)?;
    }
    // Each active extension holds 15 two-word MPDU link pointers.
    for line in 1..=3 {
        for word in 2..LINE {
            memory
                .write_word(start + line * LINE + word, 0)
                .map_err(ResetError::Access)?;
        }
    }
    Ok(())
}
