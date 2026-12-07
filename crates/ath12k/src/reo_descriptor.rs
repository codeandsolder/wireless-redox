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
