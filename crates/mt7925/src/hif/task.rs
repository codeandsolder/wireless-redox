// SPDX-License-Identifier: GPL-2.0-only
//! Original WIFI task receive-wait observation for the qualified Wyse image.
//!
//! The blocked task is a stronger point witness than a trace-ring
//! cursor: its saved context must unwind to the original top-level
//! receive. It is not a permanent exclusion of IRQs or later work.

use super::{GateObservation, PcieGateLayout, classify_identity, combine, read_words};

const TASK: u32 = 0x0220_22d0;
const QUEUE: u32 = 0x0220_23a0;
const RECEIVE_LIST: u32 = QUEUE + 0x24;
const EVENT_NODE: u32 = TASK + 0x18;
const STACK_BOTTOM: u32 = 0x0220_12c0;
const STACK_TOP: u32 = 0x0220_22b0;

// Original task table, TCB, queue and scheduler identities. The ROM
// return PCs are observed in the saved stack, not read from PCI ROM.
const IDENTITIES: [(u32, u32); 13] = [
    (0x0220_9ed0, 0x0082_19d0),
    (0x0220_9ee0, TASK),
    (0x0220_9ee4, QUEUE),
    (TASK + 0x30, STACK_BOTTOM),
    (TASK + 0x34, 0x4946_4957), // WIFI
    (TASK + 0x44, STACK_TOP),
    (TASK + 0x50, 0x0220_2370), // TLS
    (QUEUE, 0x0220_23f0),
    (QUEUE + 8, 0x0220_24f0),
    (QUEUE + 0x3c, 64),
    (QUEUE + 0x40, 4),
    (QUEUE + 0x48, 0x0220_2500),
    (0x0220_82e0, 1), // scheduler started
];

const STATE_REGISTERS: [u32; 16] = [
    0x0220_0378,         // interrupt nesting
    0x0220_82fc,         // scheduler current TCB
    0x0220_898c,         // trap owner
    0x0223_01a4,         // HIF flag, byte 2
    0x0222_fdc4,         // WM timer dispatch, byte 1
    TASK,                // saved SP
    TASK + 0x10,         // state item owner
    TASK + 0x14,         // state item container
    TASK + 0x1c,         // event item next
    TASK + 0x20,         // event item previous
    TASK + 0x24,         // event item owner
    TASK + 0x28,         // event item container
    RECEIVE_LIST,        // receive wait count
    RECEIVE_LIST + 0xc,  // end marker next
    RECEIVE_LIST + 0x10, // end marker previous
    QUEUE + 0x38,        // messages waiting
];

// The original trap frame is 0x80 bytes, with MEPC/RA at 0/4 and
// mstatus at 0x74. Queue receive allocates a 0x50-byte frame and
// the task mailbox wrapper a 0x30-byte frame; saved return PCs are
// at +0xcc and +0xfc. The wrapper's output pointer is SP+0xd8.
const CONTEXT_OFFSETS: [u32; 10] = [0, 4, 0x14, 0x18, 0x38, 0x40, 0x50, 0x74, 0xcc, 0xfc];

fn identity<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    reverse: bool,
) -> Result<GateObservation, E> {
    let mut result = GateObservation::Confirmed;
    for i in 0..IDENTITIES.len() {
        let (address, expected) = IDENTITIES[if reverse { IDENTITIES.len() - 1 - i } else { i }];
        let value = read(address)?;
        result = combine([
            result,
            if value == u32::MAX {
                GateObservation::Unavailable
            } else if value != expected {
                GateObservation::LayoutMismatch
            } else {
                GateObservation::Confirmed
            },
        ]);
    }
    Ok(result)
}

const fn valid_tcb(address: u32) -> bool {
    address >= 0x0220_0000 && address <= 0x0227_0000 - 0x54 && address.is_multiple_of(4)
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct State([u32; STATE_REGISTERS.len()]);

impl State {
    fn read<E>(read: &mut impl FnMut(u32) -> Result<u32, E>, reverse: bool) -> Result<Self, E> {
        let mut words = read_words(read, STATE_REGISTERS, reverse)?;
        // Ignore adjacent independent packed fields, retaining the
        // all-ones unavailable sentinel before masking.
        for (index, mask) in [(3, 0x00ff_0000), (4, 0x0000_ff00)] {
            if words[index] != u32::MAX {
                words[index] &= mask;
            }
        }
        Ok(Self(words))
    }

    fn observe(self, suspended: bool) -> GateObservation {
        let [
            irq_depth,
            current,
            trap_owner,
            hif,
            timer,
            sp,
            state_owner,
            state_list,
            event_next,
            event_prev,
            event_owner,
            event_list,
            wait_count,
            wait_next,
            wait_prev,
            messages,
        ] = self.0;
        if self.0.contains(&u32::MAX) {
            return GateObservation::Unavailable;
        }
        let flag = hif.to_le_bytes()[2];
        if flag > 1 || timer.to_le_bytes()[1] > 1 {
            return GateObservation::LayoutMismatch;
        }
        if irq_depth != 0
            || current == TASK
            || trap_owner == TASK
            || current != trap_owner
            || !valid_tcb(current)
            || flag != u8::from(suspended)
            || timer.to_le_bytes()[1] != 0
            || state_owner != TASK
            || state_list != 0x0220_8524 // original indefinite wait list
            || event_owner != TASK
            || event_list != RECEIVE_LIST
            || event_next != RECEIVE_LIST + 8
            || event_prev != RECEIVE_LIST + 8
            || wait_count != 1
            || wait_next != EVENT_NODE
            || wait_prev != EVENT_NODE
            || messages != 0
            || sp < STACK_BOTTOM
            || sp > STACK_TOP - 0xfc
            || !sp.is_multiple_of(16)
        {
            return GateObservation::Pending;
        }
        GateObservation::Confirmed
    }

    const fn sp(self) -> u32 {
        self.0[5]
    }
}

fn context<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    sp: u32,
    reverse: bool,
) -> Result<GateObservation, E> {
    let words = read_words(read, CONTEXT_OFFSETS.map(|offset| sp + offset), reverse)?;
    let expected = [
        0x0080_9174,  // MEPC after blocking ecall
        0x0080_916c,  // RA from scheduler resume call
        QUEUE,        // saved s0: queue
        sp + 0xd8,    // saved s1: caller's output
        0,            // a7: scheduler ecall
        u32::MAX,     // saved s3: indefinite timeout, not an unavailable read
        RECEIVE_LIST, // saved s7: queue receive wait list
        0x1880,       // original machine-mode trap state
        0x0082_0402,  // mailbox wrapper's receive return
        0x0090_d830,  // top-level WIFI dispatch loop return
    ];
    // One word legitimately contains all ones. All other sentinel
    // values indicate unavailable checked physical readback.
    Ok(
        if words
            .iter()
            .zip(expected)
            .any(|(&word, expect)| word == u32::MAX && expect != u32::MAX)
        {
            GateObservation::Unavailable
        } else if words == expected {
            GateObservation::Confirmed
        } else {
            GateObservation::Pending
        },
    )
}

impl PcieGateLayout {
    /// Observe the original WIFI task in its top-level receive wait.
    ///
    /// The caller retains the original exclusive command owner and the
    /// control transaction's latched recovery check. This confirms a
    /// bracketed point observation, not future producer exclusion or
    /// downstream DMA/host retirement. In particular a saved PC alone
    /// is stale when the task runs, and an empty mailbox is not proof
    /// of the absence of an executing handler.
    ///
    /// # Errors
    /// Checked physical register access failed.
    #[inline(never)]
    pub fn observe_wifi_receive_wait<E>(
        self,
        suspended: bool,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<GateObservation, E> {
        let guards = core::array::from_fn(|i| self.0[i]);
        let before_guard = read_words(&mut read, guards, false)?;
        let before_id = identity(&mut read, false)?;
        let before = State::read(&mut read, false)?;
        let mut result = combine([
            classify_identity(before_guard).unwrap_or(GateObservation::Confirmed),
            before_id,
            before.observe(suspended),
        ]);
        if result == GateObservation::Confirmed {
            let sp = before.sp();
            result = combine([
                context(&mut read, sp, false)?,
                context(&mut read, sp, true)?,
            ]);
        }
        let after = State::read(&mut read, true)?;
        let after_id = identity(&mut read, true)?;
        let after_guard = read_words(&mut read, guards, true)?;
        Ok(combine([
            result,
            after.observe(suspended),
            if before == after {
                GateObservation::Confirmed
            } else {
                GateObservation::Pending
            },
            after_id,
            classify_identity(after_guard).unwrap_or(GateObservation::Confirmed),
        ]))
    }
}
