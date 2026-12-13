// SPDX-License-Identifier: GPL-2.0-only
//! Original WIFI task receive-wait observation for the qualified Wyse image.
//!
//! The blocked task is a stronger point witness than a trace-ring
//! cursor: its saved context must unwind to the original top-level
//! receive. It is not a permanent exclusion of IRQs or later work.

use super::{GateObservation, PcieGateLayout, classify_identity, combine, read_words, timer_idle};

const SRAM_START: u32 = 0x0220_0000;
const SRAM_END: u32 = 0x0227_0000;
const TCB_SIZE: u32 = 0x68;
const STACK_SIZE: u32 = 0x1000;
const QUEUE_HEADER: u32 = 0x50;
const QUEUE_CAPACITY: u32 = 64;
const ITEM_SIZE: u32 = 4;
const QUEUE_SIZE: u32 = QUEUE_HEADER + QUEUE_CAPACITY * ITEM_SIZE;
const TASK_DESCRIPTOR: u32 = 0x0220_9ed0;
const INDEFINITE_WAIT: u32 = 0x0220_8524;
const WAIT_SENTINEL: u32 = INDEFINITE_WAIT + 8;
const MAX_TASKS: u32 = (SRAM_END - SRAM_START) / TCB_SIZE;

// The original task descriptor is fixed in the qualified image, but
// the TCB, stack and queue are allocations. ROM 0080ab8a allocates the
// TCB/stack; 00808be4 allocates the queue and inline message storage.
// Bind those actual owners, rather than assuming a particular heap
// placement survives all valid boots.
const DESCRIPTOR_REGISTERS: [u32; 6] = [
    TASK_DESCRIPTOR,
    TASK_DESCRIPTOR + 4,
    TASK_DESCRIPTOR + 8,
    TASK_DESCRIPTOR + 0xc,
    TASK_DESCRIPTOR + 0x10,
    TASK_DESCRIPTOR + 0x14,
];

fn valid_extent(address: u32, length: u32) -> bool {
    (SRAM_START..=SRAM_END - length).contains(&address) && address.is_multiple_of(4)
}

const fn disjoint(a: u32, alen: u32, b: u32, blen: u32) -> bool {
    a + alen <= b || b + blen <= a
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct TaskLayout {
    tcb: u32,
    queue: u32,
    stack_bottom: u32,
    stack_top: u32,
}

impl TaskLayout {
    fn descriptor<E>(
        read: &mut impl FnMut(u32) -> Result<u32, E>,
        reverse: bool,
    ) -> Result<Result<(u32, u32), GateObservation>, E> {
        let descriptor = read_words(read, DESCRIPTOR_REGISTERS, reverse)?;
        if descriptor.contains(&u32::MAX) {
            return Ok(Err(GateObservation::Unavailable));
        }
        let [name, queue_name, priority, geometry, tcb, queue] = descriptor;
        if [name, queue_name, priority, geometry] != [0x0082_19d0, 0x0082_19d8, 6, 0x0040_1000]
            || !valid_extent(tcb, TCB_SIZE)
            || !valid_extent(queue, QUEUE_SIZE)
            || !disjoint(tcb, TCB_SIZE, queue, QUEUE_SIZE)
        {
            return Ok(Err(GateObservation::LayoutMismatch));
        }
        Ok(Ok((tcb, queue)))
    }

    fn geometry<E>(
        read: &mut impl FnMut(u32) -> Result<u32, E>,
        tcb: u32,
        queue: u32,
        reverse: bool,
    ) -> Result<Result<Self, GateObservation>, E> {
        let fields = read_words(
            read,
            [
                tcb + 0x30, // stack allocation
                tcb + 0x34, // name
                tcb + 0x44, // aligned stack top
                tcb + 0x54, // base priority (current priority can inherit)
                queue,      // inline storage start
                queue + 8,  // storage end
                queue + 0x3c,
                queue + 0x40,
            ],
            reverse,
        )?;
        if fields.contains(&u32::MAX) {
            return Ok(Err(GateObservation::Unavailable));
        }
        let [
            stack_bottom,
            name,
            stack_top,
            priority,
            storage,
            end,
            capacity,
            item_size,
        ] = fields;
        if name != 0x4946_4957 // WIFI
            || priority != 6
            || !valid_extent(stack_bottom, STACK_SIZE)
            || stack_top != ((stack_bottom + STACK_SIZE - 4) & !0xf)
            || !disjoint(tcb, TCB_SIZE, stack_bottom, STACK_SIZE)
            || !disjoint(queue, QUEUE_SIZE, stack_bottom, STACK_SIZE)
            || storage != queue + QUEUE_HEADER
            || end != queue + QUEUE_SIZE
            || capacity != QUEUE_CAPACITY
            || item_size != ITEM_SIZE
        {
            return Ok(Err(GateObservation::LayoutMismatch));
        }
        Ok(Ok(Self {
            tcb,
            queue,
            stack_bottom,
            stack_top,
        }))
    }

    fn read<E>(
        read: &mut impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Result<Self, GateObservation>, E> {
        match Self::descriptor(read, false)? {
            Ok((tcb, queue)) => Self::geometry(read, tcb, queue, false),
            Err(observation) => Ok(Err(observation)),
        }
    }

    fn verify<E>(self, read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<GateObservation, E> {
        let geometry = match Self::geometry(read, self.tcb, self.queue, true)? {
            Ok(after) if after == self => GateObservation::Confirmed,
            Ok(_) => GateObservation::Pending,
            Err(observation) => observation,
        };
        let descriptor = match Self::descriptor(read, true)? {
            Ok((tcb, queue)) if (tcb, queue) == (self.tcb, self.queue) => {
                GateObservation::Confirmed
            }
            Ok(_) => GateObservation::Pending,
            Err(observation) => observation,
        };
        Ok(combine([geometry, descriptor]))
    }

    const fn receive_list(self) -> u32 {
        self.queue + 0x24
    }

    const fn state_item(self) -> u32 {
        self.tcb + 4
    }

    const fn event_item(self) -> u32 {
        self.tcb + 0x18
    }
}

// The original trap frame is 0x80 bytes, with MEPC/RA at 0/4 and
// mstatus at 0x74. Queue receive allocates a 0x50-byte frame and
// the task mailbox wrapper a 0x30-byte frame; saved return PCs are
// at +0xcc and +0xfc. The wrapper's output pointer is SP+0xd8.
const CONTEXT_OFFSETS: [u32; 10] = [0, 4, 0x14, 0x18, 0x38, 0x40, 0x50, 0x74, 0xcc, 0xfc];

#[derive(Clone, Copy, Eq, PartialEq)]
struct State {
    irq_depth: u32,
    current: u32,
    trap_owner: u32,
    hif: u32,
    sp: u32,
    event_next: u32,
    event_prev: u32,
    event_owner: u32,
    event_list: u32,
    wait_count: u32,
    wait_next: u32,
    wait_prev: u32,
    messages: u32,
    task_count: u32,
    membership_count: u32,
    membership_first: u32,
    membership_last: u32,
}

impl State {
    fn read<E>(
        read: &mut impl FnMut(u32) -> Result<u32, E>,
        layout: TaskLayout,
        reverse: bool,
    ) -> Result<Result<Self, GateObservation>, E> {
        let tcb = layout.tcb;
        let receive = layout.receive_list();
        let words = read_words(
            read,
            [
                0x0220_0378, // interrupt nesting
                0x0220_82fc, // scheduler current TCB
                0x0220_898c, // trap owner
                0x0223_01a4, // HIF flag, byte 2
                tcb,         // saved SP
                tcb + 0x1c,
                tcb + 0x20,
                tcb + 0x24,
                tcb + 0x28,
                receive,
                receive + 0xc,
                receive + 0x10,
                layout.queue + 0x38,
                0x0220_82ec, // task count
                INDEFINITE_WAIT,
                INDEFINITE_WAIT + 0xc,
                INDEFINITE_WAIT + 0x10,
            ],
            reverse,
        )?;
        if words.contains(&u32::MAX) {
            return Ok(Err(GateObservation::Unavailable));
        }
        let [
            irq_depth,
            current,
            trap_owner,
            hif,
            sp,
            event_next,
            event_prev,
            event_owner,
            event_list,
            wait_count,
            wait_next,
            wait_prev,
            messages,
            task_count,
            membership_count,
            membership_first,
            membership_last,
        ] = words;
        Ok(Ok(Self {
            irq_depth,
            current,
            trap_owner,
            hif: hif & 0x00ff_0000,
            sp,
            event_next,
            event_prev,
            event_owner,
            event_list,
            wait_count,
            wait_next,
            wait_prev,
            messages,
            task_count,
            membership_count,
            membership_first,
            membership_last,
        }))
    }

    fn observe(self, layout: TaskLayout, suspended: bool) -> GateObservation {
        let flag = self.hif.to_le_bytes()[2];
        if flag > 1 {
            return GateObservation::LayoutMismatch;
        }
        let receive = layout.receive_list();
        if self.irq_depth != 0
            || self.current == layout.tcb
            || self.current != self.trap_owner
            || !valid_extent(self.current, TCB_SIZE)
            || flag != u8::from(suspended)
            || self.event_owner != layout.tcb
            || self.event_list != receive
            || self.event_next != receive + 8
            || self.event_prev != receive + 8
            || self.wait_count != 1
            || self.wait_next != layout.event_item()
            || self.wait_prev != layout.event_item()
            || self.messages != 0
            || !(layout.stack_bottom..=layout.stack_top - 0xfc).contains(&self.sp)
            || !self.sp.is_multiple_of(16)
            || self.membership_count == 0
            || self.membership_count > self.task_count
            || self.task_count > MAX_TASKS
        {
            return GateObservation::Pending;
        }
        GateObservation::Confirmed
    }

    // Follow the original intrusive state list, not just the task's
    // stored container pointer. ROM 0080897a/90 attach an item, and
    // 008089be detaches its links before clearing the container. A
    // detached/stale cycle or an unlinked runnable task cannot qualify.
    // The live task count and physical TCB extent bound the traversal.
    fn membership<E>(
        self,
        layout: TaskLayout,
        read: &mut impl FnMut(u32) -> Result<u32, E>,
        reverse: bool,
    ) -> Result<GateObservation, E> {
        let (mut node, end) = if reverse {
            (self.membership_last, self.membership_first)
        } else {
            (self.membership_first, self.membership_last)
        };
        let mut previous = WAIT_SENTINEL;
        let mut found = false;
        for _ in 0..self.membership_count {
            if node == WAIT_SENTINEL
                || node == previous
                || !node
                    .checked_sub(4)
                    .is_some_and(|tcb| valid_extent(tcb, TCB_SIZE))
            {
                return Ok(GateObservation::Pending);
            }
            let words = read_words(read, [node + 4, node + 8, node + 0xc, node + 0x10], reverse)?;
            if words.contains(&u32::MAX) {
                return Ok(GateObservation::Unavailable);
            }
            let [next, prev, owner, container] = words;
            let (following, backlink) = if reverse { (prev, next) } else { (next, prev) };
            if backlink != previous || owner != node - 4 || container != INDEFINITE_WAIT {
                return Ok(GateObservation::Pending);
            }
            found |= node == layout.state_item();
            previous = node;
            node = following;
        }
        Ok(if found && node == WAIT_SENTINEL && previous == end {
            GateObservation::Confirmed
        } else {
            GateObservation::Pending
        })
    }
}

fn context<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    layout: TaskLayout,
    sp: u32,
    reverse: bool,
) -> Result<GateObservation, E> {
    let words = read_words(read, CONTEXT_OFFSETS.map(|offset| sp + offset), reverse)?;
    let expected = [
        0x0080_9174, // MEPC after blocking ecall
        0x0080_916c, // RA from scheduler resume call
        layout.queue,
        sp + 0xd8, // saved s1: caller's output
        0,         // a7: scheduler ecall
        u32::MAX,  // saved s3: indefinite timeout
        layout.receive_list(),
        0x1880,      // original machine-mode trap state
        0x0082_0402, // mailbox wrapper's receive return
        0x0090_d830, // top-level WIFI dispatch loop return
    ];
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

#[inline(never)]
fn task_wait<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    suspended: bool,
) -> Result<GateObservation, E> {
    let layout = match TaskLayout::read(read)? {
        Ok(layout) => layout,
        Err(observation) => return Ok(observation),
    };
    let before = match State::read(read, layout, false)? {
        Ok(state) => state,
        Err(observation) => return Ok(observation),
    };
    let mut result = before.observe(layout, suspended);
    if result == GateObservation::Confirmed {
        result = combine([
            before.membership(layout, read, false)?,
            context(read, layout, before.sp, false)?,
            context(read, layout, before.sp, true)?,
            before.membership(layout, read, true)?,
        ]);
    }
    let after = match State::read(read, layout, true)? {
        Ok(state) => state,
        Err(observation) => return Ok(combine([result, observation])),
    };
    let after_layout = layout.verify(read)?;
    Ok(combine([
        result,
        after.observe(layout, suspended),
        if before == after {
            GateObservation::Confirmed
        } else {
            GateObservation::Pending
        },
        after_layout,
    ]))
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
        let before = combine([
            classify_identity(before_guard).unwrap_or(GateObservation::Confirmed),
            timer_idle(&mut read)?,
        ]);
        let result = if before == GateObservation::Confirmed {
            task_wait(&mut read, suspended)?
        } else {
            before
        };
        let after_timer = timer_idle(&mut read)?;
        let after_guard = read_words(&mut read, guards, true)?;
        Ok(combine([
            result,
            after_timer,
            classify_identity(after_guard).unwrap_or(GateObservation::Confirmed),
        ]))
    }
}
