// SPDX-License-Identifier: GPL-2.0-only
//! Live transport-idle predicates of the qualified `PCIe` HIF firmware.

use super::{GateObservation, PcieGateLayout, RX_FILTER_CID, WOW_CID, classify_identity, combine};
use crate::{
    dma::DMA_BUSY,
    firmware,
    pci::{RINGS, RingKind, WFDMA_BASE},
};

const TX_STATUS: u32 = 0x8102_1104;
const TX_BUSY: u32 = 0x000f_0000;
const HIF_BUSY: [u32; 2] = [0x5700_0044, 0x7c02_7044];
const IRQ_STATUS: u32 = 0x7c02_4200;
const IRQ_ENABLE: u32 = 0x7c02_4204;
const HOST_WFDMA: u32 = 0x7c02_4000;
const GLOBAL: u32 = HOST_WFDMA + 0x208;
const FIFO_BUSY: u32 = HOST_WFDMA + 0x138;
const FIFO_ENABLE: u32 = HOST_WFDMA + 0x13c;
const FIFO_MASK: u32 = 7;
const HIF_FIFO_BUSY: u32 = (1 << 31) | FIFO_MASK;
// The vendor MT7925 host ring inventory also defines AP data 1..3,
// modem data 8..11 and modem command 14. None belongs to this profile.
const UNUSED_TX_BASES: [u32; 8] = [0x310, 0x320, 0x330, 0x380, 0x390, 0x3a0, 0x3b0, 0x3e0];
const UNUSED_RX_BASES: [u32; 2] = [0x510, 0x530];

// Connac3 MT7925 PSE queue status, not QUEUE_EMPTY_MASK at +0xb4.
// The two status words include overlapping HIF queues, distinct extended
// MDP queues, CPU, LMAC, security, and release queues.
const PSE_EMPTY: [(u32, u32); 2] = [(0x820c_80b0, 0x9fff_ffff), (0x820c_80bc, 0x3fff_8fbf)];
// HIF0/1, CPU, PLE0/1, LMAC0..3, MDP0..2, HIF2.
// The lower field counts reserved pages, not occupied source pages.
// MDP3 (+0x184) is not an implemented group on this chip.
const PSE_PAGE_GROUPS: core::ops::RangeInclusive<u32> = 0x820c_8150..=0x820c_8180;
const PSE_SOURCE_PAGES: u32 = 0x0fff_0000;

fn pse_idle<E>(read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<GateObservation, E> {
    let mut pending = false;
    for (address, mask) in PSE_EMPTY {
        let value = read(address)?;
        if value == u32::MAX {
            return Ok(GateObservation::Unavailable);
        }
        pending |= value & mask != mask;
    }
    for address in PSE_PAGE_GROUPS.step_by(4) {
        let value = read(address)?;
        if value == u32::MAX {
            return Ok(GateObservation::Unavailable);
        }
        pending |= value & PSE_SOURCE_PAGES != 0;
    }
    Ok(if pending {
        GateObservation::Pending
    } else {
        GateObservation::Confirmed
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Ring {
    base: u32,
    count: u32,
    cpu: u32,
    dma: u32,
}

impl Ring {
    fn read<E>(base: u32, read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<Self, E> {
        Ok(Self {
            base: read(base)?,
            count: read(base + 4)?,
            cpu: read(base + 8)?,
            dma: read(base + 12)?,
        })
    }

    fn observe(self, kind: RingKind) -> GateObservation {
        if [self.base, self.count, self.cpu, self.dma].contains(&u32::MAX) {
            return GateObservation::Unavailable;
        }
        let count = self.count & 0xfff;
        if self.base == 0
            || !self.base.is_multiple_of(16)
            || count as usize != kind.spec().count
            || self.cpu >= count
            || self.dma >= count
        {
            return GateObservation::LayoutMismatch;
        }
        // TX CIDX is the next producer slot; RX CIDX is the last
        // posted slot (one ring entry remains reserved).
        let next = if kind.is_tx() {
            self.cpu
        } else {
            (self.cpu + 1) % count
        };
        if next == self.dma {
            GateObservation::Confirmed
        } else {
            GateObservation::Pending
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Traffic {
    tx: u32,
    hif: [u32; 2],
    irq: u32,
    enabled: u32,
    global: u32,
    fifo: u32,
    fifo_enabled: u32,
    rings: [Ring; RINGS.len()],
    unused_tx: [u32; UNUSED_TX_BASES.len()],
    unused_rx: [Ring; UNUSED_RX_BASES.len()],
}

impl Traffic {
    fn read<E>(read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<Self, E> {
        let tx = read(TX_STATUS)?;
        let hif = [read(HIF_BUSY[0])?, read(HIF_BUSY[1])?];
        let irq = read(IRQ_STATUS)?;
        let enabled = read(IRQ_ENABLE)?;
        let global = read(GLOBAL)?;
        let fifo = read(FIFO_BUSY)?;
        let fifo_enabled = read(FIFO_ENABLE)?;
        let mut rings = [Ring {
            base: 0,
            count: 0,
            cpu: 0,
            dma: 0,
        }; RINGS.len()];
        for (ring, kind) in rings.iter_mut().zip(RINGS) {
            let base = HOST_WFDMA + kind.spec().registers.descriptor_base - WFDMA_BASE;
            *ring = Ring::read(base, read)?;
        }
        let mut unused_tx = [0; UNUSED_TX_BASES.len()];
        for (value, offset) in unused_tx.iter_mut().zip(UNUSED_TX_BASES) {
            *value = read(HOST_WFDMA + offset)?;
        }
        let unused_rx = [
            Ring::read(HOST_WFDMA + UNUSED_RX_BASES[0], read)?,
            Ring::read(HOST_WFDMA + UNUSED_RX_BASES[1], read)?,
        ];
        Ok(Self {
            tx,
            hif,
            irq,
            enabled,
            global,
            fifo,
            fifo_enabled,
            rings,
            unused_tx,
            unused_rx,
        })
    }

    fn observe(self) -> GateObservation {
        if [
            self.tx,
            self.hif[0],
            self.hif[1],
            self.irq,
            self.enabled,
            self.global,
            self.fifo,
            self.fifo_enabled,
        ]
        .contains(&u32::MAX)
            || self.unused_tx.contains(&u32::MAX)
            || self
                .unused_rx
                .iter()
                .any(|r| [r.base, r.count, r.cpu, r.dma].contains(&u32::MAX))
        {
            return GateObservation::Unavailable;
        }
        let rings = core::array::from_fn::<_, { RINGS.len() }, _>(|index| {
            self.rings[index].observe(RINGS[index])
        });
        if rings.contains(&GateObservation::Unavailable) {
            return GateObservation::Unavailable;
        }
        // The firmware ignores an unprogrammed ring even when its size
        // register is nonzero. Its base alone identifies extra owners.
        if self.unused_tx.iter().any(|&base| base != 0)
            || self.unused_rx.iter().any(|r| r.base != 0)
            || rings.contains(&GateObservation::LayoutMismatch)
            || self.fifo_enabled & FIFO_MASK != FIFO_MASK
        {
            return GateObservation::LayoutMismatch;
        }
        if self.tx & TX_BUSY != 0
            || (self.hif[0] | self.hif[1]) & 1 != 0
            || self.global & DMA_BUSY != 0
            || self.fifo & HIF_FIFO_BUSY != 0
            || self.irq & self.enabled != 0
            || rings.contains(&GateObservation::Pending)
        {
            GateObservation::Pending
        } else {
            GateObservation::Confirmed
        }
    }
}

// CID 5 (WoW), unlike ordinary HIF CID 7, owns original RX packet
// objects in a software list. e003f52c appends them; e003f746 detaches
// them before publication. Empty PSE/WFDMA does not account for them.
const WOW_REGISTERS: [u32; 15] = [
    0x0221_bf64, // CID
    0x0221_bf68, // handler
    0x0224_9eb4, // mode and wake trigger, low two bytes
    0x0224_9f28, // additional packet trigger, low halfword
    0x0224_9f48, // armed (byte 0), deferred indication (byte 2)
    0x0224_9f50, // retained packet head
    0x0224_9f54, // retained packet tail
    0x0224_9f58, // retained packet count
    0x0224_9f60, // deferred scan continuation, low byte
    0x0222_fea0, // metadata count, low byte
    0x0224_5e54, // original wake timer next
    0x0224_5e58, // previous
    0x0224_5e5c, // marker
    0x0224_5e68, // callback argument
    0x0224_5e6c, // callback
];

fn wow_idle<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    reverse: bool,
) -> Result<GateObservation, E> {
    let words = owner_words(read, WOW_REGISTERS, reverse)?;
    let [
        cid,
        handler,
        mode,
        trigger,
        flags,
        head,
        tail,
        count,
        deferred,
        metadata,
        next,
        prev,
        marker,
        argument,
        callback,
    ] = words;
    let [armed, _, indication, _] = flags.to_le_bytes();
    let continuation = deferred.to_le_bytes()[0];
    Ok(if words.contains(&u32::MAX) {
        GateObservation::Unavailable
    } else if cid != u32::from(WOW_CID)
        || handler != 0xe004_7b36
        || argument != 0
        || callback != 0xe003_f646
        || armed > 1
        || indication > 1
        || continuation > 1
    {
        GateObservation::LayoutMismatch
    } else if mode & 0xffff != 0
        || trigger & 0xffff != 0
        || armed != 0
        || indication != 0
        || continuation != 0
        || head != 0
        || tail != 0
        || count != 0
        || metadata & 0xff != 0
        || next != 0
        || prev != 0
        || marker != 0x0123_4567
    {
        GateObservation::Pending
    } else {
        GateObservation::Confirmed
    })
}

// Unified CID 0x60 installs a programmable RX interpreter. It can
// allocate a new TX object using the original packet's station/BSS.
// Local PM_DISABLE does not clear the global program. The scratch
// pointer is transient, not an execution marker or TX inventory.
const RX_FILTER_REGISTERS: [u32; 5] = [
    0x0221_c0e4, // command identity
    0x0221_c0e8, // handler
    0x0223_88c8, // mode, companion state, program extent
    0x0222_fe44, // four BSS flags
    0x0222_ff6c, // temporary packet construction owner
];

// HIF context +0x64 is the independent generated-TX status list, not
// the incoming command-retry list at +0x54. Submission can precede
// tracking, and unlink precedes the original completion callback.
const GENERATED_TX_REGISTERS: [u32; 9] = [
    0x0222_e18c, // context identity
    0x0226_05e8, // status pump timer next
    0x0226_05ec, // previous
    0x0226_05f0, // marker
    0x0226_05fc, // callback argument
    0x0226_0600, // callback
    0x0226_0614, // completion-list head
    0x0226_0618, // tail
    0x0226_061c, // count
];

fn owner_words<const N: usize, E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    addresses: [u32; N],
    reverse: bool,
) -> Result<[u32; N], E> {
    let mut words = [0; N];
    let entries = words.iter_mut().zip(addresses);
    if reverse {
        for (word, address) in entries.rev() {
            *word = read(address)?;
        }
    } else {
        for (word, address) in entries {
            *word = read(address)?;
        }
    }
    Ok(words)
}

fn rx_filter_idle<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    reverse: bool,
) -> Result<GateObservation, E> {
    let words = owner_words(read, RX_FILTER_REGISTERS, reverse)?;
    let [cid, handler, configuration, bss, scratch] = words;
    Ok(if words.contains(&u32::MAX) {
        GateObservation::Unavailable
    } else if cid != u32::from(RX_FILTER_CID) || handler != 0xe003_7634 {
        GateObservation::LayoutMismatch
    } else if configuration != 0 || bss != 0 || scratch != 0 {
        GateObservation::Pending
    } else {
        GateObservation::Confirmed
    })
}

fn generated_tx_idle<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    reverse: bool,
) -> Result<GateObservation, E> {
    let words = owner_words(read, GENERATED_TX_REGISTERS, reverse)?;
    let [
        context,
        next,
        prev,
        marker,
        argument,
        callback,
        head,
        tail,
        count,
    ] = words;
    Ok(if words.contains(&u32::MAX) {
        GateObservation::Unavailable
    } else if context != 0x0226_05b0 || argument != 0 || callback != 0xe008_693c {
        GateObservation::LayoutMismatch
    } else if next != 0
        || prev != 0
        || marker != 0x0123_4567
        || head != 0x0226_0614
        || tail != 0x0226_0614
        || count != 0
    {
        GateObservation::Pending
    } else {
        GateObservation::Confirmed
    })
}

fn timer_idle<E>(read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<GateObservation, E> {
    Ok(match firmware::observe_timer_dispatch(read)? {
        firmware::TimerDispatch::Idle => GateObservation::Confirmed,
        firmware::TimerDispatch::Active => GateObservation::Pending,
        firmware::TimerDispatch::LayoutMismatch => GateObservation::LayoutMismatch,
        firmware::TimerDispatch::Unavailable => GateObservation::Unavailable,
    })
}

impl PcieGateLayout {
    /// Observe that the independent `WoW` RX owner is unconfigured and idle.
    ///
    /// Ordinary HIF suspension is not `WoW` mode. The original wake command
    /// can retain RX objects outside PSE/WFDMA; STOP can disarm the owner
    /// while leaving wake triggers configured. Verify the original CID,
    /// both trigger fields, armed and deferred indication bytes, deferred
    /// scan continuation, head/tail/count, metadata count
    /// and exact wake timer in forward/reverse order, with recovery and
    /// WM timer-dispatch guards. Ignore unrelated packed neighbor fields.
    ///
    /// The caller excludes `WoW` command publication for this boot epoch.
    /// This is not an execution fence for arbitrary firmware callbacks
    /// or a guarantee that previously published packets have reached RX.
    ///
    /// # Errors
    /// A checked physical register read failed.
    pub fn observe_non_wow_idle<E>(
        self,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<GateObservation, E> {
        self.observe_owner_idle(&mut read, wow_idle)
    }

    /// Observe the independent programmable RX-to-TX interpreter idle.
    /// Original dispatch, global program configuration, all BSS flags
    /// and temporary packet scratch must qualify in both directions.
    /// The caller excludes CID 0x60 publication throughout the epoch.
    /// Not an execution fence or downstream TX completion proof.
    ///
    /// # Errors
    /// A checked physical register read failed.
    pub fn observe_rx_filter_idle<E>(
        self,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<GateObservation, E> {
        self.observe_owner_idle(&mut read, rx_filter_idle)
    }

    /// Observe the original generated-TX completion list and its status
    /// pump timer idle, independently of the incoming command retry list.
    /// This does not account for untracked TX, submission before tracking,
    /// or detached completion callbacks. Require actual downstream drain.
    ///
    /// # Errors
    /// A checked physical register read failed.
    pub fn observe_generated_tx_idle<E>(
        self,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<GateObservation, E> {
        self.observe_owner_idle(&mut read, generated_tx_idle)
    }

    fn observe_owner_idle<E, R: FnMut(u32) -> Result<u32, E>>(
        self,
        read: &mut R,
        mut sample: impl FnMut(&mut R, bool) -> Result<GateObservation, E>,
    ) -> Result<GateObservation, E> {
        if let Some(fault) = self.traffic_identity(read)? {
            return Ok(fault);
        }
        let timer_before = timer_idle(read)?;
        let before = sample(read, false)?;
        let after = sample(read, true)?;
        let timer_after = timer_idle(read)?;
        if let Some(fault) = self.traffic_identity(read)? {
            return Ok(fault);
        }
        Ok(combine([timer_before, before, after, timer_after]))
    }

    /// Observe the transport idle condition used by the qualified firmware's
    /// `PCIe` HIF handler. Its TX predicate checks four busy bits; its RX
    /// predicate checks both wrap/extended CSR busy bits, enabled pending
    /// interrupts, and all four RX ring cursors. Additionally require the
    /// actual PSE queue-empty status and zero occupied source pages, not
    /// merely the firmware's selected six-bit predicate or empty mask.
    ///
    /// Also observe the physical WFDMA engine and enabled HIF FIFO busy
    /// fields, all five native ring geometries and producer/consumer
    /// cursors, and exclude unexpected documented ring owners. Bracket
    /// two idle samples by live firmware identity and recovery checks. A cursor
    /// change between samples requires another observation. The caller
    /// must serialize host register access and check latched recovery.
    ///
    /// This does not exclude MAC producers or attest that prior RX/TXS
    /// packets were delivered. The host still needs its own ordered joins.
    ///
    /// # Errors
    /// A checked physical register read failed.
    pub fn observe_transport_idle<E>(
        self,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<GateObservation, E> {
        if let Some(fault) = self.traffic_identity(&mut read)? {
            return Ok(fault);
        }
        let traffic = observe_traffic(&mut read)?;
        if let Some(fault) = self.traffic_identity(&mut read)? {
            return Ok(fault);
        }
        Ok(traffic)
    }

    /// Observe the suspended physical MAC gates and complete transport
    /// drain under one forward/reverse gate and firmware identity bracket.
    /// Both full transport inventories and both PSE occupancy samples
    /// must qualify. A sleeping or changing MAC remains pending. Avoid
    /// nested identity/gate observations that outlive the clock-access
    /// window; retain all distinct checks and the latched recovery guard.
    ///
    /// The caller owns HIF publication and serializes the physical
    /// register transaction. This is not a per-WCID publication fence.
    ///
    /// # Errors
    /// A checked physical register read failed.
    pub fn observe_suspended_idle<E>(
        self,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<GateObservation, E> {
        let before = self.gate_sample(&mut read, false)?.observe(true);
        // No need to inspect the transport of an unrelated or recovering
        // firmware. Pending alone is not an identity failure.
        if !matches!(
            before,
            GateObservation::Confirmed | GateObservation::Pending
        ) {
            return Ok(before);
        }
        let traffic = observe_traffic(&mut read)?;
        let after = self.gate_sample(&mut read, true)?.observe(true);
        Ok(combine([before, traffic, after]))
    }

    fn traffic_identity<E>(
        self,
        read: &mut impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Option<GateObservation>, E> {
        let mut words = [0; 6];
        for (word, address) in words.iter_mut().zip(self.0.iter().copied()) {
            *word = read(address)?;
        }
        Ok(classify_identity(words))
    }
}

fn observe_traffic<E>(read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<GateObservation, E> {
    let pse_before = pse_idle(read)?;
    let first = Traffic::read(read)?;
    let second = Traffic::read(read)?;
    let pse_after = pse_idle(read)?;
    let stable = if first.rings == second.rings && first.unused_rx == second.unused_rx {
        GateObservation::Confirmed
    } else {
        GateObservation::Pending
    };
    Ok(combine([
        pse_before,
        first.observe(),
        second.observe(),
        pse_after,
        stable,
    ]))
}
