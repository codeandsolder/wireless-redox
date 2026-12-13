// SPDX-License-Identifier: GPL-2.0-only
//! Stock-kernel qualification bridge. No alternative estimator or route owner.
//! C serializes every entry with stop_machine or the RX probe lock, and
//! retains the original device and awake reference throughout the trial.

use core::{
    ffi::c_void,
    mem::{MaybeUninit, size_of},
    num::{NonZeroU32, NonZeroU64},
    ptr, slice,
};
use wireless_ieee80211::{
    channel::{Band, Channel},
    frame::Frame,
    ranging::Ftm,
    scatter::Span,
};
use wireless_mac80211::{
    mlme::topology::Address,
    ranging::ExchangeId,
    telemetry::{Clock, Scope, Stamp},
};
use wireless_mt7925::{
    board_policy::{Digests, Identity},
    ftm::{
        TimingReport,
        engine::CoefficientImage,
        ingress::{self, Signal},
        route,
    },
    mac_rx, mmio,
    session::Epoch,
};

unsafe extern "C" {
    fn ftm_host_bar_read(ctx: *mut c_void, offset: u32, result: *mut u32) -> i32;
    fn ftm_host_bar_write(ctx: *mut c_void, offset: u32, value: u32) -> i32;
    fn ftm_host_now() -> u64;
    fn ftm_host_delay(us: u32);
}

struct Bar(*mut c_void);
impl mmio::Io for Bar {
    type Error = i32;
    fn read32(&mut self, offset: u32) -> Result<u32, i32> {
        let mut value = 0;
        let rc = unsafe { ftm_host_bar_read(self.0, offset, &mut value) };
        if rc == 0 { Ok(value) } else { Err(rc) }
    }
    fn write32(&mut self, offset: u32, value: u32) -> Result<(), i32> {
        let rc = unsafe { ftm_host_bar_write(self.0, offset, value) };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }
}
const SERIAL: NonZeroU64 = NonZeroU64::MIN;
const LOCAL: [u8; 6] = [0x28, 0x2e, 0x89, 0xbb, 0xb9, 0x8a];
const PEER: [u8; 6] = [0x08, 0x5b, 0xd6, 0x35, 0x2e, 0x2e];
const BUDGET: NonZeroU64 = NonZeroU64::new(1_000_000_000).unwrap();
struct State {
    owner: route::Owner,
    registers: mmio::Registers<Bar>,
    table: ingress::Table<&'static mut [ingress::Slot]>,
    identity: ingress::Session,
    next: u64,
    terminal: bool,
    receipt: Option<ingress::Receipt>,
    transaction: MaybeUninit<route::Transaction>,
    transaction_live: bool,
}

// All fields are fixed-width, little-endian on the qualified Wyse x86_64.
#[repr(C)]
struct Output {
    device: u64,
    route_start: u64,
    frame_ns: u64,
    service_start: u64,
    ack_cutoff: u64,
    feedback_ns: u64,
    first: u64,
    second: u64,
    tod: u64,
    toa: u64,
    report_serial: u64,
    phy: [u32; 8],
    ancillary: [u32; 3],
    residual: u32,
    bias: i32,
    estimate: i32,
    passes: u32,
    stages: u32,
    image: u32,
    selector: u32,
    vector: u32,
    sequence: u32,
    dialog: u32,
    feedback_dialog: u32,
    feedback_token: u32,
    retired: u32,
    joined: u32,
    restored: u32,
}
#[unsafe(no_mangle)]
extern "C" fn ftm_host_state_size() -> usize {
    size_of::<State>()
}
#[unsafe(no_mangle)]
extern "C" fn ftm_host_slot_size() -> usize {
    size_of::<ingress::Slot>()
}
#[unsafe(no_mangle)]
extern "C" fn ftm_host_slots() -> usize {
    ingress::SLOTS
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ftm_host_init(
    state: *mut State,
    storage: *mut ingress::Slot,
    ctx: *mut c_void,
    device: u64,
) -> i32 {
    let Some(device) = NonZeroU64::new(device) else {
        return -1;
    };
    let epoch = Epoch {
        device,
        generation: SERIAL,
    };
    // C checks the exact stock driver/PCI identity; the leased harness
    // verifies the uncompressed original firmware image hashes.
    let Some(profile) = route::Profile::qualify(epoch, Identity::WYSE, Digests::WYSE) else {
        return -1;
    };
    let (Some(local), Some(peer)) = (Address::new(LOCAL), Address::new(PEER)) else {
        return -1;
    };
    let identity = ingress::Session {
        epoch,
        scope: Scope {
            device,
            radio: SERIAL,
            interface: Some(SERIAL),
            link: Some(SERIAL),
            peer: Some(SERIAL),
        },
        channel_generation: SERIAL,
        serial: SERIAL,
        channel: Channel {
            band: Band::Ghz2,
            number: 6,
        },
        local,
        peer,
        bssid: Some(PEER),
        clock: Clock {
            domain: device,
            hz: BUDGET,
        },
    };
    for i in 0..ingress::SLOTS {
        unsafe { ptr::write(storage.add(i), ingress::Slot::default()) };
    }
    let Some(table) = ingress::Table::new(identity, unsafe {
        slice::from_raw_parts_mut(storage, ingress::SLOTS)
    }) else {
        return -1;
    };
    unsafe {
        ptr::addr_of_mut!((*state).owner).write(route::Owner::new(profile));
        ptr::addr_of_mut!((*state).registers).write(mmio::Registers::new(Bar(ctx), 0x200000));
        ptr::addr_of_mut!((*state).table).write(table);
        ptr::addr_of_mut!((*state).identity).write(identity);
        ptr::addr_of_mut!((*state).next).write(0);
        ptr::addr_of_mut!((*state).terminal).write(false);
        ptr::addr_of_mut!((*state).receipt).write(None);
        ptr::addr_of_mut!((*state).transaction).write(MaybeUninit::uninit());
        ptr::addr_of_mut!((*state).transaction_live).write(false);
    }
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ftm_host_reserve(state: *mut State) -> i32 {
    let s = unsafe { &mut *state };
    match s.owner.reserve_preload(
        &mut s.registers,
        s.identity.epoch,
        SERIAL,
        0,
        0,
        NonZeroU32::new(30_000).unwrap(),
    ) {
        Ok(()) => 0,
        Err(_) => -12,
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ftm_host_preload(state: *mut State) -> i32 {
    let s = unsafe { &mut *state };
    match s.owner.preload(
        &mut s.registers,
        SERIAL,
        NonZeroU32::new(32).unwrap(),
        |us| unsafe { ftm_host_delay(us) },
    ) {
        Ok(done) => i32::from(done),
        Err(_) => -13,
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ftm_host_begin(state: *mut State, out: *mut Output) -> i32 {
    let s = unsafe { &mut *state };
    if s.owner
        .begin_host(&mut s.registers, s.identity.epoch, SERIAL, || unsafe {
            ftm_host_now()
        })
        .is_err()
    {
        return -2;
    }
    let Ok(cutoff) = s.owner.ingress_cutoff(SERIAL) else {
        return -3;
    };
    if !s.table.rearm(cutoff) {
        return -3;
    }
    unsafe {
        (*out).route_start = cutoff;
        (*out).device = s.identity.epoch.device.get();
    }
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ftm_host_discontinue(state: *mut State) {
    unsafe { (*state).table.discontinue() };
}
#[unsafe(no_mangle)]
unsafe extern "C" fn ftm_host_rx(state: *mut State, data: *const u8, len: usize, ns: u64) -> i32 {
    let s = unsafe { &mut *state };
    let raw = unsafe { slice::from_raw_parts(data, len) };
    let Some(word) = raw.first_chunk::<4>() else {
        return 0;
    };
    let stamp = Stamp {
        clock: s.identity.clock,
        ticks: ns,
    };
    let signal = match u32::from_le_bytes(*word) >> 27 {
        4 => {
            let Ok(report) = TimingReport::parse(Span::linear(raw)) else {
                s.table.discontinue();
                return -4;
            };
            s.table.report(s.identity.epoch, SERIAL, stamp, report)
        }
        2 | 3 => {
            let Ok(rx) = mac_rx::parse(raw.chunks(7)) else {
                return 0;
            };
            let Some(payload) = raw.get(rx.offset..) else {
                return 0;
            };
            let Ok(frame) = Frame::parse(payload) else {
                return 0;
            };
            let Ok(ftm) = Ftm::parse(frame) else { return 0 };
            let terminal = ftm.dialog().is_none() && ftm.feedback().is_some();
            let Some(measurement) = s.next.checked_add(1).and_then(NonZeroU64::new) else {
                s.table.discontinue();
                return -4;
            };
            let id = ExchangeId {
                scope: s.identity.scope,
                channel_generation: SERIAL,
                session: SERIAL,
                measurement,
            };
            let signal = s.table.frame(s.identity.epoch, id, stamp, &rx, frame);
            if signal != Signal::Ignored {
                s.next = measurement.get();
                if terminal {
                    s.terminal = true;
                }
            }
            signal
        }
        _ => return 0,
    };
    if s.table.discontinued() {
        return -4;
    }
    match signal {
        Signal::Ignored => 0,
        Signal::Recorded | Signal::Wake => 1,
    }
}

// Keep the large by-value admission result out of the frame that
// observes hardware and formats the diagnostic receipt. The transaction
// lives in preallocated storage until its explicit retirement or recovery.
#[inline(never)]
fn admit_transaction(
    owner: &mut route::Owner,
    table: &ingress::Table<&mut [ingress::Slot]>,
    storage: &mut MaybeUninit<route::Transaction>,
    snapshot: route::Snapshot,
    now: u64,
) -> Result<ingress::Receipt, i32> {
    match owner.admit_capture(SERIAL, now, snapshot, table, 30_000) {
        Ok((tx, receipt)) => {
            storage.write(tx);
            Ok(receipt)
        }
        Err(_) => Err(-6),
    }
}

#[inline(never)]
fn admit(s: &mut State, out: &mut Output, now: u64) -> Result<bool, i32> {
    let Some(snapshot) = s
        .owner
        .observe(&mut s.registers, SERIAL, now, BUDGET)
        .map_err(|_| -5)?
    else {
        return Ok(false);
    };
    let receipt = admit_transaction(&mut s.owner, &s.table, &mut s.transaction, snapshot, now)?;
    s.transaction_live = true;
    let frame = receipt.frame();
    out.frame_ns = frame.stamp.ticks;
    out.vector = u32::from(frame.vector.get());
    out.sequence = u32::from(u16::from_le_bytes(frame.sequence.to_wire()));
    out.dialog = u32::from(frame.dialog().ok_or(-6)?.get());
    out.report_serial = snapshot.owner().report.get();
    out.service_start = unsafe { ftm_host_now() };
    s.receipt = Some(receipt);
    Ok(true)
}

// No acknowledgement of an unpaired report, even on timeout. A protocol
// terminal frame only schedules this one-report control; it is not an RF
// or DMA producer fence. Every native owner guard remains in force.
#[unsafe(no_mangle)]
unsafe extern "C" fn ftm_host_step(state: *mut State, out: *mut Output) -> i32 {
    let s = unsafe { &mut *state };
    let out = unsafe { &mut *out };
    if s.table.discontinued() {
        return -4;
    }
    if !s.terminal {
        return 0;
    }
    let now = unsafe { ftm_host_now() };
    if !s.transaction_live {
        match admit(s, out, now) {
            Ok(true) => {}
            Ok(false) => return 0,
            Err(rc) => return rc,
        }
    }
    let Some(receipt) = s.receipt.as_ref() else {
        return -7;
    };
    // SAFETY: admit_transaction initialized the storage before publishing
    // transaction_live; no concurrent writer can enter the stop_machine owner.
    let tx = unsafe { s.transaction.assume_init_mut() };
    if !s.table.retained(receipt.frame().vector) {
        return -7;
    }
    // The independently captured peer claim is consumed only after retirement.
    let retired = match s.owner.service(
        &mut s.registers,
        SERIAL,
        tx,
        NonZeroU32::new(32).unwrap(),
        |us| unsafe { ftm_host_delay(us) },
        || unsafe { ftm_host_now() },
    ) {
        Ok(None) => return 0,
        Ok(Some(retired)) => retired,
        Err(_) => return -8,
    };
    out.retired = 1;
    let Ok(cutoff) = s.owner.ingress_cutoff(SERIAL) else {
        return -9;
    };
    out.ack_cutoff = cutoff;
    if !s.table.rearm(cutoff) {
        return -9;
    }
    let Some(receipt) = s.receipt.take() else {
        return -9;
    };
    let feedback = s.table.take_feedback(
        &receipt,
        Stamp {
            clock: s.identity.clock,
            ticks: cutoff,
        },
        BUDGET,
    );
    let joined = feedback.ok().flatten().and_then(|feedback| {
        let id = receipt.frame().id;
        receipt.attribute_feedback(retired, feedback, id).ok()
    });
    let rc = if let Some(joined) = joined {
        let (measurement, history, feedback) = joined.into_parts();
        let phy = measurement.input.phy;
        out.phy[..7].copy_from_slice(&phy.words);
        out.phy[7] = phy.width_config;
        out.ancillary = measurement.input.ancillary;
        out.residual = history.residual().unwrap_or(u32::MAX);
        out.bias = measurement.input.bias;
        out.estimate = i32::from(measurement.measurement.estimate.raw());
        out.passes = u32::from(measurement.measurement.passes);
        out.stages = u32::from(measurement.measurement.stages);
        out.image = match measurement.image {
            CoefficientImage::Normal => 1,
            CoefficientImage::Inverted => 2,
        };
        out.selector = u32::from(measurement.input.report.selector);
        out.first = measurement.correction.pair.first;
        out.second = measurement.correction.pair.second;
        out.feedback_ns = feedback.source().stamp.ticks;
        out.feedback_dialog = feedback.source().dialog().map_or(0, |v| u32::from(v.get()));
        out.feedback_token = u32::from(feedback.claim().token.get());
        out.tod = feedback.claim().tod.ticks();
        out.toa = feedback.claim().toa.ticks();
        out.joined = 1;
        1
    } else {
        -10
    };
    // SAFETY: the live transaction was initialized exactly once.
    unsafe { s.transaction.assume_init_drop() };
    s.transaction_live = false;
    // Even absent peer feedback cannot justify discarding the physical
    // route journal. Restore only via the original owner's exact idle guard.
    if s.owner.restore(&mut s.registers, SERIAL).is_err() {
        return -11;
    }
    out.restored = 1;
    rc
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ftm_host_drop(state: *mut State) {
    // The diagnostic's external recovery hold persists on every error.
    // Freeing observation storage is explicitly not a physical reset fence.
    let s = unsafe { &mut *state };
    if s.transaction_live {
        // SAFETY: the original diagnostic state still owns initialized storage.
        unsafe { s.transaction.assume_init_drop() };
        s.transaction_live = false;
    }
    unsafe { ptr::drop_in_place(state) };
}
