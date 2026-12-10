// SPDX-License-Identifier: GPL-2.0-only
//! Exercise the real reschedulable Rust work item used by WLFW deadlines.

const __LOG_PREFIX: &[u8] = b"wireless_qrtr_retirement_test\0";

#[allow(
    dead_code,
    reason = "only the actual workqueue lifetime helpers are exercised"
)]
#[path = "../adapter/irq_lock.rs"]
mod irq_lock;

use core::sync::atomic::{AtomicUsize, Ordering};
use kernel::{
    bindings,
    prelude::*,
    sync::Arc,
    time::{Instant, Monotonic, msecs_to_jiffies},
    types::Opaque,
    workqueue::{DelayedWork, WorkItem},
};

#[pin_data]
struct Timer {
    calls: AtomicUsize,
    drops: Arc<AtomicUsize>,
    #[pin]
    completed: Opaque<bindings::completion>,
    #[pin]
    work: DelayedWork<Self, 1>,
}

kernel::impl_has_delayed_work! {
    impl HasDelayedWork<Timer, 1> for Timer { self.work }
}

impl WorkItem<1> for Timer {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        this.calls.fetch_add(1, Ordering::Release);
        // SAFETY: this invocation owns the initialized, pinned completion.
        unsafe { bindings::complete_all(this.completed.get()) };
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::Release);
    }
}

fn exercise() -> Result {
    let drops = Arc::new(AtomicUsize::new(0), GFP_KERNEL)?;
    let timer = Arc::pin_init(
        pin_init!(Timer {
            calls: AtomicUsize::new(0),
            drops: drops.clone(),
            completed <- Opaque::ffi_init(|slot| {
                // SAFETY: the pin initializer provides the original slot.
                unsafe { bindings::init_completion(slot) };
            }),
            work <- kernel::new_delayed_work!("qrtr-deadline-reschedule"),
        }),
        GFP_KERNEL,
    )?;

    // A long outstanding QMI deadline is replaced by a short HIF one.
    // Wait for actual execution, not the result of mod_delayed_work or
    // an internal pending flag. The old 10-second timer cannot pass.
    let start = Instant::<Monotonic>::now();
    irq_lock::reschedule::<Timer, 1>(timer.clone(), msecs_to_jiffies(10_000));
    irq_lock::reschedule::<Timer, 1>(timer.clone(), msecs_to_jiffies(10));
    // SAFETY: the original pinned completion remains alive until flush.
    let completed = unsafe {
        bindings::wait_for_completion_timeout(timer.completed.get(), msecs_to_jiffies(2_000))
    };
    let elapsed = start.elapsed().as_millis();
    irq_lock::flush(&timer.work);
    let calls = timer.calls.load(Ordering::Acquire);
    drop(timer);
    // Flush must reclaim exactly the queued Arc; changing a pending
    // deadline may not leak the replacement clone or queue it twice.
    if completed == 0 || elapsed >= 2_000 || calls != 1 || drops.load(Ordering::Acquire) != 1 {
        return Err(EIO);
    }
    pr_info!("QRTR RETIREMENT RESCHEDULE PASS\n");
    Ok(())
}

#[unsafe(no_mangle)]
extern "C" fn wireless_redox_test_reschedule() -> c_int {
    match exercise() {
        Ok(()) => 0,
        Err(error) => error.to_errno(),
    }
}
