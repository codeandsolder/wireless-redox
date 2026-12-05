// SPDX-License-Identifier: GPL-2.0-only
//! Shared IRQ-save raw spinlock backend for Linux driver ownership gates.
use kernel::{
    bindings,
    prelude::*,
    sync::lock::Backend,
    workqueue::{DelayedWork, Work, WorkItem},
};

unsafe extern "C" {
    fn wireless_redox_raw_lock_init(lock: *mut c_void, name: *const c_char, key: *mut c_void);
    fn wireless_redox_raw_lock_irqsave(lock: *mut c_void) -> c_ulong;
    fn wireless_redox_raw_trylock_irqsave(lock: *mut c_void, flags: *mut c_ulong) -> bool;
    fn wireless_redox_raw_unlock_irqrestore(lock: *mut c_void, flags: c_ulong);
    fn wireless_redox_raw_lock_assert_held(lock: *mut c_void);
}

pub(crate) struct IrqSave;

// SAFETY: the raw kernel spinlock provides CPU exclusion, including when
// the same lock is acquired from a hard IRQ. Its irqsave/restore pair
// preserves the caller's local interrupt state, including on trylock failure.
unsafe impl Backend for IrqSave {
    type State = bindings::raw_spinlock_t;
    type GuardState = c_ulong;

    unsafe fn init(ptr: *mut Self::State, name: *const c_char, key: *mut bindings::lock_class_key) {
        // SAFETY: the Lock constructor supplies valid state and static lockdep metadata.
        unsafe { wireless_redox_raw_lock_init(ptr.cast(), name, key.cast()) };
    }

    unsafe fn lock(ptr: *mut Self::State) -> Self::GuardState {
        // SAFETY: Lock has initialized and pinned the raw spinlock.
        unsafe { wireless_redox_raw_lock_irqsave(ptr.cast()) }
    }

    unsafe fn try_lock(ptr: *mut Self::State) -> Option<Self::GuardState> {
        let mut flags = 0;
        // SAFETY: the lock is initialized and flags is writable for the call.
        if unsafe { wireless_redox_raw_trylock_irqsave(ptr.cast(), &mut flags) } {
            Some(flags)
        } else {
            None
        }
    }

    unsafe fn unlock(ptr: *mut Self::State, flags: &Self::GuardState) {
        // SAFETY: the guard belongs to this lock and the current CPU.
        unsafe { wireless_redox_raw_unlock_irqrestore(ptr.cast(), *flags) };
    }

    unsafe fn assert_is_held(ptr: *mut Self::State) {
        // SAFETY: the state is initialized.
        unsafe { wireless_redox_raw_lock_assert_held(ptr.cast()) };
    }
}

/// Force a pending delayed callback to run and join it. Unlike cancellation,
/// this allows the Rust WorkItem trampoline to reclaim its queued Arc.
pub(super) fn flush<T: WorkItem<ID>, const ID: u64>(work: &DelayedWork<T, ID>) {
    // SAFETY: the caller holds the pinned worker alive; the work pointer
    // is embedded in this exact DelayedWork for the synchronous flush.
    unsafe {
        let work = DelayedWork::raw_as_work(core::ptr::from_ref(work));
        let work = Work::raw_get(work);
        let delayed = kernel::container_of!(work, bindings::delayed_work, work);
        let _ = bindings::flush_delayed_work(delayed);
    }
}

/// Reschedule a delayed Arc work item to an earlier or later deadline.
/// Linux returns true when modifying an existing pending item; in that
/// case the original queued Arc still belongs to the trampoline. When
/// false, this call queued a new invocation and transfers the new Arc.
pub(super) fn reschedule<T, const ID: u64>(work: kernel::sync::Arc<T>, delay: kernel::time::Jiffies)
where
    T: WorkItem<ID, Pointer = kernel::sync::Arc<T>>
        + kernel::workqueue::HasDelayedWork<T, ID>
        + Send
        + Sync
        + 'static,
{
    // SAFETY: RawDelayedWorkItem supplies the embedded delayed_work. The
    // inverted return value preserves exactly one owner per queued call.
    use kernel::workqueue::RawWorkItem;
    let _ = unsafe {
        work.__enqueue(|ptr| {
            !bindings::mod_delayed_work_on(
                bindings::wq_misc_consts_WORK_CPU_UNBOUND as c_int,
                bindings::system_wq,
                kernel::container_of!(ptr, bindings::delayed_work, work),
                delay,
            )
        })
    };
}
