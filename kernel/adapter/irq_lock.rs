// SPDX-License-Identifier: GPL-2.0-only
//! Shared IRQ-save raw spinlock backend for Linux driver ownership gates.
use kernel::{bindings, prelude::*, sync::lock::Backend};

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
