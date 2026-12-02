// SPDX-License-Identifier: GPL-2.0-only
#include <linux/spinlock.h>

/* Architecture IRQ-save lock operations for the Rust generic Lock backend. */
void wireless_redox_raw_lock_init(void *opaque_lock, const char *name,
				 void *opaque_key);
unsigned long wireless_redox_raw_lock_irqsave(void *opaque_lock);
bool wireless_redox_raw_trylock_irqsave(void *opaque_lock, unsigned long *flags);
void wireless_redox_raw_unlock_irqrestore(void *opaque_lock, unsigned long flags);
void wireless_redox_raw_lock_assert_held(void *opaque_lock);

void wireless_redox_raw_lock_init(void *opaque_lock, const char *name,
				 void *opaque_key)
{
	raw_spinlock_t *lock = opaque_lock;
	struct lock_class_key *key = opaque_key;
#ifdef CONFIG_DEBUG_SPINLOCK
	__raw_spin_lock_init(lock, name, key, LD_WAIT_SPIN);
#else
	(void)name;
	(void)key;
	raw_spin_lock_init(lock);
#endif
}

unsigned long wireless_redox_raw_lock_irqsave(void *opaque_lock)
{
	raw_spinlock_t *lock = opaque_lock;
	unsigned long flags;

	raw_spin_lock_irqsave(lock, flags);
	return flags;
}

bool wireless_redox_raw_trylock_irqsave(void *opaque_lock, unsigned long *flags)
{
	raw_spinlock_t *lock = opaque_lock;
	unsigned long saved;

	if (!raw_spin_trylock_irqsave(lock, saved))
		return false;
	*flags = saved;
	return true;
}

void wireless_redox_raw_unlock_irqrestore(void *opaque_lock, unsigned long flags)
{
	raw_spinlock_t *lock = opaque_lock;
	raw_spin_unlock_irqrestore(lock, flags);
}

void wireless_redox_raw_lock_assert_held(void *opaque_lock)
{
	raw_spinlock_t *lock = opaque_lock;
	lockdep_assert_held(lock);
}

