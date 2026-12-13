// SPDX-License-Identifier: GPL-2.0-only
//! Same-boot packet-producer admission, separate from the terminal WLFW/CE gate.

use crate::{irq::IrqSave, wlfw_group::Kick};
use core::ops::Deref;
use kernel::{
    prelude::*,
    sync::{Arc, lock::Lock},
};
use wireless_ath12k::platform_lifecycle::{
    Admission, AdmissionError, DrainWake, NotifiedActivity, OwnedPause,
};

#[pin_data]
struct Shared {
    admission: Admission,
    #[pin]
    waiter: Lock<Option<Arc<dyn Kick>>, IrqSave>,
}

/// One original software producer gate. All leases, including prepared
/// packets retained across calls, wake its original pause consumer.
#[derive(Clone)]
pub(crate) struct Gate(Arc<Shared>);

impl AsRef<Admission> for Gate {
    fn as_ref(&self) -> &Admission {
        &self.0.admission
    }
}

impl Deref for Gate {
    type Target = Admission;
    fn deref(&self) -> &Admission {
        self.as_ref()
    }
}

impl DrainWake for Gate {
    fn wake_drained(&self) {
        let wake = self.0.waiter.lock().clone();
        if let Some(wake) = wake {
            wake.kick();
        }
    }
}

impl Gate {
    pub(super) fn new() -> Result<Self> {
        Ok(Self(Arc::pin_init(
            pin_init!(Shared {
                admission: Admission::new(),
                waiter <- Lock::new(None, kernel::c_str!("wireless-redox-producer-pause"), kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )?))
    }

    pub(super) fn enter(&self) -> core::result::Result<NotifiedActivity<&Self>, AdmissionError> {
        Admission::enter_notified(self)
    }

    pub(super) fn enter_retained(
        &self,
    ) -> core::result::Result<NotifiedActivity<Self>, AdmissionError> {
        Admission::enter_notified(self.clone())
    }

    pub(super) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(super) fn close(&self) {
        let wake = {
            let mut waiter = self.0.waiter.lock();
            self.0.admission.close();
            waiter.take()
        };
        drop(wake);
    }

    /// The caller checks drained immediately after installation. If the
    /// last return races pause, its wake observes the installed waiter
    /// under the same lock; the callback itself runs outside that lock.
    pub(super) fn pause(&self, wake: Arc<dyn Kick>) -> Result<Pause> {
        let mut waiter = self.0.waiter.lock();
        if waiter.is_some() {
            return Err(EBUSY);
        }
        let token = Admission::pause_owned(self.clone()).map_err(|_| EBUSY)?;
        *waiter = Some(wake);
        Ok(Pause {
            gate: self.clone(),
            token: Some(token),
        })
    }
}

/// A unique reversible software pause, not a physical DMA fence. Dropping
/// it abandons the pause and breaks the callback reference cycle.
pub(super) struct Pause {
    gate: Gate,
    token: Option<OwnedPause<Gate>>,
}

impl Pause {
    pub(super) fn matches(&self, gate: &Gate) -> bool {
        self.gate.same(gate)
    }

    pub(super) fn close(&mut self) {
        self.gate.close();
        self.token = None;
    }

    pub(super) fn drained(&self) -> bool {
        self.token.as_ref().is_some_and(OwnedPause::drained)
    }

    /// Only after actual original hardware and producer owners are restored.
    /// On failure, retain the original token and closed admission.
    pub(super) fn resume(&mut self) -> Result {
        let mut waiter = self.gate.0.waiter.lock();
        let token = self.token.take().ok_or(EINVAL)?;
        match token.resume() {
            Ok(()) => {
                let wake = waiter.take();
                drop(waiter);
                drop(wake);
                Ok(())
            }
            Err((_, token)) => {
                self.token = Some(token);
                Err(EBUSY)
            }
        }
    }
}

impl Drop for Pause {
    fn drop(&mut self) {
        if self.token.is_some() {
            // Abandonment must not reopen admission or retain a worker Arc.
            self.gate.close();
        }
    }
}
