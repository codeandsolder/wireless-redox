// SPDX-License-Identifier: GPL-2.0-only
//! Common native module registration and exact family handle ownership.
//! Bus registration occurs only after the actual common family and
//! notifier are available. Rollback and ordinary removal retire them in
//! the same order, without holding the caller's static slot lock.

use super::{
    genl, native_netdev,
    production_core::{self, Capacities, Core, Execute},
};
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    inventory::ProfileSource,
    runtime::production::{Frontend, GlobalControl},
};

/// Borrowable handles to the single registered family. Clones do not
/// register a second family or notifier.
pub(crate) struct Handles<P, F, G> {
    pub(crate) core: Core<P, F, G>,
    pub(crate) publisher: genl::Publisher,
    pub(crate) notifier: Arc<native_netdev::Notifier>,
}

impl<P, F, G> Clone for Handles<P, F, G> {
    fn clone(&self) -> Self {
        Self {
            core: self.core.clone(),
            publisher: self.publisher,
            notifier: self.notifier.clone(),
        }
    }
}

/// Sole family and native notifier registration, owned by a module.
pub(crate) struct Registration<P, F, G>
where
    P: ProfileSource + Send + 'static,
    F: Frontend<P, genl::RequestBuffer> + Send + 'static,
    G: GlobalControl<P, genl::RequestBuffer, F> + Send + 'static,
    F::Work: Execute<Completion = F::Completion>,
{
    registration: production_core::Registration<P, F, G>,
    notifier: Arc<native_netdev::Notifier>,
}

impl<P, F, G> Registration<P, F, G>
where
    P: ProfileSource + Send + 'static,
    F: Frontend<P, genl::RequestBuffer> + Send + 'static,
    G: GlobalControl<P, genl::RequestBuffer, F> + Send + 'static,
    F::Work: Execute<Completion = F::Completion>,
{
    #[inline(never)]
    pub(crate) fn register(global: G, capacity: Capacities) -> Result<Self> {
        let registration = production_core::Registration::register(global, capacity)?;
        let notifier = Arc::new(native_netdev::Notifier::register()?, GFP_KERNEL)?;
        Ok(Self {
            registration,
            notifier,
        })
    }

    pub(crate) fn handles(&self) -> Handles<P, F, G> {
        Handles {
            core: self.registration.core(),
            publisher: self.registration.publisher(),
            notifier: self.notifier.clone(),
        }
    }
}

/// Own the real bus registration, then its static access slot, then the
/// common registration. The slot owner revokes its exact handles on drop.
/// A failed bus registration follows the same rollback order.
pub(crate) struct Module<B, S, P, F, G>
where
    P: ProfileSource + Send + 'static,
    F: Frontend<P, genl::RequestBuffer> + Send + 'static,
    G: GlobalControl<P, genl::RequestBuffer, F> + Send + 'static,
    F::Work: Execute<Completion = F::Completion>,
{
    _bus: B,
    _slot: S,
    _family: Registration<P, F, G>,
}

impl<B, S, P, F, G> Module<B, S, P, F, G>
where
    P: ProfileSource + Send + 'static,
    F: Frontend<P, genl::RequestBuffer> + Send + 'static,
    G: GlobalControl<P, genl::RequestBuffer, F> + Send + 'static,
    F::Work: Execute<Completion = F::Completion>,
{
    pub(crate) fn register(
        global: G,
        capacity: Capacities,
        install: impl FnOnce(Handles<P, F, G>) -> Result<S>,
        bus: impl FnOnce() -> Result<B>,
    ) -> Result<Self> {
        let family = Registration::register(global, capacity)?;
        let slot = install(family.handles())?;
        let bus = bus()?;
        Ok(Self {
            _bus: bus,
            _slot: slot,
            _family: family,
        })
    }
}
