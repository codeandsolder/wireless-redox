// SPDX-License-Identifier: GPL-2.0-only
//! Native Wave7 AP composition. The frontend serializes this owner with its
//! existing inventory, RF authority, and original firmware peer owners.
//! No separate VDEV, peer, key, or beacon state machine is instantiated here.

use core::num::NonZeroU8;
use kernel::prelude::*;
use wireless_ath12k::{
    ap_control::{Error as ApError, Network, StartIntent, TemplateSource},
    transport::VifTarget,
    vdev::Receipt,
    wmi_vdev::StartProfile,
};
use wireless_cfg80211::{
    dispatch::{LinkTarget, Socket, Target, ap, owners},
    inventory::{ProfileSource, Registry},
    regulatory::{Grant, PolicyProvider},
    runtime::ap::Binding,
};
use wireless_mac80211::ap::{
    BeaconOwner, GroupOwner,
    lifecycle::{Configuration, LinkId, LinkIdentity, Operation, Phase, Retained, Role, Ticket},
};

use super::{
    ap_control::{Authority, Failure, Owner, Progress, TemplateBytes},
    data_peer::ApSelf,
    data_vdev,
    hif_start::Runtime,
    htc,
    monitor_control::now_ms,
    wireless_core,
};

type Outcome<T> = core::result::Result<T, Failure>;
type Config = Configuration<KBox<Grant>, TemplateBytes>;
pub(crate) type Retired = Retained<KBox<Grant>, TemplateBytes>;
pub(crate) type SharedAp = wireless_core::Ap<KBox<Grant>, TemplateBytes>;

struct Pending {
    owner: KBox<Owner>,
    operation: Operation,
    scratch: KVVec<u8>,
    start: Option<StartProfile>,
}

/// Original single-link AP, including its shared association/TIM authority.
/// The interface owner must retain the provision and self peer throughout.
#[must_use = "retain through AP stop and original producer drainage"]
pub(crate) struct Ap {
    shared: KBox<SharedAp>,
    binding: Binding,
    provision: data_vdev::Binding,
    self_peer: ApSelf,
    identity: LinkIdentity,
    intent: Option<StartIntent>,
    pending: Option<Pending>,
}

fn invalid(_: wireless_mac80211::ap::Error) -> Failure {
    Failure::Kernel(EINVAL)
}

fn scratch(bytes: usize) -> Outcome<KVVec<u8>> {
    let mut buffer =
        KVVec::with_capacity(bytes, GFP_KERNEL).map_err(|error| Failure::Kernel(error.into()))?;
    buffer
        .resize(bytes, 0, GFP_KERNEL)
        .map_err(|error| Failure::Kernel(error.into()))?;
    Ok(buffer)
}

fn template(frame: wireless_mac80211::ap::BeaconTemplate<'_>) -> Outcome<TemplateBytes> {
    TemplateBytes::new(frame).map_err(Failure::Kernel)
}

fn checked_beacon(beacon: ap::Beacon<'_>) -> Outcome<()> {
    // These are independent offload inputs, not part of the head/tail
    // template. Never silently acknowledge an unimplemented offload.
    if [
        beacon.ies,
        beacon.probe_ies,
        beacon.assoc_ies,
        beacon.probe_response,
    ]
    .into_iter()
    .flatten()
    .any(|bytes| !bytes.is_empty())
    {
        return Err(Failure::State(ApError::Unsupported));
    }
    Ok(())
}

impl Ap {
    pub(crate) fn new<I: ProfileSource>(
        registry: &Registry<'_, I>,
        socket: Socket,
        target: Target,
        provision: data_vdev::Binding,
        self_peer: ApSelf,
        association_capacity: usize,
    ) -> Outcome<Self> {
        let mut shared = KBox::new(
            wireless_core::ap(target.id().wire(), Role::Ap, association_capacity, 1)
                .map_err(Failure::Kernel)?,
            GFP_KERNEL,
        )
        .map_err(|error| Failure::Kernel(error.into()))?;
        let identity = shared.add_link(LinkId::LEGACY).map_err(invalid)?;
        let binding = Binding::new(
            registry,
            socket,
            target,
            LinkTarget::Legacy,
            shared.link(identity).map_err(invalid)?,
        )
        .map_err(Failure::Dispatch)?;
        if binding.inventory() != provision.link() || !self_peer.matches(provision) {
            return Err(Failure::State(ApError::Stale));
        }
        Ok(Self {
            shared,
            binding,
            provision,
            self_peer,
            identity,
            intent: None,
            pending: None,
        })
    }

    pub(crate) const fn target(&self) -> VifTarget {
        self.provision.target()
    }

    pub(crate) fn shared(&self) -> &SharedAp {
        &self.shared
    }

    pub(crate) fn phase(&self) -> Outcome<Phase> {
        Ok(self.shared.link(self.identity).map_err(invalid)?.phase())
    }

    /// Revalidate the actual AP RF ticket and hardware profile before
    /// admitting a new producer. A cached grant or beacon status is insufficient.
    pub(crate) fn data_grant<'a, P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &self,
        runtime: &Runtime<'_, P>,
        authority: &'a mut Authority<'_, '_, '_, I, R>,
    ) -> Outcome<&'a Grant> {
        let link = self.shared.link(self.identity).map_err(invalid)?;
        if !link.data_allowed() {
            return Err(Failure::State(ApError::Busy));
        }
        self.provision
            .configured(runtime, authority.registry)
            .map_err(Failure::Kernel)?;
        self.self_peer.validate(runtime).map_err(Failure::Kernel)?;
        let grant = self
            .binding
            .validate(authority.registry, authority.rf, link, now_ms())
            .map_err(Failure::Dispatch)?;
        let profile = authority
            .firmware
            .ap_tuning(runtime, grant)
            .map_err(Failure::Kernel)?
            .profile;
        if runtime
            .controller
            .vdev_started(self.target())
            .map_err(Failure::Prepare)?
            != Some(profile)
        {
            return Err(Failure::State(ApError::Stale));
        }
        Ok(grant)
    }

    fn reserve(
        &mut self,
        ticket: Ticket,
        scratch: KVVec<u8>,
        start: Option<StartProfile>,
    ) -> Outcome<()> {
        let owner = Owner::new(
            self.binding,
            self.provision,
            self.self_peer,
            self.shared.link(self.identity).map_err(invalid)?,
            ticket,
        )?;
        self.pending = Some(Pending {
            owner,
            operation: ticket.operation(),
            scratch,
            start,
        });
        Ok(())
    }

    fn cancel_reserved(&mut self, ticket: Ticket) -> Outcome<Retired> {
        self.shared
            .link_mut(self.identity)
            .map_err(invalid)?
            .cancel(ticket)
            .map_err(invalid)
    }

    /// Retain the original RF owner only after all fallible request preparation.
    /// On rejection, return it to the frontend for regulatory retirement.
    pub(crate) fn start<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        request: &ap::Start<'_>,
        grant: &mut Option<KBox<Grant>>,
    ) -> Outcome<()> {
        if self.pending.is_some() || self.intent.is_some() || self.phase()? != Phase::Stopped {
            return Err(Failure::State(ApError::Busy));
        }
        checked_beacon(request.beacon)?;
        if request.crypto.handshake_1x || request.crypto.pmk.is_some() {
            return Err(Failure::State(ApError::Unsupported));
        }
        let frame = request.beacon.template(None).map_err(Failure::Dispatch)?;
        let dtim = NonZeroU8::new(request.dtim).ok_or(Failure::State(ApError::Template))?;
        let intent = StartIntent::new(
            self.target(),
            self.provision.address(),
            frame,
            Network {
                ssid: request.ssid,
                hidden: request.hidden,
                pmf: request.crypto.mfp != 0,
                interval: request.interval,
                dtim,
            },
        )
        .map_err(Failure::State)?;
        let scratch = scratch(
            intent
                .validate(self.target(), self.provision.address(), frame)
                .map_err(Failure::State)?,
        )?;
        let template = template(frame)?;
        let profile = authority
            .firmware
            .ap_tuning(runtime, grant.as_deref().ok_or(Failure::Kernel(EINVAL))?)
            .map_err(Failure::Kernel)?
            .profile;
        let link = self.shared.link_mut(self.identity).map_err(invalid)?;
        let config = Config {
            channel: grant.take().ok_or(Failure::Kernel(EINVAL))?,
            template,
            dtim_period: dtim,
            beacon_owner: BeaconOwner::Firmware,
            group_owner: GroupOwner::Firmware,
        };
        let ticket = match self.binding.start(
            authority.registry,
            authority.rf,
            link,
            request,
            config,
            now_ms(),
        ) {
            Ok(ticket) => ticket,
            Err((error, config)) => {
                *grant = Some(config.channel);
                return Err(Failure::Dispatch(error));
            }
        };
        if let Err(error) = self.reserve(ticket, scratch, Some(profile)) {
            *grant = self
                .cancel_reserved(ticket)?
                .active
                .map(|config| config.channel);
            return Err(error);
        }
        self.intent = Some(intent);
        Ok(())
    }

    pub(crate) fn update(&mut self, beacon: ap::Beacon<'_>) -> Outcome<()> {
        if self.pending.is_some() {
            return Err(Failure::State(ApError::Busy));
        }
        checked_beacon(beacon)?;
        let intent = self.intent.ok_or(Failure::State(ApError::Stale))?;
        let current = self
            .shared
            .link(self.identity)
            .map_err(invalid)?
            .active()
            .ok_or(Failure::State(ApError::Stale))?
            .template
            .beacon()
            .map_err(invalid)?;
        let frame = beacon.template(Some(current)).map_err(Failure::Dispatch)?;
        let scratch = scratch(
            intent
                .validate(self.target(), self.provision.address(), frame)
                .map_err(Failure::State)?,
        )?;
        let template = template(frame)?;
        let ticket = owners::update_ap(
            self.shared.link_mut(self.identity).map_err(invalid)?,
            template,
        )
        .map_err(|(error, _)| Failure::Dispatch(error))?;
        if let Err(error) = self.reserve(ticket, scratch, None) {
            self.cancel_reserved(ticket)?;
            return Err(error);
        }
        Ok(())
    }

    /// Close ordinary data admission immediately; hardware stop is driven
    /// separately and remains possible after RF revocation.
    pub(crate) fn stop(&mut self) -> Outcome<()> {
        if self.pending.is_some() {
            return Err(Failure::State(ApError::Busy));
        }
        let ticket = owners::stop_ap(self.shared.link_mut(self.identity).map_err(invalid)?)
            .map_err(Failure::Dispatch)?;
        if let Err(error) = self.reserve(ticket, KVVec::new(), None) {
            self.cancel_reserved(ticket)?;
            return Err(error);
        }
        Ok(())
    }

    /// Advance exactly one physical control step without sleeping under the
    /// frontend lock. The initial template uses an empty TIM; replacements
    /// borrow the original shared TIM, never an independent bitmap.
    pub(crate) fn advance<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
    ) -> Outcome<Progress> {
        let target = self.target();
        let pending = self
            .pending
            .as_mut()
            .ok_or(Failure::State(ApError::Stale))?;
        let mut tim = [0; 256];
        let len = match pending.operation {
            Operation::Start => {
                tim[..6].copy_from_slice(
                    &self
                        .intent
                        .ok_or(Failure::State(ApError::Stale))?
                        .initial_tim(),
                );
                6
            }
            Operation::Update => self
                .shared
                .preview_tim(self.identity, false, &mut tim)
                .map_err(invalid)?
                .len(),
            Operation::Stop => 0,
            Operation::Switch => return Err(Failure::State(ApError::Unsupported)),
        };
        let start = match pending.start {
            Some(profile) => Some(
                self.intent
                    .as_ref()
                    .ok_or(Failure::State(ApError::Stale))?
                    .command(target, profile),
            ),
            None => None,
        };
        pending.owner.advance(
            runtime,
            authority,
            self.shared.link_mut(self.identity).map_err(invalid)?,
            start,
            &tim[..len],
            &mut pending.scratch,
        )
    }

    /// Route only the exact physical incarnation. The inner owner correlates
    /// the operation ticket; a late receipt cannot advance a replacement.
    pub(crate) fn receive(&mut self, receipt: Receipt) -> Outcome<bool> {
        if receipt.ticket.target() != self.target() {
            return Ok(false);
        }
        self.pending
            .as_mut()
            .ok_or(Failure::State(ApError::Stale))?
            .owner
            .receive(receipt)?;
        Ok(true)
    }

    /// # Safety
    /// The original peer, TX/RX and beacon producers have all drained.
    pub(crate) unsafe fn drained(&mut self) -> Outcome<()> {
        let pending = self
            .pending
            .as_mut()
            .ok_or(Failure::State(ApError::Stale))?;
        // SAFETY: caller supplies the original complete producer fence.
        unsafe { pending.owner.drained() }
    }

    pub(crate) fn complete<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
    ) -> Outcome<Retired> {
        let pending = self
            .pending
            .as_ref()
            .ok_or(Failure::State(ApError::Stale))?;
        let retired = pending.owner.complete(
            runtime,
            authority,
            self.shared.link_mut(self.identity).map_err(invalid)?,
        )?;
        if pending.operation == Operation::Stop {
            self.intent = None;
        }
        self.pending = None;
        Ok(retired)
    }

    /// Abort unpublished operations or fault published ones. Faulted owners
    /// remain resident and require recovery; do not retry an uncertain start.
    pub(crate) fn abort<P: htc::Protocol>(&mut self, runtime: &Runtime<'_, P>) -> Outcome<Retired> {
        let pending = self
            .pending
            .as_mut()
            .ok_or(Failure::State(ApError::Stale))?;
        let retired = pending.owner.abort(
            runtime,
            self.shared.link_mut(self.identity).map_err(invalid)?,
        )?;
        if self.phase()? == Phase::Stopped {
            self.intent = None;
        }
        self.pending = None;
        Ok(retired)
    }
}

impl Ap {
    /// Initial RX must not fall through to an unassociated path for a known
    /// but closing or partially initialized peer. No peer lookup may be
    /// relaxed merely because its live data map is not yet available.
    pub(crate) fn unassociated<'a, P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        source: wireless_ath12k::transport::Radio,
        metadata: wireless_ath12k::wmi_mgmt::Metadata,
        frame: &'a [u8],
    ) -> Outcome<wireless_ath12k::wmi_mgmt::Unassociated<'a>> {
        use wireless_ieee80211::{frame::Frame, management::Header};
        let parsed = Frame::parse(frame).map_err(|_| Failure::Kernel(EINVAL))?;
        let header = Header::parse(parsed).map_err(|_| Failure::Kernel(EINVAL))?;
        let target = self.target();
        let route = wireless_ath12k::wmi_mgmt::ApRoute {
            target,
            channel: self
                .data_grant(runtime, authority)?
                .request
                .channel
                .primary(),
            bssid: self.provision.address(),
        };
        let known = runtime
            .controller
            .peers()
            .with_peers(|peers| {
                peers
                    .ok_or(ENODEV)?
                    .link_for_address(target, header.addresses.transmitter)
                    .map_err(|_| EIO)
            })
            .map_err(Failure::Kernel)?;
        if known.is_some() {
            return Err(Failure::Kernel(EBUSY));
        }
        route
            .unassociated(source, metadata, frame)
            .map_err(|_| Failure::Kernel(EINVAL))
    }
}
