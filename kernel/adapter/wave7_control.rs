// SPDX-License-Identifier: GPL-2.0-only
//! Native Wave7 AP composition. The frontend serializes this owner with its
//! existing inventory, RF authority, and original firmware peer owners.
//! No separate VDEV, peer, key, or beacon state machine is instantiated here.

#[path = "wave7_control/ba.rs"]
pub(crate) mod ba;
#[path = "wave7_control/keys.rs"]
pub(crate) mod keys;
#[path = "wave7_control/management.rs"]
pub(crate) mod management;
#[path = "wave7_control/station.rs"]
pub(crate) mod station;

use crate::crypto::Key;
use core::num::NonZeroU8;
use kernel::prelude::*;
use wireless_ath12k::{
    ap_control::{Error as ApError, Network, StartIntent, TemplateSource, native},
    transport::VifTarget,
    vdev::Receipt,
    wmi_vdev::StartProfile,
};
use wireless_cfg80211::{
    dispatch::{
        LinkTarget, Socket, Target, ap, operations::ap_station::Intent as StationIntent, owners,
    },
    inventory::{ProfileSource, Registry},
    regulatory::{Grant, PolicyProvider},
    runtime::ap::Binding,
};
use wireless_ieee80211::sequence::Sequence;
use wireless_mac80211::{
    ap::{
        BeaconOwner, GroupOwner,
        lifecycle::{
            Configuration, LinkId, LinkIdentity, Operation, Phase, Retained, Role, Ticket,
        },
        port::Port,
    },
    runtime::tx::{PortPolicy, Protection, key::KeyAuthority},
    rx_security::KeyEpoch,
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

#[derive(Clone, Copy)]
struct Intent {
    start: StartIntent,
    waveform: native::Waveform,
}

/// Original single-link AP, including its shared association/TIM authority.
/// The interface owner must retain the provision and self peer throughout.
#[must_use = "retain through AP stop and original producer drainage"]
pub(crate) struct Ap {
    shared: KBox<SharedAp>,
    binding: Binding,
    provision: data_vdev::Binding,
    self_peer: ApSelf,
    group: keys::Group,
    identity: LinkIdentity,
    intent: Option<Intent>,
    tuning: Option<super::regulatory_control::ApTuning>,
    port_policy: Option<PortPolicy>,
    control_port: Option<wireless_cfg80211::runtime::control_port::ap::Binding>,
    pending: Option<Pending>,
    management_sequence: Sequence,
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

/// Borrowed original AP data authorities; no independent RF or port state.
pub(crate) struct ApData<'a> {
    pub(crate) shared: &'a SharedAp,
    pub(crate) link: &'a wireless_mac80211::ap::lifecycle::ApLink<KBox<Grant>, TemplateBytes>,
    pub(crate) binding: Binding,
    pub(crate) vdev: data_vdev::Binding,
    pub(crate) policy: PortPolicy,
    pub(crate) wmm: wireless_mac80211::tx_scheduler::Wmm,
}

/// Borrowed original association and physical owner for the shared producer.
/// The frontend keeps the corresponding scheduler/key owner until all
/// original producers and terminal callbacks have joined.
pub(crate) struct PeerData<'a> {
    pub(crate) physical: &'a super::data_peer::Owner,
    pub(crate) port: &'a Port,
    pub(crate) station: &'a wireless_mac80211::ap::power_save::Station,
    pub(crate) address: [u8; 6],
    pub(crate) qos: bool,
}

impl Ap {
    #[inline(never)]
    pub(crate) fn new<I: ProfileSource>(
        registry: &Registry<'_, I>,
        socket: Socket,
        target: Target,
        provision: data_vdev::Binding,
        self_peer: ApSelf,
        association_capacity: usize,
    ) -> Outcome<KBox<Self>> {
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
        KBox::new_uninit(GFP_KERNEL)
            .map_err(|error| Failure::Kernel(error.into()))?
            .write_init(try_init!(Self {
            shared,
            binding,
            provision,
            self_peer,
            group: keys::Group::new(self_peer.identity()).map_err(Failure::Kernel)?,
            identity,
            intent: None,
            tuning: None,
            port_policy: None,
            control_port: None,
            pending: None,
            management_sequence: Sequence::new(0),
        } ? Failure))
    }

    /// Reserve the BSS-wide non-QoS management sequence in the same owner
    /// that survives all frames for this AP incarnation.
    pub(crate) fn reserve_management_sequence(&mut self) -> Sequence {
        let sequence = self.management_sequence;
        self.management_sequence = sequence.advance(1);
        sequence
    }

    pub(crate) const fn target(&self) -> VifTarget {
        self.provision.target()
    }

    pub(crate) fn shared(&self) -> &SharedAp {
        &self.shared
    }

    /// Project the original running AP; physical RF validation still
    /// occurs under the publication gate.
    pub(crate) fn data(&self) -> Outcome<ApData<'_>> {
        let link = self.shared.link(self.identity).map_err(invalid)?;
        if !link.data_allowed() {
            return Err(Failure::State(ApError::Busy));
        }
        Ok(ApData {
            shared: &self.shared,
            link,
            binding: self.binding,
            vdev: self.provision,
            policy: self.port_policy.ok_or(Failure::State(ApError::Stale))?,
            wmm: link
                .active()
                .ok_or(Failure::State(ApError::Stale))?
                .template
                .wmm(),
        })
    }

    pub(crate) fn control_port(
        &self,
    ) -> Outcome<wireless_cfg80211::runtime::control_port::ap::Binding> {
        self.data()?;
        self.control_port.ok_or(Failure::State(ApError::Stale))
    }

    pub(crate) fn ssid(&self) -> Option<&[u8]> {
        self.intent.as_ref().map(|intent| intent.start.ssid())
    }

    /// Borrow the original AP group receive key table while no group
    /// mutation is in flight. RX never creates or mirrors key material.
    pub(crate) fn group_receive_keys(
        &mut self,
    ) -> Option<&mut wireless_mac80211::rx_security::Keys<Key>> {
        self.group.receive_keys_mut()
    }

    pub(crate) fn receive_parts(&self) -> Outcome<(&SharedAp, Binding, data_vdev::Binding)> {
        let link = self.shared.link(self.identity).map_err(invalid)?;
        if !link.data_allowed() {
            return Err(Failure::State(ApError::Busy));
        }
        let shared = &*self.shared;
        let binding = self.binding;
        let vdev = self.provision;
        Ok((shared, binding, vdev))
    }

    pub(crate) const fn group_mutation_pending(&self) -> bool {
        self.group.pending()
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
        let tuning = self.tuning.as_ref().ok_or(Failure::State(ApError::Stale))?;
        if !authority.firmware.ap_tuning_current(runtime, tuning, grant)
            || runtime
                .controller
                .vdev_started(self.target())
                .map_err(Failure::Prepare)?
                != Some(tuning.profile)
        {
            return Err(Failure::State(ApError::Stale));
        }
        Ok(grant)
    }

    fn reserve(
        &mut self,
        ticket: Ticket,
        scratch: KVVec<u8>,
        start: Option<(StartProfile, wireless_cfg80211::runtime::ap::StartBinding)>,
    ) -> Outcome<()> {
        let owner = Owner::new(
            self.binding,
            self.provision,
            self.self_peer,
            self.shared.link(self.identity).map_err(invalid)?,
            ticket,
            start.map(|(_, binding)| binding),
        )?;
        self.pending = Some(Pending {
            owner,
            operation: ticket.operation(),
            scratch,
            start: start.map(|(profile, _)| profile),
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

    /// Both inventories must agree that no remote peer remains. The AP's
    /// original local self-peer stays provisioned across stop/restart.
    fn retired_clients<P: htc::Protocol>(&self, runtime: &Runtime<'_, P>) -> Outcome<()> {
        self.self_peer.validate(runtime).map_err(Failure::Kernel)?;
        if self.shared.has_associations() || !self.group.drained() {
            return Err(Failure::State(ApError::Busy));
        }
        let own = self.self_peer.identity().link();
        let target = self.target();
        runtime
            .controller
            .peers()
            .with_peers(|peers| {
                let peers = peers.ok_or(ENODEV)?;
                if peers.vif_links(target).any(|link| link != own) {
                    return Err(EBUSY);
                }
                Ok(())
            })
            .map_err(Failure::Kernel)
    }

    /// Retain the original RF owner only after all fallible request preparation.
    /// On rejection, return it to the frontend for regulatory retirement.
    pub(crate) fn start<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        socket: Socket,
        request: &ap::Start<'_>,
        grant: &mut Option<KBox<Grant>>,
    ) -> Outcome<()> {
        if self.pending.is_some() || self.intent.is_some() || self.phase()? != Phase::Stopped {
            return Err(Failure::State(ApError::Busy));
        }
        self.retired_clients(runtime)?;
        // Keep rule resolution off the stack that owns the parsed beacon,
        // template, and reversible START transaction.
        let tuning = authority
            .firmware
            .ap_start_tuning(runtime, grant.as_deref().ok_or(Failure::Kernel(EINVAL))?)
            .map_err(Failure::Kernel)?;
        self.start_qualified(authority, socket, request, grant, tuning)
    }

    #[inline(never)]
    fn start_qualified<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        authority: &mut Authority<'_, '_, '_, I, R>,
        socket: Socket,
        request: &ap::Start<'_>,
        grant: &mut Option<KBox<Grant>>,
        tuning: super::regulatory_control::ApTuning,
    ) -> Outcome<()> {
        let mut port_policy = PortPolicy {
            ethertype: request.crypto.port.ethertype,
            clear_control: request.crypto.port.no_encrypt,
            protected_data: request.crypto.requires_protection(),
        };
        if port_policy.ethertype < 1536 {
            return Err(Failure::Kernel(EINVAL));
        }
        if request.crypto.handshake_1x || request.crypto.pmk.is_some() {
            return Err(Failure::State(ApError::Unsupported));
        }
        let frame = request.beacon.template(None).map_err(Failure::Dispatch)?;
        native::host_ies(request.beacon, frame).map_err(Failure::State)?;
        let request_rf = &grant.as_deref().ok_or(Failure::Kernel(EINVAL))?.request;
        let waveform = native::waveform(request_rf.channel, frame).map_err(Failure::State)?;
        if waveform.phy() != request_rf.phy {
            return Err(Failure::State(ApError::Template));
        }
        let dtim = NonZeroU8::new(request.dtim).ok_or(Failure::State(ApError::Template))?;
        let intent = StartIntent::new(
            self.target(),
            self.provision.address(),
            frame,
            Network {
                ssid: request.ssid,
                hidden: request.hidden,
                interval: request.interval,
                dtim,
            },
        )
        .map_err(Failure::State)?;
        let security = intent.security();
        port_policy.protected_data |= security.privacy || security.rsn || security.wpa;
        use wireless_ieee80211::security::rsn::ManagementProtection;
        match (request.crypto.mfp, intent.management_protection()) {
            (0, _) | (1, ManagementProtection::Required) | (2, ManagementProtection::Capable) => (),
            _ => return Err(Failure::State(ApError::Template)),
        }
        // The socket owning netlink control-port traffic is the START_AP
        // requester, not necessarily the interface creator.
        let control_port = wireless_cfg80211::runtime::control_port::ap::Binding::new(
            authority.registry,
            self.binding,
            socket,
            request,
            port_policy,
        )
        .map_err(Failure::Dispatch)?;
        let scratch = scratch(
            intent
                .validate(self.target(), self.provision.address(), frame)
                .map_err(Failure::State)?,
        )?;
        let template = template(frame)?;
        native::control_wmm(template.wmm()).map_err(Failure::State)?;
        let profile = tuning.profile;
        let link = self.shared.link_mut(self.identity).map_err(invalid)?;
        let config = Config {
            channel: grant.take().ok_or(Failure::Kernel(EINVAL))?,
            template,
            dtim_period: dtim,
            beacon_owner: BeaconOwner::Firmware,
            group_owner: GroupOwner::Firmware,
        };
        let start = match self.binding.start(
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
        let ticket = start.ticket();
        if let Err(error) = self.reserve(ticket, scratch, Some((profile, start))) {
            start
                .rollback(
                    authority.registry,
                    self.shared.link(self.identity).map_err(invalid)?,
                )
                .map_err(Failure::Dispatch)?;
            *grant = self
                .cancel_reserved(ticket)?
                .active
                .map(|config| config.channel);
            return Err(error);
        }
        self.intent = Some(Intent {
            start: intent,
            waveform,
        });
        self.tuning = Some(tuning);
        self.port_policy = Some(port_policy);
        self.control_port = Some(control_port);
        Ok(())
    }

    pub(crate) fn update(&mut self, beacon: ap::Beacon<'_>) -> Outcome<()> {
        if self.pending.is_some() {
            return Err(Failure::State(ApError::Busy));
        }
        let intent = self.intent.ok_or(Failure::State(ApError::Stale))?;
        let active = self
            .shared
            .link(self.identity)
            .map_err(invalid)?
            .active()
            .ok_or(Failure::State(ApError::Stale))?;
        let current = active.template.beacon().map_err(invalid)?;
        let frame = beacon.template(Some(current)).map_err(Failure::Dispatch)?;
        native::host_ies(beacon, frame).map_err(Failure::State)?;
        if native::waveform(active.channel.request.channel, frame).map_err(Failure::State)?
            != intent.waveform
        {
            return Err(Failure::State(ApError::Template));
        }
        let scratch = scratch(
            intent
                .start
                .validate_update(self.target(), self.provision.address(), current, frame)
                .map_err(Failure::State)?,
        )?;
        let template = template(frame)?;
        native::control_wmm(template.wmm()).map_err(Failure::State)?;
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
                        .start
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
                    .start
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
    /// The original remote peer, TX/RX and host beacon consumers have all
    /// drained. The VDEV remains running until this barrier succeeds.
    pub(crate) unsafe fn drained<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> Outcome<()> {
        self.retired_clients(runtime)?;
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
        if pending.operation == Operation::Stop {
            self.retired_clients(runtime)?;
        }
        let retired = pending.owner.complete(
            runtime,
            authority,
            self.shared.link_mut(self.identity).map_err(invalid)?,
        )?;
        if pending.operation == Operation::Stop {
            self.intent = None;
            self.tuning = None;
            self.port_policy = None;
            self.control_port = None;
        }
        self.pending = None;
        Ok(retired)
    }

    /// The original firmware/packet producers have all drained. Do not
    /// synthesize a VDEV stop acknowledgement: reclaim the original shared
    /// configuration and return its RF grants for fenced regulatory retirement.
    pub(crate) fn reclaim_fenced(
        &mut self,
        proof: &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    ) -> Outcome<Retired> {
        if !proof.quiesced().contains(self.target().radio.boot)
            || self.shared.has_associations()
            || self.group.pending()
        {
            return Err(Failure::Kernel(EBUSY));
        }
        let retained = self
            .shared
            .reclaim_link_quiesced(self.identity)
            .map_err(invalid)?;
        self.pending = None;
        self.intent = None;
        self.tuning = None;
        self.port_policy = None;
        self.control_port = None;
        Ok(retained)
    }

    /// Abort unpublished operations or fault published ones. Faulted owners
    /// remain resident and require recovery; do not retry an uncertain start.
    pub(crate) fn abort<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &Runtime<'_, P>,
        registry: &mut Registry<'_, I>,
    ) -> Outcome<Retired> {
        let pending = self
            .pending
            .as_mut()
            .ok_or(Failure::State(ApError::Stale))?;
        let retired = pending.owner.abort(
            runtime,
            registry,
            self.shared.link_mut(self.identity).map_err(invalid)?,
        )?;
        if self.phase()? == Phase::Stopped {
            self.intent = None;
            self.tuning = None;
            self.port_policy = None;
            self.control_port = None;
        }
        self.pending = None;
        Ok(retired)
    }
}

impl Ap {
    fn receive_route<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
    ) -> Outcome<wireless_ath12k::wmi_mgmt::ApRoute> {
        Ok(wireless_ath12k::wmi_mgmt::ApRoute {
            target: self.target(),
            channel: self
                .data_grant(runtime, authority)?
                .request
                .channel
                .primary(),
            bssid: self.provision.address(),
        })
    }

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
        let route = self.receive_route(runtime, authority)?;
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

/// Remote peer reservation, including the original shared AID and radio-wide
/// power-save registration. A peer may exist before userspace associates it.
#[must_use = "retain through firmware deletion and shared producer retirement"]
pub(crate) struct ApPeer {
    target: VifTarget,
    address: [u8; 6],
    physical: KBox<super::data_peer::Owner>,
    intent: KBox<StationIntent>,
    pending_station: Option<station::Pending>,
    key_request: Option<keys::DataRequest>,
    association: Option<PeerAssociation>,
    closing: bool,
}

struct PeerAssociation {
    port: Port,
    parameters: KBox<wireless_ath12k::wmi_assoc::SingleAssociation>,
    station: wireless_mac80211::ap::power_save::Station,
}

impl ApPeer {
    pub(crate) fn reserve<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        address: [u8; 6],
    ) -> Outcome<Self> {
        ap.data_grant(runtime, authority)?;
        let intent = KBox::new(
            StationIntent::new(address).map_err(Failure::Dispatch)?,
            GFP_KERNEL,
        )
        .map_err(|error| Failure::Kernel(error.into()))?;
        let physical = super::data_peer::Owner::reserve(
            runtime,
            authority.registry,
            ap.provision,
            address,
            super::data_peer::Purpose::Remote,
        )
        .map_err(Failure::Kernel)?;
        Ok(Self {
            target: ap.target(),
            address,
            physical,
            intent,
            pending_station: None,
            key_request: None,
            association: None,
            closing: false,
        })
    }

    fn check(&self, ap: &Ap) -> Outcome<()> {
        if self.target != ap.target() {
            return Err(Failure::State(ApError::Stale));
        }
        if let Some(association) = &self.association {
            ap.shared
                .validate_association(association.station.association())
                .map_err(invalid)?;
        }
        Ok(())
    }

    /// The original port is borrowed by the shared TX scheduler; no mirrored authorization.
    pub(crate) fn port(&self) -> Option<&Port> {
        if self.closing || self.station_blocked() || self.key_request.is_some() {
            return None;
        }
        self.association
            .as_ref()
            .map(|association| &association.port)
    }

    /// Project only the original association; keep the AID, port and PS
    /// registration together even before physical activation. The physical
    /// producer independently checks the live peer before publication.
    pub(crate) fn data(&self, ap: &Ap) -> Outcome<PeerData<'_>> {
        self.check(ap)?;
        let port = self.port().ok_or(Failure::State(ApError::Busy))?;
        let association = self
            .association
            .as_ref()
            .ok_or(Failure::State(ApError::Stale))?;
        Ok(PeerData {
            physical: &self.physical,
            port,
            station: &association.station,
            address: self.address,
            qos: association.parameters.qos(),
        })
    }

    pub(crate) fn identity(&self) -> wireless_ath12k::peer::Single {
        self.physical.identity()
    }

    pub(crate) const fn target(&self) -> VifTarget {
        self.target
    }

    pub(crate) const fn address(&self) -> [u8; 6] {
        self.address
    }

    pub(crate) fn physical(&self) -> &super::data_peer::Owner {
        &self.physical
    }

    // Keep the firmware capability snapshot, band projection, negotiation
    // output and power-save registration out of one kernel stack frame.
    #[inline(never)]
    fn association_radio<P: htc::Protocol>(
        runtime: &Runtime<'_, P>,
        band: wireless_ieee80211::channel::Band,
        eht: bool,
    ) -> Outcome<KBox<wireless_ath12k::radio_profile::BandProfile>> {
        let radio = super::regulatory_control::ap_band_profile(runtime, band, eht)
            .map_err(Failure::Kernel)?;
        KBox::new(radio, GFP_KERNEL).map_err(|error| Failure::Kernel(error.into()))
    }

    #[inline(never)]
    fn negotiate_association<P: htc::Protocol>(
        &self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        band: wireless_ieee80211::channel::Band,
        request: wireless_cfg80211::dispatch::operations::Peer<'_>,
    ) -> Outcome<KBox<wireless_ath12k::wmi_assoc::SingleAssociation>> {
        let start = runtime
            .controller
            .vdev_started(self.target)
            .map_err(Failure::Prepare)?
            .ok_or(Failure::State(ApError::Stale))?;
        let mut radio = Self::association_radio(runtime, band, start.channel.mode >= 24)?;
        let intent = ap.intent.ok_or(Failure::State(ApError::Stale))?;
        radio.vht = intent.waveform.vht();
        let security = intent.start.security();
        let parameters = wireless_ath12k::wmi_assoc::ap::negotiate(
            wireless_ath12k::wmi_peer::Target {
                vif: self.target,
                address: self.address,
            },
            wireless_ath12k::wmi_assoc::ap::Context {
                radio: &radio,
                start,
                pairwise_handshake: security.rsn || security.wpa,
                group_handshake: security.wpa,
            },
            request,
        )
        .map_err(|_| Failure::Kernel(EINVAL))?;
        if !intent
            .start
            .management_protection()
            .accepts(parameters.pmf())
        {
            return Err(Failure::State(ApError::Template));
        }
        // The secured AP has no joined interface sequence owner for
        // non-QoS EAPOL. Require the negotiated QoS path before allocating AID.
        if !parameters.qos() {
            return Err(Failure::State(ApError::Unsupported));
        }
        KBox::new(parameters, GFP_KERNEL).map_err(|error| Failure::Kernel(error.into()))
    }

    /// Retain the negotiated capabilities and exact shared AP AID. The
    /// power-save policy is supplied by the qualified physical frontend,
    /// not inferred from requested station capabilities.
    #[inline(never)]
    fn prepare_association<P: htc::Protocol, I: ProfileSource, R: PolicyProvider, B>(
        &mut self,
        ap: &mut Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        pool: &mut wireless_core::ApPackets<B>,
        request: wireless_cfg80211::dispatch::operations::Peer<'_>,
        policy: wireless_mac80211::ap::power_save::StationPolicy,
    ) -> Outcome<&Port> {
        self.check(ap)?;
        if self.closing || self.association.is_some() {
            return Err(Failure::State(ApError::Busy));
        }
        // Validate while holding the same Core and RF owners, before allocating
        // the negotiation frame on the synchronous netlink caller's stack.
        let band = ap
            .data_grant(runtime, authority)?
            .request
            .channel
            .primary()
            .band;
        let parameters = self.negotiate_association(ap, runtime, band, request)?;
        let aid = wireless_mac80211::ap::Aid::new(
            u16::try_from(parameters.aid()).map_err(|_| Failure::Kernel(EINVAL))?,
        )
        .map_err(invalid)?;
        let wme = request.wme.filter(|_| {
            request.flag(wireless_cfg80211::nl80211::uapi::NL80211_STA_FLAG_WME) == Some(true)
        });
        let (delivery, max_service) = match wme {
            Some(wme) => (wme.delivery, wme.max_service),
            None => (
                wireless_mac80211::ap::AccessCategories::new(0).map_err(invalid)?,
                wireless_mac80211::ap::power_save::MaxService::Unlimited,
            ),
        };
        let port_policy = ap.port_policy.ok_or(Failure::State(ApError::Stale))?;
        let association = ap.shared.associate(aid).map_err(invalid)?;
        let port = match Port::new(
            association,
            self.identity().station().generation(),
            port_policy,
        ) {
            Ok(port) => port,
            Err(_) => {
                ap.shared.disassociate(association).map_err(invalid)?;
                return Err(Failure::Kernel(EINVAL));
            }
        };
        let station = match wireless_mac80211::ap::power_save::Station::new(
            pool,
            association,
            policy,
            delivery,
            max_service,
        ) {
            Ok(station) => station,
            Err(error) => {
                ap.shared.disassociate(association).map_err(invalid)?;
                return Err(invalid(error));
            }
        };
        let association = self.association.insert(PeerAssociation {
            port,
            parameters,
            station,
        });
        Ok(&association.port)
    }

    /// Advance the original WMI/REO owner using immutable retained
    /// association parameters. No WMI association acknowledgement is
    /// inferred from command submission.
    pub(crate) fn advance<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        ap: &Ap,
        runtime: &mut Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
    ) -> Outcome<super::data_peer::Progress> {
        use super::data_peer::Progress;
        self.check(ap)?;
        if let Some(station::Pending::Disassociate {
            completed: true, ..
        }) = &self.pending_station
        {
            if !self.closing {
                return Ok(Progress::Disassociated);
            }
        }
        let disassociating = self.disassociating();
        if !self.closing && !disassociating {
            ap.data_grant(runtime, authority)?;
        }
        let parameters = (!disassociating)
            .then(|| self.association.as_ref().map(|a| a.parameters.parameters()))
            .flatten();
        let progress = self
            .physical
            .advance(runtime, authority.registry, parameters.as_ref())
            .map_err(Failure::Kernel)?;
        if progress == Progress::Disassociated {
            let Some(station::Pending::Disassociate { completed, .. }) = &mut self.pending_station
            else {
                return Err(Failure::State(ApError::Stale));
            };
            *completed = true;
        }
        Ok(progress)
    }

    pub(crate) fn mapped<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
    ) -> Outcome<wireless_ath12k::peer::Resolved> {
        self.physical.mapped(runtime).map_err(Failure::Kernel)
    }

    /// # Safety
    /// The caller retains the original RX mappings, key authority and
    /// shared TX/queue owners until their ordered retirement.
    pub(crate) unsafe fn activate<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        expected: wireless_ath12k::peer::Resolved,
    ) -> Outcome<()> {
        self.check(ap)?;
        ap.data_grant(runtime, authority)?;
        if self.association.is_none() || self.closing || self.disassociating() {
            return Err(Failure::State(ApError::Busy));
        }
        // SAFETY: the frontend supplies and retains the original producers.
        unsafe {
            self.physical
                .activate(runtime, authority.registry, expected)
        }
        .map_err(Failure::Kernel)
    }

    /// Borrow the original power-save station and physical peer for
    /// queue/key operations. No alternate station registration is needed.
    pub(crate) fn owners(
        &mut self,
    ) -> (
        &mut super::data_peer::Owner,
        Option<&mut wireless_mac80211::ap::power_save::Station>,
    ) {
        (
            &mut self.physical,
            self.association.as_mut().map(|a| &mut a.station),
        )
    }

    /// Close packet admission before allowing hardware deletion.
    pub(crate) fn close<B>(&mut self, pool: &mut wireless_core::ApPackets<B>) -> Outcome<()> {
        if let Some(association) = &mut self.association {
            association.port.close();
            association.station.close(pool).map_err(invalid)?;
        }
        self.closing = true;
        self.pending_station = None;
        self.physical.close();
        Ok(())
    }

    /// # Safety
    /// Original key, RX and TX users have joined; the shared power-save
    /// registration must additionally have no outstanding packet/service.
    pub(crate) unsafe fn drained<P: htc::Protocol, B>(
        &mut self,
        runtime: &Runtime<'_, P>,
        pool: &wireless_core::ApPackets<B>,
    ) -> Outcome<()> {
        if self.key_request.is_some() {
            return Err(Failure::State(ApError::Busy));
        }
        if let Some(association) = &self.association
            && !association.station.drained(pool).map_err(invalid)?
        {
            return Err(Failure::State(ApError::Busy));
        }
        // SAFETY: caller supplies the original complete producer fence.
        unsafe { self.physical.drained(runtime) }.map_err(Failure::Kernel)
    }

    fn release_shared<B>(
        &mut self,
        ap: &mut Ap,
        pool: &mut wireless_core::ApPackets<B>,
    ) -> Outcome<()> {
        if let Some(association) = &self.association {
            association.station.retire(pool).map_err(invalid)?;
            ap.shared
                .disassociate(association.station.association())
                .map_err(invalid)?;
            self.association = None;
        }
        Ok(())
    }

    /// # Safety
    /// Both deletion receipts (or never-published creation) and all original
    /// event/packet readers have drained. AID reuse follows physical retirement.
    pub(crate) unsafe fn release<P: htc::Protocol, B>(
        &mut self,
        ap: &mut Ap,
        runtime: &Runtime<'_, P>,
        pool: &mut wireless_core::ApPackets<B>,
    ) -> Outcome<()> {
        self.check(ap)?;
        if !self.closing || self.key_request.is_some() {
            return Err(Failure::State(ApError::Busy));
        }
        // SAFETY: the exact original peer is fenced by the caller.
        unsafe { self.physical.release_drained(runtime) }.map_err(Failure::Kernel)?;
        self.release_shared(ap, pool)
    }

    pub(crate) fn retire_fenced<B>(
        &mut self,
        ap: &mut Ap,
        proof: &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
        pool: &mut wireless_core::ApPackets<B>,
    ) -> Outcome<()> {
        self.check(ap)?;
        if self.key_request.is_some() {
            return Err(Failure::State(ApError::Busy));
        }
        self.close(pool)?;
        self.physical
            .retire_fenced(proof)
            .map_err(Failure::Kernel)?;
        self.release_shared(ap, pool)
    }
}

impl ApPeer {
    /// A peer may have been created by NEW_STATION before authentication or
    /// association. Only that exact, not-closing peer may use initial MLME
    /// admission; ordinary unknown-peer fallback remains forbidden.
    pub(crate) fn initial_receive<'a, P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        source: wireless_ath12k::transport::Radio,
        metadata: wireless_ath12k::wmi_mgmt::Metadata,
        frame: &'a [u8],
    ) -> Outcome<wireless_ath12k::wmi_mgmt::Unassociated<'a>> {
        use wireless_ath12k::peer::Phase;
        use wireless_ieee80211::{frame::Frame, management::Header};
        self.check(ap)?;
        if self.closing || self.association.is_some() {
            return Err(Failure::State(ApError::Busy));
        }
        let route = ap.receive_route(runtime, authority)?;
        let parsed = Frame::parse(frame).map_err(|_| Failure::Kernel(EINVAL))?;
        let header = Header::parse(parsed).map_err(|_| Failure::Kernel(EINVAL))?;
        if header.addresses.transmitter != self.address {
            return Err(Failure::State(ApError::Stale));
        }
        runtime
            .controller
            .peers()
            .with_peers(|peers| {
                let peers = peers.ok_or(ENODEV)?;
                let link = self.identity().link();
                let state = peers.snapshot(link).map_err(|_| EIO)?;
                if peers
                    .link_for_address(self.target, self.address)
                    .map_err(|_| EIO)?
                    != Some(link)
                    || state.associated
                    || !matches!(
                        state.phase,
                        Phase::Reserved | Phase::Creating | Phase::Mapped
                    )
                {
                    return Err(EBUSY);
                }
                Ok(())
            })
            .map_err(Failure::Kernel)?;
        route
            .unassociated(source, metadata, frame)
            .map_err(|_| Failure::Kernel(EINVAL))
    }

    /// Resolve established management on the exact retained association.
    /// The serialized AP peer owner authenticates outside the IRQ lock;
    /// the captured association revision is checked again for BA mutations.
    fn associated_receive<'a, P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        source: wireless_ath12k::transport::Radio,
        metadata: wireless_ath12k::wmi_mgmt::Metadata,
        frame: &'a [u8],
    ) -> Outcome<wireless_ath12k::wmi_mgmt::Associated<'a>> {
        self.check(ap)?;
        if self.closing
            || self.station_blocked()
            || self.key_request.is_some()
            || self.association.is_none()
        {
            return Err(Failure::State(ApError::Busy));
        }
        let route = ap.receive_route(runtime, authority)?;
        runtime
            .controller
            .peers()
            .with_peers(|peers| {
                route
                    .associated(
                        peers.ok_or(ENODEV)?,
                        self.identity().link(),
                        source,
                        metadata,
                        frame,
                    )
                    .map_err(|_| EINVAL)
            })
            .map_err(Failure::Kernel)
    }
}

impl ApPeer {
    pub(crate) fn check_live_port<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
    ) -> Outcome<()> {
        self.check(ap)?;
        ap.data_grant(runtime, authority)?;
        if self.closing
            || self.station_blocked()
            || self.key_request.is_some()
            || self.association.is_none()
        {
            return Err(Failure::State(ApError::Busy));
        }
        let identity = self.identity();
        runtime
            .controller
            .peers()
            .with_peers(|peers| {
                let peers = peers.ok_or(ENODEV)?;
                let state = peers.snapshot(identity.link()).map_err(|_| EIO)?;
                if state.busy
                    || !state.associated
                    || state.phase != wireless_ath12k::peer::Phase::Live
                {
                    return Err(EBUSY);
                }
                if peers.mapped_link(identity.link()).map_err(|_| EIO)?.station
                    != identity.station()
                {
                    return Err(EINVAL);
                }
                Ok(())
            })
            .map_err(Failure::Kernel)
    }

    /// Resolve receive admission again at the actual delivery boundary.
    pub(crate) fn receive_policy<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
    ) -> Outcome<(
        wireless_mac80211::rx_data::Port,
        wireless_mac80211::rx_data::Cleartext,
    )> {
        self.check_live_port(ap, runtime, authority)?;
        let association = self
            .association
            .as_ref()
            .ok_or(Failure::State(ApError::Stale))?;
        association
            .port
            .receive(association.station.association())
            .map_err(|_| Failure::Kernel(EACCES))
    }

    /// Resolve protection from the original key on every TX admission and
    /// recheck it at physical publication, including after a deferred retry.
    pub(crate) fn transmit_policy<
        P: htc::Protocol,
        I: ProfileSource,
        R: PolicyProvider,
        K: KeyAuthority,
    >(
        &self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        protocol: u16,
        explicit_clear_control: bool,
        keys: &K,
        selected: Option<KeyEpoch>,
    ) -> Outcome<Protection> {
        self.check_live_port(ap, runtime, authority)?;
        let association = self
            .association
            .as_ref()
            .ok_or(Failure::State(ApError::Stale))?;
        association
            .port
            .transmit(
                association.station.association(),
                protocol,
                explicit_clear_control,
                keys,
                selected,
            )
            .map_err(|_| Failure::Kernel(EACCES))
    }
}
