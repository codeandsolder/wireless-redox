// SPDX-License-Identifier: GPL-2.0-only
//! Native station scheduler account through the original MT7925 TX owner.
//! Each shared packet is prepared before reservation, then mapped in place.
//! All RF waveform grants and the actual MLME/scheduler receipt survive until
//! physical retirement. The caller serializes the shared owners at publication.

use kernel::{
    prelude::*,
    sync::{Arc, UniqueArc},
};
use wireless_cfg80211::{
    dispatch,
    inventory::{ProfileSource, Registry},
    regulatory as rf,
    runtime::station,
};
use wireless_mac80211::runtime::tx::key::KeyAuthority;
use wireless_mac80211::{
    mlme,
    runtime::tx::{self as mac, Peer, Route, SequenceAssignment},
    rx_security::KeyEpoch,
    tx_scheduler::{Ac, Completion, Traffic},
};
use wireless_mt7925::{
    control::Bandwidth,
    descriptor::TX_POINTER_SEGMENTS,
    mac_tx::{self, Flags, Format, Request, Timing},
    management_tx::Receipt as ManagementReceipt,
    regulatory::{self, Client, Permit, Usage},
    station::Kind,
    status::Station,
    tx_status_telemetry::{AckPolicy, PacketBinding, PacketObservation},
    token, tx,
    tx_admission::{Grant, InterfaceRoute, PacketEgress, Waveform},
    txfree,
};

#[path = "scheduled/pump.rs"]
pub(crate) mod pump;
#[path = "scheduled/terminal.rs"]
pub(crate) mod terminal;

use super::super::{
    mt7925::ReceiveSink,
    mt7925_association,
    mt7925_cqm::Observer,
    mt7925_device::Live,
    mt7925_mac::{Packet, PacketStorage, SubmitFailure, SubmitProblem},
    mt7925_service::Recovery,
    mt7925_status::{Delivery, Evidence, ReportPolicy, Retired},
    streaming::CpuPacket,
    wireless_core::Radio,
};

/// Original shared grant for an actual firmware BSS interface.
/// The upper RF owner reserves these for every potential firmware fallback.
#[derive(Clone, Copy)]
struct WaveformGrant {
    interface: Station,
    grant: rf::Grant,
}

/// Original network authorization and all of its RF producer reservations.
/// The immutable proof projection may be cloned by the TX owners; only
/// this receipt may retire the actual network/waveform set.
#[must_use = "retain through private cancellation or physical drain"]
pub(crate) struct ClientReservation {
    network: rf::NetworkGrant,
    grants: KVVec<Option<rf::Grant>>,
    lifetime: rf::network::ClientLifetime,
}

impl ClientReservation {
    pub(crate) fn primary(&self) -> Result<rf::Grant> {
        self.grants.first().copied().flatten().ok_or(EINVAL)
    }

    /// Next independent RF deadline for this complete client set.
    pub(crate) fn deadline<R: rf::PolicyProvider>(
        &self,
        owner: &mut rf::Owner<'_, R>,
        now: u64,
    ) -> core::result::Result<Option<u64>, rf::Error> {
        owner.client_set_deadline(self.network, self.grants.as_slice(), now)
    }

    /// Requalify the complete original set from the actual admitted AP
    /// beacon. Changed class/geometry/power is not an expiry-only change.
    /// An older deferred observation never renews or revokes the set.
    #[inline(never)]
    pub(crate) fn renew_beacon<R: rf::PolicyProvider>(
        &mut self,
        owner: &mut rf::Owner<'_, R>,
        frame: &wireless_mac80211::pmf::Admitted<'_>,
        primary: wireless_ieee80211::channel::Channel,
        seen_ms: u64,
        now: u64,
    ) -> core::result::Result<(), rf::Error> {
        self.lifetime.renew(
            owner,
            &mut self.network,
            self.grants.as_mut_slice(),
            rf::network::Beacon {
                frame,
                primary,
                seen_ms,
            },
            now,
        )
    }

    /// Close all current admission before stopping the original producers.
    pub(crate) fn revoke<R: rf::PolicyProvider>(
        &self,
        owner: &mut rf::Owner<'_, R>,
        now: u64,
    ) -> core::result::Result<(), rf::Error> {
        owner.revoke_client_set(self.network, self.grants.as_slice(), now)
    }

    /// # Safety
    /// The caller has either never published these reservations or joined
    /// every physical producer, DMA and callback referencing their tickets.
    pub(crate) unsafe fn release<R: rf::PolicyProvider>(
        &mut self,
        owner: &mut rf::Owner<'_, R>,
        now: u64,
    ) -> core::result::Result<(), rf::Error> {
        owner.release_client_set_after_drain(self.network, self.grants.as_mut_slice(), now)
    }
}

/// One immutable association's original shared RF grants, and their derived
/// native egress inventory. Keep the allocation across packets.
pub(crate) struct Proofs {
    waveforms: KVVec<WaveformGrant>,
    native: KVVec<Grant>,
}

fn rf_errno(error: rf::Error) -> Error {
    match error {
        rf::Error::Capacity => ENOSPC,
        rf::Error::Busy | rf::Error::Dfs => EBUSY,
        rf::Error::Prohibited | rf::Error::Evidence => EACCES,
        rf::Error::Stale => Error::from_errno(dispatch::Error::STALE.linux()),
        rf::Error::Geometry | rf::Error::Policy | rf::Error::Time => EINVAL,
    }
}

fn client(class: rf::PowerClass) -> Client {
    match class {
        rf::PowerClass::Legacy => Client::Legacy,
        rf::PowerClass::Lpi => Client::Lpi,
        rf::PowerClass::Vlp => Client::Vlp,
        rf::PowerClass::Standard => Client::Afc,
    }
}

fn operation(grant: &rf::Grant) -> Result<(Usage, [u8; 6])> {
    let rf::Operation::Client(network) = grant.request.operation else {
        return Err(EACCES);
    };
    let evidence = network.evidence();
    Ok((Usage::Client(client(evidence.class)), evidence.bssid))
}

fn phy(value: regulatory::Phy) -> rf::Phy {
    match value {
        regulatory::Phy::Cck => rf::Phy::Cck,
        regulatory::Phy::Ofdm => rf::Phy::Ofdm,
        regulatory::Phy::He => rf::Phy::He,
        regulatory::Phy::Eht => rf::Phy::Eht,
    }
}

fn geometry(
    channel: wireless_mt7925::control::ChannelContext,
    native_phy: regulatory::Phy,
    grant: &rf::Grant,
) -> bool {
    let request = grant.request.channel;
    let width = match channel.width {
        Bandwidth::Mhz20 => {
            request.width() == rf::Width::Mhz20
                || request.width() == rf::Width::Legacy20
                    && matches!(native_phy, regulatory::Phy::Cck | regulatory::Phy::Ofdm)
        }
        Bandwidth::Mhz40 => request.width() == rf::Width::Mhz40,
        Bandwidth::Mhz80 => request.width() == rf::Width::Mhz80,
        Bandwidth::Mhz160 => request.width() == rf::Width::Mhz160,
        Bandwidth::Mhz80P80 => request.width() == rf::Width::Mhz80P80,
        Bandwidth::Mhz320 => request.width() == rf::Width::Mhz320,
        Bandwidth::Mhz5 | Bandwidth::Mhz10 => false,
    };
    width
        && request.primary() == channel.control
        && channel.center.frequency_khz() == Some(request.center_khz())
        && channel.second.and_then(|center| center.frequency_khz()) == request.second_khz()
        && request.punctured() == 0
}

/// Check the exact native waveform and return the shared conducted
/// ceiling. Before programming this is a planning check, not TX admission.
fn client_ceiling(grant: &rf::Grant, bssid: [u8; 6], permit: Permit) -> Result<i32> {
    if operation(grant)? != (permit.usage(), bssid)
        || grant.request.phy != phy(permit.phy())
        || !geometry(permit.channel(), permit.phy(), grant)
        || permit.limit().is_none_or(|limit| limit <= -127)
    {
        return Err(EACCES);
    }
    grant.admission.conducted_mbm.ok_or(EACCES)
}

/// Check the actual acknowledged native SKU against the exact shared
/// client authority. This is required before publication, not just planning.
pub(crate) fn qualify_client_grant(grant: &rf::Grant, bssid: [u8; 6], permit: Permit) -> Result {
    let ceiling = client_ceiling(grant, bssid, permit)?;
    if permit
        .limit()
        .is_none_or(|limit| i32::from(limit) * 50 > ceiling)
    {
        return Err(EACCES);
    }
    Ok(())
}

pub(crate) fn definition(
    channel: wireless_mt7925::control::ChannelContext,
    evidence: rf::ChannelDef,
) -> Result<rf::ChannelDef> {
    let width = match channel.width {
        Bandwidth::Mhz20 if evidence.width() == rf::Width::Legacy20 => rf::Width::Legacy20,
        Bandwidth::Mhz20 => rf::Width::Mhz20,
        Bandwidth::Mhz40 => rf::Width::Mhz40,
        Bandwidth::Mhz80 => rf::Width::Mhz80,
        Bandwidth::Mhz160 => rf::Width::Mhz160,
        _ => return Err(EINVAL),
    };
    rf::ChannelDef::new(
        channel.control,
        width,
        channel.center.frequency_khz().ok_or(EINVAL)?,
        None,
        0,
    )
    .map_err(rf_errno)
}

impl Proofs {
    /// One actual prospective waveform, used identically for candidate
    /// ranking and subsequent reservation.
    fn client_waveform<B: AsRef<[wireless_mt7925::board_policy::PowerRange]>>(
        context: &super::super::mt7925_setup::Context,
        board: &wireless_mt7925::board_policy::Board<B>,
        evidence: rf::NetworkEvidence,
        geometry: wireless_mt7925::control::ChannelContext,
        phy_class: regulatory::Phy,
    ) -> Result<(rf::ClientWaveform, Permit)> {
        let def = definition(geometry, evidence.channel)?;
        let power = board.power(def).ok_or(EACCES)?;
        let permit = context
            .permit(geometry, Usage::Client(client(evidence.class)), phy_class)
            .map_err(|_| EACCES)?;
        if !context.regulatory().current(permit) || permit.limit().is_none() {
            return Err(EACCES);
        }
        Ok((
            rf::ClientWaveform {
                channel: def,
                phy: phy(phy_class),
                power,
                expires_ms: evidence.expires_ms.min(board.expires_ms()),
            },
            permit,
        ))
    }

    /// Preview every actual fallback waveform through the same board,
    /// native and shared authority used at Prepare. No grants are minted.
    #[inline(never)]
    pub(crate) fn preview_client<
        R: rf::PolicyProvider,
        B: AsRef<[wireless_mt7925::board_policy::PowerRange]>,
    >(
        owner: &mut rf::Owner<'_, R>,
        context: &super::super::mt7925_setup::Context,
        board: &wireless_mt7925::board_policy::Board<B>,
        evidence: rf::NetworkEvidence,
        channel: wireless_mt7925::control::ChannelContext,
        modes: [u8; 2],
        now: u64,
    ) -> Result {
        if channel.second.is_some() || definition(channel, evidence.channel)? != evidence.channel {
            return Err(EINVAL);
        }
        let evidence = rf::NetworkEvidence {
            expires_ms: evidence.expires_ms.min(board.expires_ms()),
            ..evidence
        };
        let mut primary = false;
        for (geometry, phy_class) in
            wireless_mt7925::tx_admission::required_waveforms(channel, modes, None)
                .map_err(|_| EACCES)?
        {
            let (waveform, permit) =
                Self::client_waveform(context, board, evidence, geometry, phy_class)?;
            let admission = owner
                .preview_client(evidence, waveform, now)
                .map_err(rf_errno)?;
            // The currently programmed boot SKU need not already be
            // below the AP's constraint. Prepare will acknowledge the
            // complete lower envelope before any physical peer exists.
            regulatory::ClientPowerPlan::ceiling(admission.conducted_mbm.ok_or(EACCES)?)
                .map_err(|_| EACCES)?;
            if permit.limit().is_none_or(|limit| limit <= -127) {
                return Err(EACCES);
            }
            primary |= geometry == channel;
        }
        if !primary {
            return Err(EACCES);
        }
        Ok(())
    }

    /// Qualify the entire autonomous firmware fallback envelope using the
    /// live device's native SKU and the retained installation evidence.
    /// No arbitrary subset or caller-supplied power snapshot is accepted.
    #[inline(never)]
    pub(crate) fn reserve_client<
        R: rf::PolicyProvider,
        B: AsRef<[wireless_mt7925::board_policy::PowerRange]>,
    >(
        owner: &mut rf::Owner<'_, R>,
        context: &super::super::mt7925_setup::Context,
        board: &wireless_mt7925::board_policy::Board<B>,
        interface: Station,
        evidence: rf::NetworkEvidence,
        channel: wireless_mt7925::control::ChannelContext,
        modes: [u8; 2],
        now: u64,
    ) -> Result<(ClientReservation, Arc<Self>, regulatory::ClientPowerPlan)> {
        if channel.second.is_some() || definition(channel, evidence.channel)? != evidence.channel {
            return Err(EINVAL);
        }
        let (lifetime, evidence) =
            rf::network::ClientLifetime::new(evidence, board.expires_ms()).map_err(rf_errno)?;
        let mut requests = KVVec::new();
        let mut permits = KVVec::new();
        let mut primary = None;
        for (geometry, phy_class) in
            wireless_mt7925::tx_admission::required_waveforms(channel, modes, None)
                .map_err(|_| EACCES)?
        {
            let (waveform, permit) =
                Self::client_waveform(context, board, evidence, geometry, phy_class)?;
            if geometry == channel && primary.is_none() {
                primary = Some(requests.len());
            }
            requests.push(waveform, GFP_KERNEL)?;
            permits.push(permit, GFP_KERNEL)?;
        }
        // The shared owner fixes tuning geometry with the first grant,
        // so reserve the full context before any narrower fallback.
        let primary = primary.ok_or(EACCES)?;
        requests.swap(0, primary);
        permits.swap(0, primary);
        let (mut receipt, proofs, plan) = Self::reserve_qualified_set(
            owner,
            interface,
            evidence,
            requests.as_slice(),
            permits.as_slice(),
            lifetime,
            now,
        )?;
        if receipt.primary()?.context.channel != evidence.channel {
            // SAFETY: this new set is private and no hardware has been programmed.
            unsafe { receipt.release(owner, now) }.map_err(rf_errno)?;
            return Err(EBUSY);
        }
        Ok((receipt, proofs, plan))
    }

    /// Reserve all possible waveforms of one original client interface.
    /// Preallocate the receipt, projection and Arc before any grant is
    /// created. Failure is a private transaction: no hardware can observe
    /// the partially built set and all of its tickets are returned.
    ///
    /// The first waveform supplies the full tuning context. The caller
    /// passes a current native permit for each actual waveform, not a
    /// fabricated conducted-power ceiling.
    #[inline(never)]
    fn reserve_qualified_set<R: rf::PolicyProvider>(
        owner: &mut rf::Owner<'_, R>,
        interface: Station,
        evidence: rf::NetworkEvidence,
        requests: &[rf::ClientWaveform],
        permits: &[Permit],
        lifetime: rf::network::ClientLifetime,
        now: u64,
    ) -> Result<(ClientReservation, Arc<Self>, regulatory::ClientPowerPlan)> {
        if interface.epoch.device != owner.radio()
            || requests.len() != permits.len()
            || requests.is_empty()
        {
            return Err(EINVAL);
        }
        let usage = Usage::Client(client(evidence.class));
        if permits.iter().any(|permit| {
            permit.generation().epoch() != interface.epoch
                || permit.usage() != usage
                || permit.limit().is_none()
        }) {
            return Err(EACCES);
        }
        let mut grants = KVVec::with_capacity(requests.len(), GFP_KERNEL)?;
        grants.resize(requests.len(), None, GFP_KERNEL)?;
        let mut waveforms = KVVec::with_capacity(requests.len(), GFP_KERNEL)?;
        let mut native = KVVec::with_capacity(1, GFP_KERNEL)?;
        native.push(Grant { interface, usage }, GFP_KERNEL)?;
        let allocation = UniqueArc::new_uninit(GFP_KERNEL)?;
        let network = owner
            .reserve_client_set(evidence, requests, grants.as_mut_slice(), now)
            .map_err(rf_errno)?;
        let mut reservation = ClientReservation {
            network,
            grants,
            lifetime,
        };
        let build = (|| {
            let first = reservation.primary()?;
            let first_permit = *permits.first().ok_or(EINVAL)?;
            let mut plan = regulatory::ClientPowerPlan::new(
                first_permit,
                client_ceiling(&first, evidence.bssid, first_permit)?,
            )
            .map_err(|_| EACCES)?;
            for (slot, permit) in reservation.grants.iter().zip(permits) {
                let grant = slot.ok_or(EINVAL)?;
                plan.constrain(*permit, client_ceiling(&grant, evidence.bssid, *permit)?)
                    .map_err(|_| EACCES)?;
                waveforms
                    .push_within_capacity(WaveformGrant { interface, grant })
                    .map_err(|_| ENOMEM)?;
            }
            Ok(plan)
        })();
        let plan = match build {
            Ok(plan) => plan,
            Err(error) => {
                // SAFETY: the complete set and proof are still private.
                unsafe { reservation.release(owner, now) }.map_err(rf_errno)?;
                return Err(error);
            }
        };
        let proofs = allocation.write(Self { waveforms, native }).into();
        Ok((reservation, proofs, plan))
    }

    /// Original RF context for one resolved firmware egress incarnation.
    /// All original waveform grants for that BSS must agree on context.
    pub(crate) fn egress_context(
        &self,
        epoch: wireless_mt7925::session::Epoch,
        egress: PacketEgress,
    ) -> Option<rf::Context> {
        let mut matching = self.waveforms.iter().filter(|entry| {
            entry.interface.epoch == epoch
                && entry.interface.incarnation == egress.interface
        });
        let context = matching.next()?.grant.context;
        if context.channel.primary() != egress.primary
            || matching.any(|entry| entry.grant.context != context)
        {
            return None;
        }
        Some(context)
    }

    pub(crate) fn contains(&self, ticket: rf::Ticket) -> bool {
        self.waveforms
            .iter()
            .any(|entry| entry.grant.ticket == ticket)
    }

    /// One firmware contention table serves all native fallback
    /// waveforms. Apply their complete intersection, after validating
    /// the original proof set under Core.
    pub(crate) fn constrain_edca(&self, edca: &mut wireless_mt7925::edca::Negotiated) {
        for entry in self.waveforms.iter() {
            if let Some(wmm) = entry.grant.admission.wmm {
                edca.constrain(wmm);
            }
        }
    }

    /// Check against the original shared owner at the doorbell, rather than
    /// merely trusting the retained grant snapshots. The immutable
    /// projection describes acknowledged physical constraints, not a
    /// second expiry authority; live expiry-only extensions preserve it.
    pub(crate) fn validate<R: rf::PolicyProvider>(
        &self,
        rf: &mut rf::Owner<'_, R>,
        now: u64,
    ) -> Result {
        for entry in self.waveforms.iter() {
            if !rf
                .validate(entry.grant.ticket, true, now)
                .map_err(|_| EACCES)?
                .extends(&entry.grant)
            {
                return Err(EACCES);
            }
        }
        Ok(())
    }

    /// Check one actual native programmed waveform against its exact
    /// shared grant, including the programmed conducted power ceiling.
    pub(crate) fn qualify(&self, waveform: Waveform, permit: Permit) -> Result {
        let bssid = waveform.peer.ok_or(EACCES)?.addresses.bssid;
        if waveform.channel != permit.channel()
            || waveform.usage != permit.usage()
            || waveform.phy != permit.phy()
        {
            return Err(EACCES);
        }
        self.qualify_client(waveform.interface, bssid, permit)
    }

    /// Check the exact selected client waveform before a physical peer
    /// exists, using the original parent interface and selected BSSID.
    pub(crate) fn qualify_client(
        &self,
        interface: Station,
        bssid: [u8; 6],
        permit: Permit,
    ) -> Result {
        let mut matching = self.waveforms.iter().filter(|entry| {
            entry.interface == interface
                && entry.grant.request.phy == phy(permit.phy())
                && operation(&entry.grant).ok() == Some((permit.usage(), bssid))
                && geometry(permit.channel(), permit.phy(), &entry.grant)
        });
        let proof = matching.next().ok_or(EACCES)?;
        if matching.next().is_some() {
            return Err(EINVAL);
        }
        qualify_client_grant(&proof.grant, bssid, permit)
    }
}

/// Exact original shared account retained in the native token/PID owner.
/// The proof set stays pinned by ownership even after the connection closes.
#[derive(Clone, Copy)]
enum Owner {
    Data(station::Publication),
    Management(ManagementReceipt),
}

pub(crate) struct Account {
    owner: Owner,
    proofs: Arc<Proofs>,
    retirement: Retirement,
}

/// Per-link descriptor configuration obtained from the acknowledged native
/// station owner. Queue, TID, format, encryption and status come from the
/// shared scheduler receipt, not from caller-selected duplicate metadata.
#[derive(Clone, Copy)]
pub(crate) struct Policy {
    pub(crate) station: Station,
    pub(crate) link: mac_tx::Link,
    pub(crate) flags: Flags,
}

impl Account {
    fn request(&self, policy: Policy) -> Result<(Request, Option<KeyEpoch>, ReportPolicy)> {
        let Owner::Data(publication) = self.owner else {
            return Err(EINVAL);
        };
        let tid = match publication.route().traffic() {
            Traffic::Data(tid) | Traffic::ControlPort(Some(tid)) => Some(tid),
            Traffic::NonQos | Traffic::ControlPort(None) => None,
            Traffic::Management => return Err(EINVAL),
        };
        match (tid, publication.sequence()) {
            (Some(_), SequenceAssignment::Device) | (None, SequenceAssignment::Other) => {}
            _ => return Err(Error::from_errno(dispatch::Error::UNSUPPORTED.linux())),
        }
        let (protection, key) = match publication.protection() {
            mac::Protection::Clear => (mac_tx::Protection::None, None),
            mac::Protection::Hardware(epoch) => (mac_tx::Protection::Encrypt, Some(epoch)),
            mac::Protection::Software(_) => {
                return Err(Error::from_errno(dispatch::Error::UNSUPPORTED.linux()));
            }
        };
        // Firmware may coalesce data only on a TID whose live agreement
        // allows A-MSDU. TX status requests still clear the TXD bit.
        let flags = match publication.mac().aggregation() {
            wireless_mac80211::tx_ba::TxDisposition::Aggregate(_, agreement)
                if agreement.amsdu && !policy.flags.has(Flags::NO_ACK) =>
            {
                policy.flags.with(Flags::AMSDU)
            }
            _ => policy.flags,
        };
        let report = if publication.mac().status_requested() {
            ReportPolicy::Required
        } else if !publication.route().control() && !policy.flags.has(Flags::NO_ACK) {
            ReportPolicy::Sampled
        } else {
            ReportPolicy::Untracked
        };
        let request = Request {
            wlan: policy.station.wlan,
            link: Some(policy.link),
            queue: mac_tx::Queue::Access(tid.map_or(Ac::BestEffort, Ac::from_tid) as u8),
            format: Format::Ethernet { qos: tid.is_some() },
            tid: tid.map_or(0, |tid| tid.get()),
            pid: 1,
            report_format: wireless_mt7925::mac_txs::ReportFormat::Packet,
            protection,
            flags,
            timing: Timing::Normal,
        };
        Ok((request, key, report))
    }
}

/// A preflight rejection leaves the original reservation in the input slot.
/// A native rejection transfers it in the returned native Packet if ownership
/// is definite; otherwise the original token remains retained until a fence.
pub(crate) enum StageFailure {
    Private(Error),
    Native(SubmitFailure<Account>),
}

/// Stage an actual reserved shared packet, retaining precisely its original
/// account. This may allocate/map in process context and must run outside
/// the shared inventory mutex. The Port gate excludes competing producers.
#[inline(never)]
pub(crate) fn stage<C, E, D, S, F>(
    live: &Live<'_, Account, C, E, D, S, F>,
    route: InterfaceRoute,
    slot: &mut Option<mac::Reserved<CpuPacket>>,
    publication: station::Publication,
    policy: Policy,
    proofs: Arc<Proofs>,
) -> core::result::Result<token::Ticket, StageFailure>
where
    C: Delivery<Account>,
    E: Observer + Send + 'static,
    D: mt7925_association::Delivery,
    S: ReceiveSink + Send + 'static,
    F: Recovery,
{
    let selected = policy.station;
    if slot
        .as_ref()
        .is_none_or(|r| r.reservation() != publication.mac().reservation())
    {
        return Err(StageFailure::Private(EINVAL));
    }
    live.stations
        .encode(|registry| {
            route.check(registry, selected).map_err(|_| EACCES)?;
            let (interface, _) = registry.interface(selected).map_err(|_| EACCES)?;
            // Admitted beacons renew the live grant while the original
            // programmed waveform stays pinned. Require the exact interface,
            // ticket and constraints, allowing only an expiry extension.
            if !proofs.waveforms.iter().any(|entry| {
                entry.interface == interface && publication.grant().extends(&entry.grant)
            }) {
                return Err(EACCES);
            }
            let record = registry.record(selected).map_err(|_| EACCES)?;
            match record.kind {
                Kind::Peer {
                    peer,
                    link,
                    lifetime,
                    ..
                } if peer == publication.peer_lifetime()
                    && link == publication.route().source().id
                    && lifetime == publication.route().source().lifetime =>
                {
                    Ok(())
                }
                _ => Err(EACCES),
            }
        })
        .map_err(StageFailure::Private)?;
    let account = Account {
        owner: Owner::Data(publication),
        proofs: proofs.clone(),
        retirement: Retirement::NeverVisible,
    };
    let (request, key, report) = account.request(policy).map_err(StageFailure::Private)?;
    let storage = PacketStorage::allocate().map_err(StageFailure::Private)?;
    let Some(reserved) = slot.take() else {
        return Err(StageFailure::Private(EINVAL));
    };
    let (packet, _) = reserved.into_parts();
    let mut fragments: [Option<CpuPacket>; TX_POINTER_SEGMENTS] = Default::default();
    fragments[0] = Some(packet);
    let packet = storage.initialize(request, selected, fragments, account);
    let result = live.stage_mac(packet, report, key, &proofs.native, |waveform, permit| {
        // Selected native egress is the actual shared peer/link, not a
        // caller-supplied WCID associated with some other station.
        if waveform.station == selected {
            let peer = waveform.peer.ok_or(EACCES)?;
            let link = publication.link();
            if peer.peer != publication.peer_lifetime()
                || peer.id != publication.route().source().id
                || peer.lifetime != publication.route().source().lifetime
                || peer.addresses.local != link.local.bytes()
                || peer.addresses.peer != link.peer.bytes()
            {
                return Err(EACCES);
            }
        }
        proofs.qualify(waveform, permit)
    });
    if result
        .as_ref()
        .is_err_and(|failure| failure.packet.is_none())
    {
        live.netdev_fault();
    }
    result.map_err(StageFailure::Native)
}

/// Allocate the one original native management packet after the shared
/// slot has reserved its exact wire operation. No data TXQ or fake
/// scheduler receipt is created for pre-association traffic.
pub(crate) fn management_packet(
    storage: PacketStorage<Account>,
    receipt: ManagementReceipt,
    packet: CpuPacket,
    link: mac_tx::Link,
    proofs: Arc<Proofs>,
) -> Packet<Account> {
    let station = receipt.binding().source().link().station;
    let request = Request {
        wlan: station.wlan,
        link: Some(link),
        queue: mac_tx::Queue::Alternate,
        format: Format::Native,
        tid: 0,
        pid: 1,
        report_format: wireless_mt7925::mac_txs::ReportFormat::Packet,
        protection: if receipt.key().is_some() {
            mac_tx::Protection::Encrypt
        } else {
            mac_tx::Protection::None
        },
        flags: Flags::NONE,
        timing: Timing::Normal,
    };
    let mut fragments: [Option<CpuPacket>; TX_POINTER_SEGMENTS] = Default::default();
    fragments[0] = Some(packet);
    storage.initialize(
        request,
        station,
        fragments,
        Account {
            owner: Owner::Management(receipt),
            proofs,
            retirement: Retirement::NeverVisible,
        },
    )
}

impl Account {
    pub(crate) fn management(&self) -> Option<ManagementReceipt> {
        match self.owner {
            Owner::Data(_) => None,
            Owner::Management(receipt) => Some(receipt),
        }
    }

    pub(crate) fn validate_proofs<R: rf::PolicyProvider>(
        &self,
        rf: &mut rf::Owner<'_, R>,
        now: u64,
    ) -> Result {
        self.proofs.validate(rf, now)
    }
}

/// Stage the original native management packet with independent PID
/// reporting, exact source revision and full native/shared RF qualification.
#[inline(never)]
pub(crate) fn stage_management<C, E, D, S, F>(
    live: &Live<'_, Account, C, E, D, S, F>,
    packet: Packet<Account>,
) -> core::result::Result<token::Ticket, SubmitFailure<Account>>
where
    C: Delivery<Account>,
    E: Observer + Send + 'static,
    D: mt7925_association::Delivery,
    S: ReceiveSink + Send + 'static,
    F: Recovery,
{
    let Some(receipt) = packet.account.management() else {
        return Err(SubmitFailure {
            problem: SubmitProblem::Geometry,
            packet: Some(packet),
        });
    };
    let source = receipt.binding().source();
    let proofs = packet.account.proofs.clone();
    if packet.station != source.link().station
        || live.association.management_source(source.link()) != Some(source)
    {
        return Err(SubmitFailure {
            problem: SubmitProblem::Geometry,
            packet: Some(packet),
        });
    }
    let result = live.stage_mac(
        packet,
        ReportPolicy::Required,
        receipt.key(),
        &proofs.native,
        |waveform, permit| {
            if waveform.station == source.link().station
                && (waveform.peer != Some(source.link())
                    || waveform.interface != source.interface())
            {
                return Err(EACCES);
            }
            proofs.qualify(waveform, permit)
        },
    );
    if result
        .as_ref()
        .is_err_and(|failure| failure.packet.is_none())
    {
        live.netdev_fault();
    }
    result
}

/// Terminal owner of the actual original Ethernet skb and control-port
/// status receipt. The upper owner publishes it outside serialization.
pub(crate) struct TerminalPacket {
    pub(crate) packet: CpuPacket,
    pub(crate) terminal: mac::Terminal,
    pub(crate) acked: bool,
    pub(crate) evidence: Retirement,
}

#[derive(Clone, Copy)]
pub(crate) enum Retirement {
    /// Both physical token owners and any independent TX status retired.
    Physical {
        token: token::Ticket,
        firmware: txfree::Release,
        status: Evidence,
    },
    /// Original private owner returned before any possible visibility.
    NeverVisible,
    /// Original owner returned only after the actual physical fence.
    Fenced,
}

/// The native owner is CPU-only, but the original shared scheduler receipt
/// has not yet been consumed. Evidence lives in the same allocation so
/// queueing, retry, and routing failure cannot lose or recreate it.
pub(crate) struct Pending(Packet<Account>);

pub(crate) struct RetirementFailure {
    pub(crate) pending: Pending,
    pub(crate) reason: Error,
}

impl Pending {
    pub(crate) fn physical(retired: Retired<Account>, evidence: Evidence) -> Self {
        let Retired {
            mut packet,
            token,
            firmware,
        } = retired;
        packet.account.retirement = Retirement::Physical {
            token,
            firmware,
            status: evidence,
        };
        Self(packet)
    }

    pub(crate) fn never_visible(mut packet: Packet<Account>) -> Self {
        packet.account.retirement = Retirement::NeverVisible;
        Self(packet)
    }

    pub(crate) fn fenced(mut packet: Packet<Account>) -> Self {
        packet.account.retirement = Retirement::Fenced;
        Self(packet)
    }

    pub(crate) fn epoch(&self) -> wireless_mt7925::session::Epoch {
        self.0.station.epoch
    }

    /// Exact pre-retirement notification ownership, from the original account.
    pub(crate) fn notification(&self) -> Option<(Route, Option<core::num::NonZeroU64>)> {
        let Owner::Data(publication) = self.0.account.owner else {
            return None;
        };
        let publication = publication.mac();
        Some((publication.route(), publication.status_cookie()))
    }

    pub(crate) fn ba_activity(&self) -> Option<wireless_mac80211::tx_ba::TxDisposition> {
        let Owner::Data(publication) = self.0.account.owner else {
            return None;
        };
        matches!(self.0.account.retirement, Retirement::Physical { .. })
            .then(|| publication.mac().aggregation())
    }

    pub(crate) fn management(&self) -> Option<ManagementReceipt> {
        self.0.account.management()
    }

    /// Project only the original ordinary data packet's matched receipt.
    /// The actual fallback link is resolved from the immutable authorization,
    /// not from today's station/BSS inventory or the originally selected WCID.
    #[inline(never)]
    pub(crate) fn observation(&self) -> Option<PacketObservation> {
        use wireless_mac80211::rate_quality::Traffic as MeasuredTraffic;
        let packet = &self.0;
        if packet.lease.is_some() {
            return None;
        }
        let Retirement::Physical {
            token,
            firmware,
            status: Evidence::Tracked(receipt),
        } = packet.account.retirement else {
            return None;
        };
        if token.epoch() != packet.station.epoch
            || token.id() != firmware.id
            || Some(receipt.ticket()) != packet.original_ticket()
            || receipt.ticket().station() != packet.station
        {
            return None;
        }
        let Owner::Data(publication) = packet.account.owner else {
            return None;
        };
        let route = publication.route();
        let traffic = match route.traffic() {
            Traffic::Data(tid) => MeasuredTraffic::Qos(tid),
            Traffic::NonQos => MeasuredTraffic::NonQos,
            _ => return None,
        };
        let authority = packet.authority()?;
        let egress = authority.packet_egress(receipt.telemetry()?)?;
        let context = packet.account.proofs.egress_context(packet.station.epoch, egress)?;
        let payload_bytes = packet.with_bytes(|span| {
            let frame = wireless_ieee80211::msdu::Ethernet::from_wire(span).ok()?;
            u32::try_from(frame.payload.len()).ok()
        }).ok().flatten()?;
        PacketObservation::new(receipt, authority, &PacketBinding {
            ticket: packet.original_ticket()?,
            interface: route.source().connection.interface(),
            peer: publication.peer_lifetime(),
            traffic,
            payload_bytes,
            context,
            ack: if packet.request.flags.has(Flags::NO_ACK) {
                AckPolicy::Unqualified
            } else {
                AckPolicy::Required
            },
        })
    }

    /// The original status service has joined both DMA owners and its
    /// independent PID lease. Never treat a token release as a positive ACK.
    pub(crate) fn management_terminal(&self) -> Result<bool> {
        let packet = &self.0;
        let receipt = packet.account.management().ok_or(EINVAL)?;
        if packet.lease.is_some() || packet.station != receipt.binding().source().link().station {
            return Err(EINVAL);
        }
        match packet.account.retirement {
            Retirement::NeverVisible | Retirement::Fenced => Ok(false),
            Retirement::Physical {
                token,
                firmware,
                status: Evidence::Tracked(status),
            } if token.epoch() == packet.station.epoch
                && token.id() == firmware.id
                && Some(status.ticket()) == packet.original_ticket()
                && status.ticket().station() == packet.station =>
            {
                Ok(status.telemetry().and_then(|report| report.packet_ack(AckPolicy::Required))
                    == Some(true))
            }
            Retirement::Physical { .. } => Err(EINVAL),
        }
    }

    /// Discharge the exact scheduler account only after original native
    /// ownership returns. No ACK or airtime is inferred from token-free
    /// events. Every rejection returns the original owner AND evidence.
    #[inline(never)]
    pub(crate) fn retire(
        self,
        radio: &mut Radio<CpuPacket>,
        now_us: u64,
    ) -> core::result::Result<TerminalPacket, RetirementFailure> {
        let Self(mut packet) = self;
        if packet.lease.is_some() {
            return Err(RetirementFailure {
                pending: Self(packet),
                reason: EBUSY,
            });
        }
        let evidence = packet.account.retirement;
        if let Retirement::Physical {
            token, firmware, status,
        } = evidence
            && (token.epoch() != packet.station.epoch
                || token.id() != firmware.id
                || match status {
                    Evidence::Tracked(receipt) => {
                        Some(receipt.ticket()) != packet.original_ticket()
                            || receipt.ticket().station() != packet.station
                    }
                    Evidence::Untracked => packet.original_ticket().is_some(),
                })
        {
            return Err(RetirementFailure {
                pending: Self(packet),
                reason: EINVAL,
            });
        }
        let Owner::Data(publication) = packet.account.owner else {
            return Err(RetirementFailure {
                pending: Self(packet),
                reason: EINVAL,
            });
        };
        let Some(original) = packet.take_single_cpu() else {
            return Err(RetirementFailure {
                pending: Self(packet),
                reason: EINVAL,
            });
        };
        let publication = publication.mac();
        let acked = match evidence {
            Retirement::Physical {
                status: Evidence::Tracked(status),
                ..
            } => {
                status.telemetry().and_then(|report| report.packet_ack(AckPolicy::Required))
                    == Some(true)
            }
            _ => false,
        };
        let result = match evidence {
            Retirement::Physical { .. } => {
                radio.complete(publication, Completion::Unmeasured, now_us)
            }
            Retirement::NeverVisible => radio.discard_unpublished(publication),
            Retirement::Fenced => radio.discard_after_fence(publication),
        };
        let terminal = match result {
            Ok(terminal) => terminal,
            Err(_) => {
                packet.restore_single_cpu(original);
                return Err(RetirementFailure {
                    pending: Self(packet),
                    reason: EIO,
                });
            }
        };
        Ok(TerminalPacket {
            packet: original,
            terminal,
            acked,
            evidence,
        })
    }
}

/// Physical WFDMA publication of original shared scheduler receipts. The
/// caller holds the shared inventory, RF and MAC serialization through the
/// actual producer write. Native admission, DMA and PID checks still run.
///
/// The caller provides a preallocated receipt arena large enough for the
/// physical staging budget. There are no allocations under the TX lock.
/// Construct a fresh guard for each producer attempt, including retries.
/// The packet account in the hardware queue is the exact Publication that
/// was prepared for that packet; no route-based reconstruction is allowed.
pub(crate) struct SharedBatch<'a, 'i, 'r, I, R, P, F> {
    inventory: &'a Registry<'i, I>,
    rf: &'a mut rf::Owner<'r, R>,
    radio: &'a mut Radio<P>,
    receipts: &'a mut KVVec<station::Publication>,
    now_ms: u64,
    resolve: F,
}

impl<'a, 'i, 'r, I, R, P, F> SharedBatch<'a, 'i, 'r, I, R, P, F> {
    pub(crate) fn new(
        inventory: &'a Registry<'i, I>,
        rf: &'a mut rf::Owner<'r, R>,
        radio: &'a mut Radio<P>,
        receipts: &'a mut KVVec<station::Publication>,
        now_ms: u64,
        resolve: F,
    ) -> Self {
        receipts.clear();
        Self {
            inventory,
            rf,
            radio,
            receipts,
            now_ms,
            resolve,
        }
    }
}

impl<'p, I, R, P, K: KeyAuthority + 'p, F> tx::Publication<Account, Error>
    for SharedBatch<'_, '_, '_, I, R, P, F>
where
    I: ProfileSource,
    R: rf::PolicyProvider,
    F: FnMut(Route) -> dispatch::Result<(&'p Peer<K>, &'p mlme::Station)>,
{
    fn validate(&mut self, owner: &Account) -> Result {
        let Owner::Data(publication) = owner.owner else {
            return Err(EINVAL);
        };
        owner.proofs.validate(self.rf, self.now_ms)?;
        self.receipts
            .push_within_capacity(publication)
            .map_err(|_| ENOSPC)
    }

    fn arm_batch(&mut self) -> Result {
        // The native queue has already validated each actual mapped owner.
        // Shared arming revalidates the entire original batch atomically,
        // including expired RF grants, changed MLME/key and duplicate receipts.
        station::arm_batch(
            self.inventory,
            self.rf,
            self.radio,
            self.receipts.as_slice(),
            |receipt| receipt,
            self.now_ms,
            &mut self.resolve,
        )
        .map_err(|error| Error::from_errno(error.linux()))
    }

    fn arm(&mut self, _: &Account) -> Result {
        // All shared receipts were armed atomically in arm_batch().
        // Per-owner native token/PID transitions are independent.
        Ok(())
    }

    fn rollback(&mut self, owner: &Account) -> Result {
        // Invoked only after definite pre-doorbell rollback. The original
        // packet remains mapped/staged until the native owner returns it.
        let Owner::Data(publication) = owner.owner else {
            return Err(EINVAL);
        };
        self.radio
            .rollback_unpublished(publication.mac())
            .map(|_| ())
            .map_err(|_| EIO)
    }
}
