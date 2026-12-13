// SPDX-License-Identifier: GPL-2.0-only
//! Native station scheduler account through the original MT7925 TX owner.
//! Each shared packet is prepared before reservation, then mapped in place.
//! All RF waveform grants and the actual MLME/scheduler receipt survive until
//! physical retirement. The caller serializes the shared owners at publication.

use kernel::{prelude::*, sync::Arc};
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
    management_tx::{Receipt as ManagementReceipt, Terminal as ManagementTerminal},
    regulatory::{self, Client, Permit, Usage},
    station::Kind,
    status::Station,
    token, tx,
    tx_admission::{Grant, InterfaceRoute, PacketEgress, Waveform},
    tx_status_telemetry::{AckPolicy, PacketBinding, PacketObservation},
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
pub(crate) struct WaveformGrant {
    pub(crate) interface: Station,
    pub(crate) grant: rf::Grant,
}

/// One immutable association's original shared RF grants, and their derived
/// native egress inventory. Keep the allocation across packets.
pub(crate) struct Proofs {
    waveforms: KVVec<WaveformGrant>,
    native: KVVec<Grant>,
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

fn geometry(waveform: Waveform, grant: &rf::Grant) -> bool {
    let channel = waveform.channel;
    let request = grant.request.channel;
    let width = match channel.width {
        Bandwidth::Mhz20 => {
            request.width() == rf::Width::Mhz20
                || request.width() == rf::Width::Legacy20
                    && matches!(waveform.phy, regulatory::Phy::Cck | regulatory::Phy::Ofdm)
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

impl Proofs {
    /// Build the immutable proof set outside packet/physical queue locks.
    /// A native BSS has precisely one current network and power class.
    #[inline(never)]
    pub(crate) fn new(waveforms: KVVec<WaveformGrant>) -> Result<Arc<Self>> {
        if waveforms.is_empty() {
            return Err(EINVAL);
        }
        let mut native = KVVec::new();
        for (index, entry) in waveforms.iter().enumerate() {
            if waveforms[..index]
                .iter()
                .any(|old| old.grant.ticket == entry.grant.ticket)
                || entry.grant.admission.conducted_mbm.is_none()
            {
                return Err(EINVAL);
            }
            let (usage, bssid) = operation(&entry.grant)?;
            if let Some(old) = waveforms[..index]
                .iter()
                .find(|old| old.interface == entry.interface)
            {
                if old.grant.context != entry.grant.context
                    || operation(&old.grant)? != (usage, bssid)
                    || old.grant.request.operation != entry.grant.request.operation
                {
                    return Err(EINVAL);
                }
            } else {
                native.push(
                    Grant {
                        interface: entry.interface,
                        usage,
                    },
                    GFP_KERNEL,
                )?;
            }
        }
        Ok(Arc::new(Self { waveforms, native }, GFP_KERNEL)?)
    }

    /// Original RF context for one resolved firmware egress incarnation.
    /// All original waveform grants for that BSS must agree on context.
    pub(crate) fn egress_context(
        &self,
        epoch: wireless_mt7925::session::Epoch,
        egress: PacketEgress,
    ) -> Option<rf::Context> {
        let mut matching = self.waveforms.iter().filter(|entry| {
            entry.interface.epoch == epoch && entry.interface.incarnation == egress.interface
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

    /// Check against the original shared owner at the doorbell, rather than
    /// merely trusting the retained grant snapshots. Expiry-only renewal of
    /// an independently retained fallback also requires a fresh proof set.
    pub(crate) fn validate<R: rf::PolicyProvider>(
        &self,
        rf: &mut rf::Owner<'_, R>,
        now: u64,
    ) -> Result {
        for entry in self.waveforms.iter() {
            if rf
                .validate(entry.grant.ticket, true, now)
                .map_err(|_| EACCES)?
                != &entry.grant
            {
                return Err(EACCES);
            }
        }
        Ok(())
    }

    /// Check one actual native programmed waveform against its exact
    /// shared grant, including the programmed conducted power ceiling.
    fn qualify(&self, waveform: Waveform, permit: Permit) -> Result {
        let bssid = waveform.peer.ok_or(EACCES)?.addresses.bssid;
        let mut matching = self.waveforms.iter().filter(|entry| {
            entry.interface == waveform.interface
                && entry.grant.request.phy == phy(waveform.phy)
                && operation(&entry.grant).ok() == Some((waveform.usage, bssid))
                && geometry(waveform, &entry.grant)
        });
        let proof = matching.next().ok_or(EACCES)?;
        if matching.next().is_some() {
            return Err(EINVAL);
        }
        let limit = i32::from(permit.limit().ok_or(EACCES)?) * 50;
        if proof
            .grant
            .admission
            .conducted_mbm
            .is_none_or(|ceiling| limit > ceiling)
        {
            return Err(EACCES);
        }
        Ok(())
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
            flags: policy.flags,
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
        || !proofs
            .waveforms
            .iter()
            .any(|proof| proof.grant == publication.grant())
    {
        return Err(StageFailure::Private(EINVAL));
    }
    live.stations
        .encode(|registry| {
            route.check(registry, selected).map_err(|_| EACCES)?;
            let (interface, _) = registry.interface(selected).map_err(|_| EACCES)?;
            if !proofs
                .waveforms
                .iter()
                .any(|entry| entry.interface == interface && entry.grant == publication.grant())
            {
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
    let result = live.stage_mac(
        None,
        packet,
        report,
        key,
        &proofs.native,
        |waveform, permit| {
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
        },
    );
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
        protection: mac_tx::Protection::None,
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
    ftm_permit: Option<Permit>,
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
    if receipt.ftm_ticket().is_some() != ftm_permit.is_some()
        || packet.station != source.link().station
        || live.association.management_source(source.link()) != Some(source)
    {
        return Err(SubmitFailure {
            problem: SubmitProblem::Geometry,
            packet: Some(packet),
        });
    }
    let result = live.stage_mac(
        receipt.ftm_ticket(),
        packet,
        ReportPolicy::Required,
        None,
        &proofs.native,
        |waveform, permit| {
            if let Some(expected) = ftm_permit
                && (waveform.station != source.link().station
                    || waveform.peer != Some(source.link())
                    || waveform.interface != source.interface()
                    || permit != expected)
            {
                return Err(EACCES);
            }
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
        } = packet.account.retirement
        else {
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
        let context = packet
            .account
            .proofs
            .egress_context(packet.station.epoch, egress)?;
        let payload_bytes = packet
            .with_bytes(|span| {
                let frame = wireless_ieee80211::msdu::Ethernet::from_wire(span).ok()?;
                u32::try_from(frame.payload.len()).ok()
            })
            .ok()
            .flatten()?;
        PacketObservation::new(
            receipt,
            authority,
            &PacketBinding {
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
            },
        )
    }

    /// The original status service has joined both DMA owners and its
    /// independent PID lease. Never treat a token release as a positive ACK.
    pub(crate) fn management_terminal(&self) -> Result<ManagementTerminal> {
        let packet = &self.0;
        let receipt = packet.account.management().ok_or(EINVAL)?;
        if packet.lease.is_some() || packet.station != receipt.binding().source().link().station {
            return Err(EINVAL);
        }
        match packet.account.retirement {
            Retirement::NeverVisible => Ok(ManagementTerminal::NeverVisible),
            Retirement::Fenced => Ok(ManagementTerminal::Fenced),
            Retirement::Physical {
                token,
                firmware,
                status: Evidence::Tracked(status),
            } if token.epoch() == packet.station.epoch
                && token.id() == firmware.id
                && Some(status.ticket()) == packet.original_ticket()
                && status.ticket().station() == packet.station =>
            {
                Ok(ManagementTerminal::Physical {
                    ack: status
                        .telemetry()
                        .and_then(|report| report.packet_ack(AckPolicy::Required)),
                })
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
            token,
            firmware,
            status,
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
                status
                    .telemetry()
                    .and_then(|report| report.packet_ack(AckPolicy::Required))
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
