// SPDX-License-Identifier: GPL-2.0-only
//! Connection ownership on the original scan BSS database and station MLME.
//! The physical management service qualifies topology and authentication,
//! executes the returned effects outside Core, and joins the exact drain.
//! No second BSS database or MLME station is allocated here.

use super::{DResult, Device, scan::FrameOwner};
use crate::{
    genl::RequestBuffer,
    mt7925_device::{PeerPreparation, PrepareFailure},
    mt7925_driver::{Frontend, Port},
    mt7925_mac::PacketStorage,
    mt7925_netdev::scheduled::{self, Account, Pending, Proofs, terminal},
    mt7925_runtime_control::{ba, ingress::Routed, notices},
    production_core::Core,
    production_station::{
        ManagementContext, PortRequest, PrivatePeer, TerminalConnection, TerminationProgress,
        management_tx_error, originator,
    },
    streaming::CpuPacket,
};
use core::num::{NonZeroU16, NonZeroU64};
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{dispatch::station::Mode, regulatory as rf};
use wireless_cfg80211::{
    dispatch::{self, bss},
    inventory::{InterfaceId, ProfileSource, Registry, WiphyId},
    runtime::connection::{
        Authentication, AuthenticationTx, Connection, Decode, DriverCompletion,
        ManagementProtection, PrivateTerminal, Released, Request, Retired, Selection, Superseded,
    },
};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mac80211::mlme::{
    Effect, Ticket,
    topology::{Address, Link, Target},
    wire,
};
use wireless_mt7925::{
    control::{AssociationOffer, Bandwidth, ChannelContext, InitialPhy, OfferRequest},
    mac_tx, management_tx,
    profile::Width,
};

pub(crate) type Original = Request<RequestBuffer>;
pub(crate) type RetiredConnection = Retired<RequestBuffer>;
pub(crate) type ReleasedConnection = Released<RequestBuffer>;

/// Candidate qualification carried with the cache's exact winning hold.
struct Candidate {
    link: Link,
    authentication: Authentication,
    channel: ChannelContext,
}

fn platform(error: Error) -> dispatch::Error {
    dispatch::Error::platform(error.to_errno())
}

fn advance_error(error: crate::mt7925_device::Failure) -> dispatch::Error {
    match error {
        crate::mt7925_device::Failure::Station(crate::mt7925_station::Failure::Status(
            wireless_mt7925::status::Error::Busy,
        )) => dispatch::Error::BUSY,
        crate::mt7925_device::Failure::Kernel(error)
        | crate::mt7925_device::Failure::Station(crate::mt7925_station::Failure::Kernel(error))
        | crate::mt7925_device::Failure::Association(crate::mt7925_association::Failure::Kernel(
            error,
        )) => dispatch::Error::platform(error.to_errno()),
        other => {
            pr_warn!("mt7925 association state programming: {:?}\n", other);
            dispatch::Error::PROTOCOL
        }
    }
}

impl<P, I, F, G, S> Device<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    /// Only admitted beacons from the still-associated primary link can
    /// replace its retained observation. Return all frame storage to the
    /// caller for disposal after the shared Core lock is released.
    #[inline(never)]
    pub(crate) fn refresh_beacon(
        &mut self,
        registry: &Registry<'_, I>,
        routed: &Routed,
        bytes: KVVec<u8>,
    ) -> core::result::Result<bss::Update<FrameOwner>, (dispatch::Error, FrameOwner)> {
        let frame = FrameOwner(bytes);
        let route = routed.route();
        let target = (|| {
            let station = self.data.station_mut(route.interface).ok()?;
            let binding = station.connection.as_ref()?.binding();
            let rx = route.binding.rx();
            let request = station.native.request(rx.connection)?;
            (station.native.connected()
                && station.native.current() == Some(rx.connection)
                && rx.connection == binding.id()
                && rx.id == request.target.primary()
                && registry.running(route.interface).ok()? == binding.activation())
            .then_some(binding.bss())
        })();
        let (rx, seen_ms, boot_ns) = routed.reception();
        let (Some(id), Some(scan), Some(frequency_khz)) =
            (target, self.scan.as_mut(), rx.channel.frequency_khz())
        else {
            return Err((dispatch::Error::STALE, frame));
        };
        let power = crate::mt7925_scan::received_power(rx, self.profile.hardware().antenna_mask());
        let (cache, _) = scan.connection_resources();
        cache.inform_held(
            id,
            frame,
            bss::Metadata {
                frequency_khz,
                seen_ms,
                boottime_ns: Some(boot_ns),
                signal_mbm: power.map(|(signal, _)| signal),
                chain_dbm: power.map_or([None; 8], |(_, chains)| chains),
            },
        )
    }

    /// Resolve the original BSS's observed timing and the exact shared
    /// topology before handing a private physical preparation to Port.
    #[inline(never)]
    fn peer_preparation(
        &mut self,
        registry: &Registry<'_, I>,
        id: InterfaceId,
        ticket: Ticket,
        now: u64,
    ) -> DResult<(
        PeerPreparation,
        wireless_cfg80211::regulatory::NetworkEvidence,
    )> {
        let route = self.data.preparation(registry, id, ticket)?;
        let owner = self.data.station_mut(id)?;
        let selected = owner.selected_channel.ok_or(dispatch::Error::STALE)?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let (cache, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let view = cache.view(route.bss, now).ok_or(dispatch::Error::STALE)?;
        let advertisement = view.latest();
        if !view.held
            || !bss::recent(now, advertisement.metadata.seen_ms)
            || advertisement.bssid != route.link.peer.bytes()
            || Some(advertisement.metadata.frequency_khz) != route.link.channel.frequency_khz()
        {
            return Err(dispatch::Error::STALE);
        }
        Self::revalidate_candidate(
            connection,
            &mut Decode {
                limits: self.configuration.limits,
                index,
            },
            advertisement,
            route.link.channel.band,
        )?;
        let (channel, evidence) = Self::qualify_network(
            self.profile.hardware(),
            advertisement,
            route.link.channel,
            Self::width(selected.width)?,
            now,
        )?;
        if channel != selected {
            return Err(dispatch::Error::STALE);
        }
        let initial =
            Self::peer_configuration(self.profile.hardware(), &view, channel, advertisement.ies)?;
        Ok((
            PeerPreparation {
                interface: route.interface,
                peer: route.peer,
                number: route.number,
                lifetime: route.link.lifetime,
                local: route.link.local.bytes(),
                protocol: route.protocol,
                initial,
            },
            evidence,
        ))
    }

    // Keep the parsed advertisement and its power-envelope temporaries
    // out of the peer-record/observed-BSS frame on the kernel stack.
    #[inline(never)]
    fn qualify_network(
        hardware: wireless_mt7925::profile::Profile,
        advertisement: &bss::Advertisement<'_>,
        primary: Channel,
        ceiling: Width,
        now: u64,
    ) -> DResult<(
        ChannelContext,
        wireless_cfg80211::regulatory::NetworkEvidence,
    )> {
        let ap = wireless_cfg80211::regulatory::network::NetworkAdvertisement::parse(
            advertisement,
            primary,
        )
        .map_err(|_| dispatch::Error::PROTOCOL)?;
        let (channel, used) =
            Self::select_channel(hardware, ap.channel(), advertisement.ies, ceiling)?;
        let evidence = ap
            .evidence(used, now)
            .map_err(|_| dispatch::Error::PROTOCOL)?;
        Ok((channel, evidence))
    }

    /// Select a real mutually supported primary-containing context.
    /// MT7925 supports contiguous unpunctured widths through 160 MHz;
    /// wider, noncontiguous and punctured AP operations are projected
    /// onto their actual primary segment, never a fabricated center.
    #[inline(never)]
    fn select_channel(
        hardware: wireless_mt7925::profile::Profile,
        ap: wireless_cfg80211::regulatory::ChannelDef,
        ies: &[u8],
        maximum: Width,
    ) -> DResult<(ChannelContext, wireless_cfg80211::regulatory::ChannelDef)> {
        use wireless_cfg80211::regulatory::Width as RfWidth;
        let primary = ap.primary();
        let band = hardware
            .bands()
            .find(|band| band.band() == primary.band)
            .ok_or(dispatch::Error::UNSUPPORTED)?;
        let phy = InitialPhy::from_bss(band, ies).map_err(|_| dispatch::Error::PROTOCOL)?;
        let ceiling = [Width::Mhz160, Width::Mhz80, Width::Mhz40, Width::Mhz20]
            .into_iter()
            .find(|&width| width <= maximum && width <= band.width() && phy.supports_width(width))
            .ok_or(dispatch::Error::UNSUPPORTED)?;
        let maximum = match ceiling {
            Width::Mhz20 => RfWidth::Mhz20,
            Width::Mhz40 => RfWidth::Mhz40,
            Width::Mhz80 => RfWidth::Mhz80,
            Width::Mhz160 => RfWidth::Mhz160,
        };
        let selected = ap
            .primary_contiguous(maximum)
            .map_err(|_| dispatch::Error::PROTOCOL)?;
        let width = match selected.width() {
            RfWidth::Legacy20 | RfWidth::Mhz20 => Bandwidth::Mhz20,
            RfWidth::Mhz40 => Bandwidth::Mhz40,
            RfWidth::Mhz80 => Bandwidth::Mhz80,
            RfWidth::Mhz160 => Bandwidth::Mhz160,
            _ => return Err(dispatch::Error::PROTOCOL),
        };
        let center = Channel::from_frequency_khz(primary.band, selected.center_khz())
            .ok_or(dispatch::Error::PROTOCOL)?;
        Ok((
            ChannelContext {
                control: primary,
                center,
                second: None,
                width,
                streams: [hardware.streams(); 2],
            },
            selected,
        ))
    }

    fn width(width: Bandwidth) -> DResult<Width> {
        Ok(match width {
            Bandwidth::Mhz20 => Width::Mhz20,
            Bandwidth::Mhz40 => Width::Mhz40,
            Bandwidth::Mhz80 => Width::Mhz80,
            Bandwidth::Mhz160 => Width::Mhz160,
            _ => return Err(dispatch::Error::UNSUPPORTED),
        })
    }

    #[inline(never)]
    fn qualify_band_security(
        request: &dispatch::station::Connect<'_>,
        limits: dispatch::Limits<'_>,
        advertisement: &bss::Advertisement<'_>,
        band: Band,
    ) -> DResult<()> {
        // The station frontend offers only protected AKMs. Open System
        // authentication for PMKSA caching must not admit a plaintext BSS.
        if advertisement.capability & 0x10 == 0 {
            return Err(dispatch::Error::PERMISSION);
        }
        // 6 GHz does not permit legacy unprotected association or a
        // legacy PSK AKM. Split auth may precede the STA RSNE; the AP must
        // already advertise required PMF and usable RSN evidence.
        if band == Band::Ghz6 {
            let rsn = wireless_ieee80211::security::rsn::Rsn::from_ies(advertisement.ies)
                .map_err(|_| dispatch::Error::PROTOCOL)?
                .ok_or(dispatch::Error::PERMISSION)?;
            if !rsn.required()
                || !rsn.akm_suites().any(|suite| {
                    !matches!(suite, 0x000f_ac02 | 0x000f_ac06) && limits.akms.contains(&suite)
                })
            {
                return Err(dispatch::Error::PERMISSION);
            }
            if request.mode != Mode::Authenticate {
                let sta = wireless_ieee80211::security::rsn::Rsn::from_ies(request.ies)
                    .map_err(|_| dispatch::Error::PROTOCOL)?
                    .ok_or(dispatch::Error::PERMISSION)?;
                if !sta.capable()
                    || request.crypto.mfp == 0
                    || sta
                        .akm_suites()
                        .any(|suite| matches!(suite, 0x000f_ac02 | 0x000f_ac06))
                {
                    return Err(dispatch::Error::PERMISSION);
                }
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn revalidate_candidate(
        connection: &Connection<RequestBuffer>,
        decode: &mut Decode<'_>,
        advertisement: &bss::Advertisement<'_>,
        band: Band,
    ) -> DResult<()> {
        let request = connection.primary().view(decode)?;
        let authentication = Authentication::native_candidate(
            &request,
            decode.limits,
            advertisement.capability,
            advertisement.ies,
        )?;
        if authentication != connection.authentication() {
            return Err(dispatch::Error::STALE);
        }
        Self::qualify_band_security(&request, decode.limits, advertisement, band)
    }

    /// The strongest AP is not necessarily a usable candidate. First
    /// check its actual security and newest advertisement; then choose
    /// the widest mutually supported primary-containing context that all
    /// actual firmware fallback waveforms can use.
    #[inline(never)]
    fn candidate<B: AsRef<[wireless_mt7925::board_policy::PowerRange]>>(
        hardware: wireless_mt7925::profile::Profile,
        limits: dispatch::Limits<'_>,
        context: &crate::mt7925_setup::Context,
        board: &wireless_mt7925::board_policy::Board<B>,
        rf: &mut rf::Owner<'_, crate::wireless_core::RfPolicy>,
        local: Address,
        lifetime: NonZeroU64,
        request: &dispatch::station::Connect<'_>,
        view: &bss::View<'_>,
        now: u64,
    ) -> DResult<Candidate> {
        let advertisement = view.latest();
        if advertisement.capability & 3 != 1
            || advertisement.bssid != view.preferred.bssid
            || advertisement.metadata.frequency_khz != view.metadata.frequency_khz
            || !bss::recent(now, advertisement.metadata.seen_ms)
            || request.bss.mld.is_some()
            || request.bss.links.is_some()
            || request.bss.link.is_some()
        {
            return Err(dispatch::Error::UNSUPPORTED);
        }
        let primary = hardware
            .bands()
            .flat_map(|band| band.channels())
            .find(|channel| channel.frequency_khz() == Some(advertisement.metadata.frequency_khz))
            .ok_or(dispatch::Error::NO_LINK)?;
        let authentication = Authentication::native_candidate(
            request,
            limits,
            advertisement.capability,
            advertisement.ies,
        )?;
        Self::qualify_band_security(request, limits, advertisement, primary.band)?;
        let peer = Address::new(advertisement.bssid).ok_or(dispatch::Error::PROTOCOL)?;
        if local == peer {
            return Err(dispatch::Error::INVALID);
        }
        let link = Link {
            lifetime,
            local,
            peer,
            channel: primary,
        };
        let mut previous = None;
        for ceiling in [Width::Mhz160, Width::Mhz80, Width::Mhz40, Width::Mhz20] {
            let Ok((channel, evidence)) =
                Self::qualify_network(hardware, advertisement, primary, ceiling, now)
            else {
                continue;
            };
            if previous == Some(channel) {
                continue;
            }
            previous = Some(channel);
            let initial = Self::peer_configuration(hardware, view, channel, advertisement.ies)?;
            if Proofs::preview_client(
                rf,
                context,
                board,
                evidence,
                channel,
                initial.phy.modes(),
                now,
            )
            .is_ok()
            {
                return Ok(Candidate {
                    link,
                    authentication,
                    channel,
                });
            }
        }
        Err(dispatch::Error::PERMISSION)
    }

    #[inline(never)]
    fn peer_configuration(
        hardware: wireless_mt7925::profile::Profile,
        view: &bss::View<'_>,
        channel: ChannelContext,
        ies: &[u8],
    ) -> DResult<wireless_mt7925::control::InitialPeer> {
        // A probe response need not contain a TIM. Do not invent a
        // DTIM period: zero is the firmware's unknown preassociation value.
        let phy = Self::initial_phy(hardware, channel, ies)?;
        Self::peer_records(view, channel, phy)
    }

    #[inline(never)]
    fn peer_records(
        view: &bss::View<'_>,
        channel: ChannelContext,
        phy: InitialPhy,
    ) -> DResult<wireless_mt7925::control::InitialPeer> {
        use wireless_ieee80211::element::{ElementId, Elements};
        let mut dtim = None;
        if let Some(beacon) = view.beacon {
            for element in Elements::new(beacon.ies) {
                let element = element.map_err(|_| dispatch::Error::PROTOCOL)?;
                if element.id == ElementId::Standard(5) {
                    let bytes = element.payload;
                    if bytes.len() < 4 || bytes[1] == 0 || bytes[0] >= bytes[1] || dtim.is_some() {
                        return Err(dispatch::Error::PROTOCOL);
                    }
                    dtim = Some(bytes[1]);
                }
            }
        }
        Ok(wireless_mt7925::control::InitialPeer {
            address: view.preferred.bssid,
            interval: view.interval_tu,
            dtim: dtim.unwrap_or(0),
            channel,
            phy,
            edca: wireless_mt7925::edca::Negotiated::defaults(false, Self::dsss_only(phy)),
        })
    }

    fn dsss_only(phy: InitialPhy) -> bool {
        phy.peer().band == wireless_ieee80211::channel::Band::Ghz2 && phy.rates() & 0x0ff0 == 0
    }

    #[inline(never)]
    fn initial_phy(
        hardware: wireless_mt7925::profile::Profile,
        channel: ChannelContext,
        ies: &[u8],
    ) -> DResult<InitialPhy> {
        let band = hardware
            .bands()
            .find(|band| band.band() == channel.control.band)
            .ok_or(dispatch::Error::UNSUPPORTED)?;
        InitialPhy::from_bss(band, ies).map_err(|_| dispatch::Error::PROTOCOL)
    }

    /// Resolve the admitted association response against the still-held
    /// BSS and boot hardware profile. The original MLME binding selects
    /// both the physical link and the association result.
    #[inline(never)]
    fn association_configuration(
        &mut self,
        id: InterfaceId,
        routed: &Routed,
        permit: wireless_mt7925::regulatory::Permit,
        association: wireless_mac80211::mlme::topology::Association,
        now: u64,
    ) -> DResult<wireless_mt7925::control::InitialPeer> {
        let route = routed.route();
        let owner = self.data.station_mut(id)?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let rx = route.binding.rx();
        let original = owner
            .native
            .request(rx.connection)
            .ok_or(dispatch::Error::STALE)?;
        if route.interface != id
            || rx.connection != connection.binding().id()
            || rx.id != original.target.primary()
            || owner.prepared.as_ref().map(|prepared| prepared.channel) != Some(permit.channel())
        {
            return Err(dispatch::Error::STALE);
        }
        let offer = owner
            .association_offer
            .as_ref()
            .ok_or(dispatch::Error::STALE)?;
        let bss_id = connection.binding().bss();
        let (cache, _) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let view = cache.view(bss_id, now).ok_or(dispatch::Error::STALE)?;
        let link = route.binding.source().link();
        if !view.held
            || view.preferred.bssid != link.addresses.peer
            || Some(view.metadata.frequency_khz) != permit.channel().control.frequency_khz()
        {
            return Err(dispatch::Error::STALE);
        }
        routed
            .with_frame(|_, body| {
                let response =
                    wire::AssocResponse::parse(body).map_err(|_| dispatch::Error::PROTOCOL)?;
                if response.status != 0
                    || response.aid != association.aid
                    || response.capability != association.capability
                {
                    return Err(dispatch::Error::STALE);
                }
                let phy = offer
                    .response(response.ies)
                    .map_err(|_| dispatch::Error::PROTOCOL)?;
                let mut config = Self::peer_records(&view, permit.channel(), phy)?;
                config.edca = wireless_mt7925::edca::Negotiated::from_ies(
                    response.ies,
                    phy.qos(),
                    Self::dsss_only(phy),
                )
                .map_err(|_| dispatch::Error::PROTOCOL)?;
                Ok(config)
            })
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?
    }

    /// Borrow the original Port/Core/terminal path without retaining a
    /// borrow into the frontend. The management worker calls submit only
    /// outside Core and retains its private CPU frame on admission failure.
    pub(crate) fn management_transport(
        &self,
        id: InterfaceId,
    ) -> DResult<ManagementTransport<P, I, F, G, S>> {
        let binding = self.binding.as_ref().ok_or(dispatch::Error::STALE)?;
        if binding.pump.wiphy() != id.wiphy() || self.retired {
            return Err(dispatch::Error::STALE);
        }
        Ok(ManagementTransport {
            core: binding.core.clone(),
            project: binding.project,
            port: self.port.clone(),
            terminal: binding.pump.terminal(),
            wiphy: id.wiphy(),
            interface: id,
        })
    }

    pub(crate) fn next_management_effect(&self) -> Option<InterfaceId> {
        self.data.next_management_effect()
    }

    pub(crate) fn take_management_effect(&mut self, id: InterfaceId) -> DResult<Option<Effect>> {
        self.data.take_management_effect(id)
    }

    fn with_authentication_tx<R>(
        &mut self,
        id: InterfaceId,
        ticket: Ticket,
        consume: impl FnOnce(AuthenticationTx<'_>) -> DResult<R>,
    ) -> DResult<R> {
        let owner = self.data.station_mut(id)?;
        let (_, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        consume(connection.authentication_tx(
            &owner.native,
            ticket,
            &mut Decode {
                limits: self.configuration.limits,
                index,
            },
        )?)
    }

    #[inline(never)]
    fn association_extent(&mut self, id: InterfaceId, ticket: Ticket) -> DResult<usize> {
        let owner = self.data.station_mut(id)?;
        let (_, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let plan = connection.association_tx(
            &owner.native,
            ticket,
            &mut Decode {
                limits: self.configuration.limits,
                index,
            },
        )?;
        // SSID, supported/extended rates and local HT/VHT/HE/EHT,
        // connectivity and WMM records fit within this fixed wire bound.
        plan.request()
            .ies
            .len()
            .checked_add(256)
            .ok_or(dispatch::Error::MESSAGE_SIZE)
    }

    /// Build the complete association request from the original held AP,
    /// original userspace fields and acknowledged physical geometry.
    #[inline(never)]
    fn build_association(
        &mut self,
        id: InterfaceId,
        ticket: Ticket,
        draft: &mut Option<AssociationOffer>,
        output: &mut [u8],
        now: u64,
    ) -> DResult<AssociationDraft> {
        use wireless_cfg80211::nl80211::uapi as u;
        use wireless_ieee80211::channel::Band;
        let owner = self.data.station_mut(id)?;
        let channel = owner
            .prepared
            .as_ref()
            .ok_or(dispatch::Error::STALE)?
            .channel;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let (cache, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let view = cache
            .view(connection.binding().bss(), now)
            .ok_or(dispatch::Error::STALE)?;
        let plan = connection.association_tx(
            &owner.native,
            ticket,
            &mut Decode {
                limits: self.configuration.limits,
                index,
            },
        )?;
        let link = plan
            .target()
            .link(plan.target().primary())
            .ok_or(dispatch::Error::NO_LINK)?;
        if plan.target().mld() || wire::has_multi_link(plan.request().ies) {
            return Err(dispatch::Error::UNSUPPORTED);
        }
        if !view.held
            || view.preferred.bssid != link.peer.bytes()
            || channel.control != link.channel
            || channel.control.frequency_khz() != Some(view.metadata.frequency_khz)
        {
            return Err(dispatch::Error::STALE);
        }
        let row = self
            .channels
            .as_ref()
            .and_then(|rows| rows.frequency(view.metadata.frequency_khz))
            .ok_or(dispatch::Error::PERMISSION)?;
        let has = |flag| row.flags.attributes().any(|entry| entry == flag);
        if has(u::NL80211_FREQUENCY_ATTR_DISABLED) || has(u::NL80211_FREQUENCY_ATTR_NO_20MHZ) {
            return Err(dispatch::Error::PERMISSION);
        }
        let width = match channel.width {
            Bandwidth::Mhz20 => Width::Mhz20,
            Bandwidth::Mhz40 => Width::Mhz40,
            Bandwidth::Mhz80 => Width::Mhz80,
            Bandwidth::Mhz160 => Width::Mhz160,
            _ => return Err(dispatch::Error::UNSUPPORTED),
        };
        let request = plan.request();
        let protection = ManagementProtection::negotiate(
            request.crypto,
            self.configuration.limits,
            view.preferred.ies,
            request.ies,
        )?;
        let privacy = view.capability & 0x10 != 0;
        if privacy != request.crypto.requires_protection()
            || (channel.control.band == Band::Ghz6 && !protection.pmf)
        {
            return Err(dispatch::Error::PERMISSION);
        }
        let profile = self
            .profile
            .hardware()
            .bands()
            .find(|band| band.band() == channel.control.band)
            .ok_or(dispatch::Error::UNSUPPORTED)?;
        let mut disabled = request.disabled_generations;
        if request
            .crypto
            .pairwise
            .iter()
            .any(|cipher| matches!(cipher, 0x000f_ac01 | 0x000f_ac02 | 0x000f_ac05))
        {
            disabled |= 1;
        }
        if has(u::NL80211_FREQUENCY_ATTR_NO_HE) {
            disabled |= 1 << 2;
        }
        if has(u::NL80211_FREQUENCY_ATTR_NO_EHT) {
            disabled |= 1 << 3;
        }
        // Once the first attempt was encoded, retain its actual local
        // capability offer through retries and the final AP response.
        let afc_client = (channel.control.band == Band::Ghz6)
            .then(|| !has(u::NL80211_FREQUENCY_ATTR_NO_6GHZ_AFC_CLIENT));
        Self::select_offer(
            &owner.association_offer,
            profile,
            OfferRequest {
                width,
                streams: channel.streams,
                disabled,
                afc_client,
                ht: request.ht,
                vht: request.vht,
            },
            view.preferred.ies,
            draft,
        )?;
        let offer = draft.as_ref().ok_or(dispatch::Error::STALE)?;
        let length = offer
            .write_ies(request.bss.ssid, request.ies, output)
            .map_err(|_| dispatch::Error::PROTOCOL)?
            .len();
        let mut capability = view.capability & 0x10; // AP privacy policy
        if channel.control.band == Band::Ghz2 {
            capability |= 0x0420; // short slot and short preamble
        }
        if offer.selected().peer().modes & 0x80 == 0 {
            capability |= 1; // pre-EHT infrastructure compatibility
        }
        Ok(AssociationDraft {
            capability,
            previous: plan.previous().map(|address| address.bytes()),
            protection,
            length,
        })
    }

    #[inline(never)]
    fn select_offer(
        previous: &Option<AssociationOffer>,
        profile: wireless_mt7925::profile::BandProfile,
        request: OfferRequest<'_>,
        ap_ies: &[u8],
        output: &mut Option<AssociationOffer>,
    ) -> DResult<()> {
        *output = Some(match previous {
            Some(offer) if offer.permitted(request.width, request.disabled, request.afc_client) => {
                *offer
            }
            Some(_) => return Err(dispatch::Error::PERMISSION),
            None => AssociationOffer::select(profile, request, ap_ies)
                .map_err(|_| dispatch::Error::PROTOCOL)?,
        });
        Ok(())
    }

    #[inline(never)]
    fn encode_association(
        &mut self,
        id: InterfaceId,
        ticket: Ticket,
        qualified: wire::AssocRequest<'_>,
        draft: &AssociationOffer,
        protection: ManagementProtection,
        output: &mut [u8],
    ) -> DResult<usize> {
        let owner = self.data.station_mut(id)?;
        let (_, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let connection = owner
            .connection
            .as_mut()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        if owner
            .association_offer
            .as_ref()
            .is_some_and(|old| old != draft)
        {
            return Err(dispatch::Error::STALE);
        }
        let plan = connection.association_tx(
            &owner.native,
            ticket,
            &mut Decode {
                limits: self.configuration.limits,
                index,
            },
        )?;
        let length = plan.write(qualified, output)?.len();
        connection.qualify_management(&owner.native, ticket.connection(), protection)?;
        owner.association_offer = Some(*draft);
        Ok(length)
    }

    /// Select the exact eligible cache entry and carry the same qualified
    /// channel, topology and authentication into the original connection.
    /// No grant, WCID or MLME effect is published by candidate ranking.
    #[inline(never)]
    fn select_initial<B: AsRef<[wireless_mt7925::board_policy::PowerRange]>>(
        &mut self,
        registry: &Registry<'_, I>,
        request: &mut Option<Original>,
        peer: NonZeroU64,
        context: &crate::mt7925_setup::Context,
        board: &wireless_mt7925::board_policy::Board<B>,
        now: u64,
    ) -> DResult<()> {
        use wireless_cfg80211::inventory::LinkNumber;
        let original = request.as_ref().ok_or(dispatch::Error::INVALID)?;
        let target = original.target();
        let id = target.id();
        self.data.station_idle(id)?;
        if registry.running(id)? != target.activation.ok_or(dispatch::Error::STALE)? {
            return Err(dispatch::Error::STALE);
        }
        let link = registry.resolve_link(id, LinkNumber::Legacy)?;
        let spec = registry.live_link(link)?;
        if spec.channel.is_some()
            || spec.beacon_interval.is_some()
            || spec.radio != self.data.rf.radio()
            || spec.address != target.interface.spec.address
        {
            return Err(dispatch::Error::STALE);
        }
        let local = Address::new(spec.address).ok_or(dispatch::Error::PROTOCOL)?;
        // Allocate before taking the cache hold. The winning qualification
        // never borrows a cache frame or the original request allocation.
        let storage = KBox::new_uninit(GFP_KERNEL).map_err(|_| dispatch::Error::NO_MEMORY)?;
        let (hold, candidate) = {
            let (cache, index) = self
                .scan
                .as_mut()
                .ok_or(dispatch::Error::NO_DEVICE)?
                .connection_resources();
            let hardware = self.profile.hardware();
            let limits = self.configuration.limits;
            let mut rf = self.data.rf.owner();
            original.select_bss(
                cache,
                &mut Decode { limits, index },
                now,
                |request, view| {
                    Self::candidate(
                        hardware,
                        limits,
                        context,
                        board,
                        &mut rf,
                        local,
                        link.lifetime(),
                        request,
                        view,
                        now,
                    )
                    .ok()
                },
            )?
        };
        let topology = match Target::single(candidate.link) {
            Ok(topology) => topology,
            Err(_) => {
                self.data.station_mut(id)?.private_bss = Some(hold);
                self.release_private_bss(id)?;
                return Err(dispatch::Error::INVALID);
            }
        };
        let mut selected = storage.write(Selection {
            bss: Some(hold),
            topology,
            peer,
            authentication: candidate.authentication,
        });
        let result =
            self.begin_connection(registry, request, &mut selected, candidate.channel, now);
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                if let Err(cleanup) = self.release_bss(&mut selected.bss) {
                    // The exact cache hold was not consumed. Retain it
                    // in the original station for terminal release.
                    self.data.station_mut(id)?.private_bss = selected.bss.take();
                    return Err(cleanup);
                }
                Err(error)
            }
        }
    }

    /// Join any private BSS receipt left by failed selection before
    /// closing the scan cache or retiring the interface.
    pub(crate) fn release_private_bss(&mut self, id: InterfaceId) -> DResult<()> {
        let mut hold = self.data.station_mut(id)?.private_bss.take();
        if hold.is_none() {
            return Ok(());
        }
        let result = self.release_bss(&mut hold);
        self.data.station_mut(id)?.private_bss = hold;
        result
    }

    /// Inspect the exact held advertisement for physical qualification.
    /// Borrowed information never leaves the original Core lock.
    pub(crate) fn with_bss<R>(
        &mut self,
        hold: &bss::Hold,
        now: u64,
        consume: impl FnOnce(bss::View<'_>) -> DResult<R>,
    ) -> DResult<R> {
        let (cache, _) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        consume(cache.view(hold.id(), now).ok_or(dispatch::Error::STALE)?)
    }

    /// Release a rejected private selection, retaining the exact original
    /// hold on failure. No physical work was accepted by this operation.
    pub(crate) fn release_bss(&mut self, hold: &mut Option<bss::Hold>) -> DResult<()> {
        let (cache, _) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let original = hold.take().ok_or(dispatch::Error::STALE)?;
        match cache.release(original) {
            Ok(()) => Ok(()),
            Err((error, original)) => {
                *hold = Some(original);
                Err(error)
            }
        }
    }

    /// Install the original connection request and qualified BSS hold
    /// together in the existing station. Failure leaves both in the
    /// caller's slots, including the original secure request buffer.
    #[inline(never)]
    pub(crate) fn begin_connection(
        &mut self,
        registry: &Registry<'_, I>,
        request: &mut Option<Original>,
        selected: &mut Selection,
        channel: ChannelContext,
        now: u64,
    ) -> DResult<()> {
        let target = request.as_ref().ok_or(dispatch::Error::INVALID)?.target();
        let owner = self.data.station_mut(target.id())?;
        if owner.connection.is_some()
            || owner.private_peer.is_some()
            || owner.terminal_connection.is_some()
            || owner.has_client_rf()
            || owner.management_effect.is_some()
        {
            return Err(dispatch::Error::BUSY);
        }
        if selected
            .topology
            .link(selected.topology.primary())
            .is_none_or(|link| link.channel != channel.control)
        {
            return Err(dispatch::Error::STALE);
        }
        let (cache, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let (connection, effect) = Connection::begin(
            registry,
            cache,
            &mut owner.native,
            request,
            selected,
            &mut Decode {
                limits: self.configuration.limits,
                index,
            },
            now,
        )?;
        owner.private_peer = Some(PrivatePeer {
            connection: connection.binding().id(),
            peer: selected.peer,
            origin: owner.physical(),
            returned: false,
        });
        owner.selected_channel = Some(channel);
        owner.prepared = None;
        owner.association_offer = None;
        owner.association_ies = None;
        owner.connection = Some(connection);
        owner.management_effect = (effect != Effect::NONE).then_some(effect);
        self.data.wake_deadline();
        Ok(())
    }

    /// Join actual physical completion and arm any returned retry against
    /// the original request owner. No hardware wait under Core.
    #[inline(never)]
    pub(crate) fn complete_connection(
        &mut self,
        id: InterfaceId,
        ticket: Ticket,
        completion: DriverCompletion,
        now: u64,
    ) -> DResult<Effect> {
        let owner = self.data.station_mut(id)?;
        let result = owner
            .connection
            .as_mut()
            .ok_or(dispatch::Error::NOT_CONNECTED)?
            .complete_driver(&mut owner.native, ticket, completion, now);
        if let Ok(effect) = result {
            owner.observe_effect(effect);
        }
        self.data.wake_deadline();
        result
    }

    /// The exact deadline of the original connection, rather than a second
    /// independent timeout or polling state.
    pub(crate) fn connection_deadline(
        &mut self,
        id: InterfaceId,
    ) -> DResult<Option<(Ticket, u64)>> {
        let owner = self.data.station_mut(id)?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        Ok(owner
            .native
            .deadline()
            .filter(|(ticket, _)| ticket.connection() == connection.binding().id()))
    }

    pub(crate) fn expire_connection(
        &mut self,
        id: InterfaceId,
        ticket: Ticket,
        now: u64,
    ) -> DResult<Effect> {
        let owner = self.data.station_mut(id)?;
        let Some(connection) = &mut owner.connection else {
            return Ok(Effect::NONE);
        };
        let result = connection.expire(&mut owner.native, ticket, now);
        if let Ok(effect) = result {
            owner.observe_effect(effect);
        }
        self.data.wake_deadline();
        result
    }

    /// Initial userspace split authentication is derived from the exact
    /// original accepted buffer after native preparation, not re-dispatch.
    #[inline(never)]
    pub(crate) fn initial_authentication(
        &mut self,
        registry: &Registry<'_, I>,
        id: InterfaceId,
        now: u64,
    ) -> DResult<Effect> {
        let owner = self.data.station_mut(id)?;
        let (_, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let result = owner
            .connection
            .as_mut()
            .ok_or(dispatch::Error::NOT_CONNECTED)?
            .initial_authentication(
                registry,
                &mut owner.native,
                &mut Decode {
                    limits: self.configuration.limits,
                    index,
                },
                now,
            );
        self.data.wake_deadline();
        result
    }

    /// Join a split transmission to its original request while holding the
    /// actual producer gate, immediately before native visibility.
    pub(crate) fn arm_authentication(
        &mut self,
        id: InterfaceId,
        exchange: Ticket,
        transmission: Ticket,
    ) -> DResult<()> {
        let owner = self.data.station_mut(id)?;
        owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?
            .arm_authentication(&mut owner.native, exchange, transmission)
    }

    /// Continue the exact split authentication, retaining the previous
    /// frame/request receipt for outside-Core join before destruction.
    #[inline(never)]
    pub(crate) fn continue_authentication(
        &mut self,
        registry: &Registry<'_, I>,
        request: &mut Option<Original>,
        now: u64,
    ) -> DResult<Superseded<RequestBuffer>> {
        let target = request.as_ref().ok_or(dispatch::Error::INVALID)?.target();
        self.data
            .connection_command_ready(target.id(), Mode::Authenticate)?;
        let owner = self.data.station_mut(target.id())?;
        let (_, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let result = owner
            .connection
            .as_mut()
            .ok_or(dispatch::Error::NOT_CONNECTED)?
            .continue_authentication(
                registry,
                &mut owner.native,
                request,
                &mut Decode {
                    limits: self.configuration.limits,
                    index,
                },
                now,
            );
        let (effect, superseded) = result?;
        owner.management_effect = (effect != Effect::NONE).then_some(effect);
        self.data.wake_deadline();
        Ok(superseded)
    }

    /// The association uses the original authenticated BSS and connection.
    /// It must not select a second cache record or allocate a second SME.
    #[inline(never)]
    pub(crate) fn associate(
        &mut self,
        registry: &Registry<'_, I>,
        request: &mut Option<Original>,
        now: u64,
    ) -> DResult<()> {
        let incoming = request.as_ref().ok_or(dispatch::Error::INVALID)?;
        let target = incoming.target();
        self.data
            .connection_command_ready(target.id(), Mode::Associate)?;
        self.association_preflight(incoming, now)?;
        let owner = self.data.station_mut(target.id())?;
        let connection = owner
            .connection
            .as_mut()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let original = owner
            .native
            .request(connection.binding().id())
            .ok_or(dispatch::Error::STALE)?;
        let topology = original.target;
        let (_, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let effect = connection.associate(
            registry,
            &mut owner.native,
            request,
            &topology,
            &mut Decode {
                limits: self.configuration.limits,
                index,
            },
            now,
        )?;
        owner.management_effect = (effect != Effect::NONE).then_some(effect);
        self.data.wake_deadline();
        Ok(())
    }

    /// Check the current advertisement and request on the same Core lock,
    /// without carrying their decoding temporaries into the MLME join.
    #[inline(never)]
    fn association_preflight(&mut self, incoming: &Original, now: u64) -> DResult<()> {
        let owner = self.data.station_mut(incoming.target().id())?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let original = owner
            .native
            .request(connection.binding().id())
            .ok_or(dispatch::Error::STALE)?;
        let (cache, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let view = cache
            .view(connection.binding().bss(), now)
            .ok_or(dispatch::Error::STALE)?;
        let advertisement = view.latest();
        let primary = original
            .target
            .link(original.target.primary())
            .ok_or(dispatch::Error::STALE)?;
        if !view.held
            || !bss::recent(now, advertisement.metadata.seen_ms)
            || advertisement.bssid != primary.peer.bytes()
            || primary.channel.frequency_khz() != Some(advertisement.metadata.frequency_khz)
        {
            return Err(dispatch::Error::STALE);
        }
        let checked = incoming.view(&mut Decode {
            limits: self.configuration.limits,
            index,
        })?;
        connection.authentication().association_candidate(
            &checked,
            self.configuration.limits,
            advertisement.capability,
            advertisement.ies,
        )?;
        Self::qualify_band_security(
            &checked,
            self.configuration.limits,
            advertisement,
            primary.channel.band,
        )
    }

    /// # Safety
    /// The caller has joined the exact physical connection's management,
    /// firmware, RF and pending request producers. Shared station state
    /// checks its own packet/key/link and status retirement before joining.
    pub(crate) unsafe fn connection_drained(
        &mut self,
        registry: &mut Registry<'_, I>,
        id: InterfaceId,
        ticket: Ticket,
        now: u64,
    ) -> DResult<RetiredConnection> {
        // SAFETY: the caller supplies the original physical fence.
        unsafe { self.data.connection_drained(registry, id, ticket, now) }
    }

    /// Preserve the original terminal owner before the fallible cache join.
    #[inline(never)]
    fn join_private_terminal(
        &mut self,
        registry: &mut Registry<'_, I>,
        id: InterfaceId,
        ticket: Ticket,
        private: PrivatePeer,
        notice: notices::Terminal,
        storage: KBox<core::mem::MaybeUninit<TerminalConnection>>,
    ) -> DResult<Effect> {
        let retired = self.data.join_private_drain(
            registry,
            id,
            ticket,
            private,
            crate::mt7925::monotonic_ms(),
        )?;
        self.preserve_terminal(id, retired, notice, storage)
    }

    #[inline(never)]
    fn preserve_terminal(
        &mut self,
        id: InterfaceId,
        retired: RetiredConnection,
        notice: notices::Terminal,
        storage: KBox<core::mem::MaybeUninit<TerminalConnection>>,
    ) -> DResult<Effect> {
        let effect = retired.effect;
        let owner = self.data.station_mut(id)?;
        owner.terminal_connection = Some(storage.write(TerminalConnection {
            notice,
            frame: owner.termination_frame.take(),
            retired: Some(retired),
            released: None,
        }));
        self.release_terminal_connection(id)?;
        Ok(effect)
    }

    /// Join the terminal notification before completing the original
    /// administrative down. If host/scan work is still outstanding its
    /// own callback will complete the same activation. Always return
    /// the request allocation to be destroyed outside Core, including
    /// a failed inventory join.
    #[inline(never)]
    pub(crate) fn finish_mlme_notice(
        &mut self,
        registry: &mut Registry<'_, I>,
        receipt: notices::Receipt,
    ) -> DResult<(Option<KBox<TerminalConnection>>, DResult<()>)> {
        let retired = self.data.finish_mlme_notice(receipt)?;
        let result = if retired.is_some() {
            let id = receipt.interface;
            let scan_drained = self.scan_drained(id);
            let result = self
                .interfaces
                .finish_down(registry, &self.data, id, scan_drained)
                .map(|_| ());
            self.wake();
            result
        } else {
            Ok(())
        };
        Ok((retired, result))
    }

    /// Return the exact cache reference while retaining the terminal
    /// request allocations for their original userspace notification.
    #[inline(never)]
    pub(crate) fn release_terminal_connection(&mut self, id: InterfaceId) -> DResult<()> {
        let owner = self.data.station_mut(id)?;
        let terminal = owner
            .terminal_connection
            .as_mut()
            .ok_or(dispatch::Error::STALE)?;
        if terminal.released.is_some() {
            return Err(dispatch::Error::STALE);
        }
        let scan = self.scan.as_mut().ok_or(dispatch::Error::NO_DEVICE)?;
        let (cache, _) = scan.connection_resources();
        terminal.released = Some(Retired::release_bss(&mut terminal.retired, cache)?);
        Ok(())
    }

    /// Whole-device terminal retirement releases cache holds before the
    /// original scan cache is destroyed. No per-WCID fence is fabricated
    /// and no MLME replacement can be started on this device.
    #[inline(never)]
    pub(crate) fn release_connection_after_device(
        &mut self,
        registry: &Registry<'_, I>,
        id: InterfaceId,
        retired: &crate::mt7925_driver::DeviceRetirement<'_, P>,
    ) -> DResult<Option<ReleasedConnection>> {
        if !retired.matches(&self.port)
            || !registry.wiphy_closing(id.wiphy())
            || self.binding.is_some()
            || !self.interfaces.hosts_removed()
            || !self.data.status_empty()
        {
            return Err(dispatch::Error::BUSY);
        }
        if self.data.station_mut(id)?.private_bss.is_some() {
            self.release_private_bss(id)?;
        }
        if self
            .data
            .station_mut(id)?
            .terminal_connection
            .as_ref()
            .is_some_and(|terminal| terminal.retired.is_some())
        {
            self.release_terminal_connection(id)?;
        }
        let owner = self.data.station_mut(id)?;
        if owner.connection.is_none() {
            return Ok(None);
        }
        let scan = self.scan.as_mut().ok_or(dispatch::Error::NO_DEVICE)?;
        let (cache, _) = scan.connection_resources();
        Connection::release_after_device(&mut owner.connection, registry, cache).map(Some)
    }

    /// Release the original held BSS after native drain. The returned
    /// effect and secure request allocations are consumed outside Core.
    /// A foreign or unavailable cache leaves the entire receipt owned.
    pub(crate) fn release_connection(
        &mut self,
        retired: &mut Option<RetiredConnection>,
    ) -> DResult<ReleasedConnection> {
        let scan = self.scan.as_mut().ok_or(dispatch::Error::NO_DEVICE)?;
        let (cache, _) = scan.connection_resources();
        Retired::release_bss(retired, cache)
    }
}

struct AssociationDraft {
    capability: u16,
    previous: Option<[u8; 6]>,
    protection: ManagementProtection,
    length: usize,
}

/// Original private CPU frame constructed from the retained connection.
/// No caller may substitute an arbitrary byte buffer at physical admission.
#[must_use = "retain the original frame until submitted or canceled"]
pub(crate) struct PreparedManagement {
    ticket: Ticket,
    packet: CpuPacket,
}

enum ManagementRequest<'a> {
    Mlme { ticket: Ticket },
    Termination { ticket: Ticket },
    Ba(&'a ba::ActionTx),
}

/// Sleepable physical management TX entry into the same queue, token and
/// status services as scheduled data. The Port serializes the isolated
/// one-packet batch against the regular data pump.
pub(crate) struct ManagementTransport<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    core: Core<I, F, G>,
    project: fn(&mut F) -> DResult<&mut Device<P, I, F, G, S>>,
    port: Arc<Port<P>>,
    terminal: Arc<terminal::Deferred<S>>,
    wiphy: WiphyId,
    interface: InterfaceId,
}

/// Original command storage and physical board, carried through the
/// router's actual asynchronous execution receipt.
pub(crate) struct CommandWork<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    pub(crate) transport: ManagementTransport<P, I, F, G, S>,
    pub(crate) request: Option<Original>,
    pub(crate) board: Arc<wireless_mt7925::board_policy::Board<super::board_policy::Ranges>>,
}

impl<P, I, F, G, S> CommandWork<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    pub(crate) fn execute(&mut self) -> DResult<()> {
        self.transport
            .accept_command(&mut self.request, &self.board)
    }
}

impl<P, I, F, G, S> ManagementTransport<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    /// Execute original command admission under Port serialization. The
    /// new peer identity is minted by the real physical association owner,
    /// never a separate counter or an inventory link number. No hardware
    /// command or RF grant is published by this step.
    #[inline(never)]
    pub(crate) fn accept_command<B: AsRef<[wireless_mt7925::board_policy::PowerRange]>>(
        &self,
        request: &mut Option<Original>,
        board: &wireless_mt7925::board_policy::Board<B>,
    ) -> DResult<()> {
        let mode = request.as_ref().ok_or(dispatch::Error::INVALID)?.mode();
        let result = self
            .port
            .with_live(|mut live| {
                let (origin, current) = self.core.live(self.wiphy, |frontend, registry| {
                    let device = (self.project)(frontend)?;
                    let target = request.as_ref().ok_or(dispatch::Error::INVALID)?.target();
                    if target.id() != self.interface
                        || target.activation != Some(registry.running(self.interface)?)
                    {
                        return Err(dispatch::Error::STALE);
                    }
                    device.data.connection_command_ready(self.interface, mode)?;
                    let owner = device.data.station_mut(self.interface)?;
                    if owner.connection.is_some() != owner.native.current().is_some() {
                        return Err(dispatch::Error::PROTOCOL);
                    }
                    Ok((owner.physical(), owner.native.current()))
                })??;
                if current.is_some() {
                    let (proofs, permit) = self.core.live(self.wiphy, |frontend, _| {
                        let owner = (self.project)(frontend)?.data.station_mut(self.interface)?;
                        let prepared = owner.prepared.as_ref().ok_or(dispatch::Error::BUSY)?;
                        Ok::<_, dispatch::Error>((prepared.proofs.clone(), prepared.permit))
                    })??;
                    if !live.context.regulatory().current(permit) {
                        return Err(dispatch::Error::PERMISSION);
                    }
                    return self.core.live(self.wiphy, |frontend, registry| {
                        let device = (self.project)(frontend)?;
                        let now = crate::mt7925::monotonic_ms();
                        proofs
                            .validate(&mut device.data.rf.owner(), now)
                            .map_err(|_| dispatch::Error::PERMISSION)?;
                        match mode {
                            Mode::Authenticate => device
                                .continue_authentication(registry, request, now)
                                .map(Some),
                            Mode::Associate => {
                                device.associate(registry, request, now).map(|()| None)
                            }
                            Mode::Connect => Err(dispatch::Error::BUSY),
                        }
                    })?;
                }
                if mode == Mode::Associate {
                    return Err(dispatch::Error::NOT_CONNECTED);
                }
                if !live.context.offchannel_idle() {
                    return Err(dispatch::Error::BUSY);
                }
                live.engine.check_data_idle().map_err(platform)?;
                let peer = live
                    .association
                    .reserve_peer(origin)
                    .map_err(|error| advance_error(error.into()))?;
                let result = self
                    .core
                    .live(self.wiphy, |frontend, registry| {
                        (self.project)(frontend)?.select_initial(
                            registry,
                            request,
                            peer,
                            live.context,
                            board,
                            crate::mt7925::monotonic_ms(),
                        )
                    })
                    .and_then(|result| result);
                if let Err(error) = result {
                    // Initial selection never publishes a WCID or a grant.
                    // Return the exact private peer to its original owner.
                    if let Err(cleanup) = live.association.retire_peer(origin, peer) {
                        live.interface_fault(EIO);
                        return Err(advance_error(cleanup.into()));
                    }
                    return Err(error);
                }
                Ok(None)
            })
            .map_err(platform)??;
        // The original prior secure request is retired only after the
        // old management slot joined; destruction stays outside Core/Port.
        drop(result);
        Ok(())
    }

    /// Execute the exact original MLME Prepare. The actual held BSS,
    /// shared RF context and native permit are qualified before the
    /// physical station is reserved. Join the original management source
    /// before allowing the first authentication frame to be transmitted.
    #[inline(never)]
    pub(crate) fn prepare_peer<B: AsRef<[wireless_mt7925::board_policy::PowerRange]>>(
        &self,
        ticket: Ticket,
        board: &wireless_mt7925::board_policy::Board<B>,
    ) -> DResult<Effect> {
        self.port
            .with_live(|mut live| {
                let (mut config, proofs, plan) =
                    match self.reserve_preparation(&live, ticket, board) {
                        Ok(prepared) => prepared,
                        Err(error) => return self.fail_private_prepare(ticket, error, false),
                    };
                let permit = match Self::program_client_power(&mut live, &config, &proofs, &plan) {
                    Ok(permit) => permit,
                    Err(error) => return self.fail_private_prepare(ticket, error, false),
                };
                let basic =
                    match self.prepare_preflight(&live, ticket, &mut config, &proofs, permit) {
                        Ok(basic) => basic,
                        Err(error) => return self.fail_private_prepare(ticket, error, false),
                    };
                let source = match live.prepare_peer(&config, permit) {
                    Ok(source) => source,
                    Err(PrepareFailure::Private(error)) => {
                        return self.fail_private_prepare(ticket, advance_error(error), true);
                    }
                    Err(PrepareFailure::Uncertain(error)) => {
                        pr_err!("MT7925 peer preparation could not roll back: {:?}\n", error);
                        live.interface_fault(EIO);
                        return Err(advance_error(error));
                    }
                };
                let joined =
                    self.join_prepared_peer(&live, ticket, &config, source, proofs, permit, basic);
                if let Err(error) = &joined {
                    pr_err!("MT7925 peer preparation join failed: {:?}\n", error);
                    live.interface_fault(kernel::error::code::EIO);
                }
                joined
            })
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?
    }

    #[inline(never)]
    fn fail_private_prepare(
        &self,
        ticket: Ticket,
        error: dispatch::Error,
        restored: bool,
    ) -> DResult<Effect> {
        pr_warn!("MT7925 peer preparation rejected: {:?}\n", error);
        let result = self.core.terminal(self.wiphy, |frontend, _| {
            let device = (self.project)(frontend)?;
            if restored {
                device.data.restore_private_client(self.interface, ticket)?;
            }
            device
                .data
                .fail_private_prepare(self.interface, ticket, crate::mt7925::monotonic_ms())
        })?;
        pr_debug!("MT7925 initial private preparation rejected: {:?}\n", error);
        result
    }

    /// Both local and remotely initiated drains use the same original
    /// ownership classification. No exposed connection can accidentally
    /// take the CPU-only retirement path.
    #[inline(never)]
    pub(crate) fn drain(&self, ticket: Ticket) -> DResult<Effect> {
        let private = self.core.terminal(self.wiphy, |frontend, _| {
            (self.project)(frontend)?
                .data
                .retirement_is_private(self.interface, ticket)
        })??;
        if private {
            self.drain_private(ticket)
        } else {
            self.drain_exposed(ticket)
        }
    }

    /// Close the upper scheduler, drain its original FIFO owners, then
    /// perform actual native firmware key/BSS/STA retirement under Port.
    /// No Core lock spans a firmware wait. The retired peer WCID
    /// returns to this interface's rotation with its TX status pool closed.
    #[inline(never)]
    fn drain_exposed(&self, ticket: Ticket) -> DResult<Effect> {
        let (origin, peer, recovery) = self.core.terminal(self.wiphy, |frontend, _| {
            (self.project)(frontend)?.data.begin_exposed_drain(
                self.interface,
                ticket,
                crate::mt7925::monotonic_ms(),
            )
        })??;
        self.join_host_close(ticket.connection())?;
        let storage = KBox::new_uninit(GFP_KERNEL).map_err(|_| dispatch::Error::NO_MEMORY)?;
        // The original terminal worker owns closed CPU FIFO retirement.
        // Its final empty transition wakes this retained drain effect.
        let result = self
            .port
            .with_live(|mut live| {
                let disable = self.core.terminal(self.wiphy, |frontend, _| {
                    (self.project)(frontend)?.data.flush_tx_ba(
                        self.interface,
                        peer,
                        crate::mt7925::monotonic_ms(),
                    )
                })??;
                if let Some(command) = disable {
                    self.program_tx_ba(&mut live, command)?;
                }
                let notice = self.core.terminal(self.wiphy, |frontend, _| {
                    let device = (self.project)(frontend)?;
                    if !device
                        .data
                        .retire_shared_for_drain(self.interface, ticket, peer)?
                    {
                        return Err(dispatch::Error::BUSY);
                    }
                    let owner = device.data.station_mut(self.interface)?;
                    let association = owner
                        .connection
                        .as_ref()
                        .is_some_and(|connection| connection.association().is_some());
                    notices::Terminal::capture(&owner.native, ticket, association)
                })??;
                let receipts = live
                    .remove_closed_association(origin, peer)
                    .map_err(advance_error)?;
                if receipts.len() != 1 {
                    return Err(dispatch::Error::PROTOCOL);
                }
                let Some(restore) = live
                    .retire_single_client(origin, peer)
                    .map_err(advance_error)?
                else {
                    self.core.terminal(self.wiphy, |frontend, _| {
                        (self.project)(frontend)?
                            .data
                            .continue_retirement(self.interface, ticket)
                    })??;
                    return Ok(Effect::NONE);
                };
                let result = self
                    .core
                    .terminal(self.wiphy, |frontend, registry| {
                        let device = (self.project)(frontend)?;
                        // SAFETY: Port is exclusive, host and shared scheduler
                        // owners have drained, and native keys, BSS, TX and the
                        // exact peer have retired. Both RX prefixes and the MCU
                        // mailbox have drained. The retained status pool keeps
                        // unresolved PIDs quarantined across WCID reuse.
                        let retired = unsafe {
                            device.data.join_retired_drain(
                                registry,
                                self.interface,
                                ticket,
                                crate::mt7925::monotonic_ms(),
                            )
                        }?;
                        device.preserve_terminal(self.interface, retired, notice, storage)
                    })
                    .and_then(|result| result)
                    .and_then(|effect| {
                        live.stations
                            .activate_restored_client(restore)
                            .map_err(|error| advance_error(error.into()))?;
                        Ok(effect)
                    });
                if result.is_err() {
                    live.interface_fault(EIO);
                }
                result
            })
            .map_err(platform)?;
        match result {
            Err(dispatch::Error::BUSY) if !recovery => Ok(Effect::NONE),
            Err(error) => Err(error),
            Ok(effect) => Ok(effect),
        }
    }

    /// Retire the exact CPU-only peer and retained RF/MLME resources.
    /// No active peer can enter this path; the separate hardware drain
    /// must supply its real WCID-event fence.
    #[inline(never)]
    pub(crate) fn drain_private(&self, ticket: Ticket) -> DResult<Effect> {
        let storage = KBox::new_uninit(GFP_KERNEL).map_err(|_| dispatch::Error::NO_MEMORY)?;
        self.port
            .with_live(|mut live| {
                let (private, notice) = self.core.terminal(self.wiphy, |frontend, _| {
                    let device = (self.project)(frontend)?;
                    let private = device.data.private_drain(self.interface, ticket)?;
                    let owner = device.data.station_mut(self.interface)?;
                    let notice = PrivateTerminal::capture(&owner.native, ticket)?.into_terminal();
                    Ok::<_, dispatch::Error>((private, notice))
                })??;
                if !private.returned {
                    live.association
                        .retire_peer(private.origin, private.peer)
                        .map_err(|error| advance_error(error.into()))?;
                }
                let result = self
                    .core
                    .terminal(self.wiphy, |frontend, registry| {
                        let device = (self.project)(frontend)?;
                        device.join_private_terminal(
                            registry,
                            self.interface,
                            ticket,
                            private,
                            notice,
                            storage,
                        )
                    })
                    .and_then(|result| result);
                if result.is_err() {
                    live.interface_fault(EIO);
                }
                result
            })
            .map_err(platform)?
    }

    #[inline(never)]
    fn reserve_preparation<B: AsRef<[wireless_mt7925::board_policy::PowerRange]>>(
        &self,
        live: &crate::mt7925_driver::Live<'_, P>,
        ticket: Ticket,
        board: &wireless_mt7925::board_policy::Board<B>,
    ) -> DResult<(
        KBox<PeerPreparation>,
        Arc<Proofs>,
        wireless_mt7925::regulatory::ClientPowerPlan,
    )> {
        self.core.live(self.wiphy, |frontend, registry| {
            let device = (self.project)(frontend)?;
            let now = crate::mt7925::monotonic_ms();
            let (config, evidence) =
                device.peer_preparation(registry, self.interface, ticket, now)?;
            let config = KBox::new(config, GFP_KERNEL).map_err(|_| dispatch::Error::NO_MEMORY)?;
            let (proofs, plan) = device.data.reserve_client(
                registry,
                self.interface,
                ticket,
                live.context,
                board,
                evidence,
                &config.initial,
                now,
            )?;
            Ok::<_, dispatch::Error>((config, proofs, plan))
        })?
    }

    /// Join the complete firmware power transaction before preparing
    /// any WCID, and re-resolve every possible fallback using the new
    /// acknowledged generation. The original shared grants are retained.
    #[inline(never)]
    fn program_client_power(
        live: &mut crate::mt7925_driver::Live<'_, P>,
        config: &PeerPreparation,
        proofs: &Proofs,
        plan: &wireless_mt7925::regulatory::ClientPowerPlan,
    ) -> DResult<wireless_mt7925::regulatory::Permit> {
        if let Err(error) = live.apply_client_power(config.interface, plan) {
            pr_warn!("MT7925 client power transaction failed: {:?}\n", error);
            if live.context.regulatory().state() == wireless_mt7925::regulatory::State::Faulted {
                live.interface_fault(EIO);
            }
            return Err(advance_error(error));
        }
        let old = plan.primary();
        for (channel, phy) in wireless_mt7925::tx_admission::required_waveforms(
            config.initial.channel,
            config.initial.phy.modes(),
            None,
        )
        .map_err(|_| dispatch::Error::PERMISSION)?
        {
            let permit = live
                .context
                .permit(channel, old.usage(), phy)
                .map_err(|_| dispatch::Error::PERMISSION)?;
            proofs
                .qualify_client(config.interface, config.initial.address, permit)
                .map_err(|_| dispatch::Error::PERMISSION)?;
        }
        live.context
            .permit(old.channel(), old.usage(), old.phy())
            .map_err(|_| dispatch::Error::PERMISSION)
    }

    #[inline(never)]
    fn join_prepared_peer(
        &self,
        live: &crate::mt7925_driver::Live<'_, P>,
        ticket: Ticket,
        config: &PeerPreparation,
        source: wireless_mt7925::management_rx::Source,
        proofs: Arc<Proofs>,
        permit: wireless_mt7925::regulatory::Permit,
        basic: u8,
    ) -> DResult<Effect> {
        let descriptor = Self::management_descriptor(live, source.interface(), config.initial.phy)
            .inspect_err(|_| pr_err!("MT7925 management descriptor rejected\n"))?;
        if descriptor.basic_rate != basic {
            return Err(dispatch::Error::STALE);
        }
        self.core
            .live(self.wiphy, |frontend, registry| {
                let device = (self.project)(frontend)?;
                let current = device.data.preparation(registry, self.interface, ticket)?;
                if current.interface != config.interface
                    || current.peer != config.peer
                    || current.number != config.number
                    || current.link.lifetime != config.lifetime
                    || current.link.local.bytes() != config.local
                    || current.link.peer.bytes() != config.initial.address
                    || current.protocol != config.protocol
                {
                    return Err(dispatch::Error::STALE);
                }
                if !live.context.regulatory().current(permit) {
                    return Err(dispatch::Error::PERMISSION);
                }
                // Commit the exact staged context only after the
                // physical ACK and before management publication.
                device
                    .data
                    .commit_client(
                        registry,
                        self.interface,
                        ticket,
                        &proofs,
                        permit,
                        crate::mt7925::monotonic_ms(),
                    )
                    .inspect_err(|_| pr_err!("MT7925 client context commit failed\n"))?;
                device.data.station_mut(self.interface)?.private_peer = None;
                device
                    .data
                    .bind_management(registry, self.interface, source)
                    .inspect_err(|_| pr_err!("MT7925 management source rejected\n"))?;
                device.data.station_mut(self.interface)?.prepared = Some(ManagementContext {
                    channel: config.initial.channel,
                    permit,
                    descriptor,
                    proofs,
                    phy: config.initial.phy,
                    edca: config.initial.edca,
                });
                device
                    .complete_connection(
                        self.interface,
                        ticket,
                        DriverCompletion::Prepared(true),
                        crate::mt7925::monotonic_ms(),
                    )
                    .inspect_err(|_| pr_err!("MT7925 MLME rejected prepared station\n"))
            })
            .and_then(|result| result)
    }

    #[inline(never)]
    fn prepare_preflight(
        &self,
        live: &crate::mt7925_driver::Live<'_, P>,
        ticket: Ticket,
        config: &mut PeerPreparation,
        proofs: &Proofs,
        permit: wireless_mt7925::regulatory::Permit,
    ) -> DResult<u8> {
        proofs.constrain_edca(&mut config.initial.edca);
        config.initial.edca.queues = config
            .initial
            .edca
            .queues
            .normalized()
            .map_err(|_| dispatch::Error::PERMISSION)?;
        let basic = wireless_mt7925::legacy::management_slot(
            config.initial.phy.peer().band,
            config.initial.phy.peer().basic_rates,
        )
        .ok_or(dispatch::Error::PROTOCOL)?;
        Self::validate_management_waveforms(
            live,
            config.interface,
            config.initial.address,
            basic,
            proofs,
            permit,
        )?;
        self.core.live(self.wiphy, |frontend, registry| {
            (self.project)(frontend)?.data.arm_client(
                registry,
                self.interface,
                ticket,
                proofs,
                permit,
                crate::mt7925::monotonic_ms(),
            )
        })??;
        Ok(basic)
    }

    #[inline(never)]
    fn management_descriptor(
        live: &crate::mt7925_driver::Live<'_, P>,
        interface: wireless_mt7925::status::Station,
        phy: InitialPhy,
    ) -> DResult<mac_tx::Link> {
        live.stations.encode(|registry| {
            let bss = registry
                .tx_bss_ref(interface)
                .map_err(|_| dispatch::Error::STALE)?
                .ok_or(dispatch::Error::STALE)?;
            mac_tx::Link::management(bss, phy.peer()).map_err(|_| dispatch::Error::PROTOCOL)
        })
    }

    /// Check the exact fixed-rate waveform against the retained RF set
    /// before the first management frame is admitted. The native TX
    /// producer rechecks the same authority at every publication.
    #[inline(never)]
    fn validate_management_waveforms(
        live: &crate::mt7925_driver::Live<'_, P>,
        interface: wireless_mt7925::status::Station,
        bssid: [u8; 6],
        basic: u8,
        proofs: &Proofs,
        permit: wireless_mt7925::regulatory::Permit,
    ) -> DResult<()> {
        let phy = wireless_mt7925::legacy::fixed_phy(basic).ok_or(dispatch::Error::PROTOCOL)?;
        // HE may use a wider primary-aligned waveform; the same native
        // width enumeration is used in the actual TX admission check.
        for channel in wireless_mt7925::tx_admission::fixed_geometries(permit.channel(), phy) {
            let native = live
                .context
                .permit(channel, permit.usage(), phy)
                .map_err(|_| dispatch::Error::PERMISSION)?;
            proofs
                .qualify_client(interface, bssid, native)
                .map_err(|_| dispatch::Error::PERMISSION)?;
        }
        Ok(())
    }

    #[inline(never)]
    fn driver_route(
        &self,
        live: &crate::mt7925_driver::Live<'_, P>,
        ticket: Ticket,
        number: Option<u8>,
    ) -> DResult<(
        wireless_mac80211::mlme::Work,
        wireless_mt7925::management_rx::Source,
        wireless_mt7925::control::PeerProgram,
    )> {
        let (work, binding) = self.core.live(self.wiphy, |frontend, registry| {
            (self.project)(frontend)?
                .data
                .driver_binding(registry, self.interface, ticket, number)
        })??;
        let source = binding.source();
        let link = source.link();
        if live.association.management_source(link) != Some(source) {
            return Err(dispatch::Error::STALE);
        }
        let program = live.stations.encode(|registry| {
            let record = registry
                .record(link.station)
                .map_err(|_| dispatch::Error::STALE)?;
            let program = record.peer_program().ok_or(dispatch::Error::STALE)?;
            if program.address != link.addresses.peer {
                return Err(dispatch::Error::STALE);
            }
            Ok(program)
        })?;
        Ok((work, source, program))
    }

    /// Execute MarkAuthenticated against the original live management
    /// WCID, then join the real firmware acknowledgement to that exact
    /// shared ticket. A retry of a completed physical step is idempotent.
    #[inline(never)]
    pub(crate) fn mark_authenticated(&self, ticket: Ticket) -> DResult<Effect> {
        use wireless_mac80211::mlme::Work;
        use wireless_mt7925::control::{self, StationState};
        let errno = |error: Error| dispatch::Error::platform(error.to_errno());
        self.port
            .with_live(|mut live| {
                let (work, source, program) = self.driver_route(&live, ticket, None)?;
                if work != Work::MarkAuthenticated(ticket) {
                    return Err(dispatch::Error::STALE);
                }
                let link = source.link();
                if program.state != StationState::Authenticated {
                    let mut bytes = [0; 64];
                    live.advance_peer(
                        link.station,
                        StationState::Authenticated,
                        None,
                        |registry, target, requests| {
                            let bss = registry
                                .tx_bss_ref(target.interface())?
                                .ok_or(control::Error::Target)?;
                            let mut sta = control::Sta::new(target, bss.selectors, &mut bytes)?;
                            sta.state(StationState::Authenticated, program.vht_opmode)?;
                            requests
                                .push(sta.finish()?, GFP_KERNEL)
                                .map_err(|_| control::Error::Storage)
                        },
                    )
                    .map_err(advance_error)?;
                }
                self.core.live(self.wiphy, |frontend, _| {
                    (self.project)(frontend)?.complete_connection(
                        self.interface,
                        ticket,
                        DriverCompletion::Authenticated(true),
                        crate::mt7925::monotonic_ms(),
                    )
                })?
            })
            .map_err(errno)?
    }

    /// Join standalone authentication to the association-specific
    /// preparation phase. The concrete Wyse profile has exactly one link;
    /// its existing acknowledged channel/WCID remains the original owner.
    /// No second peer or RF reservation is manufactured.
    #[inline(never)]
    pub(crate) fn prepare_association_transition(&self, ticket: Ticket) -> DResult<Effect> {
        use wireless_mac80211::mlme::Work;
        use wireless_mt7925::control::StationState;
        self.port
            .with_live(|live| {
                let (work, source, program) = self.driver_route(&live, ticket, None)?;
                if work != Work::PrepareAssociation(ticket)
                    || program.state != StationState::Authenticated
                    || source.link().id != 0
                {
                    return Err(dispatch::Error::STALE);
                }
                self.core.live(self.wiphy, |frontend, registry| {
                    let device = (self.project)(frontend)?;
                    let (work, binding) =
                        device
                            .data
                            .driver_binding(registry, self.interface, ticket, None)?;
                    if work != Work::PrepareAssociation(ticket) || binding.source() != source {
                        return Err(dispatch::Error::STALE);
                    }
                    let now = crate::mt7925::monotonic_ms();
                    let (proofs, permit) = {
                        let owner = device.data.station_mut(self.interface)?;
                        let connection = owner
                            .connection
                            .as_ref()
                            .ok_or(dispatch::Error::NOT_CONNECTED)?;
                        let request = owner
                            .native
                            .request(ticket.connection())
                            .ok_or(dispatch::Error::STALE)?;
                        if request.target.mld()
                            || request.target.mask() != 1
                            || connection.association().is_none()
                        {
                            return Err(dispatch::Error::UNSUPPORTED);
                        }
                        let prepared = owner.prepared.as_ref().ok_or(dispatch::Error::STALE)?;
                        (prepared.proofs.clone(), prepared.permit)
                    };
                    if !live.context.regulatory().current(permit) {
                        return Err(dispatch::Error::PERMISSION);
                    }
                    proofs
                        .validate(&mut device.data.rf.owner(), now)
                        .map_err(|_| dispatch::Error::PERMISSION)?;
                    device.complete_connection(
                        self.interface,
                        ticket,
                        DriverCompletion::AssociationPrepared(true),
                        now,
                    )
                })?
            })
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?
    }

    /// Execute the exact admitted association response against its original
    /// authenticated physical peer. Do not accept caller-constructed PHY
    /// or BASIC records. The final Installed acknowledgement remains separate.
    #[inline(never)]
    pub(crate) fn program_association(&self, routed: &Routed) -> DResult<()> {
        use wireless_mac80211::mlme::Work;
        use wireless_mt7925::control::StationState;
        let Work::InstallAssociation(ticket, accepted) = routed.effect().work else {
            return Err(dispatch::Error::STALE);
        };
        let route = routed.route();
        let number = route.binding.rx().id;
        if route.interface != self.interface
            || accepted.links
                & (1u16
                    .checked_shl(u32::from(number))
                    .ok_or(dispatch::Error::NO_LINK)?)
                == 0
        {
            return Err(dispatch::Error::STALE);
        }
        let errno = |error: Error| dispatch::Error::platform(error.to_errno());
        self.port
            .with_live(|mut live| {
                let (work, source, program) = self.driver_route(&live, ticket, Some(number))?;
                if work != routed.effect().work || source != route.binding.source() {
                    return Err(dispatch::Error::STALE);
                }
                let aid = accepted.aid.map_or(0, NonZeroU16::get);
                let installed = program.state == StationState::Associated;
                if installed && program.aid != aid {
                    return Err(dispatch::Error::STALE);
                }
                let permit = self.core.live(self.wiphy, |frontend, _| {
                    Ok::<_, dispatch::Error>(
                        (self.project)(frontend)?
                            .data
                            .station_mut(self.interface)?
                            .prepared
                            .as_ref()
                            .ok_or(dispatch::Error::STALE)?
                            .permit,
                    )
                })??;
                let mut config = self.core.live(self.wiphy, |frontend, _| {
                    (self.project)(frontend)?.association_configuration(
                        self.interface,
                        routed,
                        permit,
                        accepted,
                        crate::mt7925::monotonic_ms(),
                    )
                })??;
                let basic = wireless_mt7925::legacy::management_slot(
                    config.phy.peer().band,
                    config.phy.peer().basic_rates,
                )
                .ok_or(dispatch::Error::PROTOCOL)?;
                let proofs = self.core.live(self.wiphy, |frontend, _| {
                    let device = (self.project)(frontend)?;
                    let proofs = device
                        .data
                        .station_mut(self.interface)?
                        .prepared
                        .as_ref()
                        .ok_or(dispatch::Error::STALE)?
                        .proofs
                        .clone();
                    proofs
                        .validate(&mut device.data.rf.owner(), crate::mt7925::monotonic_ms())
                        .map_err(|_| dispatch::Error::PERMISSION)?;
                    Ok::<_, dispatch::Error>(proofs)
                })??;
                proofs.constrain_edca(&mut config.edca);
                config.edca.queues = config
                    .edca
                    .queues
                    .normalized()
                    .map_err(|_| dispatch::Error::PERMISSION)?;
                Self::validate_management_waveforms(
                    &live,
                    source.interface(),
                    config.address,
                    basic,
                    &proofs,
                    permit,
                )?;
                if !installed {
                    let mut buffers = KBox::new([[0u8; 256]; 3], GFP_KERNEL)
                        .map_err(|_| dispatch::Error::NO_MEMORY)?;
                    let [bss, sta, edca] = &mut *buffers;
                    live.advance_peer(
                        source.link().station,
                        StationState::Associated,
                        Some(permit),
                        |registry, target, requests| {
                            Self::encode_associated_bss(&config, registry, target, bss, requests)?;
                            Self::encode_associated_station(
                                &config, registry, target, aid, sta, requests,
                            )?;
                            Self::encode_contention(&config, registry, target, edca, requests)
                        },
                    )
                    .map_err(advance_error)?;
                }
                let joined = (|| {
                    live.stations.encode(|native| {
                        if native
                            .tx_bss_ref(source.interface())
                            .ok()
                            .flatten()
                            .and_then(|bss| bss.edca)
                            != Some(config.edca.queues)
                        {
                            return Err(dispatch::Error::STALE);
                        }
                        Ok(())
                    })?;
                    let descriptor =
                        Self::management_descriptor(&live, source.interface(), config.phy)?;
                    self.core
                        .live(self.wiphy, |frontend, registry| {
                            let device = (self.project)(frontend)?;
                            let (work, binding) = device.data.driver_binding(
                                registry,
                                self.interface,
                                ticket,
                                Some(number),
                            )?;
                            if work != routed.effect().work || binding.source() != source {
                                return Err(dispatch::Error::STALE);
                            }
                            proofs
                                .validate(
                                    &mut device.data.rf.owner(),
                                    crate::mt7925::monotonic_ms(),
                                )
                                .map_err(|_| dispatch::Error::PERMISSION)?;
                            let owner = device.data.station_mut(self.interface)?;
                            let prepared = owner.prepared.as_mut().ok_or(dispatch::Error::STALE)?;
                            if descriptor.basic_rate != basic
                                || !core::ptr::eq(&*prepared.proofs, &*proofs)
                            {
                                return Err(dispatch::Error::STALE);
                            }
                            prepared.phy = config.phy;
                            prepared.edca = config.edca;
                            prepared.descriptor = descriptor;
                            device.data.install_client_queues(
                                registry,
                                self.interface,
                                ticket,
                                source,
                                crate::mt7925::monotonic_ms(),
                            )
                        })
                        .and_then(|result| result)
                })();
                if joined.is_err() {
                    live.interface_fault(EIO);
                }
                joined
            })
            .map_err(errno)?
    }

    #[inline(never)]
    fn encode_associated_bss<'a>(
        config: &wireless_mt7925::control::InitialPeer,
        registry: &wireless_mt7925::station::Registry,
        target: wireless_mt7925::station::Target,
        bytes: &'a mut [u8],
        requests: &mut KVVec<wireless_mt7925::control::Request<'a>>,
    ) -> core::result::Result<(), wireless_mt7925::control::Error> {
        requests
            .push(config.associated_bss(registry, target, bytes)?, GFP_KERNEL)
            .map_err(|_| wireless_mt7925::control::Error::Storage)
    }

    #[inline(never)]
    fn encode_associated_station<'a>(
        config: &wireless_mt7925::control::InitialPeer,
        registry: &wireless_mt7925::station::Registry,
        target: wireless_mt7925::station::Target,
        aid: u16,
        bytes: &'a mut [u8],
        requests: &mut KVVec<wireless_mt7925::control::Request<'a>>,
    ) -> core::result::Result<(), wireless_mt7925::control::Error> {
        requests
            .push(
                config.associated_station(registry, target, aid, bytes)?,
                GFP_KERNEL,
            )
            .map_err(|_| wireless_mt7925::control::Error::Storage)
    }

    #[inline(never)]
    fn encode_contention<'a>(
        config: &wireless_mt7925::control::InitialPeer,
        registry: &wireless_mt7925::station::Registry,
        target: wireless_mt7925::station::Target,
        bytes: &'a mut [u8],
        requests: &mut KVVec<wireless_mt7925::control::Request<'a>>,
    ) -> core::result::Result<(), wireless_mt7925::control::Error> {
        requests
            .push(config.contention(registry, target, bytes)?, GFP_KERNEL)
            .map_err(|_| wireless_mt7925::control::Error::Storage)
    }

    /// Apply the host-controlled port to the original associated WCIDs,
    /// then acknowledge the exact MLME work while the producer gate still
    /// excludes concurrent native data capture and doorbell admission.
    #[inline(never)]
    pub(crate) fn join_data_policy(&self, ticket: Ticket) -> DResult<Effect> {
        self.run_data_transition(Ok(ticket))
    }

    #[inline(never)]
    fn run_data_transition(
        &self,
        transition: core::result::Result<Ticket, PortRequest>,
    ) -> DResult<Effect> {
        let mut links =
            KVVec::with_capacity(wireless_mac80211::mlme::topology::LINK_COUNT, GFP_KERNEL)
                .map_err(|_| dispatch::Error::NO_MEMORY)?;
        self.port
            .with_live(|mut live| {
                let mut fault = false;
                let result = live.stations.serialize_tx(|| {
                    live.association.with_producer(|producer| {
                        self.core.live(self.wiphy, |frontend, registry| {
                            let device = (self.project)(frontend)?;
                            let now = crate::mt7925::monotonic_ms();
                            match transition {
                                Ok(ticket) => {
                                    let installing = matches!(
                                        device
                                            .data
                                            .station_mut(self.interface)?
                                            .native
                                            .driver_work(ticket),
                                        Ok(wireless_mac80211::mlme::Work::InstallAssociation(..))
                                    );
                                    let mut applied = false;
                                    let result = self.apply_data_transition(
                                        device,
                                        registry,
                                        &producer,
                                        ticket,
                                        &mut links,
                                        now,
                                        &mut applied,
                                    );
                                    let result = result.and_then(|effect| {
                                        if installing {
                                            self.activate_host(
                                                device,
                                                registry,
                                                live.stations,
                                                &producer,
                                                ticket,
                                                now,
                                            )?;
                                        }
                                        Ok(effect)
                                    });
                                    fault = applied && result.is_err();
                                    result
                                }
                                Err(request) => self.apply_port_command(
                                    device, registry, &producer, request, &mut links, now,
                                    &mut fault,
                                ),
                            }
                        })?
                    })
                });
                if fault {
                    live.interface_fault(kernel::error::code::EIO);
                }
                result
            })
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?
    }

    /// Join the original endpoint after the acknowledged native association.
    /// Keep qualification out of the general MLME completion stack frame.
    #[inline(never)]
    fn activate_host(
        &self,
        device: &mut Device<P, I, F, G, S>,
        registry: &Registry<'_, I>,
        stations: &crate::mt7925_station::Stations<Account, P::Status>,
        producer: &crate::mt7925_association::Producer<'_, Account, P::Status, P::Receive>,
        ticket: Ticket,
        now: u64,
    ) -> DResult<()> {
        let connection = ticket.connection();
        let primary = device.data.activation_primary(self.interface, connection)?;
        producer.with_tx(|peer| {
            stations.encode(|native| {
                let route = wireless_mt7925::tx_admission::InterfaceRoute::new(native, primary)
                    .map_err(|_| dispatch::Error::STALE)?;
                device.data.qualify_activation(
                    registry,
                    self.interface,
                    connection,
                    route,
                    now,
                    |link| {
                        route.check(native, link.station).is_ok()
                            && matches!(
                                peer(link.station),
                                Some(wireless_mt7925::tx_admission::OwnerContext::Peer(context))
                                    if context.link == link
                            )
                    },
                )?;
                let endpoint = device
                    .endpoint(self.interface)
                    .ok_or(dispatch::Error::STALE)?;
                endpoint.activate(route, |activation| {
                    device
                        .data
                        .activate(registry, self.interface, connection, activation)
                })?;
                Ok(())
            })
        })
    }

    /// Execute a userspace port command under the existing producer/Core
    /// guards. Its effect is retained rather than returned to the caller.
    #[inline(never)]
    fn apply_port_command(
        &self,
        device: &mut Device<P, I, F, G, S>,
        registry: &Registry<'_, I>,
        producer: &crate::mt7925_association::Producer<'_, Account, P::Status, P::Receive>,
        request: PortRequest,
        links: &mut KVVec<(
            wireless_mt7925::rx_admission::Link,
            wireless_mt7925::rx_admission::Policy,
        )>,
        now: u64,
        fault: &mut bool,
    ) -> DResult<Effect> {
        let effect = device
            .data
            .request_port(registry, self.interface, request, now)?;
        let ticket = match effect.work {
            wireless_mac80211::mlme::Work::SetPort(ticket, _) => ticket,
            wireless_mac80211::mlme::Work::None if effect == Effect::NONE => return Ok(effect),
            _ => {
                *fault = true;
                return Err(dispatch::Error::PROTOCOL);
            }
        };
        let mut applied = false;
        let effect = match self.apply_data_transition(
            device,
            registry,
            producer,
            ticket,
            links,
            now,
            &mut applied,
        ) {
            Ok(effect) => effect,
            Err(error) => {
                // Join failure and retain its drain; a failed command must
                // not strand an unowned MLME ticket.
                *fault = true;
                let effect = device.complete_connection(
                    self.interface,
                    ticket,
                    DriverCompletion::Port(false),
                    now,
                )?;
                device
                    .data
                    .retain_management_effect(self.interface, effect)?;
                return Err(error);
            }
        };
        device.data.station_mut(self.interface)?.port_opened_at = request.open.then_some(now);
        if let Err(error) = device.data.retain_management_effect(self.interface, effect) {
            *fault = true;
            return Err(error);
        }
        Ok(Effect::NONE)
    }

    /// Commit the actual native link policy and join the same MLME ticket
    /// under the existing producer/Core guards. Keep the comparatively
    /// large general completion value local to this operation.
    #[inline(never)]
    fn apply_data_transition(
        &self,
        device: &mut Device<P, I, F, G, S>,
        registry: &Registry<'_, I>,
        producer: &crate::mt7925_association::Producer<'_, Account, P::Status, P::Receive>,
        ticket: Ticket,
        links: &mut KVVec<(
            wireless_mt7925::rx_admission::Link,
            wireless_mt7925::rx_admission::Policy,
        )>,
        now: u64,
        applied: &mut bool,
    ) -> DResult<Effect> {
        let completion =
            device
                .data
                .data_transition(registry, self.interface, ticket, links, now)?;
        let peer = device.data.station_mut(self.interface)?.peer_mut()?;
        let authorized = links
            .iter()
            .any(|(_, policy)| policy.admission == wireless_mac80211::mlme::Admission::Data);
        if authorized || matches!(completion, DriverCompletion::Installed(true)) {
            producer
                .refresh_tx_keys(peer)
                .map_err(|error| advance_error(error.into()))?;
        }
        if authorized
            && peer.policy().protected_data
            && !(0..4).any(|index| {
                wireless_mac80211::runtime::tx::key::KeyAuthority::epoch(peer.keys(), index)
                    .is_some()
            })
        {
            return Err(dispatch::Error::PERMISSION);
        }
        producer
            .data_policy(links)
            .map_err(|error| advance_error(error.into()))?;
        *applied = true;
        device.complete_connection(self.interface, ticket, completion, now)
    }

    /// Execute an accepted userspace port command against the same
    /// association, retaining its exact notification or failure effect.
    pub(crate) fn request_port(&self, request: PortRequest) -> DResult<()> {
        self.run_data_transition(Err(request)).map(|_| ())
    }

    /// Run one originating BA effect on the existing management executor.
    /// Port serializes firmware operations, and Core is released before
    /// entering either the MCU or management TX transport.
    #[inline(never)]
    pub(crate) fn advance_tx_ba(&self) -> DResult<()> {
        let reply = self
            .port
            .with_live(|mut live| {
                let step = self.core.live(self.wiphy, |frontend, _| {
                    (self.project)(frontend)?
                        .data
                        .advance_tx_ba(self.interface, crate::mt7925::monotonic_ms())
                })??;
                match step {
                    originator::Step::Idle => Ok::<_, dispatch::Error>(None),
                    originator::Step::Program(command) => {
                        self.program_tx_ba(&mut live, command)?;
                        Ok(None)
                    }
                    originator::Step::Send(reply) => Ok(Some(reply)),
                }
            })
            .map_err(platform)??;
        if let Some(reply) = reply {
            let guard = reply.guard();
            let mut action = Some(reply);
            let submitted = self.submit_ba(&mut action);
            self.core.live(self.wiphy, |frontend, _| {
                (self.project)(frontend)?.data.tx_ba_submitted(
                    self.interface,
                    guard,
                    submitted.is_ok() && action.is_none(),
                    crate::mt7925::monotonic_ms(),
                )
            })??;
            if matches!(guard, ba::Guard::Delete(_)) {
                submitted?;
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn program_tx_ba(
        &self,
        live: &mut crate::mt7925_driver::Live<'_, P>,
        program: originator::Program,
    ) -> DResult<()> {
        let apply = |command| {
            live.stations.program_ba(
                live.context,
                live.engine,
                program.id.domain(),
                command,
                &[program.link],
            )
        };
        let result = apply(program.command);
        if let Err(error) = result.as_ref() {
            pr_warn!("mt7925 TX BA programming failed: {:?}\n", error);
            // A failed setup may still have reached firmware. No data may
            // resume until a real disable for this WCID has been acknowledged.
            if !program.command.enabled
                || apply(wireless_mt7925::control::BlockAck {
                    enabled: false,
                    ..program.command
                })
                .is_err()
            {
                live.interface_fault(EIO);
                return Err(dispatch::Error::PROTOCOL);
            }
        }
        let joined = self
            .core
            .terminal(self.wiphy, |frontend, _| {
                (self.project)(frontend)?.data.tx_ba_programmed(
                    self.interface,
                    program,
                    result.is_ok(),
                    crate::mt7925::monotonic_ms(),
                )
            })
            .and_then(|result| result);
        if joined.is_err() {
            live.interface_fault(EIO);
        }
        joined
    }

    /// Encode the actual retained authentication request into its final
    /// CPU skb. The allocation happens outside Core; recheck the original
    /// transmission before writing it.
    #[inline(never)]
    pub(crate) fn prepare_authentication(&self, ticket: Ticket) -> DResult<PreparedManagement> {
        let length = self.core.live(self.wiphy, |frontend, _| {
            (self.project)(frontend)?
                .with_authentication_tx(self.interface, ticket, |plan| plan.length())
        })??;
        self.prepare(ticket, length, |device, output| {
            device.with_authentication_tx(self.interface, ticket, |plan| {
                let written = plan.write(output)?;
                if written.len() != length {
                    return Err(dispatch::Error::STALE);
                }
                Ok(())
            })
        })
    }

    /// Prepare the original association transmission, using the one
    /// retained BSS and boot hardware profile. No caller-supplied frame or
    /// capability blob can bypass the actual negotiation.
    #[inline(never)]
    pub(crate) fn prepare_association(&self, ticket: Ticket) -> DResult<PreparedManagement> {
        let extent = self.core.live(self.wiphy, |frontend, _| {
            (self.project)(frontend)?.association_extent(self.interface, ticket)
        })??;
        let errno = |_| dispatch::Error::NO_MEMORY;
        let mut bytes = KVVec::with_capacity(extent, GFP_KERNEL).map_err(errno)?;
        bytes.resize(extent, 0, GFP_KERNEL).map_err(errno)?;
        let mut offer = KBox::new(None, GFP_KERNEL).map_err(errno)?;
        let draft = self.core.live(self.wiphy, |frontend, _| {
            (self.project)(frontend)?.build_association(
                self.interface,
                ticket,
                &mut offer,
                bytes.as_mut_slice(),
                crate::mt7925::monotonic_ms(),
            )
        })??;
        let qualified = wire::AssocRequest {
            capability: draft.capability,
            listen_interval: 5, // same fixed non-power-save policy as mac80211 default
            previous_ap: draft.previous,
            ies: &bytes[..draft.length],
        };
        let length = (if qualified.previous_ap.is_some() {
            34usize
        } else {
            28usize
        })
        .checked_add(qualified.ies.len())
        .ok_or(dispatch::Error::MESSAGE_SIZE)?;
        let offer = offer.as_ref().ok_or(dispatch::Error::STALE)?;
        let prepared = self.prepare(ticket, length, |device, output| {
            if device.encode_association(
                self.interface,
                ticket,
                qualified,
                offer,
                draft.protection,
                output,
            )? != length
            {
                return Err(dispatch::Error::STALE);
            }
            Ok(())
        })?;
        bytes.truncate(draft.length);
        self.core.live(self.wiphy, |frontend, _| {
            let owner = (self.project)(frontend)?.data.station_mut(self.interface)?;
            if !matches!(
                owner.native.transmission(ticket),
                Ok(wireless_mac80211::mlme::Transmission::Association { .. })
            ) {
                return Err(dispatch::Error::STALE);
            }
            // Association retries have no on-wire request serial. Keep
            // the first actual encoded IE stream immutable so a delayed
            // response cannot be reported against a different retry.
            if let Some(original) = &owner.association_ies {
                if original.as_slice() != bytes.as_slice() {
                    return Err(dispatch::Error::STALE);
                }
            } else {
                owner.association_ies = Some(bytes);
            }
            Ok(())
        })??;
        Ok(prepared)
    }

    fn prepare(
        &self,
        ticket: Ticket,
        length: usize,
        encode: impl FnOnce(&mut Device<P, I, F, G, S>, &mut [u8]) -> DResult<()>,
    ) -> DResult<PreparedManagement> {
        let extent = u16::try_from(length)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or(dispatch::Error::MESSAGE_SIZE)?;
        let packet = CpuPacket::prepare(extent, |output| {
            self.core
                .live(self.wiphy, |frontend, _| {
                    encode((self.project)(frontend)?, output)
                })
                .and_then(core::convert::identity)
                .map_err(|error| Error::from_errno(error.linux()))
        })
        .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        Ok(PreparedManagement { ticket, packet })
    }

    /// Submit the exact prepared frame. Rejection before reservation
    /// preserves the caller's slot; after transfer, even a failed stage
    /// joins the original packet via the real terminal ingress.
    /// No positive TX result is inferred from this return value.
    #[inline(never)]
    pub(crate) fn submit(&self, frame: &mut Option<PreparedManagement>) -> DResult<()> {
        let PreparedManagement { ticket, packet } = frame.take().ok_or(dispatch::Error::INVALID)?;
        let mut packet = Some(packet);
        let result = self.submit_frame(ManagementRequest::Mlme { ticket }, &mut packet);
        if let Some(packet) = packet {
            *frame = Some(PreparedManagement { ticket, packet });
        }
        result
    }

    /// Send an original recipient BA response through the actual native
    /// queue. Before ownership transfer, failure retains the original
    /// response for retry. A transferred packet is joined only through
    /// the original terminal inbox, including never-visible cancellation.
    #[inline(never)]
    pub(crate) fn submit_ba(&self, reply: &mut Option<ba::ActionTx>) -> DResult<()> {
        let original = reply.as_ref().ok_or(dispatch::Error::INVALID)?;
        if original.route.interface != self.interface {
            return Err(dispatch::Error::STALE);
        }
        let length = NonZeroU16::new(
            u16::try_from(24 + original.bytes().len())
                .map_err(|_| dispatch::Error::MESSAGE_SIZE)?,
        )
        .ok_or(dispatch::Error::MESSAGE_SIZE)?;
        let packet = CpuPacket::prepare(length, |output| {
            original
                .write_frame(output)
                .map_err(|error| Error::from_errno(error.linux()))
        })
        .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        let mut frame = Some(packet);
        let result = self.submit_frame(ManagementRequest::Ba(original), &mut frame);
        if frame.is_none() {
            *reply = None;
        }
        result
    }

    /// Join the original endpoint outside both native serialization gates.
    /// The retained shared activation identifies the old host association
    /// even when the Linux endpoint has already begun administrative close.
    #[inline(never)]
    fn join_host_close(&self, connection: wireless_mac80211::mlme::ConnectionId) -> DResult<()> {
        let (endpoint, activation) = self.core.terminal(self.wiphy, |frontend, _| {
            let device = (self.project)(frontend)?;
            if device.data.epoch() != self.port.epoch() {
                return Err(dispatch::Error::STALE);
            }
            let activation = device.data.host_close_target(self.interface, connection)?;
            let endpoint = device
                .retirement_endpoint(self.interface)
                .ok_or(dispatch::Error::STALE)?;
            Ok::<_, dispatch::Error>((endpoint, activation))
        })??;
        let receipt = endpoint.join_association_close(activation)?;
        self.core.terminal(self.wiphy, |frontend, _| {
            let device = (self.project)(frontend)?;
            if device.data.epoch() != self.port.epoch()
                || device
                    .retirement_endpoint(self.interface)
                    .is_none_or(|current| !core::ptr::eq(&*current, &*endpoint))
            {
                return Err(dispatch::Error::STALE);
            }
            device
                .data
                .join_host_close(self.interface, connection, receipt)
        })?
    }

    /// Close ordinary data first, submit at most one terminal packet and
    /// park the original effect until physical completion. A joined TX
    /// cannot authorize WCID reuse: the separate fence is still required.
    #[inline(never)]
    pub(crate) fn terminate(&self, ticket: Ticket) -> DResult<Effect> {
        let transmit = self.core.terminal(self.wiphy, |frontend, _| {
            (self.project)(frontend)?.data.begin_termination(
                self.interface,
                ticket,
                crate::mt7925::monotonic_ms(),
            )
        })??;
        if !transmit {
            return self.drain(ticket);
        }
        self.join_host_close(ticket.connection())?;
        let progress = self.core.terminal(self.wiphy, |frontend, _| {
            (self.project)(frontend)?
                .data
                .termination_progress(self.interface, ticket)
        })??;
        match progress {
            TerminationProgress::Pending => Ok(Effect::NONE),
            TerminationProgress::Submit => match self.submit_termination(ticket) {
                Ok(()) => Ok(Effect::NONE),
                // The original wait was armed under Core before the
                // capacity check, so a concurrent completion cannot be lost.
                Err(dispatch::Error::BUSY) => Ok(Effect::NONE),
                Err(dispatch::Error::STALE) => {
                    // STALE before physical staging can be the expected
                    // supersession of the exact drain by RF loss/expiry.
                    // Ambiguous publication always returns PROTOCOL.
                    let permitted = self.core.terminal(self.wiphy, |frontend, _| {
                        (self.project)(frontend)?
                            .data
                            .terminal_tx_permitted(self.interface, ticket)
                    })??;
                    if permitted {
                        Err(dispatch::Error::STALE)
                    } else {
                        self.drain(ticket)
                    }
                }
                Err(error) => Err(error),
            },
            TerminationProgress::Joined => self.drain_exposed(ticket),
            TerminationProgress::Drain => self.drain(ticket),
        }
    }

    /// Submit the exact terminal management frame on the original native
    /// TX path. Completion is retained by the station slot, not reported
    /// as a connection drain or a physical event fence.
    #[inline(never)]
    pub(crate) fn submit_termination(&self, ticket: Ticket) -> DResult<()> {
        self.submit_frame(ManagementRequest::Termination { ticket }, &mut None)
    }

    #[inline(never)]
    fn reserve_terminal_frame(
        &self,
        live: &crate::mt7925_driver::Live<'_, P>,
        ticket: Ticket,
        storage: &mut Option<PacketStorage<Account>>,
    ) -> DResult<crate::mt7925_mac::Packet<Account>> {
        let (binding, pmf) = self.core.live(self.wiphy, |frontend, registry| {
            (self.project)(frontend)?
                .data
                .termination_plan(registry, self.interface, ticket)
        })??;
        let key = live
            .association
            .termination_key(binding.source(), pmf)
            .map_err(platform)?;
        let (receipt, extent) = self.core.live(self.wiphy, |frontend, _| {
            let owner = (self.project)(frontend)?.data.station_mut(self.interface)?;
            let receipt = management_tx::Receipt::termination(binding, &owner.native, ticket, key)
                .map_err(management_tx_error)?;
            let extent = management_tx::Receipt::termination_extent(owner.termination_ies(ticket)?)
                .map_err(management_tx_error)?;
            Ok::<_, dispatch::Error>((receipt, extent))
        })??;
        let mut frame = Some(
            self.prepare(ticket, usize::from(extent), |device, output| {
                let owner = device.data.station_mut(self.interface)?;
                receipt
                    .check(binding, &owner.native)
                    .map_err(management_tx_error)?;
                receipt
                    .write_termination(owner.termination_ies(ticket)?, output)
                    .map_err(management_tx_error)
            })?
            .packet,
        );
        self.core.live(self.wiphy, |frontend, registry| {
            (self.project)(frontend)?.data.reserve_termination(
                registry,
                self.interface,
                ticket,
                pmf,
                receipt,
                &mut frame,
                storage,
            )
        })?
    }

    #[inline(never)]
    fn submit_frame(
        &self,
        request: ManagementRequest<'_>,
        frame: &mut Option<CpuPacket>,
    ) -> DResult<()> {
        let errno = |error: Error| dispatch::Error::platform(error.to_errno());
        let mut storage = Some(PacketStorage::allocate().map_err(errno)?);
        self.port
            .with_live(|live| {
                match live.netdev_capacity() {
                    Ok(0) => return Err(dispatch::Error::BUSY),
                    Ok(_) => {}
                    Err(error) => {
                        if error == EIO {
                            live.netdev_fault();
                        }
                        return Err(errno(error));
                    }
                }
                if let ManagementRequest::Ba(reply) = &request {
                    let current = match reply.guard() {
                        ba::Guard::None | ba::Guard::Request(_) | ba::Guard::Delete(_) => true,
                        ba::Guard::Active(ticket) => live
                            .association
                            .active_ba(ticket.peer(), ticket.tid())
                            .is_some_and(|(active, _)| active == ticket),
                        ba::Guard::Retired(ticket) => {
                            live.association.retired_ba(ticket.peer(), ticket.tid()) == Some(ticket)
                        }
                    };
                    if !current {
                        return Err(dispatch::Error::STALE);
                    }
                }
                let packet = if let ManagementRequest::Termination { ticket } = request {
                    self.reserve_terminal_frame(&live, ticket, &mut storage)?
                } else {
                    self.core.live(self.wiphy, |frontend, registry| {
                        let device = (self.project)(frontend)?;
                        if device.data.epoch() != self.port.epoch() {
                            return Err(dispatch::Error::STALE);
                        }
                        match &request {
                            ManagementRequest::Mlme { ticket } => device.data.reserve_management(
                                registry,
                                self.interface,
                                *ticket,
                                frame,
                                &mut storage,
                            ),
                            ManagementRequest::Ba(reply) => {
                                device.data.reserve_ba(registry, reply, frame, &mut storage)
                            }
                            ManagementRequest::Termination { .. } => Err(dispatch::Error::PROTOCOL),
                        }
                    })??
                };
                let Some(receipt) = packet.account.management() else {
                    terminal::Deferred::enqueue(&self.terminal, Pending::never_visible(packet));
                    live.netdev_fault();
                    return Err(dispatch::Error::PROTOCOL);
                };
                if let Err(failure) = scheduled::stage_management(&live, packet) {
                    if let Some(packet) = failure.packet {
                        terminal::Deferred::enqueue(&self.terminal, Pending::never_visible(packet));
                        return Ok(());
                    }
                    return Err(dispatch::Error::PROTOCOL);
                }
                let published = live.with_tx_publication(|producer| {
                    if let ManagementRequest::Ba(reply) = &request {
                        producer
                            .check_ba(reply)
                            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
                    }
                    self.core.live(self.wiphy, |frontend, registry| {
                        let device = (self.project)(frontend).map_err(|error| {
                            wireless_mt7925::tx::Error::Publication(Error::from_errno(
                                error.linux(),
                            ))
                        })?;
                        if let ManagementRequest::Ba(reply) = &request {
                            device.data.check_ba_action(reply).map_err(|error| {
                                wireless_mt7925::tx::Error::Publication(Error::from_errno(
                                    error.linux(),
                                ))
                            })?;
                        }
                        device.data.publish_management::<P>(
                            registry,
                            producer,
                            receipt,
                            crate::mt7925::monotonic_ms(),
                        )
                    })
                });
                match published {
                    Ok(Ok(1)) => Ok(()),
                    Ok(Ok(n)) if n != 0 => {
                        live.netdev_fault();
                        Err(dispatch::Error::PROTOCOL)
                    }
                    _ => match live.cancel_tx() {
                        Ok(Some(packet)) if packet.account.management() == Some(receipt) => {
                            terminal::Deferred::enqueue(
                                &self.terminal,
                                Pending::never_visible(packet),
                            );
                            Ok(())
                        }
                        Ok(Some(packet)) => {
                            terminal::Deferred::enqueue(
                                &self.terminal,
                                Pending::never_visible(packet),
                            );
                            live.netdev_fault();
                            Err(dispatch::Error::PROTOCOL)
                        }
                        _ => {
                            // Ambiguous producer write retains the mapped
                            // owner through recovery, not a second retry.
                            live.netdev_fault();
                            Err(dispatch::Error::PROTOCOL)
                        }
                    },
                }
            })
            .map_err(errno)?
    }
}
