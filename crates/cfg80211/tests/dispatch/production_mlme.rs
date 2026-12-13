// SPDX-License-Identifier: GPL-2.0-only
//! Production dispatch into the original native split SME and BSS hold.
use super::*;
use wireless_cfg80211::{
    dispatch::DiscoveryNetdev,
    inventory::Activation,
    runtime::{
        connection::{Authentication, Connection, Decode, Retired, Selection, Transport},
        production::{
            Accepted, Control, DeviceSlot, Frontend as NativeFrontend, Input, Reservation,
            Response, Router, WiphyReport, WorkSlot,
        },
    },
};
use wireless_mac80211::mlme::{self, AuthOwner, Work, policy::Algorithm};

type Cache = bss::Cache<Vec<u8>, Vec<bss::Slot<Vec<u8>>>>;

#[derive(Debug)]
struct Device {
    native: Option<mlme::Station>,
    cache: Option<Cache>,
    bss: Option<bss::Id>,
    activation: Option<Activation>,
    connection: Option<Connection<Vec<u8>>>,
    pending: dispatch::Result<Work>,
    closed: bool,
}
impl Device {
    const fn new() -> Self {
        Self {
            native: None,
            cache: None,
            bss: None,
            activation: None,
            connection: None,
            pending: Ok(Work::None),
            closed: false,
        }
    }

    fn install(&mut self, target: Target) -> TestResult {
        let mut cache = checked(Cache::new(
            target.id().wiphy(),
            (0..3).map(|_| bss::Slot::empty()).collect(),
        ))?;
        // A stronger different BSSID and a stronger record on the wrong
        // frequency must not be substituted for the exact auth target.
        checked(cache.inform(
            advertisement([2, 0, 0, 0, 0, 3], b"test", false)?,
            meta(0, -1000),
        ))?;
        checked(cache.inform(
            advertisement(PEER, b"test", false)?,
            bss::Metadata {
                frequency_khz: 5_180_000,
                ..meta(0, -500)
            },
        ))?;
        self.bss =
            Some(checked(cache.inform(advertisement(PEER, b"test", false)?, meta(0, -5000)))?.id);
        self.cache = Some(cache);
        self.native = Some(native_station(target)?);
        self.activation = target.activation;
        Ok(())
    }

    fn qualified() -> Limits<'static> {
        Limits {
            auth_mask: 1 << 4,
            ciphers: &CIPHERS,
            akms: &AKMS,
            ..Limits::default()
        }
    }

    fn drained_connection(
        &mut self,
        reg: &mut Registry<'_, Profile<'static>>,
    ) -> TestResult<Vec<u8>> {
        let Work::Drain(ticket, _) = checked(self.pending)? else {
            return Err("missing native drain".into());
        };
        let native = self.native.as_mut().ok_or("station")?;
        let retired = checked(Connection::drained(&mut self.connection, native, ticket, 2))?;
        let cache = self.cache.as_mut().ok_or("cache")?;
        // The scan producer/cache may close before the MLME owner joins.
        // Drain all unheld frames but keep the exact association record.
        cache.close();
        while cache.drain().is_some() {}
        assert!(!cache.drained());
        assert!(cache.view(retired.bss.id(), 100_000).is_some());
        // A failed attempt at release must preserve the entire receipt
        // and not consume the original secure request allocation.
        let mut wrong = checked(Cache::new(
            retired.bss.id().wiphy(),
            vec![bss::Slot::empty()],
        ))?;
        let mut retained = Some(retired);
        assert!(matches!(
            Retired::release_bss(&mut retained, &mut wrong),
            Err(Error::STALE)
        ));
        assert!(retained.is_some());
        let retired = checked(Retired::release_bss(&mut retained, cache))?;
        assert!(retained.is_none());
        assert!(cache.drain().is_some());
        assert!(cache.drained());
        assert!(native.current().is_none());
        assert!(self.closed);
        let activation = self.activation.take().ok_or("activation")?;
        checked(reg.stopped_drained(activation))?;
        checked(reg.retire_interface_drained(activation.interface()))?;
        Ok(retired.primary.into_buffer())
    }
}
impl Policy for Device {
    fn discovery_netdev(&self, _: NonZeroU64, _: NonZeroU32) -> DiscoveryNetdev {
        DiscoveryNetdev::Missing
    }
    fn supports(&self, _: Option<WiphyId>, command: u8) -> bool {
        command == u::NL80211_CMD_AUTHENTICATE
    }
    fn limits(&self, _: WiphyId) -> Limits<'_> {
        Self::qualified()
    }
    fn interface_state(&self, _: InterfaceId) -> InterfaceState {
        InterfaceState::default()
    }
    fn ap_state(&self, _: Target, _: LinkTarget) -> ApState {
        ApState::Idle
    }
    fn scan_busy(&self, _: WiphyId) -> bool {
        false
    }
    fn scan_channel(&self, _: InterfaceId, _: u32) -> ScanChannel {
        ScanChannel::Disabled
    }
    fn scan_frequencies(&self, _: WiphyId) -> impl Iterator<Item = u32> + '_ {
        core::iter::empty()
    }
}
impl Control<Profile<'static>, Vec<u8>> for Device {
    type Work = Work;
    type Completion = Work;

    fn reserve(
        &mut self,
        reg: &mut Registry<'_, Profile<'static>>,
        mut reservation: Reservation<'_, '_, Vec<u8>>,
    ) -> dispatch::Result<Accepted<Work>> {
        if self.connection.is_some() {
            return Err(Error::BUSY);
        }
        let native = self.native.as_mut().ok_or(Error::NO_DEVICE)?;
        let cache = self.cache.as_mut().ok_or(Error::NO_DEVICE)?;
        let mut selection = Selection {
            bss: None,
            topology: station_topology().map_err(|_| Error::INVALID)?,
            peer: NS,
            authentication: Authentication {
                algorithm: 4,
                owner: AuthOwner::External(Algorithm::SAE),
            },
        };
        let mut request = Some(reservation.connection_request()?);
        let result = (|| {
            let original = request.as_ref().ok_or(Error::INVALID)?;
            let mut decode = Decode {
                limits: Self::qualified(),
                index: reservation.index,
            };
            assert!(matches!(
                original.select_bss(cache, &mut decode, 0, |_, _| None::<()>),
                Err(Error::NO_ENTRY)
            ));
            let (hold, ()) = original.select_bss(cache, &mut decode, 0, |_, _| Some(()))?;
            assert_eq!(Some(hold.id()), self.bss);
            selection.bss = Some(hold);
            Connection::begin(
                reg,
                cache,
                native,
                &mut request,
                &mut selection,
                &mut Decode {
                    limits: Self::qualified(),
                    index: reservation.index,
                },
                0,
            )
        })();
        match result {
            Ok((connection, effect)) => {
                self.connection = Some(connection);
                Ok(Accepted::Execute(effect.work))
            }
            Err(error) => {
                if let Some(hold) = selection.bss.take() {
                    cache.release(hold).map_err(|(e, _)| e)?;
                }
                if let Some(request) = request {
                    reservation
                        .restore_buffer(request.into_buffer())
                        .map_err(|(e, _)| e)?;
                }
                Err(error)
            }
        }
    }

    fn complete(
        &mut self,
        _: &mut Registry<'_, Profile<'static>>,
        work: Work,
        _: replies::Encoding<'_>,
    ) -> dispatch::Result<Response> {
        // This is the simulated driver's submission receipt, not a radio ACK.
        if !matches!(work, Work::Prepare(_)) {
            return Err(Error::INVALID);
        }
        Ok(Response::Ack)
    }

    fn socket_closed(&mut self, _: &mut Registry<'_, Profile<'static>>, socket: Socket) {
        if let (Some(connection), Some(native)) = (&mut self.connection, &mut self.native) {
            self.pending = connection
                .socket_closed(native, socket, 1)
                .map(|effect| effect.work);
        }
    }
}
impl NativeFrontend<Profile<'static>, Vec<u8>> for Device {
    fn with_wiphy_report<R>(
        &self,
        consume: impl FnOnce(WiphyReport<'_>) -> dispatch::Result<R>,
    ) -> dispatch::Result<R> {
        consume(WiphyReport { bands: &[] })
    }
    fn interface_report(
        &self,
        _: wireless_cfg80211::inventory::InterfaceView,
        _: u32,
    ) -> dispatch::Result<replies::Interface<'_>> {
        Err(Error::UNSUPPORTED)
    }
    fn scan_generation(&self) -> Option<u32> {
        None
    }
    fn next_bss(
        &self,
        _: wireless_cfg80211::inventory::InterfaceView,
        _: Option<bss::Id>,
        _: u64,
    ) -> dispatch::Result<Option<replies::ScanResult<'_>>> {
        Err(Error::UNSUPPORTED)
    }
    fn close(&mut self, registry: &mut Registry<'_, Profile<'static>>, _: WiphyId) {
        self.closed = self
            .activation
            .is_some_and(|active| registry.close_interface(active.interface()).is_ok());
    }
    fn drained(&self) -> bool {
        self.connection.is_none() && self.activation.is_none()
    }
}
type Routing = Router<
    Device,
    wireless_cfg80211::runtime::production::NoGlobal,
    Vec<DeviceSlot<Device>>,
    Vec<WorkSlot>,
>;

fn register(reg: &mut Registry<'_, Profile<'static>>, router: &mut Routing) -> TestResult<WiphyId> {
    let id = checked(router.reserve(reg, NS, PROFILE, Device::new()))?;
    checked(router.publish(reg, id))?;
    let iface = checked(reg.reserve_interface(
        id,
        InterfaceRegistration {
            role: Role::Station,
            address: MAC,
            radio: NS,
        },
    ))?;
    checked(reg.bind_ifindex(NS, iface, NonZeroU32::MIN))?;
    checked(reg.publish_interface(iface))?;
    let active = checked(reg.start(iface))?;
    checked(reg.publish_start(active))?;
    let target = Target {
        interface: checked(reg.resolve(
            NS,
            Selector {
                wdev: Some(iface.wire().get()),
                ..Selector::default()
            },
        ))?,
        activation: Some(active),
    };
    checked(router.with_live(reg, id, |f, _| f.install(target)))??;
    Ok(id)
}

#[test]
fn production_dispatch_joins_original_mlme_request_and_socket_drain() -> TestResult {
    let mut inv = authority()?;
    let mut reg = inv.registry();
    let mut router = checked(Router::new(
        NS,
        wireless_cfg80211::runtime::production::NoGlobal,
        vec![DeviceSlot::EMPTY],
        vec![WorkSlot::EMPTY],
    ))?;
    let id = register(&mut reg, &mut router)?;
    let bytes = station_auth_message(4, Some(&[1, 0, 0, 0, 7]), false)?;
    let mut retained = Some(bytes.clone());
    let pointer = retained.as_ref().ok_or("buffer")?.as_ptr();
    let dispatched = checked(router.dispatch(
        &mut reg,
        Input {
            transport: Transport {
                context: context(),
                features: Features::default(),
                flags: 0,
            },
            payload: &bytes,
            retained: &mut retained,
            index: &mut [0; INDEX_LEN],
        },
        &|_, _| DiscoveryNetdev::Missing,
        replies::Encoding::new(&mut [0; 512], 0, false),
    ))?;
    assert!(retained.is_none());
    let wireless_cfg80211::runtime::production::DispatchResult::Execute(work) = dispatched.result
    else {
        return Err("missing MLME work".into());
    };
    assert!(matches!(work.owner, Work::Prepare(_)));
    assert_eq!(
        checked(router.complete::<Profile<'static>, Vec<u8>>(
            &mut reg,
            work.ticket,
            &mut Some(work.owner),
            replies::Encoding::new(&mut [0; 512], 0, false),
        ))?,
        Response::Ack
    );
    let mut foreign = context().socket;
    foreign.incarnation = NonZeroU64::new(2).ok_or("incarnation")?;
    router.socket_closed::<Profile<'static>, Vec<u8>>(&mut reg, foreign);
    assert_eq!(
        checked(router.with_live(&mut reg, id, |f, _| f.pending))?,
        Ok(Work::None)
    );
    router.socket_closed::<Profile<'static>, Vec<u8>>(&mut reg, context().socket);
    checked(router.close::<Profile<'static>, Vec<u8>>(&mut reg, id))?;
    assert!(matches!(
        router.retire::<Profile<'static>, Vec<u8>>(&mut reg, id),
        Err(Error::BUSY)
    ));
    let original = checked(router.with_terminal(&mut reg, id, Device::drained_connection))??;
    assert_eq!(original.as_ptr(), pointer);
    assert_eq!(original, bytes);
    checked(router.retire::<Profile<'static>, Vec<u8>>(&mut reg, id))?;
    assert!(router.empty());
    Ok(())
}

#[test]
fn rejected_private_preparation_returns_original_bss_and_request() -> TestResult {
    use wireless_cfg80211::runtime::connection::{DriverCompletion, PrivateTerminal};
    let mut inv = authority()?;
    let mut reg = inv.registry();
    let mut router = checked(Router::new(
        NS,
        Device::new(),
        vec![DeviceSlot::EMPTY],
        vec![WorkSlot::EMPTY],
    ))?;
    let id = register(&mut reg, &mut router)?;
    let bytes = station_auth_message(4, Some(&[1, 0, 0, 0, 7]), false)?;
    let mut retained = Some(bytes.clone());
    let pointer = retained.as_ref().ok_or("buffer")?.as_ptr();
    let dispatched = checked(router.dispatch(
        &mut reg,
        Input {
            transport: Transport {
                context: context(),
                features: Features::default(),
                flags: 0,
            },
            payload: &bytes,
            retained: &mut retained,
            index: &mut [0; INDEX_LEN],
        },
        &|_, _| DiscoveryNetdev::Missing,
        replies::Encoding::new(&mut [0; 512], 0, false),
    ))?;
    let wireless_cfg80211::runtime::production::DispatchResult::Execute(work) = dispatched.result
    else {
        return Err("prepare dispatch".into());
    };
    let Work::Prepare(ticket) = work.owner else {
        return Err("prepare".into());
    };
    assert!(retained.is_none());
    assert_eq!(
        checked(router.complete::<Profile<'static>, Vec<u8>>(
            &mut reg,
            work.ticket,
            &mut Some(work.owner),
            replies::Encoding::new(&mut [0; 512], 0, false),
        ))?,
        Response::Ack
    );
    let original = checked(
        router.with_live(&mut reg, id, |owner, _| -> TestResult<Vec<u8>> {
            let native = owner.native.as_mut().ok_or("station")?;
            let cache = owner.cache.as_mut().ok_or("cache")?;
            let connection = owner.connection.as_mut().ok_or("connection")?;
            let effect = checked(connection.complete_driver(
                native,
                ticket,
                DriverCompletion::Prepared(false),
                1,
            ))?;
            let Work::Drain(drain, retirement) = effect.work else {
                return Err("drain".into());
            };
            assert!(!retirement.transmit && !retirement.connected);
            assert!(
                connection
                    .complete_driver(native, ticket, DriverCompletion::Prepared(true), 2)
                    .is_err()
            );
            let terminal = checked(PrivateTerminal::capture(native, drain))?;
            assert!(Connection::drained(&mut owner.connection, native, ticket, 2).is_err());
            assert!(owner.connection.is_some());
            // Closing the cache cannot consume the held exact BSS until the
            // physical owner has actually joined the original private drain.
            cache.close();
            while cache.drain().is_some() {}
            assert!(!cache.drained());
            let retired = checked(Connection::drained(&mut owner.connection, native, drain, 3))?;
            assert!(cache.view(retired.bss.id(), 100_000).is_some());
            assert_eq!(terminal.connection(), ticket.connection());
            assert!(retired.effect.notice.is_some());
            let released = checked(Retired::release_bss(&mut Some(retired), cache))?;
            assert!(cache.drain().is_some());
            assert!(cache.drained());
            assert!(native.current().is_none());
            Ok(released.primary.into_buffer())
        }),
    )??;
    assert_eq!(original.as_ptr(), pointer);
    assert_eq!(original, bytes);
    Ok(())
}
