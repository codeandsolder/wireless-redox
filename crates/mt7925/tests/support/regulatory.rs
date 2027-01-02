use super::*;
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mt7925::pci::RingKind;
use wireless_mt7925::{
    capability,
    clc::{Country, Environment, Rule},
    control::{Bandwidth, ChannelContext},
    device_config::Config,
    eeprom,
    power::{self, Rates},
    profile::Width,
    regulatory::{self, Access, Client, HostChannel, Phy, Policy, Regulatory, Table, Usage, flags},
};

const NO_CCK: u32 = 1 << 1;

const RULES: [Rule; 6] = [
    Rule {
        start_khz: 2_402_000,
        end_khz: 2_482_000,
        bandwidth_khz: 40_000,
        eirp: 0,
        flags: NO_CCK,
    },
    Rule {
        start_khz: 5_170_000,
        end_khz: 5_250_000,
        bandwidth_khz: 80_000,
        eirp: 0,
        flags: 1 << 11,
    },
    Rule {
        start_khz: 5_250_000,
        end_khz: 5_330_000,
        bandwidth_khz: 80_000,
        eirp: 0,
        flags: (1 << 11) | (1 << 4) | (1 << 7),
    },
    Rule {
        start_khz: 5_825_000,
        end_khz: 5_895_000,
        bandwidth_khz: 40_000,
        eirp: 0,
        flags: 0,
    },
    Rule {
        start_khz: 5_925_000,
        end_khz: 6_425_000,
        bandwidth_khz: 160_000,
        eirp: 0,
        flags: (1 << 3) | (1 << 23),
    },
    Rule {
        start_khz: 6_425_000,
        end_khz: 6_525_000,
        bandwidth_khz: 80_000,
        eirp: 0,
        flags: 0,
    },
];

fn clc_record(out: &mut Vec<u8>, index: u8, body: &[u8]) -> Result<(), String> {
    let mut header = [0; 16];
    header[..4].copy_from_slice(
        &u32::try_from(body.len() + 16)
            .map_err(|error| error.to_string())?
            .to_le_bytes(),
    );
    header[4] = index;
    header[5] = 2;
    if index <= 1 {
        header[6] = 255;
        header[7] = 1;
        header[8] = 1;
    } else {
        header[6] = 1;
    }
    out.extend(header);
    out.extend(body);
    Ok(())
}

fn image() -> Result<Vec<u8>, String> {
    image_with_channel_flags(2)
}

fn image_with_channel_flags(flags: u8) -> Result<Vec<u8>, String> {
    let mut data = vec![0; 32];
    data[0] = 1;
    data[4..8].copy_from_slice(&32u32.to_le_bytes());
    data[8..12].copy_from_slice(&3u32.to_le_bytes());
    data[16..24].copy_from_slice(b"PLAB\x01\x02\0\0");
    data[21] = flags;
    data[24..32].copy_from_slice(b"00CD\x01\x00\0\0");
    data.extend([1, 2, 3]);
    let mut clc = Vec::new();
    clc_record(&mut clc, 0, &data)?;
    clc_record(&mut clc, 1, &data)?;
    let mut signed = vec![0; 16 + 20 + 32 * RULES.len()];
    signed[..2].copy_from_slice(b"PL");
    signed[2] = 1;
    signed[4] = u8::try_from(RULES.len()).map_err(|error| error.to_string())?;
    signed[8] = 1;
    let mut world = signed.clone();
    world[..2].copy_from_slice(b"00");
    signed.extend(world);
    clc_record(&mut clc, 3, &signed)?;
    let mut image = vec![0x66];
    image.extend(&clc);
    let mut regions = [0; 80];
    regions[16..20].copy_from_slice(&0x90_d000u32.to_le_bytes());
    regions[20] = 1;
    regions[24] = 0x20;
    regions[60..64].copy_from_slice(
        &u32::try_from(clc.len())
            .map_err(|error| error.to_string())?
            .to_le_bytes(),
    );
    regions[64] = 0x40;
    regions[65] = 2;
    image.extend(regions);
    let mut trailer = [0; 36];
    trailer[2] = 2;
    image.extend(trailer);
    Ok(image)
}

fn configure(image: &[u8], encapsulation: u8) -> Result<Config<'_>, String> {
    let backend = Mock::new();
    let misc = Rc::clone(&backend.misc);
    let mut port = Port::new(backend);
    let mut clock = Clock::default();
    let mut boot = Boot::new(DEVICE);
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 256];
    let mut link = MockLink::new(EPOCH, misc);
    let (patch, ram) = images();
    check(boot.reset_after_fence(&mut port, &mut clock, EPOCH, false))?;
    port.start_dma()?;
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    check(boot.download(
        &mut port,
        &mut clock,
        &mut transport,
        (check(Patch::parse(&patch))?, check(Ram::parse(&ram))?),
        false,
    ))?;
    let mut caps = vec![
        3, 0, 0, 0, 8, 0, 17, 0, 1, 1, 1, 3, 2, 0, 1, 1, 1, 1, 3, 1, 1, 24, 0, 5, 0, 1, 0x20, 0,
        12, 0,
    ];
    caps.extend((1u64 << 5).to_le_bytes());
    let mut board = vec![0; 80];
    board[4] = 2;
    board[6] = 76;
    board[12..16].copy_from_slice(&0xa70u32.to_le_bytes());
    board[16] = 1;
    board[49] = encapsulation;
    let mut config = ConfigLink {
        ingress: mcu_rx::Fixture::default(),
        exchanges: [
            ConfigExchange {
                command: 0x0e,
                request: capability::REQUEST.to_vec(),
                event: 0x43,
                response: caps,
            },
            ConfigExchange {
                command: 0x2d,
                request: eeprom::read_request(0xa71).to_vec(),
                event: 0x48,
                response: board,
            },
            ConfigExchange {
                command: 0x2d,
                request: eeprom::SELECT_REQUEST.to_vec(),
                event: 1,
                response: vec![0x2d, 0, 0, 0, 0, 0, 0, 0],
            },
        ]
        .into(),
        next: None,
    };
    let mut transport = SessionTransport::new(&mut session, &mut config, &mut scratch);
    let result = check(Config::configure(
        &boot,
        &mut transport,
        check(Ram::parse(image))?,
    ))?;
    assert!(config.exchanges.is_empty());
    Ok(result)
}

#[derive(Debug, Default)]
struct RegulatoryLink {
    ingress: mcu_rx::Fixture,
    sent: Vec<(u8, Vec<u8>)>,
    response: Vec<u8>,
    fail_at: Option<usize>,
    allow_cck_2ghz: bool,
}

impl Link for RegulatoryLink {
    type Error = u8;
    fn publish(
        &mut self,
        ring: RingKind,
        header: &[u8],
        payload: &[u8],
    ) -> Result<wireless_mt7925::mcu_rx::Boundary, Publication<u8>> {
        assert_eq!(ring, RingKind::TxMcu);
        let cid = header[34];
        self.sent.push((cid, payload.to_vec()));
        self.response = vec![0; 44];
        self.response[37] = header[39];
        self.response[38] = 2;
        if cid == 0x2c && payload[4] == 6 {
            self.response[36] = 0x98;
            let len = 32 * RULES.len();
            let mut body = vec![0; 28 + len];
            body[6..8].copy_from_slice(
                &u16::try_from(len)
                    .map_err(|_| Publication::Unpublished(2))?
                    .to_le_bytes(),
            );
            body[8] = u8::try_from(RULES.len()).map_err(|_| Publication::Unpublished(2))?;
            body[12] = 2;
            let mut rules = RULES;
            if self.allow_cck_2ghz {
                rules[0].flags &= !NO_CCK;
            }
            for (bytes, rule) in body[28..].as_chunks_mut::<32>().0.iter_mut().zip(rules) {
                for (word, value) in bytes.as_chunks_mut::<4>().0.iter_mut().zip([
                    rule.start_khz / 1000,
                    rule.end_khz / 1000,
                    rule.bandwidth_khz / 1000,
                    rule.eirp,
                    rule.flags,
                ]) {
                    *word = value.to_le_bytes();
                }
            }
            self.response.extend(body);
        } else {
            self.response[36] = 1;
            self.response.extend([
                cid,
                0,
                0,
                0,
                u8::from(self.fail_at == Some(self.sent.len())),
                0,
                0,
                0,
            ]);
        }
        Ok(self.ingress.boundary())
    }
    fn now_ms(&self) -> u64 {
        0
    }
    fn receive(&mut self, scratch: &mut [u8], _: u64) -> Result<Option<Received>, u8> {
        scratch[..self.response.len()].copy_from_slice(&self.response);
        Ok(Some(Received {
            origin: self.ingress.stamp(RingKind::RxMcu, 0).map_err(|_| 1_u8)?,
            len: self.response.len(),
        }))
    }
    fn event(&mut self, _: Observation<'_>) -> Result<(), u8> {
        Err(1)
    }
    fn flush_firmware(&mut self, _: u64) -> Result<(), u8> {
        Err(1)
    }
}

const fn host(band: Band, number: u16, limit: i8) -> HostChannel<'static> {
    HostChannel {
        channel: Channel { band, number },
        flags: 0,
        width: Width::Mhz160,
        ofdm_width: Width::Mhz160,
        he_width: Width::Mhz160,
        access: Access::Initiate,
        secondary_only: false,
        limit,
        rates: None,
        density: None,
    }
}

const fn channel(band: Band, primary: u16, center: u16, width: Bandwidth) -> ChannelContext {
    ChannelContext {
        control: Channel {
            band,
            number: primary,
        },
        center: Channel {
            band,
            number: center,
        },
        second: None,
        width,
        streams: [2, 2],
    }
}

fn verify_power_commands(link: &RegulatoryLink) -> Result<(), String> {
    assert_eq!(link.sent[0].0, 0x2c);
    assert_eq!(link.sent[0].1[4], 6);
    assert_eq!(&link.sent[1].1[84..], &[1, 2, 3]);
    assert_eq!(&link.sent[2].1[84..], &[1, 2, 3]);
    let domain = &link.sent[3].1;
    assert_eq!(link.sent[3].0, 0x15);
    assert_eq!(
        &domain[..16],
        &[b'P', b'L', 0, 0, 0, 3, 3, 0, 2, 0, 128, 0, 3, 8, 4, 0]
    );
    // Center 42 includes ch40's per-rate cap, even though no primary
    // host inventory row has number 42.
    let record = link.sent[4..]
        .iter()
        .filter(|(_, body)| body[13] == 2)
        .flat_map(|(_, body)| body[52..].as_chunks::<{ power::RECORD_LEN }>().0.iter())
        .find(|row| row[0] == 42)
        .ok_or("missing center power")?;
    assert_eq!(record[5], 25);
    assert_eq!(record[20], 32);
    let missing = link.sent[4..]
        .iter()
        .filter(|(_, body)| body[13] == 2)
        .flat_map(|(_, body)| body[52..].as_chunks::<{ power::RECORD_LEN }>().0.iter())
        .find(|row| row[0] == 100)
        .ok_or("missing disabled SKU")?;
    assert!(
        missing[1..]
            .iter()
            .all(|&b| b == (-127_i8).to_le_bytes()[0])
    );
    for band in [1, 2, 3] {
        let last = link.sent[4..]
            .iter()
            .filter(|(_, body)| body[13] == band)
            .collect::<Vec<_>>();
        assert_eq!(last.iter().filter(|(_, body)| body[14] == 1).count(), 1);
        assert!(last.last().is_some_and(|(_, body)| body[14] == 1));
    }
    Ok(())
}

fn verify_channel_permissions(
    radio: &Regulatory,
    table: &Table,
) -> Result<regulatory::Permit, String> {
    let wide = channel(Band::Ghz5, 36, 50, Bandwidth::Mhz160);
    assert!(matches!(
        radio.permit(table, wide, Usage::Initiate, Phy::He),
        Err(regulatory::Error::Denied)
    ));
    let client = check(radio.permit(table, wide, Usage::Client(Client::Legacy), Phy::He))?;

    assert_eq!(client.limit(), Some(32));
    let eighty = channel(Band::Ghz5, 36, 42, Bandwidth::Mhz80);
    check(radio.permit(table, eighty, Usage::Initiate, Phy::He))?;
    assert!(
        radio
            .permit(
                table,
                channel(Band::Ghz5, 40, 46, Bandwidth::Mhz80),
                Usage::Initiate,
                Phy::He
            )
            .is_err()
    );
    let ht40 = channel(Band::Ghz2, 1, 3, Bandwidth::Mhz40);
    check(radio.permit(table, ht40, Usage::Initiate, Phy::Ofdm))?;
    assert!(
        radio
            .permit(
                table,
                channel(Band::Ghz2, 5, 3, Bandwidth::Mhz40),
                Usage::Initiate,
                Phy::Ofdm
            )
            .is_err()
    );
    assert!(
        radio
            .permit(
                table,
                channel(Band::Ghz2, 1, 1, Bandwidth::Mhz20),
                Usage::Initiate,
                Phy::Cck
            )
            .is_err()
    );
    let six = channel(Band::Ghz6, 1, 7, Bandwidth::Mhz80);
    check(radio.permit(table, six, Usage::Client(Client::Lpi), Phy::Eht))?;
    assert!(
        radio
            .permit(table, six, Usage::Client(Client::Afc), Phy::Eht)
            .is_err()
    );
    assert!(
        radio
            .permit(table, six, Usage::Client(Client::Legacy), Phy::Eht)
            .is_err()
    );
    assert!(
        radio
            .permit(
                table,
                channel(Band::Ghz6, 97, 97, Bandwidth::Mhz20),
                Usage::Listen,
                Phy::He
            )
            .is_err()
    );
    assert!(
        radio
            .permit(
                table,
                channel(Band::Ghz5, 169, 169, Bandwidth::Mhz20),
                Usage::Listen,
                Phy::He
            )
            .is_err()
    );
    Ok(client)
}

fn verify_tuning_plan(radio: &Regulatory, permit: regulatory::Permit) -> Result<(), String> {
    use wireless_mt7925::{
        control::{self, BasicBss, Bss, BssState, Connection, Plan, Selectors},
        station::{Operation, Registry},
    };
    let mut registry = Registry::new(EPOCH);
    let station = check(registry.reserve_interface())?;
    let ticket = check(registry.begin(station, Operation::Install))?;
    let target = check(registry.target(ticket))?;
    let selectors = Selectors {
        own_mac: 0,
        radio: Some(0),
        wmm: 0,
        firmware_link: 0,
    };
    let mac = [2, 1, 2, 3, 4, 5];
    let mut dev = [0; 16];
    let mut bytes = [0; 128];
    let device = check(control::device(target, selectors, mac, true, &mut dev))?;
    let mut bss = check(Bss::new(target, selectors, &mut bytes))?;
    check(bss.basic(
        &registry,
        BasicBss {
            connection: Connection::InfrastructureStation,
            state: BssState::Disconnected,
            broadcast: station,
            station,
            bssid: mac,
            beacon_interval: 100,
            dtim_period: 2,
            phy_mode: [3, 4],
            non_ht_phy: 1,
        },
    ))?;
    check(bss.channel(permit.channel()))?;
    let requests = [device, check(bss.finish())?];
    let plan = check(Plan::new(&registry, ticket, &requests))?;
    assert_eq!(
        plan.qualify_channel(radio, None),
        Err(regulatory::Error::Denied)
    );
    if radio.current(permit) {
        check(plan.qualify_channel(radio, Some(permit)))?;
    } else {
        assert_eq!(
            plan.qualify_channel(radio, Some(permit)),
            Err(regulatory::Error::Denied)
        );
    }
    Ok(())
}

#[test]
fn complete_country_sku_and_channel_generation() -> Result<(), String> {
    let image = image()?;
    let config = configure(&image, 1)?;
    let mut channels = vec![
        host(Band::Ghz2, 1, 30),
        host(Band::Ghz2, 5, 20),
        host(Band::Ghz2, 9, 38),
        host(Band::Ghz6, 1, 18),
        host(Band::Ghz6, 5, 16),
        host(Band::Ghz6, 9, 20),
        host(Band::Ghz6, 13, 22),
        host(Band::Ghz6, 97, 32),
        host(Band::Ghz5, 169, 36),
    ];
    channels.extend([36, 40, 44, 48, 52, 56, 60, 64].map(|n| host(Band::Ghz5, n, 40)));
    let rates = Rates::uniform(25);
    let forty = channels
        .iter_mut()
        .find(|host| {
            host.channel
                == Channel {
                    band: Band::Ghz5,
                    number: 40,
                }
        })
        .ok_or("missing 40")?;
    forty.rates = Some(&rates);
    forty.limit = 32;
    // Ch 5 cannot be a lower-extension primary, but can be secondary.
    channels[1].flags = flags::NO_HT40_MINUS;
    let policy = Policy {
        country: check(Country::new(*b"PL"))?,
        environment: Environment::Indoor,
        world_fallback: false,
        unii: 0x1f,
        eht: true,
        streams: 4,
        channels: &channels,
    };
    let mut radio = Regulatory::new(EPOCH);
    let mut table = Table::new();
    let mut link = RegulatoryLink::default();
    let mut session = Session::new(EPOCH);
    let mut rx = [0; 1024];
    let mut tx = [0; 8192];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
    let generation = check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;
    assert_eq!(radio.state(), regulatory::State::Ready);
    let ch40 = channel(Band::Ghz5, 40, 40, Bandwidth::Mhz20).control;
    let ch52 = channel(Band::Ghz5, 52, 52, Bandwidth::Mhz20).control;
    let ch100 = channel(Band::Ghz5, 100, 100, Bandwidth::Mhz20).control;
    let row = radio
        .advertisement(&table, ch40)
        .ok_or("missing ch40 advertisement")?;
    // The complete programmed SKU includes reserved rate slots at the host ceiling.
    assert_eq!(row.conducted, Some(32));
    let radar = radio
        .advertisement(&table, ch52)
        .ok_or("missing ch52 advertisement")?;
    assert_eq!(
        radar.flags & (flags::RADAR | flags::NO_IR),
        flags::RADAR | flags::NO_IR
    );
    assert_eq!(radio.advertisement(&table, ch100), None);
    let client = verify_channel_permissions(&radio, &table)?;
    assert_eq!(client.generation(), generation);
    verify_power_commands(&link)?;
    verify_tuning_plan(&radio, client)?;
    radio.close();
    assert_eq!(radio.advertisement(&table, ch40), None);
    verify_tuning_plan(&radio, client)?;
    assert!(!radio.current(client));
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
    let next = check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;
    assert_ne!(generation, next);
    assert!(!radio.current(client));
    Ok(())
}

#[test]
fn partial_policy_failure_and_invalid_preflight() -> Result<(), String> {
    let image = image()?;
    let config = configure(&image, 1)?;
    let channels = [host(Band::Ghz2, 1, 30)];
    let policy = Policy {
        country: check(Country::new(*b"PL"))?,
        environment: Environment::Indoor,
        world_fallback: false,
        unii: 0x1f,
        eht: true,
        streams: 4,
        channels: &channels,
    };
    let mut table = Table::new();
    let mut radio = Regulatory::new(EPOCH);
    let mut session = Session::new(EPOCH);
    let mut rx = [0; 1024];
    let mut tx = [0; 8192];
    let mut link = RegulatoryLink {
        fail_at: Some(6),
        ..Default::default()
    };
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
    let invalid = [channels[0], channels[0]];
    assert_eq!(
        radio.apply(
            config,
            Policy {
                channels: &invalid,
                ..policy
            },
            &mut table,
            &mut transport,
            &mut tx
        ),
        Err(regulatory::Failure::Policy(regulatory::Error::Geometry))
    );
    assert_eq!(radio.state(), regulatory::State::Closed);
    assert_eq!(
        radio.apply(config, policy, &mut table, &mut transport, &mut tx),
        Err(regulatory::Failure::Status(1))
    );
    assert_eq!(radio.state(), regulatory::State::Faulted);
    assert!(
        radio
            .permit(
                &table,
                channel(Band::Ghz2, 1, 1, Bandwidth::Mhz20),
                Usage::Listen,
                Phy::Ofdm
            )
            .is_err()
    );
    radio.close();
    assert_eq!(
        radio.apply(config, policy, &mut table, &mut transport, &mut tx),
        Err(regulatory::Failure::Policy(regulatory::Error::State))
    );
    assert_eq!(link.sent.len(), 6);
    Ok(())
}
#[test]
fn fallback_requires_explicit_indoor_policy() -> Result<(), String> {
    let image = image()?;
    let config = configure(&image, 1)?;
    let channels = [host(Band::Ghz2, 1, 20), host(Band::Ghz6, 1, 20)];
    let mut policy = Policy {
        country: check(Country::new(*b"ZZ"))?,
        environment: Environment::Outdoor,
        world_fallback: true,
        unii: 0x1f,
        eht: true,
        streams: 4,
        channels: &channels,
    };
    let mut table = Table::new();
    let mut radio = Regulatory::new(EPOCH);
    let mut session = Session::new(EPOCH);
    let mut rx = [0; 1024];
    let mut tx = [0; 8192];
    let mut link = RegulatoryLink::default();
    for (environment, fallback) in [(Environment::Outdoor, true), (Environment::Indoor, false)] {
        policy.environment = environment;
        policy.world_fallback = fallback;
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
        assert_eq!(
            radio.apply(config, policy, &mut table, &mut transport, &mut tx),
            Err(regulatory::Failure::Policy(regulatory::Error::Clc(
                wireless_mt7925::clc::Error::Country
            )))
        );
        assert_eq!(link.sent, [] as [(u8, Vec<u8>); 0]);
    }
    policy.world_fallback = true;
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
    check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;
    for (_, bytes) in &link.sent[..3] {
        assert_eq!(&bytes[16..18], b"00");
    }
    assert_eq!(&link.sent[3].1[..2], b"00");
    assert!(
        radio
            .permit(
                &table,
                channel(Band::Ghz6, 1, 1, Bandwidth::Mhz20),
                Usage::Listen,
                Phy::He
            )
            .is_err()
    );
    Ok(())
}

#[test]
#[ignore = "requires an external vendor firmware image; response is simulated"]
fn installed_firmware_country_transaction() -> Result<(), String> {
    let image = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/mt7925/WIFI_RAM_CODE_MT7925_1_1.bin"
    ))
    .map_err(|error| error.to_string())?;
    let country = check(Country::new(*b"PL"))?;
    for board in [0, 1] {
        let config = configure(&image, board)?;
        let config = check(config.inventory().configuration(check(Ram::parse(&image))?))?;
        let clc = config.clc.ok_or("no CLC")?;
        let signed = check(clc.regulatory.ok_or("no signed table")?.entry(country))?;
        let channels = [host(Band::Ghz2, 1, 20)];
        let policy = Policy {
            country,
            environment: Environment::Indoor,
            world_fallback: false,
            unii: 0x1f,
            eht: true,
            streams: 4,
            channels: &channels,
        };
        let mut table = Table::new();
        let mut radio = Regulatory::new(EPOCH);
        let mut session = Session::new(EPOCH);
        let mut rx = [0; 1024];
        let mut tx = [0; 8192];
        let mut link = RegulatoryLink::default();
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
        check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;
        assert_eq!(&link.sent[0].1[88..], signed.data());
        let mut index = 1;
        for vendor in [clc.power, clc.extended].into_iter().flatten() {
            for rule in vendor.rules(country) {
                assert_eq!(&link.sent[index].1[84..], rule.data());
                index += 1;
            }
        }
        assert_eq!(index, 7);
        assert_eq!(link.sent[index].0, 0x15);
    }
    Ok(())
}

#[path = "offchannel.rs"]
mod offchannel_tests;

#[path = "regulatory/tx_admission.rs"]
mod tx_admission;

#[test]
fn boot_phy_limits_gate_regulatory_permissions() -> Result<(), String> {
    let image = image()?;
    let original = configure(&image, 1)?;
    let channels = [
        host(Band::Ghz5, 36, 40),
        host(Band::Ghz5, 40, 40),
        host(Band::Ghz5, 44, 40),
        host(Band::Ghz5, 48, 40),
        host(Band::Ghz6, 1, 40),
        host(Band::Ghz6, 5, 40),
    ];
    let policy = Policy {
        country: check(Country::new(*b"PL"))?,
        environment: Environment::Indoor,
        world_fallback: false,
        unii: 0x1f,
        eht: true,
        streams: 4,
        channels: &channels,
    };
    for raw in 0..=7 {
        for coding in [[1, 1, 1, 1], [1, 0, 1, 1], [0, 1, 1, 1], [0, 0, 1, 1]] {
            let mut config = original;
            config.capabilities.phy.max_bw = raw;
            config.capabilities.phy.coding = coding;
            let mut radio = Regulatory::new(EPOCH);
            let mut table = Table::new();
            let mut link = RegulatoryLink::default();
            let mut session = Session::new(EPOCH);
            let mut rx = [0; 1024];
            let mut tx = [0; 8192];
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
            let result = radio.apply(config, policy, &mut table, &mut transport, &mut tx);
            if raw == 7 {
                assert_eq!(
                    result,
                    Err(regulatory::Failure::Policy(regulatory::Error::Geometry))
                );
                assert_eq!(radio.state(), regulatory::State::Closed);
                assert_eq!(link.sent, []);
                continue;
            }
            check(result)?;
            let ldpc = coding[0] == 1 && coding[1] == 1;
            assert_eq!(
                radio
                    .permit(
                        &table,
                        channel(Band::Ghz6, 1, 3, Bandwidth::Mhz40),
                        Usage::Listen,
                        Phy::He
                    )
                    .is_ok(),
                raw >= 1
            );
            for (width, center, legacy, he) in [
                (Bandwidth::Mhz20, 36, true, true),
                (Bandwidth::Mhz40, 38, raw >= 1, raw >= 2 && ldpc),
                (Bandwidth::Mhz80, 42, raw >= 2, raw >= 2 && ldpc),
            ] {
                for (phy, allowed) in [(Phy::Ofdm, legacy), (Phy::He, he), (Phy::Eht, he && ldpc)] {
                    assert_eq!(
                        radio
                            .permit(
                                &table,
                                channel(Band::Ghz5, 36, center, width),
                                Usage::Initiate,
                                phy
                            )
                            .is_ok(),
                        allowed,
                        "raw={raw}, coding={coding:?}, width={width:?}, phy={phy:?}"
                    );
                }
            }
        }
    }
    Ok(())
}

#[test]
fn bonded_sku_intersects_density_and_rate_envelopes() -> Result<(), String> {
    let image = image()?;
    let config = configure(&image, 1)?;
    let mut spread = Rates::uniform(0);
    spread.he[0] = [6; 12];
    spread.eht[15] = [24; 16];
    let mut channels = [36, 40, 44, 48].map(|n| host(Band::Ghz5, n, 40));
    channels[1].flags = flags::PSD;
    channels[1].density = Some(power::Density::new(-20, Some(&spread)).ok_or("density")?);
    channels[2].flags = flags::PSD;
    channels[2].density = Some(power::Density::new(-5, None).ok_or("density")?);
    let policy = Policy {
        country: check(Country::new(*b"PL"))?,
        environment: Environment::Indoor,
        world_fallback: false,
        unii: 0x1f,
        eht: true,
        streams: 2,
        channels: &channels,
    };
    let mut radio = Regulatory::new(EPOCH);
    let mut table = Table::new();
    let mut link = RegulatoryLink::default();
    let mut session = Session::new(EPOCH);
    let mut rx = [0; 1024];
    let mut tx = [0; 8192];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
    check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;
    let wide = channel(Band::Ghz5, 36, 42, Bandwidth::Mhz80);
    assert_eq!(
        check(radio.permit(&table, wide, Usage::Initiate, Phy::He))?.limit(),
        Some(-5)
    );
    let record = link.sent[4..]
        .iter()
        .filter(|(_, body)| body[13] == 2)
        .flat_map(|(_, body)| body[52..].as_chunks::<{ power::RECORD_LEN }>().0.iter())
        .find(|row| row[0] == 42)
        .ok_or("missing bonded SKU")?;
    assert_eq!(&record[1..110], &[(-20_i8).to_le_bytes()[0]; 109]);
    assert_eq!(&record[110..122], &[(-14_i8).to_le_bytes()[0]; 12]);
    assert_eq!(&record[434..], &[(-5_i8).to_le_bytes()[0]; 16]);
    Ok(())
}

#[test]
fn secondary_components_carry_a_bonded_client_but_cannot_be_primaries() -> Result<(), String> {
    let image = image()?;
    let config = configure(&image, 1)?;
    let channels = [36, 40, 44, 48].map(|n| HostChannel {
        secondary_only: n != 36,
        access: Access::Client,
        ..host(Band::Ghz5, n, 28)
    });
    let policy = Policy {
        country: check(Country::new(*b"PL"))?,
        environment: Environment::Indoor,
        world_fallback: false,
        unii: 0x1f,
        eht: false,
        streams: 2,
        channels: &channels,
    };
    let mut radio = Regulatory::new(EPOCH);
    let mut table = Table::new();
    let mut link = RegulatoryLink::default();
    let mut session = Session::new(EPOCH);
    let mut rx = [0; 1024];
    let mut tx = [0; 8192];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
    check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;
    let client = Usage::Client(Client::Legacy);
    for row in channels {
        let n = row.channel.number;
        let info = radio
            .advertisement(&table, row.channel)
            .ok_or("missing component")?;
        assert_eq!(info.conducted.is_some(), n == 36);
        for (center, width) in [(42, Bandwidth::Mhz80), (n, Bandwidth::Mhz20)] {
            let context = channel(Band::Ghz5, n, center, width);
            check(radio.permit(&table, context, Usage::Listen, Phy::He))?;
            assert_eq!(
                radio.permit(&table, context, client, Phy::He).is_ok(),
                n == 36
            );
        }
    }
    Ok(())
}

#[test]
fn frontend_width_nss_and_missing_psd_are_enforced() -> Result<(), String> {
    let image = image()?;
    let config = configure(&image, 1)?;
    let mut channels = [36, 40, 44, 48].map(|n| host(Band::Ghz5, n, 40)).to_vec();
    channels[0].flags = flags::PSD;
    for row in &mut channels {
        row.ofdm_width = Width::Mhz20;
    }
    channels.extend([1, 5].map(|n| HostChannel {
        width: Width::Mhz20,
        ofdm_width: Width::Mhz20,
        he_width: Width::Mhz20,
        ..host(Band::Ghz6, n, 20)
    }));
    let policy = Policy {
        country: check(Country::new(*b"PL"))?,
        environment: Environment::Indoor,
        world_fallback: false,
        unii: 0x1f,
        eht: true,
        streams: 1,
        channels: &channels,
    };
    let mut radio = Regulatory::new(EPOCH);
    let mut table = Table::new();
    let mut link = RegulatoryLink::default();
    let mut session = Session::new(EPOCH);
    let mut rx = [0; 1024];
    let mut tx = [0; 8192];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
    check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;
    let single = |band, primary, center, width| ChannelContext {
        streams: [1, 1],
        ..channel(band, primary, center, width)
    };
    let missing = single(Band::Ghz5, 36, 36, Bandwidth::Mhz20);
    assert!(
        radio
            .permit(&table, missing, Usage::Initiate, Phy::He)
            .is_err()
    );
    check(radio.permit(&table, missing, Usage::Listen, Phy::He))?;
    let forty = single(Band::Ghz5, 44, 46, Bandwidth::Mhz40);
    assert!(
        radio
            .permit(&table, forty, Usage::Initiate, Phy::Ofdm)
            .is_err()
    );
    check(radio.permit(&table, forty, Usage::Initiate, Phy::He))?;
    let six = single(Band::Ghz6, 1, 3, Bandwidth::Mhz40);
    assert!(radio.permit(&table, six, Usage::Listen, Phy::He).is_err());
    assert!(
        radio
            .permit(
                &table,
                channel(Band::Ghz5, 44, 44, Bandwidth::Mhz20),
                Usage::Listen,
                Phy::He
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn environment_restricts_transmission_not_passive_reception() -> Result<(), String> {
    let image = image()?;
    let config = configure(&image, 1)?;
    let channels = [
        host(Band::Ghz5, 36, 40),
        HostChannel {
            flags: flags::INDOOR_ONLY,
            ..host(Band::Ghz5, 40, 40)
        },
        host(Band::Ghz6, 1, 40),
    ];
    for environment in [Environment::Any, Environment::Outdoor] {
        let policy = Policy {
            country: check(Country::new(*b"PL"))?,
            environment,
            world_fallback: false,
            unii: 0x1f,
            eht: true,
            streams: 2,
            channels: &channels,
        };
        let mut radio = Regulatory::new(EPOCH);
        let mut table = Table::new();
        let mut link = RegulatoryLink::default();
        let mut session = Session::new(EPOCH);
        let mut rx = [0; 1024];
        let mut tx = [0; 8192];
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
        check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;
        for (band, n, client) in [
            (Band::Ghz5, 40, Client::Legacy),
            (Band::Ghz6, 1, Client::Lpi),
        ] {
            let context = channel(band, n, n, Bandwidth::Mhz20);
            let listen = check(radio.permit(&table, context, Usage::Listen, Phy::He))?;
            assert_eq!(listen.limit(), None);
            assert!(
                radio
                    .permit(&table, context, Usage::Initiate, Phy::He)
                    .is_err()
            );
            assert!(
                radio
                    .permit(&table, context, Usage::Client(client), Phy::He)
                    .is_err()
            );
            let advertised = radio
                .advertisement(&table, context.control)
                .ok_or("missing passive channel")?;
            assert_eq!(advertised.conducted, None);
            assert_ne!(advertised.flags & flags::NO_IR, 0);
        }
        check(radio.permit(
            &table,
            channel(Band::Ghz5, 36, 36, Bandwidth::Mhz20),
            Usage::Initiate,
            Phy::He,
        ))?;
    }
    Ok(())
}

mod client_power {
    use super::*;
    use wireless_mt7925::regulatory::ClientPowerPlan;

    const CLIENT: Usage = Usage::Client(Client::Legacy);

    fn plan(radio: &Regulatory, table: &Table) -> Result<ClientPowerPlan, String> {
        let wide = channel(Band::Ghz5, 36, 42, Bandwidth::Mhz80);
        let narrow = channel(Band::Ghz5, 36, 36, Bandwidth::Mhz20);
        let mut plan = check(ClientPowerPlan::new(
            check(radio.permit(table, wide, CLIENT, Phy::He))?,
            1250,
        ))?;
        check(plan.constrain(check(radio.permit(table, narrow, CLIENT, Phy::Ofdm))?, 499))?;
        check(plan.constrain(check(radio.permit(table, narrow, CLIENT, Phy::He))?, 350))?;
        Ok(plan)
    }

    fn records(messages: &[(u8, Vec<u8>)]) -> Vec<Vec<u8>> {
        messages
            .iter()
            .filter(|(id, body)| {
                *id == 0x2c && body.len() >= power::HEADER_LEN && body[4] == 1 && body[13] == 2
            })
            .flat_map(|(_, body)| {
                let (records, remainder) =
                    body[power::HEADER_LEN..].as_chunks::<{ power::RECORD_LEN }>();
                assert_eq!(remainder, []);
                records
            })
            .map(|record| record.to_vec())
            .collect()
    }

    fn check_overlay(original: &[Vec<u8>], applied: &[(u8, Vec<u8>)]) {
        let rows = records(applied);
        assert_eq!(rows.len(), power::CHANNELS_5GHZ.len());
        assert_eq!(rows.len(), original.len());
        assert_eq!(
            applied.len(),
            power::CHANNELS_5GHZ.len().div_ceil(power::BATCH_SIZE)
        );
        for (index, (_, body)) in applied.iter().enumerate() {
            assert_eq!(body[14], u8::from(index == applied.len() - 1));
        }
        for (before, after) in original.iter().zip(rows) {
            assert_eq!(before[0], after[0]);
            let cap = match before[0] {
                36 => 7,
                42 => 25,
                _ => 126,
            };
            for (&old, &new) in before[1..].iter().zip(&after[1..]) {
                assert_eq!(new.cast_signed(), old.cast_signed().min(cap));
            }
        }
    }

    #[test]
    fn exact_client_power_program_replaces_previous_caps_and_preserves_every_original_rate()
    -> Result<(), String> {
        let image = image()?;
        let config = configure(&image, 1)?;
        let mut rates = Rates::uniform(40);
        rates.ofdm = [2, 4, 6, 8, 10, 12, 14, 16];
        let mut channels = [36, 40, 44, 48].map(|n| host(Band::Ghz5, n, 40));
        channels[0].rates = Some(&rates);
        let policy = Policy {
            country: check(Country::new(*b"PL"))?,
            environment: Environment::Indoor,
            world_fallback: false,
            unii: 0x1f,
            eht: true,
            streams: 2,
            channels: &channels,
        };
        let mut radio = Regulatory::new(EPOCH);
        let mut table = Table::new();
        let mut link = RegulatoryLink::default();
        let mut session = Session::new(EPOCH);
        let mut rx = [0; 1024];
        let mut tx = [0; 8192];
        let boot = check(radio.apply(
            config,
            policy,
            &mut table,
            &mut SessionTransport::new(&mut session, &mut link, &mut rx),
            &mut tx,
        ))?;
        let original = records(&link.sent);
        assert_eq!(original.len(), power::CHANNELS_5GHZ.len());
        let old = plan(&radio, &table)?;
        let start = link.sent.len();
        let applied = check(radio.apply_client_power(
            &mut table,
            &old,
            &mut SessionTransport::new(&mut session, &mut link, &mut rx),
            &mut tx,
        ))?;
        assert_ne!(applied, boot);
        assert!(!radio.current(old.primary()));
        check_overlay(&original, &link.sent[start..]);
        let fresh = plan(&radio, &table)?;
        assert_eq!(fresh.primary().limit(), Some(25));
        assert_eq!(
            check(radio.permit(
                &table,
                channel(Band::Ghz5, 36, 36, Bandwidth::Mhz20),
                CLIENT,
                Phy::Ofdm
            ))?
            .limit(),
            Some(7)
        );
        let end = link.sent.len();
        {
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
            assert!(
                radio
                    .apply_client_power(&mut table, &old, &mut transport, &mut tx)
                    .is_err()
            );
            assert_eq!(
                check(radio.apply_client_power(&mut table, &fresh, &mut transport, &mut tx))?,
                applied
            );
        }
        assert_eq!(link.sent.len(), end);
        // New private client on a different primary replaces, rather than
        // permanently ratcheting, every prior additional cap.
        let replacement = check(ClientPowerPlan::new(
            check(radio.permit(
                &table,
                channel(Band::Ghz5, 40, 40, Bandwidth::Mhz20),
                CLIENT,
                Phy::He,
            ))?,
            2000,
        ))?;
        check(radio.apply_client_power(
            &mut table,
            &replacement,
            &mut SessionTransport::new(&mut session, &mut link, &mut rx),
            &mut tx,
        ))?;
        assert_eq!(records(&link.sent[end..]), original);
        assert!(!radio.current(fresh.primary()));
        Ok(())
    }

    #[test]
    fn rejected_partial_client_power_transaction_never_publishes_any_new_permit()
    -> Result<(), String> {
        let image = image()?;
        let config = configure(&image, 1)?;
        let channels = [36, 40, 44, 48].map(|n| host(Band::Ghz5, n, 40));
        let policy = Policy {
            country: check(Country::new(*b"PL"))?,
            environment: Environment::Indoor,
            world_fallback: false,
            unii: 0x1f,
            eht: true,
            streams: 2,
            channels: &channels,
        };
        let mut radio = Regulatory::new(EPOCH);
        let mut table = Table::new();
        let mut link = RegulatoryLink::default();
        let mut session = Session::new(EPOCH);
        let mut rx = [0; 1024];
        let mut tx = [0; 8192];
        check(radio.apply(
            config,
            policy,
            &mut table,
            &mut SessionTransport::new(&mut session, &mut link, &mut rx),
            &mut tx,
        ))?;
        let plan = plan(&radio, &table)?;
        let start = link.sent.len();
        link.fail_at = Some(start + 2);
        assert!(
            radio
                .apply_client_power(
                    &mut table,
                    &plan,
                    &mut SessionTransport::new(&mut session, &mut link, &mut rx),
                    &mut tx
                )
                .is_err()
        );
        assert_eq!(link.sent.len(), start + 2);
        assert_eq!(radio.state(), regulatory::State::Faulted);
        assert!(!radio.current(plan.primary()));
        assert!(radio.generation().is_none());
        assert!(
            radio
                .permit(&table, plan.primary().channel(), CLIENT, Phy::He)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn client_power_ceiling_rounds_negative_values_down_and_never_uses_disabled_sentinel() {
        for (input, expected) in [
            (0, 0),
            (49, 0),
            (50, 1),
            (-1, -1),
            (-50, -1),
            (-51, -2),
            (-6300, -126),
            (i32::MAX, 126),
        ] {
            assert_eq!(ClientPowerPlan::ceiling(input), Ok(expected));
        }
        assert!(ClientPowerPlan::ceiling(-6301).is_err());
        assert!(ClientPowerPlan::ceiling(i32::MIN).is_err());
    }
}

#[path = "wyse.rs"]
mod wyse;

#[test]
fn firmware_sku_has_only_the_referenced_client_channel() -> Result<(), String> {
    verify_client_sku(false, -127)?;
    verify_client_sku(true, 22)
}

fn verify_client_sku(allow_cck_2ghz: bool, expected_cck: i8) -> Result<(), String> {
    use wireless_mt7925::{
        board_policy::{Board, Digests, Identity, PowerRange, record::Record},
        host_regulatory,
        profile::{BandLimit, Limits, Modes, Profile, Role, Roles},
    };

    let image = image()?;
    let mut config = configure(&image, 1)?;
    config.capabilities.mac = Some([2, 1, 2, 3, 4, 5]);
    let record = check(Record::parse(wyse::STOCK.as_bytes()))?;
    let installation = check(record.install(&[] as &[PowerRange], 100, 0))?;
    let board = check(Board::new(
        Identity::WYSE,
        config.capabilities,
        Digests::WYSE,
        config.clc,
        installation,
        0,
    ))?;
    let limits = board.profile_limits(Limits {
        roles: Roles::one(Role::Station),
        bands: [Some(BandLimit {
            width: Width::Mhz160,
            modes: Modes::ALL,
            power_dbm: 30,
        }); 3],
        streams: 2,
        random_scan: false,
    });
    let profile = check(Profile::new(config.capabilities, limits))?;
    let mut ws = wyse::Workspace::new(profile, &board);
    let r = check(board.resolve(profile, &mut ws.native, &mut ws.radio, &mut ws.rules))?;
    let mut out = vec![host_regulatory::empty(); r.snapshot.channels.len()];
    let policy = check(host_regulatory::resolve(
        profile,
        r.domain,
        r.snapshot,
        |c| board.limit(c),
        &mut out,
    ))?;
    let mut radio = Regulatory::new(EPOCH);
    let mut table = Table::new();
    let mut link = RegulatoryLink {
        allow_cck_2ghz,
        ..Default::default()
    };
    let mut session = Session::new(EPOCH);
    let mut rx = [0; 1024];
    let mut tx = [0; 8192];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
    check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;

    let mut active = Vec::new();
    for (cid, body) in &link.sent {
        if *cid != 0x2c || body.len() < power::HEADER_LEN || body[4] != 1 {
            continue;
        }
        let (records, remainder) = body[power::HEADER_LEN..].as_chunks::<{ power::RECORD_LEN }>();
        assert_eq!(remainder, []);
        for row in records {
            if row[1..]
                .iter()
                .any(|&value| value != (-127_i8).to_le_bytes()[0])
            {
                active.push((body[13], row[0]));
                assert_eq!(&row[1..5], &[expected_cck.cast_unsigned(); 4]);
                assert_eq!(&row[5..13], &[26; 8]);
                assert_eq!(&row[110..122], &[13; 12]);
                assert_eq!(&row[122..134], &[19; 12]);
                assert_eq!(&row[134..146], &[25; 12]);
                assert_eq!(&row[146..158], &[26; 12]);
                assert!(
                    row[158..]
                        .iter()
                        .all(|&value| value == (-127_i8).to_le_bytes()[0])
                );
            }
        }
    }
    assert_eq!(active, [(1, 1)]);
    Ok(())
}
