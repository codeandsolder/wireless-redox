// SPDX-License-Identifier: GPL-2.0-only
//! Common native inventory for the original-C dump parity fixture.
use core::num::{NonZeroU32, NonZeroU64};
use wireless_cfg80211::{
    dispatch::{
        self, ApState, Command, Context, InterfaceState, Limits, LinkTarget, Policy, ScanChannel,
        Socket, Target,
    },
    inventory::{
        Authority, FrequencyRange, Generations, Interface, InterfaceId, InterfaceRegistration,
        Link, Namespace, Profile, Radio, Registry, Wiphy, WiphyId,
        capability::{Common, Role},
    },
    nl80211::{
        Attributes,
        decoder::{Features, INDEX_LEN},
        uapi as u,
    },
};

pub type Test<T = ()> = Result<T, String>;
pub type Inventory = Authority<
    Profile<'static>,
    Vec<Option<Wiphy<Profile<'static>>>>,
    Vec<Option<Interface>>,
    Vec<Option<Link>>,
>;

pub const NS: Namespace = NonZeroU64::MIN;
pub const NS2: Namespace = match NonZeroU64::new(2) {
    Some(value) => value,
    None => NS,
};
const fn radio(id: NonZeroU64) -> Radio<'static> {
    Radio {
        id,
        common: Common {
            roles: Role::Station.bit(),
            features: 0,
            extended: [0; 4],
            mlo_roles: 0,
            max_links: 1,
            netns: true,
        },
        frequencies: &[FrequencyRange {
            low: 2_400_000,
            high: 2_500_000,
        }],
        combinations: &[],
    }
}

const RADIOS: [Radio<'static>; 5] = [
    radio(NS),
    radio(NS2),
    radio(NonZeroU64::MIN.saturating_add(2)),
    radio(NonZeroU64::MIN.saturating_add(3)),
    radio(NonZeroU64::MIN.saturating_add(4)),
];

pub fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}

pub fn inventory() -> Test<Inventory> {
    let mut authority = check(Authority::new(
        Generations::default(),
        (0..5).map(|_| None).collect(),
        (0..15).map(|_| None).collect(),
        Vec::new(),
    ))?;
    let mut registry = authority.registry();
    for (i, first) in [10, 10, 11, 12, 14].into_iter().enumerate() {
        let radios = RADIOS.get(i..=i).ok_or("radio")?;
        let physical = radios[0].id;
        let profile = Profile {
            radios,
            software_roles: 0,
            combinations: &[],
        };
        let wiphy = check(registry.reserve_wiphy(if i == 1 { NS2 } else { NS }, profile))?;
        check(registry.publish_wiphy(wiphy))?;
        for j in 0..3 {
            let ifindex = if j == 0 {
                first
            } else if i == 1 && j == 1 {
                13
            } else {
                100 + check(u32::try_from(i * 3 + j))?
            };
            let id = check(registry.reserve_interface(
                wiphy,
                InterfaceRegistration {
                    role: Role::Station,
                    address: [2, 0, 0, 0, 0, check(u8::try_from(i * 3 + j + 1))?],
                    radio: physical,
                },
            ))?;
            check(registry.bind_ifindex(
                if i == 1 { NS2 } else { NS },
                id,
                NonZeroU32::new(ifindex).ok_or("invalid fixture index")?,
            ))?;
            check(registry.publish_interface(id))?;
        }
    }
    Ok(authority)
}

pub struct Frontend;
impl Policy for Frontend {
    fn discovery_netdev(
        &self,
        namespace: Namespace,
        index: NonZeroU32,
    ) -> dispatch::DiscoveryNetdev {
        use dispatch::DiscoveryNetdev::{Missing, Other, Wireless};
        match (namespace, index.get()) {
            (NS, 1) | (NS2, 1 | 15) => Other,
            (NS, 10 | 101 | 102) => Wireless(0),
            (NS2, 10 | 13 | 105) => Wireless(1),
            (NS, 11 | 107 | 108) => Wireless(2),
            (NS, 12 | 110 | 111) => Wireless(3),
            (NS, 14 | 113 | 114) => Wireless(4),
            // Physically registered but retired from visible inventory.
            (NS, 16) => Wireless(42),
            _ => Missing,
        }
    }
    fn supports(&self, _: Option<WiphyId>, command: u8) -> bool {
        matches!(
            command,
            u::NL80211_CMD_GET_WIPHY | u::NL80211_CMD_GET_INTERFACE
        )
    }
    fn limits(&self, _: WiphyId) -> Limits<'_> {
        Limits::default()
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

#[derive(Clone, Copy, Debug, Default)]
pub struct Selectors {
    pub wiphy: Option<u32>,
    pub wdev: Option<u64>,
    pub ifindex: Option<u32>,
    pub split: bool,
    pub malformed: bool,
}

impl Selectors {
    pub fn message(self, command: u8) -> Test<Vec<u8>> {
        let mut bytes = vec![0; 128];
        bytes[0] = command;
        bytes[1] = 1;
        let mut attrs = Attributes::new(&mut bytes[4..]);
        if let Some(value) = self.wiphy {
            check(attrs.u32(u::NL80211_ATTR_WIPHY, value))?;
        }
        if let Some(value) = self.wdev {
            check(attrs.u64(u::NL80211_ATTR_WDEV, value, u::NL80211_ATTR_PAD, false))?;
        }
        if let Some(value) = self.ifindex {
            check(attrs.u32(u::NL80211_ATTR_IFINDEX, value))?;
        }
        if self.split {
            check(attrs.flag(u::NL80211_ATTR_SPLIT_WIPHY_DUMP))?;
        }
        if self.malformed {
            // Known u32 attribute too short: the original family parser
            // fails after filling earlier table entries, then discards all.
            check(attrs.push(u::NL80211_ATTR_WIPHY_FREQ, &[1]))?;
        }
        let length = attrs.len() + 4;
        bytes.truncate(length);
        Ok(bytes)
    }
}

pub fn prepare<'a>(
    registry: &Registry<'_, Profile<'static>>,
    namespace: Namespace,
    bytes: &'a [u8],
    dump: bool,
) -> dispatch::Result<Command<'a>> {
    dispatch::prepare(
        Context {
            socket: Socket {
                namespace,
                incarnation: NS,
                port: NonZeroU32::MIN,
            },
            namespace_admin: false,
            global_admin: false,
        },
        Features::default(),
        bytes,
        if dump { 0x300 } else { 0 },
        &mut [0; INDEX_LEN],
        registry,
        &Frontend,
    )
}
