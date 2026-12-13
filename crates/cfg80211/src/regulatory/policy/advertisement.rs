// SPDX-License-Identifier: GPL-2.0-only
//! Read-only primary-channel constraints from the actual installed policy.
//! This is an nl80211 discovery view, not a reservation or RF permission.

use super::{
    Admission, Band, Channel, ChannelDef, Operation, Phy, Policy, PowerClass, RadioChannel,
    Request, Restrictions, Width, source_constraints,
};

impl Policy<'_> {
    /// Resolve a primary's 20 MHz listen constraints using the same actual
    /// waveform admission path. The channel remains discoverable when
    /// initiation needs CAC or environmental/network evidence.
    pub(in crate::regulatory) fn advertisement(
        self,
        channel: Channel,
        class: PowerClass,
        now: u64,
    ) -> Option<Admission> {
        let center = channel.frequency_khz()?;
        let entry = self.radio_channel(channel.band, center)?;
        let resolve = |phy| {
            let width = if phy == Phy::Cck {
                Width::Legacy20
            } else {
                Width::Mhz20
            };
            self.listen(channel, center, width, class, phy, now)
        };
        let mut admission = [Phy::He, Phy::Eht, Phy::Ofdm, Phy::Cck]
            .into_iter()
            .find_map(resolve)?;
        // These are per-primary restrictions, not a claim that every
        // possible wider center or puncturing pattern is usable.
        for (phy, flag) in [
            (Phy::He, Restrictions::NO_HE),
            (Phy::Eht, Restrictions::NO_EHT),
        ] {
            if resolve(phy).is_none() {
                admission.restrictions = admission.restrictions.union(flag);
            }
        }
        // HT40's two directions are independent, including the actual
        // adjacent physical channel and its selected policy.
        for (center, flag) in [
            (center.checked_sub(10_000), Restrictions::NO_HT40_MINUS),
            (center.checked_add(10_000), Restrictions::NO_HT40_PLUS),
        ] {
            let possible = center.is_some_and(|center| {
                [Phy::Ofdm, Phy::He, Phy::Eht].into_iter().any(|phy| {
                    self.listen(channel, center, Width::Mhz40, class, phy, now)
                        .is_some()
                })
            });
            if !possible {
                admission.restrictions = admission.restrictions.union(flag);
            }
        }
        for (width, flag) in [
            (80_000, Restrictions::NO_80),
            (160_000, Restrictions::NO_160),
            (320_000, Restrictions::NO_320),
        ] {
            if !self.primary_width(entry, center, class, width, flag) {
                admission.restrictions = admission.restrictions.union(flag);
            }
        }
        Some(admission)
    }

    fn listen(
        self,
        channel: Channel,
        center: u32,
        width: Width,
        class: PowerClass,
        phy: Phy,
        now: u64,
    ) -> Option<Admission> {
        self.resolve(
            Request {
                channel: ChannelDef::new(channel, width, center, None, 0).ok()?,
                operation: Operation::Listen(class),
                phy,
                power: None,
                expires_ms: u64::MAX,
            }
            .into(),
            now,
        )
        .ok()
        .map(|resolved| resolved.admission)
    }

    fn primary_width(
        self,
        entry: RadioChannel,
        center: u32,
        class: PowerClass,
        width: u32,
        flag: Restrictions,
    ) -> bool {
        if entry.max_bw_khz < width
            || entry.channel.band == Band::Ghz2
            || (width == 320_000 && entry.channel.band != Band::Ghz6)
        {
            return false;
        }
        let mut local = Admission {
            restrictions: entry.restrictions,
            ..Admission::default()
        };
        for source in self
            .kernel
            .source()
            .into_iter()
            .chain([self.firmware, self.board])
        {
            if source_constraints(source, width, class, center, &mut local).is_err() {
                return false;
            }
        }
        if local.restrictions.intersects(flag) {
            return false;
        }
        [Phy::Ofdm, Phy::He, Phy::Eht].into_iter().any(|phy| {
            (width != 320_000 || phy == Phy::Eht)
                && (entry.channel.band != Band::Ghz6 || phy != Phy::Ofdm)
                && entry.phy_width(phy) >= width
                && local.restrictions.phy_allowed(phy)
        })
    }
}
