// SPDX-License-Identifier: GPL-2.0-only
use core::fmt::Debug;
use std::io::{self, Write};
use wireless_cfg80211::{
    nl80211::{
        Attributes,
        decoder::{Features, INDEX_LEN, NESTED, RequestHeader},
        uapi as u,
    },
    spatial_reuse::{ControlConfig, Parameters, Srg},
};

fn checked<T, E: Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

fn fields(out: &mut impl Write, enabled: bool, ctrl: u8, non: u8, srg: Srg) -> io::Result<()> {
    write!(
        out,
        "{} {ctrl} {non} {} {} ",
        u8::from(enabled),
        srg.min_offset,
        srg.max_offset
    )?;
    for byte in srg.colors.to_le_bytes() {
        write!(out, "{byte:02x}")?;
    }
    write!(out, " ")?;
    for byte in srg.partial_bssids.to_le_bytes() {
        write!(out, "{byte:02x}")?;
    }
    writeln!(out)
}

fn main() -> Result<(), String> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let empty = Srg {
        min_offset: 0,
        max_offset: 0,
        colors: 0,
        partial_bssids: 0,
    };
    for ctrl in 0u8..=255 {
        for seed in 0u8..16 {
            let mut wire = [0u8; 23];
            wire[0] = 255;
            wire[2] = 39;
            wire[3] = ctrl;
            let len = 4 + usize::from(ctrl & 4 != 0) + 18 * usize::from(ctrl & 8 != 0);
            wire[1] = u8::try_from(len - 2).map_err(|e| e.to_string())?;
            for (i, byte) in (1u8..20).zip(wire[4..].iter_mut()) {
                *byte = i
                    .wrapping_mul(17)
                    .wrapping_add(seed.wrapping_mul(29))
                    .wrapping_add(ctrl);
            }
            let p = checked(Parameters::decode(&wire[..len]))?;
            checked(write!(out, "ie {} ", len - 2))?;
            checked(fields(
                &mut out,
                p.srg().is_some(),
                p.control().wire(),
                p.non_srg().unwrap_or(0),
                p.srg().unwrap_or(empty),
            ))?;
        }
    }
    let ids = [
        u::NL80211_HE_OBSS_PD_ATTR_MIN_OFFSET,
        u::NL80211_HE_OBSS_PD_ATTR_MAX_OFFSET,
        u::NL80211_HE_OBSS_PD_ATTR_NON_SRG_MAX_OFFSET,
        u::NL80211_HE_OBSS_PD_ATTR_BSS_COLOR_BITMAP,
        u::NL80211_HE_OBSS_PD_ATTR_PARTIAL_BSSID_BITMAP,
        u::NL80211_HE_OBSS_PD_ATTR_SR_CTRL,
    ];
    for mask in 0u8..64 {
        for min in 1u8..=20 {
            for max in 1u8..=20 {
                let mut values = [[0u8; 8]; 6];
                values[0][0] = min;
                values[1][0] = max;
                values[2][0] = (min + max - 2) % 20 + 1;
                values[5][0] = mask
                    .wrapping_mul(7)
                    .wrapping_add(min.wrapping_mul(11))
                    .wrapping_add(max.wrapping_mul(13));
                for (i, byte) in (0u8..8).zip(values[3].iter_mut()) {
                    *byte = mask.wrapping_add(i.wrapping_mul(17)).wrapping_add(min);
                }
                for (i, byte) in (0u8..8).zip(values[4].iter_mut()) {
                    *byte = mask.wrapping_add(i.wrapping_mul(29)).wrapping_add(max);
                }
                let mut body = [0; 64];
                let mut attrs = Attributes::new(&mut body);
                for (i, (id, value)) in ids.into_iter().zip(values.iter()).enumerate() {
                    if mask & (1 << i) != 0 {
                        let len = if i == 3 || i == 4 { 8 } else { 1 };
                        checked(attrs.push(id, &value[..len]))?;
                    }
                }
                let body_len = attrs.len();
                let mut wire = [0; 80];
                wire[0] = u::NL80211_CMD_START_AP;
                wire[1] = 1;
                let mut attrs = Attributes::new(&mut wire[4..]);
                checked(attrs.push(u::NL80211_ATTR_HE_OBSS_PD | NESTED, &body[..body_len]))?;
                let len = 4 + attrs.len();
                let mut index = [0; INDEX_LEN];
                let request = checked(RequestHeader::parse(&wire[..len], 1, Features::default()))?;
                let request = checked(request.validate(&mut index))?;
                match ControlConfig::from_request(&request) {
                    Ok(Some(config)) => {
                        checked(write!(out, "ctl 0 "))?;
                        checked(fields(
                            &mut out,
                            true,
                            config.control().wire(),
                            config.non_srg_max(),
                            config.fields(),
                        ))?;
                    }
                    Err(wireless_cfg80211::spatial_reuse::Error::Invalid) => {
                        checked(writeln!(out, "ctl -22"))?;
                    }
                    other => return Err(format!("unexpected {other:?}")),
                }
            }
        }
    }
    checked(out.flush())
}
