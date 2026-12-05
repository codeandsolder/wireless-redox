// SPDX-License-Identifier: GPL-2.0-only
//! Compare the native decoder and notifications with pinned original Linux C.
use core::{
    fmt::Display,
    num::{NonZeroU32, NonZeroU64},
    str::FromStr,
};
use std::io::{self, BufRead};
use wireless_cfg80211::nl80211::{
    Interface, MichaelEvent,
    decoder::{AckText, Diagnostic, Features, INDEX_LEN, RequestHeader},
    uapi::{NL80211_ATTR_MAX, NL80211_CMD_ADD_LINK, NL80211_CMD_CONNECT},
};
use wireless_mac80211::{
    pmf::{Error as PmfError, Notice, Unprotected},
    rx_fragments::PacketNumber,
    rx_security::{Algorithm, Install, Keys, Outcome, Scope, Traffic},
};

fn field<T: FromStr>(parts: &mut core::str::SplitWhitespace<'_>) -> Result<T, String>
where
    T::Err: Display,
{
    parts
        .next()
        .ok_or("missing field")?
        .parse::<T>()
        .map_err(|e| e.to_string())
}

fn hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    (0..hex.len())
        .step_by(2)
        .map(|at| {
            u8::from_str_radix(hex.get(at..at + 2).ok_or("hex")?, 16).map_err(|e| e.to_string())
        })
        .collect()
}

fn check_request(line: &str) -> Result<(), String> {
    let mut parts = line.split_whitespace();
    let strict = field::<u8>(&mut parts)? == 1;
    let errno = field::<i32>(&mut parts)?;
    let offset = field::<i64>(&mut parts)?;
    let policy = field::<u32>(&mut parts)?;
    let message = parts.next().ok_or("missing extack text")?;
    let message = if message == "-" {
        None
    } else {
        Some(hex_bytes(message)?)
    };
    let expected_hash = field::<u64>(&mut parts)?;
    let command = if strict {
        NL80211_CMD_ADD_LINK
    } else {
        NL80211_CMD_CONNECT
    };
    let mut payload = vec![command, 1, 0, 0];
    payload.extend(hex_bytes(parts.next().unwrap_or_default())?);
    let mut index = [0; INDEX_LEN];
    let result = RequestHeader::parse(&payload, 1, Features::default())
        .and_then(|header| header.validate(&mut index));
    match result {
        Ok(request) => {
            if errno != 0 {
                return Err(format!("expected errno {errno}, accepted"));
            }
            let actual = request.warning().map(Diagnostic::text);
            if actual.as_ref().map(AckText::bytes) != message.as_deref()
                || policy != 0
                || offset != -1
            {
                return Err(format!("success extack mismatch: {:?}", request.warning()));
            }
            let hash = (0..=NL80211_ATTR_MAX).fold(14_695_981_039_346_656_037u64, |hash, id| {
                let position = request.get(id).map_or(0, |attr| attr.offset() as u64);
                (hash ^ position).wrapping_mul(1_099_511_628_211)
            });
            if hash != expected_hash {
                return Err(format!("attribute table hash {hash} != {expected_hash}"));
            }
        }
        Err(error) => {
            let actual = error.diagnostic.map(Diagnostic::text);
            if error.errno.linux() != errno
                || error.offset != usize::try_from(offset).ok()
                || error
                    .policy
                    .map_or(0, wireless_cfg80211::nl80211::decoder::PolicyRef::wire)
                    != policy
                || actual.as_ref().map(AckText::bytes) != message.as_deref()
            {
                return Err(format!(
                    "expected errno {errno}, offset {offset}, policy {policy:#x}, message {message:?}, got {error:?}"
                ));
            }
        }
    }
    Ok(())
}

fn interface(parts: &mut core::str::SplitWhitespace<'_>) -> Result<Interface, String> {
    Ok(Interface {
        wiphy: field(parts)?,
        ifindex: NonZeroU32::new(field(parts)?).ok_or("zero ifindex")?,
    })
}

fn check_michael(parts: &mut core::str::SplitWhitespace<'_>) -> Result<(), String> {
    let interface = interface(parts)?;
    let kind = field::<u8>(parts)?;
    let index = field::<u8>(parts)?;
    let i = field::<u8>(parts)?;
    let expected = hex_bytes(parts.next().ok_or("reply bytes")?)?;
    let peer = NonZeroU64::MIN;
    let scope = if kind == 1 {
        Scope::Pairwise { peer }
    } else {
        Scope::Group { peer, link: peer }
    };
    let mut keys = Keys::new(scope, true);
    let mut material = Some([42u8; 32]);
    let mut retired = None;
    let Install::Program(operation) = keys
        .stage(index, Algorithm::Tkip, None, &mut material, &mut retired)
        .map_err(|e| format!("{e:?}"))?
    else {
        return Err("install".into());
    };
    keys.finish_install(operation, Outcome::Accepted)
        .map_err(|e| format!("{e:?}"))?;
    let pn = PacketNumber::new(u64::from_le_bytes([
        i + 1,
        i + 2,
        i + 3,
        i + 4,
        i + 5,
        i + 6,
        0,
        0,
    ]))
    .ok_or("PN")?;
    let ticket = keys
        .preflight(operation.identity(), Traffic::NonQos, &[pn])
        .map_err(|e| format!("{e:?}"))?;
    let failure = keys
        .michael_failure(ticket, [2, 1, 2, 3, 4, i])
        .map_err(|e| format!("{e:?}"))?;
    let event = MichaelEvent { interface, failure };
    let mut actual = [0; MichaelEvent::PAYLOAD_BYTES];
    let len = event.encode(&mut actual).map_err(|e| format!("{e:?}"))?;
    if actual[..len] != expected {
        return Err(format!("reply mismatch: {actual:02x?} != {expected:02x?}"));
    }
    Ok(())
}

// Allocate through the real inventory to reproduce the original oracle's
// sparse, nonzero wiphy indices without manufacturing an identity.
fn notification_interface(
    interface: Interface,
) -> Result<wireless_cfg80211::dispatch::replies::Mlme, String> {
    use wireless_cfg80211::inventory::{
        Authority, FrequencyRange, Generations, Interface as Registration, Link, Profile, Radio,
        Wiphy,
        capability::{Common, Role},
    };
    let ns = NonZeroU64::MIN;
    let profile = Profile {
        radios: &[Radio {
            id: ns,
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
        }],
        software_roles: 0,
        combinations: &[],
    };
    let mut authority = Authority::new(
        Generations::default(),
        [None::<Wiphy<Profile<'_>>>; 1],
        [None::<Registration>; 1],
        [None::<Link>; 1],
    )
    .map_err(|e| format!("{e:?}"))?;
    let mut registry = authority.registry();
    for _ in 0..interface.wiphy {
        let retired = registry
            .reserve_wiphy(ns, profile)
            .map_err(|e| format!("{e:?}"))?;
        let _profile = registry
            .cancel_wiphy(retired)
            .map_err(|e| format!("{e:?}"))?;
    }
    let wiphy = registry
        .reserve_wiphy(ns, profile)
        .map_err(|e| format!("{e:?}"))?;
    registry
        .publish_wiphy(wiphy)
        .map_err(|e| format!("{e:?}"))?;
    Ok(wireless_cfg80211::dispatch::replies::Mlme {
        wiphy,
        ifindex: interface.ifindex,
        namespace: ns,
    })
}

fn check_mlme(parts: &mut core::str::SplitWhitespace<'_>) -> Result<(), String> {
    let interface = interface(parts)?;
    let subtype = field::<u8>(parts)?;
    let body = field::<usize>(parts)?;
    let i = field::<u8>(parts)?;
    let expected = hex_bytes(parts.next().ok_or("reply bytes")?)?;
    let mut frame = vec![0; 24 + body];
    frame[0] = subtype << 4;
    frame[4..10].fill(255);
    let peer = [2, 1, 2, 3, 4, i];
    frame[10..16].copy_from_slice(&peer);
    frame[16..22].copy_from_slice(&peer);
    let reason = if subtype == 8 {
        Unprotected::Beacon
    } else {
        Unprotected::Disconnect
    };
    let notice = Notice::from_rejection(&frame, PmfError::Unprotected(reason)).ok_or("notice")?;
    let mut actual = vec![0; expected.len()];
    let event = notification_interface(interface)?
        .unprotected(
            &mut wireless_mac80211::pmf::NoticeGate::new(),
            notice,
            0,
            wireless_cfg80211::dispatch::replies::Encoding::new(&mut actual, 0, false),
        )
        .map_err(|e| format!("{e:?}"))?
        .ok_or("throttled")?;
    let len = event.length;
    if actual[..len] != expected {
        return Err(format!("reply mismatch: {actual:02x?} != {expected:02x?}"));
    }
    Ok(())
}

fn main() -> Result<(), String> {
    let mut requests = 0;
    let mut replies = 0;
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let mut parts = line.split_whitespace();
        let result = match parts.next() {
            Some("michael") => {
                replies += 1;
                check_michael(&mut parts)
            }
            Some("mlme") => {
                replies += 1;
                check_mlme(&mut parts)
            }
            _ => {
                requests += 1;
                check_request(&line)
            }
        };
        result.map_err(|e| format!("fixture {}: {e}: {line}", requests + replies))?;
    }
    if requests == 0 || replies == 0 {
        return Err("empty reference corpus".into());
    }
    println!("Matched {requests} original C request fixtures and {replies} notification payloads.");
    Ok(())
}
