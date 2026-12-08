// SPDX-License-Identifier: GPL-2.0-only
//! Select protection from the original AP and STA association evidence.
use super::ManagementProtection;
use crate::dispatch::{Error, Limits, Qualified, Result, station::Crypto};
use wireless_ieee80211::{
    element::{ElementId, Elements},
    security::rsn::Rsn,
};

fn beacon(ies: &[u8]) -> Result<bool> {
    let mut result = None;
    for element in Elements::new(ies) {
        let element = element.map_err(|_| Error::INVALID)?;
        if element.id == ElementId::Standard(127) {
            // Extended capabilities bit 84: beacon protection.
            let supported = element.payload.get(10).is_some_and(|byte| byte & 0x10 != 0);
            if result.replace(supported).is_some() {
                return Err(Error::INVALID);
            }
        }
    }
    Ok(result.unwrap_or(false))
}

impl ManagementProtection {
    /// Derive PMF and beacon protection from the exact selected AP RSNE
    /// and original outgoing association IEs, constrained by the admitted
    /// userspace crypto policy and actual frontend cipher support.
    ///
    /// # Errors
    /// Invalid RSN geometry, conflicting policy, or unsupported negotiated
    /// management protection.
    pub fn negotiate(
        crypto: Crypto<'_>,
        limits: Limits<'_>,
        ap_ies: &[u8],
        sta_ies: &[u8],
    ) -> Result<Self> {
        let ap = Rsn::from_ies(ap_ies).map_err(|_| Error::INVALID)?;
        let sta = Rsn::from_ies(sta_ies).map_err(|_| Error::INVALID)?;
        let ap_beacon = beacon(ap_ies)?;
        let sta_beacon = beacon(sta_ies)?;
        let pmf = match (ap, sta) {
            (Some(ap), Some(sta)) => {
                if !crypto.requires_protection()
                    || ap.group != sta.group
                    || crypto.group.is_some_and(|group| group != sta.group)
                    || !limits.ciphers.contains(&sta.group)
                    || !sta.pairwise.iter().any(|suite| ap.pairwise.contains(suite))
                    || !sta.akms.iter().any(|suite| ap.akms.contains(suite))
                    || sta.pairwise.iter().any(|suite| {
                        !limits.ciphers.contains(&suite)
                            || (crypto.pairwise.iter().next().is_some()
                                && !crypto.pairwise.iter().any(|allowed| allowed == suite))
                    })
                    || sta.akms.iter().any(|suite| {
                        !limits.akms.contains(&suite)
                            || (crypto.akms.iter().next().is_some()
                                && !crypto.akms.iter().any(|allowed| allowed == suite))
                    })
                {
                    return Err(Error::INVALID);
                }
                let selected = ap.capable() && sta.capable();
                if (ap.required() || sta.required()) && !selected {
                    return Err(Error::PERMISSION);
                }
                if selected
                    && (ap.management != sta.management
                        || !limits.ciphers.contains(&sta.management))
                {
                    return Err(Error::UNSUPPORTED);
                }
                selected
            }
            (ap, sta) => {
                if sta.is_some() || ap.is_some_and(Rsn::required) || crypto.wpa_versions & !1 != 0 {
                    return Err(Error::INVALID);
                }
                false
            }
        };
        if !match crypto.mfp {
            0 => !pmf,
            1 => pmf,
            2 => true,
            _ => false,
        } {
            return Err(Error::PERMISSION);
        }
        let beacon = pmf && ap_beacon && sta_beacon;
        if beacon && !limits.features.contains(Qualified::BEACON_PROTECTION) {
            return Err(Error::UNSUPPORTED);
        }
        Ok(Self { pmf, beacon })
    }
}
