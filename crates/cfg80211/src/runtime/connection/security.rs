// SPDX-License-Identifier: GPL-2.0-only
//! Select protection from the original AP and STA association evidence.
use super::{Authentication, ManagementProtection};
use crate::dispatch::{
    Error, Limits, Qualified, Result,
    station::{self, Connect, Crypto, Mode},
};
use wireless_ieee80211::{
    element::{ElementId, Elements},
    security::rsn::Rsn,
};
use wireless_mac80211::mlme::{AuthOwner, policy::Algorithm};

// NL80211_WPA_VERSION_2 and NL80211_WPA_VERSION_3 both select RSN.
// In particular wpa_supplicant can send just VERSION_3 after split SAE.
const RSN_VERSIONS: u32 = (1 << 1) | (1 << 2);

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
                    || ap.group_cipher() != sta.group_cipher()
                    || crypto
                        .group
                        .is_some_and(|group| group != sta.group_cipher())
                    || !limits.ciphers.contains(&sta.group_cipher())
                    || !sta
                        .pairwise_suites()
                        .any(|suite| ap.pairwise_suites().any(|entry| entry == suite))
                    || !sta
                        .akm_suites()
                        .any(|suite| ap.akm_suites().any(|entry| entry == suite))
                    || sta.pairwise_suites().any(|suite| {
                        !limits.ciphers.contains(&suite)
                            || (crypto.pairwise.iter().next().is_some()
                                && !crypto.pairwise.iter().any(|allowed| allowed == suite))
                    })
                    || sta.akm_suites().any(|suite| {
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
                    && (ap.management_cipher() != sta.management_cipher()
                        || !limits.ciphers.contains(&sta.management_cipher()))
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

/// Match the concrete native Open/SAE authentication transport to the actual
/// advertised suite. An explicit split-authentication request need not
/// contain association security IEs yet, but it cannot select an AP that
/// offers no usable suite for that exchange.
const fn native_akm(algorithm: Algorithm, suite: u32) -> bool {
    match algorithm {
        // IEEE 802.1X, PSK, SHA256 variants, Suite-B, OWE and DPP.
        Algorithm::OPEN => matches!(
            suite,
            0x000f_ac01
                | 0x000f_ac02
                | 0x000f_ac05
                | 0x000f_ac06
                | 0x000f_ac0b
                | 0x000f_ac0c
                | 0x000f_ac12
                | 0x506f_9a02
        ),
        // SAE and SAE extended key. FT SAE requires its own exchange.
        Algorithm::SAE => matches!(suite, 0x000f_ac08 | 0x000f_ac18),
        _ => false,
    }
}

impl ManagementProtection {
    /// Qualify an actual AP for the native RSN or unprotected station
    /// association. Reject privacy downgrades and missing protected
    /// association evidence before choosing a candidate by signal strength.
    /// Unlike split authentication, association must supply its real RSNE.
    ///
    /// # Errors
    /// Incompatible privacy, unsupported security or invalid advertised
    /// or requested RSN policy.
    pub fn candidate(
        request: &Connect<'_>,
        limits: Limits<'_>,
        capability: u16,
        ap_ies: &[u8],
    ) -> Result<Self> {
        if request.mode == Mode::Authenticate {
            return Err(Error::INVALID);
        }
        let privacy = capability & 0x10 != 0;
        let ap = Rsn::from_ies(ap_ies).map_err(|_| Error::INVALID)?;
        let sta = Rsn::from_ies(request.ies).map_err(|_| Error::INVALID)?;
        if privacy != request.crypto.requires_protection()
            || privacy != ap.is_some()
            || privacy != sta.is_some()
            || privacy && request.crypto.wpa_versions & RSN_VERSIONS == 0
            || request.crypto.handshake_1x
        {
            return Err(Error::PERMISSION);
        }
        Self::negotiate(request.crypto, limits, ap_ies, request.ies)
    }
}

impl Authentication {
    /// Select a native Open System or userspace split SAE exchange from
    /// the actual request and AP security advertisement. Combined external
    /// authentication is not yet a qualified native transport. Explicit
    /// selectors never fall back to another authentication algorithm.
    ///
    /// # Errors
    /// Unavailable algorithm, inconsistent security or unsupported native
    /// exchange.
    pub fn native_candidate(
        request: &Connect<'_>,
        limits: Limits<'_>,
        capability: u16,
        ap_ies: &[u8],
    ) -> Result<Self> {
        let algorithm = request.auth.unwrap_or(0);
        let wire = station::algorithm_from_uapi(algorithm)?;
        let owner = match (request.mode, wire) {
            (Mode::Authenticate | Mode::Connect, Algorithm::OPEN) => AuthOwner::Open,
            (Mode::Authenticate, Algorithm::SAE) => AuthOwner::External(Algorithm::SAE),
            _ => return Err(Error::UNSUPPORTED),
        };
        let selected = Self { algorithm, owner };
        selected.validate(request, limits)?;
        let privacy = capability & 0x10 != 0;
        let rsn = Rsn::from_ies(ap_ies).map_err(|_| Error::INVALID)?;
        if privacy != rsn.is_some() {
            return Err(Error::PERMISSION);
        }
        if let Some(rsn) = rsn {
            if !limits.ciphers.contains(&rsn.group_cipher())
                || !rsn
                    .pairwise_suites()
                    .any(|cipher| limits.ciphers.contains(&cipher))
                || !rsn.akm_suites().any(|suite| {
                    // wpa_supplicant uses Open System for PMKSA caching.
                    // The station RSNE and PMKID arrive only at ASSOCIATE.
                    let cached_sae = request.mode == Mode::Authenticate
                        && wire == Algorithm::OPEN
                        && rsn.capable()
                        && native_akm(Algorithm::SAE, suite);
                    limits.akms.contains(&suite) && (native_akm(wire, suite) || cached_sae)
                })
                || wire == Algorithm::SAE && !rsn.capable()
                || rsn.required() && !limits.ciphers.contains(&rsn.management_cipher())
            {
                return Err(Error::UNSUPPORTED);
            }
        } else if wire != Algorithm::OPEN {
            return Err(Error::UNSUPPORTED);
        }
        match request.mode {
            Mode::Authenticate => {
                let _ = request.authentication()?;
            }
            Mode::Connect => {
                ManagementProtection::candidate(request, limits, capability, ap_ies)?;
                if let Some(sta) = Rsn::from_ies(request.ies).map_err(|_| Error::INVALID)?
                    && !sta.akm_suites().all(|suite| native_akm(wire, suite))
                {
                    return Err(Error::UNSUPPORTED);
                }
            }
            Mode::Associate => return Err(Error::INVALID),
        }
        Ok(selected)
    }

    /// Check the subsequent split association against the original
    /// authenticated algorithm as well as the actual AP RSNE.
    /// # Errors
    /// The association selects an incompatible security exchange.
    pub fn association_candidate(
        self,
        request: &Connect<'_>,
        limits: Limits<'_>,
        capability: u16,
        ap_ies: &[u8],
    ) -> Result<ManagementProtection> {
        if request.mode != Mode::Associate {
            return Err(Error::INVALID);
        }
        let management = ManagementProtection::candidate(request, limits, capability, ap_ies)?;
        let algorithm = station::algorithm_from_uapi(self.algorithm)?;
        match Rsn::from_ies(request.ies).map_err(|_| Error::INVALID)? {
            Some(sta) => {
                let cached_sae = algorithm == Algorithm::OPEN
                    && management.pmf
                    && sta.pmkids.is_some_and(|ids| ids.len() == 1)
                    && sta
                        .akm_suites()
                        .all(|suite| native_akm(Algorithm::SAE, suite));
                if !cached_sae && !sta.akm_suites().all(|suite| native_akm(algorithm, suite)) {
                    return Err(Error::UNSUPPORTED);
                }
            }
            None if algorithm == Algorithm::OPEN => {}
            _ => return Err(Error::UNSUPPORTED),
        }
        Ok(management)
    }
}
