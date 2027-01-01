// SPDX-License-Identifier: BSD-3-Clause-Clear
// Wire layout derived from ath12k/wmi.h and ath12k/wmi.c.
//! Stock VDEV queue configuration for native AP startup.

use super::{Error, MessageId, Tag, VifTarget, tlv, words};
use wireless_cfg80211::regulatory::{Admission, Edca, Phy};
use wireless_mac80211::tx_scheduler::Ac;

const TAG: Tag = Tag(0xc7);

// mac80211 ieee80211_set_wmm_default(), OFDM AP, in Linux AC order.
const OFDM_AP: [Edca; 4] = [
    Edca {
        cw_min: 3,
        cw_max: 7,
        cot: 1504 / 32,
        aifsn: 2,
    },
    Edca {
        cw_min: 7,
        cw_max: 15,
        cot: 3008 / 32,
        aifsn: 2,
    },
    Edca {
        cw_min: 15,
        cw_max: 1023,
        cot: 0,
        aifsn: 3,
    },
    Edca {
        cw_min: 15,
        cw_max: 1023,
        cot: 0,
        aifsn: 7,
    },
];

/// Local AP transmit queue parameters in Linux access-category order.
/// Client-facing advertised contention parameters have their own owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApEdca([Edca; 4]);

impl ApEdca {
    /// WMI header, fixed record with four AC structures, and parameter type.
    pub const COMMAND_BYTES: usize = 128;

    /// Program the stock OFDM AP queues even without extra WMM restrictions.
    /// A signed rule can only tighten those local transmit parameters.
    /// Other PHY classes have no default queue table here.
    /// Callers must revalidate the original grant through publication.
    ///
    /// # Errors
    /// A restricted waveform outside the native OFDM/HE AP contract, or
    /// a restriction that cannot be represented by the stock queue contract.
    pub fn for_admission(admission: &Admission, phy: Phy) -> Result<Option<Self>, Error> {
        let native = matches!(phy, Phy::Ofdm | Phy::He);
        let Some(wmm) = admission.wmm else {
            return Ok(native.then_some(Self(OFDM_AP)));
        };
        if !native {
            return Err(Error::InvalidRequest);
        }
        let mut queues = OFDM_AP;
        for (queue, limit) in queues.iter_mut().zip(wmm.ap) {
            if limit.cw_min == 0
                || limit.cw_min > limit.cw_max
                || limit.cw_max > 32767
                || !(limit.cw_min + 1).is_power_of_two()
                || !(limit.cw_max + 1).is_power_of_two()
                || limit.aifsn == 0
            {
                return Err(Error::InvalidRequest);
            }
            // ieee80211_regulatory_limit_wmm_params(). Both inputs already
            // represent channel occupancy time in complete 32-us units.
            queue.cw_min = queue.cw_min.max(limit.cw_min);
            queue.cw_max = queue.cw_max.max(limit.cw_max);
            queue.aifsn = queue.aifsn.max(limit.aifsn);
            queue.cot = queue.cot.min(limit.cot);
        }
        Ok(Some(Self(queues)))
    }

    pub(crate) fn encode(self, target: VifTarget) -> [u8; Self::COMMAND_BYTES] {
        // Stock uses the same fixed-command tag inside each AC record and
        // numbers the firmware queues BE, BK, VI, VO.
        let mut out = [0; Self::COMMAND_BYTES];
        words(
            &mut out[..12],
            &[
                MessageId::VDEV_SET_WMM_PARAMS.get(),
                tlv(TAG, 120),
                target.vdev,
            ],
        );
        for (ac, record) in [Ac::BestEffort, Ac::Background, Ac::Video, Ac::Voice]
            .into_iter()
            .zip(out[12..124].as_chunks_mut::<28>().0)
        {
            let queue = self.0[ac.index()];
            words(
                record,
                &[
                    tlv(TAG, 24),
                    u32::from(queue.cw_min),
                    u32::from(queue.cw_max),
                    u32::from(queue.aifsn),
                    u32::from(queue.cot),
                    0, // ACM
                    0, // No-ACK
                ],
            );
        }
        // wmm_param_type remains zero, as in ath12k_wmi_send_wmm_update_cmd().
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wireless_cfg80211::regulatory::Wmm;

    fn edca(cw_min: u16, cw_max: u16, aifsn: u8, cot: u16) -> Edca {
        Edca {
            cw_min,
            cw_max,
            cot,
            aifsn,
        }
    }

    #[test]
    fn signed_etsi_limits_use_ap_role_and_whole_txop_units() -> Result<(), Error> {
        // 2026.09.03 ETSI rule, in Linux AC order. Client constraints
        // differ from AP constraints and must never select the AP queues.
        let wmm = Wmm {
            client: [
                edca(3, 7, 2, 2000 / 32),
                edca(7, 15, 2, 4000 / 32),
                edca(15, 1023, 3, 6000 / 32),
                edca(15, 1023, 7, 6000 / 32),
            ],
            ap: [
                edca(3, 7, 1, 2000 / 32),
                edca(7, 15, 1, 4000 / 32),
                edca(15, 63, 3, 6000 / 32),
                edca(15, 1023, 7, 6000 / 32),
            ],
        };
        let admission = Admission {
            wmm: Some(wmm),
            ..Admission::default()
        };
        assert_eq!(
            ApEdca::for_admission(&admission, Phy::Ofdm)?,
            Some(ApEdca(OFDM_AP))
        );
        assert_eq!(
            ApEdca::for_admission(&admission, Phy::He)?,
            Some(ApEdca(OFDM_AP))
        );
        assert_eq!(
            ApEdca::for_admission(&admission, Phy::Cck),
            Err(Error::InvalidRequest)
        );
        Ok(())
    }

    #[test]
    fn no_rule_uses_defaults_only_for_the_supported_waveforms() -> Result<(), Error> {
        for phy in [Phy::Ofdm, Phy::He] {
            assert_eq!(
                ApEdca::for_admission(&Admission::default(), phy)?,
                Some(ApEdca(OFDM_AP))
            );
        }
        for phy in [Phy::Cck, Phy::Eht] {
            assert_eq!(ApEdca::for_admission(&Admission::default(), phy)?, None);
        }
        Ok(())
    }

    #[test]
    fn malformed_limits_never_fall_back_to_defaults() {
        for malformed in [
            edca(0, 7, 2, 20),
            edca(5, 7, 2, 20),
            edca(15, 7, 2, 20),
            edca(7, u16::MAX, 2, 20),
            edca(7, 15, 0, 20),
        ] {
            let mut ap = OFDM_AP;
            ap[Ac::Video.index()] = malformed;
            let admission = Admission {
                wmm: Some(Wmm {
                    client: OFDM_AP,
                    ap,
                }),
                ..Admission::default()
            };
            assert_eq!(
                ApEdca::for_admission(&admission, Phy::Ofdm),
                Err(Error::InvalidRequest)
            );
        }
    }
}
