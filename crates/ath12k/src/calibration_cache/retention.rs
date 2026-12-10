// SPDX-License-Identifier: GPL-2.0-only
//! Exact image-local observations of RRI/RFA retention and FCS eligibility.
//! A firmware decision, register operation result, and RF transaction
//! completion are separate events; none establishes the others.

use super::{Error, Validity, signed};
use crate::diagnostic_catalog::Release;

/// Register operation from the original HDT source site.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisterOperation {
    /// Ordinary register save.
    Save,
    /// Ordinary register restore.
    Restore,
    /// S2W home-channel restore.
    HomeRestore,
}

/// Retention call source, distinguishing attempts from returned results.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallSite {
    /// WBE regular save.
    Save,
    /// EDPD restore attempt.
    EdpdRestore,
    /// Ordinary restore return.
    RestoreReturn,
    /// S2W home save return.
    HomeSave,
    /// S2W home restore observation.
    HomeRestore,
}

/// Exact arguments passed to firmware retention operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    /// Original chain mask, preserved as bits.
    pub chain_mask: u32,
    /// Raw index or extended index as logged by this site.
    pub index: i32,
    /// Raw save flag.
    pub save: Validity,
    /// Raw restore flag.
    pub restore: Validity,
    /// Original retention group.
    pub group: i32,
    /// Original switching profile.
    pub switch_profile: i32,
}

impl Parameters {
    const fn decode(
        chain: u32,
        index: u32,
        save: u32,
        restore: u32,
        group: u32,
        profile: u32,
    ) -> Self {
        Self {
            chain_mask: chain,
            index: signed(index),
            save: Validity::decode(save),
            restore: Validity::decode(restore),
            group: signed(group),
            switch_profile: signed(profile),
        }
    }
}

/// One exact retention call observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Call {
    /// Source site and operation.
    pub site: CallSite,
    /// Original operation parameters.
    pub parameters: Parameters,
    /// Return code, present only where logged.
    pub result: Option<i32>,
    /// Original HDL time word, present only in the stock home-save site.
    pub duration_raw: Option<i32>,
}

/// Restore operation at which a slot was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestorePath {
    /// Ordinary restore.
    Normal,
    /// S2W home restore.
    Home,
}

/// Original firmware path taking its nominal profile after restore failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NominalPath {
    /// EMLSR switch profile.
    Emlsr,
    /// Channel switch.
    Channel,
    /// Retention set channel.
    RetentionChannel,
}

/// EDPD retention state field, not a global cache validity decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EdpdState {
    /// Restore-success field after the retention call.
    Restore,
    /// Save-success field after EDPD clear.
    Clear,
}

/// Source site of the asynchronous DPD save operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EdpdSaveSite {
    /// EDPD save.
    Save,
    /// EDPD save end.
    End,
}

/// ADT EDPD save observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EdpdSave {
    /// Original source site.
    pub site: EdpdSaveSite,
    /// Original chain mask.
    pub chain_mask: u32,
    /// Raw retention index.
    pub index: i32,
    /// Raw save flag.
    pub save: Validity,
    /// Raw restore flag.
    pub restore: Validity,
    /// Raw retention group.
    pub group: i32,
    /// Original module selector (not a switch profile).
    pub module: i32,
    /// Current save/restore slot.
    pub slot: i32,
    /// Original slot's save-success field.
    pub saved: Validity,
}

/// Firmware fast-switch eligibility decision path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EligibilityPath {
    /// WBE DTIM W2S eligibility.
    Dtim,
    /// Channel-switch eligibility.
    Channel {
        /// Original home-channel flag.
        home_channel: Validity,
    },
}

/// Explicit positive FCS eligibility observation, not a completed switch.
///
/// The firmware site is `IsDtimW2SFCS` or `IsChannelSwitchFCS`, not the
/// final RF operation. The reported slot may still fail during restore.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Eligibility {
    /// Original path.
    pub path: EligibilityPath,
    /// Raw PHY identifier.
    pub phy: i32,
    /// Raw FCS enable mask.
    pub enable_mask: u32,
    /// Current save/restore slot.
    pub slot: i32,
    /// Separately logged saved-slot index; do not assume equality to slot.
    pub saved_index: i32,
    /// Original save-success field at `saved_index`.
    pub saved: Validity,
}

/// Original source site reporting the retention input flag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputSite {
    /// DTIM save.
    DtimSave,
    /// S2W save.
    S2wSave,
    /// S2W restore.
    S2wRestore,
}

/// Decoded retention and eligibility diagnostics, without inferred completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Diagnostic {
    /// Result and raw HDL timing for one register operation.
    RegisterResult {
        /// Original operation.
        operation: RegisterOperation,
        /// Original return code.
        result: i32,
        /// Original HDL time word.
        duration_raw: i32,
    },
    /// A reported retention call.
    Call(Call),
    /// Restore rejected at an invalid slot.
    InvalidRestore {
        /// Original restore path.
        path: RestorePath,
        /// Raw PHY identifier.
        phy: i32,
        /// Raw switch profile.
        switch_profile: i32,
        /// Save/restore slot.
        slot: i32,
        /// Original save-success field.
        saved: Validity,
    },
    /// Explicit RRI restore failure.
    RestoreFailure {
        /// Raw PHY identifier.
        phy: i32,
        /// Raw switch profile.
        switch_profile: i32,
    },
    /// Firmware reports taking its nominal profile after RRI failure.
    Nominal {
        /// Original path.
        path: NominalPath,
        /// Original failure word.
        result: i32,
    },
    /// Original EDPD state observation.
    Edpd {
        /// Original source site.
        state: EdpdState,
        /// Raw success field.
        value: Validity,
    },
    /// ADT EDPD save observation.
    EdpdSave(EdpdSave),
    /// Original retention input flag.
    Input {
        /// Source site.
        site: InputSite,
        /// Original flag.
        value: Validity,
    },
    /// Explicit firmware fast-switch eligibility.
    Eligible(Eligibility),
    /// Home channel flags from the eligibility calculation.
    HomeFlags {
        /// Local home-channel flag.
        home_channel: Validity,
        /// Second-home-channel flag.
        home2: Validity,
    },
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Site {
    RegisterSave,
    RegisterRestore,
    RegisterHomeRestore,
    EdpdRestore,
    RestoreReturn,
    HomeSave,
    HomeRestore,
    InvalidRestore,
    InvalidHomeRestore,
    RestoreFailure,
    NominalEmlsr,
    NominalChannel,
    NominalRetention,
    EdpdRestoreState,
    EdpdClearState,
    EdpdSave,
    EdpdSaveEnd,
    DtimSaveInput,
    S2wSaveInput,
    S2wRestoreInput,
    EligibleChannel,
    HomeFlags,
    Save,
    EligibleDtim,
}

// Exact source-site IDs in the four verified catalogs.
const COMMON: [(Site, [u32; 4]); 22] = [
    (Site::RegisterSave, [3470, 3678, 3298, 3502]),
    (Site::RegisterRestore, [3477, 3685, 3304, 3508]),
    (Site::RegisterHomeRestore, [3490, 3698, 3312, 3516]),
    (Site::EdpdRestore, [3473, 3681, 3300, 3504]),
    (Site::RestoreReturn, [3474, 3682, 3301, 3505]),
    (Site::HomeSave, [3484, 3692, 3308, 3512]),
    (Site::HomeRestore, [3489, 3697, 3311, 3515]),
    (Site::InvalidRestore, [3478, 3686, 3305, 3509]),
    (Site::InvalidHomeRestore, [3491, 3699, 3313, 3517]),
    (Site::RestoreFailure, [3476, 3684, 3303, 3507]),
    (Site::NominalEmlsr, [8454, 8718, 8077, 8334]),
    (Site::NominalChannel, [8468, 8732, 8090, 8347]),
    (Site::NominalRetention, [8471, 8735, 8093, 8350]),
    (Site::EdpdRestoreState, [3475, 3683, 3302, 3506]),
    (Site::EdpdClearState, [8482, 8746, 8105, 8362]),
    (Site::EdpdSave, [4058, 4266, 3214, 3418]),
    (Site::EdpdSaveEnd, [4059, 4267, 3215, 3419]),
    (Site::DtimSaveInput, [3464, 3672, 3292, 3496]),
    (Site::S2wSaveInput, [3466, 3674, 3294, 3498]),
    (Site::S2wRestoreInput, [3472, 3680, 3299, 3503]),
    (Site::EligibleChannel, [8485, 8749, 8108, 8365]),
    (Site::HomeFlags, [8480, 8744, 8103, 8360]),
];

pub(super) fn lookup(image: usize, id: u32) -> Option<Site> {
    match (image, id) {
        (2, 3297) | (3, 3501) => Some(Site::Save),
        (2, 8101) | (3, 8358) => Some(Site::EligibleDtim),
        _ => COMMON
            .iter()
            .find_map(|(site, ids)| (ids[image] == id).then_some(*site)),
    }
}

fn call(site: Site, release: Release, words: &[u32]) -> Result<Diagnostic, Error> {
    let (site, result, duration_raw) = match (site, words) {
        (Site::Save, [_, _, _, _, _, _]) => (CallSite::Save, None, None),
        (Site::EdpdRestore, [_, _, _, _, _, _]) => (CallSite::EdpdRestore, None, None),
        (Site::HomeRestore, [_, _, _, _, _, _]) => (CallSite::HomeRestore, None, None),
        (Site::RestoreReturn, [_, _, _, _, _, _, rc]) => {
            (CallSite::RestoreReturn, Some(signed(*rc)), None)
        }
        (Site::HomeSave, [_, _, _, _, _, _, rc, time]) if release == Release::Stock => {
            (CallSite::HomeSave, Some(signed(*rc)), Some(signed(*time)))
        }
        (Site::HomeSave, [_, _, _, _, _, _, rc]) if release == Release::Wbe => {
            (CallSite::HomeSave, Some(signed(*rc)), None)
        }
        _ => return Err(Error::ArgumentCount),
    };
    let &[chain, index, save, restore, group, profile] =
        words.first_chunk::<6>().ok_or(Error::ArgumentCount)?;
    Ok(Diagnostic::Call(Call {
        site,
        parameters: Parameters::decode(chain, index, save, restore, group, profile),
        result,
        duration_raw,
    }))
}

fn outcome(site: Site, words: &[u32]) -> Result<Diagnostic, Error> {
    Ok(match (site, words) {
        (
            Site::RegisterSave | Site::RegisterRestore | Site::RegisterHomeRestore,
            &[result, time],
        ) => Diagnostic::RegisterResult {
            operation: match site {
                Site::RegisterSave => RegisterOperation::Save,
                Site::RegisterRestore => RegisterOperation::Restore,
                _ => RegisterOperation::HomeRestore,
            },
            result: signed(result),
            duration_raw: signed(time),
        },
        (Site::InvalidRestore | Site::InvalidHomeRestore, &[phy, profile, slot, saved]) => {
            Diagnostic::InvalidRestore {
                path: if site == Site::InvalidRestore {
                    RestorePath::Normal
                } else {
                    RestorePath::Home
                },
                phy: signed(phy),
                switch_profile: signed(profile),
                slot: signed(slot),
                saved: Validity::decode(saved),
            }
        }
        (Site::RestoreFailure, &[phy, profile]) => Diagnostic::RestoreFailure {
            phy: signed(phy),
            switch_profile: signed(profile),
        },
        (Site::NominalEmlsr | Site::NominalChannel | Site::NominalRetention, &[result]) => {
            Diagnostic::Nominal {
                path: match site {
                    Site::NominalEmlsr => NominalPath::Emlsr,
                    Site::NominalChannel => NominalPath::Channel,
                    _ => NominalPath::RetentionChannel,
                },
                result: signed(result),
            }
        }
        (Site::EdpdRestoreState | Site::EdpdClearState, &[value]) => Diagnostic::Edpd {
            state: if site == Site::EdpdRestoreState {
                EdpdState::Restore
            } else {
                EdpdState::Clear
            },
            value: Validity::decode(value),
        },
        (Site::DtimSaveInput | Site::S2wSaveInput | Site::S2wRestoreInput, &[value]) => {
            Diagnostic::Input {
                site: match site {
                    Site::DtimSaveInput => InputSite::DtimSave,
                    Site::S2wSaveInput => InputSite::S2wSave,
                    _ => InputSite::S2wRestore,
                },
                value: Validity::decode(value),
            }
        }
        _ => return Err(Error::ArgumentCount),
    })
}

pub(super) fn decode(site: Site, release: Release, words: &[u32]) -> Result<Diagnostic, Error> {
    match site {
        Site::Save
        | Site::EdpdRestore
        | Site::RestoreReturn
        | Site::HomeSave
        | Site::HomeRestore => call(site, release, words),
        Site::EdpdSave | Site::EdpdSaveEnd => {
            let &[chain, index, save, restore, group, module, slot, saved] = words else {
                return Err(Error::ArgumentCount);
            };
            Ok(Diagnostic::EdpdSave(EdpdSave {
                site: if site == Site::EdpdSave {
                    EdpdSaveSite::Save
                } else {
                    EdpdSaveSite::End
                },
                chain_mask: chain,
                index: signed(index),
                save: Validity::decode(save),
                restore: Validity::decode(restore),
                group: signed(group),
                module: signed(module),
                slot: signed(slot),
                saved: Validity::decode(saved),
            }))
        }
        Site::EligibleChannel | Site::EligibleDtim => {
            let (path, fields) = match (site, words) {
                (Site::EligibleChannel, [fields @ .., home]) if fields.len() == 5 => (
                    EligibilityPath::Channel {
                        home_channel: Validity::decode(*home),
                    },
                    fields,
                ),
                (Site::EligibleDtim, [_, _, _, _, _]) => (EligibilityPath::Dtim, words),
                _ => return Err(Error::ArgumentCount),
            };
            let &[phy, mask, slot, saved_index, saved] = fields else {
                return Err(Error::ArgumentCount);
            };
            Ok(Diagnostic::Eligible(Eligibility {
                path,
                phy: signed(phy),
                enable_mask: mask,
                slot: signed(slot),
                saved_index: signed(saved_index),
                saved: Validity::decode(saved),
            }))
        }
        Site::HomeFlags => {
            let &[home, home2] = words else {
                return Err(Error::ArgumentCount);
            };
            Ok(Diagnostic::HomeFlags {
                home_channel: Validity::decode(home),
                home2: Validity::decode(home2),
            })
        }
        _ => outcome(site, words),
    }
}
