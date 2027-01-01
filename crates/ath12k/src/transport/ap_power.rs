// SPDX-License-Identifier: GPL-2.0-only
//! Stock AP programming before the native VDEV start.

use super::{CommandFrame, Error, Purpose, Reservation, Transport, VifTarget};
use crate::{
    ce_hw::Chip,
    htc::Endpoint,
    radio_profile::HE_SERVICE,
    regulatory, vdev, wmi,
    wmi_init::{BandLimits, Plan, Startup},
    wmi_vdev,
};
use core::num::NonZeroU64;
use wireless_ieee80211::channel::Band;

const COMMAND: u32 = 0x4003;
const PARAMETER_TAG: wmi::Tag = wmi::Tag(0x52);
const COMMAND_BYTES: usize = 20;
const TX_CHAIN_MASK: u32 = 1;
const RX_CHAIN_MASK: u32 = 2;
const TXPOWER_LIMIT2G: u32 = 3;
const TXPOWER_LIMIT5G: u32 = 4;
const CHANNEL_36_MHZ: u32 = 5180;
const MODE_11AX_HE20: u8 = 16;
const ALLOW_HE: u32 = 1 << 17;

/// A PDEV setting selected by the native AP start owner in this order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApPowerStep {
    /// Program the original selected TX chain mask.
    TxChains,
    /// Program the original selected RX chain mask.
    RxChains,
    /// Program the original admitted channel power ceiling in half dBm.
    PowerLimit,
}

impl ApPowerStep {
    /// Step to prepare after publishing the original pending reservation.
    #[must_use = "advance only after consuming the original reservation"]
    pub const fn next(self) -> Option<Self> {
        match self {
            Self::TxChains => Some(Self::RxChains),
            Self::RxChains => Some(Self::PowerLimit),
            Self::PowerLimit => None,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum PowerBand {
    Integrated,
    Companion,
}

impl PowerBand {
    pub(super) const fn select(chip: Chip, profile: wmi_vdev::StartProfile) -> Option<Self> {
        let channel = profile.channel;
        match chip {
            Chip::Ipq5332 if channel.primary_mhz >= 2400 && channel.primary_mhz <= 2500 => {
                Some(Self::Integrated)
            }
            Chip::Qcn6432
                if channel.primary_mhz == CHANNEL_36_MHZ
                    && channel.center_mhz == CHANNEL_36_MHZ
                    && channel.mode == MODE_11AX_HE20
                    && channel.flags & !ALLOW_HE == 0
                    && profile.cac_duration_ms == 0
                    && profile.punct_bitmap == u32::MAX
                    && i8::from_le_bytes([channel.max_power]) > 0
                    && i8::from_le_bytes([channel.max_reg_power]) > 0 =>
            {
                Some(Self::Companion)
            }
            _ => None,
        }
    }

    pub(super) fn limits(self, plan: &Plan, startup: &Startup) -> Option<BandLimits> {
        let radio = plan.radio();
        match self {
            Self::Integrated => radio.band(Band::Ghz2),
            // Stock passes the discovered PDEV as a u8. The PHY projection
            // also requires HE service and at most eight streams per mask.
            Self::Companion
                if (1..=u16::from(u8::MAX)).contains(&radio.pdev())
                    && startup.supports_service(HE_SERVICE) =>
            {
                radio
                    .band(Band::Ghz5)
                    .filter(|limits| limits.streams().is_some_and(|s| s.tx <= 8 && s.rx <= 8))
            }
            Self::Companion => None,
        }
    }

    const fn parameter(self, step: ApPowerStep) -> u32 {
        match (self, step) {
            (_, ApPowerStep::TxChains) => TX_CHAIN_MASK,
            (_, ApPowerStep::RxChains) => RX_CHAIN_MASK,
            (Self::Integrated, ApPowerStep::PowerLimit) => TXPOWER_LIMIT2G,
            (Self::Companion, ApPowerStep::PowerLimit) => TXPOWER_LIMIT5G,
        }
    }
}

pub(super) fn owns_command(id: wmi::MessageId, payload: &[u8]) -> bool {
    if id.get() != COMMAND {
        return false;
    }
    let Ok(message) = wmi::Message::parse(payload) else {
        return true;
    };
    message.tlvs.iter().any(|record| {
        record.tag == PARAMETER_TAG
            && record
                .value
                .get(4..)
                .and_then(<[u8]>::first_chunk::<4>)
                .is_some_and(|word| {
                    matches!(u32::from_le_bytes(*word), TX_CHAIN_MASK..=TXPOWER_LIMIT5G)
                })
    })
}

fn value(
    step: ApPowerStep,
    power_band: PowerBand,
    band: BandLimits,
    profile: wmi_vdev::StartProfile,
    firmware_max_dbm: u32,
) -> Result<u32, Error> {
    let channel = profile.channel;
    if !band.contains(channel.primary_mhz)
        || !band.contains(channel.center_mhz)
        || band.streams() != Some(profile.streams)
        || (power_band == PowerBand::Integrated && band.tx_chains.count_ones() != 2)
        || firmware_max_dbm == 0
    {
        return Err(Error::ApPower);
    }
    Ok(match step {
        ApPowerStep::TxChains => band.tx_chains,
        ApPowerStep::RxChains => band.rx_chains,
        // Stock uses a zero lower bound because the firmware's advertised
        // minimum can mirror its maximum. The VDEV fields are whole dBm.
        ApPowerStep::PowerLimit => {
            2 * u32::from(channel.max_power.min(channel.max_reg_power)).min(firmware_max_dbm)
        }
    })
}

fn encode(pdev: u32, parameter: u32, value: u32, output: &mut [u8]) {
    for (bytes, word) in output.as_chunks_mut::<4>().0.iter_mut().zip([
        COMMAND,
        (u32::from(PARAMETER_TAG.0) << 16) | 0x000c,
        pdev,
        parameter,
        value,
    ]) {
        *bytes = word.to_le_bytes();
    }
}

impl Transport {
    fn ap_setup_route(&self, target: VifTarget) -> Result<(Endpoint, NonZeroU64), Error> {
        let ready = self.regulatory_idle()?;
        if target.radio != ready.radio() {
            return Err(Error::WrongRadioPlan);
        }
        let snapshot = self.vdevs.snapshot(target)?;
        if snapshot.kind != Some(wmi_vdev::Kind::Ap) || snapshot.state.phase != vdev::Phase::Created
        {
            return Err(vdev::Error::WrongPhase.into());
        }
        if !self.rf_programmed() {
            return Err(regulatory::Error::NotProgrammed.into());
        }
        let program = self
            .regulatory
            .programmed_ticket()
            .ok_or(regulatory::Error::NotProgrammed)?;
        Ok((ready.plan().endpoint(), program.serial))
    }

    pub(super) fn validate_ap_setup_publication(
        &self,
        reservation: &Reservation,
    ) -> Result<(), Error> {
        if let Purpose::ApSetup { target, program } = reservation.purpose
            && self.ap_setup_route(target)? != (reservation.header.endpoint, program)
        {
            return Err(regulatory::Error::Stale.into());
        }
        Ok(())
    }

    /// Reserve one stock PDEV setup command for an exact, inactive AP.
    /// The caller must pass the currently admitted, board-qualified VDEV
    /// profile and publish the chain commands and power ceiling before START.
    /// Companion setup accepts only HE20 on the original 5180 MHz channel.
    /// The PDEV command has no command-specific firmware response.
    ///
    /// # Errors
    /// Stale radio, no active regulatory program, another active RF owner,
    /// wrong VDEV phase or band, invalid power or chain settings, or no credits.
    pub fn prepare_ap_power(
        &mut self,
        target: VifTarget,
        profile: wmi_vdev::StartProfile,
        step: ApPowerStep,
    ) -> Result<CommandFrame<{ COMMAND_BYTES + 8 }, ApPowerStep>, Error> {
        let (endpoint, program) = self.ap_setup_route(target)?;
        let ready = self.runtime_radio()?;
        let plan = ready.plan();
        let power_band = PowerBand::select(plan.chip(), profile).ok_or(Error::ApPower)?;
        let startup = self.discovery.as_ref().ok_or(Error::ApPower)?;
        let band = power_band.limits(plan, startup).ok_or(Error::ApPower)?;
        let firmware_max_dbm = startup.max_tx_power().ok_or(Error::ApPower)?;
        let value = value(step, power_band, band, profile, firmware_max_dbm)?;
        let mut reservation = self.reserve(endpoint, COMMAND_BYTES)?;
        reservation.purpose = Purpose::ApSetup { target, program };
        let mut frame = [0; COMMAND_BYTES + 8];
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        // The original WMI PDEV is distinct from the host ring and LMAC index.
        encode(
            target.radio.firmware_pdev,
            power_band.parameter(step),
            value,
            &mut frame[8..],
        );
        Ok(CommandFrame {
            frame,
            reservation,
            ticket: step,
        })
    }

    /// Reserve stock WMM programming for the original inactive AP VDEV.
    /// The caller serializes and revalidates the signed grant used to
    /// compute the queues. This command has no firmware response.
    ///
    /// # Errors
    /// Stale radio, no active firmware regulatory program, another active
    /// RF owner, wrong VDEV phase or insufficient negotiated WMI credits.
    pub fn prepare_ap_wmm(
        &mut self,
        target: VifTarget,
        edca: wmi_vdev::ApEdca,
    ) -> Result<CommandFrame<{ wmi_vdev::ApEdca::COMMAND_BYTES + 8 }, VifTarget>, Error> {
        let (endpoint, program) = self.ap_setup_route(target)?;
        let mut reservation = self.reserve(endpoint, wmi_vdev::ApEdca::COMMAND_BYTES)?;
        reservation.purpose = Purpose::ApSetup { target, program };
        let mut frame = [0; wmi_vdev::ApEdca::COMMAND_BYTES + 8];
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        frame[8..].copy_from_slice(&edca.encode(target));
        Ok(CommandFrame {
            frame,
            reservation,
            ticket: target,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stock_pdev_chain_masks_and_half_dbm_ceiling() -> Result<(), Error> {
        let band = BandLimits {
            range: [2412, 2472],
            max_bw: 1,
            tx_chains: 0b0101,
            rx_chains: 0b0011,
        };
        let profile = wmi_vdev::StartProfile {
            channel: wmi_vdev::Channel {
                primary_mhz: 2412,
                center_mhz: 2412,
                mode: 6,
                flags: 0,
                max_power: 20,
                max_reg_power: 20,
                max_antenna_gain: 6,
            },
            streams: wmi_vdev::Streams { tx: 2, rx: 2 },
            he_ops: 0,
            cac_duration_ms: 0,
            regdomain: 0,
            punct_bitmap: u32::MAX,
        };
        let mut step = Some(ApPowerStep::TxChains);
        for (parameter, setting) in [(1, 5), (2, 3), (3, 40)] {
            let current = step.ok_or(Error::ApPower)?;
            let mut command = [0; COMMAND_BYTES];
            encode(
                2,
                PowerBand::Integrated.parameter(current),
                value(current, PowerBand::Integrated, band, profile, 30)?,
                &mut command,
            );
            assert_eq!(
                command,
                [
                    3, 0x40, 0, 0, 12, 0, 0x52, 0, 2, 0, 0, 0, parameter, 0, 0, 0, setting, 0, 0, 0
                ]
            );
            step = current.next();
        }
        assert_eq!(step, None);
        let cap = |profile, firmware_max| {
            value(
                ApPowerStep::PowerLimit,
                PowerBand::Integrated,
                band,
                profile,
                firmware_max,
            )
        };
        assert_eq!(cap(profile, 17), Ok(34));
        assert_eq!(cap(profile, 0), Err(Error::ApPower));
        let one_chain = BandLimits {
            tx_chains: 0b0100,
            ..band
        };
        let single_stream = wmi_vdev::StartProfile {
            streams: wmi_vdev::Streams { tx: 1, rx: 2 },
            ..profile
        };
        assert_eq!(
            value(
                ApPowerStep::TxChains,
                PowerBand::Integrated,
                one_chain,
                single_stream,
                30
            ),
            Err(Error::ApPower)
        );
        let mut profile = profile;
        profile.channel.max_reg_power = 15;
        assert_eq!(cap(profile, 30), Ok(30));
        profile.channel.max_power = 13;
        assert_eq!(cap(profile, 30), Ok(26));
        profile.streams.rx = 1;
        assert_eq!(cap(profile, 30), Err(Error::ApPower));
        profile.streams.rx = 2;
        profile.channel.primary_mhz = 5180;
        assert_eq!(cap(profile, 30), Err(Error::ApPower));
        Ok(())
    }
}
