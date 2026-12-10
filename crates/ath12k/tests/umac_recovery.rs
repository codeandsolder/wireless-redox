// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    htt::umac_recovery::{self as recovery, Error, Setup, Stage, State},
    srng_hw::DmaRegion,
    transport::BootIdentity,
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

fn setup() -> Result<Setup, String> {
    let region = DmaRegion::new(0x12_3456_7800, 12).map_err(|e| format!("{e:?}"))?;
    Setup::new(BOOT, region, 7).map_err(|e| format!("{e:?}"))
}

#[test]
fn firmware_setup_has_original_five_words_and_initial_mailbox() -> Result<(), String> {
    let s = setup()?;
    assert_eq!(
        s.encode(),
        [
            0x21, 0, 0, 0, 7, 0, 0, 0, 12, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0, 0, 0,
        ]
    );
    assert_eq!(
        recovery::initial_mailbox(),
        [0xef, 0xbe, 0xad, 0xde, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    Ok(())
}

#[test]
fn acknowledge_only_exact_pending_recovery_stage() -> Result<(), String> {
    let s = setup()?;
    let mut mailbox = recovery::initial_mailbox();
    for stage in [
        Stage::PreReset,
        Stage::PostResetStart,
        Stage::PostResetComplete,
    ] {
        let bit = stage as u32;
        mailbox[4..8].copy_from_slice(&bit.to_le_bytes());
        mailbox[8..12].fill(0);
        let sample = s
            .observe(BOOT, s.region(), &mailbox)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(sample.state(), State::Pending(stage));
        let ack = sample
            .acknowledgement(s, stage)
            .map_err(|e| format!("{e:?}"))?;
        mailbox[8..12].copy_from_slice(&ack.ack_word());
        mailbox[4..8].copy_from_slice(&ack.request_word());
        let sample = s
            .observe(BOOT, s.region(), &mailbox)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(sample.state(), State::AwaitingFirmware(stage));
        assert_eq!(sample.acknowledgement(s, stage), Err(Error::NotPending));
        // Firmware, not the host, clears the acknowledgement.
        mailbox[8..12].fill(0);
        let sample = s
            .observe(BOOT, s.region(), &mailbox)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(sample.state(), State::Idle);
    }
    Ok(())
}

#[test]
fn reject_wrong_owner_or_ambiguous_request_without_erasing_notification() -> Result<(), String> {
    let s = setup()?;
    let mut mailbox = recovery::initial_mailbox();
    let wrong = BootIdentity {
        device: BOOT.device,
        generation: NonZeroU64::new(2).ok_or("generation")?,
    };
    assert_eq!(
        s.observe(wrong, s.region(), &mailbox),
        Err(Error::Ownership)
    );
    assert_eq!(
        s.observe(BOOT, s.region(), &mailbox[..8]),
        Err(Error::Extent)
    );
    for mask in [3_u32, 8, 16, 0x8000_0001] {
        mailbox[4..8].copy_from_slice(&mask.to_le_bytes());
        let sample = s
            .observe(BOOT, s.region(), &mailbox)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(sample.request(), mask);
        assert_eq!(sample.state(), State::Other);
        assert_eq!(
            sample.acknowledgement(s, Stage::PreReset),
            Err(Error::NotPending)
        );
    }
    mailbox[0] = 0;
    assert_eq!(s.observe(BOOT, s.region(), &mailbox), Err(Error::Magic));
    Ok(())
}

#[test]
fn recovery_mailbox_requires_original_aligned_extent() -> Result<(), String> {
    for (address, length) in [(0, 12), (0x1234_8001, 12), (0x1234_8000, 16)] {
        let region = DmaRegion::new(address, length).map_err(|e| format!("{e:?}"))?;
        assert_eq!(Setup::new(BOOT, region, 7), Err(Error::Geometry));
    }
    let s = setup()?;
    assert!(Setup::new(BOOT, s.region(), 30).is_ok());
    for data in [31, 32, u32::MAX] {
        assert_eq!(Setup::new(BOOT, s.region(), data), Err(Error::MsiData));
    }
    let other = DmaRegion::new(0x1234_9000, 12).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        s.observe(BOOT, other, &recovery::initial_mailbox()),
        Err(Error::Ownership)
    );
    Ok(())
}
