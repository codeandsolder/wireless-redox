// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    mgmt_tx::{
        Frequency, LinkSelection,
        ap::{Error, Plan, Protection, Receiver},
    },
    transport::{BootIdentity, Radio, VifTarget},
    wmi_mgmt::ApRoute,
};
use wireless_cfg80211::dispatch::operations::FrameTx;
use wireless_ieee80211::{
    channel::{Band, Channel},
    security::{ExtendedIv, rsn::ManagementProtection},
    sequence::Sequence,
};
use wireless_mac80211::{
    bip::{self, Binding, Crypto, Input},
    rx_security::{Algorithm, BipAlgorithm, BipKeys, Install, KeyEpoch, Keys, Outcome, Scope},
};

const LOCAL: [u8; 6] = [2, 1, 2, 3, 4, 5];
const REMOTE: [u8; 6] = [2, 6, 7, 8, 9, 10];
const PAIRWISE: Scope = Scope::Pairwise {
    peer: NonZeroU64::MIN,
};
const GROUP: Scope = Scope::Group {
    peer: NonZeroU64::MIN,
    link: NonZeroU64::MIN,
};
const ROUTE: ApRoute = ApRoute {
    target: VifTarget {
        radio: Radio {
            boot: BootIdentity {
                device: NonZeroU64::MIN,
                generation: NonZeroU64::MIN,
            },
            firmware_pdev: 7,
        },
        vdev: 12,
        incarnation: NonZeroU64::MIN,
    },
    channel: Channel {
        band: Band::Ghz5,
        number: 36,
    },
    bssid: LOCAL,
};
const PMF: Receiver = Receiver::Associated {
    address: REMOTE,
    scope: PAIRWISE,
    pmf: true,
};

type Test = Result<(), String>;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}
fn frame(subtype: u8, address: [u8; 6], body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 24];
    bytes[0] = subtype << 4;
    bytes[4..10].copy_from_slice(&address);
    bytes[10..16].copy_from_slice(&LOCAL);
    bytes[16..22].copy_from_slice(&LOCAL);
    bytes.extend_from_slice(body);
    bytes
}
const fn request(frame: &[u8]) -> FrameTx<'_> {
    FrameTx {
        frame,
        frequency_khz: Some(5_180_000),
        offchannel: false,
        duration_ms: None,
        no_ack: false,
        link: None,
    }
}
fn temporal(keys: &mut Keys<Vec<u8>>, algorithm: Algorithm) -> Result<KeyEpoch, String> {
    let mut key = Some(vec![0x31; algorithm.key_bytes()]);
    let mut retired = None;
    let Install::Program(op) = check(keys.stage(0, algorithm, None, &mut key, &mut retired))?
    else {
        return Err("not a fresh key".into());
    };
    check(keys.finish_install(op, Outcome::Accepted))?;
    keys.epoch(0).ok_or_else(|| "missing epoch".into())
}
fn integrity(
    keys: &mut BipKeys<Vec<u8>>,
    algorithm: BipAlgorithm,
    index: u8,
) -> Result<KeyEpoch<BipAlgorithm>, String> {
    let mut key = Some(vec![0x32; algorithm.key_bytes()]);
    let mut retired = None;
    let Install::Program(op) = check(keys.stage(index, algorithm, None, &mut key, &mut retired))?
    else {
        return Err("not a fresh IGTK".into());
    };
    check(keys.finish_install(op, Outcome::Accepted))?;
    keys.epoch(index).ok_or_else(|| "missing epoch".into())
}

#[test]
fn management_tx_routes_plaintext_and_qualified_protection() -> Test {
    use ManagementProtection::{Capable, Required};
    let auth = frame(11, REMOTE, &[0, 0, 2, 0, 0, 0]);
    let response = frame(1, REMOTE, &[0, 0, 0, 0, 1, 0]);
    let disconnect = frame(12, REMOTE, &[3, 0]);
    let robust = frame(13, REMOTE, &[8, 0, 1, 2]); // SA Query
    let public = frame(13, REMOTE, &[4, 10, 0]);
    for (bytes, receiver, policy, expected) in [
        (&auth, Receiver::Unassociated, Required, Protection::Clear),
        (&response, PMF, Required, Protection::Clear),
        (
            &disconnect,
            Receiver::Unassociated,
            Required,
            Protection::Clear,
        ),
        (&disconnect, PMF, Required, Protection::Firmware(PAIRWISE)),
        (&robust, PMF, Capable, Protection::Firmware(PAIRWISE)),
        (&public, PMF, Required, Protection::Clear),
        (
            &disconnect,
            Receiver::Associated {
                address: REMOTE,
                scope: PAIRWISE,
                pmf: false,
            },
            Capable,
            Protection::Clear,
        ),
    ] {
        let plan = check(Plan::new(
            ROUTE,
            request(bytes),
            receiver,
            policy,
            Sequence::new(0),
        ))?;
        assert_eq!(plan.protection(), expected);
        assert_eq!(plan.original(), bytes);
        assert_eq!(plan.intent().target, ROUTE.target);
        assert_eq!(plan.intent().frequency, Frequency::Current);
        assert_eq!(plan.intent().link, LinkSelection::Explicit);
        assert_eq!(plan.clear().is_ok(), expected == Protection::Clear);
    }
    rejects_invalid_management_requests(&robust, &disconnect, &auth);
    Ok(())
}

fn rejects_invalid_management_requests(robust: &[u8], disconnect: &[u8], auth: &[u8]) {
    use ManagementProtection::{Capable, Disabled, Required};
    assert!(
        Plan::new(
            ROUTE,
            request(robust),
            Receiver::Unassociated,
            Capable,
            Sequence::new(0)
        )
        .is_err()
    );
    assert!(Plan::new(ROUTE, request(disconnect), PMF, Disabled, Sequence::new(0)).is_err());
    let wrong = Receiver::Associated {
        address: [2, 0, 0, 0, 0, 1],
        scope: PAIRWISE,
        pmf: true,
    };
    assert!(
        Plan::new(
            ROUTE,
            request(disconnect),
            wrong,
            Required,
            Sequence::new(0)
        )
        .is_err()
    );
    let wrong_frequency = FrameTx {
        frequency_khz: Some(5_200_000),
        offchannel: true,
        ..request(auth)
    };
    assert_eq!(
        Plan::new(
            ROUTE,
            wrong_frequency,
            Receiver::Unassociated,
            Required,
            Sequence::new(0)
        )
        .err(),
        Some(Error::Routing)
    );
    let explicit_link = FrameTx {
        link: Some(0),
        ..request(auth)
    };
    assert!(
        Plan::new(
            ROUTE,
            explicit_link,
            Receiver::Unassociated,
            Required,
            Sequence::new(0)
        )
        .is_err()
    );
    let wait = FrameTx {
        duration_ms: Some(30),
        ..request(auth)
    };
    assert!(
        Plan::new(
            ROUTE,
            wait,
            Receiver::Unassociated,
            Required,
            Sequence::new(0)
        )
        .is_err()
    );
    let mut encrypted = disconnect.to_vec();
    encrypted[1] |= 0x40;
    assert!(Plan::new(ROUTE, request(&encrypted), PMF, Required, Sequence::new(0)).is_err());
    let mut foreign = auth.to_vec();
    foreign[10] ^= 2;
    assert!(
        Plan::new(
            ROUTE,
            request(&foreign),
            Receiver::Unassociated,
            Required,
            Sequence::new(0)
        )
        .is_err()
    );
}

#[test]
fn host_management_sequence_overwrites_sequence_control_for_clear_and_protected_frames() -> Test {
    let bytes = frame(12, REMOTE, &[3, 0]);
    let sequence = Sequence::new(0xabc);
    let expected = [0xc0, 0xab];

    let clear = check(Plan::new(
        ROUTE,
        request(&bytes),
        Receiver::Unassociated,
        ManagementProtection::Required,
        sequence,
    ))?;
    let mut output = vec![0; bytes.len()];
    assert_eq!(check(clear.write_clear(&mut output))?, bytes.len());
    assert_eq!(&output[22..24], &expected);

    let protected = check(Plan::new(
        ROUTE,
        request(&bytes),
        PMF,
        ManagementProtection::Required,
        sequence,
    ))?;
    let mut keys = Keys::new(PAIRWISE, false);
    let epoch = temporal(&mut keys, Algorithm::Ccmp128)?;
    let mut output = vec![0; check(protected.firmware_len(epoch))?];
    check(protected.write_firmware(&mut keys, epoch, &mut output))?;
    assert_eq!(&output[22..24], &expected);
    Ok(())
}

#[test]
fn firmware_management_extent_iv_and_mic_follow_cipher_and_original_key_epoch() -> Test {
    let bytes = frame(12, REMOTE, &[3, 0]);
    let plan = check(Plan::new(
        ROUTE,
        request(&bytes),
        PMF,
        ManagementProtection::Required,
        Sequence::new(0),
    ))?;
    // Pinned Linux mac80211/wpa.c inserts the CCMP/GCMP header before the
    // body; ath12k/mac.c appends cipher-sized MIC space before DMA mapping.
    for (algorithm, tag) in [
        (Algorithm::Ccmp128, 8),
        (Algorithm::Ccmp256, 16),
        (Algorithm::Gcmp128, 16),
        (Algorithm::Gcmp256, 16),
    ] {
        let mut keys = Keys::new(PAIRWISE, false);
        let epoch = temporal(&mut keys, algorithm)?;
        let size = check(plan.firmware_len(epoch))?;
        assert_eq!(size, bytes.len() + 8 + tag);
        let mut output = vec![0xa5; size + 1];
        assert_eq!(
            plan.write_firmware(&mut keys, epoch, &mut output[..size - 1]),
            Err(Error::Buffer)
        );
        assert!(output.iter().all(|byte| *byte == 0xa5));
        for pn in 1..=3 {
            assert_eq!(
                check(plan.write_firmware(&mut keys, epoch, &mut output))?,
                size
            );
            assert_eq!(output[0], bytes[0]);
            assert_eq!(output[1], bytes[1] | 0x40);
            assert_eq!(&output[2..24], &bytes[2..24]);
            assert_eq!(
                check(ExtendedIv::decode(&output[24..32]))?.packet_number(),
                pn
            );
            assert_eq!(&output[32..34], &bytes[24..]);
            assert!(output[34..size].iter().all(|byte| *byte == 0));
            assert_eq!(output[size], 0xa5);
        }
        let mut same = Some(vec![0x31; algorithm.key_bytes()]);
        assert_eq!(
            check(keys.stage(0, algorithm, None, &mut same, &mut None))?,
            Install::Existing(epoch.identity())
        );
        check(plan.write_firmware(&mut keys, epoch, &mut output))?;
        assert_eq!(
            check(ExtendedIv::decode(&output[24..32]))?.packet_number(),
            4
        );
        let op = check(keys.begin_remove(epoch.identity()))?;
        assert!(plan.write_firmware(&mut keys, epoch, &mut output).is_err());
        check(keys.finish_remove(op, Outcome::Accepted))?;
        assert!(plan.write_firmware(&mut keys, epoch, &mut output).is_err());
    }
    let mut software = Keys::new_software(PAIRWISE, false);
    let epoch = temporal(&mut software, Algorithm::Ccmp128)?;
    assert!(
        plan.write_firmware(&mut software, epoch, &mut [0; 64])
            .is_err()
    );
    let mut other = Keys::new(GROUP, false);
    let epoch = temporal(&mut other, Algorithm::Ccmp128)?;
    assert_eq!(plan.firmware_len(epoch), Err(Error::Protection));
    Ok(())
}

struct IntegrityCrypto;
impl Crypto<Vec<u8>> for IntegrityCrypto {
    type Error = ();
    fn tag(&mut self, _: BipAlgorithm, key: &Vec<u8>, input: Input<'_>) -> Result<[u8; 16], ()> {
        assert!(key.iter().all(|byte| *byte == 0x32));
        assert_eq!(input.aad.len(), 20);
        assert_eq!(&input.aad[2..8], &[255; 6]);
        assert_eq!(&input.aad[8..14], &LOCAL);
        Ok([0x42; 16])
    }
}

#[test]
fn group_robust_management_uses_original_igtk_and_monotonic_ipn() -> Test {
    let bytes = frame(12, [255; 6], &[3, 0]);
    let plan = check(Plan::new(
        ROUTE,
        request(&bytes),
        Receiver::Group(GROUP),
        ManagementProtection::Capable,
        Sequence::new(0x456),
    ))?;
    let mut sequenced = bytes.clone();
    sequenced[22..24].copy_from_slice(&[0x60, 0x45]);
    assert_eq!(plan.protection(), Protection::Integrity(GROUP));
    assert_eq!(plan.clear(), Err(Error::Protection));
    for algorithm in [
        BipAlgorithm::Cmac128,
        BipAlgorithm::Cmac256,
        BipAlgorithm::Gmac128,
        BipAlgorithm::Gmac256,
    ] {
        let mut keys = check(BipKeys::new_management(GROUP, false))?;
        let epoch = integrity(&mut keys, algorithm, 4)?;
        let mut rx = check(BipKeys::new_management(GROUP, true))?;
        integrity(&mut rx, algorithm, 4)?;
        let binding = Binding {
            scope: GROUP,
            transmitter: LOCAL,
            bssid: LOCAL,
        };
        let size = check(plan.integrity_len(epoch))?;
        let mut output = vec![0xa5; size + 1];
        assert_eq!(
            plan.write_integrity(
                &mut keys,
                epoch,
                &mut IntegrityCrypto,
                &mut output[..size - 1]
            ),
            Err(Error::Buffer)
        );
        for ipn in 1..=2 {
            assert_eq!(
                check(plan.write_integrity(&mut keys, epoch, &mut IntegrityCrypto, &mut output))?,
                size
            );
            assert_eq!(&output[..bytes.len()], sequenced);
            assert_eq!(
                &output[bytes.len() + 4..bytes.len() + 10],
                &u64::to_le_bytes(ipn)[..6]
            );
            assert_eq!(output[size], 0xa5);
            let (body, _) = check(bip::verify(
                &mut rx,
                binding,
                &output[..size],
                &mut IntegrityCrypto,
            ))?;
            assert_eq!(body, sequenced);
            assert!(bip::verify(&mut rx, binding, &output[..size], &mut IntegrityCrypto).is_err());
        }
    }
    let mut keys = check(BipKeys::new_management(GROUP, false))?;
    let beacon = integrity(&mut keys, BipAlgorithm::Cmac128, 6)?;
    assert_eq!(plan.integrity_len(beacon), Err(Error::Protection));
    Ok(())
}

#[test]
fn block_ack_reply_preserves_protocol_and_uses_original_management_protection() -> Test {
    use core::num::NonZeroU16;
    use wireless_ath12k::mgmt_tx::ap::BlockAckReply;
    use wireless_ieee80211::{
        block_ack::{Action, AddRequest, Encoding, Parameters},
        frame::Frame,
        sequence::{Sequence, SequenceControl},
    };
    use wireless_mac80211::rx_ba::{self, AggregationMode, Capabilities, Decision, Reject};
    let request = AddRequest {
        encoding: Encoding::Normal,
        dialog_token: 51,
        parameters: Parameters::from_wire((64u16 << 6 | 3 << 2 | 3).to_le_bytes()),
        timeout_tu: 200,
        start: SequenceControl::from_wire([0x50, 0]),
        elements: &[],
    };
    let Decision::Install(agreement) = check(rx_ba::negotiate(
        request,
        Capabilities {
            mode: Some(AggregationMode::He),
            max_window: NonZeroU16::new(32).ok_or("window")?,
            admit: true,
            delayed_policy: false,
            encoding: Encoding::Normal,
            receive_amsdu: true,
        },
        None,
    ))?
    else {
        return Err("agreement".into());
    };
    for (reply, status, window) in [
        (BlockAckReply::Accepted(agreement), 0, 32),
        (
            BlockAckReply::declined(request, Reject::AdmissionBlocked, true),
            37,
            0,
        ),
    ] {
        let mut bytes = [0; 36];
        let wire = check(reply.write_frame(LOCAL, REMOTE, Sequence::new(0xabc), &mut bytes))?;
        let frame = check(Frame::parse(wire))?;
        assert_eq!(
            frame.sequence_control().ok_or("sequence")?.sequence(),
            Sequence::new(0xabc)
        );
        let Action::AddResponse(response) = check(Action::from_frame(frame))? else {
            return Err("response".into());
        };
        assert_eq!(response.dialog_token, 51);
        assert_eq!(response.status, status);
        assert_eq!(response.parameters.tid().get(), 3);
        assert_eq!(response.parameters.buffer_size(None), window);
        assert_eq!(response.timeout_tu, 200);
        let plan = check(Plan::new(
            ROUTE,
            self::request(wire),
            PMF,
            ManagementProtection::Required,
            Sequence::new(0),
        ))?;
        assert_eq!(plan.protection(), Protection::Firmware(PAIRWISE));
    }
    Ok(())
}
