// SPDX-License-Identifier: GPL-2.0-only
//! Synthetic wire tests only. Never install their output.
use super::{MAX_REVIEW, Result, Review, Sha256, package};
use serde_json::{Value, json};
use sha2::Digest;
use std::fs;

fn sample() -> Value {
    json!({
        "schema": "wave7-ipq5332-rf-v1",
        "reviewer": "test fixture",
        "measurements_sha256": format!("{:x}", Sha256::digest(b"synthetic")),
        "factory_record": [0,1,2,3,4,5,0,2,3,4,5,6],
        "country": "PL",
        "channel": 1,
        "maximum_phy": "HT20",
        "conducted_mbm": 1700,
        "eirp_mbm": 1800,
        "antenna_gain_mbi": 300,
        "eirp_gain_mb": 555,
        "covers_all_transmit_states": true
    })
}

#[test]
fn format_pins_original_review_and_evidence() -> Result<()> {
    let mut review = sample();
    let evidence = format!("{:x}", Sha256::digest(b"synthetic"));
    let original = serde_json::to_vec(&review)?;
    let bytes = Review::encode(&original, &evidence)?;
    assert_eq!(&bytes[..16], b"W7RF\x01\x01\x01\0PL\0\0W7\x01\0");
    assert_eq!(&bytes[16..28], &[0, 1, 2, 3, 4, 5, 0, 2, 3, 4, 5, 6]);
    assert_eq!(
        &bytes[28..44],
        &[164, 6, 0, 0, 8, 7, 0, 0, 44, 1, 0, 0, 43, 2, 0, 0]
    );
    assert_eq!(&bytes[44..], Sha256::digest(&original).as_slice());
    review["maximum_phy"] = json!("HE20");
    assert_eq!(
        Review::encode(&serde_json::to_vec(&review)?, &evidence)?[5],
        2
    );
    Ok(())
}

#[test]
fn rejects_partial_scope_and_unsupported_measurements() -> Result<()> {
    let evidence = format!("{:x}", Sha256::digest(b"synthetic"));
    for (key, bad) in [
        ("extra", json!(1)),
        ("schema", json!("other")),
        ("reviewer", json!(" ")),
        ("measurements_sha256", json!("unknown")),
        ("covers_all_transmit_states", json!(false)),
        (
            "factory_record",
            json!([0, 1, 2, 3, 4, 5, 0, 1, 2, 3, 4, 5]),
        ),
        (
            "factory_record",
            json!([2, 1, 2, 3, 4, 5, 0, 2, 3, 4, 5, 6]),
        ),
        (
            "factory_record",
            json!([0, 0, 0, 0, 0, 0, 0, 2, 3, 4, 5, 6]),
        ),
        ("country", json!("00")),
        ("country", json!("pl")),
        ("channel", json!(14)),
        ("maximum_phy", json!("HT40")),
        ("conducted_mbm", json!(0)),
        ("eirp_mbm", json!(6351)),
        ("antenna_gain_mbi", json!(-1)),
        ("eirp_gain_mb", json!(299)),
        ("eirp_gain_mb", json!(1800)),
    ] {
        let mut review = sample();
        review[key] = bad;
        assert!(
            Review::encode(&serde_json::to_vec(&review)?, &evidence).is_err(),
            "{key}"
        );
    }
    for key in sample().as_object().ok_or("test fixture")?.keys() {
        let mut review = sample();
        review.as_object_mut().ok_or("test fixture")?.remove(key);
        assert!(
            Review::encode(&serde_json::to_vec(&review)?, &evidence).is_err(),
            "{key}"
        );
    }
    Ok(())
}

#[test]
fn mismatches_never_publish_and_an_existing_output_is_preserved() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let review = dir.path().join("review");
    let source = dir.path().join("measurements");
    let output = dir.path().join("record");
    fs::write(&review, serde_json::to_vec(&sample())?)?;
    for bytes in ["", "different"] {
        fs::write(&source, bytes)?;
        assert!(package(&review, &source, &output, None).is_err());
        assert!(!output.exists());
    }
    fs::write(&source, "synthetic")?;
    let digest = package(&review, &source, &output, None)?;
    let original = fs::read(&output)?;
    assert_eq!(digest, format!("{:x}", Sha256::digest(&original)));
    assert!(package(&review, &source, &output, None).is_err());
    assert_eq!(fs::read(&output)?, original);
    fs::write(&review, vec![b' '; usize::try_from(MAX_REVIEW + 1)?])?;
    assert!(package(&review, &source, &dir.path().join("other"), None).is_err());
    Ok(())
}
