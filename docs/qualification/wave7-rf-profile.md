# Wave7 integrated radio RF profile

This is a per-device input to the opt-in cold-boot AP build. Keep the
review, measurements and binary private. They identify a physical board.
The normal diagnostic, powered experiments, live UMAC trial and external
QCN6432 do not consume a profile.

## What must be established first

Use a reviewed measurement record or qualified manufacturer data covering
the actual IPQ5332 radio, calibration, firmware, installation and antennas.
It must bound every transmit state through the selected PHY on one 20 MHz
primary, including CCK, legacy management and control, beacons, all
rates, simultaneous chains, antenna selection and beamforming. The EIRP
gain is the maximum increase from the programmed power to radiated EIRP,
including array effects. The driver takes no spectral-spreading credit.

Regulatory and firmware ceilings, a configured transmit power, a stock
TPC report or an unset antenna-gain field cannot by themselves supply
these bounds. If the evidence is incomplete, leave the AP build disabled.
A checksum can bind a review to a file. The reviewer is responsible for
its accuracy and scope.

## Review and package

Use a UTF-8 JSON object at most 16 KiB, with exactly these fields. Integers
for power and gain are in **hundredths** of the indicated decibel unit,
following the wireless regulatory API.

| Field | Required content |
| --- | --- |
| `schema` | `wave7-ipq5332-rf-v1` |
| `reviewer` | Identity of the independent reviewer |
| `measurements_sha256` | 64 lower-case hexadecimal digits for the original nonempty source file |
| `factory_record` | Array of 12 unsigned bytes, two distinct globally administered unicast addresses in ART order |
| `country` | Uppercase ISO alpha-2 installation country, never the world domain |
| `channel` | One integrated primary from 1 through 13 |
| `maximum_phy` | `HT20` or `HE20` |
| `conducted_mbm` | Qualified conducted ceiling, hundredths of a dBm |
| `eirp_mbm` | Qualified radiated ceiling, hundredths of a dBm |
| `antenna_gain_mbi` | Upper bound on individual antenna gain, hundredths of a dBi |
| `eirp_gain_mb` | Upper bound on total gain from programmed power, hundredths of a dB |
| `covers_all_transmit_states` | Boolean true only after reviewing the complete scope above |

From the driver root, supply an empty private scratch directory and a new
destination. The tool refuses mismatched evidence and existing outputs.

```sh
umask 077
scratch=$(mktemp -d)
scripts/wave7-package-tool.sh "$scratch" wave7-rf-profile \
    "$review" "$measurements" "$private/wave7-rf-v1.bin"
sha256sum "$private/wave7-rf-v1.bin"
```

Record the printed digest with the review, build and signed image inputs.
Use that exact digest for `WIRELESS_REDOX_WAVE7_RF_SHA256` with
`WIRELESS_REDOX_COLD_BOOT=1` and `WIRELESS_REDOX_WAVE7_AP=1`. The module
must carry precisely this digest in `modinfo -F wave7_rf_sha256`. Package
the file under `/lib/firmware/ath12k/IPQ5332/hw1.0/wave7-rf-v1.bin`.
Never use a composition-check artifact on hardware. Its AP linkage check
pins the digest of an empty file, which cannot encode a valid record.

Select OpenWrt's `acer_wave7_native_coldboot_ap` profile, which uses
`kmod-wireless-redox-ath12k-coldboot-ap`. Keep the original inputs and
the raw Kbuild directory through verification. Run the package verifier
against the exact linked image and the published source revision.

```sh
scripts/wave7-coldboot-package.sh --ap "$review" "$measurements" \
    "$openwrt" "$kernel" "$root" "$fit" "$dtb" "$ram_config" \
    "$wireless_revision" "$openwrt_verifier_revision" "$evidence"
```

The verifier regenerates the record, compares the SHA-256 against the
build config, the module, the signed APK selector and the linked RAM
root, and compares the startup helper with the pinned OpenWrt source.
It requires the driver commit on the exact published integration ref
or on `main` when explicitly pinned. A local fixture is ineligible.
`verified-coldboot-ap-ram` records package and FIT verification only.
Keep this receipt private, including its original input paths.

Pass `--ap "$evidence"` immediately after `prepare` in
`scripts/physical-wireless/wave7-cold-boot.sh`. The extractor checks the
same FIT, linked ELF, flat kernel, kernel config, packaged module, source
revisions and full RAM root against the package receipt. It seals a
digest manifest into the observation pins. The AP requires its original
module throughout the boot. The configuration step checks the selected
country, channel and maximum PHY before making any change. An HE20
profile also covers HT20 on the same primary.

The 76-byte v1 record uses little endian integers. Offsets 0–4 hold
`W7RF` and version 1. Byte 5 selects HT20 (1) or HE20 (2), byte 6 is the
channel, bytes 8–9 the country, and bytes 12–27 the physical radio key
(`W7`, version 1, slot 0, original factory record). Reserved bytes 7, 10
and 11 are zero. Bytes 28–43 are the four signed 32-bit power and gain
fields in table order. Bytes 44–75 hold the SHA-256 of the original JSON
bytes, including whitespace. Any edit requires a new review and build.

## Runtime admission

The board record alone cannot enable transmission. The signed regdb,
physical band, acknowledged firmware country and channel list, waveform
and active RF grant all have to agree. Check the self-managed country and
available channel on the integrated wiphy before configuring the AP. Keep
the cold-only deployment and stock restoration workflow in force. A
failed or uncertain boot or teardown retains the physical resources until
verified full power loss. Never unload, unbind or restart this module.
