# Wave7 integrated radio RF profile

This is a per-device input to the opt-in cold-boot AP build. Keep the
profile, factory identity, reference and binary private.
The normal diagnostic, powered experiments, live UMAC trial and external
QCN6432 do not consume a profile.

## Reuse the stock power controller on the original board

The v2 path supports the original integrated antennas, two transmit
chains, Poland, channel 1 at 2412 MHz and HT20 or HE20. It is specific
to the observed Wave7 installation. It takes the stock firmware's
per-rate calibration as the reference. It makes no claim to a measured
antenna gain, conducted output or radiated power.

Collect the reference from the running stock OpenWrt installation over
the trusted wired connection. The target script only reads state. Use
the original board with its stock radio configuration and active
integrated link. Run it before staging the diagnostic.

```sh
umask 077
ssh -o StrictHostKeyChecking=yes "$stock" sh -s \
    < scripts/physical-wireless/wave7-stock-rf.sh > "$private/reference"
jq -n --arg hash "$(sha256sum "$private/reference" | cut -d' ' -f1)" \
    '{schema:"wave7-ipq5332-stock-v2", maximum_phy:"HE20",
      controller_dbm:14, stock_sha256:$hash}' > "$private/profile.json"
scratch=$(mktemp -d)
scripts/wave7-package-tool.sh "$scratch" wave7-rf-profile \
    --firmware-root "$firmware_root" "$private/profile.json" \
    "$private/reference" "$private/wave7-rf-v1.bin"
```

The root contains `lib/firmware/ath12k/IPQ5332/hw1.0`. The tool
compares all 31 files, including the board data, calibration and
firmware regulatory database, with the original capture. It rejects
alternate board or calibration overlays. The package check repeats
the comparison against the linked RAM root. The firmware filename is
shared with v1. The version byte determines the record format.

The example selects a conservative initial controller setting. Keep
`controller_dbm` between 1 and 20 inclusive. Stock mac80211 requested
20 dBm. The stock driver converts that request to 40 half-dBm units
before applying the firmware limit. The current power shown by `iw`
can differ.

The stock reference records the five values displayed by the pinned
ath12k debugfs formatter in order. These are domain 55, 40 from
`twice_max_reg_power / 2`, raw `power_limit` 80, two configured TX
chains and 588 enumerated rates. Compare native firmware events using
those same conversions. The displayed chain and rate counts come from
host configuration and enumeration. The CCK 80/68 check covers the
resulting per-chain targets after the stock table limits are applied.
The raw regulatory vector alone cannot reproduce those targets.

Scan and VDEV power limits, the PDEV limit and the live regulatory grant
must respect the selected cap. A mismatched country, different antenna
field, independent antenna constraint, PSD rule or reduced EIRP ceiling
prevents reuse. The AP sets the original TX and RX masks before the
power limit and VDEV start. Completion of a transport write alone cannot
confirm the power applied by the firmware.

For the package command below set `review` to the private profile JSON
and `measurements` to the stock reference. Recollect after any board,
firmware, calibration, antenna or installation change. The digest binds
the observation to the package. Its provenance still depends on the
trusted collection and image build.

## Use independent measurements

Use a reviewed measurement record or qualified manufacturer data covering
the actual IPQ5332 radio, calibration, firmware, installation and antennas.
It must bound every transmit state through the selected PHY on one 20 MHz
primary, including CCK, legacy management and control, beacons, all
rates, simultaneous chains, antenna selection and beamforming. The EIRP
gain is the maximum increase from the programmed power to radiated EIRP,
including array effects. The driver takes no spectral-spreading credit.

For this v1 path, regulatory and firmware ceilings, a configured transmit power, a stock
TPC report or an unset antenna-gain field cannot by themselves supply
these bounds. If the evidence is incomplete, leave the AP build disabled.
A checksum can bind a review to a file. The reviewer is responsible for
its accuracy and scope.

### Measurement review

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

## Build and verify either profile

Record the printed digest with the profile, build and signed image inputs.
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
    --firmware-root "$verified_firmware_root" \
    "$openwrt" "$kernel" "$root" "$fit" "$dtb" "$ram_config" \
    "$wireless_revision" "$openwrt_verifier_revision" "$evidence"
```

The verifier regenerates the record, compares the SHA-256 against the
build config, the module, the signed APK selector and the linked RAM
root, and compares the startup helper with the pinned OpenWrt source.
`--firmware-root` points to the exact private firmware input used by the
offline assembler. Keep it outside the OpenWrt worktree. The signed root
replay copies only the verified `lib/firmware/ath12k` subtree into its
private scratch and installs the APKs offline. An unprivileged verifier
needs subordinate UID and GID allocations of at least 65,536 each to
preserve the signed package ownership. If the original overlay is already
retained at `files` in the OpenWrt worktree, omit `--firmware-root`.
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

Version 2 retains the same length and header layout. Bytes 28–43
instead contain the programmed ceiling in mBm, the stock regulatory
ceiling in mBm, the stock PDEV request in half-dBm units and the
configured TX chain count.
The JSON digest covers the digest of the complete stock observation.

## Wave7 country event on 2026-12-31

The initial AP trial on `bfb8fae1` reached the country request and
stopped at `Regulatory(Event)`. A supervised development boot captured
the extended country messages on the original receive path. Both radios
first reported a US domain. The later integrated-radio response to the
PL selection had status zero, PHY 0 of 1, country ID 616 and ETSI DFS.
The AP stayed disabled while the decoder rejected its nested rule tag.

The 520-byte PL event had the following layout. Sizes exclude each
outer TLV header.

| Position | Tag | Bytes | Contents |
| --- | ---: | ---: | --- |
| Fixed | 938 | 312 | Counts and bandwidth limits |
| Rules | 18 | 180 | Nine elements tagged 608 with 16-byte bodies |
| Priority | 18 | 8 | One element tagged 1062 with a zero cutoff |
| FCC limits | 18 | 0 | Empty slot |

The rule array uses the original tag with the extended body. Decode
the array as a whole, reject a mixed tag set or a 12-byte legacy body,
and keep all advertised counts and the country, PHY and status checks.
The 6 GHz rows carried PSD in bit 0. Either that bit or the Linux bit 2
indication preserves the restriction.

The PL response SHA-256 was
`e5c93139bb10fe33bede5def2c10f2871e49d88cfe2ddf523d7d7e7ae821f255`.
The 2.4 GHz row covered 2402–2482 MHz at up to 40 MHz, with power 20,
antenna gain 0, flags 0 and no PSD field. Local replay of the captured
response against the signed database and stock reference admitted the
14 dBm test ceiling for both HT20 and HE20 on channel 1. This describes
the programmed limits. It does not measure antenna output.

## Integrated HT20 TPC replay

A live native AP in Poland on 2412 MHz with a 14 dBm cap produced four
single-user HALPHY events. Offline replay through the WMI transport used
a matching HT20 AP fixture with a PDEV limit of 28 half-dBm units.
The QSDK replies echoed request ID 0 and PDEV 1, matching the query.
The compact Linux layout uses a zero-based PDEV in the reply.

The replay and stock reference agreed on domain 55, 2412 MHz, two TX
chains and 40 from `twice_max_reg_power / 2`. Native `power_limit` was
56 quarter-dBm versus stock 80, and the CCK `0x100` targets were
56/44 quarter-dBm versus stock 80/68. Native `rate_max` was 481,
matching the 252 and 229 entries in its two rate tables. The stock
debugfs formatter enumerated 588 rates on the host. These observations
describe firmware power targets and do not establish conducted or
radiated output.

## Runtime admission

The board record alone cannot enable transmission. The signed regdb,
physical band, acknowledged firmware country and channel list, waveform
and active RF grant all have to agree. Check the self-managed country and
available channel on the integrated wiphy before configuring the AP. Keep
the cold-only deployment and stock restoration workflow in force. A
failed or uncertain boot or teardown retains the physical resources until
verified full power loss. Never unload, unbind or restart this module.
