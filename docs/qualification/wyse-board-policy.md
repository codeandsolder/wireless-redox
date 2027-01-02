# Wyse MT7925 board policy (#358)

## Qualified identity and current limits

The observed host is Dell Wyse 5470, board 02C0T1, with PCI
14c3:7925 subsystem 103c:8c38. The original stock driver, on the running
7.4.0-rc1-2-cachyos-rc kernel, reported two TX/RX chains (0x3), 2.4/5/6 GHz,
160 MHz maximum, and a self-managed PL/DFS-ETSI radio domain. These are
observations of this installation, not general MT7925 authorization.

Read-only acquisition: stock `iw reg get`, `iw phy phy0 info`, PCI
configuration identity, DMI, ACPI tables and retained firmware on Wyse,
via wired management. ACPI device _SB_.PCI0.RP01.PXSX has an address but
no MediaTek regulatory/SAR methods. DSDT and eight SSDTs contain no
MTCL/MTDS/MTGS/MTFG; WRDS/EWRD/WGDS elsewhere are not evidence of this
device's SAR limits. The stock mt76 EEPROM debugfs file returned zero
bytes. Current antenna identity, all-waveform conducted-to-EIRP gain,
and board/SAR ceilings remain unqualified. The regulatory maximum
antenna gain of 6 dBi is not the measured gain, and 22 dBm is not
a qualified conducted board ceiling.

## Independent sources

The installed regulatory.db v20 (SHA-256
7e236caecd939c8ec98be4870bf30422f28ffef2565a38aaaa2d9ddabd0c2641)
and signature (SHA-256
50332f0db09b8bcc719235ec4985c27377f2cc2f42abb7b5dcf951866c5a888a)
were verified against the pinned kernel's net/wireless/certs/wens.hex
certificate using OpenSSL CMS detached signature verification.
Regdb PL entries decoded using the v20 format in net/wireless/reg.c.

| Range MHz | Max BW MHz | EIRP dBm | Restrictions |
|---|---:|---:|---|
| 2400–2483.5 | 40 | 20 | |
| 5150–5250 | 80 | 23.01 | Indoor, AUTO_BW, WMM |
| 5250–5350 | 80 | 20 | Indoor, DFS, AUTO_BW, WMM |
| 5470–5725 | 160 | 26.98 | DFS, WMM |
| 5725–5875 | 80 | 13.97 | |
| 5945–6425 | 320 | 23 | Indoor, WMM; only LPI interpretation qualified |

The seventh PL entry (60 GHz) is outside the physical MT7925 profile.
The WMM record is 23020002340200044a0300064a0700062301000234010004460300064a070006.
Client and AP VO/VI/BE/BK constraints are retained, with 2/4/6 ms
COT rounded down to 62/125/187 units of 32 us.

The stock firmware's distinct, narrower domain was:

| Range MHz | BW MHz | EIRP dBm | Gain max dBi | Restrictions |
|---|---:|---:|---:|---|
| 2402–2482 | 40 | 22 | 6 | AUTO_BW, NO_320 |
| 5170–5250 | 80 | 22 | 6 | AUTO_BW, NO_320 |
| 5250–5330 | 80 | 22 | 6 | DFS, AUTO_BW, NO_IR, NO_320 |
| 5490–5710 | 160 | 22 | 6 | DFS, AUTO_BW, NO_IR, NO_320 |
| 5735–5835 | 80 | 22 | 6 | AUTO_BW, NO_320 |
| 5945–6425 | 160 | 22 | 6 | AUTO_BW, NO_IR, NO_320 |

The isolated 5490–5710 rule is normalized without AUTO_BW, preserving
its explicit 160 MHz ceiling rather than expanding it to 220 MHz.
There is no qualified radar detector or 320 MHz, puncturing, or
non-contiguous channel operation in this boot policy.

The original uncompressed images were hashed:
* RAM: 1392088 bytes, SHA-256 23ff53b4bb639b30481e2e06bb1688569ad1ba971b897936db539882abfbd120,
  build 20260813113118, CLC host region 303936 bytes.
* Patch: 188192 bytes, SHA-256 8eb46014d2a6b4124472eee7476d995008a6f40b1daffef87eb42f30d98699e1.

The native parser validates both board selectors 0 and 1: power table
indices 0 and 1 each have three PL rules with masks [2,2,2], the PL
EHT table does not prohibit EHT, and the signed PL regulatory record
has six opaque rules. This does not claim plaintext decoding or a
runtime firmware verification receipt. Use the actual selected board
from boot EEPROM discovery and original firmware command/ACK path.
The static envelope is scoped to the exact captured firmware pair.

## Native integration

`wireless_mt7925::board_policy` owns the normalized independent sources,
explicit installation input, exact PCI and image identity, board
selector and CLC restrictions, profile narrowing, full primary
snapshot, and shared RF policy. Installation power ranges are sorted,
disjoint occupied spectrum intervals with independently qualified
all-rate/all-chain conducted/SAR/user limits and antenna/EIRP gains
in half-dB units. A gap is never filled by a neighboring interval.
Only known environment and class are allowed. No PSD spreading credit
is assumed. Both native and shared regulatory owners receive the
same independent ceilings; shared rules enforce installation and
frontend caps even when a caller supplies bogus waveform gain.

`mt7925_production::board_policy::identity(pdev)` checks the exact
PCI subsystem. `prepare::<H, _>(identity, live, &mut boot, installation)`
reads the retained current-epoch firmware, hashes both original images
with the kernel SHA-256 library, narrows the frontend profile, allocates
both native and shared sources, and invokes the real
`Initial::prepare` transaction before publication. The host retains
the returned Board alongside Initial and uses Board::power for every
subsequent waveform admission. Installation changes require replacing
the complete policy through the existing revoke/drain/regulatory path;
do not silently extend expired evidence. The supplied country must be
PL; environment must be independently established. An empty range record
permits reception only.
The initial owner still programs and verifies current CLC before
registration. The production physical host binding belongs to #359.

## Installed evidence input (#360)

The physical module requests `wireless-redox/wyse-mt7925-installation-v1`
through the existing kernel firmware loader before acquiring native DMA
resources. Install the record under the effective root-owned firmware
directory (normally `/lib/firmware/wireless-redox/`); the standard Linux
firmware search order applies, including updates and release-specific
overrides. Do not copy synthetic test rows onto hardware.

The UTF-8 range record starts with the exact line
`wireless-redox-wyse-installation-v1`. Its second line has four
whitespace-separated fields: country (currently only PL), environment
(`unknown`, `indoor`, or `outdoor`), valid-from Unix milliseconds
(inclusive), valid-until Unix milliseconds (exclusive). Remaining lines,
if any, each have eight whitespace-separated fields:

```text
start_kHz end_kHz access conducted_half_dBm SAR_half_dBm user_half_dBm antenna_gain_half_dBi EIRP_gain_half_dB
```

Access is `listen`, `client` or `initiate`. Each interval must be
nonempty, fully within one board spectrum band, and in ascending,
nonoverlapping order. Gaps remain unqualified. The power values are
independently substantiated ceilings applying to every admitted waveform
in the interval; gains are independently substantiated upper bounds.
The EIRP gain includes simultaneous chains. This is a trusted local
installation authority input, **not** a substitute for RF qualification
or a grant obtained from stock regulatory maxima. The existing pinned
PCI/firmware/CLC and independent regulatory bounds still apply.

An absent file selects the observed PL receive-only default; malformed
or foreign records and expired records fail the probe before hardware
startup. A valid header and metadata with no range lines explicitly
authorizes reception only. At installation the original UTC validity
window is checked against the actual kernel clock, with the remaining
duration converted to a monotonic deadline. This assumes correct UTC
at the sample and does not qualify clock discontinuity or suspend handling
for future TX. Rebinding with consistent clocks cannot renew the record.
The parsed rows move into an owned allocation retained by the physical
Board; no borrowed firmware-buffer lifetime or static empty slice is
needed. The frontend cap is 30 dBm, narrowed by actual board evidence
before either RF policy is programmed. The range format keeps the physical
frontend in passive mode. The station frontend requires the separate
stock client profile below.

Focused tests exercise owned evidence through native and shared policy,
complete intervals, expiry, absence of rows, malformed inputs and
replaced/partial storage. The physical `wyse-smoke.sh installation`
action under an exclusive Wyse lease refuses any pre-existing record or
override, proves malformed and expired probes expose no wiphy, installs
a short-lived **empty** record and exercises the normal passive-scan
and clean-rebind sequence, then removes only its own record. No
positive-power test values are installed.

## Stock client profile

The experimental station frontend uses the same firmware request path
as the range record. Supply exactly four lines in this order.

```text
wireless-redox-wyse-stock-v1
PL indoor <valid-from-ms> <valid-until-ms>
2412 HE20 3 3 <permanent-address>
22 26 26 26 13 19 25 26
```

For channel 36 at 20 MHz replace the last two lines together.

```text
5180 HE20 3 3 <permanent-address>
37 25 26 26 9 15 21 26
```

For channel 36 at 80 MHz use the separate stock observation below.
The primary is 5180 MHz and the center is 5210 MHz.

```text
5180 HE80 3 3 <permanent-address>
37 25 26 26 9 15 21 26 28 28 28 28 28
```

The timestamps use the same Unix millisecond window as the range format.
The third line identifies the primary frequency, channel mode, TX and RX
chain masks and the installed radio's permanent MAC address. The address
is six colon-separated hexadecimal octets. Keep the actual record local.

The last line holds the signed half-dBm caps for CCK, OFDM, HT20, VHT20,
HE26, HE52, HE106 and HE242, in that order. The HE80 profile appends
HT40, VHT40, VHT80, HE484 and HE996. The reference comes from the stock
driver's `txpower_sku` report while associated at the specified width.
Before provisioning, verify the self-managed PL domain, both active
chains, permanent address and negotiated HE link. Compare every rate in
each of these rows. A different table requires a separate profile. No
antenna gain or radiated power measurement is inferred from this report.
The 5 GHz report includes an inactive CCK row. Keep its value for the
evidence comparison. CCK has no entries in the 5 GHz transmit table.

The board requires the original PCI identity, both firmware image
digests, a matching permanent address, two chains and HE capability.
The host limits the selected band to the profile width and excludes EHT.
The HE80 record covers the four 20 MHz components of the contiguous
5170–5250 MHz block. A narrower link must retain channel 36 as its
primary. Channels 40, 44 and 48 cannot act as independent transmit
primaries. Both regulatory owners enforce
the current country and board limits. Firmware rules can narrow the
table further, including disabling CCK. The shared policy requires
fresh network evidence for client traffic and never permits initiation.

The frontend advertises split authentication and association, SAE,
CCMP-128, BIP-CMAC-128 and a netlink control port. Scans stay passive.
The same binding supports fresh SAE and cached reconnects on that
primary. Peer IDs rotate to keep late completions separate from the next
association. Retire the binding before switching the installed profile.

## Reproduction and verification

Collect the exact retained RAM and patch (decompress only if the
installed files are compressed), regulatory.db and .p7s, stock
`iw reg get`/ `iw phy phy0 info`, and read-only ACPI/PCI evidence
over wired management. Check the hashes above. Decode the pinned
certificate from net/wireless/certs/wens.hex and run
`openssl cms -verify -binary -inform DER -in regulatory.db.p7s -content regulatory.db -CAfile wens.pem -purpose any -out /dev/null`.
The actual captured signature verified successfully. Reproduce parser
checks using the managed compiler:

```sh
cargo +nightly-2026-12-03 run --locked -p wireless-mt7925 --example wyse_board_policy -- /path/to/ram.bin /path/to/patch.bin
cargo +nightly-2026-12-03 test --locked -p wireless-mt7925 --test board_policy --test host_regulatory --test profile --test device_config --test regulatory_gate
```

All test power inputs are synthetic, not installation measurements.
The managed ARM64 prepared target linked wireless_mt7925_probe.o;
this is kernel adapter type/link evidence, not a Wyse x86-64 physical
qualification. #353 remains blocked by managed standalone Rust link
failure (sccache-deduplicated #1089). No stock radio modification,
native hardware bind, transmit, or physical traffic was attempted.

Final focused check: 27 tests passed (one existing vendor fixture test
ignored by the ordinary harness; actual-image parser run passed
separately), strict Clippy passed including the new example, and the
isolated managed ARM64 wireless_mt7925_probe.ko target completed
modpost/link (ELF AArch64, build ID
500f6c1ec74193b36f22e17024b4cfd838f6bd15). Building both diagnostic
modules together on this native-only kernel fails at the unrelated
ath12k wireless_redox_probe C cfg80211 references. The targeted
MT7925 link succeeds without enabling legacy cfg80211.
