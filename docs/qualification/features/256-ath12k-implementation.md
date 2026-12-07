# Qualcomm SMPS and virtual-channel chain control (#332, parent #256)

## Qualified interface

Wave 7 firmware implements WMI STA_SMPS_PARAM (0x22002, fixed tag 0xda,
payload 12 bytes: VDEV, selector, value). The stock host encoder
send_set_smps_params_cmd_tlv in wifi_3_0.ko at 0x1b4e0–0x1b5b8
extracts a three-bit selector and the low eight value bits.

Only selectors 3, 4 and 5 are implemented in the examined target images:
upper/lower beacon RSSI raw threshold bytes, and DTIM single-RX enable.
Selectors 0–2, 6 and 7 have no effective handler. In particular,
STA_SMPS_FORCE_MODE (0x22001) is a return-only stub, despite the generic
QSDK declaration and nominal completion tag 0x1bb. Neither a force
request nor its nominal completion is exposed by this target adapter.

Thresholds 3/4 are cached per VDEV and copied to VC state when present.
The target transforms the input byte by adding 0xa0 modulo 256 except
0x80, which is preserved. The signed byte is subsequently consumed by
the lower-level threshold path. Calibration, units and sentinel meaning
remain unqualified. Selector 5 sets or clears bit 4 of a byte in the
firmware-global configuration object (not a VDEV-local policy);
therefore it requires device-wide ownership, not merely a link lease.

The peer TX-side MIMO-PS command is distinct: WMI 0x6004, tag 0x64,
payload length 20, VDEV, peer MAC (low32 + zero-extended low16),
parameter 1, mode 0/1/2 for off/static/dynamic. The live peer registry
and shared peer-mode authority supply identity and scheduler restrictions.
No WMI receipt establishes a local RF-chain transition.

## Evidence

Original stock 067 and WBE 1.4 PD firmware b02 dispatch table entries:
offset refers to the raw file, function addresses are virtual.

| Image | Offset of force command ID | Force handler | Parameter handler |
|---|---:|---:|---:|
| Stock PD1 | 0x43a884 | 0xb02cbb44 | 0xb02cbb48 |
| Stock PD2 | 0x49dc44 | 0xd02eeed8 | 0xd02eeedc |
| WBE PD1 | 0x44fd34 | 0xb02e062c | 0xb02e0630 |
| WBE PD2 | 0x4b2c3c | 0xd0301b04 | 0xd0301b08 |

Each force handler consists solely of jumpr r31. Stock PD2 parameter
dispatch 0xd02eeee0–0xd02eef3c and helper 0xd02ee3c4–0xd02ee428
establish selector handling, VC thresholds and global DTIM bit. WBE
PD2 mirrors this at 0xd0301b08–0xd0301b68 and
0xd0300efc–0xd0300f60. Stock PD2 threshold consumer includes
0xd02ee618/0xd02ee638 and 0xd02ee75c. Global config pointer is
reached through gp+0x1024, then +0x264, then byte +0xc in stock PD2.

SHA256 of raw b02 files, in table order:
- b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2
- fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4
- e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c
- 5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1

Stock host qca_ol.ko 0x343bc–0x3440c maps peer SMPS to 0/1/2.
wifi_3_0.ko 0x1c818–0x1c978 encodes the peer parameter; host
parameter index zero maps to WMI selector 1 at rodata 0x1c20.
Pinned QSDK wmi_unified.h definitions near lines 21380, 21563, 27611,
27841 and 34014 corroborate the generic wire format, but not target
support. Service 33 is necessary and does not qualify every selector.

Stock PD2 internal VC state machine distinguishes config notify
0xd02ed054, action TX completion 0xd02ed8dc, chain callback
0xd02edb54–0xd02edc14 and timeout 0xd02eed38–0xd02eedbc.
This is not evidence of a host-visible applied-chain completion event.

## Ownership and qualification

smps_control exposes only the verified policy selectors, with an explicit
boot-specific service/profile gate. The original controller must retire
any host SMPS authority and hold all affected VC or device resources;
transport publication does not complete the operation. Successful and
uncertain publication both require external scope reconciliation.
No host-visible force completion is presumed.

ChainStage joins the existing shared SMPS transaction to actual physical
mask inventory, checking subset, sibling demand, capacity and exact observed
masks. The existing RF owner supplies actual terminal evidence, and
the existing action TX owner supplies notification acknowledgement.
No separate SMPS state machine is introduced. PeerProjection uses live
registry routing and shared peer selection, not local SMPS state.

Tests cover exact wire bytes, unsupported selectors, device versus VC
ownership, stale route and publication, real prepare/notify/finalize order,
sibling mask constraints, observed mismatch fencing, and peer-side TX
limits. Hardware calibration, controller fencing/reconciliation evidence,
RF-chain programming and live firmware qualification remain parent #256.
