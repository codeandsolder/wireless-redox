# Qualcomm 802.11az software qualification (#322)

Native no-allocation wire and feedback handling in `ath12k::ranging_az`.
The original session, peer/security, channel/regulatory and transport
owners retain command publication, actual cryptographic verification,
firmware/RX fences and physical qualification. Do not treat a parsed
feedback report or nominal picosecond value as calibrated range.

## OEM measurement request: additional four-image recovery

Stock ARM host module wifi_3_0.ko send_start_oem_data_cmd_tlv
0x1e3f8..0x1e4bc writes ordinary WMI tag 17, payload length excluding
the four-byte TLV header, and sends WMI command 0x27001
(0x1e474..0x1e484). qca_ol.ko target_if_wifi_pos_oem_data_req
0x95c20..0x95cdc forwards the inner bytes. The inner OEM format is
different: lengths INCLUDE the four-byte inner header, as demonstrated
by PD2 d02f8c50..d02f8c60 and d02f8eb4..d02f8ec8 (advance by length),
and tag16/tag17 open/close arrays, requiring length 4
(d02f8d04..d02f8d18, d02f8db4..d02f8de4).
PD2 d02f8b50 requires first tag 0x20, and d02f8f4c routes subtype 3
through d02f912c to d02f71cc, the named measurement request handler.

The request grammar table at stock PD2 d04c9030 is indexed by the
subtype/count word (d030559c..d030562c); the nine records of subtype3
occur exactly once in each original stock/WBE firmware image, at raw
q6_fw1/2.b02 byte offsets:

| Profile | PD1 | PD2 | Peer record inclusive bytes |
|---|---:|---:|---:|
| Stock | 4601460 | 5029948 | 60 |
| WBE 1.4 | 4697420 | 5121860 | 64 |

Common words:
`09000003 3fc10020 3fc08025 40260010 3fc1c026 3fc08027 41408010 [peer] 41408011 40260011`
Peer word stock 3fc3c028, WBE 3fc40028. Lower 12 bits tag,
bits 12..20 record extent, bits 21..29 count field, bit30
variable/array flag. The WBE peer extension remains opaque. Table and
handler support a single explicit channel group, up to 10 peer records;
a zero-channel path exists (d02f7304..d02f7310 jumps d02f8518)
but its operation semantics are not qualified.

| Inner tag | Inclusive bytes | Meaning |
|---|---:|---|
| 0x20 | 16 | subtype u32 +4; packed request word +8; opaque word +12 |
| 0x25 | 8 | measurement head, low byte number of channels |
| 0x10 | 4 | channel array opening marker |
| 0x26 | 28 | original channel words |
| 0x27 | 8 | peer head, low byte number of peers |
| 0x10 | 4 | peer array opening marker |
| 0x28 | 60 / 64 | repeated peer body, exact profile stride |
| 0x11 | 4 | peer array closing marker |
| 0x11 | 4 | channel array closing marker |

Stock PD2 d02f71e8/d02f7290/d02f7294/d02f7298 establish request
ID low16, SPS bit16, channel count. Logs d02f737c and metadata
d05e09a0 establish primary frequency +4 and center1 +12; remaining
channel words retained, no permit derived. Peer body control +4,
measurement info +8, destination padded MAC +12/+16, spoof BSSID
+20/+24, measurement params +28/+32, TB words +36/+40/+44/+48
are supported by d02f76a0..d02f770c and log descriptors d05e09b0/c0.
Raw bytes retained, no guessed bit semantics.

The parser checks actual complete extents, array boundaries and counts,
not firmware pointer tables. Both dialects independently tested for
1..10 peers, wrong-profile rejection, every truncated prefix, invalid
counts and tags, unchanged short output, and exact outer envelope.
Zero-channel and empty-peer inputs may be inspected but cannot be
encoded as a qualified measurement request. This is a conservative
publication boundary pending qualification of the special firmware
path, not a claim that the firmware rejects every such message.

## LMR, FAC, and PASN

LMR prefix is firmware-object-relative: dialog +2, TOD48 +3,
TOA48 +9, raw errors +15/+16, invalid bit +16 bit6, CFO raw LE16
+17, TX power +19, target RSSI +20. Exact offsets from stock
PD2 d02fe0c0..d02fe160, and four-image report-path RE. Preserve full
48-bit values, unknown suffix and raw error/offset data. Immediate
invalid/mismatched feedback cannot consume the native pending exchange,
even though the inspected stock firmware path logs and continues.
Delayed feedback binds the exact prior exchange. The existing session
owner supplies boot-qualified VIF, shared ExchangeId, addresses,
original receipt clock, feedback policy, token and security proof;
old generation, deadline, cancellation and repeated consumption reject.
No fabricated remote clock/calibration or implicit secure authentication.

FAC header at message +4 or +8, valid bit0, mask bits16..23,
format byte +0x12, stock PD2 d007c6f8..d007c7d8. One/two-chain
base +0x2c or +0x30; three/four-chain base +0x2c/+0x30 or
+0x34/+0x38, low/high halfword by ordinal. Count 1..4 and ordinal
in range; do not identify ordinal with physical chain. Preserve
0x8000 invalid sentinel. Reuse shared qualcomm_fine_reported_ps
and FineEvidence for uncertainty, not another ranging calculator.

PASN firmware-to-host 0x14004/0x14005 and host-to-firmware
0x14003/0x14004 use direction-specific ordinary WMI TLVs. Validate
all nested create/delete entries, preserve raw control and MAC padding;
status/deauth encoding matches verified host layout and initializes
padding. No command publication, security-key state or station
lifecycle is created here. Existing security/session owner must
qualify the original VDEV/peer/session and fence delayed events,
especially MAC-only deauthentication.

## Qualification boundary

Nine focused behavior tests pass, independent synthetic layouts
against the recovered firmware tables and exact host field bytes.
No live hardware packets acquired. External OEM measurement-result
serialization, complete on-air LMR grammar, capability bit and
role negotiation, security integration, channel authorization,
clock/calibration binding and known-distance physical measurements
remain parent #229. The internal report marker 0x002b0040 includes
a pointer at +4 and is not an external wire contract. Do not treat
raw CFO as timestamp-clock-rate evidence or duplicate corrections.

Sources: [four-image report arithmetic and PASN](https://app.notion.com/p/42ef74be9020812eb7cae488ecf24706),
[LMR/FAC evidence](https://app.notion.com/p/42ef74be90208185bbe6e9924a2eb43d).
Additional disassembly and table evidence directly from Acer
firmware/wave7/research/20261202-full-firmware-ghidra/metadata/
and firmware/wave7/vendor-radio/{stock,WBE} original b02 files.
