# Qualcomm TWT dialog interface (#339)

## Current software contract

The native ath12k module `twt_dialog` provides the documented extended vendor
command ABI and validated completion parsing; it does not activate firmware TWT.
The shared mac80211 TWT authority remains the sole owner of agreements,
negotiated schedules, wake availability, pending actions and retirement.
The adapter binds one actual shared ticket to an exact boot, VIF incarnation,
peer MAC, firmware dialog ID and command. The dialog ID is not the IEEE flow ID.
Encoding a request or receiving its initial successful completion is not
evidence of an installed schedule. Setup requires an independently qualified
negotiated agreement; if parameters are present in the event they must match
the selected accepted record. Resume requires actual timing evidence, and
nudge requires the reported TSF. Unknown outcomes retain the ticket and
block the serialized lane until definitive evidence or actual teardown fencing.
Nonzero status alone does not establish no effect.

The transport frontend must qualify exactly-once terminal event delivery
before reusing an indistinguishable dialog/operation tuple, or provide
a real producer drain/fence. The wire completion has no host incarnation or
transaction token. The frontend must qualify the mapping between the shared
device/radio incarnation namespace and the firmware radio. The codec does not
own or enable radio resources, advertise operational support, or convert an
unqualified TSF into a clock epoch.

## Evidence and known limits

Pinned Qualcomm vendor API: MotorolaMobilityLLC/vendor-qcom-opensource-wlan-fw-api
commit 4eb80b0b54b2eaf538f935c020965ae9614ddd4a (MMI-U1SSMS34.31-64-4-4).
See fw/wmi_unified.h (TWT group enums and fixed records),
fw/wmi_tlv_defs.h (tag assignments), fw/wmi_services.h.
SHA256:
- wmi_unified.h: 87c912cdbe590ddacdd9f233d421f61f23ab802e5115e746d79c50fab35d2161
- wmi_tlv_defs.h: d014f3714a3a6016d8fb9fef209a502dcf355cf32374208fa4d16ca86be1c1c0
- wmi_services.h: 73af40a802c81652a2a0f0841912bdb79fa2b76e2d4f3eeab93aa13853bf8a1c

Group 0x3e commands 1–9 are enable, disable, add, delete, pause, resume,
broadcast invite, broadcast remove, and nudge. Events 1–8 follow the same
order; 9 is session statistics and 10 is nudge. Fixed event tags 0x2db–0x2e0,
0x32d–0x32e, 0x3ad; add additional parameter records are tag 0x39c in array
tag 18. Services 152/153/199/267/268/269 are independent advertisements.
Vendor intervals require an exact nonzero 16-bit mantissa times a power of
two; wake duration must be in 256-us increments up to 65280 us.

Stock Wave7 067 firmware cross-check: Acer
/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata/
pd1-llvm-disassembly.txt and pd2-llvm-disassembly.txt (related xrefs and
descriptor metadata in same directory).

- PD2 add handler d02efa94–d02efd10 reads extended request fields through
  offset 0x4c, checks broadcast interval alignment, and rejects bit 11 at
  d02efb30–d02efb34. Protection flag polarity and behavior must be qualified
  independently, rather than inferred from the vendor comments.
- PD2 add completion d02efd14–d02efeb0 emits 0x3e003, tag 0x2dd length
  20 and optional array tag 18 with tag 0x39c length 24 including 64-bit TSF.
- PD2 delete/pause/resume completions d02effe4–d02f0028 use the expected
  tags 0x2de/0x2df/0x2e0. Broadcast completions d02f02dc–d02f0300
  use 0x3e007/8 and 0x32d/e. Resume checks information sizes 1–3.
- Nudge handlers PD1 b02ccd54–b02ccd8c and PD2 d02f00e8–d02f0120 log
  and return. Do not qualify nudge on stock 067 based on its symbol or
  advertised service.
- Enable/disable extended flag and reason fields have firmware evidence.
  Exact acceptance of the full modern vendor command lengths and every
  trailing extension, role flags, protection behavior, clock domains,
  and asynchronous teardown indications still requires physical evidence.

The older pinned backports 7.2 ath12k header describes the early subset;
this implementation intentionally uses the documented modern vendor records,
not multiple speculative wire versions. No RF behavior is changed here.
Physical negotiation and production transport integration remain separate.

## Validation

Independent fixed word fixtures cover every command, truncated destinations
and invalid interval/duration/address fields. Event tests cover nested
parameters, malformed and duplicate TLVs, raw statuses, the distinct nudge
event ID and 64-bit TSF ordering. Shared-authority tests exercise publication,
foreign boot and operation rejection, unknown outcomes, actual negotiated
flow/schedule, pause/resume and teardown fencing. Service bitmap fixture
distinguishes advertisement from qualification.

Focused command: `cargo test -p wireless-ath12k --test twt_dialog`.
Strict gate: `cargo clippy -p wireless-ath12k --all-features --lib --test twt_dialog -- -D warnings`.
