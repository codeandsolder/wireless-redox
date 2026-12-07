# Broadcast TID-to-link mapping — software implementation (#329)

Parent qualification: [#232](https://github.com/codeandsolder/wireless-redox/issues/232).
This is a fixed-topology AP command projection and timer transaction, not live
hardware qualification. The AP/MLD owner must resolve route lifetimes, negotiate
capability, serialize the advertisement and beacon/RNR update, correlate clocks,
and retain TX/BA/RF admission gates until independent hardware evidence.
Do not enable the feature on the basis of these codecs.

## Qualified wire ABI

Stock Wave 7 067 host `wifi_3_0.ko`, SHA-256
`0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a`,
`send_mlo_vdev_tid_to_link_map_cmd_tlv` (0x36974–0x36e00).
Command 0x48007 is followed by fixed tag 0x472/12 (PDEV, VDEV,
disabled hardware link mask), array tag 18 with one or two 52-byte records.
Host rejects more than two (0x36988), allocates 20+52*n bytes excluding
message ID, and emits the fixed and nested TLV headers at 0x36a1c–0x36a48.
The nested tag 0x474/48 has:

| Record offset (including TLV header) | Meaning |
| --- | --- |
| 0 | 0x04740030 |
| 4 | Control: direction 0–1, default bit 2, switch-present bit 3, duration-present bit 4, one-octet bitmap bit 5, presence bits 8–15 |
| 8 | Relative switch delay in TU (stock host loads a halfword at 0x36b08–0x36b14) |
| 12 | Expected/remaining duration in TU |
| 16–31 | Eight IEEE link masks, LE16 |
| 32–47 | Eight hardware link masks, LE16 |
| 48 | Stock unused/zero; WBE 1.4 per-record disabled hardware-link mask |

Explicit records use all eight presence bits; default records have zero masks.
The recovered PD2 parser narrows masks to eight bits (stock
d02a5234–d02a526c, d02a5310–d02a535c; WBE d02b47dc–d02b4b20).
Four-link physical inventory (stock d02a53b4–d02a5484, WBE d02b4ad8).
The IEEE and hardware masks are independently constructed from exact live
bindings, not equated by numeric identity.

WBE 1.4 uses the same record stride with the formerly unused trailing word:
d02b36d8/d02b36dc transfers parsed +0x18 to internal +0x50;
d02b4a10/d02b4a24 forwards the complete 28-byte internal record across radios.
Stock d02a418c copies the fixed bitmap into every internal record at +0x50.
No schema fallback is permitted. Newer QSDK source
30f8398fa2da1decd57e12f771010c5a215ecab2 corroborates this distinction:
wmi_unified.h 47538–47907, wmi_tlv_defs.h 5389–5392, 7767–7769,
wmi_unified_11be_tlv.c 2150–2364. Its comment calling the command switch
word a partial TSF is not the observed target execution semantics.

Disabled-link bits use the hardware namespace. Stock d02a4298–d02a42ac
resolves the internal radio index to the hardware selector at +0xa8;
d02ddd68–d02ddd8c captures that result and d02dde48 tests the disabled
mask with it. d02dfbbc–d02dfbc8 and d02dfc4c use the same selector.
WBE d02b3808–d02b381c, d02eade8–d02eae0c, d02eaec8–d02eaed4
and d02eaf54–d02eafdc repeat the behavior. No third disable-ID namespace.

## Timers and phase projection

The stock PD2 timer initializes relative to the hardware TSF:
d02ddd88 reads TSF, d02ddd90 retains it, d02dddac loads the
command switch word, d02dddc0 adds that word shifted left 10 and
d02dddd0 stores the result. WBE d02eae08–d02eae54 does the same.
The stock host event consumer in `umac.ko`
`wlan_mlo_vdev_tid_to_link_map_event` (0x2c8568) derives the
advertised 16-bit partial TSF from the reported value (0x2c86d0–0x2c86dc,
extract bits 10–25). Do not send the on-air partial as a delay.

The ED countdown subtracts the beacon interval and tests equality to zero:
stock d02d802c–d02d8048, d02ddbf0–d02ddc0c, d02ddc64–d02ddc8c;
WBE d02e8fd0–d02e8fec and d02eaf44–d02eafd8. A nonmultiple
or zero duration can underflow. The driver requires independently qualified
per-route timer origins expressed in the shared deadline clock, including the
actual effective countdown origin (one interval before the first decrement)
and nonzero decrement interval. It computes exact whole-TU delays, rejects
foreign, unrepresentable or unequal cross-radio projections, and uses the
shared clock's wrap semantics. The caller must qualify these anchors and
the switch event's original raw TSF token from the actual hardware clock
correlation; hypothetical anchors are not hardware evidence.

The two slots describe established and upcoming phases, not two arbitrary
independent directional timers. Expiry moves the next record into position
zero (stock d02ddcec–d02ddd40; WBE d02eb028–d02eb078); timer checks
read the first slot. Encode a complete phase as one bidirectional record
if maps match, or one directional record when the other direction is default.
Reject two different nondefault directional maps rather than silently dropping
a direction. Default-to-planned needs just the planned record; an existing
nondefault or disabled current phase must have an expiry no later than its
replacement. The shared authority handles sparse/inherited maps, resolves
absolute partial-TSF deadlines and previews expiry and switch transitions;
the driver does not maintain a second independent logical TTLM state.
For stock, emitted phases must share the same fixed disable bitmap; WBE
can change it per phase.

## Completion, publication and qualification boundary

All four PD firmware images construct 0x48005 with fixed TLV 0x473/12:
stock PD1 b02822fc/b028230c, PD2 d02a5174/d02a5184;
WBE PD1 b029665c/b029666c, PD2 d02b47c4/d02b47d4. The three
words are VDEV, status, raw switch TSF. Stock host extractor
0x366bc–0x366dc. Stock PD2 d02dfc08 emits status 0, d02dfc2c
status 1, d02dfc88 status 2. Status 0 reports initialized switch TSF,
status 1 reports switch expiry with that token, status 2 reports
expected-duration expiry with zero TSF. These are not command ACKs.

`Slot` reserves an exact shared projection, records publication only with
unchanged shared revision/preview, correlates events to original boot/radio/VIF
and link identity, and advances the shared owner only when its qualified clock
preview and every required original-route milestone agree. Status 2 has no
wire serial or TSF. Its ingress owner must independently establish the
original deadline/phase (including exclusion of replay); an ambiguous event
cannot be assigned a fresh deadline. The typed observation rejects replay of an
earlier expiry phase. Delayed clock samples crossing both deadlines cannot skip
required observations. A failed or abandoned transaction cannot reuse its slot
until its original ingress is actually fenced. Untimed publication or timer
completion is not proof of hardware acceptance, correct beacon/RNR state,
disabled-link side effects or a TX permit.

Parent #232 still owns actual firmware service negotiation, capture of real
per-route clock anchors, exact event routing including immediate-map events,
cross-radio scheduling/clock skew and countdown cadence, complete hardware
drain/reset and dynamic-link removal integration, beacon/RNR coherence and
TX/BA/RF gating. No radio execution is performed in this software phase.
