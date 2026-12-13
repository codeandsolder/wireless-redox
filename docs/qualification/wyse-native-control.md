# Wyse native MT7925 control path (#360)

## Management RX ownership

The #266 foundation (published at 182f06d) retains the original MLME,
connection BSS hold, exact management TX ticket/physical PID and deadline
service. #360 extends those owners; it must not allocate a parallel SME.

The receive adapter now captures the station and parent activation, original
link admission revision, normalized header, channel and (for authenticated
hardware plaintext) the actual installed key programming epoch and RX PN.
The source is resolved under the native association delivery gate before the
ring may reuse its descriptor. An unqualified non-data callback is
discovery/monitor input only, not a way to resolve a new station for an old
packet.

The reference MT7925 RX descriptor handling
(drivers/net/wireless/mediatek/mt76/mt7925/mac.c in the qualified kernel
source) sets DECRYPTED, IV_STRIPPED, MMIC_STRIPPED and MIC_STRIPPED together
after successful cipher processing. ICV/MIC errors are not authenticated
ingress. Group 1 supplies the PN for supported CCMP and GCMP ciphers.
The Rust driver uses its existing cipher selector and exact original RX
key table; it rejects incompatible restored IV, direction/address class,
wrong transmitter/BSSID/receiver, missing PN, FCS/ICV/TKIP-MIC errors,
hardware cipher mismatch and unavailable key programming epoch. It does
not infer BIP or FILS authentication from a generic decrypted flag.

The shared PMF hardware-plaintext path applies the same protected body
classification as software AEAD and commits only the management replay
domain after checking the exact captured key epoch. No data replay floor
is reset. The final MLME binding requires the matching management proof
and exact PN, not just a protected bit. The caller must revalidate the
original source under the native delivery gate and supply the actual
connection's negotiated policy and operating channel.

ManagementPacket detaches the existing normalized skb fragments into
owned metadata. The native callback receives that owner, not a borrowed
ring view. DeferredRx is a preallocated bounded FIFO with an explicit
seal/join boundary: it rejects overload or closure by returning the
original packet, calls the control sink outside the queue mutex, and
drains queued owners before the worker joins. The contiguous path borrows
original payload bytes; a scattered frame is linearized only in the
sleepable control worker.

## Current qualification

- Shared PMF: 9 tests passed.
- MT7925 management RX/TX: 8 tests passed, including all five modern
  hardware cipher selector values, missing descriptor evidence, wrong
  channel/header, invalid plaintext, replay, and reprogramming the same
  key without losing independent replay floors.
- Strict all-target/all-feature Clippy passed for wireless-mac80211 and
  wireless-mt7925 with the managed sccache wrapper.
- Real cfg80211-free ARM64 MT7925 diagnostic module linked; adapter,
  MT7925 and shared MAC maximum stack frames 2016, 1072 and 1744 bytes
  respectively, below the 2048-byte qualification limit.
- The diagnostic instantiates the detached owner and DeferredRx allocation,
  enqueue and join signatures. This is compile qualification, not a
  registered production device or runtime hardware proof.

## Integration boundary

Concrete Host (#359) must bind and own the management inbox, arrange
negotiated PMF policy and host BIP/crypto owners, and call the existing
association revalidation and Datapath::receive_management bridge.
Management effects execute outside native and shared owner locks and use
the existing management transport and deadline service. Join the worker
and all event producers before per-WCID retirement/reuse. The complete
scan/MLME/key/event fence remains #360; physical binding and traffic
qualification are subsequent issues. No synthetic feature capability,
device registration, firmware acknowledgment or physical fence is used.

## Joined management ingress and ordered publication

- The retained per-link integrity owner uses the original synchronous kernel
  AES-CMAC/GMAC transform and shared BIP replay table. IGTK/BIGTK are host RX
  keys, not firmware data keys. Install/remove correlate the native source
  and exact key identity. The receive capture snapshots the key programming
  revisions; scope-wide key reprogramming invalidates queued old frames.
- The accepted connection owns the original MFP preference and one selected
  PMF/beacon policy, qualified by the caller against the retained BSS and
  complete association request. Required/optional MFP cannot publish
  association TX without that selection. Pairwise protection history remains
  sticky through key removal, failed rekey and uncertain programming.
- Ingress::route consumes the original ManagementPacket, enters the original
  association delivery gate, then shared Core, validates the exact connection,
  station/link revision, channel and policy, and only then authenticates and
  commits replay in the native key table. The returned Routed owner retains
  the original header/body and MLME effect (without the BIP MMIE); Rejected
  retains the exact packet and admission error for reportable PMF notices.
  Neither executes firmware nor publishes notices inside the locks.
- The pre-existing TX producer ordering was inverted relative to native RX.
  Both scheduled data and management doorbells now acquire Port, station
  operation, association delivery gate, then Core. The scoped TxPublication
  receipt only borrows native state/registry at validation and doorbell,
  and cannot escape its gates. Pairwise checkout/rejoin uses the same scoped
  association producer rather than reacquiring the gate under Core.
- Full concrete Host integration must call the ingress bridge and qualify
  management policy before association RX / TX. Authentication RX uses the
  original subtype and may proceed before selection on an unassociated
  station. The association view remains inspectable before selection;
  ManagementTransport::qualify_management joins the negotiated policy
  before encoding and reservation, without a circular prerequisite.
  Execute retained effects and reportable notices after leaving the gates.
  Physical MLME, scan and per-WCID fencing still require actual MCU receipts
  and producer joins, not synthetic completions.

Qualification: 27 cfg80211 dispatch, 9 shared PMF and 10 MT7925 management
tests pass. Actual cfg80211-free ARM64 MT7925 module links/modposts with the
joined ingress and ordered producer instantiated; maximum stack frames
2016/1072/1744 bytes (adapter/MT7925/shared MAC, limit 2048). This does not
constitute on-device qualification or a runtime lockdep result.

## PMF rejection notification delivery

The original interface owns one NoticeGate and at most one retained PMF
notification receipt. The gate resets on actual connection/roam/retirement
results. Ingress::report_rejection consumes a rejected original
ManagementPacket, selects only pmf::Notice::from_rejection results, checks
the exact retained management Binding and namespace twice (destination
selection and event reservation), applies the existing nl80211 encoder/rate
gate, and sends outside Core and native gates. Closing the interface revokes
new admission but cannot retire the connection/interface while its original
notification is outstanding. Ingress::join_notices completes the retained
Core event receipt without resending; the host joins after sealing the RX
inbox. Transport failure is not an MLME admission or retry.

Actual cfg80211-free ARM64 probe instantiates publication and terminal join,
max adapter stack 2016 bytes / 2048. This is compile qualification; real
multicast against the physical frontend still requires native deployment.

## Bound management RX service

runtime_control::service::Service allocates the existing DeferredRx inbox
and its one control worker before native boot. Host clones the original
handle into its callback owner, and binds the actual private WiphyId,
physical Port, shared Core, projector, publisher and two topology scratch
spans before PHY publication. The receive callback only enqueues the
original detached packet; on overload or closure it gets the packet back.

The worker acquires Port, association delivery gate and Core in order to
authenticate and advance the original MLME; it releases Port before
publishing reportable rejection notices. The actual Host's Effects
executor receives the complete Routed original frame after all service,
native and Core locks are dropped. No second queue, key lookup or
management state machine is allocated. Host must execute/retire accepted
effects and join them before native connection retirement. close_join seals
the existing inbox, joins its callbacks and any retained notification
receipt, and breaks the temporary Port ownership cycle before native
retirement. Partial binding/closure remains retryable.

The probe instantiates allocation, private binding, enqueue, actual worker
routing and close_join on the concrete composite/PCI types. ARM64 cfg80211-
free Kbuild/modpost passed, stack maxima 2016/1072/1744 B, limit 2048.
Focused regression: 27 dispatch, 5 MLME replies, 14 production router,
9 PMF, 10 MT7925 management tests; strict affected Clippy passed.

## Host integrity key commands

The native Device now reserves original checked NEW_KEY, DEL_KEY and
GET_KEY operations for station RX IGTK/BIGTK. The exact connection,
activation, physical management binding, link inventory and index are
retained in KeyRoute. One pending command per interface prevents a delayed
delete from crossing a subsequent install; connection/interface retirement
joins that command. Work prepares the real crypto transform outside Core,
then Port -> association delivery gate -> Core -> native integrity owner
revalidates and executes the original operation. Completion joins even
after Port closure. GET_KEY returns the live suite and actual host IPN,
with the explicit MLO link selector and no key material. No receive-only
integrity key is programmed into firmware or exposed as a group TX key.

BipKeys::install_receive_integrity supports atomic replacement of a live
software RX key, without first removing it. Identical live material
preserves the original generation and replay floor; invalid/duplicate
material leaves the original slot untouched. The stage operation's
live-replacement exception is private to the synchronous RX BIP path.
New material invalidates old deferred captures. Data-key programming still
uses the existing asynchronous firmware lease path, not this software API.

Qualification: 27 cfg80211 dispatch, 10 PMF, 10 MT7925 management tests;
strict Clippy for all three crates; cfg80211-free ARM64 Kbuild/modpost
and stack maxima 2016/1072/1744 B, limit 2048. Logs integrity-command-tests,
integrity-command-clippy, integrity-command-kbuild-3 and
integrity-command-stack-3 under the original worker build directory.

## Associated management and recipient BA control

Shared MLME accepts admitted action and beacon frames on every negotiated
associated link (including dormant data links), preserving exact link
lifetime and address checks. Authentication and association exchanges
remain primary-link transitions. Broadcast-only disconnect and beacon
rules remain enforced. The deferred Routed owner retains the original
authentication/replay proof, frame header and normalized body; its
consuming into_admitted operation joins the same proof to action
processing without a second replay commit.

Ingress::receive_rx_ba consumes an original admitted recipient-side
ADDBA request or originator DELBA. The concrete host supplies the actual
local/peer capability intersection. Under the physical Port, shared
station ownership resolves the exact connection, peer, native management
binding and full associated firmware link inventory. The association
producer verifies the original pairwise proof against the current
programming epoch when protected. A repeat negotiation retains the
installed agreement. New/replacement negotiation allocates the real
reorder window before closing the original lane; replacement disables
the previous firmware agreement without reopening direct RX, then
programs the new agreement across the original links and publishes the
prepared window only after acknowledgement. Failed setup attempts
definitive firmware disable; failed cleanup retains the closed lane and
requests recovery. Peer DELBA closes and disables the exact agreement.

The returned ba::Reply owns the actual encoded response body, exact
connection/link route and negotiated protection requirement. It is not
a physical transmission receipt. The concrete host must join protected
action TX, capability qualification and expiration/DELBA notification
before advertising BA support. TX-side BA agreement negotiation is
separate. No fabricated TX completion or hardware event fence is used.

Focused regression: 107 tests across cfg80211 dispatch, shared MLME,
PMF, RX BA, MT7925 control, management RX and RX admission. The added
secondary-link management cases verify exact-link acceptance and
foreign-link rejection; the protected beacon case reaches the original
MLME using the real BIGTK admission/replay proof and rejects replay.
Compile qualification instantiates the recipient BA bridge in the
cfg80211-free ARM64 probe; it does not assert on-device BA operation.

## Physical associated action TX and inactivity

The original management TX slot now distinguishes MLME tickets from
associated BA actions with a non-reusable slot serial and exact pairwise
KeyEpoch. Associated actions derive the actual descriptor policy and
waveform grants from the retained link. PMF uses the single current native
pairwise key projection; TXD protection requests hardware IV/PN and tag
generation (same key-based TXD3_PROTECT_FRAME and non-GENERATE_IV path as
the pinned Linux mt7925 driver). No independent software PN or key table.
Port serializes staging and the native/shared producer gates revalidate
the exact link and key at doorbell. The original slot, token and PID
retire through the same terminal inbox, without applying an MLME result.

BA window setup retains its original LaneTicket throughout the installed
lifetime. Successful ADDBA replies require that exact active receipt
before reservation and under the association gate at publication.
A newer identical agreement does not qualify the old response.
ManagementTransport::submit_ba consumes an original ba::ActionTx only
when it transfers into the physical packet owner; private rejection
retains the original action for retry.

The original native inactivity callback supplies ba::Inactive to
Service::enqueue_inactive. The same FIFO reserves control capacity for
every possible station/TID in addition to the configured RX frame limit.
The worker resolves the original peer and actual current management
link, validates the exact closed timer receipt and programs firmware
disable. It returns an original recipient DELBA (reason 39) with a
completed teardown receipt; a new negotiation invalidates that receipt
even when parameters match. Direct RX reopens after acknowledgement.
Effects::expired receives the exact event and result outside all locks;
the physical Host must submit the action, retain BUSY/NO_MEMORY retries
and account for closing/failed recovery. No second BA owner or control
queue.

Qualification: action TX 51 focused tests and strict MT7925 Clippy;
expiry 71 focused tests and strict MAC/MT7925 Clippy. ARM64 cfg80211-free
probe Kbuild/modpost passed with instantiated control FIFO and action
publication; maximum frame 2016/1072/1744 B, limit 2048. Logs action-tx-*
and ba-expiry-* in the original worker build directory. Hardware TX and
initial data-key installation remain physical qualification work.

### First association data keys

The station key command now resolves the logical pairwise peer or exact group
link to the original connection and physical link inventory, reserving one
ordered key command on the station. A first-ever PTK or GTK is programmed with
the original replay table exclusively leased, not copied. The pairwise
scheduler key view is revoked during checkout and refreshed only after
definitive firmware completion and restoration. Port and the station
operation gate serialize programming with TX publication; neither the Core
nor association mutex is held across firmware I/O. The affected active WCIDs,
status pools, link revisions, and activation receipts are preserved.
The GTK transaction covers the owning BSS interface and any broadcast alias;
pairwise coverage is independent.

The live-install mode requires a virgin scope (no successful or uncertain
prior programming), complete active physical inventory, and unassigned
firmware key targets. Definite unpublished failures restore a retryable
table; ambiguous firmware completion faults the affected records, closes
status admission and requests native recovery. An identical already-live
install acknowledges without touching firmware packet numbers or replay
floors. GET_KEY reports the actual data cipher but does not fabricate a
hardware TX sequence from RX replay state. Replacement, data-key removal
and extended-key TX enable remain unsupported until their old-event and
firmware PN/coverage transitions are qualified; no virgin-scope bypass is
available after any successful or uncertain prior programming.

Qualification: 52 focused MT7925 tests (control, key, management RX, RX
admission), strict all-target/all-feature Clippy, and cfg80211-free ARM64
kernel probe build/modpost and 2048-byte stack gate passed. No physical
firmware or over-the-air validation is implied by these host/probe checks.

### Live pre-key station-state transitions

The native station registry now retains the peer BASIC address, firmware
role, AID, and STA_REC_STATE from the acknowledged command bytes. A
pre-key client peer can reserve a monotonic authentication/association
advance without replacing its active WCID, activation, management link,
or status pool. The reservation excludes overlapping related key and
station transactions. The original MLME and Port owners keep data
publication closed during the transition.

Authentication uses the retained management source and exact pending
MarkAuthenticated ticket. Association uses the actual accepted link
inventory and AID from the pending InstallAssociation ticket. The
firmware batch must contain BSS Connected followed by the corresponding
peer BASIC/PHY/rates/state command, on the original BSS and channel
authority. No synthetic AID is supplied. The caller still joins
Installed after the link policy and scheduler owners are actually
installed. An unpublished failure returns the same active station;
an ambiguous or partially acknowledged batch faults the record, revokes
affected BSS authority and closes its status gate for recovery.

Focused regressions cover the original activation across both advances,
pending-key exclusion, wrong peer/BSS, retry, and partial firmware
completion. The native kernel probe instantiates both actual transport
operations. This is a firmware-command and ownership implementation,
not a hardware association qualification; initial peer preparation,
physical event fencing and service composition remain separate work.

### Initial physical peer preparation

The original association owner mints a peer identity tied to the physical
interface. Prepare qualifies the pending MLME ticket, held BSS and live
shared/native RF grants, then reserves a dynamic WCID and attaches a closed
RX policy. The physical transaction encodes the disconnected BSS (including
observed beacon timing and operating channel) before STA_REC with AID zero
and state None. The same WCID and management source survive authentication
and association. Unpublished failure cancels the private reservation;
uncertain firmware completion or failed cleanup requests recovery.
After acknowledgement, the shared authority is checked again before joining
the management source and completing Prepare.

The pre-association PHY evidence is still supplied by the upper caller;
the production service must derive it from the selected BSS and local PHY
inventory and supply the original RF permit. Controlled-port installation,
service composition, and hardware qualification remain separate.

### Recovered control implementation and prepared RX (2026-12-08)

Recovered the expired #360 checkpoint b3bca37 on physically qualified
main d957515 without replacing the EEPROM or CLC wire fixes. Recovered
production module built against the exact Wyse 6.18.64 ABI; maximum
stack frame 1864 bytes. Focused control/security/MLME tests: 172 passed,
two ignored. The subsequent management RX change retains the original
detached packet, prepares a stable byte view before replay and MLME
admission, and reuses it for dispatch and notification. Contiguous
packets remain borrowed; scattered packets are copied only once.
All eight RX normalization tests passed, including every fragment
extent, exact-size copy checks and original owner lifetime. The kernel
diagnostic instantiating the actual management service built with a
1944-byte maximum frame (limit 2048). Strict four-crate Clippy passed.

Firmware investigation uses the existing August 2026 captured device
memory and PP16 dictionary. The unified command dispatch table starts
at 0x221bf3c (GP 0x2212800), with scan command 0x16 at 0xe00508f6
and station-record command 0x03 at 0xe002a836. The scan handler
checks TLV bounds and dispatches tags 1/2 to 0xe0051de8 and tags
3/4/5 to 0xe00a718c. This establishes concrete control-flow roots,
not an event publication barrier. Captured hashes and decoded
instructions are retained in the qualification evidence directory.
The concrete module remains discovery-only: the management executor,
RF authority and scan/per-WCID publication fences still require
composition and qualification.

### Physically verified immediate scan completion identity (2026-12-08)

Stock Wyse (MT7925e, firmware ____000000-20260813113118) MCU send/receive
capture correlates four natural completions with full request bytes
0x97, 0x98, 0x99 and 0x9b. The canceled request 0x9a used cancel
sequence 0x1a and had no observed completion. All six TX and four RX
records were captured with zero capture errors. The test ran over wired
management with the hardware lease, and left the WLAN disconnected.
Raw packets, capture program, runner, logs and decoded firmware paths
are retained in the qualification evidence scan-sequence directory.

The unified scan callback at 0xe0051b10 stores the original sequence
in the event payload before publication of event 0x0e. The BASIC TLV
has an eight-byte body: completed channel count, scan state, version,
PNO-enabled flag and little-endian beacon count. Immediate scan owner
now matches the entire wire sequence (including radio bit), while
cancel still encodes only the seven-bit counter. Malformed BASIC
records fail parsing and delayed mismatched completions cannot advance
the current scan. Tests use actual literal captured event bytes.

The cancel path 0xe0051d76 -> 0xe005042c -> 0xe00a82b6 followed
by 0xe00503fc drives the scan state machine toward state zero.
The state-zero handler 0xe004ff62 performs scan and timer cleanup.
This does not yet establish a WFDMA event publication fence; sequence
wrap and autonomous RF completion remain distinct from that fence.

### Live scan cleanup observation (2026-12-08)

A stock-driver trace combined timestamped MCU TX/RX captures with
71 guarded firmware RAM samples, using the existing PCI remap window.
The MCU register-query command returned zero for known nonzero words;
the physical remap read path instead verified the exact dispatch
entries at 0x022162b8 and 0x022162bc. The host serialized remap
transactions without stopping the MCU. Ten MCU records were captured
without loss: four commands, four ACKs and two scan-done events.

The three-channel scan (0x97) completed at 372.777 ms and the first
subsequent idle sample was at 382.787 ms. The seven-channel scan (0x98)
was canceled with bare sequence 0x18; ACK at 920.680 ms preceded the
idle sample at 921.080 ms, with no scan-done event. The following scan
(0x99) completed at 1292.174 ms and was observed idle at 1309.878 ms.
These are observation times, not precise firmware transition latencies.

The native retirement layout is selected by the exact uncompressed
Wyse image digests and checked against both live dispatch words.
At context 0x0224ace0 the idle state and previous state are zero,
kind is six, the context sequence is zero, the pending list links
both point to its own head, and the count and callback fields are
zero. Word 0x0222ff80 retains the completed wire sequence in byte one
with active byte zero. State, identity and active word are bracketed
to detect changes while reading. Bus failures, unavailable words
and layout mismatch cannot satisfy cleanup.

The worker now observes this predicate through the original serialized
control transaction after the exact ticket reaches Draining, before
attempting the separate firmware publication barrier. Captured running
and retired values, cancellation, subsequent operation, partial cleanup,
changed samples and unavailable or foreign firmware are covered by
focused tests. Forty tests passed (one ignored); native diagnostic
build passed with maximum frames of 1944 bytes (adapter) and 936 bytes
(crate), with the original 22 ABI hashes unchanged.

The event callback calls 0xe00850e6 and the publication path reaches
0xe007ccaa, which invokes a ROM service through 0x00829020.
The autonomous state predicate alone does not establish that queued
events or received frames have crossed WFDMA. Native RF scan publication
remains gated on that separate barrier and board qualification.
Raw captures, timestamp decoder, diagnostic sources, firmware disassembly
and build/test logs are retained in the scan-retirement evidence directory.

### Scan-event retry records and ROM publication (2026-12-08)

The exact ROM table slot 0x00829020 resolves to 0x00830f5a. The
scan event path e0051b10 -> e00850e6 -> e008516c -> e0085052 ->
e0084fb6 reaches e007ccaa and this ROM service. The service invokes
0x0083086e, which writes the hardware PSE enqueue command at
0x820c8320 and polls its execution bit 31 before returning. This
proves enqueue completion, not completion of the downstream RX DMA.

On allocation failure, e0051b56 -> e00518d4 reserves one of two
records at 0x0224b468 and 0x0224b474. It increments the count byte at
GP+0x1d77e = 0x0222ff7e. e0051870 clears matching records and
decrements that count. Each empty record is (2, 0xffffffff, 0).
A second stock Wyse trace (71 samples, six MCU RX and four TX packets,
zero capture loss) observed scan 0x99, canceled 0x9a and scan 0x9b.
All retry records were empty. The canceled scan left the adjacent byte
one at five (word 0x00000500), but byte two remained zero. Checking the
entire word would incorrectly prevent a valid cancellation from retiring.

The native retirement check now brackets the retry count, checks both
records, and rechecks the original active/sequence word. The legitimate
all-ones reason sentinel is not interpreted as a bus failure. Independent
tests cover every occupied or inconsistent record, a changing retry count,
the actual cancellation word, and unavailable reads. 41 focused tests
passed (one ignored), strict all-target/all-feature Clippy passed, and
native diagnostic Kbuild/modpost passed at 1944/936-byte maximum stack
frames, with all 22 immutable ABI hashes unchanged.

Physical PSE status 0x820c80b0 was 0x9fffffff at idle and 0x9ffffff7
during one active scan sample; 0x820c80b4=0 and 0x820c80bc=0xffff9fbf.
ROM 0x00830dbc tests specific PSE bits; its callers do not prove an
end-to-end scan publication fence. The separate HIF command 0x07
handler e00308c4 invokes e00307a6, and the PCI suspend path waits via
e0077c76 on e00793e2 and e0079372. The latter checks MCU-wrap and
host HIF busy bit zero (ROM 0x83247c), enabled host interrupts
(0x832468) and RX ring capacity (e00ad230). These are concrete
firmware-derived predicates; they do not justify substituting a
sampled idle bit for a producer/publication barrier. Evidence is
retained in rom-publication, including raw capture and disassembly.

### MCU-stream marker and completed RX prefix (2026-12-08)

Disassembly of unified command 0x16 at e00508f6 shows that a four-byte
header with no TLV returns success before dispatch. The generic result
producer e002ef1c calls e00850e6 with type 6, argument zero, exactly
like the scan-done producer. Both follow the same PSE enqueue path.
This makes a zero-TLV command an ordered marker on the MCU publication
stream after autonomous scan cleanup, rather than a guessed delay or
the stop command's earlier ACK.

A real stock-driver diagnostic on Wyse issued that exact four-byte
zero payload at idle, after natural scan 0x91, after canceled scan 0x92,
and after subsequent scan 0x93. All four commands returned status zero,
with their distinct matching ACK sequences 15, 2, 5 and 7. Measured
command-to-ACK intervals were 6.343, 6.208, 1.986 and 6.202 ms; these
are observed intervals, not a timeout or retirement criterion.
All eight scan/control commands received status zero; natural scans
produced DONE 0x91 and 0x93, with no DONE for the canceled scan.

The additional capture at mt7925_queue_rx_skb recorded all 34 RX
packets without loss: 18 type-7 flag-0 MCU events and 16 type-7 flag-1
firmware-forwarded MAC frames, all on the stock MCU queue (queue 1).
No scan frame followed its corresponding marker in this experiment.
The native worker now issues the marker once for the exact retained
ticket after its guarded cleanup observation, using the existing
serialized command session and matching response validation.
It retains a separate platform publication qualification for other
RX paths. These observations do not establish an unconditional
cross-stream or per-WCID fence, and native RF is not enabled by them.

The host RX drain now snapshots the contiguous DDONE descriptor prefix
rather than the number of posted buffers, validates geometry without
taking ownership, and waits for the terminal frame boundary. Subsequent
arrivals do not extend the snapshot. Invalid descriptor geometry retains
all owners for fault retirement. Regression tests exercise actual wrap
on the 1536-entry ring, later arrivals, ownership and invalid lengths.

The ordinary MAC parser and adapter also now accept genuine Connac3
NormalMcu frames as well as Normal and the software-frame override,
while command events cannot enter MAC normalization. The normalization
regression checks all fragment splits for all three wire encodings
and rejects an ordinary type-7 event.

Raw physical captures, diagnostic and BPF source, timestamp analysis,
disassembly, and validation receipts are retained in scan-marker and
rx-prefix evidence directories.

### Scan stream qualification through sequence wrap (2026-12-08)

The isolated stock-driver run executed 140 passive scans, 35 cancellations,
141 zero-TLV markers, and 316 successful command acknowledgments.
All 105 natural completions matched the retained sequence, including the
seven-bit wrap from ff to 80. The capture contained 821 complete RX
packets (669 MCU events, 152 firmware-forwarded beacons), all on the
MCU queue, with zero capture loss. No old scan report was observed
after its marker and before the following scan. Marker latency
min/median/max was 1.411/6.297/11.466 ms, not an admission criterion.
An initial run completed 58 explicit cycles before NetworkManager's
competing request; the isolated run restored its prior managed state.

Firmware e0084f72 rewrites the type-2/3 report header at e0084f96,
clearing the low seven bits and setting 3801; type 6 sets 3800.
The type-2/3 and type-6 producers share the default queue path through
e00867ee/e00799c2/e00ad148 and the enqueue routine e0084fb6/e007ccaa.
The qualified scan observation therefore accepts only MCU-ring reports
with the actual software-frame encoding; unrelated data-ring frames
remain normal MAC input. The original receive ring survives ownership
transfer into the mailbox, response matching and event dispatch.
An exact marker response on the wrong physical ring cannot satisfy
the ordered result; an immediate scan DONE from another ring is invalid.

Passive retirement requires guarded autonomous cleanup, the ordered
MCU marker, the completed MCU RX prefix and mailbox prefix. No drain
of unrelated data traffic is required. Initiating scans still need
their autonomous TX retirement qualification. This does not establish
a general per-WCID fence. The production board retains its exact
firmware layout authority and admits listen-only scan requests bounded
by the installation expiry. No active scan capability is advertised.

Evidence: mt7925-control-360-20261208/scan-wrap, including both raw
captures, independently matched identities, disassembly, diagnostic
sources, analysis and SHA256SUMS. Native production Kbuild linked,
but the initial stack check found a 2760-byte shared dispatch frame
against the existing 2048-byte limit. Native scan execution requires
the corrected stack check and physical verification.

### Native physical scan (2026-12-08)

With the exact qualified x86-64 kernel and current firmware digests,
the production module bound the physical PCI function, created an
actual native station netdev (renamed by udev to enp2s0), and brought
it up. NetworkManager did not recognize the native netdev. The
active scan request was rejected. Passive scans on 2412/2437/2462 and
5500/5520/5745/5765 MHz returned through the real nl80211 scan path;
the BSS dump included actual received beacons. A seven-frequency scan
was triggered and aborted; the userspace listener observed the actual
scan-aborted event before a successful subsequent passive scan. An
immediate restart before the terminal event correctly returned busy.

The native interface was brought down and the original driver unbound,
rebound, unbound again and unloaded, with both retirement receipts
reporting faulted false, no legacy wireless module, and wired management
retained. Evidence is retained in native-scan, including the actual
module digest, kernel and firmware verification, event and BSS logs,
dependency manifest and script. Initial harness failures were ordinary
udev renaming / absent NetworkManager device, not driver failures.

The production stack limit was met without a waiver: the shared
reservation now borrows its already decoded command, interface creation
retains only the necessary configuration fields, and a distinct native
reservation phase avoids concurrent large decoded/work stack values.
Production maximum frames 1896/936 bytes, all 22 immutable ABI hashes
verified. 565 shared cfg80211 and MT7925 tests passed (3 ignored), with
strict all-target/all-feature Clippy passing.

The physical attempt on 5180–5240 MHz exposed unnecessary environment
gating of passive reception. The board inventory now retains otherwise
qualified frequencies with their indoor restriction intact; the native
signed-rule intersection and channel table reduce both TX classes to
Listen when the physical environment does not match. This aligns with
the shared RF authority's existing Listen behavior. No conducted power
is granted, and the inactive SKU sentinel remains in use. Independent
board and native tests check passive admission and rejection of
initiation/client emission for unknown/outdoor environments.

### Native physical sequence reuse and complete 6 GHz terminal result (2026-12-09)

The previous 140-cycle run actually contained one unintended abort of
5955/5975/5995/6015 MHz. iw scan can return success on a scan-aborted
event. The generic inverse 5 GHz channel arithmetic accepted 5995 MHz
as channel 199, shadowing its actual 6 GHz primary 9. Native resolution
now filters the band-specific conversion through the physical primary
inventory. The independent frequency-grid regression covers all 101
primaries and unsupported grid points, including the 4.9 GHz exception.

The maintained scan harness now checks exactly one expected terminal
notification for every request. On the actual Wyse PCI radio, the
corrected module completed 110 natural scans and 36 intentional aborts
(140 repeated cycles plus initial band and restart checks). The full
5955/5975/5995/6015 MHz scan explicitly finished; the repeated 6 GHz
test uses 5995 MHz, not the previously unaffected 5955 MHz. Active
scan rejection, physical interface activation, unbind/rebind/unload
passed. Both native retirement receipts were fault-free. Stock boot,
firmware digests and wired management verified after restoration;
hardware lease released.

Exact tested source d2548c3e881c39014592e6ad0cd15dfee17f27f3;
573 cfg80211/MT7925 tests passed, three ignored; strict Clippy passed.
Production stack maxima 1896 and 936 bytes, pinned kernel ABI
unchanged. Evidence: mt7925-control-360-20261208/native-scan-frequency-20261209.
This qualifies passive scanning, not active TX, MLME association,
keys, or general per-WCID event fencing.

### Physical station group retirement and PLE observation (2026-12-10)

The captured STA_REC command table at 0x0221bf4c/50 resolves command 3
to e002a836. Tag dispatch entries 0x02219938 and 0x022199c0 resolve to
e0099612 (MLD_OFF) and e0099764 (STA_REC_REMOVE). The dispatch order
executes MLD_OFF before REMOVE even when the host encodes the TLVs in
the opposite order. The MLD_OFF handler walks up to three member WCIDs,
detaches their station-specific state, clears the member MLD index,
and calls e002a570 to clear the active byte and assign WCID 0x00ff.
The registry tracks the actual primary incarnation and retires the
affected group in one transaction; unrelated independently programmed
links are not part of that transaction. Uncertain group programming
faults affected routing owners rather than exposing partial membership.

The ROM function at 0x00831892 checks the selected WCID bit at
0x820c0600/0700/0800/0900 (all four PLE access categories). The
native observation brackets the station active and MLD words with
readable command/tag identity guards, and requires all four empty
bits before clearing station counters. The station operation gate
excludes reuse; no sleepable MMIO polling is done under the registry
lock. This is autonomous cleanup evidence, not an RX/TXS publication
fence.

A new physical stock-driver test executed five ordinary MLO association
and disconnect cycles using a temporary copy of the existing Wave7 lab
profile with IP configuration disabled. Synthetic experimental EtherType
traffic used a baseline x86-64 statically linked test generator, not the
Asus host's x86-64-v3 glibc startup. The test captured:

- 140 station commands and 140 successful, exactly sequence-matched
  responses, including ten full station-removal requests;
- 479 early TX-free packets containing 990 token returns and 29 full
  TX-status packets for WCID 1;
- 1161 additional queue-RX packets, including 14 on the data RX ring;
- 490 guarded register samples, 14 showing the WCID 1 bit cleared in
  the second access-category empty register (0xfffffffd), and the
  retired state with all four registers 0xffffffff;
- zero invalid captures, read failures, ring-buffer output failures
  or lost captured records. No TX-free/TXS record for the affected
  WCID was observed between its removal submission and the next
  installation.

Both peer slots returned to active-word 0x00ff0000 and MLD-word
0xffff0000 on every cycle. Sampling was intentionally serialized with
the stock driver, so first clean observation times (58.423–148.605 ms
after removal submission) are not firmware latency estimates or a
delay-based fence. Matched ACK intervals were 6.502–52.506 ms. The
first member may already have been retired by the group operation on
the second member. The raw early hook is necessary: stock
mt7925_rx_check consumes TX status and token returns before they reach
mt7925_queue_rx_skb.

Evidence: mt7925-control-360-20261208/wcid-traffic-20261210, with raw
captures, diagnostic sources, sequence correlation, and SHA256SUMS.
Stock kernel, disconnected radio and wired management were preserved;
the temporary profile and diagnostic module were removed. The test
qualifies the observed cleanup predicate, not a complete cross-stream
event fence or native transmit capability.

### HIF gate and sequence qualification (2026-12-10)

The PCIe HIF command dispatch entry at 0x0221bf74/78 is
7/e00308c4. The suspend handler e00307a6 flushes the four BSS
contexts through e0087df2 and invokes e0082162(1). The latter
writes logical fields 0x170140, 141, 143 and 144, through ROM
82a142, 829e1e and 8306b4. The field table resolves these to bits
8, 9, 11 and 12 of physical PSE register 0x820c80b4, provided
the alternate gate-owner selector byte 0x0223009c is zero.
The suspend flag byte 0x022301a6 is stored after event enqueue
(e00309c6/e00309e4), so response receipt alone is not confirmation.
Resume clears the gate and flag.

Two stock-driver experiments with the disconnected radio exercised
15 suspend/resume cycles and captured 30 successful HIF results
with status zero and TX/RX idle values of 2. All 45 guarded state
samples agreed with the 0 -> 0x1b00 -> 0 gate transition and
0 -> 1 -> 0 firmware flag. The second experiment captured all 15
nonzero sequence values including wrap from 15 to 1, with exact
command/event sequence matching. Its 20 HIF results and 10
additional MCU events arrived on the MCU RX queue; no early TXS
or token return was observed. Capture losses were zero.
Suspend response intervals were 16.544--17.323 ms and resume
7.985--9.806 ms in that experiment, not correctness deadlines.
No system suspend, DMA shutdown, or bus-ownership change was
performed. Stock radio management and wired access were restored.

Native transport now matches the dedicated event on the MCU ring
and its actual command sequence. The exact board firmware digests
qualify the HIF layout; guarded register observations verify the
gate and firmware flag before DMA suspension or reopening ordinary
submissions. Wrong layout, inaccessible registers, or failure to
observe the transition retain the faulted/closed state. Independent
tests replay the captured sequence wrap and exercise unrelated
events, wrong physical ring, stale sequence, and gate transitions.

Evidence: mt7925-control-360-20261208/hif-gate-20261210 and
hif-wrap-20261210, including raw captures, diagnostic source,
register samples and SHA256SUMS. HIF is a global operation, not
a qualified per-WCID event fence. The firmware's RX-ring capacity
predicate is not proof of ring emptiness or exclusion of deferred
publication; no WCID reuse authority is granted by this evidence.

### Recovered native module and event namespace regression (2026-12-10)

The archived control chain through 5a0e4ade was recovered onto
fa26e1c5. The physical scan capture contains 316 solicited unified
result headers (event 1, options 2) and 105 unsolicited scan
headers (event 14, options 6); the HIF capture uses event 3,
options 6. Event ID and sequence alone are insufficient to
identify the unified namespace. The native HIF, scan/ROC,
CNM and CQM dispatchers now reject legacy namespace collisions;
the legacy coredump and unified firmware assertion routes use
their actual distinct option bits. The station and HIF layout
authorities are installed together in the boot owner.

Production module 65e8703d52cb501f162e260fc53b01626bd70731
SHA256 12c3e3d953d1c79c4de57c471fc3e93aa623c29eecace54be5869847e2ca2df1
built and passed modpost against the original physical Wyse
6.18.64-wireless-redox-wyse ABI. All original ABI input hashes
matched before and after the build. Rust maximum frames:
module 1944, MT7925 968, mac80211 1688 bytes (2048 limit).
Focused boot/transport/CNM/CQM tests on c167a2bc passed 66
cases, one unchanged external-firmware fixture ignored, strict
all-target MT7925 Clippy passed. The intervening commit changes
only the independent regression test, not the module.

Physical qualification under the exclusive Wyse scheduler lease
at 06:28--06:31 Warsaw: exact firmware hashes and original
stock state verified, one-shot boot of the qualified native
kernel, two real native PCI firmware boots, 110 natural scan
completions and 36 deliberate aborts across 2.4/5/6 GHz,
140 sequence exercise cycles, two unbinds, rebind and final
module unload. Both retirement records reported faulted false.
Original stock kernel 7.4.0-rc1-2-cachyos-rc and wired
management were reverified before releasing the lease.

Evidence: mt7925-control-360-20261208/recovered-native-20261210-c167a2bc
(raw physical bind log, module and source identities, verified
stock/native states, stack report and SHA256SUMS). This
requalifies native receive-only discovery, not association,
encrypted TX or the general per-WCID event fence.

### Solicited response identity and full-stack regression (2026-12-10)

The shared MCU command response decoder also requires the solicited
response namespace to match the original command, rather than accepting
a legacy response with a coincident sequence and unified command payload,
or the reverse. The explicit ordered MCU result test verifies that a
legacy collision does not consume the pending command. This strengthens
the existing scan marker without inventing a cross-stream station fence.

Exact source 5686ff469e398e5df117beab819d0e63423aea15. The production
x86-64 module SHA256 is
e628d2ef70f70e8910938004a253f8e733c8833fd17bd612cc44731cf850c15b.
Actual Kbuild/modpost passed, ABI inputs unchanged, maximum frames
1944/968/1688 bytes (module/MT7925/mac80211). The broad affected
all-feature ieee80211/mac80211/cfg80211/mt7925 regression passed
992 tests, zero failures, three existing external-fixture ignores.
Strict all-target/all-feature Clippy passed.

The final module repeated the physical Wyse native test under an
exclusive lease: two PCI firmware boots, active scan rejected,
110 natural passive completions, 36 deliberate aborts and 140
sequence-wrap exercise cycles across 2.4/5/6 GHz, both unbinds,
rebind and final unload. Both retirement receipts were fault-free.
An earlier execution completed the radio operations but the outer
output redirection overlapped the harness's own log, causing its
receipt-count check to fail. The final rerun used separate logs and
the complete harness passed. The original stock kernel and firmware
digests and wired management were verified after restoration; the
lease was released.

Evidence directory:
mt7925-control-360-20261208/recovered-native-20261210-5686ff46.
Includes exact source/module/ABI identities, raw physical and
workspace test logs, harness, and SHA256SUMS. Receive-only discovery
is qualified. Association, encrypted traffic and original per-WCID
event publication fence are not yet qualified. Keep the claim
unpublished until those gates are met.

### Owned installation evidence and physical probe admission (2026-12-10)

Recovered the preceding tested #360 branch onto current main. The native
driver now loads an optional installation record before acquiring device
resources, validates its entire content and validity interval, and retains
the owned ranges with the physical board. Only a missing record selects
the existing receive-only default. Invalid or expired records reject
the probe. The evidence contract and exact format are documented in
wyse-board-policy.md; installation authority still cannot override the
independent board, firmware, CLC and regulatory ceilings.

Physical source e122bfb8666a1f057efec63d153809ef74a5d8ff, module SHA256
dc70e8193b4c748da7abe643960741826b86a6019eac326ecafeeaa8adf5835d.
Harness revision ab6a4f21. Actual Wyse lease 06:27:58–06:29:52 UTC:
malformed and expired records each rejected with -EINVAL before
device enable, without publishing a wiphy. The valid temporary record
contains no transmit-power ranges. Both native boots admitted this
record; active scanning remained rejected. All 110 passive completions,
36 intentional aborts and 140 sequence cycles passed across 2.4/5/6 GHz.
Both firmware boot/retirement receipts were clean. Final unload removed
the native family, and the original stock boot, firmware, wired
management and temporary record cleanup were verified before releasing
the exclusive Wyse lease.

Eleven focused tests passed, with strict MT7925 all-target/all-feature
Clippy. The original kernel ABI remained unchanged through build and
modpost. A timed-out initial build was retried using managed sccache.
The separate metadata-only Kbuild correction ec779ee7d6c1669a052aaec680267ee2e6837856
emits stack-size metadata for all five Rust objects: 2258 functions
audited, maximum frames 1944/968/1688/1416/520 bytes
(module/MT7925/mac80211/cfg80211/ieee80211). Its module SHA256 is
9a125811cd7c44bf5dfd564873fc4a12f1368378f3d035f53661da2552da5b9e.
Build/modpost passed with existing non-allocatable stack-size metadata
warnings; this is a build-only correction to the physically tested code.

Evidence: mt7925-control-360-20261208/installation-20261210-e122bfb8.
The actual positive transmit-power evidence remains to be acquired from
the installation owner; no synthetic power authorization was installed.
Live MLME association, encrypted traffic and cross-stream per-WCID
event fencing remain qualification gates. Clock correctness and suspend
revocation must be qualified before transmit admission.

Final broad affected all-feature regression: 997 passed, 0 failed, 3 ignored (114 suites).

### Atomic client RF reservation and fallback proof construction (2026-12-10)

The management Prepare path previously required a preexisting grant,
native permit and arbitrary immutable Proofs snapshot, but there was no
transaction to acquire the complete set from the shared regulatory owner.
A client connection now has a reusable private acquisition boundary:

- cfg80211 Owner::reserve_client_set installs one exact network authority
  and all of its requested waveforms or restores the previous inventory.
  A partial failure removes only the fresh grants; unrelated producers,
  previous network slots, and DFS history are preserved. Consumed ticket
  serials are never reused.
- ClientReservation owns the original tickets independently of Arc<Proofs>.
  Atomic revoke checks the complete set, withdraws only its matching
  network, and retains producer reservations. Release is allowed only
  before physical publication or after the exact producer drain.
  A replaced network slot is never removed by stale receipt retirement.
- MT7925 required_waveforms is used both when constructing proofs and
  when authorizing packet emission. It enumerates each acknowledged PHY
  and every primary-aligned bandwidth fallback; fixed legacy frames
  occupy only the primary 20 MHz. Invalid geometry and empty PHY plans
  fail before emission.
- Proofs::reserve_client derives the entire plan from BSS mode bytes,
  exact channel geometry, the current native regulatory context and
  retained installation board. Network/operation expiration is bounded
  by installation expiry. Board power evidence and the actual native
  SKU must both qualify each waveform. The first grant is full-width,
  and a foreign wider tuning context cannot substitute for it.
  All proof/receipt allocations complete before shared grants are minted.
  Failure after private grant creation returns the exact new set.

This is the acquisition primitive for one firmware BSS/network owner,
not an assertion that the production MLME already invokes it. Next
integration must obtain the BSS power-category evidence, retain the
reservation in StationOwner, prepare the inventory channel-change
transaction, join the physical Prepare ACK, and commit inventory before
first management TX. Revocation and exact hardware drain precede release.
The positive installation-power record remains an independent input.

Focused regression: shared regulatory 54 passed, MT7925 boot/admission
40 passed with one existing external-firmware fixture ignore; strict
all-target/all-feature Clippy passed for both affected crates.

The exact Wyse ABI diagnostic probe built and linked at source
1d333c19afc95f759d97538eef725a912f65708f; module SHA256 52b86f1373c6b7cae8950811fd9fcf1857ee918b7efc6e38ef0a6de3d1c07fdf.
The original ABI hashes match before/after. The recovered scan compile
anchors now carry the actual RX ring identity and retirement layout.
Adapter 1590 functions, maximum frame 2008 bytes; MT7925 376 functions,
maximum 968 bytes. Diagnostic cfg80211 object does not emit stack-size
metadata (production Kbuild already does); no claim of an all-object
stack audit for this diagnostic. Existing modpost metadata warning only.
Evidence: mt7925-control-360-20261208/client-rf-20261210-d947b7cb.

### Held-BSS client RF and inventory lifecycle (2026-12-10)

Recovered d206e5a5 on the new #360 worker. The original StationOwner
now owns its exact network and waveform reservation, independently of
the published proof snapshot. Before firmware Prepare it acquires all
grants, stages and prepares the original inventory channel change, and
arms that exact receipt. The management transport joins the physical ACK,
revalidates the original topology, grant and permit, commits the channel
change, then binds the management source. Only an unarmed receipt can
be cancelled privately. An uncertain MCU outcome retains its owner.
Data admission closes independently of optional terminal management
transmission; after that transmission the exact network and grants are
revoked, and only the original physical drain releases them. Inventory
release checks the original link/configuration even after interface/wiphy
closure, and rejects a conflicting transaction or replacement channel.

Each BSS advertisement retains its own original receive metadata and
source revision, including profiles derived from a transmitted BSSID.
The latest same-BSSID/channel advertisement, rather than a preferred
probe with aggregate cache freshness, supplies client RF evidence.
NetworkAdvertisement parses DS/HT/VHT/HE/EHT operation and verifies the
actual primary and compatible chosen channel. It derives the 6 GHz AP
power category and combines the AP's country/power constraint and
default-client transmit power envelopes. EHT PSD extension entries are
mapped to their actual selected frequency segment. A subordinate envelope
does not qualify an ordinary station. Evidence expires at the original
observation's freshness limit, not at the later time of reservation.
ManagementTransport::prepare_peer derives this evidence itself; callers
cannot supply arbitrary network class, power ceiling or expiry.

The existing common network ceiling bounds all fallback waveforms. This
does not implement per-width power programming: if the installed native
SKU permits a higher power than the AP-qualified ceiling, admission
fails. Runtime beacon renewal/changed-constraint revocation, actual
live MLME effect dispatch, terminal management TX, positive installation
RF evidence, clock/suspend revocation and physical per-WCID fencing
remain integration/qualification gates. No live association or RF TX is
claimed for this checkpoint.

Focused: 13 inventory tests, 17 BSS/profile tests, 4 AP-evidence tests
passed; strict all-target/all-feature cfg80211 and MT7925 Clippy passed.
The intermediate diagnostic at 68651700 linked against the original
Wyse ABI and audited 1611 adapter functions (maximum 2008 B), 376 MT7925
functions (968 B), and 449 mac80211 functions (1688 B).

Combined all-feature hosted regression (ea9211e4): 1007 passed, zero
failed, three existing external fixture ignores across 115 suites.
The first combined diagnostic linked but failed the stack gate
(prepare_begin 2168 B and peer_preparation 2824 B). Commit 540711a7
borrows metadata and isolates the observation validation/parser frames
rather than copying the complete BSS view. Subsequent 21 BSS/profile/
evidence tests, 34 dispatch tests and strict Clippy passed.

Exact kernel diagnostic source 540711a7f02da566ba7f8720c55f1d7f0bdd5966
built and passed modpost; original Wyse ABI hashes unchanged. Module
SHA256 2f99c909b73dbc515d5311a99cd9818e604ed34ec401fc8dffe3f258c3bc55b7. Stack gate: 1611 adapter functions, max 2008 B;
376 MT7925 functions max 968 B; 449 mac80211 functions max 1688 B.
The diagnostic cfg80211 and ieee80211 objects still lack stack metadata
(production Kbuild emits it); this is not an all-object stack audit.
Evidence: mt7925-control-360-20261208/client-channel-20261210.

### Concrete production management worker (2026-12-10 09:46 Warsaw)

The concrete Wyse host now binds the original management RX service, rather
than counting and retiring every native management packet. RX frames, BA expiry
receipts and coalesced terminal/deadline wakes share one FIFO with independently
reserved wake capacity. The original host's close joins native RX, deadline and
management work before the Port/frontend reference cycle is broken. The
concrete effect executor calls the existing original preparation, authentication,
management TX and port operations; it retains the exact effect and any still-private
frame on error, and does not replay admitted RX or manufacture success.
BA expiry responses use the original management TX transport. The executor
does not yet complete notification delivery, association installation or physical
per-WCID drain; these transitions retain their owner and request containment.
Live association command admission remains disabled pending those joins, RF
evidence and the #361 endpoint owner.

Held AP evidence now determines the native channel directly. The shared
primary_contiguous projection preserves the original primary segment and
narrows 320 MHz, 80+80 and punctured geometries to a supported contiguous
unpunctured segment; local and peer PHY qualification bound the width.
The exact acknowledged native permit is retained for association programming.
No caller-supplied channel is needed.

Source 8e2212f8effd80c4d137610170db7a95bf0202b2: 39 focused RF/geometry/
PHY/profile tests pass, strict cfg80211 and MT7925 Clippy pass. Initial
production peer_preparation frame 2088 B; separated advertisement parsing.
Production Kbuild/modpost passed, 2422 function frames across all five Rust
objects, maxima 1944/968/1688/1416/520 B. Diagnostic Kbuild/modpost passed,
2439 audited frames, maxima 2008/968/1688 B. Original Wyse ABI hashes
verified unchanged. Production module SHA256
7a36e4b74328e9e5afc31b121ec0e88c76065ca243d4debf8ab1538f739c7a5a.

Physical exclusive Wyse lease, 09:43:23–09:45:22 Warsaw: malformed and
expired installation records rejected, valid zero-range record accepted;
110 passive scan completions, 36 deliberate aborts, 140 sequence cycles,
2.4/5/6 GHz coverage, active scan rejection; two native bind/unbind cycles
with faulted=false. Final unload, original stock kernel and firmware,
wired eno1, and installation-record cleanup verified. No live association
or RF TX was tested. Evidence retained at
mt7925-control-360-20261208/production-control-20261210-0920.

### Live MLME notices and recipient BA (2026-12-10 10:13 Warsaw)

The original management worker now qualifies live notifications against
the retained connection and station phase, retains the actual event
receipt until terminal join, and never retransmits an already delivered
notice. Split authentication, association comeback (original TUs),
split/combined association result and port authorization use original
event data. Association TX retains the actual transmitted IEs and
requires immutable retry bytes. Combined external authentication and
terminal disconnect delivery still need their native effect owners.

Recipient ADDBA/DELBA routes through the original admitted management
frame and physical association, with receive-window limits derived
from acknowledged negotiated PHY (64 HT/VHT, 256 HE, 1024 EHT).
The physical response path revalidates the original peer and capabilities
after firmware acknowledgement. No caller-supplied independent BA
capability is accepted.

Initial association data-policy installation now requires no activated
host endpoint: the native control-port RX policy and Installed completion
precede #361's original endpoint activation, which precedes Associated
publication and subsequent SetPort. This resolves the prior circular
prerequisite. Actual association programming, EDCA, queue creation,
endpoint join, terminal management work, runtime RF renewal and physical
per-WCID fence remain integration gates; command admission is passive
only. No new RF TX or association claimed. #378 currently owns Wyse and
Asus hardware leases.

Source bee5bba39c6748303b70fd67c7f62b6dc2b94b32: 34 focused tests passed
(22 MLME, 6 reply, 6 PHY); strict all-target/all-feature Clippy for
mac80211, cfg80211 and MT7925 passed after retrying a transient distributed
sccache client-status endpoint timeout without changing the wrapper.
Final production module links with 2451 audited Rust functions;
maximum frames 1944/968/1688/1416/520 B.
Evidence directory mt7925-control-360-20261208/mlme-notices-20261210.

Final diagnostic Kbuild/modpost passed: 2444 audited functions in adapter,
MT7925 and mac80211 objects, maxima 2008/968/1688 B. Original ABI file
hashes match before and after. Production module SHA256
71c05b742fecfa376ee005378d4220c35a8077aa2ec6b9e8dfaf4bf74a27f66b;
diagnostic cc72213807d18734e7cdcdb2c211c2d6ab1b7b3cba3a1faad14bc107e3a70849.
Both emit the existing nonallocatable .stack_sizes modpost warning.

### Association contention and original queue ownership (2026-12-10 10:43 Warsaw)

The initial client preparation programs explicit DCF defaults, and the
accepted association uses the original response's EDCA/WMM parameter
table. Both are constrained by the regulatory client limits of every
retained waveform, including firmware fallbacks. Missing parameter
tables use PHY-specific standard defaults; malformed, duplicate or
conflicting tables are rejected. Zero contention window encodes exponent
zero, rather than a default sentinel. The acknowledged BSS retains
canonical firmware windows and the original scheduler ACM mask.

Initial BSS/STA/EDCA and association BSS/STA/EDCA share one original
firmware transaction. A rejected final EDCA ACK invalidates both BSS
configuration and the original peer WCID. Association programming joins
the actual management source, original RF receipt, shared peer and
scheduler queues, then native control-port policy and Installed. The
original host endpoint still belongs to #361; its activation must
precede Associated and SetPort. No duplicate endpoint owner was added.
See issue #361 comment 7581706980. Native connect/authenticate/associate
command admission remains disabled pending the full integration,
positive installation authority, renewal and physical retirement fence.

Exact source 0f5e8494fa9189d5bc18d69fa209da6901c621f7: 385 MT7925
all-feature tests passed (46 suites, 3 existing fixture ignores);
strict all-target/all-feature Clippy passed. Production Kbuild/modpost
passed with the existing nonallocatable .stack_sizes warning. The
preparation frame initially reached 2072 B; retaining the preparation on
the heap before RF reservation and separating completion reduced the
final production maximum to 2024 B. All five Rust objects, 2484 frames,
maxima 2024/1064/1688/1416/520 B. Original ABI hashes unchanged.
Production module SHA256
38b90ee479c64a1fd39d2481ecaff121227755b8d18fc07d5476eeeab9331f5f.

Actual exclusive Wyse regression, 10:41:13–10:43:18 Warsaw: exact module
digest verified, malformed and expired installation records rejected,
valid zero-range record accepted, passive scans on all three bands and
140 sequence cycles passed, active scan rejected, two fault-free native
firmware boot/bind/unbind cycles. Stock kernel, firmware, wired eno1
and removal of the temporary installation record verified. Lease released.
This regression does not exercise RF TX or the new association EDCA
command on physical hardware. Evidence:
mt7925-control-360-20261208/edca-association-20261210.

Diagnostic Kbuild/modpost passed: 2457 audited Rust frames across adapter,
MT7925 and mac80211, maxima 2008/1064/1688 B. Original ABI hashes
verified unchanged. Diagnostic module SHA256
bfef8dd65c31c26168691f80f2eb24cac110a1b5b7ce5ad5c1b19d74824b43d1.

### Original connection command and BSS selection (2026-12-10 11:17 Warsaw)

Candidate selection checks the actual original request against the most
recent advertisement of each eligible infrastructure BSS. Security
qualification covers explicit Open System and split SAE exchanges, native
cipher/AKM availability, compatible AP and STA RSNEs and required PMF;
combined external authentication remains unqualified. 6 GHz restrictions
are checked during selection, Prepare and split association. Channel
selection tries mutually supported contiguous widths from widest to
narrowest. Every possible firmware fallback waveform must satisfy the
same board, native permit and shared RF/DFS evaluator as reservation.

Cache selection returns the winning qualification together with the
original hold. Prospective RF evaluation does not mint a network grant
or consume an ownership serial. Prepare revalidates the original BSS
security and exact selected channel before acquiring real authority.
Preview is advisory: allocation and all current authority are checked
again at actual reservation, including capacity for the whole set.

The concrete command router retains the original request and installation
board, uses the physical association owner to allocate peer identity
under Port serialization, and transfers the exact connection/effect to
the original station. Rejected private selection returns the peer and
BSS hold. Superseded secure requests are retired outside owner locks
after prior management TX has joined. No duplicate SME or endpoint.
Public connection admission stays disabled until original endpoint
activation (#361), private Prepare failure recovery, terminal management
TX and physical WCID-event fence, positive installation evidence and
runtime RF renewal are qualified.

109 focused BSS/profile/dispatch/regulatory tests passed. Broader
cfg80211/MT7925 all-feature regression: 608 passed, 0 failed, 3 existing
ignored fixtures (69 suites); strict all-target/all-feature Clippy passed.
Initial production b7bcff04 linked but had 2056/2616 B preparation and
association frames. 4c48b241 separates security decoding from the
original MLME join. Production build/modpost and all five Rust stack
audits passed, 2530 frames, maxima 2024/1064/1688/1416/520 B.
Production module SHA256
4ce4dcd7d6443b6b565fcf93eea2b0419de9bb5d5a394137b98c04046b63bf84.

Exclusive Wyse physical regression on exact source
4c48b24163f71eb09b0d155294baccb7fd066bb6: malformed and expired
installation records rejected, valid zero-range record accepted, passive
scan across all bands with 140 sequence cycles, active scan rejected,
two fault-free firmware boot/bind/unbind cycles. Stock kernel, firmware,
wired eno1 and removal of the temporary installation record verified;
lease released. This validates the production board/command binding and
existing passive path, not actual association or RF transmission.

Independent diagnostic build initially linked but reserve_client_set
had a 2088 B frame in the borrowed-policy instantiation. 7433e1ef
separates shared RF resolution stack from reservation; final production
and diagnostic audits recorded separately below. Evidence:
mt7925-control-360-20261208/connection-selection-20261210.

Final diagnostic source 7433e1efd7751162550f180c1a07abf43e0876c1
passed Kbuild/modpost and stack audit, 2490 frames, maxima
2008/1064/1688 B. Diagnostic module SHA256
cb3c61100445c85a16f369775ca87c356a88f41d2db7f8c0972cbb997dfe8d83.
All 55 regulatory tests passed again after the stack-only change.

### Private initial preparation retirement (2026-12-10)

Recovered the previous worker's exact b737f61079a8ea05db95195ef7613790fd76ae00
checkpoint. d6132c93 separates actual never-published/cancelled native WCID
preparation failures from uncertain firmware exposure. The latter remains
closed/faulted and retains its exact station/peer/RF owners until a physical
fence. The former can return the original CPU-only peer, restore the armed
channel receipt only after the actual physical registry cancellation, and
join the exact shared MLME drain. This releases the staged channel/RF and
held BSS, retains the accepted request until the terminal event's original
transport join, and does not fabricate a management frame or successful
association. Timeout or administrative close during preparation uses the
actual current retained drain rather than reissuing obsolete Prepare work.

Two targeted hosted regressions passed: real MLME Prepare failure, timeout,
expired drain and late completion rejection with exact split/combined
terminal netlink bytes; and original accepted BSS hold and request buffer
identity through physical-drain acknowledgement/cache release. Broader
cfg80211/MT7925 all-feature regression: 610 passed, 0 failed, 3 existing
ignored fixtures (69 suites); strict cfg80211 all-target/all-feature Clippy
passed with the pinned nightly and managed sccache.

First production build linked but stack gate found 2632/2056/2312-byte
frames; split actual drain/terminal/dispatch boundaries. d6132c93 production
rebuild linked and passed all five Rust stack audits, maxima
2040/1064/1416/1688/520 bytes. The diagnostic instantiation had a 2120-byte
failure in fail_private_prepare; 53691d74 selects the original retained
effect by reference rather than copying both large effects. Exact latest
production and diagnostic rebuild/audits are recorded separately.

Evidence: /home/jan/build/wireless-redox/quality/issue-campaign-20261205/build/wr-mt-control-20261210-1039.
Public connection admission stays passive-only pending endpoint activation,
terminal management TX for exposed peers, cross-stream physical WCID-event
fence, installation-specific positive RF evidence and runtime RF renewal.
No new physical association, transmission or WCID-fence evidence is claimed.

### Administrative retirement and physical ring attribution (2026-12-10)

abf9dcefe8737610bda43de91056dbc0fcf54957 routes administrative drain
selection through the original station and retained MLME receipt, including
expired Recover. Superseded, unexecuted connection work is discarded without
losing queued notices. Private retirement must match the exact retained
cause and flags; an exposed or terminal-TX-required peer cannot take the
private path even after expiry. Endpoint-down completion joins the original
activation after host/scan drainage, with returned request destruction outside
Core. 66 focused tests passed (36 dispatch, 7 reply, 23 MLME).

Exact production/diagnostic Kbuild and modpost passed, ABI hashes unchanged.
53691d74 production and diagnostic maxima were 2040/2008 B. At abf9dcef,
production audited 2555 frames (2040/1064/1416/1688/520 B); diagnostic
2500 (2008/1064/1688 B). Module SHA256 respectively:
cd0a772a63b5351914a84c537d7f350a34ceaaf1d01c5f3670694862b52430e1
and 92f2cfde58fcadce0f3013305fe70afee3f05349d5ab3c6d6547d3b503431fd2.

Physical stock Wyse (7.4.0-rc1-2-cachyos-rc, firmware 20260813113118),
Wave7 lab AP, exclusive leases for both: instrument actual NAPI poll scope
at entry/return, derive qid from mt76_dev.napi and q_rx using exact verified
BTF layout, independently compare qid at mt7925_queue_rx_skb. Observe early
mt7925_rx_check descriptors (status/token records and MAC header metadata),
queued RX descriptors and original station command/response receipts. No
firmware or MMIO changes; temporary no-default-route lab profile, synthetic
TX and bounded inbound UDP; management remained on eno1.

| Capture | Records | Joined poll scopes | STA ACKs | Token returns | TXS | MCU MAC | Data MAC |
|---|---:|---:|---:|---:|---:|---:|---:|
| TX-only | 3014 | 1566 | 140 | 995 | 30 | 238 | 14 |
| Bidirectional, corrected observer | 26307 | 7611 | 190 | 3985 | 48 | 234 | 10453 |

Five association/disconnection cycles per run, ten WCID 1/2 removal intervals
per run, zero post-removal-submission records for the removed identity before
next install. All measured token returns and TXS arrived on MCU qid 1/hw 0
(512 descriptors); MAC descriptors arrived on both that ring and data qid
0/hw 2 (1536 descriptors). Corrected bidirectional run: 10439 WCID-1 data
MACs, 35 WCID-1 MCU MACs, zero nested/unknown/mismatch/invalid/read/output
errors. Preliminary bidirectional capture (22776 records) had one unmatched
poll at observer detach; corrected detach closes entry and data hooks first,
waits for tracked scopes to return, then removes return hook. No unmatched
scopes in corrected run. This wait only qualifies the observer, not hardware.
Initial observer executables linked on Asus required x86-64-v3; corrected by
managed baseline object compilation and linking against Wyse's own runtime.
Stock kernel, disconnected profile, original profiles and eno1 route verified;
both leases released.

Evidence: qualification-20261205-genl/mt7925-control-360-20261208/
wcid-ring-capture-20261210 (source, BTF hash/layout, raw captures, decoded
analysis and SHA256SUMS). The full physical producer exclusion contract is
still unresolved: empirical zero late records is not a proof of future
exclusion. A firmware MCU acknowledgement alone cannot fence both host
receive streams. Require actual cross-stream producer exclusion plus both
host prefix joins before reusing an exposed WCID. Public connect remains
closed pending this, terminal management TX, original endpoint activation
and positive installation RF evidence/renewal.

Full mac80211/cfg80211/MT7925 all-feature hosted regression: 949 passed,
0 failed, 3 existing ignored fixtures (103 suites). Test-only refactors
through 0eb2a796 preserve original assertions and pass strict three-crate
all-target/all-feature Clippy. Exact kernel production code remains abf9dcef.
Build and regression receipts: qualification-20261205-genl/
mt7925-control-360-20261208/administrative-retirement-20261210.

### Terminal management and concurrent receive-prefix ownership

Commits d0a78e0c/b93f51cb/8e3e9622 retain the actual original drain
identity, primary management link, frame subtype/reason, CPU packet and
key epoch in the existing native management TX slot. Ordinary data queues
close before terminal TX; management/RF remain until physical completion.
The original wait is armed under Core before Port capacity is checked;
actual completion wakes it. The terminal result does not release the WCID
or acknowledge MLME Drained. No new terminal TX on Recover or replay.
Explicit local reason is preserved; internal failure/roam without an
explicit reason uses deauthentication reason 3. PMF selects a unique stable
hardware pairwise epoch, permitting clear only when no PTK has ever been
installed; removed, unstable or ambiguous keys cannot downgrade PMF.
The exposed drain currently contains after terminal join and RF revocation:
actual firmware removal and producer exclusion still require integration.

Commit d8de31be introduces independent finite receive-prefix ownership
(2 preallocated slots per ring/mailbox). The original scan still joins
only the qualified MCU stream; the station entry point requires genuine
external producer exclusion, then joins both physical receive prefixes and
the mailbox under the command lock. Unrelated later traffic cannot extend
the snapshot. Exact tickets prevent another drain clearing a retained
owner. No claim that ACK, HIF idle, PLE empty or host TX completion alone
proves station exclusion. Station entry is not yet invoked by a qualified
physical fence provider.

Focused regression: 53 passed, 0 failed (4 inbox, 13 management RX/TX,
19 ring, 9 RX, 5 scan retirement, 3 station retirement). Targeted strict
library and changed-test Clippy passed. Full all-target MT7925 lint attempt
hit managed native result publication failure in unrelated ftm test.
Previous administrative reply suite rerun passed all 7. Exact d8de31be
production Kbuild/modpost linked; stack audit detected 2136 B execute_work.
0962a3e2 isolates terminal transport acquisition for the 2048 B budget.
Corrected production Kbuild/modpost and all five stack audits passed: 2574
frames, maxima 2040/1064/1416/1688/520 B. Production module SHA256
27724f78998597f522c3c930a372658ea917df3ee144c648deac0a94c145c1c3.
Diagnostic audit pending. No new hardware run or
positive RF authority in this interval. Both repositories had no open PRs
at inspection. Evidence: qualification-20261205-genl/
mt7925-control-360-20261208/terminal-management-and-prefix-20261210.

Terminal qualification completed at 0962a3e2: production and diagnostic
Kbuild/modpost passed, pinned kernel ABI unchanged, 2574/2515 audited
frames with maxima 2040/2008 B. Diagnostic module SHA256
f268d8c5259497da694f20ea4c3f8ff3af7f79e05a8305874cd5b120e795d3f6.
Complete MT7925 all-feature regression 388 passed, 0 failed, 3 existing
ignored fixtures; managed strict all-target/all-feature Clippy retry passed.

### Exact exposed-peer removal receipts

6d313b21 retains the acknowledged removal serial in every affected registry
record independently of MLD membership. Exact Removed receipt is minted
only from the acknowledged target; member enumeration and release validate
the original removal even after the primary is released/reused. Rejected,
uncertain, unrelated and stale transactions cannot acquire this receipt.
7f68da32 adds the real STA removal encoder from the acknowledged parent
BSS selectors, the exclusive closed-key lease removal executor, and native
peer removal with unpublished abort/uncertain fault handling. The physical
receive join now accepts Removed, not an arbitrary command ticket, and
returns StationEventsJoined only after both physical prefixes and mailbox.
Release validates the exact member and dependencies before status teardown.
The diagnostic build instantiates these physical helpers. They are not yet
wired into exposed MLME drain; the unsafe external producer exclusion
precondition is deliberately unchanged. No release from a firmware ACK
alone. BSS disconnect and key/peer lifecycle sequencing still need upper
integration before the device can reconnect.

49 identity tests followed by 55 focused tests (control 29, interface 5,
key 8, RX 9, station 4) passed; targeted strict Clippy passed. Exact
7f68da32 production/diagnostic Kbuild/modpost and every stack audit passed,
2580/2531 audited frames, maxima 2040/2008 B. ABI hashes unchanged.
Production module SHA256
4477e09ccc171292be22a9eb61ad10c206c7ece4a7bc12e02a22644de56f970f;
diagnostic SHA256
0dca8ea716a4f39bbc9cd20d93ed550fe9c0d911eef90b1cc11f27a5a1ee266c.
Receipts: qualification-20261205-genl/mt7925-control-360-20261208/
peer-removal-receipts-20261210. No new hardware run or RF admission changes.

### Exposed MLME firmware retirement (2026-12-10)

The original acknowledged BASIC body now retains its exact native station
reference, BSSID, timing, radio/own-MAC selectors and PHY modes. Client
disconnect changes connection state without fabricating a new BSS or
retargeting the peer. The complete closed-BSS transaction disables power
offload, clears the ARP offload list and disconnects BASIC before station
removal; it requires no new RF admission.

Both terminal local disconnect and non-transmitting/recovery work use the
same exposed drain. It retains the original MLME and peer incarnation,
revokes management and data admission, joins queued/published shared TX and
status owners, retires the shared hardware key view, and parks when an
original completion is still pending. Native retirement inventories the
original association links, closes RX/BA/status, removes pairwise and group
keys with their original exclusive leases, disconnects each parent BSS,
then removes firmware groups and dependent primaries in eligible order.
Each acknowledged removal is recoverable from any retained member. An
unrelated broadcast WCID, outstanding key or wrong incarnation is rejected.

Production code at 8f1c3ed4 passed Kbuild/modpost against the pinned
6.18.64-wireless-redox-wyse ABI, with 2620 audited functions and maximum
2040/1256/1416/1688/520-byte frames (module/MT7925/cfg80211/mac80211/ieee80211).
Module SHA256:
3ae5d9e997c21cc955628b6a4eda9b5086b9533c750598a59d7b1c9a5659cc64.
The 69 focused hosted tests passed. The complete three-command teardown
regression additionally checks success, unpublished first submission,
partial publication, ambiguous publication and firmware rejection,
with exact ordered wire payloads and retained owner states. All 30 control
tests and strict all-target/all-feature MT7925 Clippy pass at a9c8e594.
Subsequent diagnostic-only commits instantiate the transport drain.

The physical producer fence remains distinct: ACK/PLE-empty/HIF-idle
do not prove all earlier WCID events have crossed both RX rings.
The exposed path now performs firmware retirement, but requests
containment rather than falsely reporting MLME Drained. Releasing
the original peer, resetting disconnected BSS authority and releasing
the RF receipt require that actual fence. No physical native association
or transmit run was attempted in this interval.

Potential physical follow-up: the reference mt792x ARB SCR bits 8/9
gate TX/RX at 0x820e3080 and 0x820f3080. Reference timing updates use
these bits with a short delay, not as a producer fence. Related
mt7915/mt7996 PSE debug maps identify bits 18/20 as MDP_RXQ/SEC_RXQ,
which overlap the ROM 0x00830dbc idle predicate; that mapping alone
does not qualify the MT7925 layout, the remaining queues, or downstream
DMA visibility. Do not promote this lead into a station fence without
the actual hardware/firmware producer contract.

The final diagnostic source 5569e48d also passed Kbuild/modpost with
2587 audited functions, maximum 2008/1256/1688-byte frames.
Diagnostic SHA256: d377fe246958e3a136805dddb73d33c6f61f1e05b235c9b9ae9d8291b7b6bd88.
All pinned ABI input hashes matched before/after. Verified receipts:
qualification-20261205-genl/mt7925-control-360-20261208/exposed-retirement-20261210.

## Associated RF renewal and idle expiry (2026-12-10)

The original connection's complete client RF reservation now has an
independent deadline in the existing MLME deadline worker. The earliest
expiry among the original network and all fallback grants is checked
even when an MLME effect is pending. The worker samples the monotonic
clock under the serialized Core lock. Expiry closes RF/TX/management
admission and drives the original non-transmitting MLME drain; if a
terminal drain already exists it retains its ticket and cause but
revokes permission to transmit. WCID, DMA and status ownership remain
retained through actual physical retirement.

The original captured management packet retains its receive timestamp
before deferred allocation/delivery. The exact native source, PMF
admission, current association and frame are joined before a direct AP
beacon can refresh the original complete client set. The shared parser
requalifies channel, class and power evidence; observation freshness
uses arrival rather than execution time and cannot exceed installation
expiry. Older observations cannot supersede newer authorization.
Changed constraints, malformed evidence or an expired set cannot
resurrect the existing producers. Expiry-only renewal preserves exact
grant/network identity, context, waveform and power constraints, so
immutable hardware proofs remain valid only when the current shared
grant extends the original proof under every such constraint.

Hosted qualification: 59 regulatory tests, 5 network-evidence tests,
25 MLME tests, all passed. New coverage includes real PMF-admitted
beacon fixtures, atomic multi-waveform renewal, installation cap, stale
and foreign observations, expired grants, changed-constraint
retirement, idle association loss and existing terminal-ticket reuse.

Native source c6ff8e2c100098cd0e7eb9f9303905f6d153e796 passed exact
Wyse Kbuild/modpost; all pinned ABI input hashes matched before/after.
2636 audited functions, maximum frames 2040/1256/1688/1416/520 bytes
(module/MT7925/mac80211/cfg80211/ieee80211). Management ingress 1928 B,
ClientLifetime::renew 600 B, retire_client_rf 552 B, client_rf_deadline
104 B, renew_client_beacon 88 B. Module SHA256:
73d2c4e1e3cb68920a53905ec854f63d4375c2275fc8967fb0329985191e1a2b.
Receipts: qualification-20261205-genl/mt7925-control-360-20261208/rf-lifetime-20261210/final.
Temporary native build outputs removed.

Physical qualification must establish which original descriptor WCID
and address class carry associated beacons. Current native capture
requires the exact peer WCID. Reference mt792x_rx_get_wcid maps a valid
non-unicast peer WCID to its parent VIF's default-link WCID; it does not
prove the original descriptor classification for beacons. Existing
stock captures retain only 32 or 64 bytes, while observed payload
offsets can be 78/80 bytes, so they cannot prove the beacon subtype or
addresses. Obtain full original management frames with descriptor
metadata on the leased stock association before broadening ingress.
The native associated-beacon path and deadline-driven physical drain
remain unexercised on hardware. Positive installation RF evidence
and independent RX/TXS producer exclusion remain separate gates.
## Original interface-owned beacon descriptors (2026-12-10)

Leased stock Wyse (7.4.0-rc1-2-cachyos-rc, firmware
____000000-20260813113118) and the existing Wave7 lab AP were used to
capture full original RXD plus management frame bytes within monotonic
intervals bounded by confirmed associations. Both BTF hashes matched.
The observer correlated the actual NAPI ring, checked its independent
queue identity, and retained exact command/ACK records and the full
target BSSID beacon, not unrelated data or authentication payloads.
A temporary NetworkManager profile with no default route preserved
wired management and was removed after each trial.

Dual-link capture trial-a2S6TL: 38 direct 6 GHz beacons from
4e:5a:6f:5a:bb:16 carried WCID 19, address class 3, qid 1/hardware
ring 0 and payload offset 88. One 2.4 GHz beacon from the secondary
BSSID carried unmapped WCID 0xfff. All 419 observer entries/exits
matched, no errors, 115 records. The actual STA BASIC/ACK identifies
the 6 GHz peer as WCID 1 with BSS 0 (interface WCID 19).
Forced 2.4 GHz single-link trial-6Yzf0P: nine direct beacons from
70:5a:6f:5a:bb:16 carried WCID 19, class 3, same ring and offset.
All 308 observer entries/exits matched, no errors, 49 records.
Thus an exact peer WCID is not sufficient to receive associated
beacons. The unmapped secondary-link frame does not authorize an
address-only fallback. The initial 5 GHz profile did not associate;
it contributes no qualified observations.

Native source 7d22aeb9 routes a stock-qualified class-3 direct
broadcast AP beacon through its original active interface registry
incarnation and the unique exact associated child matching the
transmitter/BSSID. It then uses the existing open link, key tables,
software integrity owner and deferred original Source validation.
The Capture identifies which original descriptor owner was used,
without duplicating a Station receipt. Other management frames
continue to require the peer WCID; unknown WCIDs, inactive/foreign
parents, ambiguous matching links and malformed/protected descriptor
classes do not use this route. BIP and BIGTK validation, replay and
RF renewal remain the existing shared path. Hosted tests cover both
peer and parent captures, admitted clear and BIGTK beacons, replay,
closed peer, ambiguity, unowned/foreign interfaces, foreign BSSID,
wrong class and nonbeacon frames.

The Rust example associated_beacon_capture decodes the original
records using production RXD and management parsers and rejects
truncation, invalid ring geometry, incorrect BSSID and empty
association windows. 16 management RX and two decoder tests passed;
strict focused all-feature Clippy passed. Evidence directory:
qualification-20261205-genl/mt7925-control-360-20261208/associated-beacon-capture-20261210.
Both physical leases released; original stock AP configuration and
wired management retained. This is stock receive-route qualification,
not proof of native association or RX/TXS producer exclusion.

Exact native production Kbuild/modpost at 7d22aeb9 passed against
the pinned 6.18.64-wireless-redox-wyse ABI; all input hashes matched
before and after. 2639 audited frames, maxima 2040/1256/1688/1416/520
bytes (module/MT7925/mac80211/cfg80211/ieee80211). New management
identity frame 1208 bytes. Module SHA256:
b90524a1e1b9c3e0c8d163a4c86a603d241cbab86c670d6d55c53cd78de768c1.
The usual non-allocatable .stack_sizes modpost warnings are due
to the explicit stack audit. Evidence hashes in SHA256SUMS.

### Original Wave7 advertisement replay (2026-12-10)

The stock capture records from the interface-WCID qualification above
were replayed through the real RXD, clear-management, network-advertisement
and RF evidence parsers. All 38 6 GHz beacons agree on primary 5, 5975 MHz,
160 MHz center 6025 MHz, LPI and ordinary-client PSD -1 dBm/MHz.
The separate subordinate-client +5 dBm/MHz TPE is not ordinary-client
authority. All ten 2.4 GHz observations agree on primary 1, 2412 MHz,
20 MHz, legacy and 20 dBm country EIRP; one unmapped-WCID observation
remains discovery-only, not an associated renewal source.

Two byte-exact MAC-frame fixtures are retained in
`crates/mt7925/tests/fixtures/`:

- `wave7-2ghz-beacon.bin`: trial-6Yzf0P, monotonic ns
  14843082177702, 381 bytes, SHA-256
  3319bef2d05afe26ba9fe65bcb2c5b30f383808b1700152f5f0b48502cd93945.
- `wave7-6ghz-beacon.bin`: trial-a2S6TL, monotonic ns
  14580114229817, 357 bytes, SHA-256
  22c71850cbf30d4bb610632b490f7e31a3d318022ac7edf67defd38c34c76cde.

Both records originated on WCID 19. The regression checks native
STA capability encoding with the modeled two-stream hardware
capabilities, AP evidence at all applicable fallback widths, and the
exact expiration boundary. The offline replay has no stock key material
and does not establish PMF verification or live native TX permission.
The 6 GHz AP's density limit must additionally bound every autonomous
and host emission in the actual native SKU; no spreading credit or
installation power/gain evidence is inferred from these captures.

Evidence: associated-beacon-capture-20261210/rf-replay-20261210
under the existing Wyse qualification evidence directory. Ten focused
tests and strict Clippy passed.

### Stock peer-directed authentication and association RXD (2026-12-10)

Two stock associations were captured with both Wyse and Wave7 leased:
2.4 GHz single-link (trial-tE9N7K), and the 6 GHz setup link of a
successful two-link MLO association (trial-M9pMHf). Every relevant
response arrived on original peer WCID 1, address class 1, qid 1/hw 0,
payload offset 88, after the exact STA BASIC install and successful
matching MCU ACK for the transmitting AP. The 2.4 GHz responses
arrived 35.029/47.171/73.001 ms after ACK; 6 GHz responses
153.182/165.502/189.593 ms after ACK. Both authentication exchanges
were SAE algorithm 3, sequence 1/status 126 (H2E) and sequence 2/status
0. Only the authentication fixed fields were retained. Both complete
association responses reported status 0 and AID 1.

Observer scope joins were 301/301 and 383/383 with zero nested,
unknown, mismatch, invalid, read, and output errors; 39/71 total
records. The original interface was disconnected and temporary
profiles removed after both trials, with wired management unchanged.
This independently corroborates the peer-only pre-association route:
do not generalize the separately qualified interface-owned beacon
route to authentication or association responses.

Byte-exact RXD and MAC frame fixtures in crates/mt7925/tests/fixtures:

- wave7-2ghz-assoc-rxd.bin, ns 17319501506496, 342 bytes,
  SHA256 10419b23f7dcf965795453b3591e1986d789c52fcf139afdac0f34bf8f721279.
- wave7-6ghz-assoc-rxd.bin, ns 17350748940986, 534 bytes,
  SHA256 36cd386eccc5c16f5a6db982e0a9d2316613d5651f5a0b2d3900633696f6b7cd.

The physical response regressions decode the original RXD, capture
against the exact active peer/parent revisions, reject a parent-WCID
substitution and feed the successful responses through the native
association offer and STA encoder. The native offer is modeled from
the captured beacon and local two-stream profile, not asserted to be
identical to the stock supplicant's original offer. Both 20 MHz and
160 MHz response negotiation succeed. This is not a native association
or an old-event producer fence. Evidence (observer source, exact
capture streams, command/ACK correlation decoder, hashes):
qualification-20261205-genl/mt7925-control-360-20261208/
management-rxd-capture-20261210.

### Explicit netlink station retirement (2026-12-10)

The concrete MT7925 frontend now forwards Disconnect, Deauthenticate
and Disassociate to the original shared MLME connection. The native
owner validates the activation, socket and peer; accepts only the
original drain effect; closes data publication immediately; and retains
the original optional terminal IEs under that drain ticket. A local
state change closes management/RF admission without transmitting.
A duplicate request does not replace the retained terminal owner.
The terminal management encoder and physical slot check both the
reason and the full exact IE stream, including its validated extent.
The selected PMF key epoch and original station/link receipt still
qualify publication. Retirement completion remains a separate physical
join, not the netlink ACK or TX completion.

The concrete adapter also forwards the existing key, controlled-port
authorization and control-port packet operations to their original
owners. The production capability gate remains passive until physical
qualification, not merely successful command routing.

Hosted dispatch and management RX/TX suites passed (37 + 17 tests)
and strict Clippy passed. Evidence directory:
qualification-20261205-genl/mt7925-control-360-20261208/
explicit-disconnect-20261210.

Additional ROM cross-reference scan on the captured 0x00800000 ROM
confirmed pointer table slots 0x82912c -> 0x830dbc (PSE predicate),
0x82909c -> 0x831892 (per-WCID PLE), and 0x8299ac -> 0x83247c
(HIF busy). Their patch wrappers include e008132a, e007d152 and
e007937a respectively. The scan is retained in
/home/jan/analysis/mt7925-station-fence-20261210. These are corroborating
call paths, not evidence that outstanding producers have been excluded
or that all earlier DMA publications are visible.

The final dispatcher split passed native Wyse Kbuild/modpost. All
2643 emitted stack frames meet the 2048-byte budget (module maximum
2040; MT7925 1256; mac80211 1688; cfg80211 1416; ieee80211 520).
The original pinned ABI hashes matched. Module SHA256:
89471af04819f3c915c95d4d1785d0fac8208a4a86348cd3d46db1f6f141ef2b.
The expected non-allocatable stack-size section modpost warnings
remain diagnostic only.

### Closed client BSS deactivation (2026-12-10)

Before removing any member of an exposed peer group, the original
station owner closes and joins all peer, broadcast and interface
admission, retires shared TX and BA, and removes the original installed
key scopes. Each closed client BSS is then disabled, its ARP offload
cleared, and its original BASIC profile updated to inactive with the
original peer WCID retained. Acknowledged inactive parents remain
closed across retries; the operation does not resurrect admission.
Only after all parents reach that state may dependency-ordered peer
removal proceed. The exact removed-group receipts remain retained.

This ordering does not prove that the firmware has excluded old
WCID/key or BSS/link producers (including CNM). Both hardware receive
prefixes and the original mailbox must still join after that exclusion,
before releasing any original owners or restoring disconnected BASIC.

Exact source 8562d88e7e768f8773c1cc32402260055286e2dd passed native
Wyse Kbuild/modpost, pinned ABI verification before and after the
build, and stack audit of 2655 functions. Maximum frames in the
module/MT7925/cfg80211/mac80211/ieee80211 objects were
2040/1256/1416/1688/520 bytes respectively (2048-byte limit).
Module SHA256 a261e72716a7a284e756b97a046040d576c0fb005bd10afbdd4621e07f85e7db.
Compact verified receipt: qualification-20261205-genl/
mt7925-control-360-20261208/bss-deactivation-8562d88e.
The recovery merge ccef22d845adbb8c52cf03447ee347b54f7edb46
changes only ath12k sources and ath12k qualification documents relative
to the tested revision; the MT7925 production build inputs are unchanged.

### Disconnected BASIC restoration and complete peer-scope join (2026-12-10)

Disconnected BASIC restoration checkpoint c0847234 passed native
production/diagnostic Kbuild, ABI and stack qualification (2668/2640
functions, maxima 2040/2008 bytes). The subsequent association-scope
implementation e88cd72c retains all acknowledged removal groups under
one exact original peer receipt. The receipt binds interface, peer,
boot epoch, removal serial and retained member count. The engine joins
both receive prefixes and the original mailbox only after physical
producer exclusion. Release preflights every original owner before
mutation, rejects foreign/reused identities and partially retired
groups, retires the CPU peer, and returns the original inactive
parents for restoration. Mutation failure faults the device.

The 52 focused control/inbox/RX/station-retirement tests and strict
Clippy passed. Exact native revision f5616670 (probe-only lifetime
correction after e88cd72c) passed both production and diagnostic
Kbuild/modpost, pinned ABI verification, and all 2671/2653 audited
stack frames (maxima 2040/2008 bytes). Module hashes:
production e1ee1bae5f53f9e37abdc6621decf9c6aabbf180a389b851b18d3a8a6690783d;
diagnostic 9348e22b4aa781c9c524d3fb17fa3d62fe792011c4721cfa1a7e903181847d82.
All eight compact receipt entries verified:
qualification-20261205-genl/mt7925-control-360-20261208/peer-scope-f5616670.
The diagnostic probe instantiates the new join/release path. Live
terminal MLME completion remains gated by physical exclusion and
event-publication proof; this is not yet a live disconnect result.

### Physical ARB gating during HIF suspend (2026-12-10)

ROM resolver 0x82e6ea maps logical fields 0/1 to bits 8/9 of
0x820e3000/0x820f3000; fields 0x622/0x623/0x624 map to bits
4/2/0 of each ARB base + 0x14. ROM 0x82e852 clears fields
0x622/0x624, requests bit 2 and polls its clearing, returning 4
on timeout. ROM 0x82ed08 masks bit 2 when saving that register,
and 0x82ed1c restores it. Firmware e007a7aa controls per-band
mode state. The stock HIF suspend handler calls mode 1 for both
bands before e0082162(1); resume calls mode 0 before e0082162(0).
Some mode-state reset branches ignore the reset result; these
cannot substitute for a verified producer fence.

Five guarded stock-driver HIF suspend/resume cycles on disconnected
Wyse confirmed both ARB registers read 0xf0007700 while suspended
and 0xf0007400 after resume, establishing the bits 8/9 gate
transition. Both offset-0x14 registers read 0 while suspended and
1 after resume. PSE 0x820c80b4 changed 0 -> 0x1b00 -> 0 and
firmware word 0x022301a4 changed 0 -> 0x10000 -> 0. Pre-suspend
zero ARB readings are not evidence of register contents because
clock/power/accessibility may differ. All command statuses were
zero. Observed suspend/resume durations were 17.103–17.346 ms
and 8.283–9.700 ms, not timing guarantees.

No packet capture was performed in this experiment. The MAC gate
transition does not prove that earlier deferred RX/TXS/CNM/BSS
events have reached the host rings, or that old per-WCID producers
cannot resume. Keep the live retirement gate closed pending that
proof. Stock driver, disconnected state and Ethernet management
were restored and verified, and the hardware lease released.
Evidence: qualification-20261205-genl/mt7925-control-360-20261208/
hif-arb-20261210 (11 verified SHA256 entries). ROM disassembly and
cross-references: /home/jan/analysis/mt7925-station-fence-20261210/
arb-pse-register-xrefs.

### Whole-device teardown and HIF power-policy controls (2026-12-11)

Whole-device removal previously depended on normal station-idle retirement
even after the original PCI device had been physically fenced. A retained
connection BSS hold also prevented scan-cache removal, which preceded
interface retirement. The terminal device path now consumes the original
PCI retirement proof, releases connection BSS holds and closed interface/link
inventory, returns owners for destruction outside Core, and only then
retires the scan cache. It never asserts ordinary MLME Drained or grants
live WCID reuse. The scoped frontend explicitly drains never-visible
software FIFO packets after host and scheduler producer closure and before
native status retirement. Tracked packets retain original terminal
notification credits. The combined frontend retains its existing single
terminal drain worker instead of adding a second FIFO consumer.

52 scoped dispatch/inventory tests passed, including original connection
hold release and original closed interface/link inventory retirement.
61 combined dispatch/inventory/endpoint tests passed. Strict all-target,
all-feature Clippy passed for cfg80211/mac80211/MT7925 after the test-only
request lifetime correction. Exact scoped source
cb473db0468d334efd61d4c680396d049374f3be passed pinned Wyse Kbuild/modpost
and ABI guards; 2413 audited frames, maxima 2040/1304/1688 bytes
(module/MT7925/mac80211), all within 2048 bytes. Module SHA256:
930496f4e1673f74db98e5e72f5e3bcb991decc57258b8a14236f1f2414b3c54.
The combined b22c35d6902b0f9e42f389242eeb36946f026f3a module passed
the same gates, maxima 2008/1304/1688 bytes; SHA256:
f5f5152395e924075bbcf235fb1817333e716e51818cd951f3a54cd284a72bee.
Combined 90b244dee8bdde02b2b63b7b0faf3d1431ff3311 differs only in the
dispatch test lifetime and passed strict Clippy. No physical native bind.

Two matched three-cycle stock-driver experiments captured traffic,
disconnect/removal, HIF suspend, an approximately 100 ms hold, and resume.
The default deep-sleep-policy run captured 14947 records with 4781 matched
NAPI entries/exits. The full-power run captured 14438 records with 4901
matched entries/exits. All observer error counters were zero. Each run
contained 114 successful STA ACKs and six removals; neither observed an old
WCID event between removal and next installation. Both RX ring index
pairs were unchanged over each hold, with no captured events. HIF began
530--613 ms after removal ACK in the first experiment and 559--585 ms in
the repeat; these are not producer-exclusion deadlines.

With original deep-sleep policy, the immediate suspended observation had
PSE gate 0x1b00 and both ARB registers 0xf0007700, but held observations
read zero PSE and at least one zero ARB while firmware indicated suspension.
With the stock KeepFullPwr command submitted first, both ARB registers
remained 0xf0007700 and both reset registers zero in all immediate and
held samples, but PSE read zero even at the immediate snapshot. Firmware
flag was 0x10000 during the hold. Stock deep-sleep command submissions
and restoration returned zero (not firmware acknowledgements), and the
original deep-sleep preference was restored after each cycle.

These observations disqualify an unconditional HIF-ACK-only fence.
Register accessibility and firmware behavior depend on power policy;
absence of observed events during a quiet interval does not establish
exclusion of every old WCID/key/BSS producer or ordered visibility across
both rings. The existing native HIF suspend policy explicitly requests
deep sleep before suspension; do not weaken its guarded transition or
repurpose HIF suspension as live station retirement on this evidence.
Stock driver, disconnected management state and wired route were restored;
both leases released and temporary build objects removed.

Verified evidence directories on Asus:
- /home/jan/analysis/mt7925-station-fence-20261210/hif-after-remove-20261211
- /home/jan/analysis/mt7925-station-fence-20261210/hif-full-power-20261211
- /home/jan/build/wireless-redox/quality/mt7925-control-integration-20261211

The remaining qualification gate is the actual per-association physical
producer exclusion and subsequent ordered receive/mailbox join.

### Firmware system-error recovery invalidates retirement (2026-12-11)

The exact captured unified command dispatch at 0x0221bfbc/bfc0 is
0x13/e0065404 (SER). The recovery state is the full 32-bit word
at GP+0x1d89c = 0x0223009c, not a byte-sized HIF selector. The
recovery entry e0064eba stores one; e006523e progresses through
states 1/2/3 using the word at GP+0x1d8c8 = 0x022300c8 and clears
both. e00653de also clears state. e0082162 bypasses normal PSE gate
writes during nonzero recovery, and the e0084fb6 publication path
checks the same state and can discard a buffer. Therefore a reset
can leave apparently clean station, scan and BSS state without
retiring the original host-side owners.

The shared internal firmware guard now checks exact SER dispatcher
identity and both state words around HIF, station, BSS and scan
cleanup observations. An observed recovery is a terminal error,
never a successful cleanup or ordinary pending observation.
The scan dispatcher is also rechecked after the observation.
The DMA controller admits the documented MT_MCU_CMD_ERROR_MASK
(bits 1--5) from the pinned mt792x_regs.h; a recovery indication
takes precedence over simultaneous RX/TX/wake work and faults/masks
the controller. The adapter closes the plane/mailbox and retains
the original callback join path. A latched recovery indication
during retained suspend also prevents DMA restart. These guards
do not establish a producer fence or detect a complete recovery
hidden between observations if no hardware indication is delivered.

A stock-driver read-only sampler on Wyse captured 49 snapshots
covering two MLO associations, passive scans, disconnects and
interface-down. Every snapshot observed dispatcher 0x13/e0065404,
both SER words zero, MCU status zero and MCU enable 0xbd.
Thus stock enables recovery bits 2--5; bit 1 is the documented
firmware-reload indication, additionally enabled by the native
owner. No SER was injected. The original managed/disconnected
interface and wired management route were restored (RESTORATION_RC=0);
the lease was released.

Exact code 2c0e791e301cc0cc0c12452e870eeae07c81a0e7 passed all
49 targeted tests and strict MT7925 all-target/all-feature Clippy.
Native x86_64 Wyse Kbuild/modpost passed, ABI hashes unchanged,
maximum module/MT7925/mac80211 frames 2040/1304/1688 bytes; module
SHA256 4fc5d859aea8e649b69ea510e14c2351b90f3ba1df47dcf054691058e30662bc.
Evidence is retained on Asus under
/home/jan/analysis/mt7925-station-fence-20261210/
pse-gate-ownership-20261211 and ser-runtime-guard-20261211.
The old-WCID producer fence remains an independent qualification.

### Station cleanup observation and register-query ABI (2026-12-11)

The peer cleanup path requires three consecutive complete qualified
PLE-empty observations. ROM 0x831892 performs three consecutive
all-AC empty sweeps; the native tracker binds the original station
incarnation and restarts on a busy observation or error. This uses
the existing one-millisecond polling interval, not a claim about
the ROM delay's time unit. Runtime observations also bracket their
register transactions with reads of latched MCU recovery notifications
(bits 1--5), without acknowledging the interrupt. A completed
firmware recovery may have already cleared its internal state words.

The delete chain e00a3cdc -> e00a3b1e -> e0029c2c -> e00775fa ->
e007d03c -> e007c148 -> ROM 0x83bb98 clears LMAC/UMAC state.
The error path can log failure without preventing inactive station
bookkeeping (WCID ff, active 0). LMAC bank select is 0x820d4370,
clear control 0x820d4374, update/busy control 0x820d4380; the LMAC
entry window starts at 0x820d8000 with 256-byte stride, within a
bank of 128 entries. ROM reads back DW2--9 (DW5 mask 0x0009ffff)
and clears DW29--33. This is not a proof of all producer exclusion.

Stock-driver Wyse experiments on the original disconnected interface
showed 19 stable paired snapshots: 3 idle snapshots retained
meaningful WTBL values; the other 16, during/after passive scan,
returned all-zero WTBL words even for reserved entries 18/19.
The SRAM identity was unchanged. Firmware-mediated reads recovered
the meaningful register values. No raw UMAC keys were captured.
The register-query decoder must not interpret a zero BAR result as
proof of cleared hardware state.

The stock unified register query is CID 0x0d, option 3, 20-byte
payload (12-byte tag-zero TLV after four reserved bytes, four-byte
reserved union tail). Event 6, option 2, echoes the address and
full 32-bit value in the 12-byte TLV. The observed response occupies
1536 bytes including the 44-byte RX descriptor; the decoder validates
the complete TLV and does not interpret opaque trailing padding.
104 parser-correlated requests/responses matched across sequence
wraps, including valid values ffffffff and 00007eff. Unsupported
SRAM reads returned an empty payload, not a valid zero-valued
register TLV. A further ordered-response capture recorded 16 queries
and 12 valid register replies on stock queue 1/hardware ring 0
(native RxMcu), with no observer loss, mismatch or read errors.
The native read-only API validates command, request bytes, sequence,
event ID, namespace, ring, TLV extent and echoed address before
retiring its transaction. A wrong-address reply cannot retire it;
a malformed reply invalidates the transport session.

Code ddce8a46 passed 98 focused tests (one ignored), strict
all-target/all-feature Clippy and real Wyse module static qualification.
Maximum module/MT7925/mac80211 frames 2040/1304/1688 bytes;
module SHA256 f55034f3e012254e14d38f8c230857883d07b7a806033e61aa52f56d42eecc81.
Code 80cd4aaf passed all 33 MCU/session/transport tests, including
the captured register-read regressions. Stock device state restored,
wired management preserved and all leases released.

Evidence on Asus: /home/jan/analysis/mt7925-station-fence-20261210/
wcid-callbacks-20261211, wtbl-retirement-20261211,
wtbl-mcu-query-20261211 and wtbl-wire-query-20261211 (parser-metadata
and ordered-response). Build/test logs:
 /home/jan/build/wireless-redox/quality/mt7925-fence-20261211-0719.

The register reader is a primitive for further hardware-table
qualification, not an enabled WTBL-retirement predicate. The remaining
physical per-association RX/TXS producer exclusion must be established
before old WCIDs may be reused.

### Hardware-table cleanup and RX backpressure (2026-12-11)

The preceding single-register implementation is superseded by exact
register batches (13334936, 876a2396). The firmware accepts a four-byte
header followed by N tag-zero 12-byte read TLVs without the stock
four-byte union padding. Stock experiments verified N=1,2,20,123,124
and exact address echoes; 124 entries fit the 1536-byte receive
envelope. The native decoder binds every address and extent to its
original request before completing the transaction.

The peer-removal path now observes the actual LMAC/UMAC tables after
three qualified SRAM/PLE-clean sweeps. It checks bank selectors and
clear/update controls, LMAC DW0--9 and DW29--33, and UMAC DW6/7 key
references (not key material), brackets the batch with firmware
identity and recovery checks, and rechecks SRAM/PLE. The observer
rejects a mismatched boot epoch before publishing any request.
Two batches (2 and 25 registers) cover the physical observation.
Six stock WPA2 association/removal cycles verified the active and
cleared table state. Ten complete observations took 3.846--16.844 ms
(median 10.335 ms); these are measurements, not timeout guarantees.

Exact production revision d842369d4d326b0b9f9e1fa9382fbac9a36d20a5
passed real x86_64 Wyse Kbuild/modpost with pinned ABI hashes unchanged.
Maximum module/MT7925/mac80211 frames 2040/1304/1688 bytes; module
SHA256 e42bc434d1509e52e2fd9e7cd04fa26b76b8c425eea34c408c20bc0d2b4e30bf.
The earlier 2120-byte frame was corrected by avoiding a copy of the
station member array and splitting the observation call. The final
test-only change 4116f5ef passed all 44 focused hosted tests and
strict all-target/all-feature Clippy.

ROM 0x830dbc checks PSE 0x820c80bc bits 1,3 and 0x820c80b0 bits
18,20,23,27 only. Firmware host event publication e00850e6 ->
e0084fb6 -> e007ccaa -> ROM 0x830f5a -> 0x83086e enqueues through
PSE and checks system-error recovery before publishing. ROM
0x83086e writes the queue command to 0x820c8320 and polls bit 31
clear; that completion acknowledges queue-command acceptance, not
host DMA delivery through both receive rings.

Three stock AX200 AP / Wyse trials deliberately paused only the data
NAPI consumer for approximately 500 ms during isolated UDP traffic.
Of 48 snapshots, all 18 with the 1536-entry data ring full had WFDMA
GLO_CFG bit 3 set (RX busy, 0x5030b87d). The 12 other paused
snapshots showed busy clear despite a descriptor backlog. All 15
resumed snapshots had busy clear and a nonfull ring. The full-ring
PSE values included 9ffffeff/fffe9fbf (three snapshots), for which
the six-bit ROM predicate still reports idle, and 9ffbfeff/fffe9fbd
(15 snapshots). Thus selected PSE emptiness, WFDMA busy and a host
descriptor prefix are different properties. All three trials passed
subsequent traffic; the stock state and wired management were restored.

A separate negative HIF experiment did not establish producer
exclusion. The stock driver sets hif_idle even when the firmware
traffic status is not idle (it logs a warning); native HIF requires
both actual traffic status fields to be idle. An ordinary register
batch during the suspended state timed out (-110), provoking stock
firmware recovery. The captured resume and post-resume register
reply are not evidence of uninterrupted runtime. In particular do
not query ordinary firmware registers while HIF is suspended.
The probe returned failure; a separate restoration check confirmed
stock kernel/driver/firmware, disconnected managed WLAN, absence of
the diagnostic module and wired carrier. Asus original Wi-Fi profile
was restored. Both hardware leases were released. No native bind or
RF capability is inferred from these experiments.

Evidence (SHA256SUMS in each directory), on Asus under
/home/jan/analysis/mt7925-station-fence-20261210:
wtbl-associated-20261211, wtbl-batch-query-20261211,
wtbl-batched-association-20261211, producer-paths-20261211,
rx-backpressure-20261211 and hif-backpressure-20261211.
Build receipts are in /home/jan/build/wireless-redox/quality/
mt7925-fence-20261211-0904.

Hardware-table cleanup is now an enforced retirement prerequisite.
The remaining physical RX/TXS producer exclusion and subsequent
ordered host prefix joins must be established before WCID reuse.

### HIF transport-idle boundary (2026-12-11, 14:38 continuation)

The firmware PCIe HIF handler e00308c4 -> e00307a6 -> e0077c76
polls TX e00793e2 -> ROM 0x83c802. Fields 0x270001--4 resolve
through 0x83c732 to 0x81021104 bits 16--19. RX e0079372 checks
bit 0 of both 0x57000044 and 0x7c027044 (ROM 0x83247c),
enabled pending host IRQs (0x7c024200 & 0x7c024204, ROM
0x832468), and four receive ring tuples (patch e00ad230).
For a configured ring at 0x7c024500 + 16*i, count is masked
to 12 bits and empty means (CPU+1)%count == DMA. Base zero or
count zero is skipped by firmware. Native checks actual active
ring geometry as well, requires both unused ring bases zero,
and takes two matching idle samples bracketed by live HIF
and SER identity, within the serialized runtime observation.
Native suspend now verifies this after the firmware event and
hardware gate, before joining DMA. Resume does not require idle.

Three leased stock RX backpressure trials, 48 direct BAR samples:
six full ring samples all had both HIF and RX DMA busy asserted.
Of the 30 paused samples, only seven showed RX DMA busy, six HIF
busy, 18 TX busy, and two had empty ring cursors. Both HIF aliases
read 001c2000/001c2001; the earlier remap deaddead was not a valid
sample. Unused rings have zero base but nonzero count (512).
The two physical HIF aliases agree in these captures, but the
native predicate checks both independently.

Three additional leased stock associate/disconnect/suspend cycles
captured 39 samples. All three immediate post-event samples had
TX 81740000 (bit 18 busy) despite PSE gate 1b00, both ARB gates
f0007700 and suspend flag 10000. All 30 held samples had TX
81300000 and the gates and transport idle confirmed; the first
held sample was about 2 ms after the immediate sample. This is
not a fixed wait requirement. Three resume samples were idle;
subsequent association and ping passed. No ordinary command was
issued in suspension. Both leases released with restoration
verified. All 87 direct hardware samples are retained in the
hif-traffic-wyse fixture and replayed; 4 focused tests plus 25
transport tests pass.

The actual firmware band-configuration dispatch table beginning
0x2214c70 lacks the stock RADIO_ENABLE tag zero. Tag 1 at
e0030dda writes inverted byte arguments via e0079e50, resolving
0x620/621 to bits 8/7 of ARB+0x14 (not ARB base gate bits 8/9).
It is not a qualified producer stop. No unqualified writes
were issued. Transport idle is a separate suspend prerequisite,
not a physical per-WCID RX/TXS producer exclusion proof.

Evidence: /home/jan/analysis/mt7925-station-fence-20261210/
traffic-idle-20261211-1438/{physical,suspended}, disassemblies
in their parent; test/build receipts under
/home/jan/build/wireless-redox/quality/mt7925-fence-20261211-1438.

### Station-local deferred records and token lifetime replay (2026-12-12)

Recovered the separate station-private cleanup observer alongside the
CNM scheduler and HIF transport-idle branches. The WM removal chain
e002a50e calls e0086d60, e00856a0, e0048680, e008d276 and e00367dc
before e002a570 clears the active byte and WCID. e00856a0 clears 18
halfword indices and 18 byte flags and retires three timer/callback
owners; e0086572 clears the callback handle, e0028ddc clears both
timer links. The station-private pointer is checked against the exact
0x124-byte stride and the live timer head magic.

e002a50e clears private byte +0xf2 and e0086d60 clears +0xf5.
e00367dc passes the original station WCID to e0036266, which clears
the first matching eight-byte entry in the 32-entry table at
0x02237da0. e0036184 implements that lookup; e00361ac reads two
of the entry fields while constructing firmware event 0x53.
The observer now also requires both private bytes clear and no
matching WCID in any of the 32 records. Other stations' entries
are independent, and neighboring bytes are not interpreted.
An original 2026-12-07 SRAM capture (02200000.bin, SHA256
83879f4f7ecc02ba1ffe3747f64126a56b51acfa9c3af25d966208db485d85b5)
contains all 32 vacant entries (0x0000ffff, 0) and both bytes zero
for all 20 station slots. The captured words are separately replayed
in station-deferred-wyse.txt; the fault/retained-entry permutations
are synthetic behavioral tests, not captured active event-table
states. The later live qualification below tests station-private
cleanup separately from event-table population.

The previous direct-removal backpressure traces were reanalyzed
with token-allocation provenance rather than treating every
post-ACK matching WCID as old ownership. In the egress-closed
trial (retire-egress-closed-20261211-1548), all 31 observed
allocations matched 31 frees, without an unmatched release or
remaining allocation. STA_REMOVE seq 4 for WCID 1 acknowledged
at monotonic ns 53174587469274. The sole later matching TX-free
used token 0 allocated at 53175351422292 and freed at
53175352251737 (829445 ns later). Thus it is a fresh allocation,
not a delayed pre-removal token. In that trial all 235 matching
post-ACK MAC frames were within the 254-descriptor post-ACK
completed prefix, sampled after the ACK; the prefix later grew
to 773 while unrelated traffic continued. The previous two
cursor-qualified trials likewise observed 253/235 matching MAC
frames within their 279/256-descriptor prefixes. No out-of-prefix
matching MAC frame was observed in those trials. The four older
traces do not include token-allocation observations, so their
matching TX-free lifetimes remain unknown.

Analysis: /home/jan/analysis/mt7925-station-fence-20261210/
analyze-direct-retirement.py and deferred-owner-table-20261212/
direct-retirement-token-lifetime.txt, SHA256SUMS. The observations
narrow the remaining producer boundary; they do not prove that
every deferred firmware or hardware output must be visible at
the ACK, nor authorize live WCID reuse.

Live qualification (2026-12-12): stock mt7925e on Wyse, with an
isolated Asus AP and campaign lease, completed three association,
removal and settled cycles. All ten snapshots were stable across
two reads. The WCID 1 station word was 0x00010201 during each
association and 0x00ff0000 following each removal. The private
word at +0xf0 was 0x00010000 while associated and zero immediately
after removal; +0xf4 was zero throughout. All 32 deferred-event
entries remained vacant (0x0000ffff, 0), including while associated.
Thus the +0xf2 byte has live transition evidence, whereas positive
event-table occupancy has not yet been observed. The updated
station-private-wyse.txt fixture records the distinct live private
rows and all 32 event keys; the three cycles produced identical
rows per phase. It also checks that the retained +0xf2 flag prevents
retirement independently of the active word. Both devices were
restored and the hardware lease released. This validates the
cleanup observation, not an independent hardware publication fence.

Evidence: /home/jan/analysis/mt7925-station-fence-20261210/
deferred-owner-table-20261212/run.log
(SHA256 7ebfeae033584ca70f18a7b1f39624c6a7af0093e353a0e5b3a9ab29b436cab0).

Positive MLR-owner qualification (2026-12-12): the captured SRAM
station-command dispatch at 0x02219954 contains tag 0x2d and handler
e002b256. This handler accepts the two mode/state bytes of the MLR
information TLV and calls e003684c -> e003673c. The latter allocates
a vacant record using e0036158, stores the original WCID at +0, and
updates the state via e0036536. The firmware BSS ER event 0x53 tag 1
at e00361ac reports WCID, MLR mode and state, plus two record fields
in its 12-byte TLV. The related reference vendor header identifies
the event as MLR FSM UPDATE (the reference's shorter TLV is not a
complete model of this firmware's wire format). Removal e00367dc
-> e0036266 clears the matching entry and does not synthesize a
host DMA publication fence. The station observation now brackets
the MLR command dispatch as well.

Three leased stock Wyse/Asus association cycles applied an actual
STA_REC tag 0x2d, length 8, mode 1, state 0 to the sole active lab
peer. In all three, the initial empty record became 0x00010001,
0x00000000 (WCID 1, mode 1) and the original disconnect cleared
it to 0x0000ffff, 0x00000000. Both views agreed on the station
and MLR words even in the two removal snapshots with unrelated
timer-head changes. No other MLR entries were occupied. The new
MLR_ENABLED fixture replays the observed positive owner state,
and tests that it alone prevents retirement even if the private
flag and active word are already clear. No new MLR feature is
advertised by the native driver; this command was a lab stimulus.
Both stock radios restored, lease released.

Evidence: /home/jan/analysis/mt7925-station-fence-20261210/
bss-er-20261212/{er-decoded.txt,handler-decoded.txt,bss_sampler.c,run.log},
run.log SHA256
855463d067285acfe03edd191faafe00d4fb3f9d6016aa2551be0b1e6f5a7213.
The known MLR local producer is now covered by positive physical
retirement evidence; general event visibility remains independent.

### Exact inactive BASIC and station-removal sequence under RX pressure (2026-12-12)

The leased stock Wyse driver and isolated Asus AP executed the native
retirement wire sequence: PM_DISABLE (CID 2 tag 27), empty ARP offload
(CID 6 tag 0), inactive BASIC (CID 2 tag 0), and STA_REMOVE + MLD_OFF
(CID 3 tags 0x25 and 0x23). The lab observer captured the original
acknowledged stock BASIC, retained its entire 32-byte TLV, zeroed only
the single-request header padding/TLV count, and changed active=0,
conn_state=1. The original BSS, peer WCID, BSSID, beacon and all other
BASIC fields were preserved. All four responses had status zero.
Netdev egress was closed, token IDR empty at submission, and wired
management remained available. Downlink UDP continued throughout.

* Partial-ring trial: 9,406 records, 1,238 joined NAPI polls, no
  capture errors. Command ACK latencies 6.124/2.662/18.218/27.544 ms.
  Data NAPI paused, CPU cursor 1173, DMA 1523 at 210.345 us after
  STA_REMOVE ACK: completed prefix 349, then 742 at release. All
  333 matching old-WCID MAC observations were within that first
  prefix, maximum absolute descriptor ordinal 337. The 1,758
  subsequent data descriptors had paired early/queued observations,
  consecutive tail advancement and a physical ring wrap; the count
  is not inferred by comparing modulo cursors. 45 DDONE brackets,
  26 stable, zero holes. 30 token allocations and frees matched;
  the one later WCID-1 TX-free was allocated after removal.
* Full-ring trial: 13,094 records, 1,820 joined NAPI polls, no
  capture errors. Ring contained all 1,535 usable completed
  descriptors, WFDMA RX busy set. PM_DISABLE ACK took 355.058 ms
  and arrived 3.448 ms after the independently scheduled consumer
  release; ARP/BASIC/STA ACK latencies 2.316/18.003/28.705 ms.
  The STA ACK occurred 54.136 ms after consumer release, so a
  frozen post-ACK prefix is not claimed. A further 3,720 data
  descriptor observations were consecutive across wrap; no later
  matching MAC/TXS, and the sole later matching TX-free was newly
  allocated after removal. 120 DDONE brackets, 72 stable, zero holes.
  Two independent snapshots per phase agreed: BSS active 1 and
  STA word 00010201 before; after BASIC the BSS active byte was
  0, MLD word ffffffff, list empty and all group references absent,
  while STA remained 00010201; after STA_REMOVE it was 00ff0000.

Keep both RX consumers independently runnable while waiting for
firmware control ACKs, including PM_DISABLE before BSS deactivation.
The native engine already separates receive locks from command
ownership and closes host TX without pausing RX. Do not equate
a full ring, completed prefix, firmware-local cleanup or ACK with
a proof of exhaustive old-event publication.

New fixtures bss-deactivation-wyse.txt and
bss-retirement-prefix-wyse.txt replay local BSS cleanup and a bounded
receive join with continued refill and ring wrap. The latter assumes
a qualified producer boundary; it is not evidence that the hardware
ACK itself supplies one.

Evidence directory /home/jan/analysis/mt7925-station-fence-20261210:
retire-bss-inactive-20261212, retire-bss-full-20261212,
analyze-bss-retirement.py, bss-retirement-analysis-20261212.txt.
Raw partial/full ring SHA256:
102a80ce6448cc8baa9196f5ebc1e9b7d346e436df9951f3697c5abcad7b6d87
and d26e49d392815272a4df757c8a3e77fe80ee22cae0023c461cb3df6d12674733.
An initial full-ring trace also captured PM_DISABLE delayed by
backpressure, but its diagnostic seq_file buffer overflow retried
the state-changing show callback and lost local text output. The
repeat used a bounded 64 KiB buffer and non-seekable callback.
Initial extraction failure (uv absent on Wyse) was replaced with
a C trace parser; neither failure is treated as qualification.
Both stock radios were restored after each trial and leases released.

### BSS power-management deferred timers (2026-12-12)

The live BSS dispatch at 0x022197d0/d4 identifies PM_DISABLE
tag 27, handler e00a2796 -> e0048254. The handler cancels three
timers embedded in the BSS record (+0x48/68/88) and nine in its
private record (+0x94/b0/fc/118/1ec/208/224/240/2c8). The
private pointer at BSS+0x3c is 0x02231548 + 0x340 * BSS; the
idle SRAM capture contains the exact initialized timer callback and
BSS argument for all four host BSS slots. e0028e58 checks the timer
head and state marker, and e0028ddc unlinks the timer, zeroes its two
link words and sets marker 0x01234567. Active marker is 0x89abcdef.
The callback and argument remain installed after cancellation.
The callback at e004b85a uses BSS timing and private state and may
reschedule work; cancellation of its intrusive list membership
does not by itself join a callback already dispatched.

An additional leased partial-RX-pressure experiment repeated the
four original commands, adding two independent snapshots before
PM_DISABLE, after PM_DISABLE, after inactive BASIC and after
STA_REMOVE. All eight qualified snapshots agreed in each pair.
In the associated BSS 0, private+0x208 contained links
0x0225f5c4/0x0225f2f0 and marker 0x89abcdef; immediately after
PM_DISABLE they were zero/zero/0x01234567 and stayed so through
both remaining commands. The other eleven timers were inactive
throughout. The actual live timer callback remained e004b85a and
argument 0x02231008. 10,589 trace records, 1,830 paired NAPI
polls, no capture errors, successful stock radio restoration.

Native observe_bss_power now verifies original BSS/private pointer,
BSS and PM dispatch identity, timer-head magic, callback/argument
identity, both links and retired marker of each of the twelve
nodes in two recovery-bracketed passes. The inactive BSS
prerequisite includes this alongside BSS/MLD and CNM observations.
Captured armed and retired fixtures and idle all-slot fixture
cover positive hardware transition, independently retained links
and markers, identity mismatch, unavailable reads, unrelated BSS
isolation and recovery in a later pass. Focused 2/2 PM and 10/10
station retirement tests passed. This is a new local producer
cleanup prerequisite, not a proof of all deferred event delivery.

Evidence: /home/jan/analysis/mt7925-station-fence-20261210/
pm-disable-publication-20261212 and retire-bss-pm-owners-20261212.
Physical pause-1.txt SHA256
a370c142c168797c5a77098b6d325b1a5399003846989900bbfa0e96aa6f5536;
ring.bin SHA256
2455f366b21ec313af90a2ab295ca75924d8512f2acfb633e17fa19d45108c6d.

### Live WM timer-dispatch quiescence (2026-12-12)

The existing normal WM task analysis locates message ID 1 at
0x022143bc, handler e0026e30 at 0x022143c0, which tail-calls
e002924c. It sets GP+0x1d5c5 at e0029250, removes expired nodes
at e002933e and invokes their callbacks synchronously at e0029386
or e0029392 before clearing the byte at e00293c4. The aligned
read at 0x0222fdc4 contains that flag in byte 1; byte 0 is an
independent runtime field. Full-image GP-reference candidates
for that byte contain only the set, clear and scheduler read
(e00291de). In particular, a cancelled marker does not imply
a callback has returned, since unlinking precedes invocation.
Some callbacks service HIF command queues or retry lists:
e00868d4 calls e0027f58 and e00868e4 calls e002ef64.
This is why the normal task serialization alone cannot establish
that an ACK always falls outside a callback.

Read-only physical sampling on the leased stock Wyse/Asus lab
association used 128 reads of the aligned word per short remap
window. Each window checked original message dispatch and recovery
words before/after, and restored the original remap.
During association: 600 valid windows, 75,996 idle and 804 active
reads, 16 windows containing an active-to-idle transition.
After the native retirement command sequence: 300 valid windows,
38,195 idle and 205 active reads, five transition windows.
All active words 0x00000100 and observed idle words zero.
Maximum observation window 782.441 us associated, 659.845 us
retired; no invalid or failed windows. All four retirement commands
acknowledged, 15,358 event trace records, 2,703 paired NAPI polls
and no capture errors. Both stock radios restored and lease released.
The dispatcher remains active intermittently after peer removal:
it is global, not an original-BSS ownership indicator.

Use one shared firmware dispatcher observation for station and
BSS PM cleanup. Check live message identity, read only the
qualified byte, distinguish active from invalid layout and
unavailable access. Require idle at both ends of each relevant
cleanup pass, within the recovery guards. Busy invalidates
consecutive peer-cleanup progress; unrelated timer list entries
need not be absent. The native remove_closed_association path
now also observes local BSS cleanup before returning its retained
acknowledged removal receipts, rather than only when attempting
the later physical fence join. No peer or BSS is released by
these observations. A pair of idle observations is not proof of
an uninterruptible interval or exclusion of all unrelated
asynchronous firmware/hardware producers.

Evidence: /home/jan/analysis/mt7925-station-fence-20261210/
pm-disable-publication-20261212/{dispatcher-caller-decoded.txt,
timer-dispatch-decoded.txt,timer-dispatch-tail-decoded.txt,
timer-dispatch-gp-xrefs.txt}; physical retire-timer-dispatch-20261212.
pause-1.txt SHA256
10570f3be3996b222618d6fd98b8d30038d3857a0464e0b9659e6cfca61d1a45;
ring.bin SHA256
80548e69a025057a52d6f94975feee265aa39c0a2e5f1d6fada8444005aa46ca.

### HIF publication queue qualification (2026-12-12)

Repeated the exact BSS PM disable, offload clear, inactive BASIC and
STA_REMOVE+MLD_OFF sequence with full data-ring pressure, followed by
HIF suspend/resume after the consumer was released. One trial disabled
deep sleep to retain register access; the second enabled the normal
policy. The stock driver and original AP connection were restored.

The MT7925 Connac3 PSE register definitions distinguish raw queue
status at 0x820c80b0 and 0x820c80bc from the queue-empty mask at
0x820c80b4. The implemented named queue masks are 0x9fffffff and
0x3fff8fbf, respectively. All 13 applicable source-page counters
(0x820c8150 through 0x820c8180, bits 16..27) must be zero; low
reserved-page counts are not occupied source pages. The extra MDP3
group is not applicable to MT7925.

Seven full-ring samples across the two trials showed nonempty HIF Q0
and up to 960 occupied MDP0 pages and 567 LMAC0 pages. Four would
pass the ROM six-bit PSE condition (mask 0x08940000 and 0xa).
After removal and consumer progress, all 40 held samples had the raw
PSE idle pair 9fffffff/ffff9fbf and no occupied source pages, even
with nonzero reserved-page counts. The first full-power held sample
still had one data descriptor awaiting consumption; the remaining
19 and all 20 deep-sleep samples had empty native RX rings.

The actual HIF suspend and resume results matched sequences 7/8
(full power) and 10/11 (deep sleep), reporting both traffic fields
idle, status zero, and correct direction. Suspend response latency
was 2.360 and 9.398 ms respectively. The approximately 40 ms hold
contained one more unrelated data descriptor (full power), or no
RX descriptor (deep sleep). Both traces showed no old-WCID MAC or
TXS after removal ACK; the single later WCID-matching TX-free in
each trace was tied to a new host token allocation after resume.
This is not a universal proof of producer exclusion.

With full power the PSE mask was zero throughout the hold despite
both ARB gates being set and the firmware flag asserted. This
reproduces the earlier full-power result; with deep sleep, one
held sample showed the expected mask 0x1b00 and both ARB gates.
Later held samples showed zero mask and intermittent zero ARB
reads. Raw PSE status and page counts remained consistent. The
existing qualified HIF transition is not weakened.

The native transport observation now brackets both RX cursor
samples with the complete PSE status/page predicate, retaining
live dispatch and SER qualification. Thus empty RX cursors,
WFDMA idle and selected ROM bits cannot substitute for actual
PSE drain. New tests replay the 47 physical full/held samples
and independently inject each named queue or occupied source
group in either bracket, including unavailable reads and irrelevant
reserved fields. This strengthens the device-wide suspend condition;
it does not authorize per-WCID reuse or assert that all deferred
firmware producers are permanently excluded.

Evidence under /home/jan/analysis/mt7925-station-fence-20261210:
retire-hif-publication-20261212 (ring SHA256
4018135906230253abda010bc903aa649668701c32b07db4455da6d749dc4a7e,
register trace 969c052b78124dc165ce6c155ab8d043757075305868b0039044556833bd132d),
retire-hif-deep-sleep-20261212 (ring SHA256
f8d76b5b5eb4582c81bf88e5c8b107c9143e5247d795a968e64614ab1d5b344c,
register trace 4a77cbd619a04f0c4f9bb5b07c158ee531b059c6354c992601b7a288c67e83fd).
The traces contained 12,327/11,582 records, 1,791/1,549 paired
NAPI polls and no observer errors. All original allocations matched
free records. All hardware restoration checks passed.

Two independent MCU-consumer-only pauses (551.680 and 551.042 ms)
with the data consumer running produced 14 and 13 completed MCU
descriptors, respectively, including cursor wrap in the stock trial.
Data continued to arrive (258 and 244 MAC frames while paused).
Each run delayed 223 original token completions until MCU consumption
resumed; all 19,522 and 19,108 token allocations matched frees.
The second trial temporarily raised BE AQL low/high and global
threshold to 1,000,000 us; it did not increase maximum occupancy.
Both original AQL values and hardware state were restored.
An initial raised-AQL attempt aborted before measurement on AP UDP
EAGAIN; the repeat handled that transient correctly.

The MCU backlog persisted with all named PSE queues empty, all
source-page counters zero, and WFDMA not busy. This is a separate
physical counterexample to identifying PSE drain with host delivery.
The replay adds 20 such plateau samples, and isolates the actual
MCU cursor against unrelated quiescent transport state. A completed
but unconsumed MCU descriptor independently prevents qualification.
The MCU ring was not saturated in these tests (13/14 of 511 usable
descriptors); a general delayed producer exclusion remains unproven.

The live firmware HIF context pointer (0x0222e18c -> 0x022605b0)
and both list heads/counters stayed unchanged in these captures.
Disassembly identifies the +0x54 list as deferred incoming MCU
commands: e00868e4 removes a node, calls e002ef64 (command dispatch),
then reinserts on 0xc000009a and rearms its timer. The +0x64 list
is a separate retained request list: e00875f2 selects nodes using
byte +0x3f and halfword +0x3c, and e008740a drains using e008751a,
which invokes a completion callback and cancels its timer.
Neither list is established as the outbound HIF event queue.
Empty heads therefore cannot substitute for an output fence.

Evidence in /home/jan/analysis/mt7925-station-fence-20261210:
mcu-rx-backpressure-20261212 (ring SHA256
f58d45b88f8a661af63dd0099f6de3240cc17e9e3f90f2b43cccdcb35afc3a16,
register trace 1e387953f0dff5ab3d15ef09fa2d6499201b476d338e6283352dad7fcc8d3c53);
mcu-rx-backpressure-aql-20261212 (ring SHA256
9d6618eca569f025f65d25555fc75f31f7e6b7faf9abe5003c6dffab7307b1bc,
register trace bfbba13111719803990fd9d833859b3e3f4e6ab005ad36690604f57744e8a36a).
Both runs had zero observer errors (23,946/23,401 records;
2,090/1,773 paired polls). Firmware listings in hif-publication-20261212:
hif-retry-decoded.txt and hif-retry-tail-decoded.txt.

Validation at source revision 9d3e1e27: 39/39 focused tests,
strict all-target/all-feature Clippy, exact Wyse native Kbuild/modpost,
all 19 pinned ABI hashes unchanged, 2,475 audited stack frames
(maximum 2040/1304/1688 bytes). Module SHA256
b1be699172cb6bd6d5a2497608057f20a2c659b3b1e32cc88eab19a17b986cdb.
Temporary module artifacts removed. Expanded 67-sample HIF replay
also passes 6/6 tests.

### Physical WFDMA FIFO and complete ring qualification (2026-12-12)

The retirement/HIF trial sampled 57 transport states, including 40 held
samples, and recorded 11,431 RX records (1,427 paired NAPI polls).
A separate active-uplink MCU-only pause trial sampled 32 states and
24,200 RX records (1,843 paired polls), with no capture errors.
All 89 samples had FIFO enable 0x1f. The latter trial observed
FIFO_STATUS 0x80000004 with GLO_CFG 0x5030b875 (global TX/RX busy
both clear), and independently observed the FIFO aggregate busy flag
0x80000000 with and without global busy. Thus GLO_CFG alone cannot
establish transport drain. All three native TX rings had their
2048/256/128 descriptor counts, with CIDX == DIDX at sampled points.
The eight additional documented TX ring bases were zero.

The host predicate now checks the global engine busy bits, the
qualified FIFO status and enable fields, and all five native ring
geometries. TX ring emptiness means CIDX == DIDX, unlike RX's
(CIDX + 1) modulo count == DIDX. Both samples must agree, and
additional TX owners or programmed unused RX rings are rejected.
Actual PSE queues and occupied source pages remain independently
checked. The 58 new physical replay samples include 40 held,
14 pressure and 4 resumed/active observations. Older fixtures lacking
the new fields supply independent synthetic idle fields explicitly.
This is a global transport-drain observation, not a per-WCID fence.

Raw evidence (Asus, under /home/jan/analysis/mt7925-station-fence-20261210):
- retire-hif-wfdma-20261212/ring.bin:
  538cea47275c02c9102866b05c557fcae17fbe2878709379e489954bcbf58996
- retire-hif-wfdma-20261212/pause-1.txt:
  4673375d5efd57b913e1bed182127e9d1102cf8c058af89e033a3aa0c18cb955
- mcu-wfdma-20261212/ring.bin:
  78d062c4aae9f4fad79cc0d963fc796d84c2bb044609a0ed344a89eac239d9ea
- mcu-wfdma-20261212/pause-1.txt:
  6a67bc99d774febfb81859f107779ca43cde8b2a18e9c7b70d46ae0dc18d1266

### HIF ARB ownership versus transient PSE mask (2026-12-12)

The same retired association was suspended/resumed twice, first with
deep sleep permitted and then with full power. The capture contains
9,595 RX records, 1,103 paired NAPI polls and no capture errors.
The two suspend commands completed in 7.460 and 9.462 ms; the
resume commands in 5.378 and 2.914 ms, respectively.

The live ARB operation table at 0x02218aa8/0x02218aac contains
0xe007a81e/0xe007a8ee. The HIF handler e00307a6 invokes these
per-band handlers through e007a7aa: operation 1 clears the HIF
permission byte at 0x0225fef4 + band on suspension; operation 0
sets it on resume. e007a828 derives effective TX and RX permissions
at offsets 0xc + band and 0xe + band of the same block from all
inhibit reasons; e007a724 writes the inverse permission into
physical ARB bits 8 and 9. These two permission bytes and four
derived bytes were zero in all 80 held samples and one in both
resumed samples. The op-table entries were unchanged. The HIF
flag independently tracked the command state.

The vendor register at 0x820c80b4 is QUEUE_EMPTY_MASK, not the
ownership of a closed producer. The full-power trial had zero
mask throughout all 40 held samples, while both physical ARB
registers read f0007700 and the permissions stayed disabled.
The deep-sleep trial read mask 1b00 only twice, neither with both
physical ARB registers accessible. The previous conjunction
of mask 1b00 and both readable closed ARBs would accept none of
these 80 samples.

The corrected transition predicate checks the actual firmware
permission ownership, both readable physical ARB gates, the HIF
flag, handler identity, and SER state in both directions. Zero
ARB readback still means pending; it is not interpreted as
proof of a sleeping closed gate. The PSE queue/page drain remains
a separate required suspend predicate. The 82-sample replay
contains 47 confirmed holds, 33 pending deep-sleep observations,
and two confirmed resumes. These observations do not establish
a per-WCID publication fence, and the complete native suspend
sequence still requires live qualification.

Raw evidence (Asus, same analysis directory as above):
- retire-hif-arb-owner-20261212/ring.bin:
  d66f7ad6600b43350c5f7f57cc797e6a3312c9c6256daa21b0351277d501b7d6
- retire-hif-arb-owner-20261212/pause-1.txt:
  5b8aa74b9e19e6a6c1b03de7c74aa1aff32ab6d3a2ced4f25931620ee62a71e8
- hif-publication-20261212/arb-owner-decoded.txt and flush-decoded.txt
  (PP16-aware firmware disassembly).

### Ordered full HIF observation versus clock-access windows

A separate leased trial captured the exact 190-read sequence of the
native suspend predicate: forward/reverse gate, identity, PSE,
two complete transport inventories, PSE, identity, forward/reverse
gate. Each individual dynamic SRAM read selected and verified L1/L2,
read the value, and restored/verified the previous selectors, matching
the native MMIO transaction structure. Direct registers used the fixed
BAR aliases. The stock driver was stopped only for each bounded
sample; firmware continued running and RX consumers remained live
between samples. No ordinary command was sent in either held interval.

All 80 observations passed the transport predicate. Full-power holds
had both physical MAC gates readable and closed at entry and exit in
all 40 sequences. Deep-sleep holds had neither qualified gate in
32 sequences, only the exit in six, and only the entry in two.
No complete deep-sleep observation qualified. All four gate reads
per sequence retained correct handler identity, permissions and HIF
flag. The full sequence took 2059--2204 us in deep sleep (median
2163.5 us) and 2068--2214 us at full power (median 2192.1 us).
The HIF suspend command took 29.365/9.844 ms in the respective
policies. Both resume commands completed and both stock radios
were restored; all leases released.

Four representative observed sequences are replayed in their actual
read order, not as constant register maps. The 11,202 RX records
and 1,449 paired NAPI polls had zero capture errors. Raw capture:
retire-hif-sequence-20261212/ring.bin SHA256
6032ae797f274edd73b01cd62b0ce9137b0fc3ee0624fdbe3381fe7a7cc39bef;
pause-1.txt SHA256
ac46244f5aa8936c4a9ae466db23287b826854005aee2569527939853dcbafca.

This reveals a real integration limitation: the current system
suspend path enables deep sleep before the HIF command, as does
the reference driver. The measured clock access windows cannot
be assumed to span the complete checked transaction. Do not
silently change system suspend to permanent full power or accept
zero ARB register values as proof. Qualify an actual clock-off
predicate or a bounded awake owner through the observation;
retaining full power across system suspension has an unmeasured
power cost. The per-WCID event fence remains separate.

### Compact HIF observation and bounded deep-sleep qualification

The previous nested sequence is unnecessarily long: the two complete
gate observations each read forward/reverse, and the transport
observer repeats identity separately. The combined native
observe_suspended_idle now brackets both complete PSE/transport
inventories with one forward and reverse gate sample. Both retain
the same physical MAC/readback, permission, HIF dispatch and
recovery checks. The outer control-plane latched recovery check
remains unchanged. The standalone gate and transport observers are
retained for their distinct operations. No clock-state inference or
zero MAC register acceptance is introduced.

The 148-read compact physical sequence (same per-register checked
remap and restore) took a median 1132.3 us with deep sleep and
1138.8 us at full power, vs 2163.5/2192.1 us for the previous 190
reads. In 80 samples under each policy, all 80 full-power samples
qualified; seven deep-sleep samples qualified, five within the
first 100 ms after HIF result. One additional sample had both
gates closed but TX busy. The first successful sample completed
15.525 ms after the result. Two other samples had non-idle
transport. Both radios restored and lease released. Capture:
12,426 records, 1,560 paired polls, no errors.
retire-hif-compact-20261212/ring.bin SHA256
6490e8ad4895879befe802ed2b456a8c49c390ab1f8269cac9db6bff084c4ec7;
pause-1.txt SHA256
e588a56fe2aad8080ca2ca7dc2571882e72266ec86f91a1c6fd288653a1c7e72.

Repeated bounded qualification after actual HIF results, using
the same 100 ms deadline and fsleep(1000) retry cadence as native:
12/12 deep-sleep suspensions qualified in five or ten attempts,
13.440--28.507 ms (median 28.258 ms); 4/4 full-power suspensions
qualified on the first attempt, 1.397--1.446 ms. All matching
resume commands completed; both radios restored and leases
released. The stock driver was stopped only for each bounded
sample and both RX consumers were live between observations.
No ordinary firmware command was sent in suspension. This tests
the firmware and MMIO observation, not a native module bind or
the PCI power handoff. The immediate deep-sleep resume snapshots
included five with both gates open, four with band 0 still
inhibited, and three with band 0 inaccessible; the existing
resume observation must still retry until actual opening.
retire-hif-retry-20261212/ring.bin SHA256
d7d135dc5741115c74c1399e1953f116e45f473393c0be4e81f05120b30d8974;
pause-1.txt SHA256
b7b4a0051170b1e4ca13c6293f1796d15b9c640bac564bfa2d940c319919f581.
9,762 records, 1,386 paired polls, no errors.

Negative clock-state qualification: 96 windows x64 direct rows
(12,288 independently bracketed per-band observations) under
active/held/resumed phases and both power policies. All stable
clear bits 20/21 at 0x81021104 correlated with inaccessible MAC
readback, but 18/35 stable set-bit held samples for bands 0/1
still read zero, plus six active/resumed mismatches. Thus neither
those bits nor the zero MAC read is a sufficient clock-off proof.
ROM field table at 0x84fa28 defines bits 20 and 21 but not their
semantic names. The vendor MT7925 wf_top_cfg_on header does not
name register +0x104. The actual firmware per-band reset owner
at 0x0223020c/10 is 2 in all 88 held samples and zero after
resume. e007a828 -> e007a8dc calls ROM 0x82e852 (slot 0x828db4),
which polls ARB reset request with a bounded timeout. e007a8e8
stores owner state 2 even if the ROM result is nonzero. The
owner alone does not prove a successful reset. No new hardware
writes or clock-off inference were introduced. Static evidence
under clock-ownership-20261212 (band-state-decoded.txt,
arb-hardware-decoded.txt, vendor headers pinned MMI-A171WMH.44-25).
Physical capture retire-hif-clock-state-20261212/ring.bin SHA256
f2b82d302f6fd0357c5b89d64027d5f9cd7b7607372cf279895c64daf5b7e9e7;
pause-1.txt SHA256
9da6cb2dd827c8caff2a9633cbee4783e01735b7e3499f586f339f96e3bd8d79.
12,030 records, 1,390 paired polls, no errors.

The original deep-sleep suspend policy is unchanged. The combined
observation improves its achievable readback window, not the
actual firmware per-peer publication guarantee. WCID reuse still
requires producer exclusion and ordered host joins.

### Ordered resume: keep full power only through the physical fence

The exact 30-read forward/reverse resume gate, with the same 100 ms
budget and 1 ms retry, exposed an independent clock-access failure:
without an awake override 5 of 12 deep-sleep cycles exhausted the
budget (100.515–102.525 ms); 7 confirmed on the first attempt.
All four full-power controls confirmed immediately. On failed trials
firmware permissions were already enabled and the HIF flag cleared,
but the physical MAC windows became zero in both directions. A single
valid gate sample or valid HIF response cannot replace the bracket.

A follow-up trial issued the existing stock `KeepFullPwr 1` CHIP_CONFIG
only after the matching HIF resume response, verified the exact gate
read order, then restored deep sleep. All 12 deep-sleep cycles confirmed
(three on the first attempt, nine in four attempts; maximum 9.081 ms
from the awake request's return to completion). All four full-power
controls confirmed immediately. The production policy owner now has
separate waking, validating and restoring phases. The caller retains
exclusive command and data admission through gate readback and receive
filter reconstruction, restores the requested runtime policy afterward,
and only then reopens ordinary publication. A definitely unpublished
wake or restoration retries its own phase; an ambiguous command faults
both the policy and transport. No ordinary command is sent before the
matching resume result. The full-power command itself is not treated as
an acknowledgment of physical state.

Both trials restored the original stock radios and released leases.
Raw captures under `/home/jan/analysis/mt7925-station-fence-20261210/`:

| Directory | ring.bin SHA256 | pause-1.txt SHA256 |
| --- | --- | --- |
| retire-hif-resume-20261212 | eb2c8f3705c721a9f3f9bb698dd6f18f4493b69cee5dad13ac988ba845d64a9c | e79f86c27fb8a129812241d20859882930dd2440d4042f8ead1cd601a7b955d4 |
| retire-hif-awake-resume-20261212 | 933f06e21e0ecb06aecb71e6f78a8622f968b3be1ecb3ed106679b1bc3beb1a7 | cb4dba30a1e7c9cbc1bcfe9d115d2293bab2bfe67b80cc2a014934657bfdc77d |

12,134/11,133 records and 1,544/1,408 paired NAPI polls respectively,
zero capture errors. `analyze-hif-retry.py` revalidated the complete
HIF requests and matching successful responses, including sequence
wraps: 32 exchanges each in the original bounded-suspend, unmodified
resume and awake-resume captures. All 30 TX allocations in each trace
were matched to frees; no matching old-owner event after the exact
STA_REMOVE acknowledgment. This remains observation, not a proof of
per-WCID producer exclusion. Native PCI power handoff and live binding
remain separately unqualified.

### System sleep integration prerequisites (2026-12-12)

The pinned Linux 6.18.64 Rust PCI abstraction has no system sleep
callbacks. Rather than register a second PCI driver or mutate a
registered driver, `kernel/probe/patches/0004-rust-pci-system-pm.patch`
adds opt-in typed system sleep and wake transitions to the existing
adapter. The immutable normal-phase PM operations are installed before
registration. The callback borrows the original pinned driver data
under the PM core's device lock. Suspend, freeze, poweroff, resume,
thaw and restore are distinct; runtime PM and noirq are not supplied.
A successful compilation is not evidence that the hardware supports
all of these transitions. In particular, restore does not imply
retention of the old firmware epoch.

The patch and an opting-in registration fixture were independently
compiled with the pinned kernel compiler and metadata, using detached
source and output. All 19 original kernel ABI input hashes remained
unchanged. The fixture has six PM table relocation entries and uses
the original PCI registration and driver-data borrow. Reproduction
scripts, patch, hashes and relocation evidence are retained in
`/home/jan/analysis/mt7925-pci-pm-20261212/`. The patch has not been
applied to the shared qualification kernel.

The reversible frontend admission receipt contains the original
registration identity, epoch and unique pause serial. Outstanding
dispatch flights (including global work), outstanding rename
notifications, or unstable inventory prevent pause. Discovery and
terminal completion stay available, but new frontend admission,
mutations and global commands are excluded. The original owner is
returned on denied data admission. Permanent retirement supersedes
a pause and invalidates its receipt.

The shared deferred-worker gate distinguishes open, paused and sealed
admission and idle, queued and running work. A platform flush after
closing scheduling joins the original callback; gate state alone is
not the join. The scan, interface lifecycle, deadline and scheduled
TX workers use this gate. Resuming schedules a fresh pass over the
retained state; terminal close cannot be reversed. Management ingress
instead owns ordered frames and BA expiry receipts and needs its own
reversible admission/join contract, not the wake-only gate's semantics.

The production PCI sleep coordinator still needs to join management
and host admission, the upper producers and native HIF/DMA in the
correct order, with rollback for failed suspend and recovery for
unqualified retention. The PM callbacks are not yet enabled in the
production driver. Per-WCID producer exclusion and live association
retirement are independent unresolved gates.

Validation: 46 focused MT7925 tests and strict all-target/all-feature
MT7925 Clippy passed on the previous resume change. One native
qualification retry failed at fixdep after the campaign lease expired
and deleted its source worktree; the source commit was preserved.
The new qualification uses a detached source snapshot outside the
campaign, with managed sccache and unchanged pinned ABI inputs.

### HIF result ownership, PCI coordinator and full-ring counterexample

The reversible PCI entry coordinator now joins upper admission before
native suspension and restores the retained native transport before
reopening upper publication. Partial suspend failures synchronously
attempt rollback; independent rollback failures retain their own phase
and the original error. Resume retries the remaining phase rather than
repeating completed native wake work. A terminally closed Port cannot
be reopened by PM. The driver methods are instantiated by the diagnostic
witness; production PM registration is still not enabled.

For the qualified firmware image, the original single BASIC CID 7
handler allocates the result before publication (e003095a, e003096c).
Allocation failure returns 0xc000009a before result construction. The
dispatcher e002ef64 and deferred task e00868e4 requeue that same command
only for this retry status. The result header at e00309ba echoes the
original sequence; e00309c6 calls e00850e6 with route selector 6. The
route table at 0x02218f94 selects e008516c. The subsequent path through
e0084f72, e00867ee, e0085052, e0084fb6 and e007ccaa submits to the PSE
through the ROM queue routine (captured table 0x00829020 -> 0x00830f5a).
The result owner is recycled after handoff; the single valid BASIC
command does not enter the allocation retry list after emitting its
result. The optional standard acknowledgment is a distinct event.
All 63 identified direct unified-header call sites were inspected; the
HIF producer is the only one identified with event 3. This inventory
does not exclude indirect or independently constructed headers.

The follow-up physical run used 12 deep-sleep cycles and four full-power
controls, with 32 matching HIF commands/results across wire sequence
wraps. Four paired live snapshots per cycle (before suspend, after
suspend result, after resume result and after policy restoration) all
showed the expected route word, task pointer and original pump/retry
callbacks, with an empty deferred list (head and tail both 0x02260604,
count zero). No recovery was observed. The normal remap returned zero
for the ROM pointer, so the ROM dump is not promoted to live evidence.
The driver checks the live SRAM identity and list in both directions
before HIF publication; this is not proof of exclusion of currently
executing or other device-side producers.

The same run reproduced the decisive removal failure with the entire
host RX ring frozen: all four PM_DISABLE, ARP-empty, BASIC inactive and
STA_REMOVE+MLD_OFF acknowledgments preceded release. At the ACK sample
(207.12 us after actual STA_REMOVE ACK), CPU=DMA=679 and all 1535 usable
RX descriptors were complete. PSE source group register 0x820c8174
reported 758 occupied pages (0x02f600ca), despite zero WFDMA FIFO busy.
The absolute post-release descriptor progression was 2820 without
holes, with 1766 matching old-WCID MAC observations: 1530 inside the
frozen prefix and **236 outside it** (last at ordinal 1773). All arrived
before the first HIF suspend result. The only post-ACK matching FREE
belonged to a new post-ACK allocation. No unmatched frees or capture
errors. The fixture replays both the previous 333/0 partial-ring result
and the new 1530/236 full-ring result. A host prefix at ACK is therefore
insufficient even if the complete prefix is joined; the PSE backlog
must also drain. A later empty PSE and HIF gate still require exclusion
of deferred producers before reopening and reusing a WCID.

Evidence on Asus under `/home/jan/analysis/mt7925-station-fence-20261210/`:
`hif-result-owner-20261212/` holds disassembly and hashes;
`retire-hif-result-boundary-20261212/` holds the run, analyzers and hashes.
The ring.bin SHA256 is
`fa7ec6b56f82e6eec00a36aca74a7f49493022eb10f05ae78efe4530ce515ab9`;
pause-1.txt SHA256 is
`18b0e19550ee3814c76e6abd71166bce00bdc751ac78b1491bad6a2a570ddc76`.
Both original stock radios were restored and the hardware lease released.

Validation: revision 7940ca9f passed 34 focused cfg80211 tests, strict
Clippy, and the native production module build (2484 checked stack
frames, maximum 2040 bytes). Revision 43f4ec2b passed 63 focused MT7925
tests including six outer power lifecycle scenarios. A documentation
lint and a new test read-error inference error were corrected; the
new exact-revision qualification also includes the physical result
source and backlog regression fixtures. The stale diagnostic witness
references were updated to the original current retirement APIs.


### Shared CNM deferred queues (2026-12-13)

The exact firmware ROM enqueues mixed-kind messages into queue 0 at
0x022116ec (00849256..00849270). The drain unlinks the record, clears both
links and decrements the count before calling the dispatch thunk
(008492ac..008492c2). CNM state handlers may insert the same message into
a second intrusive list at 0x02249d34 (e00441ee..e0044208), which e0044b20
subsequently drains. The captured request/cancel/result mapping at
0x02218250 maps kind 3 to cancel 4 and result 5. The result handler
e00a796e reads BSS/token but drives shared scan state; e0046072 uses
shared BSS selectors and e003d2d0 iterates the station table. A generic
BSS-selector filter over all queued records would not establish cleanup.

Two stock-driver read-only experiments, with exact live layout/SER
checks and original state restoration, produced 286 samples / 7146 ROM
queue views and 606 samples / 9084 paired queue views. Nine
passive scans completed and four aborted. The first run
captured two consistent kind-4 views and its unlink. The second captured
kind 4 at 0x02230a8c with identity 0x00001c00 (BSS 0, token 28), while the
original kind-3 request remained at 0x02230aec with the same identity.
It also captured two consistent kind-5 views while the timer dispatcher
was idle. Both kinds subsequently exhibited the original unlink shape.
The secondary queue was empty in all 9084 views; its ability to retain
messages follows from the original insertion/drain, not a positive
physical capture. A queue can retain work after the timer becomes idle.

The existing scheduler observer now brackets its known BSS reference
walks with both shared queue heads in forward/reverse order, requiring
self-linked heads, count zero, live table identities and idle original
WM timer dispatch, inside the original recovery bracket. This checks
observable quiescence prerequisites, not exclusion of a detached
handler, other producer, or previously published data. No WCID or BSS
reuse may follow from these samples alone. The fixture retains actual
queue head/node words and independent successful layout guard values;
combining those with older local-retirement captures is a modeled
regression, not a single atomic physical snapshot.

Raw source, scripts, hashes and captures:
`/home/jan/analysis/mt7925-station-fence-20261210/deferred-cnm-queue-20261213-9b6d2fde/`.
First run.log SHA256
1343a22dd8b342e6fba92b0fa6017b0ceed3dce41f6489dd12b27b4f2caf9def;
two-queues/run.log SHA256
f5288f5699b32f40f5a8c91743251bf31b8ac86eedf33951bf64b918c6ffa127.
Both original stock driver/firmware, disconnected managed WLAN,
administrative state and wired management path were verified restored.


### Independent non-WoW RX ownership (2026-12-13)

Original unified CID5 SUSPEND dispatch 0x0221bf64/68 = 5/e0047b36
configures a separate wake owner; ordinary HIF is CID7. e003f52c tests
wake trigger byte +0x15 and halfword +0x88 at base 0x02249ea0; it
retains original RX packet objects in the list +0xb0/b4/b8 and increments
metadata count at 0x0222fea0 byte 0. e00a3a2e skips normal publication of
retained packets. e003f746 clears armed byte +0xa8, detaches packets and
can publish them via e003f4a2 on routes 0/2/4/6. The original wake timer
0x02245e54 calls e003f646. An empty PSE and WFDMA inventory does not
observe this separate software owner.

The disconnected stock Wyse experiment used exact stock HIF and WoW
commands with original PCIe magic-wake TLVs and serialized driver/PM
ownership, not host system suspend. Four full-power HIF suspend/resume
cycles passed; 80 held and 80 resumed paired views. All 160 held views
had HIF flag 1 with all independent WoW state idle. The original WoW START
and STOP both ACKed; 20 paired views each. START mode/trigger word
0x00000101 and armed word 0xff000001; STOP 0x00000102 and 0xff000000.
Thus STOP leaves trigger configured even when disarmed. All list, metadata
and timer owners remained empty in these disconnected trials; this is
not a positive retained-packet capture or WoW system-suspend qualification.
Original driver rebind cleared mode/trigger/armed state and five post-rebind
paired views matched initial idle state. Original deep-sleep preference,
stock driver/firmware, disconnected managed WLAN and wired management
were restored and independently checked; lease released.

Native generic MCU session excludes unified CID5 until a real wake
owner exists (legacy CID5 is a different namespace). Non-WoW suspend
observes the separate owner before HIF and again before IRQ/DMA ownership
changes; resume verifies it before reopening ordinary publication.
Forward/reverse views check original CID and timer callback identities,
mode and triggers, arm, head/tail/count, metadata count, inactive timer
and WM timer execution boundaries, under original HIF/SER identity.
Do not treat this as physical old-WCID producer exclusion. Actual paired
fixtures preserve the measured wake-owner data; injected nonempty packet
and timer cases exercise original ownership semantics, not invented
physical captures.

Evidence `/home/jan/analysis/mt7925-station-fence-20261210/wow-owner-20261213-768f726d/`,
raw run SHA256 7c3ca1698aceef97d67507b967dcefac28c5850a0cd0319335d8bf38b4e9ee08.


### Deferred wake indications and continuation

The retained packet list is not the complete WoW owner. The firmware
routine e003fd9e records a deferred indication at base 0x02249ea0 +0xaa
(byte 2 of 0x02249f48), with type at +0xab, associated context at +0xae;
e003f746 checks +0xaa even when its packet list is empty, then calls
e003f678 (constructs event 0x5b and publishes via e00850e6) or e0091990.
e0040070 checks the HIF flag and wake reason 0xf, then sets +0xc0
(low byte of 0x02249f60) and stores the original argument at +0xc1;
e003f746 clears +0xc0 and calls e004f3ac with the stored argument.
e003f476 resets both flags at wake arm. Both flags must be zero for
non-WoW idle; they are distinct from the arm flag and packet metadata.
The original disconnected capture includes +0xaa (zero throughout).
The continuation word is taken from the independent original idle SRAM
capture, not fabricated as part of the older physical pair. A live
associated test is staged to observe both fields and retained packets.


### Positive associated retained RX ownership

A leased isolated Asus 2.4 GHz AP and stock Wyse BSS0/WCID1 carried
ordinary UDP and standard magic-packet traffic; two bidirectional pings
passed before the experiment. No host system sleep or direct firmware
writes. Stock GTK suspend, suspend-mode, WoW START, HIF suspend/resume,
GTK resume, suspend-mode resume and WoW STOP all succeeded. The original
RX objects 0x0222ef2c (head) and 0x0222ed88 (tail) remained in the separate
retained list with count and metadata count both 2 across every one of
400 HIF-held views and 80 HIF-resumed views. HIF flag changed from 1 to 0;
WoW retained list did not. After the stock resume sequence including
WoW STOP, all 100 views had zero retained list/metadata, arm clear, mode
and trigger still 0x102. Baseline, ordinary traffic and stock rebind were
idle. Byte 1 of 0x02249f48 changed during the associated WoW phase
(0xff000101), not the separate deferred indication byte 2; both deferred
indication and continuation remained zero in all views. The 710 views
are bracketed (355 pairs); the maximum bracket was below 805 us, not an
atomic firmware stop. Original firmware may release or drop a retained
object during STOP; this capture does not prove delivery of each object.

Positive retention survives ordinary HIF resume; HIF resume cannot be a
global RX retirement fence. Native non-WoW admission already excludes
this configuration and both retained packet owners. All 355 physical
pairs replay the admission predicate, and independent pending tests use
the actual retained head/tail/count/metadata words in idle surroundings.
Both original radios, stock driver and wired management restored; both
leases released. Evidence directory
`/home/jan/analysis/mt7925-station-fence-20261210/wow-associated-20261213-80d5548b/`,
raw run SHA256 13034863b4cbd93e521abd8f4acdb56af5003d32483679bcf3c15dc3d0259915.


### Independent programmable RX and generated TX owners

Original unified CID 0x60 handler e0037634 can install an RX interpreter
whose normal and suspended RX entry paths call e00371ea. e004d3f2 may
allocate and submit a fresh TX object using the original RX object's
station and BSS. Local BSS PM disable does not clear the global program.
Native generic publication therefore reserves CID 0x60 along with CID5
until those independent RX owners have actual native implementations.
The original live command identity, program configuration/extent,
four BSS flags and temporary packet scratch are independently observed
in both directions with HIF/SER and WM timer guards.

The original HIF context +0x64/68/6c completion list is distinct from
its +0x54/58/5c incoming retry list. TX submission precedes tracking
(e009c256..2de); completion removes the object before callbacks execute
(e00875f2/e008751a). The status pump timer at context+0x38 has callback
e008693c. Require its original identity, inactive links and marker,
self-linked completion list and count zero. Stale timer expiry and
interval are not queued work. The native suspend path checks this owner
before and after its existing complete physical transport drain; native
RX-filter configuration is checked before suspend and before reopening
ordinary publication on resume. This is a prerequisite, not exclusion
of a detached callback or all TX producers, or proof of host receipt.

Original archived idle SRAM 02200000.bin SHA256
83879f4f7ecc02ba1ffe3747f64126a56b51acfa9c3af25d966208db485d85b5
supplies the exact original state for the modeled replay. Independent
mutation tests exercise each owner and read/recovery failure. Actual
stock read-only observation captured 40 forward/reverse pairs (80 views,
maximum 566937 ns). Exact identities and all relevant owner fields were
idle in every view; stale timer expiry 0x01da1133 and interval word
0x00ef0000 remained nonzero. No positive occupied generated-TX capture.
All 40 physical pairs replay both owner predicates; independent owner
mutations use the live idle state. Original stock driver and management
restoration verified, Wyse lease released. Raw run SHA256
a86372f69537603ea3bdc73e41100346d64c86d43980d815c14467578dd4af74.
Evidence: `/home/jan/analysis/mt7925-station-fence-20261210/`
`rx-offload-owner-20261213/`, `firmware-tx-dispatch-20261213/` and
`generated-tx-idle-20261213-80d5548b/`.

### WM execution boundary (investigation, not a retirement fence)

The stock firmware dispatch clears PSE interrupt bits before calling command/status pumps, and drains shared CNM work after command handling. Neither an empty queue nor successive ACKs proves the enclosing dispatcher returned. The original WM trace ring has 64 20-byte records: event 0xe02 precedes dispatch and 0xe03 follows a normal return, with matching message ID, argument and original enqueue tick. Its cursor advances before record stores. A separate 200-entry command trace logs event 0x5002 (CID/sequence) and 0x5003 (CID/length, not sequence), with a different tick clock and cursor publication order. Command-handler return precedes shared queue drain. Archival SRAM contains five matched outer pairs and an unmatched 0x64 entry, but no command entry/return pair in the retained command window. Live correlation, coherent record reads, bounded wrap, and recovery epoch validation are required before using this as an execution witness. Even a qualified return is not downstream DMA retirement or future producer exclusion.

Evidence: `/home/jan/analysis/mt7925-station-fence-20261210/wm-execution-boundary-20261213-80d5548b` (manifest SHA256 `f563383528215330905d36a7884a7733bb719363d34088a17fa22a91cfa4dbcd`).

#### Stock execution-trace capture

Four complete stock HIF suspend/resume cycles succeeded, wire sequences
5 through 12, 76 snapshots (49 stable, 27 moving cursor), maximum
2.125 ms per sample. Actual command trace shows CID7/sequence entry
and CID7/length 0x20 return. Overlapping stable outer windows contain
matching 0xe02/0xe03 tuples for message 0x64. The empirical clocks
advance at approximately 32.258 kHz and 1 MHz; ratio 31:1 is consistent
with fourteen fresh type-2 command trace records that contain both
clock readings. Within this capture, seven unique candidate correlations
(four suspend, three resume) place enclosing return 3060–3412 us after
handler return. The last resume's outer return remains the newest
reserved slot; it lacks a subsequent publication witness. This is not
evidence that suspension prevents dispatcher return. Stable cursors
alone do not establish atomicity or exclude a complete wrap. The clock
model is empirical and not yet a native invariant. No producer-exclusion
or WCID reuse authority is derived from these observations.

Raw run SHA256 b842cf21a0fb870afcc4cc1c1a2c741978219739819fac5d42d958acabec9b75.
Evidence: `/home/jan/analysis/mt7925-station-fence-20261210/wm-trace-stock-20261213-80d5548b/`,
manifest a75fc0965ccf1dc4b2104a42202d5832208d89ffea1942b34f5913b4009811f5.
Stock radio and wired management restoration independently verified.

The typed HIF owner now retains the original accepted host transaction
ticket and physical MCU event admission together with its confirmed
direction. This is necessary to correlate an actual command sequence
and original receive time with firmware execution records. Sequence
wrap does not duplicate host tickets; definite nonpublication retains
the prior confirmed receipt, whereas ambiguous failure discards it.
The result receipt is not a dispatcher return or retirement fence.


#### Diagnostic execution-return observer

A second stock capture exercised six complete HIF cycles and six
read-only markers, across sequence 15 to 1. It retained 242 full
windows (185 stable), 520 lightweight physical clock samples, twelve
empirical correlations, and ten ratio-independent later-return
candidates. The latter use an ordered inner-clock then outer-clock
read after the command return, not a conversion between counters.
Six resumed and three original-policy suspended cases are projected
into the diagnostic observer tests using actual retained records.
The projections do not constitute new physical witnesses.

The observer predicts the next unique ticket under the original
exclusive command owner and requires its accepted HIF receipt.
Identity checks use 24 original live register words, confirmed in
80 independent stock views. The ROM table CPU address 0x00828518
read zero through PCI L2 remap in every view; its archived ROM
value is not a runtime readback invariant. Clock freshness is bounded
by host elapsed time and modular half-range, with independent
inner and outer clocks. Scans double-read each record, exclude the
outer writer's newest reserved slot and compare cursor and an older
committed anchor. Admission, read or recovery failure invalidates
the observer. The caller must also bracket each scan with the
original control transaction's latched recovery check.

This is diagnostic only: the shared outer trace writer is not
universally proven serialized (ROM queue insertion and drain also
call it, without interrupt exclusion inside the writer). Equal
cursor and anchor checks do not prove general nested-writer
atomicity. Neither the return observer nor an idle queue authorizes
WCID reuse, downstream delivery retirement, or future producer
exclusion.

Evidence:
`/home/jan/analysis/mt7925-station-fence-20261210/wm-trace-causal-20261213-80d5548b/`
(manifest 9e15c037b1e517c8982b8cec086e56493410ece7c83bcb27e48b00fcf552ac6a),
`native-trace-identity-20261213-80d5548b/`
(manifest 0ea0ce6b6b1c8a9cf2038aa0ad4b7650c8259fc7486d021127523f4c8e5724cb).
Stock driver and wired management restored; lease released.


#### Original RTOS receive-wait boundary

The original WIFI task can be observed at the top-level message
receive independently of shared trace writer serialization.
Task descriptor 0x02209ed0 identifies TCB 0x022022d0 and queue
0x022023a0. The original infinite queue receive at 0x0080904e
links the TCB event item into queue+0x24 and state item into the
indefinite scheduler list 0x02208524. Its blocking ecall at
0x00809170 saves a real 0x80-byte trap frame (MEPC +0, RA +4,
mstatus +0x74). The two original caller frames put return PCs
0x00820402 at saved SP+0xcc and 0x0090d830 at +0xfc. The latter is
the top-level WIFI receive call, not a nested queue wait.

Derive the allocated TCB and queue from the original live task
descriptor (name/queue-name, priority 6, geometry 64 x 4 and 4096-byte
stack). ROM 0x0080ab8a allocates the stack and 0x68-byte TCB,
0x00808be4 allocates the 0x50-byte queue header plus inline items.
Validate the original stack bounds/aligned top and non-overlapping
SRAM extents, queue capacity/item size and storage extent; do not
assume fixed heap addresses across valid boots. Require both
scheduler-current and trap-owner TCBs agreeing and not WIFI, zero
IRQ nesting, reciprocal receive waiter links and empty queue.
Walk the actual original indefinite scheduler state list from
both endpoints, bounded by the live task count and physical TCB
extent. Validate reciprocal links, item owner/container, count
and membership of the WIFI item. ROM 0x0080897a/90 attaches links;
0x008089be detaches before clearing the container. A stale
container field is insufficient. Verify exact saved SP/frame,
original WM dispatcher identity/idle through the shared observer,
and stable allocated geometry in forward/reverse order. A stale saved PC or a detached/ready
task cannot qualify. Original recovery guards and latched recovery
authority remain required.

Stock physical qualification: baseline 80 pairs (148/160 individual
views linked to the original receive wait); corrected six HIF
cycles (three full power, three original sleep policy), all
accepted, 330 paired views, 239 confirmed. Held 109/180, resumed
110/120, baseline/restored 20/30. Each of the twelve HIF results
has a subsequent paired top-level receive confirmation; first
confirmed brackets end 2.556–6.735 ms after ACK, maximum bracket
2.408 ms. IRQ nesting is dynamic, not identity. Eight views
occurred during nesting=1; active task and pending work remain
distinct from a receive wait. Original stock restoration passed
and leases released. Evidence in
`/home/jan/analysis/mt7925-station-fence-20261210/wifi-queue-hif-qualified-20261213-80d5548b/`
and sibling `native-trace-observer-20261213-80d5548b/`.
Raw SHA256 a3f2922e15b155a43a1053cdd3b4910845d626dd374ba9adb3049272be0380a2.

Native HIF qualification now observes this task boundary after
accepted suspend and the existing owner/transport checks, before
IRQ/DMA mutation, and after resume before ordinary publication.
It is a point execution witness only, not a global or per-peer
producer exclusion proof. The MCU can wake the task after the
observation; retained DMA and independently executing/deferred
producers still need their own retirement authority. Native system
sleep admission is not enabled by this change.


Further physical qualification (six stock HIF cycles, three full
power and three original sleep policy): all 660 views matched
the original dynamic task/queue geometry, live ROM timer
dispatcher 0x02208864 = 0x0080f12e, shared WM backing timer owner
0x02230e9c = 0x022038c0, callback 0xe0028c66 and original WM message1
dispatch identity. Of 330 pairs, 234 confirmed the stronger
allocated-geometry and reciprocal state-list predicate
(held 103/180, resumed 110/120, baseline/restored 21/30).
All twelve HIF results followed by confirmation (2.800–7.617 ms);
maximum bracket 2.852 ms. Raw SHA256
ebe494c23ffe84ca87156ba86d7a7e5f9e116f3bc77bc4bb8f1f21e9054347c1,
evidence `/home/jan/analysis/mt7925-station-fence-20261210/rom-timer-owner-20261213-80d5548b/`.
Stock policy/driver/management restored and lease released.

The independent ROM delta-timer list at 0x02209fd4 contained the
original singleton WM backing object in 370 coherent armed views;
191 canceled, 48 expired detached, 51 changing. All 103 qualifying
held pairs had that shared timer armed in both views. It is
legitimate while HIF is held; do not require global ROM timer
emptiness. Original dispatcher 0x0080f12e sets its own executing
flag byte 0x0220876c, detaches the expired object before invoking
its callback, and clears the flag only after callbacks. Callback
0xe0028c66 posts original WM message 1 through 0x0090e15e and
0x0082031c, which uses ordinary or ISR queue-send according to
context. The ROM execution flag was zero throughout the physical
capture; the WM flag was active in six views. No independent
peer-specific callback or permanent exclusion is inferred from
this observation. Per-peer cleanup and downstream joins remain
separate.

### HIF-held event processing and retirement receipt

Code checkpoint `084853c8ada9190a48a26b612debae6e68086b96` separates
qualified HIF hold from physical IRQ/DMA suspension. The borrowed
event window is derived from the exact PM and HIF owners, accepted
result, epoch, idle session, open original mailbox and live DMA.
Ordinary MCU/TX publication remains closed. The existing finite-prefix
join consumes both RX streams and the original mailbox under its
existing locks; it checks the window before taking prefixes, before
mailbox retirement and before minting the joined receipt. A lost
dequeued event faults the session and closes the mailbox, so a retry
cannot certify a dropped event. TX idle checks distinguish open and
paused queues and include both descriptors and token ownership.
Partial or ambiguous resume cannot admit an event window.

All 111 focused tests (ten suites) and strict all-target/all-feature
Clippy passed on the code checkpoint. Exact native Kbuild/modpost passed,
all 44 input ABI checks passed, and the final linked ELF covered 2852
functions with a 2040-byte maximum stack frame (2048-byte limit).
Module SHA256 f602c1a8193475676a3619f6e70a5417e343eb7b015d398c8ed95f83425be0d1.
Receipt directory:
`/home/jan/build/wireless-redox/quality/mt7925-control-event-window-20261213-d86ba971/`.
This closes the software event-processing admission gap, not physical
producer exclusion or WCID reuse authority. The next stock capture
observes actual infrastructure peer mapping, TDLS list/slot ownership
and independent high-PID allocation before and after association
removal. Read-only paired 568-word sampler, stock module build and
synthetic analyzer cases are prepared in
`/home/jan/analysis/mt7925-station-fence-20261210/feature-retirement-stock-20261213-d86ba971/`.
Preparation manifest e386221e9d2603a021f2f492f5758dafb6bdbd0cebc4628db24b81113e4ee595.
Physical capture requires local Asus sudo and both radio leases.
