# MT7925 TWT production integration (#342)

This checkpoint implements the command-session integration of the
software agreement owner from #340. Actual native association, RF
transmission and service-window qualification remain gated by #312.
No TWT capability is advertised and no autonomous RF path is enabled.

## Original MCU owner

The existing serialized session sends the prepared 36-byte agreement
record using unified command 0x14, with the unified-result event and
returned command ID matched by the original transport. The actual
physical doorbell executes under the existing station operation
serialization and rechecks the exact shared TWT action, peer activation,
parent activation and acknowledged BSS revision. RX does not require the
station operation lock; the registry lock is released before waiting.

A matching ACK is returned as an Acknowledged receipt, not Applied.
The same shared authority is marked uncertain for every possibly
published outcome, including a nonzero status, timeout and successful ACK.
The ticket remains retained until independent definitive installation or
cleanup evidence, preventing duplicate submission and premature slot
reuse. A definite prepublication failure leaves the action available for
retry by its original owner. No peer-wide teardown or reset is implied
by the table-entry delete result.

The MAC-info query (0x1a) is bound to the exact active station interface,
its activation and acknowledged BSS revision. The original owner must
supply an independently established hardware-BSSID mapping; this is not
inferred from a recycled WCID. The query requires a matching event ID,
sequence, device epoch and hardware-BSSID selector, and checks the radio
selector when explicitly configured. The concrete Port adapter checks
identity at entry, doorbell and response. The full raw 64-bit counter
does not by itself establish a shared clock incarnation, valid service
window or actual RF wake.

## Tests

Managed nightly-2026-12-03 test `-p wireless-mt7925 --test twt_dialog`:
16 passed. The new fixtures execute the original SessionTransport and
DmaLink with independent MCU response bytes and a simulated ring backend:
stale epoch, wrong event/sequence, unsolicited event, wrong hardware
selector or radio, closed interface, foreign session, guarded rejection,
matching ACK, duplicate submission, nonzero status, and timeout.
They check the actual published command bytes and preserved agreement
ownership. No physical firmware response is inferred from these fixtures.

## Remaining physical gates

Qualify actual MAC-info query response and hardware-BSSID mapping on
the target firmware; correlate raw TSF with the exact clock incarnation.
Connect original TWT action TX/RX and peer/PMF validation to the shared
authority. Prove actual agreement installation, service-window timing
and wake behavior, pause/resume, teardown scope, and old-event drainage.
The positive transmit/association and data prerequisites #360/#361/#312
must remain intact. Do not mark the task published on the strength of
the software checkpoint or a raw TSF response alone.
