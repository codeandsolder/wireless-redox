# Broadcast TID-to-link mapping — native owner qualification

The stock 067 and WBE 1.4 command and event recovery and the initial shared
TTLM projection are recorded in [the implementation evidence](232-ath12k-implementation.md).
This document tracks the additional native transaction-ownership boundary.

## Host ownership

The AP owner needs one persistent slot per original AP incarnation. It is
not valid to borrow the original beacon/request buffer or a temporary
topology enumeration across a firmware send or a timer callback.
The slot retains bounded original VIF/switch-token keys, beacon time, up to
two validated advertisement elements, the authoritative projected snapshot,
and the exact encoded command bytes. It publishes only the exact preview
under its original shared authority revision. The full route clock and link
proof is checked during reservation; callbacks need not reconstruct it.

A successful reservation returns the command length and an opaque ticket
containing the original target, shared revision and non-repeating slot
sequence. The original owner must carry that ticket with the mapped send
token, qualified clock callbacks, and event ingress. Publication, expiry,
switch, abandonment, and fence receipts must identify the active ticket.
An old receipt cannot release or modify a new reservation even if the
numeric VDEV, command bytes and shared revision are identical. A potentially
published but failed operation retains its ticket until the original
transport/event route is actually fenced. Abandonment is not retirement.

## Native integration boundary

At the original ordered WMI ingress, resolve the exact original
boot/radio/VIF incarnation and retain the reservation ticket; do not
reconstruct a ticket in deferred work from a numeric VDEV. The firmware
event has no transaction serial, and its duration-expiry report has no
timestamp. The ticket is host correlation, not evidence that a late
physical event belongs to a fresh request. The transport must fence the
original command/event stream before reusing a slot.

The publication guard validates the actual mapped payload, original command
route and unchanged authority preview before the CE doorbell. The same
exclusive guard retains the authority and slot through publication; dropping
it does not commit intent or establish a fence. The concrete AP frontend
must independently qualify the exact firmware
schema, timer clocks/tokens, link inventory, beacon/RNR coherence and
TX/BA/RF gating. A timer-complete slot is not a hardware acknowledgement.
The live MLO frontend and physical acceptance remain under #419, dependent
on #232 and #311. No native firmware transmission or hardware acceptance
is claimed by this host-side change.

## Host validation

Pinned nightly-2026-12-03, managed sccache: all 16 focused broadcast TTLM
behavioral tests and strict Clippy (`-D warnings`) pass. Coverage includes
identical-command slot reuse with stale callbacks, dropped request buffers,
raw ingress on distinct original VIFs sharing a numeric VDEV, explicit
expiry attribution, and rejected changed/truncated mapped payloads.

Native ARM64 qualification: prepared Linux 6.18.64 Kbuild, managed sccache,
`KRUSTFLAGS=-Zemit-stack-sizes`. Original reservation frame measured 2096 B;
separating persistent installation from the preview frame reduced it to 1856 B
(installation 256 B, publication preview 1760 B, advance 1264 B, observe 688 B).
All 786 emitted ath12k object frames are at or below `CONFIG_FRAME_WARN=2048`.
Object SHA-256: `18c676e83c2abc5f9aa8cb1c890edca5a4451376184e0515eae15e98aef73df7`
for source revision `678bf264c79461336d8e5364a19dd2f09cfefd1f`.
This is a compiler-frame check, not a measured runtime call-chain high-water mark.
