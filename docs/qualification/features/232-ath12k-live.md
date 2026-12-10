# Broadcast TID-to-link mapping — native owner qualification

The stock 067 and WBE 1.4 command and event recovery and the initial shared
TTLM projection are recorded in [the implementation evidence](232-ath12k-implementation.md).
This document tracks the additional native transaction-ownership boundary.

## Host ownership

The AP owner needs one persistent slot per original AP incarnation. It is
not valid to borrow the original beacon/request buffer or a temporary
topology enumeration across a firmware send or a timer callback.
The slot retains a bounded copy of the exact route inventory, beacon time,
and up to two validated advertisement elements. It publishes only the exact
preview under its original shared authority revision.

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

The concrete AP frontend must serialize CE doorbell publication with
shared intent publication, and must independently qualify the exact firmware
schema, timer clocks/tokens, link inventory, beacon/RNR coherence and
TX/BA/RF gating. A timer-complete slot is not a hardware acknowledgement.
The live MLO frontend and physical acceptance remain under #419, dependent
on #232 and #311. No native firmware transmission or hardware acceptance
is claimed by this host-side change.
