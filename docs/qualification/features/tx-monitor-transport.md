# TX-monitor HTT publication

Issue #447 binds the original exclusive TX-monitor ring inventory (#445) to the
acknowledged WMI/HTT runtime radio. The caller retains its physical DMA owner
(#446) and primes the source before setup. A boot cannot replace its original
inventory. The four immutable payloads are all encoded from that inventory.

Initialization publishes source, destination, then the explicit disabled filter.
Only after those publications can metadata-only power evidence be enabled or
disabled. Each command reserves the original HTC endpoint, maps outside the
ingress lock and uses the existing CE reservation/validation/commit path. A
failed mapping or CE write retains the reservation or cancels it through the
same owner; it never advances setup. Pending commands do not monopolize the
global control lane. Unsolicited inbound events remain admitted. A fault blocks
publication, but the original pending reservation can still be cancelled.

The progress receipt identifies the last CE-published filter and the exact boot
and control sequence. It is not firmware acknowledgement or DMA quiescence.
A filter disable cannot release the original DMA owner. Physical capture and
the status extent convention require qualification on actual firmware/hardware.
