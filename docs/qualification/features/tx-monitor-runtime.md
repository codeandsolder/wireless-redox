# Original HIF TX-monitor diagnostic runtime (#448)

## Composition

The original HIF Datapath owns the one finite diagnostic session until
the real physical group fence. Ordinary startup does not allocate or
enable TX-monitor rings. An explicit diagnostic request allocates all
CPU evidence storage before arming the independent original coherent
ring pair and seeded DMA page pool (#446). The CE fixed allocation
extents and validated UMAC/LMAC/idle/REO-lookup extents are retained as
metadata before any owner moves. Each radio's original SPT DMA views
include the local and partner RX table mappings in that radio's own
address space. These immutable startup allocation extents supplement
the hardware witness preflight; Linux's original per-device DMA
allocator remains responsible for disjoint live dynamic DMA mappings.

The session advances under the existing HIF process mutex. Binding
retains a successful prefix, priming uses actual owner debt, and the
original typed HTC transaction (#447) publishes source, destination,
initial disabled, then metadata-only filter. Each pending mapped or
unmapped reservation has one retained owner. A definite CE write failure
preserves the command; stop cancels an unpublished enable or setup,
but publishes initial disable if destination setup already reached CE.
An observed active filter is disabled through the same transaction.
There is no second control lane, IRQ registration or polling worker.
Each step handles at most 32 descriptors/initial buffer posts; the
capture's explicit record budget includes loss descriptors. Reaching
the budget or encountering a DMA poll fault requests stop. A diagnostic
source is never replenished after its first real poll.

The original HIF close excludes producers, drain uses exact Quiesced,
and release uses GroupDrained. A stopped host intent does not imply
firmware acknowledgement, actual filter application or DMA quiescence.
Unresolved status/packet buffers are retained through the physical
group fence, including a partial binding, abandoned setup or fault.

## Actual router interface

With CONFIG_DEBUG_FS, each original WLFW registration retains two
root-only files independently of its HIF Arc. They close writes before
recovery and are removed before HIF release. They create no new
hardware resources until an explicit start request. The directory
identifies the exact boot:

    /sys/kernel/debug/wireless-redox-tx-monitor-DEVICE-GENERATION/

On an exclusively leased, operational native radio, select that
directory for the physical boot under qualification. For example:

    cd /sys/kernel/debug/wireless-redox-tx-monitor-DEVICE-GENERATION
    cat control
    printf 'start 256 512 64\n' > control
    printf 'step\n' > control
    cat control

Repeat bounded step calls until last=capture (the first actual poll
after power-filter CE publication). Drive the intended controlled
traffic under the physical qualification plan. Continue step calls
with a suitable interval until the record budget is reached, or
request stop:

    printf 'stop\n' > control
    cat control

Repeat stop/step as required until stopped=1. A CE busy or fault does
not destroy the retained owner. Collect the completed evidence before
releasing/restarting the boot:

    cat records_hex > /tmp/tx-monitor-DEVICE-GENERATION.hex

No default capture, no background polling loop. The caller determines
when to step or stop; zero observations or exhausted source buffers
are not proof of any hardware extent. The binary records (hex encoded
by debugfs) each contain an immutable 64-byte versioned header, boot
identity, exact power-filter CE publication sequence, monotonic CPU
observation time, zero-based capture index, payload length, original
16-byte destination descriptor, and for status buffers the complete
original 2048-byte initialized DMA mapping. Loss records have no payload.
The capture sequence verifier rejects mixed boots/publications,
reversed host time, missing/repeated indices and malformed framing.
Host time and CE sequence are evidence of observation and publication,
not proof that the firmware already applied the filter.

On the analysis host, with the managed pinned Rust toolchain:

    cargo +nightly run --locked -p wireless-ath12k --example tx_monitor_capture -- --hex CAPTURE.hex

The tool reports both inclusive byte and inclusive dword candidates,
modified-byte lower bounds, original termination reasons, framing and
known-length errors, unknown records and unexpected packet references.
It does not choose an extent convention, claim RF calibration, or
fabricate packet ownership.

## Physical acceptance

Requires the actual native runtime on both physical Wave7 radios and
exclusive lease. Use controlled distinct lengths/termination reasons,
preserve original boot and firmware identities, record status before
and after stop, and retain exact capture hashes. Compare candidates
with the stock header/host contradiction recorded in #445 and #446.
No ordinary AP session was interrupted for software qualification.
