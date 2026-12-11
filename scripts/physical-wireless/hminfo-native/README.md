# Disconnected native HMLO diagnostic qualification

This is the exact isolated physical qualification patch and runner,
not a new automatic production command. Apply native-probe.patch in a
disposable worktree at the recorded base 0d0eb52d567fbc31b866dd24c3621afce084d953.
Use the normal prepared Wyse kernel ABI and managed sccache Kbuild
procedure, with external MO output and check-stack.sh 2048. No normal
transmit permission or installation record should exist.

The only invocation is a fixed batch at the original native initial
hook, after firmware boot/receive-only setup and before wiphy
publication. A physical firmware reset excludes earlier device
producers; no other event-7 diagnostic producer exists in the fresh
epoch's host command path. The eight distinct wire sequences are
independently checked; any rejected/ambiguous reply stops the run.
Do not reuse this as an arbitrary live or repeated polling interface.

Use the existing exclusive campaign Wyse hardware lease and
hardware-run to invoke physical.sh REPO BASIS SCRATCH MODULE.
The runner consumes the qualified one-shot native boot, exercises two
PCI bind/reset and unbind cycles, then restores stock. Decode the
original captured physical-bind.log using
`uv run --no-project python decode-native.py SCRATCH`.
This retains all raw packets and host sequence evidence. It does not
claim associated operation or a BSS/link producer fence.
