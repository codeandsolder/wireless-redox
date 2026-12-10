# Native CNM retirement qualification

Apply native-probe.patch to a disposable worktree at the exact base
3601b3c4c56c6b96aa769afb3b3883fb6344ec84. Build the instrumented module
against the pinned Wyse 6.18.64 native kernel, using the managed compiler
wrapper and the production ABI and 2048-byte stack checks. The patch is
laboratory instrumentation, not production behavior.

Under an exclusive campaign hardware lease, run physical.sh with the
worktree, qualification basis, evidence directory and module path as
arguments. It verifies stock, boots native, exercises two bind/retire
lifetimes and restores/verifies stock on exit. To reproduce the separate
passive-scan stress experiment, replace only the final exercise action
with scan in a disposable copy of the runner.

Decode the unmodified exercise capture with
uv run --no-project python decode-native.py PATH/physical-bind.log OUT.
The decoder deliberately expects the three lifecycle observations in
each device epoch; the scan variant adds observations and must be
analyzed separately. The fixtures preserve actual event payloads and
receipt fields, and exact length-prefixed diagnostic replies.

The private BSS and alias stay reserved until whole-device retirement.
Neither successful removal nor absence of subsequent notifications is
proof of physical producer exclusion. Do not use this experiment to
authorize WCID/BSS reuse or RF policy.
