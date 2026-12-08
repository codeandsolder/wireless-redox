#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Behavioral checks for the pinned x86 objtool Rust noreturn/IBT correction.
# The inputs are real relocatable ELF objects, never loaded as kernel modules.
set -euo pipefail
[[ $# == 2 ]] || { echo "usage: $0 PATCHED_OBJTOOL SCRATCH_ROOT" >&2; exit 2; }
objtool=$(realpath -e -- "$1")
root=$(realpath -e -- "$2")
compiler=/usr/local/libexec/sccache-strict-wrappers/clang
[[ -x $objtool && -x $compiler && -d $root ]]
scratch=$(mktemp -d "$root/objtool-test.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"

cat > metadata.S <<'ASM'
.text
.globl direct_only
.type direct_only,@function
direct_only:
 ret
.size direct_only, .-direct_only
.section .stack_sizes,"",@progbits
.quad direct_only
.uleb128 0
.section .data,"aw",@progbits
.quad direct_only
.section .note.GNU-stack,"",@progbits
ASM
"$compiler" -c metadata.S -o metadata.o
llvm-objcopy --remove-section=.data metadata.o metadata-only.o
# Clang does not permit allocating .stack_sizes in assembly. Construct a
# malformed allocated section in a separate ELF negative control.
llvm-objcopy --set-section-flags=.stack_sizes=alloc,contents,data metadata-only.o allocated.o

"$objtool" --ibt --link --module --Werror metadata-only.o > metadata-only.log 2>&1 ||
    { cat metadata-only.log >&2; exit 1; }
if "$objtool" --ibt --link --module --Werror metadata.o > metadata.log 2>&1; then
    echo "Real indirect branch target escaped validation" >&2
    exit 1
fi
rg -q '\.data\+0x0: data relocation to !ENDBR: direct_only\+0x0' metadata.log
if rg -q '\.stack_sizes\+' metadata.log; then exit 1; fi
if "$objtool" --ibt --link --module --Werror allocated.o > allocated.log 2>&1; then
    echo "Allocated stack section escaped validation" >&2
    exit 1
fi
rg -q '\.stack_sizes\+0x0: data relocation to !ENDBR: direct_only\+0x0' allocated.log

cat > calls.S <<'ASM'
.text
.macro call_next name, target
.globl \name
.type \name,@function
\name:
 push %rbp
 mov %rsp,%rbp
 call \target
.size \name, .-\name
.endm
/* Exact representative v0 symbols from the pinned Rust core. */
call_next div_zero, _RNvNtNtCsdVypMZsLRAh_4core9panicking11panic_const23panic_const_div_by_zero
call_next rem_zero, _RNvNtNtCsdVypMZsLRAh_4core9panicking11panic_const23panic_const_rem_by_zero
call_next overflow, _RNvNtNtCsdVypMZsLRAh_4core9panicking11panic_const24panic_const_add_overflow
call_next copy_length, _RNvNvNtCsdVypMZsLRAh_4core5slice20copy_from_slice_impl17len_mismatch_fail
call_next sort_order, _RNvNtNtNtNtCsdVypMZsLRAh_4core5slice4sort6shared9smallsort22panic_on_ord_violation
#ifdef INVALID_CALLS
call_next bad_length, _RNvNtNtCsdVypMZsLRAh_4core9panicking11panic_const22panic_const_div_by_zero
call_next returning, real_returning_function
#endif
.globl next_function
.type next_function,@function
next_function:
 ret
.size next_function, .-next_function
.section .note.GNU-stack,"",@progbits
ASM
"$compiler" -c calls.S -o calls.o
"$objtool" --stackval --link --module --Werror calls.o > calls.log 2>&1 ||
    { cat calls.log >&2; exit 1; }
"$compiler" -DINVALID_CALLS -c calls.S -o invalid-calls.o
if "$objtool" --stackval --link --module --Werror invalid-calls.o > invalid-calls.log 2>&1; then
    echo "Returning-function fall-through escaped validation" >&2
    exit 1
fi
rg -Fq 'bad_length() falls through to next function returning()' invalid-calls.log
rg -Fq 'returning() falls through to next function next_function()' invalid-calls.log
[[ $(rg -c 'objtool:.*falls through to next function' invalid-calls.log) == 2 ]]
printf 'OBJTOOL RUST NORETURN AND IBT BEHAVIOR PASS\n'
