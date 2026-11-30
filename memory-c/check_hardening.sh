#!/usr/bin/env bash
# Report which exploit mitigations a binary was built with (a mini "checksec").
# Usage: ./check_hardening.sh <binary>
set -euo pipefail
bin="$1"
hdr=$(readelf -h "$bin"); seg=$(readelf -lW "$bin"); dyn=$(readelf -dW "$bin" 2>/dev/null || true)
syms=$(readelf -sW --dyn-syms "$bin" 2>/dev/null || true)
yn() { if eval "$1"; then echo "yes"; else echo "NO"; fi; }
printf "%-34s %s\n" "Binary:" "$bin"
printf "%-34s %s\n" "PIE (ASLR for the program itself):" "$(yn 'grep -q "DYN" <<<"$hdr"')"
printf "%-34s %s\n" "NX (non-executable stack):" "$(yn '! grep -q "GNU_STACK.*RWE" <<<"$seg"')"
printf "%-34s %s\n" "Stack canary:" "$(yn 'grep -q "__stack_chk_fail" <<<"$syms"')"
printf "%-34s %s\n" "FORTIFY_SOURCE (_chk functions):" "$(yn 'grep -q "_chk@" <<<"$syms"')"
printf "%-34s %s\n" "RELRO:" "$(yn 'grep -q "GNU_RELRO" <<<"$seg"')"
printf "%-34s %s\n" "Full RELRO (BIND_NOW):" "$(yn 'grep -qE "BIND_NOW|FLAGS.*NOW" <<<"$dyn"')"
