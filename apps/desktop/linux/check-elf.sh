#!/usr/bin/env bash
# Check the stripped desktop and MCP before packaging. LLVM may report
# zero alignment for GNU_STACK. Only the segment permissions matter.
set -euo pipefail
export LC_ALL=C
program=${1:?expected a program}
elf=$(readelf -W -l -d "$program")
if grep -aq 'VAULT_TEST_CREDENTIALS' "$program" ||
    ! grep -q 'GNU_RELRO' <<< "$elf" ||
    ! grep -Eq 'GNU_STACK .* RW +[[:xdigit:]x]+ *$' <<< "$elf" ||
    ! grep -Eq 'FLAGS_1.*PIE' <<< "$elf" ||
    ! grep -Eq 'BIND_NOW|FLAGS_1.*NOW' <<< "$elf" ||
    grep -Eq 'LOAD .*W.*E |\((RPATH|RUNPATH|TEXTREL)\)' <<< "$elf"; then
    echo "Refusing an unhardened program: $program" >&2
    exit 1
fi
