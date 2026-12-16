#!/usr/bin/env bash
# Exercise each linker check on a disposable executable, without running it.
set -euo pipefail
cd "$(dirname "$0")/.."
stage=$(mktemp -d)
trap 'rm -rf -- "${stage:?}"' EXIT
check=apps/desktop/linux/check-elf.sh
printf 'int main(void) { return 0; }\n' > "$stage/test.c"
build() {
    cc "$stage/test.c" -o "$stage/test" -fPIE -pie -Wl,-z,now,-z,relro,-z,noexecstack "$@"
}
refuse() {
    if bash "$check" "$stage/test" 2>"$stage/reason"; then
        echo "Unexpectedly accepted $1" >&2
        exit 1
    fi
    grep -q 'Refusing an unhardened program' "$stage/reason"
}
build
bash "$check" "$stage/test"
printf 'VAULT_TEST_CREDENTIALS' >> "$stage/test"
refuse "test credential store"
for option in -no-pie -Wl,-z,lazy -Wl,-z,norelro -Wl,-z,execstack -Wl,-rpath,/tmp; do
    build "$option"
    refuse "$option"
done
echo "Verified ELF packaging checks."
