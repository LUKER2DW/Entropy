#!/usr/bin/env bash
# Disposable TPM 2.0 and credential store for the Linux wrapper integration test.
set -euo pipefail
work=$(mktemp -d)
chip=
cleanup() {
    if [[ -n "$chip" ]]; then
        kill "$chip" 2>/dev/null || true
        wait "$chip" 2>/dev/null || true
    fi
    rm -rf -- "${work:?}"
}
trap cleanup EXIT
export VAULT_TEST_CREDENTIALS="$work/credentials"
swtpm socket --tpm2 --tpmstate "dir=$work" \
    --ctrl type=tcp,port=2322,bindaddr=127.0.0.1 \
    --server type=tcp,port=2321,bindaddr=127.0.0.1 \
    --flags not-need-init,startup-clear &
chip=$!
for _ in {1..50}; do
    kill -0 "$chip"
    if tpm2_getrandom -T swtpm:host=127.0.0.1,port=2321 1 >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done
kill -0 "$chip"
cargo test --locked -p vault-platform --features linux-tpm --lib \
    secret_store::linux_tpm::tests::simulated_chip_round_trip -- --ignored --exact
cargo test --locked -p vault-platform --features linux-tpm --lib \
    quick_unlock::linux::tests::simulated_chip_pin_unlock_and_fresh_verification -- --ignored --exact
