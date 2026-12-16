#!/usr/bin/env bash
# Disposable TPM 2.0 and credential store for the Linux wrapper integration test.
set -euo pipefail
command -v swtpm_ioctl >/dev/null || { echo "Install swtpm-tools to stop the test TPM" >&2; exit 1; }
work=$(mktemp -d)
chip=
ready=0
cleanup() {
    if [[ -n "$chip" ]]; then
        # Some distributions restrict signals to swtpm. Use its control channel
        # only after this child has started successfully and while it is alive.
        if ! kill "$chip" 2>/dev/null && kill -0 "$chip" 2>/dev/null; then
            if [[ -f "$work/pid" && $(<"$work/pid") == "$chip" ]]; then
                timeout 5 swtpm_ioctl --tcp 127.0.0.1:2322 -s || true
            fi
        fi
        for _ in {1..50}; do
            kill -0 "$chip" 2>/dev/null || break
            sleep 0.1
        done
        if kill -0 "$chip" 2>/dev/null; then
            echo "Could not stop the disposable TPM (PID $chip)" >&2
            exit 1
        fi
        wait "$chip" 2>/dev/null || true
    fi
    rm -rf -- "${work:?}"
}
trap cleanup EXIT
export VAULT_TEST_CREDENTIALS="$work/credentials"
swtpm socket --tpm2 --pid "file=$work/pid" --tpmstate "dir=$work" \
    --ctrl type=tcp,port=2322,bindaddr=127.0.0.1 \
    --server type=tcp,port=2321,bindaddr=127.0.0.1 \
    --flags not-need-init,startup-clear &
chip=$!
for _ in {1..50}; do
    kill -0 "$chip"
    if [[ -f "$work/pid" && $(<"$work/pid") == "$chip" ]] &&
        tpm2_getrandom -T swtpm:host=127.0.0.1,port=2321 1 >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.1
done
[[ $ready == 1 ]] || { echo "Test TPM did not start" >&2; exit 1; }
kill -0 "$chip"
cargo test --locked -p vault-platform --features linux-tpm --lib \
    secret_store::linux_tpm::tests::simulated_chip_round_trip -- --ignored --exact
cargo test --locked -p vault-platform --features linux-tpm --lib \
    quick_unlock::linux::tests::simulated_chip_pin_unlock_and_fresh_verification -- --ignored --exact
