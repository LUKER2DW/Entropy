# Tests that matter

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


- `crates/backup/src/tests.rs` and `installers.rs` cover destination checks, names-only inventories,
  unsupported packages, changed bytes, cancellation and a simulated installer queue. See
  [backup.md](backup.md) for the optional real engine test with a disposable vault. The
  `backup_selection_is_separate` desktop test checks selections, modal gating and password clearing.
- `crates/core/tests/format_v*.rs` — known-answer tests: each committed fixture in
  `crates/core/tests/fixtures/` must keep opening forever. Never regenerate an old fixture.
- Website icons: the v15 fixture checks the sealed table, `crates/core/tests/sync.rs` checks
  bounded convergence across three devices, and the desktop and phone flows display an
  icon brought by sync. `vault_platform::website_icons` tests cover the local fallback.
- `crates/core/tests/vault.rs`, `robustness.rs` — tampering, swapping, rollback, downgrade,
  malformed input. `sync.rs` covers the merge, including separate fields, conflicting values,
  and three devices with different merge orders and a reload between copies.
  `hostile_copies.rs` — copies a hostile sync place could hand over (every byte altered,
  every length cut, garbage, another vault's, rollbacks, forks, another device's name), each
  refused with the vault left exactly as it was; `recovery_parts.rs` — the kit's three parts;
  `renew.rs` — a renewed vault key, what older copies open afterwards and other devices
  taking the new key.
- `crates/platform/src/sync/hostile.rs`, `crates/platform/tests/hostile_sync.rs` — the HTTP
  targets against a hostile server written in the test (lies, redirects, answers that never
  end, WebDAV listings that disagree, writes that fail half-way) and rounds against lying
  places; `apps/cli/tests/cli.rs` — the whole round through `vault sync` against a hostile
  folder, a tampered `vault-server` store and a lying server, the vault file compared byte for
  byte (SYNC.md §9, THREAT_MODEL §2.1).
- `apps/desktop/src/tests.rs` — the whole app flow headless (onboarding, unlock, items, cards,
  folders, history, health, generator, import, export, kit, second vault). Slow work runs inline
  there (`Runner::Inline`); dialogs and network are skipped. The desktop and phone tests use
  a per-thread test clipboard so copying and clearing do not touch the session clipboard.
- `apps/desktop/tests/secret_field.rs` clicks the shared masked and revealed secret field
  using the desktop and phone metrics. Run the loopback test with
  `cargo test -p vault-platform --test site_certificate -- --ignored` where OpenSSL is available.
- `apps/desktop/tests/linux_browser.rs` — a sealed request and bound reply through the actual
  Linux native host for Chromium and Firefox invocations. See [LINUX.md](../LINUX.md) for
  the Linux CI checks and `tools/test-linux-tpm.sh` for the isolated swtpm test.
- `apps/desktop/tests/linux_extension.rs` — optional Chrome for Testing with a disposable
  profile, the JS modules installed by the headless controller and a synthetic form.
  Pairing goes through IndexedDB, including discovery after a lock and unlock.
- `apps/mcp/tests/linux_stdio.rs` starts the real MCP server on Linux and checks discovery,
  refusal without a desktop link, ping and shutdown.
- `bash tools/test-linux-mcp.sh` builds the real MCP and `apps/desktop/tests/linux_mcp.rs`,
  then the real `entropy` and `apps/desktop/tests/linux_cli.rs`, for the optional namespace
  test of installed roles, impostors, approval (the master password for the command) and lock.
- `bash tools/test-linux-updater.sh <vault-updater>` runs the update service as root of a
  user namespace against GitHub's signed releases: a user's choice change refused, no
  fetch without the `nobody` child, the cache folder 0700 (`VAULT_TEST_UPDATER=1` in
  `tools/test-linux.sh`).
  The controller test `linux_mcp_session_ends_on_logind_events_and_counts_sleep`
  also simulates a missed suspend signal. See [LINUX.md](../LINUX.md).
- `crates/platform/tests/linux_memory.rs` reopens a vault across threads with the Linux
  key shield installed. `tools/test-linux-memory.py` checks process restrictions in
  two disposable children and startup refusal without lockable RAM. `tools/test-linux-elf.sh`
  exercises the packaging checks against deliberately misconfigured test programs.
  `tools/test-linux-plasma.py` compares Spectacle captures of the app and prompt with
  and without the packaged KWin script, on virtual outputs.
  `tools/test-linux-gnome.py` compares five screenshot paths for the desktop or
  full-screen prompt in headless Shell. With `VAULT_TEST_PIPEWIRE=1`,
  `tools/gnome_pipewire.py` reads monitor, area and window streams from an isolated
  daemon, tests remote access inhibition and checks release after the last window.
  `tools/test-linux-cli.py` simulates lock and suspend on a private bus during a
  partial CLI agent request and checks refusal without locked memory.
  `tools/test-linux-x11.py` uses Xvfb to
  verify the cover on both the vault and Rewind, including focus and Print Screen,
  and waits for the vault window's real one-minute timeout.
- `crates/platform/tests/linux_session.rs` runs logind and notification fixtures on a private bus.
  `tools/test-linux-panel.py` checks the actual app against a test StatusNotifierWatcher.
  `tools/test-linux-capture.py` compares automatic captures with and without the niri rule
  in two disposable Wayland sessions under Xvfb.
- `apps/desktop/tests/memory.rs` — a running copy of the app (a process of its own, protected
  as in a release build) opens a vault with a keyfile, shows and hides a guarded item's
  password and the kit, and locks; its whole memory is read from outside at each step. Keys
  are never found in the clear, what is on screen only while it is, and after the lock no
  piece of any secret (UTF-8, UTF-16, 16-byte pieces). Windows only; also a step of its own
  in CI.
- `apps/mobile/src/tests.rs` — the phone app headless, including sync against a running server,
  update delivery, changes with the current item credential and the recovery entry point.
  `apps/mobile/src/autofill/tests.rs` covers selection, fresh item checks, wrong recipients,
  stale revisions, field substitution, folder exclusions, typed attempts and separate device keys.
  `apps/mobile/src/guard_attempts.rs` tests the per-vault waits and storage failures.
- `apps/extension/test/preferences.test.mjs` checks saved settings, storage errors and
  the dedicated typed-check form. The background tests cover the worker's document and
  field checks, a cancelled request, a wrong PIN, stale revisions and the review fallback.
- `apps/server/tests/sync.rs` — two devices through a real server; strangers, replays and
  altered requests refused.
- `fuzz/` — cargo-fuzz targets for what the apps read from someone else (a copy merged into an
  open vault, the vault header, the sync protocol both ways, the extension's messages and its
  release zip, imports, invite lines, `otpauth://` links, the part C picture), each run for
  five minutes every day by `.github/workflows/fuzz.yml`. A finding becomes a regression test
  in its crate ([fuzz/README.md](../../fuzz/README.md)).

## Scanner findings (gitleaks, CodeQL)

Findings of the scanners that are no problem are reviewed in the repository, never dismissed
by hand on GitHub, so the same text found again in a later change doesn't fail anew:

- **gitleaks**: something kept on purpose is allowed by its shape in `.gitleaks.toml` (a PEM
  header code only names, the demo Secret Key, counting-byte test keys, the test paths), not
  by a commit's fingerprint in `.gitleaksignore`, which stays empty.
- **CodeQL**: an alert on code that does what it should (the CLI printing the password the
  person asked for) gets a comment right above the line, or above the call it is an argument
  of, naming the rule and saying why: `// codeql[rust/cleartext-logging] The command's
  purpose: …`. `.github/codeql/suppress.py` leaves such alerts out before the results are
  uploaded (a comment without a reason leaves its alert in) and lists them in the job's
  summary. Test code is not analysed at all (`.github/codeql/codeql-config.yml`, cfg `test`
  off); a `#[cfg(test)]` module in a file the Linux runner doesn't compile (a Windows-only
  one, read without any cfg) is left out by `suppress.py` too.

## Running fuzzing, the APK and the browser build

Fuzzing needs a nightly toolchain and `cargo install cargo-fuzz` (on Windows, see
[fuzz/README.md](../../fuzz/README.md)): `cd fuzz`, then
`cargo +nightly fuzz run --debug-assertions <target> corpus/<target> seeds/<target>`.

The APK and the browser build have their own scripts, `apps/mobile-android/build.ps1` and
`apps/mobile-web/build.ps1` (what each needs is at its top; docs/MOBILE.md §7).

The extension's tests:

```bash
node --test apps/extension/test/*.test.mjs
```

## What `tools/ci-local.ps1` and CI check

The Android job runs Clippy for `aarch64-linux-android` with the release NDK, then
compiles the Java and resource layer and runs the Java tests. The release build
also links the library and checks the JNI exports. Security checks the workspace
and the separate fuzz lockfile with the same advisory and license policy.
The Linux desktop job runs `VAULT_TEST_PIPEWIRE=1 bash tools/test-linux.sh --integration`
including the loopback self-signed certificate test with OpenSSL,
and the installed MCP test where the runner allows subordinate IDs and private namespaces.
See [LINUX.md](../LINUX.md) for dependencies and the optional browser run.
All four must pass before a commit. Clippy runs with `-D warnings`. `tools/ci-local.ps1` runs
what CI runs that a push could break (format, clippy, the WebAssembly clippy, the fuzz targets
and their lockfile, the extension's tests, cargo-deny, the workflows' linters, the phone app's
resources and Java); `-Tests` adds the tests, `-Linux` the Linux jobs in Docker. A change to
`apps/mobile`, `apps/mobile-web` or a crate they use is also checked as the browser build CI
makes of it, where the phone's sync and system calls are left out (code only they use needs
`#[cfg(not(target_arch = "wasm32"))]`):

