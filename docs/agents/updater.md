# `apps/updater` (vault-updater)

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


The update service of an installed copy (Windows, the service `VaultUpdater`, LocalSystem),
installed by `apps/desktop/installer/vault.iss`. `src/engine.rs` decides (a signed, newer
release's own installer only; downloaded, checked, held unwritable while it starts; once no
copy of Entropy runs, by itself or after Install now) behind a `Machine` trait, tested in
`src/engine/tests.rs` with releases signed by test keys; `src/service.rs` is the service control
manager's side, the pipe's thread and the real `Machine`. Setup verifies the ownership and
write ACL of the Program Files installation before registering the service. The Windows calls are in
`vault_platform::update_service`. It takes no path, link or argument from anyone
(THREAT_MODEL.md §2.2, docs/ARCHITECTURE.md "Three ways to run it"). Tests: `cargo test -p
vault-updater`; nothing installs a service, touches HKLM or needs an administrator.

On Linux the same engine is the systemd unit `vault-updater.service` (root) of both Debian
packages (`apps/desktop/linux/updater/`: the unit and the maintainer scripts, which never
restart a running service). `src/linux.rs` is the real `Machine`: `Machine::pick` takes the
release's `.deb` for this architecture and the installed variant (the package's `variant`
file), the network only through children started as `nobody` (`fetch-release`, `fetch-file`;
root parses their bounded output and checks signature, size and SHA-256 itself), `dpkg-deb`
fields checked, then `apt-get` with fixed arguments and environment; the service exits so
systemd restarts it once its program was replaced. The system calls (control socket in
`/run/vault-updater`, root-only choice changes, the 0700 cache folder, running copies from
`/proc`) are in `vault_platform::linux_updates`. `tools/test-linux-updater.sh` runs the
service as root of a user namespace against GitHub's real signed releases.
