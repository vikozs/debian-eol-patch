# Changelog

## v1.3
- **Fix:** `patch` and `diagnose` stopped without a message on healthy hosts, on hosts
  without cached package indexes and on hosts without a kernel in `/boot`.
- **Signatures are checked with `--trust-archive`.** Only the expiry of a known key is
  accepted. Every `Release` file must be signed by a key from the host's keyring, and
  `[trusted=yes]` is used only for the run, never written to `sources.list`. If an
  earlier version left it there, the next `patch` removes it.
- **Incomplete `apt-get update` stops the run** before the upgrade instead of ending in
  "No outstanding upgrades".
- Third-party sources are restored also when the run is interrupted or fails.
- Added tests and CI.

## v1.2
- **Preflight risk assessment.** `patch` now scores the host (32-bit/legacy arch,
  running kernel older than newest installed, desktop packages on a server, legacy
  init, large pile of packages absent from the archive = dragged across releases).
  Two or more signals mark it a REBUILD candidate and stop with an explanation; re-run
  with `--force` to override. `diagnose` shows the same assessment for fleet triage.

## v1.1
- **Fix:** `patch` aborted silently right after setting third-party sources aside
  (a `[[ ]] && ...` as a function's last line returned non-zero under `set -e`).
- **`--trust-archive`.** EOL archives are signed with keys that have expired by policy
  (`EXPKEYSIG`) — updating the keyring does not clear it. `patch` now detects this and
  stops with an explanation; `--trust-archive` marks the OS sources `[trusted=yes]` to
  consciously accept the official archive. Required for most EOL Debian hosts.
- **Cache hygiene.** Clears stale/corrupt cached indexes (e.g. `DATA_ERROR_MAGIC` on
  `Translation-*`) before refreshing.
- **Better migrate-plan third-party detection.** Now lists installed packages with no
  candidate in the current APT indexes (obsolete/third-party/local), instead of
  mis-flagging every package.

## v1.0
- Initial release. EOL Debian/Ubuntu remediation:
  - Repoint APT to the vendor archive (archive.debian.org / old-releases.ubuntu.com),
    with per-release security-suite naming and `Acquire::Check-Valid-Until=false`.
  - Auto-detect init system (systemd / sysvinit) and adapt service/reboot handling.
  - Set third-party sources aside during the OS upgrade; restore afterwards.
  - Commands: diagnose, patch (--yes/--dist-upgrade/--with-thirdparty), verify
    (--reset-failed), cleanup-kernels, migrate-plan, bundle.
  - Snapshot gate, evidence bundle, migration-assessment report.
