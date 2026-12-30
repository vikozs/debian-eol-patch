# Changelog

## v1.4
- **Fix:** the fleet commands from the README (`ssh host 'bash -s' < apt-patch.sh diagnose`)
  ended with "unbound variable" in v1.3.
- **A stopped run puts the sources back.** Until the upgrade starts, `sources.list` and
  `sources.list.d` are restored as they were. A run that was killed is recovered by the
  next `patch`.
- **Vendor mirrors in `sources.list.d` are replaced as well.** Files that list only regular
  Debian or Ubuntu mirrors (for example `ubuntu.sources`) are renamed to `*.disabled` after
  the upgrade. Third-party sources come back unchanged, as before.
- **Evidence holds no passwords from APT sources.** Original files go to
  `/var/backups/apt-patch/`, the evidence gets a copy without `user:password@`. `bundle`
  leaves out the originals that earlier versions kept there. These directories are for root only.
- **`verify` ends with exit 1 when something is wrong:** a new failed unit, a web port that
  was open before the patch and is not now, a pending reboot, or a portal that does not
  answer with HTTP 2xx or 3xx. The whole output is kept in `verify.txt`.
- **The portal test checks the TLS certificate.** Use `--insecure` for an internal one.
- Derivatives use the code name of the release they are built on.
- `--yes` keeps changed configuration files, so `dpkg` does not stop to ask.
- Pending upgrades are counted with `apt-get -s dist-upgrade`, held packages included. A
  failed count is reported as unknown, not as zero.
- `diagnose` refreshes into a temporary directory and leaves the host's indexes alone. It
  no longer prints "(clean)" after errors.
- `cleanup-kernels` lists every package it would remove.
- `diagnose` and `migrate-plan` work on unknown distributions, without a resolvable host
  name, without `sources.list` and without package indexes.
- Expired keys are recognised on older APT versions too. Output is parsed in the C locale.
- Unknown options are errors.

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
