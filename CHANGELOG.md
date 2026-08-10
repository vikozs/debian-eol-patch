# Changelog

## v1.0
- Initial release. EOL Debian/Ubuntu remediation:
  - Repoint APT to the vendor archive (archive.debian.org / old-releases.ubuntu.com),
    with per-release security-suite naming and `Acquire::Check-Valid-Until=false`.
  - Auto-detect init system (systemd / sysvinit) and adapt service/reboot handling.
  - Set third-party sources aside during the OS upgrade; restore afterwards.
  - Commands: diagnose, patch (--yes/--dist-upgrade/--with-thirdparty), verify
    (--reset-failed), cleanup-kernels, migrate-plan, bundle.
  - Snapshot gate, evidence bundle, migration-assessment report.
