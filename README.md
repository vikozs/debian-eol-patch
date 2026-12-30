# debian-eol-patch

Remediate the recurring vulnerability-scanner finding **"the OS is End-of-Life and has received no security patches"** on EOL **Debian** and **Ubuntu** servers — safely, idempotently, and with audit evidence a reviewer can accept.

When a Debian/Ubuntu release reaches End-of-Life it is removed from the normal mirrors and archived (`archive.debian.org` / `old-releases.ubuntu.com`). `apt-get update` then fails (404s, expired `Release` files), so the box stops receiving even the *last* patches published before EOL. This tool repoints APT to the archive, installs everything available up to EOL, and packages the proof.

> [!WARNING]
> **This does not make an EOL release supported.** It installs every patch that existed up to EOL. Vulnerabilities disclosed *afterwards* cannot be fixed by patching — the finding is only *durably* closed by a dist-upgrade to a supported release or a rebuild, optionally bridged by paid extended support (**Freexian ELTS** for Debian, **Ubuntu Pro / ESM** for Ubuntu). The `migrate-plan` command helps scope that.

> The CentOS/RHEL counterpart lives in a sibling repo, **centos-eol-patch**.

## Supported systems

Auto-detected from `/etc/os-release`:

| Distro | Archive | Security suite |
|---|---|---|
| Debian ≤ 10 (buster and older) | `archive.debian.org` | `<codename>/updates` |
| Debian ≥ 11 (bullseye and newer) | `archive.debian.org` | `<codename>-security` |
| Ubuntu | `old-releases.ubuntu.com` | `<codename>-security` (+ `-updates`) |
| Debian/Ubuntu derivatives | of the release they are built on, with a warning | as above |

The **init system is auto-detected** (`systemd` vs `sysvinit`) from `/proc/1/comm`, and service/reboot handling adapts accordingly — older Debian boxes upgraded up from wheezy/jessie are frequently still on sysvinit, where `systemctl` does not apply.

## Commands

| Command | Effect | Changes the system? |
|---|---|---|
| `diagnose` | Distro/codename/arch/init, archive reachability, current sources, pending upgrades, web listeners | No, the refresh test runs in a temporary directory |
| `migrate-plan` | Per-host migration-assessment report (`/root/migrate-plan-<host>.md`) | No — read-only |
| `patch [--yes] [--dist-upgrade] [--with-thirdparty] [--trust-archive] [--force]` | Snapshot gate → repoint to archive → `apt-get update` → upgrade → validate → interactive reboot prompt. `--trust-archive` accepts expired archive signing keys, signatures are still checked (see below) | Yes |
| `cleanup-kernels` | `apt-get autoremove --purge`: old kernels and every other package APT no longer needs, listed before you confirm | Yes (prompted) |
| `verify [URL] [--insecure] [--reset-failed]` | Post-reboot checks + optional functional test, saved with the evidence. On systemd, splits **new** failed units from **pre-existing**. Exit 1 when something is wrong | No (unless `--reset-failed`) |
| `bundle` | `tar.gz` the evidence directory for the ticket | No |

## Quick start (single host)

```bash
scp apt-patch.sh root@server:
ssh -t root@server './apt-patch.sh diagnose'      # look before you leap
ssh -t root@server './apt-patch.sh patch'         # interactive: snapshot gate + reboot prompt
# after it reboots:
ssh root@server './apt-patch.sh verify https://the-portal.example'
```

## Fleet workflow

```bash
# 1) Triage (safe, read-only) — which hosts are behind / on which archive / which init
for h in host1 host2 host3; do ssh root@$h 'bash -s' < apt-patch.sh diagnose; done

# 2) Assess migration effort (safe, read-only); collect the reports
mkdir -p plans
for h in host1 host2 host3; do
  ssh root@$h 'bash -s' < apt-patch.sh migrate-plan
  scp root@$h:/root/migrate-plan-*.md ./plans/
done

# 3) Patch each host individually (snapshot gate + reboot are per-host, interactive)
for h in host1 host2 host3; do
  scp apt-patch.sh root@$h: && ssh -t root@$h './apt-patch.sh patch'
done

# 4) Verify after reboot
for h in host1 host2 host3; do ssh root@$h './apt-patch.sh verify'; done
```

## Safety model

- **Snapshot gate.** `patch` refuses to proceed until you confirm a VMware/vCenter snapshot exists.
- **Idempotent.** Re-running is safe. `sources.list` is rewritten to the archive (the originals go to `/var/backups/apt-patch/`), and third-party sources under `sources.list.d/` are set aside for the transaction and restored afterwards, so a broken third-party key (e.g. a Nagios repo with `NO_PUBKEY`) can't derail the OS upgrade.
- **A stopped run leaves the sources as they were.** Until the upgrade starts, everything is put back. Once it has started, the archive stays in `sources.list`, and files in `sources.list.d/` that list only regular Debian or Ubuntu mirrors are renamed to `*.disabled`, because those mirrors no longer carry the release.
- **Expired releases handled.** `Acquire::Check-Valid-Until=false` lets APT use the archived, past-`Valid-Until` `Release` files.
- **Expired signing keys are a conscious choice.** EOL archives (notably `archive.debian.org`) are signed with keys that have expired *by policy*, and updating the keyring does not fix this. `patch` stops and explains; re-run with `--trust-archive` to accept them. Expiry is the only thing it forgives: before the upgrade, the script checks with `gpgv` that every `Release` file APT downloaded is signed by a key from the keyring already on the host. The `[trusted=yes]` mark lives in a temporary source list for that run and never reaches `sources.list`. This is needed on essentially every EOL Debian host. A later manual `apt-get update` will report the expired key again, which is expected.
- **Incomplete indexes stop the run.** If `apt-get update` cannot refresh every index, nothing is upgraded, so a missing security suite is never reported as "no outstanding upgrades".
- **Conservative upgrade.** Default is `apt-get upgrade` (won't remove packages). If APT reports packages *kept back*, re-run with `--dist-upgrade`.
- **Init-aware.** systemd and sysvinit are both handled; `--failed`/`reset-failed` logic only runs where systemd exists.
- **Evidence.** Every run writes a timestamped bundle under `/root/apt-patch-evidence/` (dpkg lists before/after, pending-upgrade counts, listening ports, apache configtest, apt logs, `verify.txt`, `SUMMARY.txt`). Passwords in source URLs are masked.

## Evidence for the ticket

The line most scanners want: *"no outstanding security updates remain"*, is the post-upgrade pending count reaching zero (`0 upgraded ... 0 not upgraded` in `upgradable-after.txt`). Attach `SUMMARY.txt` plus the `bundle` tarball. See [`docs/EOL-NOTES.md`](docs/EOL-NOTES.md) for ticket wording and why patching alone cannot permanently close an EOL finding.

## Requirements

`bash`, `apt`, `gpgv` (comes with `apt`), and `curl` or `wget`. Access to the vendor archive over HTTP.

## Status

Syntax-validated. Because archive URLs, security-suite naming, and init handling vary, **run `diagnose` on a representative host of each kind (Debian sysvinit, Debian systemd, Ubuntu) before patching**, and test `patch` on a snapshotted non-production host first.

## License

MIT — see [`LICENSE`](LICENSE).

## Disclaimer

Provided as-is. Patching an EOL OS is a stopgap, not a substitute for upgrading or migrating.
