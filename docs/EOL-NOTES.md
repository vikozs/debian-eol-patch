# EOL notes & ticket wording (Debian / Ubuntu)

## Why patching alone cannot close an EOL finding

Installing the last available patches removes every vulnerability that had a fix **before** the release reached End-of-Life. But the headline finding — *"the OS is EOL / unsupported"* — is a property of the release itself. After EOL the vendor issues no new fixes, so newly disclosed CVEs stay open regardless of patching.

State this **openly** in the ticket. A reviewer who later finds that "fully patched" still leaves the box on a dead release will reopen the finding. Patched-to-EOL + an upgrade/migration plan + interim risk acceptance is the defensible position.

## Archive endpoints

| Distro | Archive host | Notes |
|---|---|---|
| Debian (EOL) | `archive.debian.org` | `Release` files are past `Valid-Until`; APT needs `Acquire::Check-Valid-Until=false`. Security suite is `<codename>/updates` (≤ buster) or `<codename>-security` (bullseye+). |
| Ubuntu (EOL) | `old-releases.ubuntu.com` | All suites (`<codename>`, `-updates`, `-security`) live here once a release is archived. |

## Suggested ticket comment (English)

> The OS on `<host>` (`<ip>`, `<os>`) has been updated with all patches available for this release. Because the release was removed from the standard mirrors at End-of-Life, APT was repointed to the vendor archive and the last published patches were installed in a maintenance window with a prior snapshot.
>
> After the update and reboot: `apt` reports no further upgrades available; services are running; a functional test of the hosted service returns HTTP 200.
>
> Note: this release reached End-of-Life and receives no new vendor patches. All patches up to EOL are installed, but vulnerabilities disclosed after that date are not resolvable by patching. This finding is therefore not permanently closable by patching alone — the durable fix is a dist-upgrade to a supported release (or a rebuild/migration), optionally bridged by extended support (Freexian ELTS for Debian, Ubuntu Pro/ESM for Ubuntu) in the interim. We recommend treating the upgrade as a separate, scheduled activity with formal risk acceptance until then.
>
> Detailed evidence attached.

## Migration / upgrade paths

- **Rebuild + migrate (safest for production):** stand up a supported release, move the application, cut over. Required in practice for i386 hosts (modern releases drop 32-bit x86) and for sysvinit-era boxes (target uses systemd).
- **Staged dist-upgrade:** Debian one release at a time (e.g. stretch → buster → bullseye → bookworm); Ubuntu via `do-release-upgrade` LTS-to-LTS. Snapshot before each step; test on a clone.
- **Bridge:** Freexian ELTS (Debian) / Ubuntu Pro ESM (Ubuntu) deliver post-EOL security patches, buying time for a planned upgrade without leaving the scanner finding open.

Use `apt-patch.sh migrate-plan` on each host to scope the effort: it reports architecture, init system, what the host serves, and which packages are not from the OS archive (local/obsolete/third-party) and thus need re-provisioning on the target.
