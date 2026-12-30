#!/usr/bin/env bash
# Offline tests: source the script, replace system commands with stubs.
set -euo pipefail
cd "$(dirname "$0")/.."
SCRIPT="$PWD/apt-patch.sh"
T="$(mktemp -d)"; export T; trap 'rm -rf "${T:?}"' EXIT
fails=0
check(){ # $1 name, $2 expected exit code, $3 snippet run after sourcing
  local rc=0
  bash -c "source '$SCRIPT'; set -euo pipefail; $3" >"$T/out" 2>&1 || rc=$?
  if [[ "$rc" == "$2" ]]; then echo "ok   $1"
  else echo "FAIL $1 (exit $rc)"; sed 's/^/     /' "$T/out"; fails=1; fi
}
expect(){ # $1 name, $2 got, $3 wanted
  if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got '$2'"; fails=1; fi
}

# ---- preflight on healthy and minimal hosts -------------------------------
STUB='ARCH=amd64 INIT=systemd BOOT_DIR="$T/boot" APT_LISTS="$T/lists"
dpkg(){ :; }; dpkg-query(){ echo "install ok installed bash"; }; uname(){ echo 5.10.0-1-amd64; }
risk(){ preflight_risk; echo "risks: ${#RISK[@]}"; [[ "${#RISK[@]}" == 0 ]]; }'
mkdir -p "$T/boot" "$T/lists"
check "preflight: no indexes, no kernel" 0 "$STUB; risk"
touch "$T/boot/vmlinuz-5.10.0-1-amd64"; echo "Package: bash" > "$T/lists/x_Packages"
check "preflight: healthy host" 0 "$STUB; risk"
touch "$T/boot/vmlinuz-5.10.0-9-amd64"
check "preflight: newer kernel is still reported" 1 "$STUB; risk"
rm "$T/boot/vmlinuz-5.10.0-9-amd64"
check "preflight: removed packages are not counted" 0 "$STUB"'
dpkg-query(){ echo "install ok installed bash"; for i in $(seq 200); do echo "deinstall ok config-files old$i"; done; }; risk'
check "preflight: desktop in a long package list" 1 "$STUB"'
dpkg-query(){ echo "install ok installed gdm3"; seq -f "install ok installed p%g" 20000; }
available_packages(){ :; }; risk'

# ---- release detection ----------------------------------------------------
release(){ # $1 name, $2 wanted "distro codename security-suite", $3 os-release, $4 debian_version
  printf '%s\n' "$3" > "$T/os-release"; echo "$4" > "$T/debian_version"
  local got
  got="$(bash -c "source '$SCRIPT'; OS_RELEASE='$T/os-release' DEBIAN_VERSION='$T/debian_version'
    lsb_release(){ return 1; }; detect_distro; build_sources
    echo \"\$DISTRO \$CODENAME\$(grep -oE ' [a-z]+(/updates|-security) ' <<<\"\$NEW_SOURCES\" | head -n 1)\"" 2>&1)" || got="exit $?: $got"
  expect "release: $1" "${got% }" "$2"
}
release "Debian 9" "debian stretch stretch/updates" $'ID=debian\nVERSION_ID="9"\nVERSION="9 (stretch)"' 9.13
release "Debian 11" "debian bullseye bullseye-security" $'ID=debian\nVERSION_ID="11"\nVERSION_CODENAME=bullseye' 11.5
release "Ubuntu 18.04" "ubuntu bionic bionic-security" $'ID=ubuntu\nID_LIKE=debian\nVERSION_ID="18.04"\nVERSION_CODENAME=bionic' buster/sid
release "Ubuntu derivative" "ubuntu bionic bionic-security" $'ID=linuxmint\nID_LIKE=ubuntu\nVERSION_ID="19"\nVERSION_CODENAME=tara\nUBUNTU_CODENAME=bionic' buster/sid
release "Debian derivative" "debian buster buster/updates" $'ID=linuxmint\nID_LIKE=debian\nVERSION_ID="4"\nVERSION_CODENAME=debbie' 10.3
release "unknown distro" "unknown rolling" $'ID=arch\nVERSION_CODENAME=rolling' ""
UNKNOWN="need_root(){ :; }; detect_init(){ INIT=systemd; }; OS_RELEASE='$T/os-release'"
check "release: patch refuses an unknown distro" 1 "$UNKNOWN; cmd_patch"
expect "  and says why" "$(grep -c "Unsupported distro ID='arch'" "$T/out")" 1

# ---- fleet use: the script arrives on standard input ----------------------
expect "stdin: usage is reached" "$(bash -s nonsense < "$SCRIPT" 2>&1 | grep -c 'unbound' || true)" 0
expect "stdin: the command runs" "$(bash -s verify --nonsense < "$SCRIPT" 2>&1 | grep -c 'Unknown option for verify: --nonsense')" 1

# ---- small parsers --------------------------------------------------------
parse(){ expect "$1" "$(bash -c "source '$SCRIPT'; $2" 2>&1)" "$3"; }
export SIM='Inst a [1] (2 x)
5 upgraded, 2 newly installed, 0 to remove and 3 not upgraded.'
parse "pending: upgraded and held packages" 'apt-get(){ echo "$SIM"; }; pending' 8
parse "pending: failure is not zero" 'apt-get(){ return 100; }; pending || echo unknown' unknown
printf 'The following packages have been kept back:\n  linux-a libb\n  libc\nThe following packages will be upgraded:\n  bash\n' > "$T/log"
parse "kept back: only the kept ones" 'kept_back "$T/log" | paste -sd" " -' "libb libc linux-a"
parse "redact: password in a source" 'redact <<<"deb https://u:p@repo.test/x a main"' "deb https://***@repo.test/x a main"
parse "redact: other text stays" 'redact <<<"deb http://a.test/x@y z"' "deb http://a.test/x@y z"
parse "service state is one line" 'INIT=systemd; systemctl(){ echo failed; return 3; }; svc_active x' failed
mirror(){ printf '%s\n' "$2" > "$T/m.list"
  parse "mirror: $1" 'is_retired_mirror "$T/m.list" && echo retired || echo kept' "$3"; }
mirror "Debian" "deb http://ftp.de.debian.org/debian stretch main" retired
mirror "Ubuntu deb822" $'Types: deb\nURIs: http://si.archive.ubuntu.com/ubuntu/ http://security.ubuntu.com/ubuntu\nSuites: lunar' retired
mirror "vendor" "deb [signed-by=/x] https://u:p@repo.vendor.test/apt stable main" kept
mirror "look-alike" "deb http://deb.debian.org.evil.test/debian stretch main" kept
mirror "mixed file" $'deb http://deb.debian.org/debian x main\ndeb http://repo.vendor.test y main' kept
mirror "archive" "deb http://archive.debian.org/debian stretch-backports main" kept
mirror "commented out" "# deb http://deb.debian.org/debian x main" kept

# ---- archive signatures ---------------------------------------------------
export GNUPGHOME="$T/gnupg"; mkdir -m 700 "$GNUPGHOME"
key(){ gpg --batch --quiet --faked-system-time 20150101T000000 --passphrase '' \
         --quick-generate-key "$1" rsa2048 sign "$2" 2>/dev/null; }
sign(){ gpg --batch --quiet --yes --faked-system-time 20150102T000000 -u "$1" "${@:2}" 2>/dev/null; }
key archive@test 1y; key attacker@test never
gpg --batch --quiet --export archive@test > "$T/ring.gpg"
export L="$T/sig"; mkdir "$L"; echo "Suite: oldstable" > "$T/Release"
SIG='APT_LISTS="$L" KEYRINGS=("$T/ring.gpg") NEW_SOURCES="# comment
deb http://a.test/debian jessie main
deb http://a.test/debian-security jessie/updates main"; fetch(){ cp "$T/Release.gpg" "$2"; }'
M="$L/a.test_debian_dists_jessie" S="$L/a.test_debian-security_dists_jessie_updates"
sign archive@test --clearsign -o "${M}_InRelease" "$T/Release"
check "signature: missing security suite" 1 "$SIG; verify_archive"
cp "${M}_InRelease" "${S}_InRelease"
check "signature: expired but known key" 0 "$SIG; verify_archive"
sed -i 's/oldstable/altered/' "${S}_InRelease"
check "signature: altered file" 1 "$SIG; verify_archive"
sign attacker@test --clearsign -o "${S}_InRelease" "$T/Release"
check "signature: unknown key" 1 "$SIG; verify_archive"
{ echo "Suite: altered"; cat "${M}_InRelease"; } > "${S}_InRelease"
check "signature: text before the signed block" 1 "$SIG; verify_archive"
mv "${S}_InRelease" "$T/unused"; cp "$T/Release" "${S}_Release"
sign archive@test --armor --detach-sign -o "$T/Release.gpg" "$T/Release"
check "signature: detached" 0 "$SIG; verify_archive"
echo "Suite: altered" > "${S}_Release"
check "signature: detached, altered file" 1 "$SIG; verify_archive"

# ---- whole patch run ------------------------------------------------------
mkdir "$T/parts"
RUN="$SIG"'; SOURCES_MAIN="$T/sources.list" SOURCES_D="$T/parts" EVID_ROOT="$T/evid" BACKUP_ROOT="$T/backup" STASH="$T/backup/set-aside"
ARCHIVE_HOST=a.test CHECK_URL=x CODENAME=jessie DISTRO=debian DERIV=0 ARCH=amd64 INIT=systemd
need_root(){ :; }; detect_init(){ :; }; detect_distro(){ :; }; build_sources(){ :; }; require_known_release(){ :; }
preflight_risk(){ RISK=(); }; reachable(){ :; }; capture_state(){ :; }; write_summary(){ :; }
dpkg(){ :; }; confirm(){ [[ "$1" != Reboot* ]]; }
apt-get(){ if [[ "$*" == *" update"* ]]; then echo "$SAYS"; return "$RC"; fi
  if [[ "$*" == *" -s "* ]]; then echo "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded."; return; fi
  echo "$*" > "$T/upgrade-args"; umask > "$T/upgrade-umask"; echo ran > "$T/upgraded"; return "${upgrade_fails:-0}"; }'
patch_case(){ # $1 name, $2 exit, $3 update exit, $4 update output, $5 flags, $6 upgrade expected, $7 extra stub
  echo no > "$T/upgraded"; rm -f "$T"/parts/*
  echo "deb http://u:secret@third.test x main" > "$T/parts/third.list"
  echo "deb http://deb.debian.org/debian jessie main" > "$T/parts/os.list"
  echo "deb http://u:secret@original.test jessie main" > "$T/sources.list"
  export RC="$3" SAYS="$4"
  check "patch: $1" "$2" "$RUN; ${7:-:}; cmd_patch --yes $5"
  expect "  upgrade" "$(cat "$T/upgraded")" "$6"
  if [[ "$6" == ran ]]; then
    expect "  sources" "$(ls "$T/parts" | paste -sd' ')" "os.list.disabled third.list"
    expect "  archive in use" "$(grep -c a.test "$T/sources.list")" 2
  else
    expect "  sources as before" "$(ls "$T/parts" | paste -sd' ')" "os.list third.list"
    expect "  sources.list as before" "$(cat "$T/sources.list")" "deb http://u:secret@original.test jessie main"
  fi
}
cp "$T/Release" "${S}_Release"
patch_case "valid signatures" 0 0 "W: EXPKEYSIG" --trust-archive ran
expect "  no trusted mark left behind" "$(grep -c trusted "$T/sources.list" || true)" 0
expect "  configuration files are kept" "$(grep -c -- --force-confold "$T/upgrade-args")" 1
expect "  APT runs with the caller's umask" "$(cat "$T/upgrade-umask")" "$(umask)"
expect "  evidence and backup are for root only" "$(stat -c %a "$T/evid" "$(readlink "$T/evid/latest")" "$T/backup" | paste -sd' ')" "700 700 700"
expect "  no password in the evidence" "$(grep -rl secret "$T/evid" | wc -l)" 0
expect "  original in the backup" "$(cat "$T"/backup/*/sources.list | head -n 1)" "deb http://u:secret@original.test jessie main"
patch_case "failed upgrade keeps the archive" 1 0 "" --trust-archive ran 'upgrade_fails=1'
patch_case "third-party sources stay on request" 0 0 "" "--trust-archive --with-thirdparty" ran
LATEST="$(readlink "$T/evid/latest")"
patch_case "expired key, older APT" 1 0 "W: GPG error: x: KEYEXPIRED 1500000000" "" no
patch_case "unsigned repository" 1 0 "W: The repository 'x' is not signed." "" no
expect "  and says what to do" "$(grep -c 'patch --trust-archive' "$T/out")" 1
expect "  latest still points to the last full run" "$(readlink "$T/evid/latest")" "$LATEST"
patch_case "unknown option" 1 0 "" --dist-upgrad no
patch_case "backup fails" 1 0 "" --trust-archive no 'cp(){ return 1; }'
mkdir -p "$T/backup/set-aside"; echo "deb http://lost.test x main" > "$T/backup/set-aside/lost.list"
check "patch: sources of a killed run come back" 1 "$RUN; confirm(){ return 1; }; cmd_patch"
expect "  file" "$(ls "$T/parts" | paste -sd' ')" "lost.list os.list third.list"
patch_case "update failed" 1 100 "E: Failed to fetch x 404" --trust-archive no
patch_case "update skipped an index" 1 0 "W: Some index files failed to download." --trust-archive no
patch_case "expired key without the flag" 1 100 "W: EXPKEYSIG" "" no
echo "Suite: altered" > "${S}_Release"
patch_case "altered Release file" 1 0 "W: EXPKEYSIG" --trust-archive no
expect "  unverified indexes removed" "$(find "$L" -type f | wc -l)" 0

# ---- verify, cleanup, reports ---------------------------------------------
VER='need_root(){ :; }; detect_init(){ INIT=systemd; }; detect_distro(){ :; }; reboot_needed(){ return 1; }
hostname(){ if [[ "$*" == -f ]]; then return 1; fi; echo box; }
EVID_ROOT="$T/v"; systemctl(){ case "$1" in list-units) echo "$FAILED loaded failed";; is-enabled) echo static;; esac; }
ss(){ echo "LISTEN 0 0 *:$PORT *:*"; }; curl(){ echo "$*" > "$T/curl"; echo "$HTTP"; [[ "$HTTP" != 000 ]]; }'
mkdir -p "$T/v/run"; ln -s "$T/v/run" "$T/v/latest"
echo "old.service" > "$T/v/run/failed-before.txt"; echo "LISTEN 0 0 *:443 *:*" > "$T/v/run/ports-before.txt"
verify(){ export FAILED="$3" PORT="$4" HTTP="$5"; check "verify: $1" "$2" "$VER; cmd_verify ${*:6}"; }
verify "same failures as before" 0 old.service 443 200 https://portal.test
expect "  certificate is checked" "$(grep -c -- ' -k ' "$T/curl" || true)" 0
expect "  recorded" "$(grep -c 'HTTP 200' "$T/v/run/verify.txt")" 1
verify "insecure on request" 0 old.service 443 200 https://portal.test --insecure
expect "  said in the record" "$(grep -c 'NOT checked' "$T/v/run/verify.txt")" 1
verify "new failed unit" 1 new.service 443 200
verify "port gone" 1 old.service 22 200
verify "portal answers 500" 1 old.service 443 500 https://portal.test
verify "portal does not answer" 1 old.service 443 000 https://portal.test
expect "  ends with a conclusion" "$(grep -c 'found problems' "$T/v/run/verify.txt")" 1
verify "unknown option" 1 old.service 443 200 --insecur

CLEAN='need_root(){ :; }; confirm(){ return 1; }; apt-get(){ echo "Remv linux-image-old [1]"; echo "Purg php-x [2]"; }'
check "cleanup-kernels: declined" 0 "$CLEAN; cmd_cleanup_kernels"
expect "  shows every package" "$(grep -cE 'linux-image-old|php-x' "$T/out")" 2
check "cleanup-kernels: failed preview" 1 "$CLEAN; apt-get(){ return 100; }; cmd_cleanup_kernels"

mkdir "$T/report" "$T/empty"; printf 'ID=arch\nPRETTY_NAME=Arch\n' > "$T/os-release"
REP='need_root(){ :; }; detect_init(){ INIT=sysv; }; OS_RELEASE="$T/os-release" REPORT_DIR="$T/report" APT_LISTS="$T/empty"
hostname(){ if [[ "$*" == -f ]]; then return 1; fi; echo box; }; BOOT_DIR="$T/empty" SOURCES_MAIN="$T/none" SOURCES_D="$T/empty"'
check "migrate-plan: no indexes, no FQDN, unknown distro" 0 "$REP; cmd_migrate_plan"
expect "  complete" "$(grep -cE 'no package indexes|^## Migration notes|sysv init' "$T/report/migrate-plan-box.md")" 3
check "diagnose: no sources, failing update" 0 "$REP; apt-get(){ echo 'E: broken 404'; return 100; }; cmd_diagnose"
expect "  not called clean" "$(grep -c '(clean)' "$T/out" || true)" 0
expect "  failure shown" "$(grep -cE 'FAILED|^Pending.*unknown' "$T/out")" 2
mkdir -p "$T/v/run/sources.list.d.backup"; echo secret > "$T/v/run/sources.list.d.backup/x.list"; echo secret > "$T/v/run/sources.list.backup"
check "bundle" 0 "$VER; cmd_bundle"
expect "  without originals of older versions" "$(tar -tzf "$T/v/run.tar.gz" | grep -c backup || true)" 0
expect "  for root only" "$(stat -c %a "$T/v/run.tar.gz")" 600
exit "$fails"
