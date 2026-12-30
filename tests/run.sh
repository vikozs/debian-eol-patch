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
dpkg(){ :; }; dpkg-query(){ echo bash; }; uname(){ echo 5.10.0-1-amd64; }
risk(){ preflight_risk; echo "risks: ${#RISK[@]}"; [[ "${#RISK[@]}" == 0 ]]; }'
mkdir -p "$T/boot" "$T/lists"
check "preflight: no indexes, no kernel" 0 "$STUB; risk"
touch "$T/boot/vmlinuz-5.10.0-1-amd64"; echo "Package: bash" > "$T/lists/x_Packages"
check "preflight: healthy host" 0 "$STUB; risk"
touch "$T/boot/vmlinuz-5.10.0-9-amd64"
check "preflight: newer kernel is still reported" 1 "$STUB; risk"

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
RUN="$SIG"'; SOURCES_MAIN="$T/sources.list" SOURCES_D="$T/parts" EVID_ROOT="$T/evid"
ARCHIVE_HOST=a.test CHECK_URL=x CODENAME=jessie DISTRO=debian DERIV=0 ARCH=amd64 INIT=systemd
need_root(){ :; }; detect_init(){ :; }; detect_distro(){ :; }; build_sources(){ :; }
preflight_risk(){ RISK=(); }; reachable(){ :; }; capture_state(){ :; }; write_summary(){ :; }
apt(){ :; }; dpkg(){ :; }; confirm(){ [[ "$1" != Reboot* ]]; }
rm(){ [[ "$*" == *partial* ]] || command rm "$@"; }   # never touch the real APT lists
apt-get(){ if [[ "$*" == *" update"* ]]; then echo "$SAYS"; return "$RC"; fi; echo ran > "$T/upgraded"; }'
patch_case(){ # $1 name, $2 exit, $3 update exit, $4 update output, $5 flag, $6 upgrade expected
  echo no > "$T/upgraded"; echo "deb http://third.test x main" > "$T/parts/third.list"
  export RC="$3" SAYS="$4"
  check "patch: $1" "$2" "$RUN; cmd_patch --yes $5"
  expect "  upgrade" "$(cat "$T/upgraded")" "$6"
  expect "  third-party source restored" "$(ls "$T/parts")" third.list
}
cp "$T/Release" "${S}_Release"
patch_case "valid signatures" 0 0 "W: EXPKEYSIG" --trust-archive ran
expect "  no trusted mark left behind" "$(grep -c trusted "$T/sources.list" || true)" 0
patch_case "update failed" 1 100 "E: Failed to fetch x 404" --trust-archive no
patch_case "update skipped an index" 1 0 "W: Some index files failed to download." --trust-archive no
patch_case "expired key without the flag" 1 100 "W: EXPKEYSIG" "" no
echo "Suite: altered" > "${S}_Release"
patch_case "altered Release file" 1 0 "W: EXPKEYSIG" --trust-archive no
expect "  unverified indexes removed" "$(find "$L" -type f | wc -l)" 0
exit "$fails"
