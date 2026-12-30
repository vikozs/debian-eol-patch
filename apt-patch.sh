#!/usr/bin/env bash
#
# apt-patch.sh — remediate the "EOL Debian/Ubuntu without security patches" finding.
# ---------------------------------------------------------------------------
# Repoints APT sources to the vendor archive (archive.debian.org /
# old-releases.ubuntu.com), installs the last available patches for the running
# release, and collects audit evidence. Idempotent and production-safe.
#
# Supported (auto-detected from /etc/os-release):
#   * Debian  -> archive.debian.org  (security suite <codename>/updates for <=10, <codename>-security for >=11)
#   * Ubuntu  -> old-releases.ubuntu.com
#   * Debian/Ubuntu derivatives (via ID_LIKE) are allowed for patch with a warning.
# Init system (systemd vs sysvinit) is auto-detected via /proc/1/comm.
#
# Commands:
#   ./apt-patch.sh diagnose                        # read-only overview (safe for an SSH loop)
#   ./apt-patch.sh migrate-plan                    # read-only migration-assessment report
#   ./apt-patch.sh patch [--yes] [--dist-upgrade] [--with-thirdparty] [--trust-archive] [--force]
#                        #   --trust-archive: accept the EOL archive's expired signing keys for this
#                        #   run (needed for archive.debian.org); signatures are still checked
#                        #   --force: proceed even if preflight flags the host as a rebuild candidate
#   ./apt-patch.sh cleanup-kernels                 # apt-get autoremove old kernels, with preview
#   ./apt-patch.sh verify [URL] [--insecure] [--reset-failed]
#                        #   post-reboot validation (+ optional portal test); exit 1 when something is wrong
#                        #   --insecure: do not check the portal's TLS certificate
#   ./apt-patch.sh bundle                          # tar.gz the evidence directory for the ticket
#
# WARNING: an EOL release receives NO new vendor patches. This installs every
# patch that existed up to EOL; vulnerabilities disclosed afterwards are not
# fixable by patching. The durable fix is a dist-upgrade to a supported release
# or migration. Debian bridge: Freexian ELTS. See README.
# ---------------------------------------------------------------------------

set -euo pipefail
export LC_ALL=C   # the output of APT and dpkg is parsed below

OS_RELEASE="/etc/os-release"
DEBIAN_VERSION="/etc/debian_version"
SOURCES_MAIN="/etc/apt/sources.list"
SOURCES_D="/etc/apt/sources.list.d"
EVID_ROOT="/root/apt-patch-evidence"
REPORT_DIR="/root"
BACKUP_ROOT="/var/backups/apt-patch"   # originals, may hold repository passwords
BOOT_DIR="/boot"
APT_LISTS="/var/lib/apt/lists"
KEYRINGS=(/usr/share/keyrings/{debian,ubuntu}-archive-*.gpg /etc/apt/trusted.gpg /etc/apt/trusted.gpg.d/*.gpg)
APT_OPTS=(-o "Acquire::Check-Valid-Until=false" -o "Acquire::Languages=none")

c_blue="\033[1;34m"; c_grn="\033[1;32m"; c_red="\033[1;31m"; c_yel="\033[1;33m"; c_off="\033[0m"
info(){ echo -e "${c_blue}[*]${c_off} $*"; }
ok(){   echo -e "${c_grn}[OK]${c_off} $*"; }
warn(){ echo -e "${c_yel}[!]${c_off} $*"; }
die(){  echo -e "${c_red}[X]${c_off} $*" >&2; exit 1; }
confirm(){ local a; read -r -p "$(echo -e "${c_yel}[?]${c_off} $1 [y/N] ")" a; [[ "$a" =~ ^[yY] ]]; }
fqdn(){ hostname -f 2>/dev/null || hostname; }
redact(){ sed -u -E 's#(://)[^/@[:space:]]+@#\1***@#g'; }   # user:password@ in a URL
need_root(){ [[ "$(id -u)" -eq 0 ]] || die "Run as root."; }

reachable(){ # $1 url -> 0 if fetchable
  if command -v curl >/dev/null 2>&1; then curl -sfL -o /dev/null "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q -O /dev/null "$1"
  else die "Neither curl nor wget available."; fi
}

# ---- init abstraction -----------------------------------------------------
detect_init(){ case "$(cat /proc/1/comm 2>/dev/null || true)" in systemd) INIT=systemd;; *) INIT=sysv;; esac; }
svc_active(){ # $1 service -> echo active|inactive
  local st
  if [[ "$INIT" == systemd ]]; then st="$(systemctl is-active "$1" 2>/dev/null || true)"; echo "${st:-inactive}"
  else service "$1" status >/dev/null 2>&1 && echo active || echo inactive; fi
}
sys_state(){ [[ "$INIT" == systemd ]] && (systemctl is-system-running 2>/dev/null || true) || echo "sysvinit (no aggregate state)"; }
failed_units(){ [[ "$INIT" == systemd ]] && systemctl list-units --state=failed --no-legend --plain 2>/dev/null | awk '{print $1}' | sort -u || true; }
do_reboot(){ if [[ "$INIT" == systemd ]]; then systemctl reboot; else shutdown -r now; fi; }

# ---- distro / archive detection ------------------------------------------
debian_major(){ # $1 codename -> major version
  case "$1" in
    squeeze) echo 6 ;; wheezy) echo 7 ;; jessie) echo 8 ;; stretch) echo 9 ;; buster) echo 10 ;;
    bullseye) echo 11 ;; bookworm) echo 12 ;; trixie) echo 13 ;;
  esac
}
debian_codename(){ # $1 major version -> codename
  local c
  for c in squeeze wheezy jessie stretch buster bullseye bookworm trixie; do
    if [[ "$(debian_major "$c")" == "$1" ]]; then echo "$c"; fi
  done
}
base_from_debian_version(){ # "10.3" or "buster/sid" -> codename
  local v; v="$(cat "$DEBIAN_VERSION" 2>/dev/null || true)"
  case "$v" in [0-9]*) debian_codename "${v%%.*}" ;; [a-z]*/*) echo "${v%%/*}" ;; esac
}

# DISTRO is debian, ubuntu or unknown. The read-only commands accept unknown.
detect_distro(){
  [[ -r "$OS_RELEASE" ]] || die "No ${OS_RELEASE}."
  # shellcheck disable=SC1090
  . "$OS_RELEASE"
  DERIV=0
  VER="${VERSION_ID:-}"; ARCH="$(dpkg --print-architecture 2>/dev/null || echo '?')"
  case "${ID:-}" in
    debian) DISTRO=debian ;;
    ubuntu) DISTRO=ubuntu ;;
    *)
      case " ${ID_LIKE:-} " in
        *ubuntu*) DISTRO=ubuntu; DERIV=1 ;;
        *debian*) DISTRO=debian; DERIV=1 ;;
        *) DISTRO=unknown ;;
      esac ;;
  esac

  if [[ "$DERIV" == 1 ]]; then
    # The archive knows the release a derivative is built on, not its own name.
    if [[ "$DISTRO" == ubuntu ]]; then CODENAME="${UBUNTU_CODENAME:-}"
    else CODENAME="${DEBIAN_CODENAME:-$(base_from_debian_version)}"; fi
    VER=""
  else
    # codename: try several sources (older releases lack VERSION_CODENAME)
    CODENAME="${VERSION_CODENAME:-}"
    [[ -n "$CODENAME" ]] || CODENAME="$(lsb_release -cs 2>/dev/null || true)"
    # from VERSION="9 (stretch)" -> stretch
    [[ -n "$CODENAME" && "$CODENAME" != "n/a" ]] || CODENAME="$(sed -n 's/.*(\([a-z][a-z]*\)).*/\1/p' <<<"${VERSION:-}")"
    if [[ -z "$CODENAME" && "$DISTRO" == debian ]]; then
      CODENAME="$(debian_codename "${VER%%.*}")"
      [[ -n "$CODENAME" ]] || CODENAME="$(base_from_debian_version)"
    fi
  fi
  [[ -n "$CODENAME" && "$CODENAME" != "n/a" ]] || CODENAME=unknown
}
require_known_release(){
  [[ "$DISTRO" != unknown ]] || die "Unsupported distro ID='${ID:-?}'. patch supports Debian, Ubuntu and their derivatives; diagnose and migrate-plan still work."
  [[ "$CODENAME" != unknown ]] || die "Cannot determine the ${DISTRO} release this system is built on. Check ${OS_RELEASE}."
}

build_sources(){
  ARCHIVE_HOST=""; CHECK_URL=""; NEW_SOURCES=""
  [[ "$DISTRO" != unknown && "$CODENAME" != unknown ]] || return 0
  if [[ "$DISTRO" == debian ]]; then
    local major secsuite
    major="$(debian_major "$CODENAME")"; major="${major:-${VER%%.*}}"
    if [[ -n "$major" && "$major" -ge 11 ]]; then secsuite="${CODENAME}-security"; else secsuite="${CODENAME}/updates"; fi
    ARCHIVE_HOST="archive.debian.org"
    NEW_SOURCES="# Managed by apt-patch.sh — EOL archive for ${CODENAME}
deb http://archive.debian.org/debian ${CODENAME} main contrib non-free
deb http://archive.debian.org/debian-security ${secsuite} main contrib non-free"
    CHECK_URL="http://archive.debian.org/debian/dists/${CODENAME}/Release"
  else
    ARCHIVE_HOST="old-releases.ubuntu.com"
    NEW_SOURCES="# Managed by apt-patch.sh — EOL archive for ${CODENAME}
deb http://old-releases.ubuntu.com/ubuntu ${CODENAME} main restricted universe multiverse
deb http://old-releases.ubuntu.com/ubuntu ${CODENAME}-updates main restricted universe multiverse
deb http://old-releases.ubuntu.com/ubuntu ${CODENAME}-security main restricted universe multiverse"
    CHECK_URL="http://old-releases.ubuntu.com/ubuntu/dists/${CODENAME}/Release"
  fi
}

# ---- archive signature ----------------------------------------------------
# APT rejects an expired key and a forged signature with the same kind of error,
# and [trusted=yes] silences both. So with --trust-archive APT gets the mark only
# through a temporary source list, and this check then insists that the exact
# Release files APT stored are signed by a key from the installed keyring. The
# only thing it forgives is that the key has expired.
ARCHIVE_LIST=""
# APT before 1.1 says KEYEXPIRED where newer versions say EXPKEYSIG.
SIG_ERRORS="EXPKEYSIG|KEYEXPIRED|NO_PUBKEY|is not signed|signatures were invalid|signatures couldn't be verified"
use_trusted_list(){
  ARCHIVE_LIST="$(mktemp)"; chmod 644 "$ARCHIVE_LIST"
  sed 's/^deb /deb [trusted=yes] /' <<<"$NEW_SOURCES" > "$ARCHIVE_LIST"
  APT_OPTS+=(-o "Dir::Etc::sourcelist=${ARCHIVE_LIST}")
}

signed_by_known_key(){ # $1.. gpgv file arguments
  local ring status
  for ring in "${KEYRINGS[@]}"; do
    [[ -s "$ring" ]] || continue
    status="$(gpgv --status-fd 1 --keyring "$ring" "$@" 2>/dev/null || true)"
    grep -qE '^\[GNUPG:\] (BADSIG|REVKEYSIG)' <<<"$status" && continue
    grep -qE '^\[GNUPG:\] (GOODSIG|EXPKEYSIG)' <<<"$status" \
      && grep -q '^\[GNUPG:\] VALIDSIG' <<<"$status" && return 0
  done
  return 1
}

fetch(){ # $1 url, $2 file
  if command -v curl >/dev/null 2>&1; then curl -sfL -o "$2" "$1"; else wget -q -O "$2" "$1"; fi
}

verify_archive(){ # every OS source line must have a verified Release file
  local type url suite rest base name sig ok_=1
  while read -r type url suite rest; do
    [[ "$type" == deb ]] || continue
    base="${url}/dists/${suite}"
    name="${APT_LISTS}/$(sed 's#^[a-z]*://##; s#/#_#g' <<<"$base")"
    if [[ -s "${name}_InRelease" ]]; then
      # nothing may stand outside the signed block
      if [[ "$(head -n 1 "${name}_InRelease")" == "-----BEGIN PGP SIGNED MESSAGE-----" \
            && "$(tail -n 1 "${name}_InRelease")" == "-----END PGP SIGNATURE-----" \
            && "$(grep -c '^-----BEGIN PGP' "${name}_InRelease")" == 2 ]] \
         && signed_by_known_key "${name}_InRelease"; then
        ok "  signature verified: ${suite}"; continue
      fi
    elif [[ -s "${name}_Release" ]]; then
      sig="$(mktemp)"
      if fetch "${base}/Release.gpg" "$sig" && signed_by_known_key "$sig" "${name}_Release"; then
        rm -f "$sig"; ok "  signature verified: ${suite}"; continue
      fi
      rm -f "$sig"
    fi
    warn "  no valid archive signature: ${suite}"; ok_=0
  done <<<"$NEW_SOURCES"
  [[ "$ok_" == 1 ]]
}

cleanup(){
  if [[ "$SOURCES_CHANGED" == 1 && "$KEEP_ARCHIVE" == 0 ]]; then restore_main; fi
  restore_sources
  [[ -z "$ARCHIVE_LIST" ]] || rm -f "$ARCHIVE_LIST"
}

# ---- evidence -------------------------------------------------------------
# Only these directories are closed. A stricter umask for the whole script would
# also reach APT, and its indexes have to stay readable for everyone.
private_dir(){ mkdir -p "$@" && chmod 700 "$@"; }
new_evid(){ RUN_ID="$(hostname -s)-$(date +%Y%m%d-%H%M%S)"; EVID="${EVID_ROOT}/${RUN_ID}"; private_dir "$EVID_ROOT" "$EVID"; info "Evidence: ${EVID}"; }
# "latest" moves only once the state before the upgrade is recorded: verify and
# bundle must not pick up a run that was stopped earlier.
publish_evid(){ ln -sfn "$EVID" "${EVID_ROOT}/latest"; }
latest_evid(){ EVID="$(readlink -f "${EVID_ROOT}/latest" 2>/dev/null || true)"; [[ -n "${EVID:-}" && -d "$EVID" ]] || die "No evidence dir. Run 'patch' first."; }

simulate(){ apt-get "${APT_OPTS[@]}" -s dist-upgrade 2>/dev/null; }
pending(){ # number of packages with a newer version, held ones included; fails when unknown
  local out n
  out="$(simulate)" || return 1
  # "5 upgraded, 2 newly installed, 0 to remove and 3 not upgraded."
  n="$(awk '/^[0-9]+ upgraded, /{print $1 + $(NF-2)}' <<<"$out")"
  [[ -n "$n" ]] && echo "$n"
}
kept_back(){ # $1 log -> names under "have been kept back", which APT indents
  awk '/kept back:/{on=1; next} /^[^ ]/{on=0} on{for(i=1;i<=NF;i++) print $i}' "$1" 2>/dev/null | sort -u
}
available_packages(){ grep -h '^Package: ' "$APT_LISTS"/*_Packages 2>/dev/null | awk '{print $2}' | sort -u || true; }
installed_packages(){ dpkg-query -W -f='${Status} ${Package}\n' 2>/dev/null | awk '$3=="installed"{print $4}' | sort -u; }

capture_state(){ # $1 = before|after
  local tag="$1"
  uname -r > "${EVID}/uname-${tag}.txt"
  dpkg -l 2>/dev/null | awk '/^[hi]i/{print $2" "$3}' | sort > "${EVID}/dpkg-${tag}.txt"
  ss -tlnp > "${EVID}/ports-${tag}.txt" 2>/dev/null || true
  failed_units > "${EVID}/failed-${tag}.txt" 2>/dev/null || true
  local sim
  if sim="$(simulate)"; then
    { grep -E '^[0-9]+ upgraded' <<<"$sim" || true; grep '^Inst ' <<<"$sim" || true; } > "${EVID}/upgradable-${tag}.txt"
  else echo "unknown: apt-get -s dist-upgrade failed" > "${EVID}/upgradable-${tag}.txt"; fi
  if command -v apache2ctl >/dev/null 2>&1; then apache2ctl -t > "${EVID}/apache-configtest-${tag}.txt" 2>&1 || true; fi
}

reboot_needed(){
  [[ -f /var/run/reboot-required ]] && return 0
  local run newest
  run="$(uname -r)"
  newest="$(ls -1 "$BOOT_DIR"/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -1 || true)"
  [[ -n "$newest" && "$newest" != "$run" ]]
}

# ---- source files ---------------------------------------------------------
# Until the upgrade starts, a stopped run puts everything back as it was. After
# that the archive stays, because the host needs it to finish or repair.
SOURCES_CHANGED=0; KEEP_ARCHIVE=0; HAD_MAIN=0; BACKUP=""
STASH="${BACKUP_ROOT}/set-aside"   # on disk, so a killed run can be recovered

active_sources(){ # print the active lines of the given files
  awk '/^[[:space:]]*(deb|deb-src)[[:space:]]/ || /^[[:space:]]*(URIs|Suites):/' "$@" 2>/dev/null | sed 's/^[[:space:]]*//'
}
is_retired_mirror(){ # $1 file -> 0 when every source in it is a regular vendor mirror
  local hosts
  hosts="$(active_sources "$1" | grep -oE '[a-z+]+://[^/[:space:]]+' | sed -E 's#.*(://|@)##; s#:[0-9]+$##' || true)"
  [[ -n "$hosts" ]] || return 1
  ! grep -qvE '^((deb|http|httpredir|security|security-cdn|cdn|cdn-fastly\.deb|ftp[0-9]*(\.[a-z]+)?)\.debian\.org|([a-z0-9-]+\.)*(archive|security|ports)\.ubuntu\.com)$' <<<"$hosts"
}

backup_sources(){ # original files for the operator, a copy without passwords as evidence
  local f
  BACKUP="${BACKUP_ROOT}/${RUN_ID}"
  private_dir "$BACKUP_ROOT" "$BACKUP" && mkdir -p "${BACKUP}/sources.list.d" "${EVID}/sources.redacted" \
    && { [[ ! -e "$SOURCES_MAIN" ]] || cp -a "$SOURCES_MAIN" "${BACKUP}/sources.list"; } \
    && { [[ ! -d "$SOURCES_D" ]] || cp -a "$SOURCES_D"/. "${BACKUP}/sources.list.d/"; } \
    || die "Cannot back up the APT sources to ${BACKUP}. Nothing was changed."
  if [[ -e "$SOURCES_MAIN" ]]; then HAD_MAIN=1; fi
  for f in "$SOURCES_MAIN" "$SOURCES_D"/*.list "$SOURCES_D"/*.sources; do
    [[ ! -f "$f" ]] || redact < "$f" > "${EVID}/sources.redacted/$(basename "$f")"
  done
  ok "Original sources backed up: ${BACKUP}"
}
write_main(){
  SOURCES_CHANGED=1
  printf '%s\n' "$NEW_SOURCES" > "$SOURCES_MAIN"
  chmod 644 "$SOURCES_MAIN"
}
restore_main(){
  if [[ "$HAD_MAIN" == 1 ]]; then cp -a "${BACKUP}/sources.list" "$SOURCES_MAIN"; else rm -f "$SOURCES_MAIN"; fi
  SOURCES_CHANGED=0
  info "  ${SOURCES_MAIN} is back as it was before this run."
}

stash_sources(){ # $1 = 1 to keep third-party sources active
  local f moved=0
  private_dir "$BACKUP_ROOT" "$STASH"
  for f in "$SOURCES_D"/*.list "$SOURCES_D"/*.sources; do
    [[ -f "$f" ]] || continue
    if is_retired_mirror "$f"; then info "  set aside vendor mirror: $(basename "$f") (the archive replaces it)"
    elif [[ "$1" == 1 ]]; then warn "  keeping third-party source: $(basename "$f") (--with-thirdparty)"; continue
    else info "  set aside third-party source: $(basename "$f")"; fi
    mv -f "$f" "$STASH/"; moved=1
  done
  [[ "$moved" == 1 ]] || info "  (nothing to set aside in ${SOURCES_D})"
}
restore_sources(){
  local f name n=0
  for f in "$STASH"/*; do
    [[ -f "$f" ]] || continue
    name="$(basename "$f")"
    if [[ -e "${SOURCES_D}/${name}" ]]; then
      warn "  ${SOURCES_D}/${name} exists, the version set aside stays in ${STASH}"; continue
    fi
    if [[ "$KEEP_ARCHIVE" == 1 ]] && is_retired_mirror "$f"; then
      mv -f "$f" "${SOURCES_D}/${name}.disabled"; info "  disabled: ${name} (its mirror no longer carries this release)"
    else mv -f "$f" "${SOURCES_D}/"; n=$((n + 1)); fi
  done
  rmdir "$STASH" 2>/dev/null || true
  [[ "$n" == 0 ]] || info "  restored ${n} source file(s)."
}

write_summary(){
  {
    echo "Remediation summary: $(fqdn)"
    echo "Date:            $(date)"
    echo "OS:              ${PRETTY_NAME:-?} (${CODENAME}, ${ARCH}, ${DISTRO})"
    echo "Init:            ${INIT}"
    echo "Kernel before:   $(cat "${EVID}/uname-before.txt" 2>/dev/null)"
    echo "Kernel now:      $(uname -r)"
    echo "Patch source:    ${ARCHIVE_HOST}"
    echo
    echo "Outstanding upgrades after run:"
    head -1 "${EVID}/upgradable-after.txt" 2>/dev/null
    echo
    echo "Package count before/after:"
    wc -l "${EVID}/dpkg-before.txt" "${EVID}/dpkg-after.txt" 2>/dev/null
  } > "${EVID}/SUMMARY.txt"
  ok "Summary: ${EVID}/SUMMARY.txt"
}

# ---- commands -------------------------------------------------------------
diagnose_update(){ # try the sources without touching the host's own indexes
  local tmp out rc=0 bad
  tmp="$(mktemp -d)"; mkdir "$tmp/partial"; chmod 755 "$tmp" "$tmp/partial"
  out="$(apt-get "${APT_OPTS[@]}" -o "Dir::State::Lists=${tmp}" -o "Dir::Cache::pkgcache=" -o "Dir::Cache::srcpkgcache=" update 2>&1)" || rc=$?
  rm -rf "${tmp:?}"
  bad="$(grep -E '^(E|W|Err)[: ]|404|NO_PUBKEY|KEYEXPIRED|EXPKEYSIG' <<<"$out" | redact | sed 's/^/  /' | awk 'NR<=12' || true)"
  if [[ -n "$bad" ]]; then echo "$bad"; elif [[ "$rc" == 0 ]]; then echo "  (clean)"; fi
  if [[ "$rc" != 0 ]]; then echo "  FAILED (exit ${rc})"; fi
}
cmd_diagnose(){
  local f
  need_root; detect_init; detect_distro; build_sources
  echo "==================== DIAGNOSE: $(fqdn) ===================="
  echo "OS:            ${PRETTY_NAME:-?}  (codename: ${CODENAME}, arch: ${ARCH})"
  echo "Distro/init:   ${DISTRO}$([[ "$DERIV" == 1 ]] && echo ' (derivative)') / ${INIT}"
  echo "Kernel:        $(uname -r)"
  echo -n "Archive reachable (${ARCHIVE_HOST}): "
  if [[ -z "$CHECK_URL" ]]; then echo "unknown release"; elif reachable "$CHECK_URL"; then echo YES; else echo "NO (check access/DNS)"; fi
  echo "Current APT sources:"
  { active_sources "$SOURCES_MAIN" || true; for f in "$SOURCES_D"/*.list "$SOURCES_D"/*.sources; do [[ ! -f "$f" ]] || active_sources "$f"; done; } \
    | redact | sed 's/^/  /' | awk 'NR<=20' || true
  echo "apt-get update (current sources, into a temporary directory):"; diagnose_update
  local n; n="$(pending)" || n="unknown (apt-get -s dist-upgrade failed)"
  echo "Pending upgrades (stored indexes): ${n}"
  echo "Web-facing listeners:"; ss -tlnp 2>/dev/null | grep -E ':(80|443)\b' | grep -oE '"[a-z0-9_-]+"' | sort -u | sed 's/^/  /' || echo "  (none on 80/443)"
  preflight_risk
  if [[ ${#RISK[@]} -eq 0 ]]; then echo "Risk: none elevated"
  else echo "Risk signals:"; printf '  - %s\n' "${RISK[@]}"; fi
  if [[ ${#RISK[@]} -ge 2 ]]; then echo "  => REBUILD candidate (patch would require --force)"; fi
  echo "==============================================================="
}

cmd_patch(){
  local auto_yes=0 dist=0 keep_tp=0; TRUST_ARCHIVE=0; FORCE=0
  for a in "$@"; do case "$a" in
    --yes) auto_yes=1 ;; --dist-upgrade) dist=1 ;; --with-thirdparty) keep_tp=1 ;; --trust-archive) TRUST_ARCHIVE=1 ;; --force) FORCE=1 ;;
    *) die "Unknown option for patch: $a" ;;
  esac; done
  need_root; detect_init; detect_distro; require_known_release; build_sources
  if [[ -d "$STASH" ]]; then warn "An earlier run was cut off. Putting its sources back:"; restore_sources; fi

  echo; warn "Host: $(fqdn)  |  ${PRETTY_NAME:-?} (${CODENAME}, ${ARCH}) | init: ${INIT}"
  [[ "$DERIV" == 0 ]] || warn "Detected as a ${DISTRO} derivative: archive URLs assume ${DISTRO}; verify before proceeding."
  preflight_risk; preflight_gate
  confirm "Has a VMware/vCenter snapshot of this server been taken?" || die "Aborted. Take a snapshot first, then re-run."
  new_evid

  info "== PHASE 1: source preparation =="
  reachable "$CHECK_URL" || die "Archive not reachable: ${CHECK_URL}. This release may still be supported (use normal mirrors) or access is blocked."
  backup_sources
  trap cleanup EXIT
  write_main
  ok "Wrote archive sources to ${SOURCES_MAIN}:"; sed 's/^/    /' "$SOURCES_MAIN"
  if [[ "$TRUST_ARCHIVE" == 1 ]]; then
    use_trusted_list
    warn "  --trust-archive: expired signing keys are accepted for this run only."
  fi
  stash_sources "$keep_tp"
  # clear any stale/corrupt cached index files (e.g. DATA_ERROR_MAGIC on Translation-*)
  rm -rf "${APT_LISTS:?}"/partial/* "${APT_LISTS:?}"/*Translation* 2>/dev/null || true

  info "== PHASE 2: refresh indexes + capture BEFORE =="
  set +e
  apt-get "${APT_OPTS[@]}" update 2>&1 | redact | tee "${EVID}/apt-update.log" | tail -10
  local urc="${PIPESTATUS[0]}"
  set -e
  # EOL archives are signed with EXPIRED keys (EXPKEYSIG) / missing keys (NO_PUBKEY).
  # This is inherent to archive.debian.org; it cannot be "fixed" by updating the keyring.
  if [[ "$TRUST_ARCHIVE" == 1 ]]; then
    verify_archive || { rm -f "${APT_LISTS:?}/${ARCHIVE_HOST:?}"_*; die "Stopped before the upgrade: the archive is not signed by a key in this host's keyring. If the keyring is missing, reinstall ${DISTRO}-archive-keyring or ${DISTRO}-keyring from a verified copy. Otherwise something on the network may be altering the download."; }
  elif grep -qiE "$SIG_ERRORS" "${EVID}/apt-update.log" 2>/dev/null; then
    warn "The EOL archive is signed with EXPIRED or missing keys:"
    grep -iE "$SIG_ERRORS" "${EVID}/apt-update.log" | sed 's/^/    /' | head -6 || true
    echo
    warn "Expired keys are normal for EOL releases, and updating the keyring does not clear"
    warn "them. Re-run with --trust-archive to accept them. The signatures are still checked:"
    echo -e "    ${c_grn}$0 patch --trust-archive${c_off}"
    die "Stopped: APT cannot verify an EOL archive without --trust-archive."
  fi
  # Stale or missing indexes would later look like "no outstanding upgrades".
  if [[ "$urc" -ne 0 ]] || grep -qE 'Failed to fetch|Some index files failed' "${EVID}/apt-update.log"; then
    die "apt-get update did not refresh every index (exit ${urc}). Nothing was upgraded. See ${EVID}/apt-update.log"
  fi
  capture_state before; publish_evid; ok "Captured."

  info "== PHASE 3: upgrade =="
  local action=upgrade; [[ "$dist" == 1 ]] && action=dist-upgrade
  info "Action: apt-get ${action}"
  KEEP_ARCHIVE=1
  set +e
  if [[ "$auto_yes" == 1 ]]; then
    # Changed configuration files are kept; the package's version lands next to them as *.dpkg-dist.
    DEBIAN_FRONTEND=noninteractive apt-get "${APT_OPTS[@]}" -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -y "$action" 2>&1 | tee "${EVID}/apt-upgrade.log"
  else
    apt-get "${APT_OPTS[@]}" "$action" 2>&1 | tee "${EVID}/apt-upgrade.log"
  fi
  local rc="${PIPESTATUS[0]}"; set -e
  redact < "${EVID}/apt-upgrade.log" > "${EVID}/apt-upgrade.tmp" && mv "${EVID}/apt-upgrade.tmp" "${EVID}/apt-upgrade.log"
  restore_sources
  [[ "$rc" -eq 0 ]] || die "apt-get ${action} ended with exit ${rc} (aborted or error). See ${EVID}/apt-upgrade.log"
  ok "Upgrade complete."

  info "== PHASE 4: capture AFTER + validation =="
  capture_state after
  dpkg -l 2>/dev/null | awk '/^ii/ && ($2 ~ /^(apache2|nginx|openssl|libssl|linux-image|openssh-server|libc6|systemd)/){print $2" "$3}' > "${EVID}/versions-after.txt" || true
  if command -v apache2ctl >/dev/null 2>&1; then
    if apache2ctl -t >/dev/null 2>&1; then ok "apache2 configtest OK."; else warn "apache2ctl -t reports an error, check before reboot."; fi
  fi

  # kept-back packages (need dist-upgrade)
  local kept; kept="$(kept_back "${EVID}/apt-upgrade.log")"
  if [[ -n "$kept" && "$dist" == 0 ]]; then warn "Some packages were kept back; re-run with --dist-upgrade to complete: $(paste -sd' ' - <<<"$kept")"; fi

  local pend
  if ! pend="$(pending)"; then warn "Cannot tell whether upgrades are pending: apt-get -s dist-upgrade failed."
  elif [[ "$pend" -eq 0 ]]; then ok "No outstanding upgrades. <- key ticket evidence."
  else warn "${pend} upgrade(s) still pending (see ${EVID}/upgradable-after.txt / try --dist-upgrade)."; fi

  write_summary

  info "== PHASE 5: reboot =="
  reboot_needed && warn "Kernel/library updates require a reboot (/var/run/reboot-required or newer kernel installed)." \
               || info "Reboot not strictly flagged, but advised after a large upgrade."
  if confirm "Reboot now?"; then
    info "Rebooting (${INIT}). After boot run:  $0 verify [https://test-portal]"; do_reboot
  else
    warn "Reboot skipped. After a manual reboot run:  $0 verify [https://test-portal]"
  fi
}

web_ports(){ grep -oE ':(80|443)\b' "$1" 2>/dev/null | sort -u | paste -sd' ' - || true; }

test_portal(){ # $1 url, $2 = 1 to skip the certificate check -> 0 on HTTP 2xx/3xx
  local code="" err="" note=""
  if [[ "$2" == 1 ]]; then note=" (TLS certificate NOT checked, --insecure)"; fi
  if command -v curl >/dev/null 2>&1; then
    local opt=(-sS -o /dev/null -w '%{http_code}' --max-time 30); [[ "$2" == 0 ]] || opt+=(-k)
    err="$(mktemp)"; code="$(curl "${opt[@]}" "$1" 2>"$err")" || code=""
  else
    local opt=(-S -O /dev/null --timeout=30 --tries=1); [[ "$2" == 0 ]] || opt+=(--no-check-certificate)
    err="$(mktemp)"; wget "${opt[@]}" "$1" 2>"$err" || true
    code="$(awk '$1 ~ /^HTTP\//{c=$2} END{print c}' "$err")"
  fi
  local rc=1
  case "$code" in
    [23][0-9][0-9]) ok "  HTTP ${code}${note}"; rc=0 ;;
    [1-9][0-9][0-9]) warn "  HTTP ${code}${note}" ;;
    *) warn "  no answer: $(tail -n 1 "$err")"
       if grep -qi certificate "$err"; then warn "  For an internal certificate add --insecure."; fi ;;
  esac
  rm -f "$err"; return "$rc"
}

cmd_verify(){
  local do_reset=0 portal="" insecure=0 a rc=0
  for a in "$@"; do case "$a" in
    --reset-failed) do_reset=1 ;; --insecure) insecure=1 ;; http://*|https://*) portal="$a" ;;
    *) die "Unknown option for verify: $a" ;;
  esac; done
  need_root; detect_init; detect_distro; latest_evid
  verify_checks "$do_reset" "$portal" "$insecure" 2>&1 | tee "${EVID}/verify.txt" || rc=$?
  info "Recorded in ${EVID}/verify.txt  (bundle with: $0 bundle)"
  return "$rc"
}

verify_checks(){ # $1 reset failed units, $2 portal url, $3 insecure -> 1 when something is wrong
  local do_reset="$1" portal="$2" insecure="$3" bad=0
  echo "==================== POST-REBOOT VERIFY: $(fqdn) ===================="
  echo "Date:           $(date)"
  echo "Kernel:         $(uname -r)"
  if reboot_needed; then warn "A reboot is still pending."; bad=1; fi
  echo "System state:   $(sys_state)"

  if [[ "$INIT" == systemd ]]; then
    local current baseline newf="" pre="" u st
    current="$(failed_units)"
    if [[ -z "$current" ]]; then ok "No failed units."
    else
      echo "Failed units:"; sed 's/^/  /' <<<"$current"
      if [[ -f "${EVID}/failed-before.txt" ]]; then
        baseline="$(sort -u "${EVID}/failed-before.txt")"
        pre="$(comm -12 <(echo "$baseline") <(echo "$current") | grep -v '^$' || true)"
        newf="$(comm -13 <(echo "$baseline") <(echo "$current") | grep -v '^$' || true)"
      else warn "  (no state from before the patch; every failure counts as new)"; newf="$current"; fi
      if [[ -n "$pre"  ]]; then warn "  Pre-existing (failed before patch): $(paste -sd' ' - <<<"$pre")"; fi
      if [[ -n "$newf" ]]; then warn "  NEW since patch/reboot:             $(paste -sd' ' - <<<"$newf")"; bad=1; fi
      for u in $current; do
        st="$(systemctl is-enabled "$u" 2>/dev/null || true)"
        if [[ "$st" != disabled ]]; then warn "  '${u}' is ${st:-unknown}: real failure, investigate."
        elif [[ "$do_reset" == 0 ]]; then info "  '${u}' is disabled; clear with:  systemctl reset-failed ${u}"
        elif confirm "  Reset failed DISABLED unit '${u}'?"; then systemctl reset-failed "$u" && ok "  reset-failed ${u}"; fi
      done
    fi
  else
    warn "sysvinit host: no aggregate failed-unit state. Checking key services by port/status instead."
  fi

  echo "Web services:  apache2=$(svc_active apache2) nginx=$(svc_active nginx)"
  ss -tlnp > "${EVID}/ports-after-reboot.txt" 2>/dev/null || true
  if [[ -f "${EVID}/ports-before.txt" ]]; then
    local was now
    was="$(web_ports "${EVID}/ports-before.txt")"; now="$(web_ports "${EVID}/ports-after-reboot.txt")"
    if [[ "$was" == "$now" ]]; then ok "  Ports 80/443: as before the patch (${now:-none listening})."
    else warn "  Ports 80/443 differ: before the patch '${was:-none}', now '${now:-none}'."; bad=1; fi
  else warn "  No port list from before the patch to compare with."; fi
  if [[ -n "$portal" ]]; then
    echo "Functional test: $(redact <<<"$portal")"; test_portal "$portal" "$insecure" || bad=1
  fi
  echo "======================================================================"
  if [[ "$bad" == 0 ]]; then ok "Verification passed."; else warn "Verification found problems, see above."; fi
  return "$bad"
}

cmd_cleanup_kernels(){
  need_root
  local sim list
  sim="$(apt-get -s autoremove --purge 2>&1)" || die "apt-get -s autoremove failed: $(tail -n 3 <<<"$sim")"
  list="$(awk '/^(Remv|Purg) /{print "  "$2" "$3}' <<<"$sim")"
  if [[ -z "$list" ]]; then ok "Nothing to remove."; return 0; fi
  info "These packages would be removed, with their configuration files:"; echo "$list"
  confirm "Remove all of the packages above?" || { info "Skipped."; return 0; }
  DEBIAN_FRONTEND=noninteractive apt-get -y autoremove --purge
  ok "Done. Installed kernels:"; dpkg -l 'linux-image-*' 2>/dev/null | awk '/^ii/{print "  "$2}'
}

cmd_migrate_plan(){
  need_root; detect_init; detect_distro
  local out h avail
  out="${REPORT_DIR}/migrate-plan-$(hostname -s).md"; h="$(fqdn)"
  have(){ command -v "$1" >/dev/null 2>&1; }
  info "Building migration-assessment report -> ${out}"
  {
    echo "# Migration assessment — ${h}"
    echo; echo "_Generated $(date) by apt-patch.sh migrate-plan_"; echo
    echo "## System"; echo
    echo "| Field | Value |"; echo "|---|---|"
    echo "| Hostname | ${h} |"
    echo "| OS | ${PRETTY_NAME:-?} (codename ${CODENAME}) |"
    echo "| Architecture | ${ARCH} |"
    echo "| Init system | ${INIT} |"
    echo "| Kernel | $(uname -r) |"
    echo "| Virtualization | $(systemd-detect-virt 2>/dev/null || echo unknown) |"
    echo "| CPU cores | $(nproc 2>/dev/null || echo '?') |"
    echo "| Memory | $(free -h 2>/dev/null | awk '/Mem:/{print $2}') |"
    echo "| Root FS used | $(df -h / 2>/dev/null | awk 'NR==2{print $3" / "$2" ("$5")"}') |"
    echo "| IPv4 | $(hostname -I 2>/dev/null | tr ' ' ',' | sed 's/,$//') |"
    echo
    echo "## Listening sockets (TCP)"; echo; echo '```'
    ss -tlnp 2>/dev/null | awk 'NR>1{print $4"  "$6}' | sed -E 's/users:\(\("([^"]+)".*/\1/' | sort -u || true
    echo '```'; echo
    echo "## Application stacks detected"; echo
    { have apache2ctl && echo "- Apache: $(apache2ctl -v 2>/dev/null | awk -F': ' '/version/{print $2; exit}')";
      have nginx && echo "- nginx: $(nginx -v 2>&1 | sed 's#.*/##')";
      have php && echo "- PHP: $(php -v 2>/dev/null | head -1 | awk '{print $2}')";
      have docker && echo "- Docker: $(docker --version 2>/dev/null | awk '{print $3}' | tr -d ,)";
      have mysql && echo "- MySQL/MariaDB client present";
      true;
    } 2>/dev/null
    have apache2ctl || have nginx || echo "- (no web server detected)"
    echo
    echo "## Package inventory"; echo
    echo "- Total installed packages: **$(installed_packages | wc -l)**"
    echo
    echo "### Packages not available from any configured repo (obsolete / third-party / local)"; echo
    echo "Installed packages with no candidate in the current APT indexes — these need"; echo "re-provisioning or a vendor repo on the target OS:"; echo; echo '```'
    avail="$(available_packages)"
    if [[ -n "$avail" ]]; then
      comm -23 <(installed_packages) <(echo "$avail")
    else
      echo "(no package indexes present — run apt-get update against the archive first for accurate detection)"
    fi
    echo '```'; echo
    echo "## Migration notes"; echo
    if [[ "$DISTRO" == debian ]]; then
      echo "- **Recommended target:** current Debian stable (12/13) via staged dist-upgrade, or rebuild."
      echo "- **Bridge:** Freexian ELTS provides post-EOL security patches for older Debian."
    elif [[ "$DISTRO" == ubuntu ]]; then
      echo "- **Recommended target:** a supported Ubuntu LTS (rebuild or do-release-upgrade), or migrate."
      echo "- **Bridge:** Ubuntu Pro (ESM) provides post-EOL security patches."
    else
      echo "- **Recommended target:** a supported release (this tool does not know '${ID:-?}')."
    fi
    [[ "$ARCH" == i386 ]] && echo "- **NOTE: i386 (32-bit).** Modern releases drop 32-bit x86; plan an amd64 rebuild."
    [[ "$INIT" != systemd ]] && echo "- **NOTE: ${INIT} init** (not systemd); target release uses systemd — expect unit/service changes."
    echo
  } > "$out"
  ok "Report written: ${out}"
}

# Versions before 1.4 kept the original sources, passwords included, among the evidence.
cmd_bundle(){ need_root; latest_evid; local o="${EVID}.tar.gz"; (umask 077; tar -czf "$o" --exclude='sources.list.backup' --exclude='sources.list.d.backup' -C "$(dirname "$EVID")" "$(basename "$EVID")"); ok "Bundled: ${o}"; echo "$o"; }

# ---- preflight risk assessment -------------------------------------------
declare -a RISK
preflight_risk(){
  RISK=()
  case "$ARCH" in
    i386|armel|armhf|powerpc|mips*) RISK+=("32-bit/legacy arch (${ARCH}); modern releases drop it — rebuild likely targets a different arch") ;;
  esac
  local run newest
  run="$(uname -r)"
  newest="$(ls -1 "$BOOT_DIR"/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -1 || true)"
  [[ -n "$newest" && "$newest" != "$run" ]] && RISK+=("running kernel ${run} is not the newest installed (${newest}) — a prior upgrade was never rebooted")
  local have_pkgs; have_pkgs="$(installed_packages || true)"
  if grep -qiE '^(xserver-xorg-core|lightdm|gdm3?|libreoffice-core|gnome-shell|task-desktop)$' <<<"$have_pkgs"; then
    RISK+=("desktop packages present (Xorg / display-manager / LibreOffice) on a server")
  fi
  [[ "$INIT" != systemd ]] && RISK+=("legacy init (${INIT}); a supported target uses systemd — expect service/unit changes")
  local avail obs
  avail="$(available_packages)"
  if [[ -n "$avail" ]]; then
    obs="$(comm -23 <(echo "$have_pkgs") <(echo "$avail") | wc -l)"
    [[ "${obs:-0}" -gt 150 ]] && RISK+=("${obs} installed packages have no candidate in the archive — system was likely dragged across releases")
  fi
  return 0   # a false [[ ]] above must not end the script under set -e
}
preflight_gate(){ # honors FORCE
  if [[ ${#RISK[@]} -eq 0 ]]; then ok "Preflight: no elevated-risk signals."; return 0; fi
  warn "Preflight risk signals (${#RISK[@]}):"; printf '    - %s\n' "${RISK[@]}"
  if [[ ${#RISK[@]} -ge 2 ]]; then
    echo
    warn "This host looks like a REBUILD candidate, not a patch target."
    warn "Automated patching risks leaving it unbootable/half-upgraded; migrating the"
    warn "application to a fresh supported build is the sounder path."
    if [[ "${FORCE:-0}" == 1 ]]; then
      warn "--force is set — proceeding anyway. You own the risk (ensure snapshot + console access)."
    else
      warn "To override and patch anyway, re-run with --force."
      die "Stopped by preflight (high risk). Re-run with --force to override."
    fi
  fi
  return 0
}

main(){
  local cmd="${1:-}"; shift || true
  case "$cmd" in
    diagnose)        cmd_diagnose ;;
    migrate-plan)    cmd_migrate_plan ;;
    patch)           cmd_patch "$@" ;;
    cleanup-kernels) cmd_cleanup_kernels ;;
    verify)          cmd_verify "$@" ;;
    bundle)          cmd_bundle ;;
    *) sed -n '/^# Commands:/,/^# WARNING/p' "$0" | sed '$d'; exit 1 ;;
  esac
}
# Run only when executed, so the tests can source the functions. BASH_SOURCE is
# empty when the script arrives on standard input (ssh host 'bash -s' < apt-patch.sh).
if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then main "$@"; fi
