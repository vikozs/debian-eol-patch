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
#   ./apt-patch.sh verify [URL] [--reset-failed]   # post-reboot validation (+ optional portal test)
#   ./apt-patch.sh bundle                          # tar.gz the evidence directory for the ticket
#
# WARNING: an EOL release receives NO new vendor patches. This installs every
# patch that existed up to EOL; vulnerabilities disclosed afterwards are not
# fixable by patching. The durable fix is a dist-upgrade to a supported release
# or migration. Debian bridge: Freexian ELTS. See README.
# ---------------------------------------------------------------------------

set -euo pipefail

SOURCES_MAIN="/etc/apt/sources.list"
SOURCES_D="/etc/apt/sources.list.d"
EVID_ROOT="/root/apt-patch-evidence"
KEEP_KERNELS=2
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
need_root(){ [[ "$(id -u)" -eq 0 ]] || die "Run as root."; }

reachable(){ # $1 url -> 0 if fetchable
  if command -v curl >/dev/null 2>&1; then curl -sfL -o /dev/null "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q -O /dev/null "$1"
  else die "Neither curl nor wget available."; fi
}

# ---- init abstraction -----------------------------------------------------
detect_init(){ case "$(cat /proc/1/comm 2>/dev/null || true)" in systemd) INIT=systemd;; *) INIT=sysv;; esac; }
svc_active(){ # $1 service -> echo active|inactive
  if [[ "$INIT" == systemd ]]; then systemctl is-active "$1" 2>/dev/null || echo inactive
  else service "$1" status >/dev/null 2>&1 && echo active || echo inactive; fi
}
sys_state(){ [[ "$INIT" == systemd ]] && (systemctl is-system-running 2>/dev/null || true) || echo "sysvinit (no aggregate state)"; }
failed_units(){ [[ "$INIT" == systemd ]] && systemctl list-units --state=failed --no-legend --plain 2>/dev/null | awk '{print $1}' | sort -u || true; }
do_reboot(){ if [[ "$INIT" == systemd ]]; then systemctl reboot; else shutdown -r now; fi; }

# ---- distro / archive detection ------------------------------------------
detect_distro(){
  [[ -r /etc/os-release ]] || die "No /etc/os-release."
  # shellcheck disable=SC1091
  . /etc/os-release
  DERIV=0
  # codename: try several sources (older Debian lacks VERSION_CODENAME)
  CODENAME="${VERSION_CODENAME:-}"
  [[ -z "$CODENAME" ]] && CODENAME="$(lsb_release -cs 2>/dev/null || true)"
  # from VERSION="9 (stretch)" -> stretch
  [[ -z "$CODENAME" || "$CODENAME" == "n/a" ]] && CODENAME="$(sed -n 's/.*(\([a-z][a-z]*\)).*/\1/p' <<<"${VERSION:-}")"
  # Debian: derive from /etc/debian_version if it is a codename (e.g. buster/sid)
  [[ -z "$CODENAME" && -r /etc/debian_version ]] && grep -qiE '^[a-z]+/' /etc/debian_version 2>/dev/null && \
    CODENAME="$(cut -d/ -f1 /etc/debian_version)"
  # last resort: map Debian major -> codename
  if [[ -z "$CODENAME" && "${ID:-}" == debian ]]; then
    case "${VERSION_ID%%.*}" in
      8) CODENAME=jessie;; 9) CODENAME=stretch;; 10) CODENAME=buster;;
      11) CODENAME=bullseye;; 12) CODENAME=bookworm;; 13) CODENAME=trixie;;
    esac
  fi
  [[ -n "$CODENAME" && "$CODENAME" != "n/a" ]] || die "Cannot determine release codename (got '${CODENAME:-}'). Install lsb-release or check /etc/os-release."
  VER="${VERSION_ID:-}"; ARCH="$(dpkg --print-architecture 2>/dev/null || echo '?')"

  case "${ID:-}" in
    debian) DISTRO=debian ;;
    ubuntu) DISTRO=ubuntu ;;
    *)
      case " ${ID_LIKE:-} " in
        *ubuntu*) DISTRO=ubuntu; DERIV=1 ;;
        *debian*) DISTRO=debian; DERIV=1 ;;
        *) die "Unsupported distro ID='${ID:-?}'. diagnose/migrate-plan are read-only and still work; patch supports Debian/Ubuntu." ;;
      esac ;;
  esac
}

build_sources(){
  if [[ "$DISTRO" == debian ]]; then
    local major="${VER%%.*}"
    local secsuite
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

cleanup(){ restore_thirdparty; [[ -z "$ARCHIVE_LIST" ]] || rm -f "$ARCHIVE_LIST"; }

# ---- evidence -------------------------------------------------------------
new_evid(){ EVID="${EVID_ROOT}/$(hostname -s)-$(date +%Y%m%d-%H%M%S)"; mkdir -p "$EVID"; ln -sfn "$EVID" "${EVID_ROOT}/latest"; info "Evidence: ${EVID}"; }
latest_evid(){ EVID="$(readlink -f "${EVID_ROOT}/latest" 2>/dev/null || true)"; [[ -n "${EVID:-}" && -d "$EVID" ]] || die "No evidence dir. Run 'patch' first."; }

capture_state(){ # $1 = before|after
  local tag="$1"
  uname -r > "${EVID}/uname-${tag}.txt"
  dpkg -l 2>/dev/null | awk '/^ii/{print $2" "$3}' | sort > "${EVID}/dpkg-${tag}.txt"
  ss -tlnp > "${EVID}/ports-${tag}.txt" 2>/dev/null || true
  failed_units > "${EVID}/failed-${tag}.txt" 2>/dev/null || true
  apt-get "${APT_OPTS[@]}" -s upgrade 2>/dev/null | grep -E '^[0-9]+ upgraded' > "${EVID}/upgradable-${tag}.txt" || true
  apt list --upgradable 2>/dev/null | grep -v '^Listing' >> "${EVID}/upgradable-${tag}.txt" || true
  if command -v apache2ctl >/dev/null 2>&1; then apache2ctl -t > "${EVID}/apache-configtest-${tag}.txt" 2>&1 || true; fi
}

reboot_needed(){
  [[ -f /var/run/reboot-required ]] && return 0
  local run newest
  run="$(uname -r)"
  newest="$(ls -1 "$BOOT_DIR"/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -1 || true)"
  [[ -n "$newest" && "$newest" != "$run" ]]
}

# move third-party sources aside during the OS transaction; restore afterwards
THIRDPARTY_STASH=""
stash_thirdparty(){
  THIRDPARTY_STASH="$(mktemp -d)"
  shopt -s nullglob
  local moved=0
  for f in "$SOURCES_D"/*.list "$SOURCES_D"/*.sources; do
    mv -f "$f" "$THIRDPARTY_STASH/"; info "  set aside third-party source: $(basename "$f")"; moved=1
  done
  shopt -u nullglob
  [[ "$moved" == 0 ]] && info "  (no third-party sources in ${SOURCES_D})"
  return 0
}
restore_thirdparty(){
  [[ -n "$THIRDPARTY_STASH" && -d "$THIRDPARTY_STASH" ]] || return 0
  shopt -s nullglob
  for f in "$THIRDPARTY_STASH"/*; do mv -f "$f" "$SOURCES_D/"; done
  shopt -u nullglob
  rmdir "$THIRDPARTY_STASH" 2>/dev/null || true
  info "  restored third-party sources."
}

write_summary(){
  {
    echo "Remediation summary — $(hostname -f)"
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
cmd_diagnose(){
  need_root; detect_init; detect_distro; build_sources
  echo "==================== DIAGNOSE: $(hostname -f) ===================="
  echo "OS:            ${PRETTY_NAME:-?}  (codename: ${CODENAME}, arch: ${ARCH})"
  echo "Distro/init:   ${DISTRO}$([[ "$DERIV" == 1 ]] && echo ' (derivative)') / ${INIT}"
  echo "Kernel:        $(uname -r)"
  echo -n "Archive reachable (${ARCHIVE_HOST}): "; reachable "$CHECK_URL" && echo YES || echo "NO (check access/DNS)"
  echo "Current APT sources:"; grep -rhE '^\s*deb ' "$SOURCES_MAIN" "$SOURCES_D"/ 2>/dev/null | sed 's/^/  /' | head -20
  echo "apt-get update (current sources):"
  apt-get "${APT_OPTS[@]}" update 2>&1 | grep -iE 'Err|404|NO_PUBKEY|no longer|Release' | sed 's/^/  /' | head -12 || echo "  (clean)"
  echo -n "Pending upgrades: "; apt list --upgradable 2>/dev/null | grep -vc '^Listing' || true
  echo "Web-facing listeners:"; ss -tlnp 2>/dev/null | grep -E ':(80|443)\b' | grep -oE '"[a-z0-9_-]+"' | sort -u | sed 's/^/  /' || echo "  (none on 80/443)"
  preflight_risk
  if [[ ${#RISK[@]} -eq 0 ]]; then echo "Risk: none elevated"
  else echo "Risk signals:"; printf '  - %s\n' "${RISK[@]}"; [[ ${#RISK[@]} -ge 2 ]] && echo "  => REBUILD candidate (patch would require --force)"; fi
  echo "==============================================================="
}

cmd_patch(){
  local auto_yes=0 dist=0 keep_tp=0; TRUST_ARCHIVE=0; FORCE=0
  for a in "$@"; do case "$a" in
    --yes) auto_yes=1 ;; --dist-upgrade) dist=1 ;; --with-thirdparty) keep_tp=1 ;; --trust-archive) TRUST_ARCHIVE=1 ;; --force) FORCE=1 ;;
  esac; done
  need_root; detect_init; detect_distro; build_sources; new_evid

  echo; warn "Host: $(hostname -f)  |  ${PRETTY_NAME:-?} (${CODENAME}, ${ARCH}) | init: ${INIT}"
  [[ "$DERIV" == 1 ]] && warn "Detected as a ${DISTRO} derivative — archive URLs assume ${DISTRO}; verify before proceeding."
  preflight_risk; preflight_gate
  confirm "Has a VMware/vCenter snapshot of this server been taken?" || die "Aborted. Take a snapshot first, then re-run."

  info "== PHASE 1: source preparation =="
  reachable "$CHECK_URL" || die "Archive not reachable: ${CHECK_URL}. This release may still be supported (use normal mirrors) or access is blocked."
  trap cleanup EXIT
  cp -a "$SOURCES_MAIN" "${EVID}/sources.list.backup" 2>/dev/null || true
  mkdir -p "${EVID}/sources.list.d.backup"; cp -a "$SOURCES_D"/. "${EVID}/sources.list.d.backup/" 2>/dev/null || true
  printf '%s\n' "$NEW_SOURCES" > "$SOURCES_MAIN"
  ok "Wrote archive sources to ${SOURCES_MAIN}:"; sed 's/^/    /' "$SOURCES_MAIN"
  if [[ "$TRUST_ARCHIVE" == 1 ]]; then
    use_trusted_list
    warn "  --trust-archive: expired signing keys are accepted for this run only."
  fi
  if [[ "$keep_tp" == 0 ]]; then stash_thirdparty; else warn "  keeping third-party sources (--with-thirdparty)"; fi
  # clear any stale/corrupt cached index files (e.g. DATA_ERROR_MAGIC on Translation-*)
  rm -rf /var/lib/apt/lists/partial/* /var/lib/apt/lists/*Translation* 2>/dev/null || true

  info "== PHASE 2: refresh indexes + capture BEFORE =="
  set +e
  apt-get "${APT_OPTS[@]}" update 2>&1 | tee "${EVID}/apt-update.log" | tail -10
  local urc="${PIPESTATUS[0]}"
  set -e
  # EOL archives are signed with EXPIRED keys (EXPKEYSIG) / missing keys (NO_PUBKEY).
  # This is inherent to archive.debian.org; it cannot be "fixed" by updating the keyring.
  if [[ "$TRUST_ARCHIVE" == 1 ]]; then
    verify_archive || { rm -f "${APT_LISTS:?}/${ARCHIVE_HOST:?}"_*; die "Stopped before the upgrade: the archive is not signed by a key in this host's keyring. If the keyring is missing, reinstall ${DISTRO}-archive-keyring or ${DISTRO}-keyring from a verified copy. Otherwise something on the network may be altering the download."; }
  elif grep -qiE 'EXPKEYSIG|NO_PUBKEY|is not signed' "${EVID}/apt-update.log" 2>/dev/null; then
    warn "The EOL archive is signed with EXPIRED or missing keys:"
    grep -iE 'EXPKEYSIG|NO_PUBKEY' "${EVID}/apt-update.log" | sed 's/^/    /' | head -6 || true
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
  capture_state before; ok "Captured."

  info "== PHASE 3: upgrade =="
  local action=upgrade; [[ "$dist" == 1 ]] && action=dist-upgrade
  info "Action: apt-get ${action}"
  set +e
  if [[ "$auto_yes" == 1 ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get "${APT_OPTS[@]}" -y "$action" 2>&1 | tee "${EVID}/apt-upgrade.log"
  else
    apt-get "${APT_OPTS[@]}" "$action" 2>&1 | tee "${EVID}/apt-upgrade.log"
  fi
  local rc="${PIPESTATUS[0]}"; set -e
  if [[ "$keep_tp" == 0 ]]; then restore_thirdparty; fi
  [[ "$rc" -eq 0 ]] || die "apt-get ${action} ended with exit ${rc} (aborted or error). See ${EVID}/apt-upgrade.log"
  ok "Upgrade complete."

  info "== PHASE 4: capture AFTER + validation =="
  capture_state after
  dpkg -l 2>/dev/null | awk '/^ii/ && ($2 ~ /^(apache2|nginx|openssl|libssl|linux-image|openssh-server|libc6|systemd)/){print $2" "$3}' > "${EVID}/versions-after.txt" || true
  if command -v apache2ctl >/dev/null 2>&1; then apache2ctl -t >/dev/null 2>&1 && ok "apache2 configtest OK." || warn "apache2ctl -t reports an error — check before reboot."; fi

  # kept-back packages (need dist-upgrade)
  local kept; kept="$(grep -A50 'kept back' "${EVID}/apt-upgrade.log" 2>/dev/null | grep -vE 'kept back' | tr -s ' ' '\n' | grep -v '^$' | head -20 || true)"
  [[ -n "$kept" && "$dist" == 0 ]] && warn "Some packages were kept back; re-run with --dist-upgrade to complete: $(echo "$kept" | paste -sd' ' -)"

  local pend; pend="$(apt list --upgradable 2>/dev/null | grep -vc '^Listing' || true)"
  [[ "$pend" -eq 0 ]] && ok "No outstanding upgrades. <- key ticket evidence." || warn "${pend} upgrade(s) still pending (see below / try --dist-upgrade)."

  write_summary

  info "== PHASE 5: reboot =="
  reboot_needed && warn "Kernel/library updates require a reboot (/var/run/reboot-required or newer kernel installed)." \
               || info "Reboot not strictly flagged, but advised after a large upgrade."
  if confirm "Reboot now?"; then
    ss -tlnp 2>/dev/null | grep -E ':(80|443)\b' > "${EVID}/ports-before-reboot.txt" || true
    info "Rebooting (${INIT}). After boot run:  $0 verify [https://test-portal]"; do_reboot
  else
    warn "Reboot skipped. After a manual reboot run:  $0 verify [https://test-portal]"
  fi
}

cmd_verify(){
  local do_reset=0 portal=""
  for a in "$@"; do case "$a" in --reset-failed) do_reset=1 ;; http*://*) portal="$a" ;; esac; done
  need_root; detect_init; detect_distro; latest_evid
  echo "==================== POST-REBOOT VERIFY: $(hostname -f) ===================="
  echo "Kernel:         $(uname -r)"
  echo "System state:   $(sys_state)"

  if [[ "$INIT" == systemd ]]; then
    local current baseline newf
    current="$(failed_units)"; baseline="$(sort -u "${EVID}/failed-before.txt" 2>/dev/null || true)"
    if [[ -z "$current" ]]; then ok "No failed units."
    else
      echo "Failed units:"; echo "$current" | sed 's/^/  /'
      newf="$(comm -13 <(echo "$baseline") <(echo "$current") 2>/dev/null | grep -v '^$' || true)"
      local pre; pre="$(comm -12 <(echo "$baseline") <(echo "$current") 2>/dev/null | grep -v '^$' || true)"
      [[ -n "$pre"  ]] && warn "  Pre-existing (failed before patch): $(echo "$pre"  | paste -sd' ' -)"
      [[ -n "$newf" ]] && warn "  NEW since patch/reboot:             $(echo "$newf" | paste -sd' ' -)"
      local u st
      for u in $current; do
        st="$(systemctl is-enabled "$u" 2>/dev/null || true)"
        if [[ "$st" == "disabled" || "$st" == "static" ]]; then
          if [[ "$do_reset" == 1 ]]; then confirm "  Reset failed DISABLED unit '${u}'?" && systemctl reset-failed "$u" && ok "  reset-failed ${u}"
          else info "  '${u}' is ${st}; clear with:  systemctl reset-failed ${u}"; fi
        else warn "  '${u}' is ${st} — real failure, investigate."; fi
      done
    fi
  else
    warn "sysvinit host — no aggregate failed-unit state. Checking key services by port/status instead."
  fi

  echo -n "Web services:  "
  { echo -n "apache2=$(svc_active apache2) "; echo -n "nginx=$(svc_active nginx) "; } 2>/dev/null; echo
  ss -tlnp 2>/dev/null | grep -E ':(80|443)\b' > "${EVID}/ports-after-reboot.txt" || true
  if [[ -f "${EVID}/ports-before-reboot.txt" ]]; then
    if diff -q <(grep -oE ':(80|443)\b' "${EVID}/ports-before-reboot.txt"|sort -u) \
               <(grep -oE ':(80|443)\b' "${EVID}/ports-after-reboot.txt" |sort -u) >/dev/null
    then echo "  Ports 80/443: listening as before reboot (OK)."
    else warn "  Ports 80/443 differ pre/post reboot — check."; fi
  fi
  if [[ -n "$portal" ]]; then
    echo "Functional test: ${portal}"; reachable_headers "$portal"
  fi
  echo "======================================================================"
  ok "Verification recorded. Evidence: ${EVID}  (bundle with: $0 bundle)"
}
reachable_headers(){ if command -v curl >/dev/null 2>&1; then curl -kIs "$1" | head -1 | sed 's/^/  /'; else wget -q -S -O /dev/null "$1" 2>&1 | grep -m1 HTTP | sed 's/^/  /'; fi; }

cmd_cleanup_kernels(){
  need_root
  info "Preview (nothing removed):"; apt-get -s autoremove --purge 2>/dev/null | grep -iE 'linux-image|REMOV' | sed 's/^/  /' | head -20 || true
  confirm "Run 'apt-get autoremove --purge' to clear old kernels/packages?" || { info "Skipped."; return 0; }
  DEBIAN_FRONTEND=noninteractive apt-get -y autoremove --purge
  ok "Done. Installed kernels:"; dpkg -l 'linux-image-*' 2>/dev/null | awk '/^ii/{print "  "$2}'
}

cmd_migrate_plan(){
  need_root; detect_init; detect_distro
  local out="/root/migrate-plan-$(hostname -s).md"; local h; h="$(hostname -f)"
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
    } 2>/dev/null
    have apache2ctl || have nginx || echo "- (no web server detected)"
    echo
    echo "## Package inventory"; echo
    echo "- Total installed packages: **$(dpkg -l 2>/dev/null | grep -c '^ii')**"
    echo
    echo "### Packages not available from any configured repo (obsolete / third-party / local)"; echo
    echo "Installed packages with no candidate in the current APT indexes — these need"; echo "re-provisioning or a vendor repo on the target OS:"; echo; echo '```'
    local avail; avail="$(mktemp)"
    grep -h '^Package: ' /var/lib/apt/lists/*_Packages 2>/dev/null | awk '{print $2}' | sort -u > "$avail"
    if [[ -s "$avail" ]]; then
      comm -23 <(dpkg-query -W -f='${Package}\n' 2>/dev/null | sort -u) "$avail"
    else
      echo "(no package indexes present — run apt-get update against the archive first for accurate detection)"
    fi
    rm -f "$avail"
    echo '```'; echo
    echo "## Migration notes"; echo
    if [[ "$DISTRO" == debian ]]; then
      echo "- **Recommended target:** current Debian stable (12/13) via staged dist-upgrade, or rebuild."
      echo "- **Bridge:** Freexian ELTS provides post-EOL security patches for older Debian."
    else
      echo "- **Recommended target:** a supported Ubuntu LTS (rebuild or do-release-upgrade), or migrate."
      echo "- **Bridge:** Ubuntu Pro (ESM) provides post-EOL security patches."
    fi
    [[ "$ARCH" == i386 ]] && echo "- **NOTE: i386 (32-bit).** Modern releases drop 32-bit x86; plan an amd64 rebuild."
    [[ "$INIT" != systemd ]] && echo "- **NOTE: ${INIT} init** (not systemd); target release uses systemd — expect unit/service changes."
    echo
  } > "$out"
  ok "Report written: ${out}"
}

cmd_bundle(){ need_root; latest_evid; local o="${EVID}.tar.gz"; tar -czf "$o" -C "$(dirname "$EVID")" "$(basename "$EVID")"; ok "Bundled: ${o}"; echo "$o"; }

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
  if dpkg -l 2>/dev/null | awk '/^ii/{print $2}' | grep -qiE '^(xserver-xorg-core|lightdm|gdm3?|libreoffice-core|gnome-shell|task-desktop)(:.*)?$'; then
    RISK+=("desktop packages present (Xorg / display-manager / LibreOffice) on a server")
  fi
  [[ "$INIT" != systemd ]] && RISK+=("legacy init (${INIT}); a supported target uses systemd — expect service/unit changes")
  local avail obs
  avail="$(grep -h '^Package: ' "$APT_LISTS"/*_Packages 2>/dev/null | awk '{print $2}' | sort -u || true)"
  if [[ -n "$avail" ]]; then
    obs="$(comm -23 <(dpkg-query -W -f='${Package}\n' 2>/dev/null | sort -u) <(echo "$avail") | wc -l)"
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
    *) sed -n '2,33p' "$0"; exit 1 ;;
  esac
}
# Run only when executed, so the tests can source the functions.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
