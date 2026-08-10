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
#   ./apt-patch.sh patch [--yes] [--dist-upgrade] [--with-thirdparty]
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
APT_OPTS=(-o "Acquire::Check-Valid-Until=false")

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
  newest="$(ls -1 /boot/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -1)"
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
  echo "==============================================================="
}

cmd_patch(){
  local auto_yes=0 dist=0 keep_tp=0
  for a in "$@"; do case "$a" in
    --yes) auto_yes=1 ;; --dist-upgrade) dist=1 ;; --with-thirdparty) keep_tp=1 ;;
  esac; done
  need_root; detect_init; detect_distro; build_sources; new_evid

  echo; warn "Host: $(hostname -f)  |  ${PRETTY_NAME:-?} (${CODENAME}, ${ARCH}) | init: ${INIT}"
  [[ "$DERIV" == 1 ]] && warn "Detected as a ${DISTRO} derivative — archive URLs assume ${DISTRO}; verify before proceeding."
  confirm "Has a VMware/vCenter snapshot of this server been taken?" || die "Aborted. Take a snapshot first, then re-run."

  info "== PHASE 1: source preparation =="
  reachable "$CHECK_URL" || die "Archive not reachable: ${CHECK_URL}. This release may still be supported (use normal mirrors) or access is blocked."
  cp -a "$SOURCES_MAIN" "${EVID}/sources.list.backup" 2>/dev/null || true
  mkdir -p "${EVID}/sources.list.d.backup"; cp -a "$SOURCES_D"/. "${EVID}/sources.list.d.backup/" 2>/dev/null || true
  printf '%s\n' "$NEW_SOURCES" > "$SOURCES_MAIN"
  ok "Wrote archive sources to ${SOURCES_MAIN}:"; sed 's/^/    /' "$SOURCES_MAIN"
  if [[ "$keep_tp" == 0 ]]; then stash_thirdparty; else warn "  keeping third-party sources (--with-thirdparty)"; fi

  info "== PHASE 2: refresh indexes + capture BEFORE =="
  apt-get "${APT_OPTS[@]}" update 2>&1 | tee "${EVID}/apt-update.log" | tail -8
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
  [[ "$keep_tp" == 0 ]] && restore_thirdparty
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
    echo "### Packages not from the OS archive (local / obsolete / third-party)"; echo
    echo "These need re-provisioning or a vendor repo on the target OS:"; echo; echo '```'
    apt list --installed 2>/dev/null | grep -E '/now ' | sed 's/\/now.*//' | sort || true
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
main "$@"
