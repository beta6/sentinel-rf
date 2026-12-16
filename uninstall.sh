#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# ==============================================================================
# Sentinel RF - Clean & Fault-Tolerant Uninstaller for Debian 13 / Raspberry Pi
#
# Reverses all changes performed by installer.sh cleanly and idempotently:
#   1. Stops and disables `sentinel.service` (restoring the Wi-Fi card mode).
#   2. Restores any remaining monitor interface (`<iface>mon` or `type monitor`)
#      back to `managed` mode and re-enables NetworkManager control.
#   3. Removes `/etc/systemd/system/sentinel.service`, `/etc/udev/rules.d/99-sentinel-rf.rules`,
#      and `/etc/NetworkManager/conf.d/99-sentinel-unmanaged.conf`.
#   4. Removes `/usr/local/bin/sentinel-rf`, `/opt/sentinel`, `/var/lib/sentinel`,
#      `/var/cache/sentinel`, and `/run/sentinel`.
#   5. Removes `/etc/sentinel` (unless `--keep-config` is passed) and deletes
#      the dedicated `sentinel` user/group (unless `--keep-user` is passed).
# ==============================================================================

set -Eeuo pipefail
IFS=$'\n\t'
umask 022

OPT_KEEP_CONFIG="false"
OPT_KEEP_USER="false"
OPT_DRY_RUN="false"

# Colorized logging helpers (disabled automatically when stdout is not a TTY)
if [[ -t 1 ]]; then
    C_GREEN='\033[0;32m'
    C_YELLOW='\033[1;33m'
    C_RED='\033[0;31m'
    C_BLUE='\033[0;34m'
    C_RESET='\033[0m'
else
    C_GREEN=''
    C_YELLOW=''
    C_RED=''
    C_BLUE=''
    C_RESET=''
fi

log_info() { printf "%b[INFO]%b %s\n" "${C_BLUE}" "${C_RESET}" "$*"; }
log_ok()   { printf "%b[ OK ]%b %s\n" "${C_GREEN}" "${C_RESET}" "$*"; }
log_warn() { printf "%b[WARN]%b %s\n" "${C_YELLOW}" "${C_RESET}" "$*" >&2; }
log_err()  { printf "%b[FAIL]%b %s\n" "${C_RED}" "${C_RESET}" "$*" >&2; }

usage() {
    cat <<'EOF'
Usage: sudo ./uninstall.sh [OPTIONS]

Cleanly stop, disable, and remove Sentinel RF from Debian / Raspberry Pi OS,
restoring any dedicated Wi-Fi interface back to standard NetworkManager control.

Options:
  --keep-config   Preserve /etc/sentinel (sentinel.toml & sentinel.env) and group 'sentinel'
  --keep-user     Preserve the unprivileged 'sentinel' system user and group
  --dry-run       Preview all actions to be performed without modifying the system
  -h, --help      Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --keep-config) OPT_KEEP_CONFIG="true"; shift ;;
        --keep-user)   OPT_KEEP_USER="true"; shift ;;
        --dry-run)     OPT_DRY_RUN="true"; shift ;;
        -h|--help)     usage; exit 0 ;;
        *)
            log_err "Unknown option: $1"
            usage
            exit 1
            ;;
    esac
done

if [[ "${OPT_DRY_RUN}" != "true" && "${EUID}" -ne 0 ]]; then
    log_err "Root privileges are required to uninstall Sentinel RF. Run: sudo ./uninstall.sh"
    exit 1
fi

remove_path() {
    local target="$1"
    if [[ -e "${target}" || -L "${target}" ]]; then
        if [[ "${OPT_DRY_RUN}" == "true" ]]; then
            log_info "[DRY-RUN] Would remove: ${target}"
        else
            rm -rf "${target}"
            log_ok "Removed ${target}"
        fi
    fi
}

# Detect which Wi-Fi interface was configured so we can restore managed mode & NetworkManager
CONFIGURED_IFACE=""
if [[ -r /etc/sentinel/sentinel.toml ]]; then
    CONFIGURED_IFACE="$(awk -F'"' '/^[[:space:]]*interface[[:space:]]*=/ {print $2; exit}' /etc/sentinel/sentinel.toml || true)"
fi
if [[ -z "${CONFIGURED_IFACE}" && -r /etc/NetworkManager/conf.d/99-sentinel-unmanaged.conf ]]; then
    CONFIGURED_IFACE="$(sed -n 's/.*interface-name:\([a-zA-Z0-9._-]*\);.*/\1/p' /etc/NetworkManager/conf.d/99-sentinel-unmanaged.conf | head -n1 || true)"
fi

# ------------------------------------------------------------------------------
# Step 1: Stop & Remove systemd Service
# ------------------------------------------------------------------------------
log_info "[1/5] Stopping and removing sentinel.service..."

if command -v systemctl >/dev/null 2>&1; then
    if systemctl list-unit-files sentinel.service >/dev/null 2>&1 || [[ -f /etc/systemd/system/sentinel.service ]]; then
        if [[ "${OPT_DRY_RUN}" == "true" ]]; then
            log_info "[DRY-RUN] Would stop, disable, and remove sentinel.service"
        else
            systemctl stop sentinel.service >/dev/null 2>&1 || true
            systemctl disable sentinel.service >/dev/null 2>&1 || true
            systemctl reset-failed sentinel.service >/dev/null 2>&1 || true
        fi
    fi
fi

remove_path "/etc/systemd/system/sentinel.service"

if [[ "${OPT_DRY_RUN}" != "true" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

# ------------------------------------------------------------------------------
# Step 2: Restore Wi-Fi Interface to Managed Mode & Re-enable NetworkManager
# ------------------------------------------------------------------------------
log_info "[2/5] Restoring Wi-Fi interface state and NetworkManager management..."

remove_path "/etc/NetworkManager/conf.d/99-sentinel-unmanaged.conf"

if [[ -n "${CONFIGURED_IFACE}" ]]; then
    VIF_NAME="${CONFIGURED_IFACE:0:12}mon"
    if [[ -d "/sys/class/net/${VIF_NAME}" ]]; then
        if [[ "${OPT_DRY_RUN}" == "true" ]]; then
            log_info "[DRY-RUN] Would delete virtual monitor interface ${VIF_NAME}"
        elif command -v iw >/dev/null 2>&1; then
            ip link set "${VIF_NAME}" down >/dev/null 2>&1 || true
            iw dev "${VIF_NAME}" del >/dev/null 2>&1 || true
            log_ok "Removed virtual monitor interface ${VIF_NAME}"
        fi
    fi

    if [[ -d "/sys/class/net/${CONFIGURED_IFACE}" ]]; then
        if [[ "${OPT_DRY_RUN}" == "true" ]]; then
            log_info "[DRY-RUN] Would ensure ${CONFIGURED_IFACE} is restored to managed mode"
        elif command -v iw >/dev/null 2>&1 && command -v ip >/dev/null 2>&1; then
            if iw dev "${CONFIGURED_IFACE}" info 2>/dev/null | grep -q '^[[:space:]]*type monitor'; then
                ip link set "${CONFIGURED_IFACE}" down >/dev/null 2>&1 || true
                iw dev "${CONFIGURED_IFACE}" set type managed >/dev/null 2>&1 || true
                ip link set "${CONFIGURED_IFACE}" up >/dev/null 2>&1 || true
                log_ok "Restored ${CONFIGURED_IFACE} from monitor to managed mode"
            fi
        fi
    fi
fi

if [[ "${OPT_DRY_RUN}" != "true" ]] && command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet NetworkManager.service 2>/dev/null; then
        systemctl reload NetworkManager.service >/dev/null 2>&1 || true
        if [[ -n "${CONFIGURED_IFACE}" ]] && command -v nmcli >/dev/null 2>&1; then
            nmcli device set "${CONFIGURED_IFACE}" managed yes >/dev/null 2>&1 || true
        fi
    fi
fi

# ------------------------------------------------------------------------------
# Step 3: Remove USB udev Rules
# ------------------------------------------------------------------------------
log_info "[3/5] Removing Sentinel RF udev rules..."

remove_path "/etc/udev/rules.d/99-sentinel-rf.rules"

if [[ "${OPT_DRY_RUN}" != "true" ]] && command -v udevadm >/dev/null 2>&1; then
    udevadm control --reload-rules >/dev/null 2>&1 || true
    udevadm trigger --action=change --subsystem-match=usb >/dev/null 2>&1 || true
fi

# ------------------------------------------------------------------------------
# Step 4: Remove Virtualenv, CLI Symlink, State, Cache & Configuration
# ------------------------------------------------------------------------------
log_info "[4/5] Removing application files, runtime directories, and configuration..."

remove_path "/usr/local/bin/sentinel-rf"
remove_path "/opt/sentinel"
remove_path "/var/lib/sentinel"
remove_path "/var/cache/sentinel"
remove_path "/run/sentinel"

if [[ "${OPT_KEEP_CONFIG}" == "true" ]]; then
    log_info "Preserving /etc/sentinel (--keep-config specified)."
else
    remove_path "/etc/sentinel"
fi

# ------------------------------------------------------------------------------
# Step 5: Remove Dedicated System User & Group
# ------------------------------------------------------------------------------
log_info "[5/5] Cleaning up 'sentinel' system account..."

if [[ "${OPT_KEEP_USER}" == "true" ]]; then
    log_info "Preserving user and group 'sentinel' (--keep-user specified)."
else
    if id -u sentinel >/dev/null 2>&1; then
        if [[ "${OPT_DRY_RUN}" == "true" ]]; then
            log_info "[DRY-RUN] Would remove system user 'sentinel'"
        else
            pkill -u sentinel >/dev/null 2>&1 || true
            userdel sentinel >/dev/null 2>&1 || true
            log_ok "Removed system user 'sentinel'"
        fi
    fi

    # Only delete group 'sentinel' if config files owned by root:sentinel were not kept
    if [[ "${OPT_KEEP_CONFIG}" != "true" ]] && getent group sentinel >/dev/null 2>&1; then
        if [[ "${OPT_DRY_RUN}" == "true" ]]; then
            log_info "[DRY-RUN] Would remove system group 'sentinel'"
        else
            groupdel sentinel >/dev/null 2>&1 || true
            log_ok "Removed system group 'sentinel'"
        fi
    fi
fi

if [[ "${OPT_DRY_RUN}" == "true" ]]; then
    log_ok "[DRY-RUN] Uninstall preview completed with zero system modifications."
    exit 0
fi

printf "\n%b==============================================================================%b\n" "${C_GREEN}" "${C_RESET}"
printf "%b Sentinel RF Uninstalled Cleanly!%b\n" "${C_GREEN}" "${C_RESET}"
printf "%b==============================================================================%b\n" "${C_GREEN}" "${C_RESET}"
printf "  Note: System APT packages (python3, iw, iproute2, hackrf, ubertooth, rtl-sdr)\n"
printf "  were left intact so other tools on your Raspberry Pi remain unaffected.\n"
printf "%b==============================================================================%b\n" "${C_GREEN}" "${C_RESET}"
