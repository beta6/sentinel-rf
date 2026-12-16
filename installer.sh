#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# ==============================================================================
# Sentinel RF - Automated Zero-Failure Installer for Debian 13 (Trixie)
# Target Platform: Dedicated Raspberry Pi (Pi Zero 2 W, Pi 3B+, Pi 4, Pi 5)
#                  and Debian 13 Linux systems (arm64, armhf, amd64).
#
# Key Permission & Reliability Guarantees:
#   1. Uses standard `umask 022` for system binaries/venv and enforces explicit
#      0755/0644 permissions across /opt/sentinel so unprivileged User=sentinel
#      never encounters `203/EXEC` or Python `PermissionError`.
#   2. Creates and heals system group `sentinel` + supplementary groups
#      (`plugdev`, `dialout`, `netdev`) and provisions writable 0750 state/cache
#      directories (`/var/lib/sentinel`, `/var/cache/sentinel`) so Scapy 2.6 on
#      Python 3.13 never crashes under systemd `ProtectHome=yes`.
#   3. Secures `/etc/sentinel` (0750 root:sentinel) and `sentinel.toml` /
#      `sentinel.env` (0640 root:sentinel), healing any broken modes from prior runs.
#   4. Verifies execution by actually dropping privileges to `sentinel:sentinel`
#      before starting `sentinel.service`.
# ==============================================================================

set -Eeuo pipefail
IFS=$'\n\t'
# IMPORTANT: Keep umask 022 globally so /opt/sentinel/venv directories (0755) and
# Python modules (0644) are always readable/executable by User=sentinel.
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP_STAGE_DIR=""

# Default configuration parameters (overridable via CLI flags)
OPT_INTERFACE=""
OPT_CHANNEL="6"
OPT_BACKEND="auto"
OPT_USB_DEVICE=""
OPT_DOWNCONVERTER_LO="0.0"
OPT_NODE_ID=""
OPT_TELEGRAM_TOKEN=""
OPT_TELEGRAM_CHAT_ID=""
OPT_NTFY_TOPIC=""
OPT_NTFY_SERVER="https://ntfy.sh"
OPT_NTFY_TOKEN=""
OPT_DISCORD_WEBHOOK=""
OPT_SMTP_HOST=""
OPT_SMTP_PORT="587"
OPT_SMTP_USER=""
OPT_SMTP_PASSWORD=""
OPT_SMTP_SENDER=""
OPT_SMTP_RECIPIENT=""
OPT_RUN_TEST_ALERTS="false"
OPT_NO_START="false"
OPT_DRY_RUN="false"

# Colorized logging helpers (disabled automatically if stdout is not a terminal)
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

cleanup() {
    if [[ -n "${TMP_STAGE_DIR}" && -d "${TMP_STAGE_DIR}" ]]; then
        rm -rf "${TMP_STAGE_DIR}" || true
    fi
}
trap cleanup EXIT

on_error() {
    local exit_code=$?
    local line_no=${1:-unknown}
    log_err "Installer aborted unexpectedly at line ${line_no} (exit code ${exit_code})."
    log_err "Run './installer.sh --dry-run' or inspect 'sudo journalctl -u sentinel.service -n 40 --no-pager'."
    exit "${exit_code}"
}
trap 'on_error ${LINENO}' ERR

usage() {
    cat <<'EOF'
Usage: sudo ./installer.sh [OPTIONS]

Zero-touch automated installer for Sentinel RF on Debian 13 (Trixie) / Raspberry Pi.
Running `sudo ./installer.sh` with no flags auto-detects hardware, fixes permissions,
and starts `sentinel.service` automatically.

Optional Hardware & RF Flags:
  --interface <ifname>         Dedicated monitor Wi-Fi interface (default: auto-detect)
  --channel <1-13>             2.4 GHz Wi-Fi channel to monitor (default: 6)
  --backend <name>             2.4 GHz USB jamming backend: auto, hackrf, ubertooth,
                               serial_rssi, nl80211_survey, rtlsdr_downconverter (default: auto)
  --usb-device <dev_or_iface>  Optional USB serial path (/dev/ttyUSB0) or survey iface (wlan2)
  --downconverter-lo <mhz>     LO offset in MHz when using RTL-SDR + 2.4G downconverter
  --node-id <identifier>       Sensor node name in alerts (default: sentinel-<hostname>)

Optional One-Step Android / Telegram Alert Provisioning Flags:
  --telegram-token <token>     Telegram BotFather token (enables Telegram alerts)
  --telegram-chat-id <id>      Telegram target chat_id
  --ntfy-topic <secret_topic>  Android ntfy secret topic name (enables ntfy urgent push)
  --ntfy-server <https_url>    ntfy server URL (default: https://ntfy.sh)
  --ntfy-token <bearer_token>  Optional ntfy access token
  --discord-webhook <url>      Discord channel webhook URL (enables Discord Android push)
  --smtp-host <hostname>       SMTP server hostname (enables STARTTLS Email to Android)
  --smtp-port <port>           SMTP server port (default: 587)
  --smtp-user <username>       SMTP login username
  --smtp-password <password>   SMTP App Password
  --smtp-sender <email>        From email address
  --smtp-recipient <email>     Target Android email address
  --test-alerts                Send a live test alert to enabled channels after installation

Operational Flags:
  --no-start                   Install and enable systemd unit without starting immediately
  --dry-run                    Run preflight & hardware auto-detection without modifying system
  -h, --help                   Show this help message and exit
EOF
}

# ------------------------------------------------------------------------------
# Argument Parsing & Defensive Input Validation
# ------------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
    case "$1" in
        --interface)         OPT_INTERFACE="${2:-}"; shift 2 ;;
        --channel)           OPT_CHANNEL="${2:-}"; shift 2 ;;
        --backend)           OPT_BACKEND="${2:-}"; shift 2 ;;
        --usb-device)        OPT_USB_DEVICE="${2:-}"; shift 2 ;;
        --downconverter-lo)  OPT_DOWNCONVERTER_LO="${2:-}"; shift 2 ;;
        --node-id)           OPT_NODE_ID="${2:-}"; shift 2 ;;
        --telegram-token)    OPT_TELEGRAM_TOKEN="${2:-}"; shift 2 ;;
        --telegram-chat-id)  OPT_TELEGRAM_CHAT_ID="${2:-}"; shift 2 ;;
        --ntfy-topic)        OPT_NTFY_TOPIC="${2:-}"; shift 2 ;;
        --ntfy-server)       OPT_NTFY_SERVER="${2:-}"; shift 2 ;;
        --ntfy-token)        OPT_NTFY_TOKEN="${2:-}"; shift 2 ;;
        --discord-webhook)   OPT_DISCORD_WEBHOOK="${2:-}"; shift 2 ;;
        --smtp-host)         OPT_SMTP_HOST="${2:-}"; shift 2 ;;
        --smtp-port)         OPT_SMTP_PORT="${2:-}"; shift 2 ;;
        --smtp-user)         OPT_SMTP_USER="${2:-}"; shift 2 ;;
        --smtp-password)     OPT_SMTP_PASSWORD="${2:-}"; shift 2 ;;
        --smtp-sender)       OPT_SMTP_SENDER="${2:-}"; shift 2 ;;
        --smtp-recipient)    OPT_SMTP_RECIPIENT="${2:-}"; shift 2 ;;
        --test-alerts)       OPT_RUN_TEST_ALERTS="true"; shift ;;
        --no-start)          OPT_NO_START="true"; shift ;;
        --dry-run)           OPT_DRY_RUN="true"; shift ;;
        -h|--help)           usage; exit 0 ;;
        *)
            log_err "Unknown option: $1"
            usage
            exit 1
            ;;
    esac
done

# Validate 2.4 GHz channel (strictly 1..13)
if ! [[ "${OPT_CHANNEL}" =~ ^([1-9]|1[0-3])$ ]]; then
    log_err "Invalid --channel '${OPT_CHANNEL}'. Must be a 2.4 GHz channel between 1 and 13."
    exit 1
fi

# Validate numeric fields against TOML syntax breakage
if ! [[ "${OPT_DOWNCONVERTER_LO}" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
    log_err "Invalid --downconverter-lo '${OPT_DOWNCONVERTER_LO}'. Must be a non-negative number in MHz."
    exit 1
fi
if ! [[ "${OPT_SMTP_PORT}" =~ ^[0-9]{1,5}$ ]] || (( OPT_SMTP_PORT < 1 || OPT_SMTP_PORT > 65535 )); then
    log_err "Invalid --smtp-port '${OPT_SMTP_PORT}'. Must be between 1 and 65535."
    exit 1
fi

# Strip double quotes or control chars from string fields interpolated into TOML
sanitize_toml_str() {
    printf '%s' "$1" | tr -d '"\\\r\n\000-\037'
}
OPT_USB_DEVICE="$(sanitize_toml_str "${OPT_USB_DEVICE}")"
OPT_TELEGRAM_CHAT_ID="$(sanitize_toml_str "${OPT_TELEGRAM_CHAT_ID}")"
OPT_NTFY_SERVER="$(sanitize_toml_str "${OPT_NTFY_SERVER}")"
OPT_SMTP_HOST="$(sanitize_toml_str "${OPT_SMTP_HOST}")"
OPT_SMTP_USER="$(sanitize_toml_str "${OPT_SMTP_USER}")"
OPT_SMTP_SENDER="$(sanitize_toml_str "${OPT_SMTP_SENDER}")"
OPT_SMTP_RECIPIENT="$(sanitize_toml_str "${OPT_SMTP_RECIPIENT}")"

# Validate interface name if explicitly provided (Linux IFNAMSIZ <= 15 chars)
if [[ -n "${OPT_INTERFACE}" ]] && ! [[ "${OPT_INTERFACE}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$ ]]; then
    log_err "Invalid Linux network interface name: '${OPT_INTERFACE}'."
    exit 1
fi

# Validate USB backend selection
case "${OPT_BACKEND}" in
    auto|hackrf|ubertooth|serial_rssi|nl80211_survey|rtlsdr_downconverter|simulated) ;;
    *)
        log_err "Unsupported --backend '${OPT_BACKEND}'."
        exit 1
        ;;
esac

# Default node_id derived safely from system hostname
if [[ -z "${OPT_NODE_ID}" ]]; then
    RAW_HOST="$(hostname -s 2>/dev/null || uname -n || echo "rpi")"
    SAFE_HOST="$(printf '%s' "${RAW_HOST}" | tr -cd 'a-zA-Z0-9_-' | cut -c1-48)"
    OPT_NODE_ID="sentinel-${SAFE_HOST:-rpi}"
else
    OPT_NODE_ID="$(printf '%s' "${OPT_NODE_ID}" | tr -cd 'a-zA-Z0-9._-' | cut -c1-60)"
fi

if [[ "${OPT_DRY_RUN}" != "true" && "${EUID}" -ne 0 ]]; then
    log_err "Root privileges are required for system installation. Run: sudo ./installer.sh"
    exit 1
fi

if [[ ! -f "${SCRIPT_DIR}/pyproject.toml" || ! -d "${SCRIPT_DIR}/src/sentinel" ]]; then
    log_err "installer.sh must be executed from the Sentinel RF repository directory."
    exit 1
fi

# ------------------------------------------------------------------------------
# Step 1: OS, Raspberry Pi Hardware & Python 3.13 Preflight Inspection
# ------------------------------------------------------------------------------
log_info "[1/8] Inspecting Debian / Raspberry Pi environment..."

OS_ID="unknown"
OS_VERSION_ID="unknown"
OS_CODENAME="unknown"
if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release
    OS_ID="${ID:-unknown}"
    OS_VERSION_ID="${VERSION_ID:-unknown}"
    OS_CODENAME="${VERSION_CODENAME:-unknown}"
fi

RPI_MODEL="Generic Linux Host"
if [[ -r /proc/device-tree/model ]]; then
    RPI_MODEL="$(tr -d '\0' < /proc/device-tree/model)"
fi

log_info "Detected Board : ${RPI_MODEL} ($(uname -m))"
log_info "Detected OS    : ${OS_ID} ${OS_VERSION_ID} (${OS_CODENAME})"

if [[ "${OS_ID}" != "debian" && "${OS_ID}" != "raspbian" && "${ID_LIKE:-}" != *"debian"* ]]; then
    if [[ "${OPT_DRY_RUN}" == "true" ]]; then
        log_warn "Non-Debian host (${OS_ID}) detected during --dry-run; continuing preflight checks."
    else
        log_err "This automated installer targets Debian 13 (Trixie) / Raspberry Pi OS."
        exit 1
    fi
elif [[ "${OS_VERSION_ID}" != "13" && "${OS_CODENAME}" != "trixie" ]]; then
    log_warn "Target OS is Debian 13 (Trixie), detected '${OS_VERSION_ID} (${OS_CODENAME})'. Proceeding carefully..."
fi

# ------------------------------------------------------------------------------
# Step 2: Fault-Tolerant APT Package Installation for Debian 13 (Trixie)
# ------------------------------------------------------------------------------
install_debian13_packages() {
    export DEBIAN_FRONTEND=noninteractive
    local apt_opts=(
        -y
        -o "DPkg::Lock::Timeout=120"
        -o "Dpkg::Options::=--force-confdef"
        -o "Dpkg::Options::=--force-confold"
        --no-install-recommends
    )

    # Recover cleanly if a previous power loss left dpkg half-configured on the Pi
    dpkg --configure -a >/dev/null 2>&1 || true

    local attempt=1
    while [[ ${attempt} -le 3 ]]; do
        if apt-get -o "DPkg::Lock::Timeout=120" update -qq; then
            break
        fi
        log_warn "apt-get update transient failure (attempt ${attempt}/3); retrying in 5s..."
        sleep 5
        attempt=$((attempt + 1))
    done

    # Core Debian 13 (Trixie) packages providing Python 3.13, prebuilt ARM wheels,
    # privilege-drop utility (util-linux / runuser), and nl80211 wireless tools
    local core_pkgs=(
        python3
        python3-venv
        python3-pip
        python3-setuptools
        python3-wheel
        python3-scapy
        python3-numpy
        python3-requests
        python3-serial
        iw
        iproute2
        rfkill
        usbutils
        udev
        util-linux
        ca-certificates
    )
    apt-get "${apt_opts[@]}" install "${core_pkgs[@]}"

    # Optional 2.4 GHz USB SDR packages installed individually so missing mirror components never fail
    local opt_sdr_pkgs=(hackrf ubertooth rtl-sdr libusb-1.0-0 python3-sdnotify)
    for pkg in "${opt_sdr_pkgs[@]}"; do
        if apt-cache show "${pkg}" >/dev/null 2>&1; then
            apt-get "${apt_opts[@]}" install "${pkg}" || log_warn "Optional package '${pkg}' skipped."
        fi
    done
}

if [[ "${OPT_DRY_RUN}" == "true" ]]; then
    log_info "[2/8] [DRY-RUN] Skipping APT package installation."
else
    log_info "[2/8] Installing Debian 13 (Trixie) system, wireless, and Python 3.13 packages..."
    install_debian13_packages
    log_ok "System packages installed."
fi

# Verify Python >= 3.13 availability
if ! command -v python3 >/dev/null 2>&1; then
    log_err "python3 binary not found."
    exit 1
fi
if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 13) else 1)'; then
    PY_VER="$(python3 --version 2>&1 || true)"
    log_err "Python 3.13+ is required (Debian 13 Trixie ships Python 3.13 natively). Found: ${PY_VER}"
    exit 1
fi
log_ok "Verified $(python3 --version)."

# ------------------------------------------------------------------------------
# Step 3: Hardware Discovery (Monitor Wi-Fi Card & 2.4 GHz USB Jamming Dongle)
# ------------------------------------------------------------------------------
log_info "[3/8] Discovering monitor-capable Wi-Fi interface and 2.4 GHz USB RF dongle..."

if [[ "${OPT_DRY_RUN}" != "true" ]] && command -v rfkill >/dev/null 2>&1; then
    rfkill unblock wifi >/dev/null 2>&1 || true
fi

# Determine which interface currently carries the default IPv4/IPv6 route so we never drop SSH!
DEFAULT_ROUTE_IFACE=""
if command -v ip >/dev/null 2>&1; then
    DEFAULT_ROUTE_IFACE="$(ip route show default 2>/dev/null | awk '/default/ {for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}' || true)"
fi

iface_supports_monitor() {
    local candidate="$1"
    local phy_link="/sys/class/net/${candidate}/phy80211/name"
    if [[ ! -r "${phy_link}" ]]; then
        return 1
    fi
    local phy_name
    phy_name="$(cat "${phy_link}" 2>/dev/null || true)"
    if [[ -z "${phy_name}" ]] || ! command -v iw >/dev/null 2>&1; then
        return 0
    fi
    if iw phy "${phy_name}" info 2>/dev/null | grep -q '\* monitor'; then
        return 0
    fi
    return 1
}

MONITOR_HW_READY="false"
SELECTED_WIFI_IFACE="${OPT_INTERFACE}"

if [[ -n "${SELECTED_WIFI_IFACE}" ]]; then
    if [[ -d "/sys/class/net/${SELECTED_WIFI_IFACE}" ]]; then
        if iface_supports_monitor "${SELECTED_WIFI_IFACE}"; then
            MONITOR_HW_READY="true"
        else
            log_warn "Interface '${SELECTED_WIFI_IFACE}' driver does not advertise '* monitor' support in 'iw phy'; service will wait until a monitor-capable adapter is available."
            MONITOR_HW_READY="false"
        fi
    else
        log_warn "Specified Wi-Fi interface '${SELECTED_WIFI_IFACE}' is not currently plugged in; configuring for hot-plug/boot."
    fi
else
    # Automatically scan all wireless interfaces, preferring dedicated non-default-route monitor cards
    FALLBACK_ROUTE_MONITOR=""
    if [[ -d /sys/class/net ]]; then
        for net_path in /sys/class/net/*; do
            [[ -e "${net_path}" ]] || continue
            ifname="$(basename "${net_path}")"
            [[ "${ifname}" == "lo" || "${ifname}" == *mon ]] && continue
            if [[ ! -d "${net_path}/phy80211" && ! -d "${net_path}/wireless" ]]; then
                continue
            fi
            if iface_supports_monitor "${ifname}"; then
                if [[ "${ifname}" != "${DEFAULT_ROUTE_IFACE}" ]]; then
                    SELECTED_WIFI_IFACE="${ifname}"
                    MONITOR_HW_READY="true"
                    break
                else
                    FALLBACK_ROUTE_MONITOR="${ifname}"
                fi
            fi
        done
    fi

    if [[ -z "${SELECTED_WIFI_IFACE}" ]]; then
        if [[ -n "${FALLBACK_ROUTE_MONITOR}" ]]; then
            log_warn "Only Wi-Fi interface '${FALLBACK_ROUTE_MONITOR}' is active on default network route (${DEFAULT_ROUTE_IFACE})."
            log_warn "Defaulting sensor config to 'wlan1' to avoid dropping your active network/SSH session."
            SELECTED_WIFI_IFACE="wlan1"
            MONITOR_HW_READY="false"
        else
            log_warn "No monitor-capable Wi-Fi card detected yet; defaulting config to 'wlan1' (hot-plug ready)."
            SELECTED_WIFI_IFACE="wlan1"
            MONITOR_HW_READY="false"
        fi
    fi
fi

# Auto-preview attached 2.4 GHz USB RF dongle (HackRF, Ubertooth, USB Serial, or 2nd USB Wi-Fi)
DETECTED_USB_SUMMARY="none yet (hot-plug auto-discovery enabled)"
SAW_BARE_RTLSDR="false"
if [[ -d /sys/bus/usb/devices ]]; then
    for udev_dir in /sys/bus/usb/devices/*; do
        [[ -f "${udev_dir}/idVendor" && -f "${udev_dir}/idProduct" ]] || continue
        vid="$(tr '[:upper:]' '[:lower:]' < "${udev_dir}/idVendor" | tr -d '[:space:]')"
        pid="$(tr '[:upper:]' '[:lower:]' < "${udev_dir}/idProduct" | tr -d '[:space:]')"
        case "${vid}:${pid}" in
            1d50:6089|1d50:cc15) DETECTED_USB_SUMMARY="HackRF One USB SDR (2.4 GHz lock)" ; break ;;
            1d50:6002)           DETECTED_USB_SUMMARY="Ubertooth One 2.4 GHz USB Analyzer" ; break ;;
            0bda:2838|0bda:2832)
                if awk "BEGIN {exit !(${OPT_DOWNCONVERTER_LO} > 0.0)}"; then
                    DETECTED_USB_SUMMARY="RTL2832U USB SDR + 2.4 GHz Downconverter (LO=${OPT_DOWNCONVERTER_LO} MHz)"
                    break
                else
                    SAW_BARE_RTLSDR="true"
                fi
                ;;
        esac
    done
fi
if [[ "${DETECTED_USB_SUMMARY}" == "none yet"* ]]; then
    for tty_candidate in /dev/ttyUSB* /dev/ttyACM*; do
        if [[ -e "${tty_candidate}" ]]; then
            DETECTED_USB_SUMMARY="USB Serial 2.4 GHz Scanner (${tty_candidate})"
            break
        fi
    done
fi
if [[ "${DETECTED_USB_SUMMARY}" == "none yet"* && -d /sys/class/net ]]; then
    for net_path in /sys/class/net/*; do
        [[ -e "${net_path}" ]] || continue
        ifname="$(basename "${net_path}")"
        [[ "${ifname}" == "${SELECTED_WIFI_IFACE}" || "${ifname}" == "lo" ]] && continue
        [[ -d "${net_path}/phy80211" || -d "${net_path}/wireless" ]] || continue
        real_dev="$(readlink -f "${net_path}/device" 2>/dev/null || true)"
        if [[ "${real_dev}" == *"/usb"* ]]; then
            DETECTED_USB_SUMMARY="Secondary USB Wi-Fi 2.4 GHz Survey Dongle (${ifname})"
            break
        fi
    done
fi
if [[ "${DETECTED_USB_SUMMARY}" == "none yet"* && "${SAW_BARE_RTLSDR}" == "true" ]]; then
    DETECTED_USB_SUMMARY="bare RTL2832U detected (skipped for 2.4 GHz without --downconverter-lo; Deauth IDS active)"
    log_warn "Detected bare RTL2832U (0bda:2838) USB SDR without a 2.4 GHz downconverter."
    log_warn "Standard RTL-SDR tuners top out at ~1766 MHz and cannot scan 2.4 GHz directly."
    log_warn "sentinel.service will run 2.4 GHz Wi-Fi Deauth IDS continuously and auto-enable 2.4 GHz RF Jamming if you connect a 2.4 GHz USB dongle (HackRF, Ubertooth, 2.4G Serial, 2nd USB Wi-Fi) or pass --downconverter-lo <mhz>."
fi

log_ok "Monitor Wi-Fi Interface : ${SELECTED_WIFI_IFACE} (present=${MONITOR_HW_READY}, channel=${OPT_CHANNEL})"
log_ok "2.4 GHz USB RF Dongle   : ${DETECTED_USB_SUMMARY} (backend=${OPT_BACKEND})"

if [[ "${OPT_DRY_RUN}" == "true" ]]; then
    log_info "[DRY-RUN] Running offline Python 3.13 self-test against repository code..."
    PYTHONPATH="${SCRIPT_DIR}/src" python3 -m sentinel \
        --config "${SCRIPT_DIR}/config/sentinel.example.toml" \
        --no-enforce-permissions \
        --self-test
    log_ok "[DRY-RUN] All preflight, hardware discovery, and Python 3.13 checks succeeded."
    exit 0
fi

# ------------------------------------------------------------------------------
# Step 4: Stop Prior Service, Heal User/Groups, State Dirs, udev & NetworkManager
# ------------------------------------------------------------------------------
log_info "[4/8] Configuring sentinel user/groups, state directories, USB udev permissions, and NetworkManager..."

# Stop any prior failed or running sentinel.service instance before modifying user/venv state
if command -v systemctl >/dev/null 2>&1; then
    systemctl stop sentinel.service >/dev/null 2>&1 || true
    systemctl reset-failed sentinel.service >/dev/null 2>&1 || true
fi

# Guarantee primary group `sentinel` and all supplementary groups listed in sentinel.service exist
for grp in sentinel plugdev dialout netdev; do
    getent group "${grp}" >/dev/null 2>&1 || groupadd --system "${grp}"
done

# Create writable state & cache directories BEFORE useradd/usermod so HOME=/var/lib/sentinel is valid
install -d -m 0750 /var/lib/sentinel /var/lib/sentinel/.config /var/cache/sentinel

if ! id -u sentinel >/dev/null 2>&1; then
    useradd --system \
        --gid sentinel \
        --home-dir /var/lib/sentinel \
        --no-create-home \
        --shell /usr/sbin/nologin \
        sentinel
else
    # Heal existing sentinel accounts created by older runs (which defaulted HOME to /home/sentinel)
    usermod --gid sentinel \
        --home /var/lib/sentinel \
        --shell /usr/sbin/nologin \
        sentinel
fi
usermod -a -G plugdev,dialout,netdev sentinel

chown -R sentinel:sentinel /var/lib/sentinel /var/cache/sentinel
chmod 0750 /var/lib/sentinel /var/lib/sentinel/.config /var/cache/sentinel

# Install udev rules for headless non-root USB access (Debian 13 defaults to TAG+="uaccess"
# which only grants ACLs to interactive desktop seats, NOT background systemd daemons)
cat <<'EOF' > /etc/udev/rules.d/99-sentinel-rf.rules
# SPDX-License-Identifier: GPL-3.0-or-later
# Sentinel RF - 2.4 GHz USB RF Dongles & USB Monitor Wi-Fi Hot-Plug Permissions

# HackRF One / rad1o
SUBSYSTEM=="usb", ATTR{idVendor}=="1d50", ATTR{idProduct}=="6089", MODE="0660", GROUP="plugdev", ATTR{power/control}="on"
SUBSYSTEM=="usb", ATTR{idVendor}=="1d50", ATTR{idProduct}=="cc15", MODE="0660", GROUP="plugdev", ATTR{power/control}="on"

# Ubertooth One 2.4 GHz
SUBSYSTEM=="usb", ATTR{idVendor}=="1d50", ATTR{idProduct}=="6002", MODE="0660", GROUP="plugdev", ATTR{power/control}="on"

# RTL2832U SDR (paired with 2.4 GHz downconverter)
SUBSYSTEM=="usb", ATTR{idVendor}=="0bda", ATTR{idProduct}=="2838", MODE="0660", GROUP="plugdev", ATTR{power/control}="on"
SUBSYSTEM=="usb", ATTR{idVendor}=="0bda", ATTR{idProduct}=="2832", MODE="0660", GROUP="plugdev", ATTR{power/control}="on"

# USB Serial 2.4 GHz scanners (ESP32 / nRF24L01+ / CC2500 / RF Explorer)
SUBSYSTEM=="tty", KERNEL=="ttyUSB[0-9]*|ttyACM[0-9]*", MODE="0660", GROUP="dialout"

# Automatically start sentinel.service when a USB Wi-Fi adapter is plugged in
ACTION=="add", SUBSYSTEM=="net", DEVPATH=="*/usb*", KERNEL=="wl*", TAG+="systemd", ENV{SYSTEMD_WANTS}="sentinel.service"
EOF
chown root:root /etc/udev/rules.d/99-sentinel-rf.rules
chmod 0644 /etc/udev/rules.d/99-sentinel-rf.rules

udevadm control --reload-rules >/dev/null 2>&1 || true
udevadm trigger --action=change --subsystem-match=usb --subsystem-match=tty >/dev/null 2>&1 || true
udevadm settle --timeout=5 >/dev/null 2>&1 || true

# Apply immediate permissions to already-plugged USB SDR & serial device nodes without requiring replug
if [[ -d /sys/bus/usb/devices ]]; then
    for udev_dir in /sys/bus/usb/devices/*; do
        [[ -f "${udev_dir}/idVendor" && -f "${udev_dir}/busnum" && -f "${udev_dir}/devnum" ]] || continue
        vid="$(tr '[:upper:]' '[:lower:]' < "${udev_dir}/idVendor" | tr -d '[:space:]')"
        pid="$(tr '[:upper:]' '[:lower:]' < "${udev_dir}/idProduct" 2>/dev/null | tr -d '[:space:]' || true)"
        case "${vid}:${pid}" in
            1d50:6089|1d50:cc15|1d50:6002|0bda:2838|0bda:2832)
                bus_num="$(printf '%03d' "$(cat "${udev_dir}/busnum")")"
                dev_num="$(printf '%03d' "$(cat "${udev_dir}/devnum")")"
                if [[ -c "/dev/bus/usb/${bus_num}/${dev_num}" ]]; then
                    chgrp plugdev "/dev/bus/usb/${bus_num}/${dev_num}" || true
                    chmod 0660 "/dev/bus/usb/${bus_num}/${dev_num}" || true
                fi
                ;;
        esac
    done
fi
for tty_node in /dev/ttyUSB* /dev/ttyACM*; do
    if [[ -c "${tty_node}" ]]; then
        chgrp dialout "${tty_node}" || true
        chmod 0660 "${tty_node}" || true
    fi
done

# Prevent Debian 13 / Raspberry Pi OS NetworkManager & wpa_supplicant from hijacking the monitor card
if [[ "${SELECTED_WIFI_IFACE}" != "${DEFAULT_ROUTE_IFACE}" ]]; then
    if [[ -d /etc/NetworkManager ]]; then
        install -d -m 0755 -o root -g root /etc/NetworkManager/conf.d
        cat <<EOF > /etc/NetworkManager/conf.d/99-sentinel-unmanaged.conf
# Managed by Sentinel RF installer.sh - keeps dedicated monitor card free from NM scans
[keyfile]
unmanaged-devices=interface-name:${SELECTED_WIFI_IFACE};interface-name:${SELECTED_WIFI_IFACE}mon
EOF
        chown root:root /etc/NetworkManager/conf.d/99-sentinel-unmanaged.conf
        chmod 0644 /etc/NetworkManager/conf.d/99-sentinel-unmanaged.conf
        if systemctl is-active --quiet NetworkManager.service 2>/dev/null; then
            systemctl reload NetworkManager.service >/dev/null 2>&1 || true
            if command -v nmcli >/dev/null 2>&1; then
                nmcli device set "${SELECTED_WIFI_IFACE}" managed no >/dev/null 2>&1 || true
            fi
        fi
    fi

    # Stop per-interface wpa_supplicant unit if active on the dedicated monitor interface
    if systemctl is-active --quiet "wpa_supplicant@${SELECTED_WIFI_IFACE}.service" 2>/dev/null; then
        systemctl disable --now "wpa_supplicant@${SELECTED_WIFI_IFACE}.service" >/dev/null 2>&1 || true
    fi

    # Disable power-save on the dedicated monitor card so Raspberry Pi never drops 802.11 frames
    if [[ "${MONITOR_HW_READY}" == "true" ]] && command -v iw >/dev/null 2>&1; then
        iw dev "${SELECTED_WIFI_IFACE}" set power_save off >/dev/null 2>&1 || true
    fi
fi

log_ok "User 'sentinel', state directories, udev permissions, and wireless isolation configured."

# ------------------------------------------------------------------------------
# Step 5: Clean Build & Strict 0755/0644 rwx Normalization of /opt/sentinel/venv
# ------------------------------------------------------------------------------
log_info "[5/8] Deploying Python 3.13 virtual environment in /opt/sentinel/venv..."

install -d -m 0755 -o root -g root /opt /opt/sentinel
chmod 0755 /opt /opt/sentinel

# Wipe any previously broken /opt/sentinel/venv (e.g., created with 0750/0640 root:root)
rm -rf /opt/sentinel/venv
python3 -m venv --system-site-packages /opt/sentinel/venv

# Stage package files in a normalized 0755/0644 temp directory so restrictive permissions
# inside /root/... or a private user home checkout never bake 0600 modes into installed wheels
TMP_STAGE_DIR="$(mktemp -d)"
chmod 0755 "${TMP_STAGE_DIR}"
cp -a "${SCRIPT_DIR}/pyproject.toml" "${SCRIPT_DIR}/LICENSE" "${SCRIPT_DIR}/README.md" "${TMP_STAGE_DIR}/"
cp -a "${SCRIPT_DIR}/src" "${TMP_STAGE_DIR}/src"
chown -R root:root "${TMP_STAGE_DIR}"
find "${TMP_STAGE_DIR}" -type d -exec chmod 0755 {} +
find "${TMP_STAGE_DIR}" -type f -exec chmod 0644 {} +

if ! /opt/sentinel/venv/bin/pip install --no-deps --no-build-isolation --upgrade "${TMP_STAGE_DIR}"; then
    log_warn "Offline build-isolation install needed missing build metadata; retrying standard pip install..."
    /opt/sentinel/venv/bin/pip install --upgrade "${TMP_STAGE_DIR}[serial]"
fi

# Pre-compile .pyc bytecode now while /opt/sentinel is writable so Python 3.13 boots fast
# under systemd ProtectSystem=strict on Raspberry Pi MicroSD cards
/opt/sentinel/venv/bin/python3 -m compileall -f -q /opt/sentinel/venv/lib >/dev/null 2>&1 || true

# Enforce world-readable/traversable (0755 dirs & scripts, 0644 files) across /opt/sentinel
# so unprivileged User=sentinel always has full r-x execution and Python import access
chown -R root:root /opt/sentinel
find /opt/sentinel -type d -exec chmod 0755 {} +
find /opt/sentinel -type f -exec chmod 0644 {} +
find /opt/sentinel/venv/bin -type f -exec chmod 0755 {} +

install -d -m 0755 -o root -g root /usr/local/bin
ln -sf /opt/sentinel/venv/bin/sentinel-rf /usr/local/bin/sentinel-rf

log_ok "Sentinel RF installed into /opt/sentinel/venv with verified 0755/0644 permissions."

# ------------------------------------------------------------------------------
# Step 6: Provision Secure Configuration (/etc/sentinel/sentinel.toml & .env)
# ------------------------------------------------------------------------------
log_info "[6/8] Writing secure configuration files in /etc/sentinel (0750 dir, 0640 files, root:sentinel)..."

install -d -m 0750 -o root -g sentinel /etc/sentinel
# Explicitly enforce owner/group/mode in case /etc/sentinel already existed with stale permissions
chown root:sentinel /etc/sentinel
chmod 0750 /etc/sentinel

ENABLE_TELEGRAM="false"
[[ -n "${OPT_TELEGRAM_TOKEN}" && -n "${OPT_TELEGRAM_CHAT_ID}" ]] && ENABLE_TELEGRAM="true"

ENABLE_NTFY="false"
[[ -n "${OPT_NTFY_TOPIC}" ]] && ENABLE_NTFY="true"

ENABLE_DISCORD="false"
[[ -n "${OPT_DISCORD_WEBHOOK}" ]] && ENABLE_DISCORD="true"

ENABLE_SMTP="false"
[[ -n "${OPT_SMTP_HOST}" && -n "${OPT_SMTP_SENDER}" && -n "${OPT_SMTP_RECIPIENT}" ]] && ENABLE_SMTP="true"

USB_DEV_LINE="# usb_device = \"/dev/ttyUSB0\""
if [[ -n "${OPT_USB_DEVICE}" ]]; then
    USB_DEV_LINE="usb_device = \"${OPT_USB_DEVICE}\""
fi

if [[ -f /etc/sentinel/sentinel.toml ]]; then
    cp -pf /etc/sentinel/sentinel.toml /etc/sentinel/sentinel.toml.bak
    chown root:sentinel /etc/sentinel/sentinel.toml.bak
    chmod 0640 /etc/sentinel/sentinel.toml.bak
    log_info "Backed up existing sentinel.toml to /etc/sentinel/sentinel.toml.bak"
fi

(
    umask 027
    cat <<EOF > /etc/sentinel/sentinel.toml
# SPDX-License-Identifier: GPL-3.0-or-later
# Auto-generated by Sentinel RF Debian 13 Raspberry Pi installer.sh
# Permissions: 0640 (root:sentinel) | Band: STRICTLY 2.4 GHz (Channels 1-13)

node_id = "${OPT_NODE_ID}"
log_level = "INFO"

[wifi]
interface = "${SELECTED_WIFI_IFACE}"
channel = ${OPT_CHANNEL}
allow_channel_14 = false
auto_enable_monitor = true
restore_interface_on_exit = true
window_seconds = 10.0
deauth_threshold = 15
broadcast_threshold = 5
protected_bssids = []
max_tracked_sources = 256

[jamming]
enabled = true
backend = "${OPT_BACKEND}"
${USB_DEV_LINE}
serial_baudrate = 115200
downconverter_lo_mhz = ${OPT_DOWNCONVERTER_LO}
poll_interval_seconds = 1.5
noise_floor_threshold_dbm = -55.0
snr_anomaly_margin_db = 18.0
wideband_ratio_threshold = 0.40
channel_busy_threshold = 0.88
consecutive_sweeps_required = 3
ema_alpha = 0.08

[alerts]
cooldown_seconds = 60.0
queue_maxsize = 64
http_timeout_seconds = 8.0

[alerts.telegram]
enabled = ${ENABLE_TELEGRAM}
bot_token = ""
chat_id = "${OPT_TELEGRAM_CHAT_ID}"

[alerts.ntfy]
enabled = ${ENABLE_NTFY}
server_url = "${OPT_NTFY_SERVER}"
topic = ""
priority = "urgent"
allow_insecure_local_http = false

[alerts.discord]
enabled = ${ENABLE_DISCORD}
webhook_url = ""

[alerts.smtp_email]
enabled = ${ENABLE_SMTP}
smtp_host = "${OPT_SMTP_HOST}"
smtp_port = ${OPT_SMTP_PORT}
username = "${OPT_SMTP_USER}"
password = ""
sender = "${OPT_SMTP_SENDER}"
recipient = "${OPT_SMTP_RECIPIENT}"
use_implicit_tls = false
EOF
)
chown root:sentinel /etc/sentinel/sentinel.toml
chmod 0640 /etc/sentinel/sentinel.toml

# Create or update /etc/sentinel/sentinel.env without wiping previously saved secrets
if [[ ! -f /etc/sentinel/sentinel.env ]]; then
    (
        umask 027
        cat <<'EOF' > /etc/sentinel/sentinel.env
# SPDX-License-Identifier: GPL-3.0-or-later
# Outbound Android & Telegram alert secrets (mode 0640, root:sentinel)
SENTINEL_TELEGRAM_BOT_TOKEN=
SENTINEL_TELEGRAM_CHAT_ID=
SENTINEL_NTFY_TOPIC=
SENTINEL_NTFY_TOKEN=
SENTINEL_DISCORD_WEBHOOK_URL=
SENTINEL_SMTP_PASSWORD=
EOF
    )
fi

upsert_env_secret() {
    local key="$1"
    local val="$2"
    [[ -z "${val}" ]] && return 0
    local tmp_env
    tmp_env="$(umask 077 && mktemp /etc/sentinel/.sentinel.env.XXXXXX)"
    grep -v "^${key}=" /etc/sentinel/sentinel.env > "${tmp_env}" || true
    printf '%s=%s\n' "${key}" "${val}" >> "${tmp_env}"
    mv -f "${tmp_env}" /etc/sentinel/sentinel.env
}

upsert_env_secret "SENTINEL_TELEGRAM_BOT_TOKEN" "${OPT_TELEGRAM_TOKEN}"
upsert_env_secret "SENTINEL_TELEGRAM_CHAT_ID" "${OPT_TELEGRAM_CHAT_ID}"
upsert_env_secret "SENTINEL_NTFY_TOPIC" "${OPT_NTFY_TOPIC}"
upsert_env_secret "SENTINEL_NTFY_TOKEN" "${OPT_NTFY_TOKEN}"
upsert_env_secret "SENTINEL_DISCORD_WEBHOOK_URL" "${OPT_DISCORD_WEBHOOK}"
upsert_env_secret "SENTINEL_SMTP_PASSWORD" "${OPT_SMTP_PASSWORD}"

chown root:sentinel /etc/sentinel/sentinel.env
chmod 0640 /etc/sentinel/sentinel.env
log_ok "Configuration secured at /etc/sentinel/sentinel.toml and /etc/sentinel/sentinel.env."

# ------------------------------------------------------------------------------
# Step 7: Privilege-Drop Verification AS `sentinel:sentinel` (Exact Service User)
# ------------------------------------------------------------------------------
log_info "[7/8] Verifying rwx permissions and 2.4 GHz self-test directly as user 'sentinel'..."

run_as_sentinel() {
    (
        cd /var/lib/sentinel
        if command -v runuser >/dev/null 2>&1; then
            runuser -u sentinel -g sentinel -- \
                env \
                HOME=/var/lib/sentinel \
                XDG_CACHE_HOME=/var/cache/sentinel \
                XDG_CONFIG_HOME=/var/lib/sentinel/.config \
                "$@"
        else
            su -s /bin/sh sentinel -c \
                'HOME=/var/lib/sentinel XDG_CACHE_HOME=/var/cache/sentinel XDG_CONFIG_HOME=/var/lib/sentinel/.config exec "$@"' \
                sh "$@"
        fi
    )
}

# Explicitly verify binary +x, config +r, and state/cache +w permissions as `sentinel:sentinel`
if ! run_as_sentinel test -x /opt/sentinel/venv/bin/sentinel-rf; then
    log_err "User 'sentinel' cannot execute /opt/sentinel/venv/bin/sentinel-rf (check /opt permissions)."
    exit 1
fi
if ! run_as_sentinel test -r /etc/sentinel/sentinel.toml; then
    log_err "User 'sentinel' cannot read /etc/sentinel/sentinel.toml (check /etc/sentinel permissions)."
    exit 1
fi
if ! run_as_sentinel test -w /var/lib/sentinel || ! run_as_sentinel test -w /var/cache/sentinel; then
    log_err "User 'sentinel' cannot write to /var/lib/sentinel or /var/cache/sentinel."
    exit 1
fi

# Load /etc/sentinel/sentinel.env safely in Python (without Bash shell expansion on special chars)
# and run --validate-config + --self-test (and optional --test-alerts) AS user `sentinel`!
run_as_sentinel /opt/sentinel/venv/bin/python3 - "${OPT_RUN_TEST_ALERTS}" <<'PYEOF'
import os
import sys
from pathlib import Path
from sentinel.cli import main

env_path = Path("/etc/sentinel/sentinel.env")
for raw_line in env_path.read_text(encoding="utf-8").splitlines():
    line = raw_line.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, val = line.split("=", 1)
    key = key.strip()
    val = val.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
        val = val[1:-1]
    if key:
        os.environ[key] = val

for flag in ("--validate-config", "--self-test"):
    rc = main(["--config", "/etc/sentinel/sentinel.toml", flag])
    if rc != 0:
        raise SystemExit(rc)

if len(sys.argv) > 1 and sys.argv[1] == "true":
    rc = main(["--config", "/etc/sentinel/sentinel.toml", "--test-alerts"])
    if rc != 0:
        raise SystemExit(rc)
PYEOF

log_ok "Verified user 'sentinel' rwx permissions, Scapy/NumPy imports, and 2.4 GHz self-test."

# ------------------------------------------------------------------------------
# Step 8: Install, Enable & Launch Hardened systemd Service Automatically
# ------------------------------------------------------------------------------
log_info "[8/8] Installing and activating systemd service (sentinel.service)..."

install -m 0644 -o root -g root "${SCRIPT_DIR}/deploy/sentinel.service" /etc/systemd/system/sentinel.service
systemctl daemon-reload
systemctl enable sentinel.service >/dev/null
systemctl reset-failed sentinel.service >/dev/null 2>&1 || true

SERVICE_STATUS_MSG="enabled on boot (waiting for monitor Wi-Fi adapter '${SELECTED_WIFI_IFACE}' hot-plug)"
if [[ "${OPT_NO_START}" == "true" ]]; then
    SERVICE_STATUS_MSG="installed and enabled (--no-start specified)"
elif [[ "${MONITOR_HW_READY}" == "true" ]]; then
    if ! systemctl restart sentinel.service; then
        log_err "sentinel.service failed during startup. Recent systemd journal logs:"
        journalctl -u sentinel.service -n 35 --no-pager >&2 || true
        exit 1
    fi

    # Allow a brief settle window to verify the Type=simple daemon stays alive past initialization
    sleep 2
    if systemctl is-active --quiet sentinel.service; then
        SERVICE_STATUS_MSG="ACTIVE & RUNNING NOW"
        log_ok "sentinel.service is active and monitoring 2.4 GHz channel ${OPT_CHANNEL}!"
    else
        log_err "sentinel.service exited unexpectedly after start. Recent journal logs:"
        journalctl -u sentinel.service -n 35 --no-pager >&2 || true
        exit 1
    fi
else
    log_warn "Monitor-capable Wi-Fi card '${SELECTED_WIFI_IFACE}' is not plugged in yet."
    log_warn "sentinel.service is ENABLED and udev-armed: it will start automatically the moment you plug in the USB Wi-Fi card!"
fi

printf "\n%b==============================================================================%b\n" "${C_GREEN}" "${C_RESET}"
printf "%b Sentinel RF - Dedicated Raspberry Pi Installation Complete!%b\n" "${C_GREEN}" "${C_RESET}"
printf "%b==============================================================================%b\n" "${C_GREEN}" "${C_RESET}"
printf "  Node ID              : %s\n" "${OPT_NODE_ID}"
printf "  Service User/Group   : sentinel:sentinel (plugdev, dialout, netdev)\n"
printf "  Monitor Wi-Fi Card   : %s (2.4 GHz Channel %s)\n" "${SELECTED_WIFI_IFACE}" "${OPT_CHANNEL}"
printf "  2.4 GHz USB Dongle   : %s (backend=%s)\n" "${DETECTED_USB_SUMMARY}" "${OPT_BACKEND}"
printf "  Service Status       : %s\n" "${SERVICE_STATUS_MSG}"
printf "  Config & Secrets     : /etc/sentinel/sentinel.toml | /etc/sentinel/sentinel.env\n"
printf "  Live Logs Command    : sudo journalctl -u sentinel.service -f\n"
printf "  Test Android Alerts  : sudo sentinel-rf -c /etc/sentinel/sentinel.toml --test-alerts\n"
printf "%b==============================================================================%b\n" "${C_GREEN}" "${C_RESET}"
