# Sentinel RF

[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/)
[![Docker Ready](https://img.shields.io/badge/docker-multi--arch%20ready-2496ED.svg)](#docker-deployment-debian--raspberry-pi)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Platform: Debian / Raspberry Pi](https://img.shields.io/badge/platform-Debian%20%7C%20Raspberry%20Pi-C51A4A.svg)](https://www.debian.org/)
[![Band: 2.4 GHz Only](https://img.shields.io/badge/RF%20Band-2.4%20GHz%20Only-success.svg)](#strict-24-ghz-band-enforcement)

**Sentinel RF** is a lightweight, defensive Wireless Intrusion Detection System (WIDS) written in **Python 3.13** for **Debian Linux** and low-resource **Raspberry Pi** boards (Pi Zero 2 W, Pi 3B+, Pi 4, Pi 5).

It combines **Scapy** Layer-2 passive frame inspection on **any monitor-mode-capable Wi-Fi card** with Layer-1 RF spectrum analysis on a **USB RF dongle** to detect **IEEE 802.11 Deauthentication / Disassociation attacks** on a target channel and **RF Jamming attacks** strictly within the **2.4 GHz ISM band (2400.0 – 2484.0 MHz)**. Real-time alerts are delivered to **Telegram** and **three additional Android-friendly push channels** (**ntfy**, **Discord Webhooks**, and **SMTP STARTTLS/TLS Email**).

---

## Table of Contents

- [Key Features](#key-features)
- [System Architecture](#system-architecture)
- [Hardware Requirements](#hardware-requirements)
  - [1. Wi-Fi Card (Deauthentication & Disassociation Detection)](#1-wi-fi-card-deauthentication--disassociation-detection)
  - [2. USB Dongle (2.4 GHz RF Jamming Detection)](#2-usb-dongle-24-ghz-rf-jamming-detection)
- [Installation on Debian 13 (Trixie) / Raspberry Pi OS](#installation-on-debian-13-trixie--raspberry-pi-os)
  - [Option A: Zero-Touch Automated `installer.sh` (Recommended for Dedicated Raspberry Pi)](#option-a-zero-touch-automated-installersh-recommended-for-dedicated-raspberry-pi)
  - [Option B: Manual Virtual Environment Setup](#option-b-manual-virtual-environment-setup)
- [Configuration Guide](#configuration-guide)
  - [Core Configuration (`sentinel.toml`)](#core-configuration-sentineltoml)
  - [Environment Variables (`sentinel.env`)](#environment-variables-sentinelenv)
- [Setting Up Alerts on Android (Telegram + 3 Methods)](#setting-up-alerts-on-android-telegram--3-methods)
  - [1. Telegram Bot API](#1-telegram-bot-api)
  - [2. ntfy (Android Method #1 — Zero-Account Open-Source Push)](#2-ntfy-android-method-1--zero-account-open-source-push)
  - [3. Discord Webhook (Android Method #2 — Rich Embed Push)](#3-discord-webhook-android-method-2--rich-embed-push)
  - [4. Secure SMTP Email via STARTTLS/TLS (Android Method #3 — Native Mail App)](#4-secure-smtp-email-via-starttlstls-android-method-3--native-mail-app)
- [CLI Usage & Operations](#cli-usage--operations)
- [Docker Deployment (Debian & Raspberry Pi)](#docker-deployment-debian--raspberry-pi)
  - [1. Build the Multi-Stage Docker Image](#1-build-the-multi-stage-docker-image)
  - [2. Prepare Host Configuration & Secrets](#2-prepare-host-configuration--secrets)
  - [3. Run Diagnostics & Alert Tests in Docker](#3-run-diagnostics--alert-tests-in-docker)
  - [4. Run Live 2.4 GHz Monitoring with `docker run`](#4-run-live-24-ghz-monitoring-with-docker-run)
  - [5. Run with Docker Compose](#5-run-with-docker-compose)
  - [6. Docker Security & Hardware Notes](#6-docker-security--hardware-notes)
- [Extreme Programming (XP) & Unit Testing](#extreme-programming-xp--unit-testing)
- [Defensive & Secure Engineering](#defensive--secure-engineering)
- [Raspberry Pi Resource Footprint & Troubleshooting](#raspberry-pi-resource-footprint--troubleshooting)
- [License (GNU GPL v3.0)](#license-gnu-gpl-v30)

---

## Key Features

- **Universal Linux Monitor Mode (`nl80211`)**: Works with any Wi-Fi chipset supporting Linux monitor mode via `iw` and `ip`. Automatically handles in-place mode switching, virtual monitor interface fallback (`<iface>mon`) when `NetworkManager`/`wpa_supplicant` holds the primary interface, exact 2.4 GHz channel locking, and clean state restoration on exit.
- **Scapy Layer-2 Deauth & Disassoc Detection**: Non-buffering `AsyncSniffer(..., store=False)` paired with kernel-level BPF filtering (`O(1)` memory usage) and bounded LRU sliding windows to detect:
  - **Broadcast Deauth Floods** (`ff:ff:ff:ff:ff:ff` — `aireplay-ng`, MDK3, MDK4, ESP8266 Deauther).
  - **Targeted Unicast Deauth Attacks** against specific station/AP pairs.
  - **Disassociation Floods** and randomized-MAC chaos storms.
- **USB Layer-1 2.4 GHz Jamming Detection**: Multi-backend Hexagonal Architecture supporting USB SDRs, 2.4 GHz spectrum analyzers, USB serial RSSI sweepers, and secondary USB Wi-Fi `nl80211` survey dongles, powered by a `numpy` (`float32`) adaptive **Exponential Moving Average (EMA)** detector with **anti-poisoning baseline freeze**:
  - **Wideband / Barrage Jamming** across the 2.4 GHz band.
  - **Narrowband / Spot Channel Jamming** on the monitored Wi-Fi channel (including Clear Channel Assessment busy-time saturation correlated with sudden 802.11 beacon dropout).
  - **Sweep / Frequency-Hopping Jamming** moving across 2.4 GHz sub-bands.
- **Strict 2.4 GHz Band Enforcement**: Hard domain invariants guarantee that only frequencies inside `[2400.0, 2484.0]` MHz (Channels 1–13, plus Channel 14 only if explicitly opted in) are configured or processed. Any 5 GHz, 6 GHz, or sub-GHz configuration or sample raises `BandViolationError` or is discarded at ingestion.
- **Low-Resource Raspberry Pi Design**: Capped data structures (`deque(maxlen=...)`, LRU eviction, `MemoryMax=128M`, `CPUQuota=45%`) and non-blocking queued alert delivery prevent RAM exhaustion or packet drops even during prolonged internet outages.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Hardware["2.4 GHz Hardware Sensors"]
        WIFI["Monitor-Capable Wi-Fi Card<br/>(Any Linux nl80211 Adapter)"]
        USB["2.4 GHz USB Dongle<br/>(HackRF / Ubertooth / Serial / USB Wi-Fi)"]
    end

    subgraph Engine["Sentinel RF Core (Python 3.13)"]
        MON["WifiMonitorManager<br/>(iw / ip 2.4 GHz Lock)"]
        DEAUTH["Scapy DeauthDetector<br/>(BPF + Bounded LRU Windows)"]
        JAM["NumPy JammingDetector<br/>(Frozen-EMA + CCA Correlation)"]
        DISP["AlertDispatcher<br/>(Cooldown + Bounded Queue)"]
    end

    subgraph Android["Telegram + 3 Android Alert Channels"]
        TG["Telegram Bot API"]
        NTFY["ntfy Push App"]
        DISC["Discord Webhook"]
        SMTP["SMTP STARTTLS Email"]
    end

    WIFI --> MON --> DEAUTH
    DEAUTH -- "Beacon Dropout Telemetry" --> JAM
    USB --> JAM
    DEAUTH -- "AlertEvent" --> DISP
    JAM -- "AlertEvent" --> DISP
    DISP --> TG
    DISP --> NTFY
    DISP --> DISC
    DISP --> SMTP
```

---

## Hardware Requirements

### 1. Wi-Fi Card (Deauthentication & Disassociation Detection)

Any internal or external Wi-Fi interface whose Linux kernel driver supports **monitor mode** via `cfg80211`/`nl80211`, such as:
- **Atheros**: `ath9k_htc` (e.g., Alfa AWUS036NHA, TP-Link TL-WN722N v1)
- **MediaTek**: `mt76x0u`, `mt76x2u`, `mt7921u` (e.g., Alfa AWUS036ACM)
- **Ralink**: `rt2800usb`, `rt3070` (e.g., Alfa AWUS036NH)
- **Realtek**: `rtw88`, `rtl8xxxu`, `rtl8812au` / `88XXau`
- **Intel**: `iwlwifi`

Verify monitor support on Debian with:
```bash
iw list | grep -A 8 "Supported interface modes"
```
*(Confirm that `* monitor` appears in the output).*

### 2. USB Dongle (2.4 GHz RF Jamming Detection)

Sentinel RF auto-discovers (`backend = "auto"`) or explicitly binds to any of the following **2.4 GHz-capable USB dongles**:

| `jamming.backend` | Compatible USB Hardware | Required Debian Package / Notes |
| :--- | :--- | :--- |
| `hackrf` | **HackRF One** (`1d50:6089`) | `apt install hackrf` (`hackrf_sweep` locked strictly to `2400:2484` MHz) |
| `ubertooth` | **Ubertooth One** (`1d50:6002`) | `apt install ubertooth` (native 2.4 GHz ISM spectrum analyzer via `ubertooth-specan`) |
| `serial_rssi` | **ESP32 / nRF24L01+ / CC2500 / RF Explorer 2.4G** USB Serial (`/dev/ttyUSB*`, `/dev/ttyACM*`) | `apt install python3-serial`; reads `freq_mhz,dbm` CSV or `{"freq_mhz": ..., "dbm": ...}` JSON lines |
| `nl80211_survey` | **Secondary USB Wi-Fi Dongle** (e.g., `wlan2`, separate from the Scapy monitor card) | `apt install iw`; measures 2.4 GHz noise floor (`dBm`) and CCA channel busy saturation via `iw survey dump` |
| `rtlsdr_downconverter` | **RTL-SDR (`0bda:2838`) + 2.4 GHz MMDS Downconverter** | `apt install rtl-sdr`; **requires** `downconverter_lo_mhz` (e.g., `1998.0`). *Note: Bare RTL2832U tuners top out at ~1.76 GHz and are rejected without a downconverter.* |

---

## Installation on Debian 13 (Trixie) / Raspberry Pi OS

Sentinel RF targets **Debian 13 ("Trixie")** and **Raspberry Pi OS (Trixie)**, which ship **Python 3.13** natively alongside prebuilt ARM wheels for `scapy`, `numpy`, and `requests`.

### Option A: Zero-Touch Automated `installer.sh` (Recommended for Dedicated Raspberry Pi)

The root [installer.sh](./installer.sh) script performs a completely automated, fault-tolerant deployment on a dedicated Raspberry Pi:
1. Waits for background `apt`/`dpkg` locks (`DPkg::Lock::Timeout=120`) and installs all Debian 13 Python 3.13, `nl80211`, and optional 2.4 GHz USB SDR packages with automatic network retries.
2. Unblocks `rfkill` and **auto-detects** both your monitor-capable Wi-Fi interface (safely skipping the interface carrying your active SSH default route!) and your 2.4 GHz USB jamming dongle.
3. Marks the dedicated monitor card as `unmanaged` in `NetworkManager`, stops conflicting per-interface `wpa_supplicant` units, disables Wi-Fi & USB autosuspend power-saving, and installs `/etc/udev/rules.d/99-sentinel-rf.rules` (including automatic `systemd` hot-plug startup when you plug in a USB Wi-Fi card or 2.4 GHz USB dongle).
4. Builds `/opt/sentinel/venv` reusing native Debian 13 ARM packages, provisions `/etc/sentinel/sentinel.toml` and `/etc/sentinel/sentinel.env` (`chmod 0640`), runs `--validate-config` and `--self-test`, and immediately enables + starts `sentinel.service`.

**1. Zero-Argument Plug-and-Play Install:**
```bash
git clone https://github.com/your-org/sentinel-rf.git
cd sentinel-rf
chmod +x installer.sh
sudo ./installer.sh
```

**2. One-Line Install with Channel & Android/Telegram Alerts Pre-Configured:**
```bash
sudo ./installer.sh \
  --channel 6 \
  --ntfy-topic "sentinel-rpi-24ghz-secret-9f8e7d" \
  --telegram-token "123456789:AAH_your_bot_token" \
  --telegram-chat-id "987654321" \
  --test-alerts
```

**3. Safe Non-Root Hardware & Preflight Preview (`--dry-run`):**
```bash
./installer.sh --dry-run
```
*(Run `./installer.sh --help` to see all available flags, including `--interface`, `--backend`, `--usb-device`, `--discord-webhook`, `--smtp-*`, and `--no-start`).*

**4. Clean Uninstallation (`uninstall.sh`):**
To stop and remove `sentinel.service`, restore your Wi-Fi interface to `NetworkManager`, delete `/opt/sentinel`, `/var/lib/sentinel`, `/var/cache/sentinel`, `/etc/sentinel`, `udev` rules, and the `sentinel` account:
```bash
chmod +x uninstall.sh
sudo ./uninstall.sh
# Optional: preserve /etc/sentinel config & secrets for a later reinstall:
# sudo ./uninstall.sh --keep-config
```

### Option B: Manual Virtual Environment Setup

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip iw iproute2 libpcap0.8

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[serial,systemd]"
```

---

## Configuration Guide

### Core Configuration (`sentinel.toml`)

Copy the example configuration and restrict its file permissions (`Sentinel RF` refuses to start in production if the config file is world-readable or group-writable):

```bash
sudo cp config/sentinel.example.toml /etc/sentinel/sentinel.toml
sudo chmod 600 /etc/sentinel/sentinel.toml
```

Key sections in `/etc/sentinel/sentinel.toml`:

```toml
node_id = "sentinel-rpi-24ghz"
log_level = "INFO"

[wifi]
interface = "wlan1"                 # Any monitor-capable Linux Wi-Fi interface
channel = 6                         # Strictly 2.4 GHz channel (1-13)
allow_channel_14 = false            # Keep false unless permitted by local regulations
auto_enable_monitor = true          # Automatically enable monitor mode & tune channel
restore_interface_on_exit = true    # Restore original mode on SIGINT/SIGTERM
window_seconds = 10.0               # Sliding detection window in seconds
deauth_threshold = 15               # Unicast Deauth/Disassoc threshold per window
broadcast_threshold = 5             # Broadcast (ff:ff:ff:ff:ff:ff) flood threshold
protected_bssids = []               # Optional list of own AP MACs (empty = monitor all)
max_tracked_sources = 256           # Hard LRU memory cap against random-MAC floods

[jamming]
enabled = true
backend = "auto"                    # "auto", "hackrf", "ubertooth", "serial_rssi", "nl80211_survey", "rtlsdr_downconverter"
# usb_device = "/dev/ttyUSB0"       # Required for serial_rssi or nl80211_survey (e.g., "wlan2")
poll_interval_seconds = 1.5         # Low-CPU polling interval for Raspberry Pi
noise_floor_threshold_dbm = -55.0   # Absolute jamming power floor in dBm
snr_anomaly_margin_db = 18.0        # Required dB spike above frozen-capable EMA baseline
wideband_ratio_threshold = 0.40     # >= 40% of 2.4 GHz bins elevated -> Wideband Jamming
channel_busy_threshold = 0.88       # >= 88% CCA busy time -> Channel Saturation Jamming
consecutive_sweeps_required = 3     # Persistence filter against transient RF bursts
```

### Environment Variables (`sentinel.env`)

To keep credentials out of `sentinel.toml`, place secrets in `/etc/sentinel/sentinel.env` (`chmod 600` or `0640 root:sentinel`). Environment variables always take precedence over TOML fields:

```ini
SENTINEL_TELEGRAM_BOT_TOKEN=123456789:AAH_your_botfather_token
SENTINEL_TELEGRAM_CHAT_ID=-1001234567890
SENTINEL_NTFY_TOPIC=sentinel-rpi-secret-9f8e7d6c5b4a
SENTINEL_NTFY_TOKEN=tk_optional_ntfy_bearer_token
SENTINEL_DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/123456789/abcdef...
SENTINEL_SMTP_PASSWORD=xxxx-yyyy-zzzz-wwww
```

---

## Setting Up Alerts on Android (Telegram + 3 Methods)

You can enable one, several, or all four channels simultaneously. If one service experiences an outage, `AlertDispatcher` isolates the failure and still delivers alerts to all other active channels.

### 1. Telegram Bot API

1. Open **Telegram** on Android, search for `@BotFather`, send `/newbot`, and copy the generated HTTP API token.
2. Start a conversation with your new bot (or add it to a private group) and obtain your numeric `chat_id`.
3. Enable Telegram in `sentinel.toml`:
   ```toml
   [alerts.telegram]
   enabled = true
   chat_id = "123456789"
   ```
4. Set `SENTINEL_TELEGRAM_BOT_TOKEN` in `/etc/sentinel/sentinel.env`.

### 2. ntfy (Android Method #1 — Zero-Account Open-Source Push)

**ntfy** is a free, open-source Android push client available on **Google Play** and **F-Droid** requiring zero registration (and optionally self-hostable on your local LAN so alerts work even if an attacker cuts WAN internet!).

1. Install **ntfy** on Android from Google Play or F-Droid.
2. Tap `+` and subscribe to a long, random topic name (treat the topic name as a password, e.g., `sentinel-24ghz-a84f91c2e7b0`).
3. Enable ntfy in `sentinel.toml`:
   ```toml
   [alerts.ntfy]
   enabled = true
   server_url = "https://ntfy.sh"
   priority = "urgent"   # Triggers high-priority alarm banner on Android
   ```
4. Set `SENTINEL_NTFY_TOPIC=sentinel-24ghz-a84f91c2e7b0` in `/etc/sentinel/sentinel.env`.
   *(For a private LAN ntfy server without TLS, set `server_url = "http://192.168.1.50:8080"` and `allow_insecure_local_http = true`; Sentinel RF enforces that cleartext HTTP is permitted strictly for private RFC1918/loopback hosts).*

### 3. Discord Webhook (Android Method #2 — Rich Embed Push)

1. Install **Discord** on Android and create a private server with an `#rf-alerts` text channel.
2. Open Channel Settings → **Integrations** → **Webhooks** → **New Webhook**, and copy the Webhook URL.
3. Enable Discord in `sentinel.toml`:
   ```toml
   [alerts.discord]
   enabled = true
   ```
4. Set `SENTINEL_DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...` in `/etc/sentinel/sentinel.env`.

### 4. Secure SMTP Email via STARTTLS/TLS (Android Method #3 — Native Mail App)

Works out-of-the-box with **Gmail**, **Thunderbird for Android**, **K-9 Mail**, or **Proton/Outlook** already installed on your Android device—no extra apps required.

1. Generate an **App Password** in your email provider's security settings (e.g., Google Account → 2-Step Verification → App Passwords).
2. Enable SMTP Email in `sentinel.toml`:
   ```toml
   [alerts.smtp_email]
   enabled = true
   smtp_host = "smtp.gmail.com"
   smtp_port = 587
   username = "your.sensor@gmail.com"
   sender = "your.sensor@gmail.com"
   recipient = "your.android@gmail.com"
   use_implicit_tls = false   # false = STARTTLS on 587; true = Implicit TLS on 465
   ```
3. Set `SENTINEL_SMTP_PASSWORD` in `/etc/sentinel/sentinel.env`.

---

## CLI Usage & Operations

### 1. Validate Configuration & 2.4 GHz Policy

Verify TOML syntax, file permissions, 2.4 GHz channel bounds, and credential completeness:

```bash
sudo sentinel-rf --config /etc/sentinel/sentinel.toml --validate-config
```
*(During non-production development on a template file, pass `--no-enforce-permissions` to skip the `0600`/`0640` ownership check).*

### 2. Run Offline Detection Self-Diagnostics (`--self-test`)

Verify the full Scapy 2.4 GHz `RadioTap`/`Dot11Deauth` parser and `numpy` 2.4 GHz jamming engine offline—without root privileges, monitor hardware, or transmitting any RF energy:

```bash
sentinel-rf --config config/sentinel.example.toml --no-enforce-permissions --self-test
```

### 3. Send a Live Test Notification to Telegram & Android (`--test-alerts`)

Confirm that your Android phone receives push alerts across every enabled channel:

```bash
sudo sentinel-rf --config /etc/sentinel/sentinel.toml --test-alerts
```

### 4. Run as a Hardened `systemd` Service on Debian / Raspberry Pi

```bash
# Enable and start the background IDS daemon
sudo systemctl enable --now sentinel.service

# Check service status and memory footprint
sudo systemctl status sentinel.service

# Follow real-time logs
sudo journalctl -u sentinel.service -f
```

### 5. Run Interactively in the Foreground

```bash
sudo sentinel-rf --config /etc/sentinel/sentinel.toml
```
Press `Ctrl+C` (`SIGINT`) to stop gracefully; Sentinel RF automatically restores your Wi-Fi interface back to its original mode before exiting.

---

## Docker Deployment (Debian & Raspberry Pi)

Sentinel RF ships with a hardened, multi-stage [Dockerfile](./Dockerfile) (`python:3.13-slim-bookworm`), a defensive [.dockerignore](./.dockerignore), and a ready-to-use [docker-compose.yml](./docker-compose.yml) supporting `linux/amd64`, `linux/arm64` (64-bit Raspberry Pi OS on Pi Zero 2 W / Pi 3 / Pi 4 / Pi 5), and `linux/arm/v7` (32-bit Raspberry Pi OS).

### 1. Build the Multi-Stage Docker Image

Build directly on your Debian host or Raspberry Pi:

```bash
docker build -t sentinel-rf:1.0.0 .
```

- **Lightweight build without SDR CLI packages** *(optional — if you only use a USB Serial 2.4 GHz scanner or a secondary USB Wi-Fi `nl80211_survey` dongle)*:
  ```bash
  docker build --build-arg INSTALL_USB_SDR_TOOLS=false -t sentinel-rf:1.0.0-slim .
  ```
- **Cross-compiling for a Raspberry Pi (`linux/arm64`) from an x86_64 workstation**:
  ```bash
  docker buildx build --platform linux/arm64 -t sentinel-rf:1.0.0 --load .
  ```

### 2. Prepare Host Configuration & Secrets

Create the host configuration directory with strict `0600` permissions so secrets never reside inside the container image:

```bash
sudo install -d -m 0750 /etc/sentinel
sudo cp config/sentinel.example.toml /etc/sentinel/sentinel.toml
sudo chmod 600 /etc/sentinel/sentinel.toml

# Create the environment file holding Telegram / Android notification secrets
sudo tee /etc/sentinel/sentinel.env >/dev/null <<'EOF'
SENTINEL_TELEGRAM_BOT_TOKEN=
SENTINEL_TELEGRAM_CHAT_ID=
SENTINEL_NTFY_TOPIC=
SENTINEL_NTFY_TOKEN=
SENTINEL_DISCORD_WEBHOOK_URL=
SENTINEL_SMTP_PASSWORD=
EOF
sudo chmod 600 /etc/sentinel/sentinel.env
```

Edit `/etc/sentinel/sentinel.toml` (set `wifi.interface`, `wifi.channel`, `jamming.backend`, and enable your desired alert channels) and populate `/etc/sentinel/sentinel.env`.

### 3. Run Diagnostics & Alert Tests in Docker

The image defaults to the unprivileged `sentinel` user (`UID 10001`), allowing offline self-tests and outbound Android notification checks to run with zero special Linux capabilities:

```bash
# Run offline 2.4 GHz Scapy Deauth + NumPy Jamming self-diagnostics
docker run --rm sentinel-rf:1.0.0 \
  --config /opt/sentinel/sentinel.example.toml \
  --no-enforce-permissions \
  --self-test

# Validate your production host configuration file
sudo docker run --rm --user 0:0 \
  -v /etc/sentinel/sentinel.toml:/etc/sentinel/sentinel.toml:ro \
  --env-file /etc/sentinel/sentinel.env \
  sentinel-rf:1.0.0 \
  --config /etc/sentinel/sentinel.toml \
  --validate-config

# Send a live test push notification to Telegram, ntfy, Discord, and/or Android Email
sudo docker run --rm --user 0:0 \
  -v /etc/sentinel/sentinel.toml:/etc/sentinel/sentinel.toml:ro \
  --env-file /etc/sentinel/sentinel.env \
  sentinel-rf:1.0.0 \
  --config /etc/sentinel/sentinel.toml \
  --test-alerts
```

### 4. Run Live 2.4 GHz Monitoring with `docker run`

To switch a physical Linux Wi-Fi adapter into monitor mode (`nl80211`), capture raw 802.11 management frames, and access the 2.4 GHz USB jamming dongle **without** running `--privileged`, share the host network namespace (`--network=host`), drop all Linux capabilities (`--cap-drop=ALL`), and add back **only** `NET_RAW` and `NET_ADMIN`:

- **Example A — Monitor Wi-Fi Card + USB SDR Dongle (HackRF One / Ubertooth One / RTL-SDR + 2.4G Downconverter)**:
  ```bash
  sudo docker run -d \
    --name sentinel-rf \
    --restart unless-stopped \
    --network=host \
    --user 0:0 \
    --cap-drop=ALL \
    --cap-add=NET_RAW \
    --cap-add=NET_ADMIN \
    --security-opt=no-new-privileges:true \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    --memory=128m \
    --cpus=0.50 \
    --device=/dev/bus/usb:/dev/bus/usb \
    --env-file /etc/sentinel/sentinel.env \
    -v /etc/sentinel/sentinel.toml:/etc/sentinel/sentinel.toml:ro \
    sentinel-rf:1.0.0
  ```

- **Example B — Monitor Wi-Fi Card + 2.4 GHz USB Serial Scanner (`/dev/ttyUSB0`)**:
  Replace `--device=/dev/bus/usb:/dev/bus/usb` with the specific serial character device:
  ```bash
  --device=/dev/ttyUSB0:/dev/ttyUSB0
  ```

- **Example C — Monitor Wi-Fi Card + Secondary USB Wi-Fi Dongle (`nl80211_survey` on `wlan2`)**:
  No `--device` flag is needed because `--network=host` + `NET_ADMIN` already exposes `wlan2` via `nl80211` netlink!

Inspect logs or stop the container cleanly (stopping sends `SIGTERM`, allowing Sentinel RF to restore your Wi-Fi interface mode automatically):

```bash
sudo docker logs -f sentinel-rf
sudo docker stop sentinel-rf
```

### 5. Run with Docker Compose

1. Open [docker-compose.yml](./docker-compose.yml) and uncomment the `devices:` line matching your 2.4 GHz USB dongle (`/dev/bus/usb` for HackRF/Ubertooth, or `/dev/ttyUSB0` for USB serial scanners).
2. Start, inspect, and manage the stack:
   ```bash
   # Build and launch in the background
   sudo docker compose up -d --build

   # View live detection logs and container healthcheck status
   sudo docker compose ps
   sudo docker compose logs -f

   # Stop and restore the Wi-Fi card back to managed mode
   sudo docker compose down
   ```

### 6. Docker Security & Hardware Notes

- **Never use `--privileged`**: `--cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_ADMIN` paired with `--user 0:0` grants `iw`, `ip`, and Scapy `AF_PACKET` sockets effective network capabilities while stripping dangerous root capabilities (`CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, etc.).
- **Why `--network=host` is required**: Linux `nl80211` wireless `wiphy` devices reside in the host network namespace; standard bridged Docker networks only expose virtual Ethernet (`veth`) interfaces and cannot switch a physical Wi-Fi card into 2.4 GHz monitor mode.
- **Secret isolation**: [.dockerignore](./.dockerignore) blocks `*.env` and custom `config/*.toml` files from entering the Docker build context, ensuring credentials are only injected at runtime via `--env-file` and read-only volume mounts.

---

## Extreme Programming (XP) & Unit Testing

Sentinel RF was engineered using **Extreme Programming (XP)** practices:
- **Test-First Design (TDD) & Hexagonal Ports**: All hardware boundaries (`CommandRunner`, `SpectrumBackend`, `PacketSnifferPort`, HTTP `Session`, and SMTP client factory) are injected via protocols, enabling 100% deterministic unit testing without root access or attached antennas.
- **Simple Design & Continuous Refactoring**: Small, single-responsibility modules with immutable `@dataclass(frozen=True, slots=True)` value objects and strict Python 3.13 typing.

Run the complete 76-test suite using Python's built-in `unittest` runner:

```bash
python3 -m unittest discover -t . -s tests -v
```

---

## Defensive & Secure Engineering

| Threat Vector | Defensive Mitigation in Sentinel RF |
| :--- | :--- |
| **Command / Shell Injection** | `shell=False` enforced everywhere; executables resolved strictly from root-owned directories (`/usr/sbin`, `/sbin`, `/usr/bin`, `/bin`); interface names validated against `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$` (`IFNAMSIZ`). |
| **Credential Leakage in Logs** | All tokens/passwords wrapped in `SecretStr` (`***REDACTED***` in `str`/`repr` + `hmac.compare_digest` equality). `redact_secrets()` scrubs tokens from third-party `requests`/`urllib3`/`smtplib` exception strings. |
| **World-Readable Config Secrets** | `check_secure_file_permissions()` fails closed at startup if `sentinel.toml` has world permissions (`0o007`) or group-write permissions (`0o020`). |
| **Log & Terminal Escape Injection** | `sanitize_log_text()` strips ANSI escape sequences and ASCII/C1 control characters from over-the-air frame fields before logging or alerting. |
| **SSRF & Cleartext Transport** | Strict HTTPS enforcement, TLSv1.2+ certificate verification, link-local metadata IP blocking (`169.254.0.0/16`), and domain allowlists for Telegram and Discord. |
| **Memory Exhaustion / Alert DoS** | Scapy `store=False`, bounded LRU MAC buckets (`max_tracked_sources`), bounded `queue.Queue(maxsize=64)`, and per-attack cooldown deduplication (`cooldown_seconds`). |
| **Slow-Ramp Jammer Baseline Poisoning** | `JammingDetector` freezes its Exponential Moving Average baseline during anomalous sweeps so a gradual jammer cannot shift the noise floor upward. |
| **Privilege Escalation** | `sentinel.service` runs as unprivileged user `sentinel` with only `CAP_NET_RAW` and `CAP_NET_ADMIN`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, and `ProtectHome=yes`. |

---

## Raspberry Pi Resource Footprint & Troubleshooting

- **Typical Resource Usage (Raspberry Pi Zero 2 W / Pi 3B+)**: ~28–42 MB RSS RAM, < 2% average CPU utilization with kernel BPF filtering active and `poll_interval_seconds = 1.5`.
- **`Device or resource busy (-16)` when enabling monitor mode**: Sentinel RF automatically falls back to creating a `<iface>mon` virtual monitor interface. If `wpa_supplicant` or `NetworkManager` still interferes with channel locking, mark the dedicated sensor interface as unmanaged in `/etc/NetworkManager/NetworkManager.conf`:
  ```ini
  [keyfile]
  unmanaged-devices=interface-name:wlan1
  ```
- **USB SDR / Serial permission denied under `systemd`**: Ensure the `sentinel` user belongs to `plugdev` and `dialout` (`sudo usermod -a -G plugdev,dialout sentinel`) and udev rules for `hackrf` or `ubertooth` are installed (`sudo apt install hackrf ubertooth`).

---

## License (GNU GPL v3.0)

Copyright (C) 2026 Sentinel Security Engineering.

This program is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License** as published by the Free Software Foundation, either **version 3 of the License**, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but **WITHOUT ANY WARRANTY**; without even the implied warranty of **MERCHANTABILITY** or **FITNESS FOR A PARTICULAR PURPOSE**. See the [LICENSE](./LICENSE) file for the full GNU General Public License v3.0 text.
