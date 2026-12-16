# SPDX-License-Identifier: GPL-3.0-or-later
# ==============================================================================
# Sentinel RF - Hardened Multi-Stage Dockerfile (Python 3.13 / Debian Bookworm)
# Supports multi-architecture builds: linux/amd64, linux/arm64 (RPi 4/5/Zero 2W),
# and linux/arm/v7 (32-bit Raspberry Pi OS).
# ==============================================================================

# ------------------------------------------------------------------------------
# Stage 1: Builder - creates an isolated virtual environment and installs wheels
# ------------------------------------------------------------------------------
FROM python:3.13-slim-bookworm AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

# Create the target virtual environment in /opt/sentinel/venv
RUN python3 -m venv /opt/sentinel/venv

# Copy only packaging metadata and source code needed to build and install the package
COPY pyproject.toml LICENSE README.md ./
COPY src/ ./src/

# Install Sentinel RF plus optional USB serial and systemd notifier extras
RUN /opt/sentinel/venv/bin/pip install --no-compile ".[serial,systemd]"


# ------------------------------------------------------------------------------
# Stage 2: Runtime - minimal Debian Bookworm image with wireless & USB RF tools
# ------------------------------------------------------------------------------
FROM python:3.13-slim-bookworm AS runtime

# Toggle installation of USB SDR command-line utilities (hackrf, ubertooth, rtl-sdr)
ARG INSTALL_USB_SDR_TOOLS=true

LABEL org.opencontainers.image.title="Sentinel RF" \
      org.opencontainers.image.description="Lightweight 2.4 GHz Wi-Fi Deauth (Scapy) & USB RF Jamming IDS for Debian / Raspberry Pi" \
      org.opencontainers.image.licenses="GPL-3.0-or-later" \
      org.opencontainers.image.version="1.0.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME="/tmp/sentinel-home" \
    XDG_CACHE_HOME="/tmp/sentinel-cache" \
    XDG_CONFIG_HOME="/tmp/sentinel-config" \
    OPENBLAS_NUM_THREADS=1 \
    OMP_NUM_THREADS=1 \
    PATH="/opt/sentinel/venv/bin:${PATH}"

# Install minimal wireless networking, packet capture, TLS CA bundle, and optional 2.4 GHz USB SDR binaries
RUN set -eux; \
    apt-get update; \
    SDR_PKGS=""; \
    if [ "${INSTALL_USB_SDR_TOOLS}" = "true" ]; then \
        SDR_PKGS="hackrf ubertooth rtl-sdr libusb-1.0-0"; \
    fi; \
    # shellcheck disable=SC2086
    apt-get install -y --no-install-recommends \
        iw \
        iproute2 \
        libpcap0.8 \
        ca-certificates \
        ${SDR_PKGS}; \
    rm -rf /var/lib/apt/lists/*

# Create a dedicated unprivileged user/group and grant USB/serial supplementary groups
RUN groupadd --system --gid 10001 sentinel \
    && useradd --system --uid 10001 --gid sentinel --groups plugdev,dialout \
       --no-create-home --shell /usr/sbin/nologin sentinel \
    && install -d -m 0750 -o root -g sentinel /etc/sentinel

# Copy the pre-built virtual environment from the builder stage
COPY --from=builder /opt/sentinel/venv /opt/sentinel/venv

# Copy the reference configuration template into /opt/sentinel (safe from /etc/sentinel volume mounts)
COPY --chown=root:sentinel config/sentinel.example.toml /opt/sentinel/sentinel.example.toml
RUN chmod 0640 /opt/sentinel/sentinel.example.toml \
    && cp -p /opt/sentinel/sentinel.example.toml /etc/sentinel/sentinel.example.toml

# Verify container health by validating runtime imports and 2.4 GHz invariants periodically
HEALTHCHECK --interval=60s --timeout=10s --start-period=10s --retries=3 \
    CMD ["sentinel-rf", "--config", "/opt/sentinel/sentinel.example.toml", "--no-enforce-permissions", "--validate-config"]

# Default to unprivileged user (override with `--user 0:0 --cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_ADMIN`
# when managing physical host nl80211 interfaces in live monitor mode)
USER sentinel

ENTRYPOINT ["sentinel-rf"]
CMD ["--config", "/etc/sentinel/sentinel.toml"]
