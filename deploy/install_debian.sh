#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Wrapper delegating to the root automated Debian 13 Raspberry Pi installer.sh
set -Eeuo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${SCRIPT_DIR}/../installer.sh" "$@"
