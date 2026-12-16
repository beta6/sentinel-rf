# SPDX-License-Identifier: GPL-3.0-or-later
"""Sentinel RF unit and integration test package.

Ensures `src/` is on `sys.path` when executing `python3 -m unittest` directly from
a source checkout without requiring an editable installation first.
"""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = str(Path(__file__).resolve().parent.parent / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
