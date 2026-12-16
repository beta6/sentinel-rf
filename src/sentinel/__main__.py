# SPDX-License-Identifier: GPL-3.0-or-later
"""Module execution entry point allowing `python3 -m sentinel` invocation."""

from __future__ import annotations

from sentinel.cli import main

if __name__ == "__main__":
    # Exit with the integer status code returned by the CLI main runner.
    raise SystemExit(main())
