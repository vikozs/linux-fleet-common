"""Version and build stamp.

The build stamp is embedded at release time by scripts/stamp.py. During
development it falls back to reading git, and to "dev" when git is unavailable.
Printing it at startup is how stale-install confusion gets caught early.
"""

from __future__ import annotations

import os
import subprocess

__version__ = "1.0.1"

# Replaced literally at release time. Do not reformat this line.
BUILD_STAMP = "@BUILD_STAMP@"


def build_stamp() -> str:
    """Return the embedded build stamp, or derive one from git in a checkout."""
    if not BUILD_STAMP.startswith("@"):
        return BUILD_STAMP

    here = os.path.dirname(os.path.abspath(__file__))
    try:
        out = subprocess.run(
            ["git", "-C", here, "describe", "--always", "--dirty", "--tags"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if out.returncode == 0 and out.stdout.strip():
            return f"dev+{out.stdout.strip()}"
    except (OSError, subprocess.SubprocessError):
        pass
    return "dev"


def version_string() -> str:
    return f"linux-fleet-common {__version__} ({build_stamp()})"
