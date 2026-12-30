"""Version and build stamp.

A packager can embed a build stamp by replacing the placeholder below. Without
one, a git checkout reports its own commit and any other copy reports "dev".
Printing it at startup is how stale-install confusion gets caught early.
"""

from __future__ import annotations

import os
import subprocess

__version__ = "1.1.0"

# A build may replace this literally. Do not reformat this line.
BUILD_STAMP = "@BUILD_STAMP@"


def build_stamp() -> str:
    """Return the embedded build stamp, or derive one from git in a checkout."""
    if not BUILD_STAMP.startswith("@"):
        return BUILD_STAMP

    here = os.path.dirname(os.path.abspath(__file__))
    # git also looks in parent directories. A copy installed into a virtual
    # environment inside another project must not report that project's commit.
    root = _git(here, "rev-parse", "--show-toplevel")
    if not root or os.path.realpath(root) != os.path.realpath(os.path.dirname(here)):
        return "dev"
    commit = _git(here, "describe", "--always", "--dirty", "--tags")
    return f"dev+{commit}" if commit else "dev"


def _git(directory: str, *args: str) -> str:
    """Output of one git command, or "" when it fails or git is missing."""
    try:
        out = subprocess.run(
            ["git", "-C", directory, *args],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


def version_string() -> str:
    return f"linux-fleet-common {__version__} ({build_stamp()})"
