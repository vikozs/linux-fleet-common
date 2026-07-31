"""linux-fleet-common: shared inventory model for the linux-fleet tools.

Consumed by linux-audit, linux-harden and linux-motd. The public surface is
deliberately small, because three tools depend on it staying stable.
"""

from .errors import ConfigError, FleetError, InventoryError
from .inventory import (
    Inventory,
    Provenance,
    ResolvedHost,
    load_inventory,
    parse_inventory,
)
from .version import __version__, build_stamp, version_string

__all__ = [
    "ConfigError",
    "FleetError",
    "Inventory",
    "InventoryError",
    "Provenance",
    "ResolvedHost",
    "__version__",
    "build_stamp",
    "load_inventory",
    "parse_inventory",
    "version_string",
]
