"""Shared exception types.

Kept in their own module so tools can catch them without importing the loader.
"""


class FleetError(Exception):
    """Base class for every error this package raises."""


class InventoryError(FleetError):
    """Inventory file is missing, malformed, or semantically invalid.

    Callers should treat this as a configuration error (exit 2), not a host
    failure. Nothing has been contacted when this is raised.
    """


class ConfigError(FleetError):
    """Tool configuration is missing, malformed, or semantically invalid."""
