"""Fleet inventory loading and host/group/default resolution.

Shared by linux-audit, linux-harden and linux-motd. Behaviour here is contractual:
a change to resolution order or to the shape of ResolvedHost affects three tools.

Design rules:
  - The loader owns version, defaults, groups, hosts and vars.
  - Tool-specific blocks (motd:, audit:, harden:) are namespaced and passed through
    untouched. Adding a key to one tool must never require a change to this file.
  - Every resolved value records where it came from, so an operator can answer
    "why is this host getting value Y" without reading the YAML by hand.
"""

from __future__ import annotations

import copy
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .errors import InventoryError

try:
    import yaml
except ImportError as exc:  # pragma: no cover - packaging guard
    raise InventoryError(
        "PyYAML is required to load inventories. pip install pyyaml"
    ) from exc


SUPPORTED_VERSIONS = (1,)

# Keys the shared loader understands. Anything else at the top level is rejected,
# because a typo in a key name should not silently become a no-op.
TOP_LEVEL_KEYS = {"version", "defaults", "groups", "hosts"}

# Reserved namespaces for tool-specific config blocks. Passed through untouched.
TOOL_NAMESPACES = ("motd", "audit", "harden")

# Connection keys the loader resolves. Everything else lives in vars or a namespace.
CONNECTION_KEYS = {
    "user": str,
    "port": int,
    "auth": str,
    "sudo": bool,
    "sudo_password": str,
    "sudo_method": str,
    "become_user": str,
    "identity_file": str,
    "connect_timeout": int,
}

VALID_AUTH = {"password", "key", "agent"}
VALID_SUDO_PASSWORD = {"same", "prompt", "none"}
VALID_SUDO_METHOD = {"sudo", "doas", "none"}

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9_.:\[\]-]+$")


@dataclass(frozen=True)
class Provenance:
    """Where a single resolved value came from."""

    key: str
    value: Any
    source: str  # "host", "group:<name>", "defaults"


@dataclass
class ResolvedHost:
    """A fully resolved host. This is the object the tools consume."""

    name: str
    user: str | None = None
    port: int = 22
    auth: str = "key"
    sudo: bool = True
    sudo_password: str = "same"
    sudo_method: str = "sudo"
    become_user: str = "root"
    identity_file: str | None = None
    connect_timeout: int = 30
    groups: list[str] = field(default_factory=list)
    vars: dict[str, Any] = field(default_factory=dict)
    namespaces: dict[str, dict[str, Any]] = field(default_factory=dict)
    provenance: list[Provenance] = field(default_factory=list)

    def tool(self, namespace: str) -> dict[str, Any]:
        """Return the tool-specific block, e.g. host.tool('motd')."""
        return self.namespaces.get(namespace, {})

    def var(self, key: str, default: Any = None) -> Any:
        return self.vars.get(key, default)

    def source_of(self, key: str) -> str | None:
        """Which layer supplied the winning value for a key."""
        for entry in reversed(self.provenance):
            if entry.key == key:
                return entry.source
        return None

    def __str__(self) -> str:  # pragma: no cover - display only
        return self.name


@dataclass
class Inventory:
    hosts: list[ResolvedHost]
    groups: dict[str, list[str]]
    path: str | None = None

    def __len__(self) -> int:
        return len(self.hosts)

    def __iter__(self):
        return iter(self.hosts)

    def names(self) -> list[str]:
        return [h.name for h in self.hosts]

    def get(self, name: str) -> ResolvedHost | None:
        for host in self.hosts:
            if host.name == name:
                return host
        return None

    def select(
        self,
        hosts: Sequence[str] | None = None,
        groups: Sequence[str] | None = None,
        limit: int | None = None,
    ) -> Inventory:
        """Filter by explicit host names and/or group names.

        Passing neither returns everything. Passing both is a union, not an
        intersection: -H web01 -g prod means "web01 plus all of prod".
        An unknown host or group name is an error, never a silent empty result.
        """
        selected = self.hosts
        if hosts or groups:
            wanted_hosts = set(hosts or ())
            wanted_groups = set(groups or ())

            unknown = wanted_hosts - set(self.names())
            if unknown:
                raise InventoryError(
                    "host not in inventory: " + ", ".join(sorted(unknown))
                )
            unknown_groups = wanted_groups - set(self.groups)
            if unknown_groups:
                raise InventoryError(
                    "group not in inventory: " + ", ".join(sorted(unknown_groups))
                )

            selected = [
                h
                for h in self.hosts
                if h.name in wanted_hosts or (wanted_groups & set(h.groups))
            ]

        if limit is not None:
            if limit < 1:
                raise InventoryError("limit must be at least 1")
            selected = selected[:limit]

        return Inventory(hosts=selected, groups=self.groups, path=self.path)


def load_inventory(path: str) -> Inventory:
    """Load and resolve an inventory file."""
    if not os.path.exists(path):
        raise InventoryError(f"inventory not found: {path}")
    try:
        with open(path, encoding="utf-8") as handle:
            raw = yaml.safe_load(handle)
    except yaml.YAMLError as exc:
        raise InventoryError(f"{path}: invalid YAML: {exc}") from exc

    if raw is None:
        raise InventoryError(f"{path}: inventory is empty")
    if not isinstance(raw, dict):
        raise InventoryError(f"{path}: top level must be a mapping")

    inv = parse_inventory(raw, origin=path)
    inv.path = path
    return inv


def parse_inventory(raw: Mapping[str, Any], origin: str = "<memory>") -> Inventory:
    """Resolve an already-parsed mapping. Split out so tests need no temp files."""
    version = raw.get("version")
    if version is None:
        raise InventoryError(f"{origin}: missing 'version' key")
    if version not in SUPPORTED_VERSIONS:
        raise InventoryError(
            f"{origin}: unsupported inventory version {version!r}, "
            f"this loader understands {SUPPORTED_VERSIONS}"
        )

    unknown_top = set(raw) - TOP_LEVEL_KEYS
    if unknown_top:
        raise InventoryError(
            f"{origin}: unknown top-level key(s): {', '.join(sorted(unknown_top))}. "
            f"Known keys: {', '.join(sorted(TOP_LEVEL_KEYS))}"
        )

    defaults = raw.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise InventoryError(f"{origin}: 'defaults' must be a mapping")

    groups_raw = raw.get("groups") or {}
    if not isinstance(groups_raw, dict):
        raise InventoryError(f"{origin}: 'groups' must be a mapping")

    membership: dict[str, list[tuple[str, Mapping[str, Any]]]] = {}
    host_specs: dict[str, dict[str, Any]] = {}
    group_members: dict[str, list[str]] = {}
    order: list[str] = []

    def register(
        name: str,
        spec: Mapping[str, Any],
        group: str | None,
        group_block: Mapping[str, Any],
    ) -> None:
        if name not in host_specs:
            host_specs[name] = dict(spec)
            membership[name] = []
            order.append(name)
        else:
            # Same host listed twice. Merge host-level spec, last wins.
            host_specs[name].update(spec)
        if group is not None:
            membership[name].append((group, group_block))
            group_members.setdefault(group, []).append(name)

    def ingest_host_entry(
        entry: Any, group: str | None, group_block: Mapping[str, Any]
    ) -> None:
        if isinstance(entry, str):
            name = entry.strip()
            spec: dict[str, Any] = {}
        elif isinstance(entry, dict):
            if "host" not in entry:
                raise InventoryError(
                    f"{origin}: host entry missing 'host' key: {entry!r}"
                )
            spec = dict(entry)
            name = str(spec.pop("host")).strip()
        else:
            raise InventoryError(
                f"{origin}: host entry must be a string or mapping, "
                f"got {type(entry).__name__}"
            )

        if not name:
            raise InventoryError(f"{origin}: empty host name")
        if not _HOSTNAME_RE.match(name):
            raise InventoryError(
                f"{origin}: invalid host name {name!r}. "
                "Expected a hostname, IPv4, or bracketed IPv6 address."
            )
        register(name, spec, group, group_block)

    for group_name, group_block in groups_raw.items():
        if not isinstance(group_block, dict):
            raise InventoryError(f"{origin}: group {group_name!r} must be a mapping")
        entries = group_block.get("hosts") or []
        if not isinstance(entries, list):
            raise InventoryError(
                f"{origin}: group {group_name!r} 'hosts' must be a list"
            )
        group_members.setdefault(group_name, [])
        for entry in entries:
            ingest_host_entry(entry, group_name, group_block)

    for entry in raw.get("hosts") or []:
        ingest_host_entry(entry, None, {})

    if not host_specs:
        raise InventoryError(f"{origin}: inventory contains no hosts")

    resolved = [
        _resolve_host(name, host_specs[name], membership[name], defaults, origin)
        for name in order
    ]
    return Inventory(hosts=resolved, groups=group_members, path=None)


def _resolve_host(
    name: str,
    host_spec: Mapping[str, Any],
    memberships: Sequence[tuple[str, Mapping[str, Any]]],
    defaults: Mapping[str, Any],
    origin: str,
) -> ResolvedHost:
    """Apply host > group > defaults, recording provenance for each key."""
    host = ResolvedHost(name=name, groups=[g for g, _ in memberships])
    prov: list[Provenance] = []

    # Weakest layer first, so the last write wins and the final provenance entry
    # for a key is the one that actually took effect.
    layers: list[tuple[str, Mapping[str, Any]]] = [("defaults", defaults)]
    for group_name, block in memberships:
        layers.append((f"group:{group_name}", block))
    layers.append(("host", host_spec))

    merged_vars: dict[str, Any] = {}
    merged_ns: dict[str, dict[str, Any]] = {}

    for source, block in layers:
        if not block:
            continue
        if not isinstance(block, dict):
            raise InventoryError(
                f"{origin}: {source} for host {name} must be a mapping"
            )

        for key, value in block.items():
            if key in ("hosts", "host"):
                continue
            if key == "vars":
                if not isinstance(value, dict):
                    raise InventoryError(
                        f"{origin}: 'vars' in {source} for host {name} must be a mapping"
                    )
                merged_vars.update(value)
                for var_key, var_value in value.items():
                    prov.append(Provenance(f"vars.{var_key}", var_value, source))
                continue
            if key in TOOL_NAMESPACES:
                if not isinstance(value, dict):
                    raise InventoryError(
                        f"{origin}: '{key}' in {source} for host {name} must be a mapping"
                    )
                merged_ns.setdefault(key, {})
                _deep_merge(merged_ns[key], value)
                prov.append(Provenance(key, "<block>", source))
                continue
            if key in CONNECTION_KEYS:
                coerced = _coerce(key, value, origin, name, source)
                setattr(host, key, coerced)
                prov.append(Provenance(key, coerced, source))
                continue

            raise InventoryError(
                f"{origin}: unknown key {key!r} in {source} for host {name}. "
                f"Connection keys: {', '.join(sorted(CONNECTION_KEYS))}. "
                f"Free-form values belong under 'vars'. "
                f"Tool settings belong under one of: {', '.join(TOOL_NAMESPACES)}."
            )

    host.vars = merged_vars
    host.namespaces = merged_ns
    host.provenance = prov
    _validate(host, origin)
    return host


def _deep_merge(target: dict[str, Any], incoming: Mapping[str, Any]) -> None:
    """Merge nested mappings. Lists replace, they do not concatenate.

    Replacing is deliberate: a group setting extra_mounts: ["/var"] and a host
    setting extra_mounts: ["/data"] gives the host exactly ["/data"]. Concatenation
    would make it impossible to narrow a list at host level.
    """
    for key, value in incoming.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            _deep_merge(target[key], value)
        else:
            # Copy: the next layer merges into this value, and it still belongs to
            # defaults or a group that other hosts share.
            target[key] = copy.deepcopy(value)


def _coerce(key: str, value: Any, origin: str, host: str, source: str) -> Any:
    expected = CONNECTION_KEYS[key]
    if expected is bool:
        if isinstance(value, bool):
            return value
        raise InventoryError(
            f"{origin}: {key} for host {host} ({source}) must be true or false, "
            f"got {value!r}"
        )
    if expected is int:
        # bool is a subclass of int; port: true must not become port 1.
        if isinstance(value, bool) or not isinstance(value, int):
            raise InventoryError(
                f"{origin}: {key} for host {host} ({source}) must be an integer, "
                f"got {value!r}"
            )
        return value
    if value is None:
        return None
    return str(value)


def _validate(host: ResolvedHost, origin: str) -> None:
    if host.auth not in VALID_AUTH:
        raise InventoryError(
            f"{origin}: host {host.name}: auth must be one of "
            f"{', '.join(sorted(VALID_AUTH))}, got {host.auth!r}"
        )
    if host.sudo_password not in VALID_SUDO_PASSWORD:
        raise InventoryError(
            f"{origin}: host {host.name}: sudo_password must be one of "
            f"{', '.join(sorted(VALID_SUDO_PASSWORD))}, got {host.sudo_password!r}"
        )
    if host.sudo_method not in VALID_SUDO_METHOD:
        raise InventoryError(
            f"{origin}: host {host.name}: sudo_method must be one of "
            f"{', '.join(sorted(VALID_SUDO_METHOD))}, got {host.sudo_method!r}"
        )
    if not 1 <= host.port <= 65535:
        raise InventoryError(
            f"{origin}: host {host.name}: port {host.port} out of range"
        )
    if host.connect_timeout < 1:
        raise InventoryError(
            f"{origin}: host {host.name}: connect_timeout must be positive"
        )
