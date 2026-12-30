"""Fleet inventory loading and host/group/default resolution.

Behaviour here is contractual: a change to resolution order or to the shape of
ResolvedHost affects every tool that loads its hosts through this package.

Design rules:
  - The loader owns version, defaults, groups, hosts and vars.
  - Tool-specific blocks (motd:, audit:, harden:) are namespaced and passed through
    untouched. Adding a key to one tool must never require a change to this file.
  - Every resolved value records where it came from, so an operator can answer
    "why is this host getting value Y" without reading the YAML by hand.
"""

from __future__ import annotations

import copy
import ipaddress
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

# These may be written as nothing (null): the tool then uses its own default.
_OPTIONAL_KEYS = {"user", "identity_file"}

# Neither may start with "-": ssh and sudo would read the value as an option.
_HOSTNAME_RE = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.-]*")
_ACCOUNT_RE = re.compile(r"\w[\w.@\\+~-]*")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class Provenance:
    """Where a single resolved value came from."""

    key: str
    value: Any
    source: str  # "host", "group:<name>", "defaults"; a built-in default has no entry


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
        """Which layer supplied the winning value for a key.

        None means that no layer set it, so a connection key has its built-in
        default. For values inside vars or a tool block give the full path:
        "vars.owner_team", "motd.fields.swap". For a whole block the answer is
        the last layer that added something to it.
        """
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
            wanted_groups = {str(name) for name in groups or ()}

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


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses a key written twice in one mapping.

    YAML keeps the last value and says nothing, so two blocks for one group would
    drop every host of the first. The check reads the document as written, so
    overriding a key that came in through a merge (<<) is still allowed.
    """

    def compose_mapping_node(self, anchor: Any) -> Any:
        node = super().compose_mapping_node(anchor)
        seen = set()
        for key, _ in node.value:
            if not isinstance(key, yaml.ScalarNode):
                continue
            ident = (key.tag, key.value)
            if ident in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key.value!r}", key.start_mark
                )
            seen.add(ident)
        return node


def load_inventory(path: str) -> Inventory:
    """Load and resolve an inventory file."""
    if not os.path.exists(path):
        raise InventoryError(f"inventory not found: {path}")
    try:
        with open(path, encoding="utf-8") as handle:
            raw = yaml.load(handle, Loader=_StrictLoader)  # a SafeLoader
    except yaml.YAMLError as exc:
        raise InventoryError(f"{path}: invalid YAML: {exc}") from exc
    except OSError as exc:
        raise InventoryError(
            f"{path}: cannot read inventory: {exc.strerror or exc}"
        ) from exc
    except UnicodeDecodeError as exc:
        raise InventoryError(
            f"{path}: not UTF-8 text (byte {exc.start}): {exc.reason}"
        ) from exc
    except ValueError as exc:  # for example a date such as 2026-13-45
        raise InventoryError(f"{path}: invalid value: {exc}") from exc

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
    # True == 1 and 1.0 == 1 in Python, so compare the type as well.
    if type(version) is not int or version not in SUPPORTED_VERSIONS:
        raise InventoryError(
            f"{origin}: unsupported inventory version {version!r}, "
            f"this loader understands {SUPPORTED_VERSIONS}"
        )

    unknown_top = set(raw) - TOP_LEVEL_KEYS
    if unknown_top:
        raise InventoryError(
            f"{origin}: unknown top-level key(s): {', '.join(sorted(map(str, unknown_top)))}. "
            f"Known keys: {', '.join(sorted(TOP_LEVEL_KEYS))}"
        )

    defaults = raw.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise InventoryError(f"{origin}: 'defaults' must be a mapping")
    _check_block(defaults, "defaults", origin)

    groups_raw = raw.get("groups") or {}
    if not isinstance(groups_raw, dict):
        raise InventoryError(f"{origin}: 'groups' must be a mapping")

    membership: dict[str, list[tuple[str, Mapping[str, Any]]]] = {}
    host_specs: dict[str, list[Mapping[str, Any]]] = {}
    group_members: dict[str, list[str]] = {}
    order: list[str] = []

    def register(
        name: str,
        spec: Mapping[str, Any],
        group: str | None,
        group_block: Mapping[str, Any],
    ) -> None:
        if name not in host_specs:
            host_specs[name] = []
            membership[name] = []
            order.append(name)
        # A host listed twice keeps both entries. They merge like any two layers,
        # the later one wins.
        host_specs[name].append(spec)
        if group is not None and name not in group_members[group]:
            membership[name].append((group, group_block))
            group_members[group].append(name)

    def ingest_host_entry(
        entry: Any, group: str | None, group_block: Mapping[str, Any]
    ) -> None:
        where = "hosts" if group is None else f"group {group!r}"
        if isinstance(entry, str):
            name = entry.strip()
            spec: dict[str, Any] = {}
        elif isinstance(entry, dict):
            if "host" not in entry:
                # Key names only: the values may be private.
                found = ", ".join(sorted(map(str, entry))) or "nothing"
                raise InventoryError(
                    f"{origin}: host entry missing 'host' key in {where}, "
                    f"found: {found}"
                )
            spec = dict(entry)
            name = spec.pop("host")
            if not isinstance(name, str):
                raise InventoryError(
                    f"{origin}: 'host' in {where} must be text, "
                    f"got {type(name).__name__}"
                )
            name = name.strip()
        else:
            raise InventoryError(
                f"{origin}: host entry must be a string or mapping, "
                f"got {type(entry).__name__}"
            )

        if not name:
            raise InventoryError(f"{origin}: empty host name")
        if not _valid_host_name(name):
            raise InventoryError(
                f"{origin}: invalid host name {name!r}. "
                "Expected a hostname, IPv4, or bracketed IPv6 address. "
                "A port goes under 'port'."
            )
        _check_block(spec, f"host {name}", origin)
        register(name, spec, group, group_block)

    for raw_name, group_block in groups_raw.items():
        # An unquoted 2024 is a number in YAML, but -g 2024 is text.
        if isinstance(raw_name, bool) or not isinstance(raw_name, (str, int)):
            raise InventoryError(
                f"{origin}: group name {str(raw_name)!r} must be text, put it in quotes"
            )
        group_name = str(raw_name)
        if group_name in group_members:
            raise InventoryError(f"{origin}: group {group_name!r} is defined twice")
        if not isinstance(group_block, dict):
            raise InventoryError(f"{origin}: group {group_name!r} must be a mapping")
        _check_block(group_block, f"group {group_name!r}", origin, may_list_hosts=True)
        entries = _host_list(group_block, f"group {group_name!r} 'hosts'", origin)
        group_members[group_name] = []
        for entry in entries:
            ingest_host_entry(entry, group_name, group_block)

    for entry in _host_list(raw, "'hosts'", origin):
        ingest_host_entry(entry, None, {})

    if not host_specs:
        raise InventoryError(f"{origin}: inventory contains no hosts")

    resolved = [
        _resolve_host(name, host_specs[name], membership[name], defaults, origin)
        for name in order
    ]
    return Inventory(hosts=resolved, groups=group_members, path=None)


def _host_list(block: Mapping[str, Any], label: str, origin: str) -> list[Any]:
    entries = block.get("hosts")
    if entries is None:
        return []
    if not isinstance(entries, list):
        # A plain string would otherwise be read letter by letter.
        raise InventoryError(f"{origin}: {label} must be a list")
    return entries


def _valid_host_name(name: str) -> bool:
    if ":" in name or "[" in name or "]" in name:
        bare = name[1:-1] if name.startswith("[") and name.endswith("]") else name
        try:
            return "%" not in bare and bool(ipaddress.IPv6Address(bare))
        except ValueError:
            return False
    return _HOSTNAME_RE.fullmatch(name) is not None


def _check_block(
    block: Mapping[str, Any], where: str, origin: str, may_list_hosts: bool = False
) -> None:
    """Check the keys and value types of one layer, whether or not a host uses it."""
    for key, value in block.items():
        if key == "hosts" and may_list_hosts:
            continue
        if key == "vars" or key in TOOL_NAMESPACES:
            if not isinstance(value, dict):
                raise InventoryError(f"{origin}: {key!r} in {where} must be a mapping")
        elif key in CONNECTION_KEYS:
            _check_value(key, _coerce(key, value, origin, where), origin, where)
        else:
            hint = "Hosts are listed under 'hosts'. " if key in ("host", "hosts") else ""
            raise InventoryError(
                f"{origin}: unknown key {key!r} in {where}. {hint}"
                f"Connection keys: {', '.join(sorted(CONNECTION_KEYS))}. "
                f"Free-form values belong under 'vars'. "
                f"Tool settings belong under one of: {', '.join(TOOL_NAMESPACES)}."
            )


def _resolve_host(
    name: str,
    host_specs: Sequence[Mapping[str, Any]],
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
    layers.extend(("host", spec) for spec in host_specs)

    merged_vars: dict[str, Any] = {}
    merged_ns: dict[str, dict[str, Any]] = {}

    for source, block in layers:
        # Every layer went through _check_block, so keys and types are known here.
        for key, value in block.items():
            if key == "hosts":
                continue
            if key == "vars":
                for var_key, var_value in value.items():
                    merged_vars[var_key] = copy.deepcopy(var_value)
                    prov.append(Provenance(f"vars.{var_key}", var_value, source))
            elif key in TOOL_NAMESPACES:
                prov.append(Provenance(key, "<block>", source))
                _deep_merge(merged_ns.setdefault(key, {}), value, key, source, prov)
            else:
                coerced = _coerce(key, value, origin, source)
                setattr(host, key, coerced)
                prov.append(Provenance(key, coerced, source))

    host.vars = merged_vars
    host.namespaces = merged_ns
    host.provenance = prov
    return host


def _deep_merge(
    target: dict[str, Any],
    incoming: Mapping[str, Any],
    path: str,
    source: str,
    prov: list[Provenance],
) -> None:
    """Merge nested mappings and record where every value came from.

    Lists replace, they do not concatenate. That is deliberate: a group setting
    extra_mounts: ["/var"] and a host setting extra_mounts: ["/data"] gives the
    host exactly ["/data"]. Concatenation would make it impossible to narrow a
    list at host level.
    """
    for key, value in incoming.items():
        here = f"{path}.{key}"
        if isinstance(value, dict):
            if not isinstance(target.get(key), dict):
                target[key] = {}
            prov.append(Provenance(here, "<block>", source))
            _deep_merge(target[key], value, here, source, prov)
            continue
        if isinstance(target.get(key), dict):
            # The whole mapping is gone, and so are the sources of its values.
            prov[:] = [entry for entry in prov if not entry.key.startswith(here + ".")]
        # Copy: the value still belongs to defaults or a group that other hosts share.
        target[key] = copy.deepcopy(value)
        prov.append(Provenance(here, value, source))


def _coerce(key: str, value: Any, origin: str, where: str) -> Any:
    expected = CONNECTION_KEYS[key]
    if expected is bool:
        if isinstance(value, bool):
            return value
        raise InventoryError(
            f"{origin}: {key} in {where} must be true or false, got {value!r}"
        )
    if expected is int:
        # bool is a subclass of int; port: true must not become port 1.
        if isinstance(value, bool) or not isinstance(value, int):
            raise InventoryError(
                f"{origin}: {key} in {where} must be an integer, got {value!r}"
            )
        return value
    if value is None and key in _OPTIONAL_KEYS:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)  # user: 1001
    # The type only: under sudo_password this could be a real password.
    raise InventoryError(
        f"{origin}: {key} in {where} must be text, got {type(value).__name__}"
    )


def _check_value(key: str, value: Any, origin: str, where: str) -> None:
    if value is None:
        return
    problem = None
    if key == "auth" and value not in VALID_AUTH:
        problem = f"must be one of {', '.join(sorted(VALID_AUTH))}, got {value!r}"
    elif key == "sudo_password" and value not in VALID_SUDO_PASSWORD:
        # Never repeat the value: people type the password itself here.
        problem = (
            f"must be one of {', '.join(sorted(VALID_SUDO_PASSWORD))}. It says how the "
            "password is obtained; the password itself does not belong in an inventory"
        )
    elif key == "sudo_method" and value not in VALID_SUDO_METHOD:
        problem = f"must be one of {', '.join(sorted(VALID_SUDO_METHOD))}, got {value!r}"
    elif key in ("user", "become_user") and not _ACCOUNT_RE.fullmatch(value):
        problem = f"is not a valid account name: {value!r}"
    elif key == "identity_file" and (
        not value or value.startswith("-") or _CONTROL_RE.search(value)
    ):
        problem = f"is not a valid path: {value!r}"
    elif key == "port" and not 1 <= value <= 65535:
        problem = f"{value} out of range"
    elif key == "connect_timeout" and value < 1:
        problem = "must be positive"
    if problem:
        raise InventoryError(f"{origin}: {where}: {key} {problem}")
