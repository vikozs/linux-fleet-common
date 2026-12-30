"""Tests for the shared inventory loader.

These tests are the contract. linux-audit and linux-harden must keep passing
against this module after extraction, so anything asserted here is behaviour
three tools depend on.
"""

import pytest

from linux_fleet_common import InventoryError, ResolvedHost, parse_inventory


def inv(**kwargs):
    base = {"version": 1}
    base.update(kwargs)
    return parse_inventory(base)


# --------------------------------------------------------------------------
# Basic loading
# --------------------------------------------------------------------------


def test_bare_host_list():
    result = inv(hosts=["a.example.com", "b.example.com"])
    assert result.names() == ["a.example.com", "b.example.com"]
    assert len(result) == 2


def test_host_mapping_entry():
    result = inv(hosts=[{"host": "a.example.com", "port": 2222}])
    assert result.hosts[0].port == 2222


def test_missing_version_rejected():
    with pytest.raises(InventoryError, match="missing 'version'"):
        parse_inventory({"hosts": ["a"]})


def test_unsupported_version_rejected():
    with pytest.raises(InventoryError, match="unsupported inventory version"):
        parse_inventory({"version": 99, "hosts": ["a"]})


def test_unknown_top_level_key_rejected():
    # A typo like 'group:' instead of 'groups:' must not silently do nothing.
    with pytest.raises(InventoryError, match="unknown top-level key"):
        parse_inventory({"version": 1, "group": {}, "hosts": ["a"]})


def test_empty_inventory_rejected():
    with pytest.raises(InventoryError, match="no hosts"):
        parse_inventory({"version": 1})


def test_invalid_hostname_rejected():
    with pytest.raises(InventoryError, match="invalid host name"):
        inv(hosts=["not a hostname"])


def test_host_entry_without_host_key_rejected():
    with pytest.raises(InventoryError, match="missing 'host' key"):
        inv(hosts=[{"port": 22}])


# --------------------------------------------------------------------------
# Resolution order: host > group > defaults
# --------------------------------------------------------------------------


def test_defaults_apply():
    result = inv(defaults={"user": "svc"}, hosts=["a"])
    assert result.hosts[0].user == "svc"
    assert result.hosts[0].source_of("user") == "defaults"


def test_group_overrides_defaults():
    result = inv(
        defaults={"user": "svc"},
        groups={"g": {"user": "groupuser", "hosts": ["a"]}},
    )
    assert result.hosts[0].user == "groupuser"
    assert result.hosts[0].source_of("user") == "group:g"


def test_host_overrides_group():
    result = inv(
        defaults={"user": "svc"},
        groups={"g": {"user": "groupuser", "hosts": [{"host": "a", "user": "hostuser"}]}},
    )
    assert result.hosts[0].user == "hostuser"
    assert result.hosts[0].source_of("user") == "host"


def test_builtin_default_when_unset():
    result = inv(hosts=["a"])
    assert result.hosts[0].port == 22
    assert result.hosts[0].sudo is True


def test_multiple_groups_last_wins():
    result = inv(
        groups={
            "first": {"user": "one", "hosts": ["a"]},
            "second": {"user": "two", "hosts": ["a"]},
        }
    )
    host = result.hosts[0]
    assert host.user == "two"
    assert host.source_of("user") == "group:second"
    assert host.groups == ["first", "second"]


# --------------------------------------------------------------------------
# Vars
# --------------------------------------------------------------------------


def test_vars_merge_across_layers():
    result = inv(
        defaults={"vars": {"a": 1, "b": 2}},
        groups={"g": {"vars": {"b": 20, "c": 30}, "hosts": ["h"]}},
    )
    assert result.hosts[0].vars == {"a": 1, "b": 20, "c": 30}


def test_var_helper_and_default():
    result = inv(defaults={"vars": {"owner": "ops"}}, hosts=["a"])
    assert result.hosts[0].var("owner") == "ops"
    assert result.hosts[0].var("missing", "fallback") == "fallback"


def test_vars_must_be_mapping():
    with pytest.raises(InventoryError, match="'vars' in defaults"):
        inv(defaults={"vars": ["not", "a", "mapping"]}, hosts=["a"])


# --------------------------------------------------------------------------
# Tool namespaces: the pass-through contract
# --------------------------------------------------------------------------


def test_tool_namespace_passed_through_untouched():
    # The shared loader must not need to know what 'hook' or 'fields' mean.
    result = inv(
        groups={
            "g": {
                "motd": {"hook": "both", "fields": {"extra_mounts": ["/var"]}},
                "hosts": ["a"],
            }
        }
    )
    assert result.hosts[0].tool("motd") == {
        "hook": "both",
        "fields": {"extra_mounts": ["/var"]},
    }


def test_tool_namespace_deep_merges():
    result = inv(
        defaults={"motd": {"hook": "pam", "fields": {"uptime": True, "swap": True}}},
        groups={"g": {"motd": {"fields": {"swap": False}}, "hosts": ["a"]}},
    )
    motd = result.hosts[0].tool("motd")
    assert motd["hook"] == "pam"
    assert motd["fields"] == {"uptime": True, "swap": False}


def test_lists_replace_rather_than_concatenate():
    # A host narrowing a group's list must end up with only its own entries.
    result = inv(
        groups={
            "g": {
                "motd": {"fields": {"extra_mounts": ["/var", "/srv"]}},
                "hosts": [{"host": "a", "motd": {"fields": {"extra_mounts": ["/data"]}}}],
            }
        }
    )
    assert result.hosts[0].tool("motd")["fields"]["extra_mounts"] == ["/data"]


def test_absent_namespace_returns_empty_dict():
    result = inv(hosts=["a"])
    assert result.hosts[0].tool("motd") == {}


def test_unknown_key_rejected_with_guidance():
    with pytest.raises(InventoryError) as exc:
        inv(defaults={"colour": "blue"}, hosts=["a"])
    message = str(exc.value)
    assert "unknown key 'colour'" in message
    assert "vars" in message
    assert "motd" in message


# --------------------------------------------------------------------------
# Type coercion and validation
# --------------------------------------------------------------------------


def test_port_must_be_int():
    with pytest.raises(InventoryError, match="must be an integer"):
        inv(defaults={"port": "22"}, hosts=["a"])


def test_bool_is_not_an_acceptable_port():
    # bool subclasses int in Python; port: true must not resolve to port 1.
    with pytest.raises(InventoryError, match="must be an integer"):
        inv(defaults={"port": True}, hosts=["a"])


def test_sudo_must_be_bool():
    with pytest.raises(InventoryError, match="must be true or false"):
        inv(defaults={"sudo": "yes"}, hosts=["a"])


def test_port_range_validated():
    with pytest.raises(InventoryError, match="out of range"):
        inv(defaults={"port": 70000}, hosts=["a"])


def test_invalid_auth_rejected():
    with pytest.raises(InventoryError, match="auth must be one of"):
        inv(defaults={"auth": "magic"}, hosts=["a"])


def test_invalid_sudo_password_rejected():
    with pytest.raises(InventoryError, match="sudo_password must be one of"):
        inv(defaults={"sudo_password": "maybe"}, hosts=["a"])


# --------------------------------------------------------------------------
# Selection
# --------------------------------------------------------------------------


def test_select_by_host():
    result = inv(hosts=["a", "b", "c"]).select(hosts=["b"])
    assert result.names() == ["b"]


def test_select_by_group():
    result = inv(
        groups={"g1": {"hosts": ["a", "b"]}, "g2": {"hosts": ["c"]}}
    ).select(groups=["g2"])
    assert result.names() == ["c"]


def test_select_host_and_group_is_a_union():
    result = inv(
        groups={"g1": {"hosts": ["a", "b"]}, "g2": {"hosts": ["c"]}}
    ).select(hosts=["a"], groups=["g2"])
    assert sorted(result.names()) == ["a", "c"]


def test_select_unknown_host_is_an_error_not_an_empty_result():
    with pytest.raises(InventoryError, match="host not in inventory"):
        inv(hosts=["a"]).select(hosts=["typo"])


def test_select_unknown_group_is_an_error():
    with pytest.raises(InventoryError, match="group not in inventory"):
        inv(hosts=["a"]).select(groups=["nope"])


def test_limit():
    result = inv(hosts=["a", "b", "c"]).select(limit=2)
    assert result.names() == ["a", "b"]


def test_limit_must_be_positive():
    with pytest.raises(InventoryError, match="at least 1"):
        inv(hosts=["a"]).select(limit=0)


# --------------------------------------------------------------------------
# Ordering and duplicates
# --------------------------------------------------------------------------


def test_declaration_order_preserved():
    result = inv(
        groups={"g1": {"hosts": ["z", "y"]}, "g2": {"hosts": ["x"]}}
    )
    assert result.names() == ["z", "y", "x"]


def test_host_in_two_groups_appears_once():
    result = inv(groups={"g1": {"hosts": ["a"]}, "g2": {"hosts": ["a"]}})
    assert result.names() == ["a"]
    assert result.hosts[0].groups == ["g1", "g2"]


def test_get_by_name():
    result = inv(hosts=["a", "b"])
    assert isinstance(result.get("b"), ResolvedHost)
    assert result.get("missing") is None


# --------------------------------------------------------------------------
# One host's settings never leak into another
# --------------------------------------------------------------------------


def test_group_override_does_not_change_defaults_for_other_hosts():
    result = inv(
        defaults={"motd": {"fields": {"swap": True}}},
        groups={"g": {"hosts": ["a"], "motd": {"fields": {"swap": False}}}},
        hosts=["b"],
    )
    assert result.get("a").namespaces["motd"]["fields"]["swap"] is False
    assert result.get("b").namespaces["motd"]["fields"]["swap"] is True


def test_resolved_hosts_do_not_share_nested_values():
    result = inv(defaults={"motd": {"fields": {"swap": True}}}, hosts=["a", "b"])
    result.get("a").namespaces["motd"]["fields"]["swap"] = False
    assert result.get("b").namespaces["motd"]["fields"]["swap"] is True
