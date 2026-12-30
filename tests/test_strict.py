"""Mistakes in an inventory stop the load, with a message that is safe to log."""

import shutil
import subprocess

import pytest

from linux_fleet_common import InventoryError, load_inventory, parse_inventory, version


def inv(**kwargs):
    return parse_inventory({"version": 1, **kwargs})


def load(tmp_path, text):
    path = tmp_path / "inventory.yaml"
    path.write_bytes(text if isinstance(text, bytes) else text.encode())
    return load_inventory(str(path))


# --------------------------------------------------------------------------
# The file itself
# --------------------------------------------------------------------------


def test_group_written_twice_is_an_error(tmp_path):
    text = "version: 1\ngroups:\n  web:\n    hosts: [a]\n  web:\n    hosts: [b]\n"
    with pytest.raises(InventoryError, match="duplicate key 'web'(.|\n)*line 5"):
        load(tmp_path, text)


def test_overriding_a_merged_key_is_allowed(tmp_path):
    text = """
version: 1
groups:
  one: &one
    user: first
    port: 2200
    hosts: [a]
  two:
    <<: *one
    user: second
    hosts: [b]
"""
    host = load(tmp_path, text).get("b")
    assert (host.user, host.port) == ("second", 2200)


@pytest.mark.parametrize(
    "text", [b"version: 1\nhosts: [caf\xe9]\n", "version: 1\nx: 2026-13-45\n", "a: [\n"]
)
def test_unreadable_content_is_an_inventory_error(tmp_path, text):
    with pytest.raises(InventoryError, match="inventory.yaml"):
        load(tmp_path, text)


def test_directory_is_an_inventory_error(tmp_path):
    with pytest.raises(InventoryError, match="cannot read"):
        load_inventory(str(tmp_path))


def test_top_level_key_that_is_not_text(tmp_path):
    with pytest.raises(InventoryError, match="unknown top-level key.*True"):
        load(tmp_path, "version: 1\non: x\nhosts: [a]\n")


@pytest.mark.parametrize("value", [True, 1.0, "1", [1]])
def test_version_must_be_the_number_one(value):
    with pytest.raises(InventoryError, match="unsupported inventory version"):
        parse_inventory({"version": value, "hosts": ["a"]})


# --------------------------------------------------------------------------
# Hosts and groups
# --------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["web01", {"web01": {"port": 2222}}, 5, ""])
def test_hosts_must_be_a_list(value):
    with pytest.raises(InventoryError, match="must be a list"):
        inv(hosts=value)
    with pytest.raises(InventoryError, match="must be a list"):
        inv(groups={"g": {"hosts": value}})


@pytest.mark.parametrize(
    "name",
    ["web01:2222", "-v", "[web01]", "[::1", "fe80::zz", "::1%eth0", "a b", "a\nb", "a;b", ""],
)
def test_bad_host_names(name):
    with pytest.raises(InventoryError, match="host name"):
        inv(hosts=[name])


@pytest.mark.parametrize(
    "name", ["web01", "web_01.example.com", "10.0.0.1", "[2001:db8::1]", "2001:db8::1"]
)
def test_good_host_names(name):
    assert inv(hosts=[name]).names() == [name]


@pytest.mark.parametrize("value", [None, 5, True, ["a"]])
def test_host_value_must_be_text(value):
    with pytest.raises(InventoryError, match="must be text"):
        inv(hosts=[{"host": value}])


@pytest.mark.parametrize(
    "data",
    [
        {"groups": {"prod": {"host": ["web01"]}}},
        {"defaults": {"hosts": ["web01"]}},
        {"defaults": {"host": "web01"}},
        {"groups": {"g": {"hosts": [{"host": "x", "hosts": ["y"]}]}}},
        {"groups": {"empty": {"prot": 22}}},
        {"groups": {"empty": {"port": "22"}}},
        {"groups": {"empty": {"motd": "both"}}},
    ],
)
def test_every_layer_is_checked_even_without_hosts(data):
    with pytest.raises(InventoryError):
        inv(hosts=["db01"], **data)


def test_host_listed_twice_keeps_both_entries():
    result = inv(
        groups={
            "g1": {"hosts": [{"host": "a", "port": 1, "vars": {"x": 1}, "motd": {"p": {"q": 1}}}]},
            "g2": {"hosts": [{"host": "a", "port": 2, "vars": {"y": 2}, "motd": {"p": {"r": 2}}}]},
        }
    )
    host = result.get("a")
    assert host.port == 2
    assert host.vars == {"x": 1, "y": 2}
    assert host.tool("motd") == {"p": {"q": 1, "r": 2}}


def test_host_listed_twice_in_one_group_is_one_member():
    result = inv(groups={"g": {"hosts": ["a", "a"]}})
    assert result.get("a").groups == ["g"]
    assert result.groups == {"g": ["a"]}


def test_numeric_group_name_can_be_selected():
    result = inv(groups={2024: {"hosts": ["a"]}})
    assert result.select(groups=["2024"]).names() == ["a"]
    assert result.select(groups=[2024]).names() == ["a"]


@pytest.mark.parametrize("groups", [{True: {}}, {None: {}}, {2024: {}, "2024": {}}])
def test_ambiguous_group_names(groups):
    with pytest.raises(InventoryError, match="group"):
        inv(groups=groups, hosts=["a"])


# --------------------------------------------------------------------------
# Values
# --------------------------------------------------------------------------


@pytest.mark.parametrize("key", ["user", "become_user"])
@pytest.mark.parametrize(
    "value",
    ["-oProxyCommand=sh", "root; id", "a b", "root\n", "$(id)", "", True, ["svc", "admin"]],
)
def test_bad_account_names(key, value):
    with pytest.raises(InventoryError, match=key):
        inv(defaults={key: value}, hosts=["a"])


@pytest.mark.parametrize("value", ["svc-fleet", "ops@example.com", "EXAMPLE\\ops", "_apt", 1001])
def test_good_account_names(value):
    assert inv(defaults={"user": value}, hosts=["a"]).hosts[0].user == str(value)


def test_null_is_only_for_optional_settings():
    host = inv(defaults={"user": None, "identity_file": None}, hosts=["a"]).hosts[0]
    assert (host.user, host.identity_file) == (None, None)
    with pytest.raises(InventoryError, match="become_user"):
        inv(defaults={"become_user": None}, hosts=["a"])


@pytest.mark.parametrize("value", ["-F/tmp/x", "a\nb", "a\0b", "", True])
def test_bad_identity_file(value):
    with pytest.raises(InventoryError, match="identity_file"):
        inv(defaults={"identity_file": value}, hosts=["a"])


def test_identity_file_may_hold_spaces():
    host = inv(defaults={"identity_file": "~/my keys/id"}, hosts=["a"]).hosts[0]
    assert host.identity_file == "~/my keys/id"


@pytest.mark.parametrize("value", ["Secret123", 90210, ["Secret123"], 90210.5])
def test_error_does_not_repeat_a_password(value):
    with pytest.raises(InventoryError) as exc:
        inv(defaults={"sudo_password": value}, hosts=["a"])
    assert "Secret123" not in str(exc.value)
    assert "90210" not in str(exc.value)


def test_error_about_a_missing_host_key_names_keys_only():
    with pytest.raises(InventoryError) as exc:
        inv(hosts=[{"hostname": "web01", "vars": {"api_token": "abc123"}}])
    assert "hostname, vars" in str(exc.value)
    assert "abc123" not in str(exc.value)


# --------------------------------------------------------------------------
# Sources
# --------------------------------------------------------------------------


def test_source_of_values_inside_a_block():
    host = inv(
        defaults={"motd": {"hook": "pam", "fields": {"swap": True, "uptime": True}}},
        groups={"g": {"motd": {"fields": {"swap": False}}, "hosts": ["a"]}},
    ).hosts[0]
    assert host.source_of("motd.hook") == "defaults"
    assert host.source_of("motd.fields.uptime") == "defaults"
    assert host.source_of("motd.fields.swap") == "group:g"
    assert host.source_of("motd") == "group:g"


def test_source_is_forgotten_when_the_block_is_replaced():
    host = inv(
        defaults={"motd": {"fields": {"swap": True}}},
        hosts=[{"host": "a", "motd": {"fields": "none"}}],
    ).hosts[0]
    assert host.source_of("motd.fields") == "host"
    assert host.source_of("motd.fields.swap") is None


def test_built_in_default_has_no_source():
    # Tools use this to put their own default before the built-in one.
    assert inv(hosts=["a"]).hosts[0].source_of("connect_timeout") is None


def test_vars_are_not_shared_between_hosts():
    result = inv(defaults={"vars": {"tags": ["x"]}}, hosts=["a", "b"])
    result.get("a").vars["tags"].append("y")
    assert result.get("b").vars["tags"] == ["x"]


# --------------------------------------------------------------------------
# Build stamp
# --------------------------------------------------------------------------


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
@pytest.mark.parametrize("inside", [False, True])
def test_build_stamp_is_only_from_its_own_repository(tmp_path, monkeypatch, inside):
    package = tmp_path / ("venv/lib/linux_fleet_common" if inside else "linux_fleet_common")
    package.mkdir(parents=True)
    git = ["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "x"], check=True)
    monkeypatch.setattr(version, "__file__", str(package / "version.py"))
    monkeypatch.setattr(version, "BUILD_STAMP", "@BUILD_STAMP@")
    stamp = version.build_stamp()
    assert stamp == "dev" if inside else stamp.startswith("dev+")
