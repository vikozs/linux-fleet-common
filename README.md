# linux-fleet-common

Shared inventory model for the linux-fleet tools. [linux-motd](https://github.com/vikozs/linux-motd)
uses it today. The format also has room for the settings of
[linux-audit](https://github.com/vikozs/linux-audit) and
[linux-harden](https://github.com/vikozs/linux-harden), which still take their own input.

Write your fleet down once.

## Why this exists

With a copy of the loader in every tool, each schema change becomes several edits and
several test runs, and the copies start to diverge. This package is the one copy. It is
deliberately small, because the tools on top of it depend on it staying stable.

## What it owns

- `version`, `defaults`, `groups`, `hosts`, `vars`
- Resolution order: **host > group > defaults > builtin**
- Connection settings: user, port, auth, sudo behaviour, timeouts
- Provenance: every value set in the file records which layer supplied it

## What it does not own

Tool-specific settings live in namespaced blocks (`motd:`, `audit:`, `harden:`) and are
passed through untouched. Adding a key to one tool never requires a change to this package,
and never triggers a three-repo release.

## Install

```sh
pip install https://github.com/vikozs/linux-fleet-common/archive/refs/heads/main.tar.gz
```

The package is not on PyPI. Python 3.9 or newer.

## Use

```python
from linux_fleet_common import load_inventory

inventory = load_inventory("inventory.yaml")

for host in inventory.select(groups=["prod-web"]):
    print(host.name, host.user, host.port)
    print(host.tool("motd"))          # tool block, untouched
    print(host.var("owner_team"))     # free-form var
    print(host.source_of("user"))     # "group:prod-web", or None for a built-in default
    print(host.source_of("motd.hook"))  # values in a block have their own source
```

## Inventory format

```yaml
version: 1

defaults:
  user: svc-fleet
  port: 22
  auth: password
  sudo: true
  sudo_password: same
  vars:
    support_contact: "ops@example.com"

groups:
  prod-web:
    vars:
      environment: PRODUCTION
      owner_team: Platform
    motd:
      hook: both
      fields:
        extra_mounts: ["/var", "/srv/www"]
    hosts:
      - web01.example.com
      - host: web02.example.com
        port: 2222
```

### Rules worth knowing

- **Unknown keys are errors, not no-ops.** A typo like `group:` instead of `groups:` fails
  the load rather than silently doing nothing.
- **Lists replace, they do not concatenate.** A host setting `extra_mounts: ["/data"]`
  overriding a group's `["/var", "/srv"]` ends up with exactly `["/data"]`. Concatenation
  would make it impossible to narrow a list at host level.
- **Selecting an unknown host or group is an error**, never a silent empty result. A typo in
  `-H` should not look like a successful run against nothing.
- **`-H` and `-g` together are a union**, not an intersection.
- **A host in two groups appears once**, with both group names recorded. The later group
  wins on conflicting keys, and `source_of()` tells you which one. Two entries for one host
  merge the same way.
- **`bool` is not an integer here.** `port: true` is rejected rather than resolving to
  port 1. `user: yes` is rejected as well, because YAML reads it as `true`.
- **Every layer is checked on load**, also a group that has no hosts.
- **A key written twice in one mapping is an error.** YAML itself would keep the second
  one and drop the hosts of the first.
- **Host and account names are checked.** They cannot start with `-` or hold spaces and
  shell characters. A port goes under `port`, not into the name.
- **`sudo_password` is a mode** (`same`, `prompt` or `none`), never the password. An error
  about it does not repeat what was written there.

## Compatibility

`version: 1` is the only supported schema. The loader refuses anything else rather than
guessing. Consumers should pin a compatible release:

```
linux-fleet-common>=1.0,<2.0
```

## Development

```sh
pip install -e ".[dev]"
pytest
ruff check .
```

CI also runs the linux-motd suite against this build. A test that fails there and passes
with the previous version is a bug here.

## Licence

MIT. See [LICENSE](LICENSE).
