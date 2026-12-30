# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-30

Stricter loading. An inventory that relied on one of these mistakes now stops with an
error that says what to change.

### Added

- `source_of()` answers for single values inside a tool block, such as
  `source_of("motd.fields.swap")`.
- Host names, `user`, `become_user` and `identity_file` are checked. A leading `-`, spaces
  and shell characters are refused, and `web01:2222` is not a host name.

### Changed

- `defaults` and every group are checked on load, also a group without hosts. `host:` in a
  group and `hosts:` in `defaults` or a host entry are errors.
- A key written twice in one YAML mapping is an error. Before, the last one won and the
  hosts of the first were lost.
- Text settings accept text and whole numbers only. `become_user:` with no value no longer
  replaces `root`.
- `version` must be the whole number 1.
- CI runs the linux-motd suite against each change, and a failure there stops the merge.

### Fixed

- A host listed twice keeps the `vars` and tool blocks of both entries.
- `hosts: web01` is an error instead of five hosts of one letter each.
- An entry `host:` with no value is an error instead of a host called `None`.
- A host listed twice in one group appears once in that group.
- A group named with a bare number, such as `2024`, can be selected.
- A file that cannot be read, is not UTF-8 or holds an impossible date gives
  `InventoryError`. So does a top-level key that is not text.
- Errors about `sudo_password` and about an entry without `host` no longer repeat values
  from the file.
- `build_stamp()` no longer reports the commit of another project around the package.
- `.gitignore` covers `inventory-*.yaml`.
- The README installs from GitHub, because the package is not on PyPI, and says which tool
  uses it today.

## [1.0.1] - 2026-12-30

### Fixed

- Nested settings are copied for every host. Before, an override in a group or a
  host could change the same setting for other hosts in the inventory.

### Changed

- Type hints use the built-in generics, and the code passes `ruff check`.

## [1.0.0] - 2026-07-30

First release. Extracted from linux-audit so that linux-audit, linux-harden and linux-motd
share one loader instead of three diverging copies.

### Added

- `load_inventory()` and `parse_inventory()` for `version: 1` inventories.
- `ResolvedHost` with host > group > defaults > builtin resolution.
- `Provenance` tracking, exposed via `ResolvedHost.source_of()`.
- Namespaced tool blocks (`motd:`, `audit:`, `harden:`) passed through untouched, so a key
  added to one tool never forces a change here.
- `Inventory.select()` with host and group filters, union semantics, and errors rather than
  empty results on unknown names.
- Validation of auth mode, sudo password mode, sudo method, port range and timeouts.

### Notes

- Extraction is intended to be behaviour-neutral. CI runs the linux-audit and linux-harden
  suites against this build; any diff in resolved inventory output is a bug here, not an
  improvement.
- `bool` is rejected where an integer is required, so `port: true` fails rather than
  silently resolving to port 1.
- Lists replace rather than concatenate across layers, so a host can narrow a group's list.
