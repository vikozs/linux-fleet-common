# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
