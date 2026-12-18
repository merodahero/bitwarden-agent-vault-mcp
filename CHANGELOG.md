# Changelog

All notable changes to this project are documented here.

## 0.2.1

### Fixed

- A missing or unusable allowlist entry no longer prevents other approved
  commands from running. Status reports unique usable entries and indexed
  diagnostics. Invalid or empty lists grant no permissions.
- On Windows, accept UTF-8 configuration with a byte order mark, require
  fully qualified local executable paths, preserve SystemRoot for child
  programs and hide subprocess windows.
- Run the fake CLI tests on Windows without enabling a shell.

### Changed

- Renamed the public project and display title to `Bitwarden Agent Vault MCP`
  for clearer MCP discoverability while preserving the stable
  `bitwarden-agent-vault` plugin ID.
- Empty secret notes are preserved when creating a secret, matching the
  update path, and status treats whitespace-only environment tokens as absent.

### Security

- Updated the MCP SDK, Zod, and transitive HTTP and process dependencies to
  patched releases. `npm audit --omit=dev` is clean.
- Malformed or unreadable private configuration errors no longer expose the
  local path or parser payload.

## 0.2.0 - 2026-07-09

### Added

- Public installation, configuration, security, and contribution documentation.
- MIT license, CI, Dependabot, and release metadata.
- Private configuration example with command execution disabled by default.
- Explicit opt-in for plaintext secret retrieval.
- Explicit executable allowlisting and selected-secret injection.

### Changed

- Secret overwrite now requires `overwrite: true`.
- Command tools are marked destructive for MCP clients.
- Command subprocesses receive a minimal environment without the Bitwarden
  machine token.

### Security

- `run_with_secrets` no longer injects every secret in a project.
- Arbitrary command execution is no longer enabled by default.
