# Changelog

All notable changes to linux-harden are documented here.

## [1.0.0] - 2026-07-17

Initial release. Build stamp `2026-07-17.initial`.

### Added

- Consumes `linux-audit.remediation-plan` schema 1.x plans; refuses other
  schemas and unknown major versions, refuses plans older than 7 days without
  `--force`.
- Dry-run preview by default; `--apply` starts the interactive run.
- Interactive approval grouped per check across the fleet, with per-host
  opt-out, typed `APPLY` confirmation for disruptive items, and an explicit
  refusal to run without a TTY.
- Pre-apply re-verification of every finding on the live host. Already
  compliant hosts are excluded; drifted hosts are confirmed per host;
  unreadable state is skipped, never guessed.
- Executors for `sshd_config`, `sysctl`, `login_defs` and `file_mode`. All
  other action types are reported, not executed.
- The sshd guard: local + on-host backup, `sshd -t`, on-host watchdog that
  auto-restores unless a fresh SSH session confirms within `--watchdog`
  seconds, reload (never restart), post-check via `sshd -T` including
  detection of drop-in overrides.
- Local per-run backups (`backups/<run-id>/` + manifest) and `--rollback`
  / `--list-backups`.
- Outputs: colour-coded Excel report (formula-injection safe via
  `xlsx_safe`) and `harden_results.json` (schema
  `linux-audit.hardening-result` 1.0).
- Strict charset validation of all plan values before they reach a remote
  shell.
- Test suite with stubbed transport (real ssh stderr), deliberately clean and
  deliberately broken plan fixtures, a contract test covering every schema
  1.0 action type, and raw-XML artifact verification.
