# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [1.3.0] - 2026-12-30

### Security

- Backups, results and reports are readable by their owner only. The backups
  contain files that only root can read on their host.
- Everything from the plan or a host is escaped before it is printed or written
  to Excel.
- An sshd config file with an unusual name is refused before it is edited, and
  host names that start with `-` or contain spaces never reach `ssh`.

### Changed

- A host that is already stricter than the plan is compliant and is not offered
  the looser value.
- `reverted` is reported only after the files on the host were compared with the
  backup. Otherwise the item is `failed`.
- A sysctl value that a later file overrides at boot is `failed`, and the file is
  named. The prompt shows it too.
- A plan dated in the future needs `--force`.
- Run ids are in UTC, and the latest run is chosen by its date.
- `--ssh-opt` values take precedence over the defaults.

### Added

- A key that is missing from `login.defs` can be approved and is added.
- `--fix-shadowed` also works on hosts whose effective value is already right.
- Old sshd directive names, and `Include` with `=`, quotes or several levels.
- IPv6 targets with a port: `[fd00::1]:2222`.

### Fixed

- A failure while saving a sysctl or login.defs change is noticed, and a refused
  sysctl value is no longer left for the next boot.
- The sshd files are compared with their backup right before the edit, and
  nothing is edited unless the backup and the watchdog are in place.
- A `Match` block in an included file ends with that file.
- An inserted sshd directive no longer moves the other edits by a line.
- `file_mode` items from linux-audit, which records the mode without the owner,
  are no longer shown as drifted.
- Rollback restores setuid and setgid bits, goes backwards through the changes,
  uses numeric owners and lists what it could not restore.
- Hosts that were not checked are no longer shown as unreachable.

## [1.2.0] - 2026-12-30

### Security

- Plan values are checked before the verification pass as well, and a sysctl
  key cannot contain `=` or start with `-`. `sysctl -n key=value` writes, so a
  manipulated plan could change a host before the first prompt.
- Every item is checked again right before it is applied. A plan with two
  items under one key on the same host could get the second one past the
  check. Such a plan is now refused.
- The approval prompt shows the exact change, and hosts whose action differs
  under the same key are asked about separately. Control characters from the
  plan or a host are not printed.
- File modes are read through symlinks, so a rollback cannot give the target
  of a link the mode of the link itself.

### Fixed

- **Backups are pulled and recorded before the change**, in a separate step.
  If that fails, nothing is changed. Previously they came back together with
  the result, so a dropped connection lost them, and the manifest was written
  only after the last host.
- Rolling back two changes to the same file restores the original. The second
  backup used to overwrite the first.
- A failed sshd reload is reported as `failed` and undone. It used to be
  `applied`, while the daemon kept its old settings. Rollback reports it too.
- Rollback of a file in `sshd_config.d` reloads sshd.
- Disarming a watchdog that has already fired is reported as `reverted`
  instead of `applied`.
- The login probe always opens a new connection, also with `ControlMaster` in
  `~/.ssh/config`.
- The watchdog is armed before the first edit, and a line that no longer holds
  its directive since verification is not edited.
- Rollback restores sysctl values with several numbers and reports entries it
  cannot restore. It used to skip both without a message.
- An unexpected error on one host no longer ends the run.
- Output that arrived before a timeout is kept, and scripts are staged in
  `/dev/shm` when possible, so a full root filesystem is not an obstacle.

### Added

- Tests that run the generated scripts against a fake host.

## [1.1.0] - 2026-07-23

### Fixed

- **sshd directives were edited in the wrong file.** sshd takes the first
  value it obtains for a keyword, and distros ship
  `Include /etc/ssh/sshd_config.d/*.conf` at the top of `sshd_config`, so a
  drop-in beats the main file. Editing `sshd_config` alone left the effective
  value unchanged: `PermitRootLogin no` could be applied and reported while
  root logins were still permitted by
  `sshd_config.d/01-permitrootlogin.conf`. linux-harden now reads the whole
  Include tree, reproduces sshd's parse order, and edits the exact `file:line`
  that decides the value. If the topology cannot be read, the item fails
  rather than guessing.
- **`login_defs` items could never be applied.** The key was interpolated into
  the middle of a single-quoted awk program in the verification script, so the
  shell stripped the quotes and awk compared against an empty variable. Every
  `login_defs` item read back empty and was skipped as `unverified_skipped`.
  The key is now passed with `awk -v`.
- **A failed watchdog disarm was reported as success.** The result of the
  disarm call was discarded, so a run could report `applied` while the on-host
  watchdog reverted the change a minute later. The call is now retried, and on
  failure the run waits out the watchdog and reports `reverted`.
- **Rollback left a freshly created `sysctl.d` file behind.** Restoring the
  runtime value while leaving `/etc/sysctl.d/60-linux-harden.conf` in place
  meant the hardened value returned on the next reboot. Files that did not
  exist before a run are now recorded and removed on rollback.
- **Backups were discarded when apply output was truncated.** Backup material
  that had already arrived is now stored before the item is failed.
- Directives written as `Key=value` are now recognised. Previously only the
  whitespace form was matched, and a dead duplicate line was appended.
- A newly added directive is inserted before the first `Match` block instead
  of being appended after it, where it would silently become conditional.

### Added

- `--fix-shadowed`: also rewrite copies of an sshd directive that are shadowed
  by the effective one. Off by default; shadowed copies are otherwise reported
  in the run report.
- The approval prompt shows which `file:line` each sshd edit will change, plus
  any shadowed copies and any copies inside a `Match` block.
- A warning before approving `PasswordAuthentication`, `KbdInteractiveAuthentication`
  or `UsePAM` while logged in over password SSH, where the change will be
  reverted by the connectivity probe.
- `.gitignore` covering plans, results, reports and backups — the README
  referred to one that was not in the repository.
- GitHub Actions CI across Python 3.9-3.12, with a dry-run smoke test.

## [1.0.0] - 2026-07-17

### Added

- Initial release.
