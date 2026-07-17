# Contributing

Thanks for considering it. Ground rules, shortest first:

- **Safety beats features.** Anything that changes remote systems must be
  approvable, verifiable, backed up and revertible. PRs that weaken the
  dry-run default, the TTY requirement, the typed confirmation for
  disruptive items, or the sshd guard will not be merged.
- **Unknown means not-compliant.** State that cannot be read is skipped,
  never assumed. Never substring-match a status value.
- **New action types** need: an executor, a probe, charset validation of
  every interpolated value, backup + rollback coverage, and tests including
  the failure paths. Update the contract test and the README table.
- **Tests run without infrastructure.** Stub the transport
  (`subprocess.run`) and feed it the exact stderr real ssh emits. Keep the
  clean fixture producing zero findings.
- **Style:** flake8 `E9,F63,F7,F82` clean, plain stdlib + openpyxl, no new
  dependencies without a very good reason.

Run the suite:

```bash
python3 -m pip install -r requirements.txt pytest
python3 -m pytest -q
```

For security-relevant reports, use [SECURITY.md](SECURITY.md), not a public
issue.
