"""Whole runs against a fake host.

run_one() is replaced by a local shell with /etc and /root redirected into a
temporary directory and with stubs for sshd, systemctl and sysctl. The scripts
are the real ones, and so are cp, sed, stat, chmod and mv.
"""

import copy
import io
import json
import os
import re
import shutil
import subprocess
import time

import pytest

import linux_harden as lh
from ssh_exec import Result, SSHConfig

pytestmark = pytest.mark.skipif(
    os.name != "posix" or not shutil.which("bash"), reason="needs bash")

HOST = "web01"
DROPIN = "/etc/ssh/sshd_config.d/01-root.conf"
OWNER = "root:root"
STUBS = {
    # Prints the first value of each directive, like the real one.
    "sshd": """#!/bin/bash
cat "$R"/etc/ssh/sshd_config.d/*.conf "$R/etc/ssh/sshd_config" > "$R/all"
grep -q BROKEN "$R/all" && [ "$1" = -t ] && { echo bad directive; exit 1; }
[ "$1" = -T ] && awk 'NF==2 && !s[tolower($1)]++ {print tolower($1), $2}' "$R/all"
exit 0
""",
    "systemctl": """#!/bin/bash
[ -e "$R/no-reload" ] && exit 1
"$R/bin/sshd" -T > "$R/running"
""",
    "service": "#!/bin/bash\nexit 1\n",
    "sysctl": """#!/bin/bash
a="${@: -1}"
case "$a" in
  *=*) printf '%s' "${a#*=}" > "$R/sys/${a%%=*}" ;;
  *) cat "$R/sys/$a" && echo ;;
esac
""",
}


class FakeHost:
    def __init__(self, root):
        self.root = root
        self.calls = []
        self.hook = lambda script, cfg: None
        for d in ("bin", "sys", "root", "etc/sysctl.d", "etc/ssh/sshd_config.d"):
            (root / d).mkdir(parents=True)
        for name, body in STUBS.items():
            (root / "bin" / name).write_text(body)
            (root / "bin" / name).chmod(0o755)
        self.write("/etc/ssh/sshd_config",
                   "Include sshd_config.d/*.conf\nMaxAuthTries 6\n")
        self.write(DROPIN, "PermitRootLogin yes\n")
        self.write("/etc/login.defs", "PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\n")
        self.write("/etc/crontab", "")
        (root / "sys" / "kernel.a").write_text("1")
        (root / "sys" / "kernel.b").write_text("4\t4\t1\t7")
        subprocess.run([str(root / "bin/systemctl")], env=self.env())

    def env(self):
        return {**os.environ, "R": str(self.root),
                "PATH": "%s/bin:%s" % (self.root, os.environ["PATH"])}

    def path(self, p):
        return self.root / p.lstrip("/")

    def write(self, p, text):
        self.path(p).write_text(text)
        self.path(p).chmod(0o644)

    def bash(self, script):
        script = re.sub(r"(?<![\w./*])/(etc|root)/", str(self.root) + r"/\1/", script)
        # Ownership cannot be changed without root, and does not matter here.
        script = "chown(){ :; }; " + script
        r = subprocess.run(["bash", "-s"], input=script, capture_output=True,
                           text=True, env=self.env(), timeout=30)
        out = r.stdout.replace(str(self.root) + "/", "/")
        out = re.sub(r"(?m)^(MODE \d+):.*", r"\1:" + OWNER, out)
        out = re.sub(r"(?m)^((?:PRIOR|POST) \d{3}) \S+ \S+$", r"\1 root root", out)
        out = re.sub(r"(?m)^(\d{3}) \S+ \S+$", r"\1 root root", out)
        return Result(HOST, ok=r.returncode == 0, stdout=out, stderr=r.stderr,
                      rc=r.returncode,
                      error=None if r.returncode == 0 else "exit %d" % r.returncode)

    def run_one(self, _host, script, cfg):
        self.calls.append((script, cfg))
        answer = self.hook(script, cfg)
        return answer if answer is not None else self.bash(script)

    def state(self):
        """Everything the tool may change."""
        found = {}
        for base in ("etc", "sys"):
            for cur, _d, names in os.walk(self.root / base):
                for n in names:
                    full = os.path.join(cur, n)
                    with open(full, encoding="utf-8") as fh:
                        found[full] = (oct(os.stat(full).st_mode)[-3:], fh.read())
        found["running"] = (self.root / "running").read_text()
        return found


@pytest.fixture
def host(tmp_path, monkeypatch):
    h = FakeHost(tmp_path / "host")
    monkeypatch.setattr(lh, "run_one", h.run_one)
    monkeypatch.setattr(lh.time, "sleep", lambda s: None)
    return h


@pytest.fixture
def store(tmp_path):
    return lh.BackupStore(str(tmp_path / "backups"), "run1")


def item(ident, atype, expected, observed, **action):
    return {"key": ident, "check_id": "1.1", "title": ident, "expected": expected,
            "observed": observed, "action": dict(action, type=atype)}


ITEMS = {
    "root": item("root", "sshd_config", "no", "yes",
                 directive="PermitRootLogin", value="no"),
    "tries": item("tries", "sshd_config", "4", "6",
                  directive="MaxAuthTries", value="4"),
    "a": item("a", "sysctl", "0", "1", key="kernel.a", value="0"),
    "b": item("b", "sysctl", "3", "4\t4\t1\t7", key="kernel.b", value="3"),
    "max": item("max", "login_defs", "365", "99999", key="PASS_MAX_DAYS", value="365"),
    "min": item("min", "login_defs", "1", "0", key="PASS_MIN_DAYS", value="1"),
    "cron": item("cron", "file_mode", "600", "644 root root",
                 path="/etc/crontab", mode="600", owner="root", group="root"),
}


def pick(*names):
    return [copy.deepcopy(ITEMS[n]) for n in names]


def apply(store, *names, cfg=None, watchdog=1):
    items = pick(*names)
    cfg = cfg or SSHConfig()
    tree = lh.verify_host(HOST, items, cfg).get("sshd_tree")
    out = lh.apply_host(HOST, items, cfg, store, watchdog, tree)
    return {k: v[0] for k, v in out.items()}, out


def rollback(store, cfg=None):
    root = os.path.dirname(store.dir)
    _id, manifest = lh.load_manifest(root, "run1")
    return lh.restore_host(HOST, manifest["hosts"][HOST], cfg or SSHConfig(), root, "run1")


def test_everything_applies_and_rolls_back(host, store):
    before = host.state()
    status, out = apply(store, *ITEMS)
    assert set(status.values()) == {lh.S_APPLIED}, out
    assert host.path(DROPIN).read_text() == "PermitRootLogin no\n"
    assert "permitrootlogin no" in (host.root / "running").read_text()
    assert oct(host.path("/etc/crontab").stat().st_mode)[-3:] == "600"
    assert host.state() != before
    assert rollback(store) == (True, None)
    assert host.state() == before


def test_two_changes_to_one_file_keep_the_original(host, store):
    before = host.path("/etc/login.defs").read_text()
    apply(store, "max")
    apply(store, "min")   # a second backup of the same file in the same run
    assert rollback(store)[0]
    assert host.path("/etc/login.defs").read_text() == before


def test_old_manifest_with_a_second_state_of_a_new_file(tmp_path):
    entries = [{"type": "absent_file", "path": lh.SYSCTL_FILE},
               {"type": "file", "path": lh.SYSCTL_FILE, "local": "x", "mode": None}]
    script, _ = lh.build_rollback_script(entries, str(tmp_path), "run1", HOST)
    assert "rm -f" in script and "base64" not in script


# -- backup before change ---------------------------------------------------


@pytest.mark.parametrize("name", ["max", "a", "cron", "root"])
@pytest.mark.parametrize("failure", ["dropped", "truncated", "disk"])
def test_without_a_backup_nothing_is_changed(host, store, monkeypatch, name, failure):
    before = host.state()

    def hook(script, _cfg):
        if script != lh.build_backup_script(wants[0]):
            return None
        res = host.bash(script)
        if failure == "dropped":
            return Result(HOST, stdout=res.stdout, error="connection reset")
        if failure == "truncated":
            res.stdout = res.stdout.replace("@@END", "")
        return res

    wants = []
    real = lh.build_backup_script
    monkeypatch.setattr(lh, "build_backup_script",
                        lambda w: (wants.append(w), real(w))[1])
    host.hook = lambda s, c: hook(s, c) if wants else None
    if failure == "disk":
        def full(*_a):
            raise OSError("No space left on device")
        monkeypatch.setattr(lh.os, "fsync", full)
    status, out = apply(store, name)
    assert status == {name: lh.S_FAILED}
    assert "not changed" in out[name][1]
    assert host.state() == before


@pytest.mark.parametrize("name", ["max", "root"])
def test_connection_lost_during_the_change_can_be_rolled_back(host, store, name):
    before = host.state()

    def hook(script, _cfg):
        if "sed -" in script:
            host.bash(script)
            return Result(HOST, error="connection reset")
    host.hook = hook
    status, _ = apply(store, name, watchdog=60)
    assert status == {name: lh.S_FAILED}
    assert host.state() != before
    host.hook = lambda s, c: None
    assert rollback(store)[0]
    assert host.state() == before


def test_unreadable_file_is_not_an_absent_one(host, store):
    # A directory stands in for anything that exists but is not a plain file.
    host.path(lh.SYSCTL_FILE).mkdir()
    status, out = apply(store, "a")
    assert status == {"a": lh.S_FAILED}, out
    assert (host.root / "sys/kernel.a").read_text() == "1"


def test_empty_file_is_backed_up(host, store):
    host.write("/etc/login.defs", "")
    apply(store, "max")
    assert rollback(store)[0]
    assert host.path("/etc/login.defs").read_text() == ""


def test_manifest_is_on_disk_before_the_change(host, store):
    seen = []

    def hook(script, _cfg):
        if "sed -" in script:
            seen.append(os.path.exists(os.path.join(store.dir, "manifest.json")))
    host.hook = hook
    apply(store, "max", "root")
    assert seen == [True, True]


# -- sshd guard -------------------------------------------------------------


def test_failed_reload_is_a_failure_and_is_undone(host, store):
    before = host.state()
    (host.root / "no-reload").touch()
    status, out = apply(store, "root")
    assert status == {"root": lh.S_FAILED} and "reload" in out["root"][1]
    assert host.state() == before


def test_syntax_error_is_undone(host, store):
    before = host.state()
    items = pick("tries")
    items[0]["action"]["value"] = "BROKEN"
    tree = lh.verify_host(HOST, items, SSHConfig())["sshd_tree"]
    out = lh.apply_host(HOST, items, SSHConfig(), store, 1, tree)
    assert out["tries"][0] == lh.S_FAILED and "sshd -t" in out["tries"][1]
    assert host.state() == before


def test_probe_failure_waits_for_the_watchdog(host, store, monkeypatch):
    before = host.state()
    failed = []

    def hook(script, _cfg):
        if script == "true" and not failed:
            failed.append(1)
            return Result(HOST, error="Connection refused")
    host.hook = hook
    monkeypatch.setattr(lh.time, "sleep", lambda s: REAL_SLEEP(2.5))
    status, _ = apply(store, "root")
    assert status == {"root": lh.S_REVERTED}
    assert host.state() == before


REAL_SLEEP = time.sleep


def test_disarm_after_the_watchdog_fired_is_reverted(host, store):
    before = host.state()

    def hook(script, _cfg):
        if script == "true":
            REAL_SLEEP(2.5)
    host.hook = hook
    status, out = apply(store, "root")
    assert status == {"root": lh.S_REVERTED} and "already fired" in out["root"][1]
    assert host.state() == before


def test_lost_reply_to_the_disarm_is_not_a_reverted_change(host, store):
    lost = []

    def hook(script, _cfg):
        if script.startswith("if mv") and not lost:
            lost.append(1)
            host.bash(script)
            return Result(HOST, error="timed out after 120s")
    host.hook = hook
    status, _ = apply(store, "root", watchdog=2)
    assert status == {"root": lh.S_APPLIED}
    REAL_SLEEP(3)
    assert "PermitRootLogin no" in host.path(DROPIN).read_text()
    assert os.listdir(host.root / "root") == []   # nothing left behind


def test_disarm_failure_is_reported_as_reverted(host, store, monkeypatch):
    monkeypatch.setattr(lh.time, "sleep", lambda s: REAL_SLEEP(2.5))
    host.hook = lambda s, c: Result(HOST, error="reset") if s.startswith("if mv") else None
    status, out = apply(store, "root")
    assert status == {"root": lh.S_REVERTED} and "disarm" in out["root"][1]


def test_reverted_is_only_claimed_when_the_old_files_are_back(host, store):
    # The watchdog was disarmed after all; only the answer got lost, twice.
    def hook(script, _cfg):
        if script.startswith("if mv"):
            host.bash(script)
            return Result(HOST, error="reset")
    host.hook = hook
    status, out = apply(store, "root", watchdog=60)
    assert status == {"root": lh.S_FAILED} and "NOT back" in out["root"][1]
    host.hook = lambda s, c: Result(HOST, error="gone") if "sshd_config.d" in s and \
        "echo OLD" in s else hook(s, c)
    host.write(DROPIN, "PermitRootLogin yes\n")
    status, out = apply(store, "root", watchdog=60)
    assert status == {"root": lh.S_FAILED} and "could not check" in out["root"][1]


def test_change_between_backup_and_edit_is_noticed(host, store):
    def hook(script, _cfg):
        if "give_up" in script:
            host.write("/etc/ssh/sshd_config",
                       "Include sshd_config.d/*.conf\nAllowUsers a\nMaxAuthTries 6\n")
    host.hook = hook
    status, out = apply(store, "tries")
    assert status == {"tries": lh.S_FAILED} and "run again" in out["tries"][1]
    assert "AllowUsers a" in host.path("/etc/ssh/sshd_config").read_text()


def test_no_edit_without_a_working_watchdog(host, store):
    before = host.state()

    def hook(script, _cfg):
        if "give_up" in script:
            # what a full /root looks like: the script is cut short
            return host.bash("cat(){ head -n 1; }; " + script)
    host.hook = hook
    status, out = apply(store, "root")
    assert status == {"root": lh.S_FAILED} and "watchdog" in out["root"][1]
    assert host.state() == before and os.listdir(host.root / "root") == []


def test_inserted_line_does_not_move_the_other_edits(host, store):
    host.write("/etc/ssh/sshd_config", "Include sshd_config.d/*.conf\nMatch User x\n"
               "X11Forwarding no\nMatch all\nMaxAuthTries 6\n")
    new = item("env", "sshd_config", "no", "", directive="PermitUserEnvironment",
               value="no")
    items = [new] + pick("tries")
    tree = lh.verify_host(HOST, items, SSHConfig())["sshd_tree"]
    out = lh.apply_host(HOST, items, SSHConfig(), store, 1, tree)
    assert {v[0] for v in out.values()} == {lh.S_APPLIED}, out
    assert host.path("/etc/ssh/sshd_config").read_text() == (
        "Include sshd_config.d/*.conf\nPermitUserEnvironment no\nMatch User x\n"
        "X11Forwarding no\nMatch all\nMaxAuthTries 4\n")


def test_nested_quoted_include_is_followed(host, store):
    host.write("/etc/ssh/sshd_config",
               'Include="sshd_config.d/*.conf"\nPermitRootLogin yes\n')
    host.write(DROPIN, "Include deep.conf # more\n")
    host.write("/etc/ssh/deep.conf", "PermitRootLogin yes\n")
    st = lh.verify_host(HOST, pick("root"), SSHConfig())
    sites = lh.find_directive_sites(st["sshd_tree"], "PermitRootLogin")
    assert sites["effective"]["file"] == "/etc/ssh/deep.conf"


def test_config_file_that_rollback_would_refuse_is_not_edited(host, store):
    host.path(DROPIN).rename(host.path("/etc/ssh/sshd_config.d/a'b.conf"))
    before = host.state()
    status, out = apply(store, "root")
    assert status == {"root": lh.S_FAILED} and "unsafe path" in out["root"][1]
    assert host.state() == before


def test_fix_shadowed_works_on_a_compliant_host(host):
    host.write(DROPIN, "PermitRootLogin no\n")
    host.write("/etc/ssh/sshd_config",
               "Include sshd_config.d/*.conf\nPermitRootLogin yes\n")
    items = pick("root")
    st = {HOST: lh.verify_host(HOST, items, SSHConfig())}
    g = lh.group_items({"hosts": [{"host": HOST, "remediation": items}]})[0]
    assert lh.eligibility(g, st)[2][HOST][0] == lh.S_COMPLIANT
    assert lh.eligibility(g, st, fix_shadowed=True)[0] == [(HOST, "no")]


def test_missing_login_defs_key_is_offered_and_added(host, store):
    host.write("/etc/login.defs", "# PASS_MAX_DAYS 1\nPASS_MIN_DAYS 0\n")
    items = pick("max")
    items[0]["observed"] = None
    st = lh.verify_host(HOST, items, SSHConfig())
    assert st["current"]["max"] == lh.UNSET and st["cls"]["max"] == "as_planned"
    status, _ = apply(store, "max")
    assert status == {"max": lh.S_APPLIED}
    host.path("/etc/login.defs").unlink()
    assert lh.verify_host(HOST, items, SSHConfig())["cls"]["max"] == "unknown"


def test_later_sysctl_file_is_reported(host, store):
    host.write("/etc/sysctl.d/99-local.conf", "# x\n-kernel/a = 1\n")
    host.write("/etc/sysctl.d/10-early.conf", "kernel.a = 1\n")
    status, out = apply(store, "a")
    assert status == {"a": lh.S_FAILED}
    assert "99-local.conf" in out["a"][1] and "boot" in out["a"][1]
    # in effect now, so only the boot value is still wrong
    st = lh.verify_host(HOST, pick("a"), SSHConfig())
    g = lh.group_items({"hosts": [{"host": HOST, "remediation": pick("a")}]})[0]
    assert lh.eligibility(g, {HOST: st})[0]
    lines = []
    lh.approve([g], {HOST: st}, input_fn=lambda p: "n", echo=lines.append)
    assert "99-local.conf sets it to '1' at boot" in "\n".join(lines)
    host.path("/etc/sysctl.d/99-local.conf").unlink()
    st = lh.verify_host(HOST, pick("a"), SSHConfig())
    assert not lh.eligibility(g, {HOST: st})[0]


def test_refused_sysctl_is_not_left_for_the_next_boot(host, store):
    (host.root / "bin/sysctl").write_text(
        '#!/bin/bash\ncase "$*" in *=*) exit 1;; esac\necho 1\n')
    assert apply(store, "a")[0] == {"a": lh.S_FAILED}
    assert not host.path(lh.SYSCTL_FILE).exists()


def test_sysctl_that_cannot_be_saved_is_taken_back(host, store):
    real = host.bash
    host.hook = lambda s, c: real("touch(){ return 1; }; " + s) \
        if "persist" in s else None
    assert apply(store, "a")[0] == {"a": lh.S_FAILED}
    assert (host.root / "sys/kernel.a").read_text() == "1"


def test_group_alone_and_order_of_chown_and_chmod():
    act = {"type": "file_mode", "path": "/x", "mode": "640", "group": "shadow"}
    assert lh.apply_cmds({"action": act}) == ["chgrp shadow '/x'", "chmod 640 '/x'"]
    script, _ = lh.build_rollback_script(
        [{"type": "file_mode", "path": "/x", "prior": "4755 0 0"}], "", "", HOST)
    assert script.index("chown 0:0") < script.index("chmod 4755")


def test_mode_and_content_of_one_file_roll_back_together(host, store):
    before = host.state()
    mode = item("mode", "file_mode", "600", "644", path="/etc/ssh/sshd_config",
                mode="600", owner="root", group="root")
    items = [mode] + pick("tries")
    tree = lh.verify_host(HOST, items, SSHConfig())["sshd_tree"]
    out = lh.apply_host(HOST, items, SSHConfig(), store, 1, tree)
    assert {v[0] for v in out.values()} == {lh.S_APPLIED}, out
    assert rollback(store) == (True, None)
    assert host.state() == before


def test_rollback_names_what_it_could_not_restore(host, store):
    apply(store, "a")
    store.manifest["hosts"][HOST].append({"type": "file_mode", "path": "/etc/a b",
                                          "prior": "600 0 0"})
    store.save()
    ok, err = rollback(store)
    assert not ok and "/etc/a b" in err


def test_backups_are_private(host, store):
    apply(store, "max")
    for cur, dirs, names in os.walk(store.dir):
        for n in dirs + names:
            assert os.stat(os.path.join(cur, n)).st_mode & 0o77 == 0, n
    assert os.stat(store.dir).st_mode & 0o77 == 0


def test_probe_never_reuses_an_open_connection(host, store):
    cfg = SSHConfig(ssh_opts=["ControlPath=/tmp/cm"])
    apply(store, "root", cfg=cfg)
    rollback(store, cfg)
    probes = [c for s, c in host.calls if s == "true"]
    assert len(probes) == 2
    for c in probes:
        assert c.ssh_opts[:2] == ["ControlMaster=no", "ControlPath=none"]
        assert c.escalate == "none"


def test_line_that_moved_since_verification_is_not_edited(host, store):
    items = pick("tries")
    tree = lh.verify_host(HOST, items, SSHConfig())["sshd_tree"]
    host.write("/etc/ssh/sshd_config",
               "Include sshd_config.d/*.conf\nUsePAM yes\nMaxAuthTries 6\n")
    before = host.state()
    out = lh.apply_host(HOST, items, SSHConfig(), store, 1, tree)
    assert out["tries"][0] == lh.S_FAILED and "changed since" in out["tries"][1]
    assert host.state() == before


def test_applied_detail_names_the_file_and_warns_about_shadows(host, store):
    host.write("/etc/ssh/sshd_config",
               "Include sshd_config.d/*.conf\nPermitRootLogin yes\n")
    _, out = apply(store, "root")
    status, detail, _, post = out["root"]
    assert status == lh.S_APPLIED and post == "no"
    assert "edited %s:1" % DROPIN in detail
    assert "--fix-shadowed" in detail and lh.SSHD_CONFIG in detail


def test_rollback_reports_a_failed_reload(host, store):
    apply(store, "root")
    (host.root / "no-reload").touch()
    ok, err = rollback(store)
    assert not ok and "reloaded" in err


# -- plain items ------------------------------------------------------------


def test_post_check_mismatch_is_failure(host, store):
    (host.root / "bin/sysctl").write_text("#!/bin/sh\necho 1\n")
    status, out = apply(store, "a")
    assert status == {"a": lh.S_FAILED} and "post-check" in out["a"][1]


def test_symlinked_file_keeps_its_mode_after_rollback(host, store):
    target = host.path("/etc/real")
    target.write_text("")
    target.chmod(0o644)
    host.path("/etc/crontab").unlink()
    host.path("/etc/crontab").symlink_to(target)
    status, _ = apply(store, "cron")
    assert status == {"cron": lh.S_APPLIED}
    assert rollback(store)[0]
    assert oct(target.stat().st_mode)[-3:] == "644"


def test_old_manifest_does_not_open_up_a_symlink_target(host):
    target = host.path("/etc/real")
    target.write_text("")
    target.chmod(0o600)
    host.path("/etc/link").symlink_to(target)
    script, _ = lh.build_rollback_script(
        [{"type": "file_mode", "path": "/etc/link", "prior": "777 root root"}], "", "", HOST)
    host.bash(script)
    assert oct(target.stat().st_mode)[-3:] == "600"


# -- untrusted plan ---------------------------------------------------------


@pytest.mark.parametrize("key", ["kernel.a=9", "-w", "kernel.a\n"])
def test_verification_never_writes(host, key):
    bad = item("x", "sysctl", "0", "1", key=key, value="0")
    before = host.state()
    lh.verify_host(HOST, [bad], SSHConfig())
    assert host.state() == before
    assert lh.unsafe_reason(bad)


def test_unsafe_item_is_refused_again_before_the_root_shell(host, store):
    bad = item("x", "sysctl", "0", "1", key="kernel.a", value="0'; touch /etc/pwned; '")
    before = host.state()
    out = lh.apply_host(HOST, [bad], SSHConfig(), store, 1)
    assert out["x"][0] == lh.S_FAILED and "refused" in out["x"][1]
    assert host.state() == before


def write_plan(tmp_path, *hosts):
    plan = {"schema": lh.PLAN_SCHEMA, "schema_version": "1.0",
            "generated": lh.dt.datetime.now(lh.dt.timezone.utc).isoformat(),
            "hosts": [{"host": h, "remediation": items} for h, items in hosts]}
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    return str(path)


@pytest.mark.parametrize("hosts", [
    [(HOST, pick("a", "a"))],
    [(HOST, pick("a")), (HOST, pick("b"))],
    [("-oProxyCommand=x", pick("a"))],
])
def test_ambiguous_plan_is_refused(tmp_path, hosts):
    with pytest.raises(lh.PlanError):
        lh.load_plan(write_plan(tmp_path, *hosts))


def test_each_distinct_action_gets_its_own_prompt():
    other = item("tries", "file_mode", "4", "6", path="/etc/shadow", mode="666")
    plan = {"hosts": [{"host": "h1", "remediation": pick("tries")},
                      {"host": "h2", "remediation": [other]}]}
    groups = lh.group_items(plan)
    assert len(groups) == 2
    st = {h: {"ok": True, "current": {"tries": "6"}, "cls": {"tries": "as_planned"}}
          for h in ("h1", "h2")}
    lines = []
    approved, _, _ = lh.approve(groups, st, input_fn=lambda p: "y", echo=lines.append)
    text = "\n".join(lines)
    assert "chmod 666 /etc/shadow" in text and "sshd: MaxAuthTries 4" in text
    assert approved == {"tries": {"h1", "h2"}}


def test_prompt_shows_no_control_characters():
    it = pick("a")[0]
    it["title"] = "ok\x1b[2J"
    it["observed"] = "1"
    groups = lh.group_items({"hosts": [{"host": HOST, "remediation": [it]}]})
    st = {HOST: {"ok": True, "current": {"a": "1\x1b[1A"}, "cls": {"a": "as_planned"}}}
    lines = []
    lh.approve(groups, st, input_fn=lambda p: "n", echo=lines.append)
    assert "\x1b" not in "\n".join(lines)


def test_one_crashing_host_keeps_the_manifest_and_the_report(host, tmp_path, monkeypatch):
    plan = write_plan(tmp_path, ("h1", pick("max")), ("h2", pick("max")))
    stdin = io.StringIO("y\n")
    stdin.isatty = lambda: True
    monkeypatch.setattr("sys.stdin", stdin)
    real = lh.apply_plain

    def crash(h, *a):
        if h == "h2":
            raise RuntimeError("boom")
        return real(h, *a)
    monkeypatch.setattr(lh, "apply_plain", crash)
    results = tmp_path / "r.json"
    rc = lh.main([plan, "--apply", "--backup-dir", str(tmp_path / "b"),
                  "--results", str(results), "-o", str(tmp_path / "r.xlsx")])
    assert rc == 1
    status = {h["host"]: h["items"][0]["status"]
              for h in json.loads(results.read_text())["hosts"]}
    assert status == {"h1": lh.S_APPLIED, "h2": lh.S_FAILED}
    assert len(lh.list_runs(str(tmp_path / "b"))) == 1
