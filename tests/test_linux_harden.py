"""Tests for linux-harden.

No fleet, no SSH, no Excel needed: the transport is stubbed with the exact
stderr real ssh emits, fixtures are deliberately clean AND deliberately
broken, and artifacts are verified by reading the raw XML, not by trusting
save().
"""

import base64
import copy
import json
import os
import subprocess

import pytest

import linux_harden as lh
import ssh_exec
from ssh_exec import Result

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
BROKEN = os.path.join(FIX, "plan_broken.json")
CLEAN = os.path.join(FIX, "plan_clean.json")

WEB = "web01.example.com"
APP = "app02.example.com"

# Current values matching what the audit observed (no drift).
WEB_CURRENT = {
    "ssh.max_auth_tries": "6",
    "ssh.permit_root_login": "yes",
    "sysctl.ip_redirects": "1",
    "login_defs.pass_max_days": "99999",
    "files.crontab_mode": "644 root root",
}
APP_CURRENT = {"ssh.max_auth_tries": "8"}


def load_broken():
    return lh.load_plan(BROKEN, now=fixed_now())


def fixed_now():
    import datetime as dt
    return dt.datetime(2026, 7, 17, 12, 0, tzinfo=dt.timezone.utc)


def supported_items(plan, host):
    for h in plan["hosts"]:
        if h["host"] == host:
            return [it for it in h["remediation"]
                    if (it.get("action") or {}).get("type") in lh.SUPPORTED]
    return []


def state_for(items, current_map, ok=True, error=None):
    cur, cls = {}, {}
    for it in items:
        c = current_map.get(it["key"])
        cur[it["key"]] = c
        cls[it["key"]] = lh.classify(it, c)
    return {"ok": ok, "error": error, "current": cur, "cls": cls}


def fleet_state(plan, web_current=None, app_current=None):
    return {
        WEB: state_for(supported_items(plan, WEB),
                       web_current or WEB_CURRENT),
        APP: state_for(supported_items(plan, APP),
                       app_current or APP_CURRENT),
    }


def scripted(*answers):
    it = iter(answers)
    return lambda prompt="": next(it)


def quiet(*a, **kw):
    pass


# ------------------------------------------------------------------ plan


def test_load_valid_plan():
    plan = load_broken()
    assert plan["schema"] == lh.PLAN_SCHEMA
    assert len(plan["hosts"]) == 2


def test_reject_wrong_schema(tmp_path):
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"schema": "something-else",
                             "schema_version": "1.0",
                             "generated": "2026-07-17T10:00:00+00:00"}))
    with pytest.raises(lh.PlanError, match="not a remediation plan"):
        lh.load_plan(str(p), now=fixed_now())


def test_reject_unknown_major_version(tmp_path):
    plan = json.load(open(BROKEN))
    plan["schema_version"] = "2.0"
    p = tmp_path / "x.json"
    p.write_text(json.dumps(plan))
    with pytest.raises(lh.PlanError, match="major version"):
        lh.load_plan(str(p), now=fixed_now())


def test_minor_version_bump_is_accepted(tmp_path):
    plan = json.load(open(BROKEN))
    plan["schema_version"] = "1.7"
    p = tmp_path / "x.json"
    p.write_text(json.dumps(plan))
    assert lh.load_plan(str(p), now=fixed_now())["schema_version"] == "1.7"


def test_stale_plan_refused_without_force(tmp_path):
    plan = json.load(open(BROKEN))
    plan["generated"] = "2026-01-01T00:00:00+00:00"
    p = tmp_path / "x.json"
    p.write_text(json.dumps(plan))
    with pytest.raises(lh.PlanError, match="--force"):
        lh.load_plan(str(p), now=fixed_now())
    assert lh.load_plan(str(p), force=True, now=fixed_now())


def test_missing_generated_is_refused(tmp_path):
    plan = json.load(open(BROKEN))
    del plan["generated"]
    p = tmp_path / "x.json"
    p.write_text(json.dumps(plan))
    with pytest.raises(lh.PlanError, match="generated"):
        lh.load_plan(str(p), now=fixed_now())


def test_clean_plan_produces_zero_groups():
    plan = lh.load_plan(CLEAN, now=fixed_now())
    assert lh.group_items(plan) == []


# ------------------------------------------------------------- grouping


def test_group_by_key_across_hosts():
    groups = lh.group_items(load_broken())
    bykey = {g["key"]: g for g in groups}
    g = bykey["ssh.max_auth_tries"]
    assert sorted(gh["host"] for gh in g["hosts"]) == [APP, WEB]
    assert g["supported"] and not g["disruptive"]


def test_group_sort_supported_and_safe_first():
    groups = lh.group_items(load_broken())
    flags = [(g["supported"], g["disruptive"]) for g in groups]
    # all supported groups come before unsupported ones
    seen_unsupported = False
    for sup, _ in flags:
        if not sup:
            seen_unsupported = True
        assert not (seen_unsupported and sup)
    sup_groups = [g for g in groups if g["supported"]]
    seen_disruptive = False
    for g in sup_groups:
        if g["disruptive"]:
            seen_disruptive = True
        assert not (seen_disruptive and not g["disruptive"])


def test_contract_schema_1_0_action_types_all_handled():
    schema_types = {"sshd_config", "sysctl", "file_mode", "login_defs",
                    "package_remove", "package_install", "package_update",
                    "service_enable", "reboot", "manual"}
    handled = set(lh.SUPPORTED) | set(lh.NOT_EXECUTED)
    assert handled == schema_types, (
        "schema 1.0 action types must be either executed or explicitly "
        "not-executed, never guessed at")


def test_every_supported_type_has_an_executor():
    items = {
        "sshd_config": {"action": {"type": "sshd_config",
                                   "directive": "X11Forwarding",
                                   "value": "no"}},
        "sysctl": {"action": {"type": "sysctl", "key": "kernel.sysrq",
                              "value": "0"}},
        "login_defs": {"action": {"type": "login_defs",
                                  "key": "PASS_MIN_DAYS", "value": "1"}},
        "file_mode": {"action": {"type": "file_mode", "path": "/etc/crontab",
                                 "mode": "600", "owner": "root",
                                 "group": "root"}},
    }
    for t in lh.SUPPORTED:
        if t != "sshd_config":  # sshd goes through build_sshd_script
            assert lh.apply_cmds(items[t])
        assert lh.probe_expr(items[t])
    with pytest.raises(ValueError):
        lh.apply_cmds({"action": {"type": "reboot"}})


# ------------------------------------------------------------ comparing


def test_never_substring_match_status_values():
    # "inactive" contains "active"; the v1.0.0 audit bug must stay dead
    item = {"action": {"type": "sysctl"}, "expected": "active",
            "observed": "inactive"}
    assert not lh.compliant(item, "inactive")
    assert lh.compliant(item, "  ACTIVE ")


def test_file_mode_octal_and_owner():
    item = {"action": {"type": "file_mode", "path": "/etc/crontab",
                       "mode": "600", "owner": "root", "group": "root"}}
    assert lh.compliant(item, "600 root root")
    assert lh.compliant(item, "0600 root root")
    assert not lh.compliant(item, "644 root root")
    assert not lh.compliant(item, "600 backup root")
    assert not lh.compliant(item, "600")  # truncated stat output


def test_classify_states():
    item = {"action": {"type": "sysctl", "key": "k", "value": "0"},
            "expected": "0", "observed": "1"}
    assert lh.classify(item, "0") == "compliant"
    assert lh.classify(item, "1") == "as_planned"
    assert lh.classify(item, "2") == "drift"
    assert lh.classify(item, None) == "unknown"
    assert lh.classify(item, "  ") == "unknown"


# -------------------------------------------------------- script safety


def test_unsafe_values_are_refused():
    bad = {"action": {"type": "sshd_config", "directive": "MaxAuthTries",
                      "value": "4; rm -rf /"}}
    assert lh.unsafe_reason(bad)
    bad2 = {"action": {"type": "sysctl", "key": "net.ipv4$(reboot)",
                       "value": "0"}}
    assert lh.unsafe_reason(bad2)
    bad3 = {"action": {"type": "file_mode", "path": "/etc/cron tab",
                       "mode": "600", "owner": "root", "group": "root"}}
    assert lh.unsafe_reason(bad3)
    good = {"action": {"type": "sshd_config", "directive": "MaxAuthTries",
                       "value": "4"}}
    assert lh.unsafe_reason(good) is None


def test_unsafe_item_never_reaches_the_prompt():
    plan = load_broken()
    groups = lh.group_items(plan)
    g = [x for x in groups if x["key"] == "ssh.max_auth_tries"][0]
    g = copy.deepcopy(g)
    g["hosts"][0]["item"]["action"]["value"] = "4; rm -rf /"
    st = fleet_state(plan)
    candidates, drifted, auto = lh.eligibility(g, st)
    bad_host = g["hosts"][0]["host"]
    assert auto[bad_host][0] == lh.S_FAILED
    assert "unsafe" in auto[bad_host][1]
    assert bad_host not in [h for h, _ in candidates]


# ------------------------------------------------------ verify scripts


def test_verify_script_probes_every_item():
    items = supported_items(load_broken(), WEB)
    script = lh.build_verify_script(items)
    assert "sshd" in script and '"$SSHD" -T' in script
    assert "sysctl -n 'net.ipv4.conf.all.accept_redirects'" in script
    assert "PASS_MAX_DAYS" in script
    assert "stat -c '%a %U %G' '/etc/crontab'" in script
    assert script.count("@@ITEM") >= 1  # emit defined once, used per item
    assert "@@END" in script


def test_split_items_and_truncation_bias():
    raw = "@@ITEM sshdT\nmaxauthtries 6\n@@ITEM 0\n1\n@@END\n"
    sections, complete = lh.split_items(raw)
    assert complete and sections["0"] == ["1"]
    # truncated output: never treat missing data as compliant
    sections2, complete2 = lh.split_items(raw.replace("@@END\n", ""))
    assert not complete2


def test_verify_host_truncated_output_means_unknown(monkeypatch):
    items = supported_items(load_broken(), WEB)
    monkeypatch.setattr(
        lh, "run_one",
        lambda h, s, c: Result("web01", ok=True,
                               stdout="@@ITEM sshdT\nmaxauthtries 6\n"))
    st = lh.verify_host(WEB, items, None)
    assert st["ok"]
    assert all(c == "unknown" for c in st["cls"].values())


def test_verify_host_parses_all_types(monkeypatch):
    items = supported_items(load_broken(), WEB)
    out = ["@@ITEM sshdT", "maxauthtries 6", "permitrootlogin yes"]
    for i, it in enumerate(items):
        out.append("@@ITEM %d" % i)
        t = it["action"]["type"]
        if t == "sysctl":
            out.append("1")
        elif t == "login_defs":
            out.append("99999")
        elif t == "file_mode":
            out.append("644 root root")
    out.append("@@END")
    monkeypatch.setattr(
        lh, "run_one",
        lambda h, s, c: Result("web01", ok=True, stdout="\n".join(out)))
    st = lh.verify_host(WEB, items, None)
    assert st["current"]["ssh.max_auth_tries"] == "6"
    assert st["current"]["sysctl.ip_redirects"] == "1"
    assert st["current"]["files.crontab_mode"] == "644 root root"
    assert all(c == "as_planned" for c in st["cls"].values())


def test_verify_host_unreachable_is_data(monkeypatch):
    monkeypatch.setattr(
        lh, "run_one",
        lambda h, s, c: Result("web01", error="ssh: connect to host web01 "
                               "port 22: Connection timed out"))
    st = lh.verify_host(WEB, [], None)
    assert not st["ok"] and "timed out" in st["error"]


# ------------------------------------------------------- apply scripts


def test_apply_script_sysctl():
    items = [it for it in supported_items(load_broken(), WEB)
             if it["action"]["type"] == "sysctl"]
    script = lh.build_apply_script(items)
    assert "sysctl -w 'net.ipv4.conf.all.accept_redirects=0'" in script
    assert lh.SYSCTL_FILE in script
    assert "net\\.ipv4\\.conf\\.all\\.accept_redirects" in script
    assert "PRIOR" in script and "POST" in script and "RC" in script


def test_apply_script_login_defs_and_file_mode():
    items = [it for it in supported_items(load_broken(), WEB)
             if it["action"]["type"] in ("login_defs", "file_mode")]
    script = lh.build_apply_script(items)
    assert "PASS_MAX_DAYS" in script and "'365'" in script
    assert "chmod 600 '/etc/crontab'" in script
    assert "chown root:root '/etc/crontab'" in script
    # file backup is pulled before the change
    assert "base64" in script and "B64" in script


def test_parse_apply_output():
    raw = ("@@ITEM 0\n"
           "FILE /etc/login.defs\n"
           "MODE 644:root:root\n"
           "B64 aGVsbG8=\n"
           "PRIOR 99999\n"
           "RC 0\n"
           "POST 365\n"
           "@@END\n")
    info, complete = lh.parse_apply_output(raw)
    assert complete
    sec = info["0"]
    assert sec["file"] == "/etc/login.defs"
    assert sec["b64"] == "aGVsbG8="
    assert sec["prior"] == "99999" and sec["post"] == "365"
    assert sec["rc"] == "0"


# A layered config like the distros actually ship: the Include sits at the
# TOP, so the drop-in wins over the main file.
SSHD_FILES = {
    "/etc/ssh/sshd_config": (
        "Include /etc/ssh/sshd_config.d/*.conf\n"
        "\n"
        "Port 22\n"
        "PermitRootLogin no\n"
        "MaxAuthTries=6\n"
        "\n"
        "Match User backup\n"
        "    PermitRootLogin yes\n"),
    "/etc/ssh/sshd_config.d/01-permitrootlogin.conf": "PermitRootLogin yes\n",
}
SSHD_TREE = lh.flatten_sshd_tree(SSHD_FILES)


def sshd_edits(keys=("ssh.max_auth_tries",), tree=None, fix_shadowed=False):
    items = [it for it in supported_items(load_broken(), WEB)
             if it["key"] in keys]
    return [lh.plan_sshd_edit(it, tree if tree is not None else SSHD_TREE,
                              fix_shadowed) for it in items]


def test_sshd_script_has_the_full_guard():
    script, paths = lh.build_sshd_script(
        sshd_edits(("ssh.max_auth_tries", "ssh.permit_root_login")),
        "tok123", 90)
    assert '"$SSHD" -t' in script          # syntax check before reload
    assert "sleep 90" in script            # watchdog delay
    assert paths["flag"] in script
    assert all(b in script for b in paths["backups"])
    assert "RESULT syntax-fail" in script and "RESULT reloaded" in script
    assert "systemctl reload sshd" in script   # reload, never restart
    assert "restart" not in script.replace("RESULT", "")
    assert "MaxAuthTries" in script and "PermitRootLogin" in script
    confirm = lh.build_sshd_confirm_script(paths)
    assert paths["flag"] in confirm
    assert all(b in confirm for b in paths["backups"])


# ----------------------------------------------------------- approval


def test_approve_fleet_wide_yes():
    plan = load_broken()
    groups = lh.group_items(plan)
    st = fleet_state(plan)
    # order of supported groups: 3.3.1, 5.2.4, 5.4.1, 6.1.2, then 5.2.1
    approved, auto, q = lh.approve(
        groups, st, input_fn=scripted("n", "y", "n", "n", "n"), echo=quiet)
    assert approved == {"ssh.max_auth_tries": {WEB, APP}}
    assert not q


def test_approve_select_hosts():
    plan = load_broken()
    groups = lh.group_items(plan)
    st = fleet_state(plan)
    approved, _, _ = lh.approve(
        groups, st,
        input_fn=scripted("n", "s", "y", "n", "n", "n", "n"), echo=quiet)
    # selected yes for the first listed host only
    assert list(approved) == ["ssh.max_auth_tries"]
    assert len(approved["ssh.max_auth_tries"]) == 1


def test_disruptive_requires_typed_confirmation():
    plan = load_broken()
    groups = lh.group_items(plan)
    st = fleet_state(plan)
    # yes to the disruptive group, but wrong confirmation word
    approved, _, _ = lh.approve(
        groups, st, input_fn=scripted("n", "n", "n", "n", "y", "nope"),
        echo=quiet)
    assert "ssh.permit_root_login" not in approved
    approved2, _, _ = lh.approve(
        groups, st, input_fn=scripted("n", "n", "n", "n", "y", "APPLY"),
        echo=quiet)
    assert approved2 == {"ssh.permit_root_login": {WEB}}


def test_drift_is_confirmed_per_host_even_after_fleet_yes():
    plan = load_broken()
    web_cur = dict(WEB_CURRENT, **{"sysctl.ip_redirects": "2"})  # drifted
    groups = lh.group_items(plan)
    st = fleet_state(plan, web_current=web_cur)
    # group 3.3.1 first: "y" fleet-wide, then the drift prompt, declined
    approved, _, _ = lh.approve(
        groups, st, input_fn=scripted("y", "n", "n", "n", "n", "n"),
        echo=quiet)
    assert "sysctl.ip_redirects" not in approved
    # same but drift accepted
    approved2, _, _ = lh.approve(
        groups, st, input_fn=scripted("y", "y", "n", "n", "n", "n"),
        echo=quiet)
    assert approved2 == {"sysctl.ip_redirects": {WEB}}


def test_compliant_hosts_are_excluded_automatically():
    plan = load_broken()
    web_cur = dict(WEB_CURRENT, **{"sysctl.ip_redirects": "0"})  # already ok
    groups = lh.group_items(plan)
    st = fleet_state(plan, web_current=web_cur)
    g = [x for x in groups if x["key"] == "sysctl.ip_redirects"][0]
    candidates, drifted, auto = lh.eligibility(g, st)
    assert candidates == [] and drifted == []
    assert auto[WEB][0] == lh.S_COMPLIANT


def test_quit_stops_prompting():
    plan = load_broken()
    groups = lh.group_items(plan)
    st = fleet_state(plan)
    approved, _, q = lh.approve(groups, st, input_fn=scripted("q"),
                                echo=quiet)
    assert approved == {} and q


# ---------------------------------------------------------- apply pass


def test_apply_host_plain_items(monkeypatch, tmp_path):
    plan = load_broken()
    items = [it for it in supported_items(plan, WEB)
             if it["action"]["type"] == "sysctl"]
    stdout = ("@@ITEM 0\n"
              "FILE %s\n"
              "MODE -\n"
              "B64 -\n"
              "PRIOR 1\n"
              "RC 0\n"
              "POST 0\n"
              "@@END\n" % lh.SYSCTL_FILE)
    monkeypatch.setattr(lh, "run_one",
                        lambda h, s, c: Result(WEB, ok=True, stdout=stdout))
    store = lh.BackupStore(str(tmp_path), "run1")
    out = lh.apply_host(WEB, items, None, store, 90)
    status, detail, prior, post = out["sysctl.ip_redirects"]
    assert status == lh.S_APPLIED and prior == "1" and post == "0"
    entries = store.manifest["hosts"][WEB]
    assert {"type": "sysctl", "key": "net.ipv4.conf.all.accept_redirects",
            "prior": "1"} in entries


def test_apply_host_post_check_mismatch_is_failure(monkeypatch, tmp_path):
    plan = load_broken()
    items = [it for it in supported_items(plan, WEB)
             if it["action"]["type"] == "sysctl"]
    stdout = ("@@ITEM 0\nFILE %s\nMODE -\nB64 -\nPRIOR 1\nRC 0\nPOST 1\n"
              "@@END\n" % lh.SYSCTL_FILE)
    monkeypatch.setattr(lh, "run_one",
                        lambda h, s, c: Result(WEB, ok=True, stdout=stdout))
    store = lh.BackupStore(str(tmp_path), "run1")
    out = lh.apply_host(WEB, items, None, store, 90)
    status, detail, _, _ = out["sysctl.ip_redirects"]
    assert status == lh.S_FAILED and "post-check" in detail


def test_apply_sshd_success(monkeypatch, tmp_path):
    plan = load_broken()
    items = [it for it in supported_items(plan, WEB)
             if it["key"] == "ssh.max_auth_tries"]
    b64 = base64.b64encode(b"MaxAuthTries 6\n").decode()
    meta = ("@@ITEM bk0\nFILE /etc/ssh/sshd_config\nMODE 600:root:root\n"
            "B64 %s\n@@ITEM meta\nRESULT reloaded\n"
            "@@ITEM sshdT\nmaxauthtries 4\n@@END\n" % b64)
    calls = []

    def fake(host, script, cfg):
        calls.append(script)
        if script.strip() == "true":
            return Result(WEB, ok=True, stdout="")
        if script.startswith("rm -f"):
            return Result(WEB, ok=True, stdout="")
        return Result(WEB, ok=True, stdout=meta)

    monkeypatch.setattr(lh, "run_one", fake)
    monkeypatch.setattr(lh, "clone_cfg", lambda c, escalate=None: c)
    store = lh.BackupStore(str(tmp_path), "run1")
    out = lh.apply_sshd(WEB, items, None, store, 90, SSHD_TREE)
    status, detail, prior, post = out["ssh.max_auth_tries"]
    assert status == lh.S_APPLIED and post == "4"
    # backup landed locally with the pre-change content
    entry = store.manifest["hosts"][WEB][0]
    saved = open(os.path.join(store.dir, entry["local"]), "rb").read()
    assert saved == b"MaxAuthTries 6\n"
    # probe ran as a fresh session, confirm disarmed the watchdog
    assert any(s.strip() == "true" for s in calls)
    assert any(s.startswith("rm -f") for s in calls)


def test_apply_sshd_syntax_fail_reverts(monkeypatch, tmp_path):
    plan = load_broken()
    items = [it for it in supported_items(plan, WEB)
             if it["key"] == "ssh.max_auth_tries"]
    meta = ("@@ITEM bk0\nFILE /etc/ssh/sshd_config\nMODE 600:root:root\n"
            "B64 -\n@@ITEM meta\nRESULT syntax-fail\n"
            "bad directive line 12\n@@END\n")
    monkeypatch.setattr(lh, "run_one",
                        lambda h, s, c: Result(WEB, ok=True, stdout=meta))
    store = lh.BackupStore(str(tmp_path), "run1")
    out = lh.apply_sshd(WEB, items, None, store, 90, SSHD_TREE)
    status, detail, _, _ = out["ssh.max_auth_tries"]
    assert status == lh.S_FAILED and "sshd -t" in detail


def test_apply_sshd_probe_failure_reports_reverted(monkeypatch, tmp_path):
    plan = load_broken()
    items = [it for it in supported_items(plan, WEB)
             if it["key"] == "ssh.max_auth_tries"]
    meta = ("@@ITEM bk0\nFILE /etc/ssh/sshd_config\nMODE 600:root:root\n"
            "B64 -\n@@ITEM meta\nRESULT reloaded\n"
            "@@ITEM sshdT\nmaxauthtries 4\n@@END\n")
    probes = {"n": 0}

    def fake(host, script, cfg):
        if script.strip() == "true":
            probes["n"] += 1
            if probes["n"] == 1:
                return Result(WEB, error="ssh: connect to host web01 port "
                              "22: Connection refused")
            return Result(WEB, ok=True, stdout="")
        return Result(WEB, ok=True, stdout=meta)

    monkeypatch.setattr(lh, "run_one", fake)
    monkeypatch.setattr(lh, "clone_cfg", lambda c, escalate=None: c)
    monkeypatch.setattr(lh.time, "sleep", lambda s: None)
    store = lh.BackupStore(str(tmp_path), "run1")
    out = lh.apply_sshd(WEB, items, None, store, 90, SSHD_TREE)
    status, detail, _, _ = out["ssh.max_auth_tries"]
    assert status == lh.S_REVERTED and "watchdog" in detail


# ------------------------------------------------- records and outputs


def build_all_records(approved=None, outcomes=None):
    plan = load_broken()
    groups = lh.group_items(plan)
    st = fleet_state(plan)
    return plan, st, lh.collect_records(plan, groups, st, approved or {},
                                        {}, outcomes or {})


def test_collect_records_statuses():
    plan, st, records = build_all_records()
    by = {(r["host"], r["key"]): r for r in records}
    assert by[(WEB, "accounts.uid0_unique")]["status"] == lh.S_MANUAL
    assert by[(WEB, "updates.security_pending")]["status"] == lh.S_UNSUPPORTED
    assert by[(WEB, "ssh.max_auth_tries")]["status"] == lh.S_SKIPPED
    assert len(records) == 8  # 7 on web01 + 1 on app02


def test_collect_records_applied_outcome():
    outcomes = {WEB: {"sysctl.ip_redirects":
                      (lh.S_APPLIED, None, "1", "0")}}
    plan, st, records = build_all_records(
        approved={"sysctl.ip_redirects": {WEB}}, outcomes=outcomes)
    rec = [r for r in records if r["key"] == "sysctl.ip_redirects"][0]
    assert rec["status"] == lh.S_APPLIED
    assert rec["prior"] == "1" and rec["post"] == "0"


def test_results_json_is_serialisable_and_versioned(tmp_path):
    plan, st, records = build_all_records()
    results = lh.build_results(plan, records, st, "20260717-120000", "apply")
    assert results["schema"] == lh.RESULT_SCHEMA
    assert results["schema_version"] == lh.RESULT_SCHEMA_VERSION
    assert results["generator"]["build"] == lh.BUILD
    text = json.dumps(results)  # must not raise
    assert "unreachable_at_audit" in json.loads(text)
    out = tmp_path / "r.json"
    lh.write_results(str(out), results)
    assert json.load(open(out))["run_id"] == "20260717-120000"


def test_summary_counts_add_up():
    plan, st, records = build_all_records()
    s = lh.summarize(records, st)
    total = (s["items_applied"] + s["items_already_compliant"]
             + s["items_skipped"] + s["items_failed"] + s["items_reverted"]
             + s["items_manual"] + s["items_unsupported"])
    assert total == len(records)


def test_xlsx_artifact_is_clean(tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    from xlsx_safe import verify
    plan, st, records = build_all_records()
    out = tmp_path / "report.xlsx"
    lh.write_report(str(out), plan, records, st, "20260717-120000", "apply")
    assert verify(str(out)) == {}, "artifact must contain no formula cells"
    wb = openpyxl.load_workbook(str(out))
    assert wb.sheetnames == ["About", "Summary", "Results", "Errors"]
    ws = wb["Results"]
    assert ws.freeze_panes == "A2"
    # build stamp travels with the artifact
    about = {r[0].value: r[1].value for r in wb["About"].iter_rows()}
    assert about["Script build"] == lh.BUILD


def test_report_survives_hostile_cell_values(tmp_path):
    pytest.importorskip("openpyxl")
    from xlsx_safe import verify
    plan, st, records = build_all_records()
    records[0]["detail"] = "=cmd|'/C calc'!A1"
    records[1]["detail"] = "=2+2"
    out = tmp_path / "hostile.xlsx"
    lh.write_report(str(out), plan, records, st, "x", "apply")
    assert verify(str(out)) == {}


# ------------------------------------------------------------ rollback


def test_backup_store_and_manifest_roundtrip(tmp_path):
    store = lh.BackupStore(str(tmp_path), "20260717-120000")
    store.add_file(WEB, "/etc/ssh/sshd_config",
                   base64.b64encode(b"old config\n").decode(),
                   "600:root:root")
    store.add_stat(WEB, "/etc/crontab", "644 root root")
    store.add_sysctl(WEB, "net.ipv4.conf.all.accept_redirects", "1")
    store.save()
    run_id, manifest = lh.load_manifest(str(tmp_path))
    assert run_id == "20260717-120000"
    assert len(manifest["hosts"][WEB]) == 3
    assert manifest["generator"]["build"] == lh.BUILD


def test_rollback_script_restores_everything(tmp_path):
    store = lh.BackupStore(str(tmp_path), "run1")
    store.add_file(WEB, "/etc/ssh/sshd_config",
                   base64.b64encode(b"old config\n").decode(),
                   "600:root:root")
    store.add_stat(WEB, "/etc/crontab", "644 root root")
    store.add_sysctl(WEB, "net.ipv4.conf.all.accept_redirects", "1")
    store.save()
    _, manifest = lh.load_manifest(str(tmp_path))
    script, touched = lh.build_rollback_script(
        manifest["hosts"][WEB], str(tmp_path), "run1", WEB)
    assert touched  # sshd_config involved -> sshd -t + reload + probe
    assert base64.b64encode(b"old config\n").decode() in script
    assert "base64 -d > '/etc/ssh/sshd_config'" in script
    assert "chmod 600 '/etc/ssh/sshd_config'" in script
    assert "chmod 644 '/etc/crontab'" in script
    assert "sysctl -w 'net.ipv4.conf.all.accept_redirects=1'" in script
    assert '"$SSHD" -t' in script
    assert "ROLLBACK-OK" in script


def test_rollback_refuses_unknown_run(tmp_path):
    lh.BackupStore(str(tmp_path), "runA").save()
    with pytest.raises(lh.PlanError, match="not found"):
        lh.load_manifest(str(tmp_path), "runB")


# ----------------------------------------------------- CLI behaviour


def test_dry_run_is_the_default(capsys):
    rc = lh.main([BROKEN, "--force"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "DRY RUN" in out
    assert "--apply" in out
    assert lh.BUILD in out  # build stamp printed at startup


def test_clean_plan_dry_run_says_nothing_to_do(capsys):
    rc = lh.main([CLEAN, "--force"])
    assert rc == 0
    assert "clean" in capsys.readouterr().out.lower()


def test_apply_without_tty_is_refused(monkeypatch, capsys):
    monkeypatch.setattr(lh.sys.stdin, "isatty", lambda: False)
    rc = lh.main([BROKEN, "--force", "--apply"])
    assert rc == 2
    assert "interactive terminal" in capsys.readouterr().out


def test_stale_plan_via_cli(tmp_path, capsys):
    plan = json.load(open(BROKEN))
    plan["generated"] = "2026-01-01T00:00:00+00:00"
    p = tmp_path / "old.json"
    p.write_text(json.dumps(plan))
    rc = lh.main([str(p)])
    assert rc == 2
    assert "--force" in capsys.readouterr().out


def test_no_plan_argument(capsys):
    rc = lh.main([])
    assert rc == 2


# ---------------------------------------------- transport (ssh_exec)


def test_transport_failure_is_data_not_exception(monkeypatch):
    def fake(cmd, input=None, stdout=None, stderr=None, timeout=None,
             env=None):
        joined = " ".join(cmd)
        if "dead.example.com" in joined:
            return subprocess.CompletedProcess(
                cmd, 255, b"",
                b"ssh: connect to host dead.example.com port 22: "
                b"Connection timed out\r\n")
        return subprocess.CompletedProcess(cmd, 0, b"ok\n", b"")

    monkeypatch.setattr(ssh_exec.subprocess, "run", fake)
    cfg = ssh_exec.SSHConfig(escalate="none")
    r = ssh_exec.run_one({"target": "dead.example.com", "user": None,
                          "port": None}, "true", cfg)
    assert not r.ok and "Connection timed out" in r.error
    r2 = ssh_exec.run_one({"target": "ok.example.com", "user": None,
                           "port": None}, "true", cfg)
    assert r2.ok and r2.stdout == "ok\n"


def test_parse_target_forms():
    assert lh.parse_target("host") == {"target": "host", "user": None,
                                       "port": None}
    assert lh.parse_target("u@host") == {"target": "host", "user": "u",
                                         "port": None}
    assert lh.parse_target("host:2222")["port"] == "2222"
    assert lh.parse_target("u@host:22") == {"target": "host", "user": "u",
                                            "port": "22"}
    # IPv6: no trailing port confusion
    assert lh.parse_target("fe80::1")["target"] == "fe80::1"


def test_version_and_build_stamp():
    assert lh.__version__ and lh.BUILD
    assert lh.BUILD[:4].isdigit()  # starts with a date


# ------------------------------------------------- verify script through bash
# Regression for the login_defs probe: sh_quote()'d text dropped into the
# middle of a single-quoted awk program is stripped by the shell, so awk saw
# a bare identifier (an empty variable) instead of the key string, and every
# login_defs item came back unverified. The fixture-driven parser tests could
# not catch that, so this one executes the generated script in a real shell.

def _run_verify_locally(items, login_defs_path):
    import subprocess
    script = lh.build_verify_script(items).replace(
        lh.LOGIN_DEFS, str(login_defs_path))
    p = subprocess.run(["bash", "-s"], input=script,
                       capture_output=True, text=True, timeout=10)
    return lh.split_items(p.stdout)


def test_verify_script_login_defs_reads_real_value(tmp_path):
    ld = tmp_path / "login.defs"
    ld.write_text("# comment\nMAIL_DIR /var/mail\nPASS_MAX_DAYS\t99999\n"
                  "UMASK 022\n")
    item = {"key": "login_defs.pass_max_days",
            "action": {"type": "login_defs", "key": "PASS_MAX_DAYS",
                       "value": "365"},
            "expected": "365", "observed": "99999"}
    sections, complete = _run_verify_locally([item], ld)
    assert complete
    cur = lh.current_from_sections(item, 0, sections, {})
    assert cur == "99999"
    assert lh.classify(item, cur) == "as_planned"


def test_verify_script_login_defs_hostile_key_is_inert(tmp_path):
    # Verification runs BEFORE unsafe_reason() filtering, so the script must
    # be injection-proof on its own even for a hostile key.
    ld = tmp_path / "login.defs"
    ld.write_text("PASS_MAX_DAYS 99999\n")
    canary = tmp_path / "canary"
    item = {"key": "x",
            "action": {"type": "login_defs",
                       "key": "'; touch %s; '" % canary, "value": "1"},
            "expected": "1", "observed": "0"}
    sections, complete = _run_verify_locally([item], ld)
    assert complete
    assert not canary.exists(), "hostile key escaped into the shell"


# --------------------------------------------- sshd_config.d Include topology
# The bug this guards: sshd takes the FIRST obtained value, and distros put
# `Include sshd_config.d/*.conf` at the top of sshd_config. Editing the main
# file left `PermitRootLogin yes` live in a drop-in, so root could still log
# in after a run that reported success.

def test_dropin_beats_main_config():
    sites = lh.find_directive_sites(SSHD_TREE, "PermitRootLogin")
    assert sites["effective"]["file"].endswith("01-permitrootlogin.conf")
    assert sites["effective"]["value"] == "yes"
    # the main-config copy is shadowed, not effective
    assert [e["file"] for e in sites["shadowed"]] == [lh.SSHD_CONFIG]


def test_include_position_decides_the_winner():
    # Same files, but the Include moved to the BOTTOM: now main config wins.
    files = dict(SSHD_FILES)
    files[lh.SSHD_CONFIG] = ("PermitRootLogin no\n"
                             "Include /etc/ssh/sshd_config.d/*.conf\n")
    tree = lh.flatten_sshd_tree(files)
    assert lh.find_directive_sites(tree, "PermitRootLogin")["effective"]["file"] \
        == lh.SSHD_CONFIG


def test_match_block_copy_is_never_the_target():
    sites = lh.find_directive_sites(SSHD_TREE, "PermitRootLogin")
    assert all(not e["in_match"] for e in
               [sites["effective"]] + sites["shadowed"])
    assert [e["lineno"] for e in sites["conditional"]] == [8]


def test_key_equals_value_syntax_is_found():
    # `MaxAuthTries=6` — the old grep only matched whitespace separators and
    # would have appended a dead duplicate line.
    site = lh.find_directive_sites(SSHD_TREE, "MaxAuthTries")["effective"]
    assert site["file"] == lh.SSHD_CONFIG and site["value"] == "6"


def test_relative_include_resolves_against_etc_ssh():
    files = {lh.SSHD_CONFIG: "Include sshd_config.d/*.conf\n",
             "/etc/ssh/sshd_config.d/10-x.conf": "PermitRootLogin yes\n"}
    tree = lh.flatten_sshd_tree(files)
    assert lh.find_directive_sites(tree, "PermitRootLogin")["effective"]


def test_include_loop_terminates():
    files = {lh.SSHD_CONFIG: "Include /etc/ssh/sshd_config\nPort 22\n"}
    assert lh.flatten_sshd_tree(files)  # must not recurse forever


def test_edit_targets_the_dropin_not_the_main_config():
    edits = sshd_edits(("ssh.permit_root_login",))
    assert edits[0]["targets"] == [
        ("/etc/ssh/sshd_config.d/01-permitrootlogin.conf", 1)]
    script, paths = lh.build_sshd_script(edits, "tok", 90)
    assert "01-permitrootlogin.conf" in script
    assert paths["files"] == [
        "/etc/ssh/sshd_config.d/01-permitrootlogin.conf"]


def test_fix_shadowed_rewrites_every_unconditional_copy():
    edits = sshd_edits(("ssh.permit_root_login",), fix_shadowed=True)
    assert sorted(f for f, _ in edits[0]["targets"]) == [
        lh.SSHD_CONFIG, "/etc/ssh/sshd_config.d/01-permitrootlogin.conf"]
    script, paths = lh.build_sshd_script(edits, "tok", 90)
    # both files backed up, and the watchdog restores both
    assert len(paths["backups"]) == 2
    assert script.count("sleep 90") == 1
    for b in paths["backups"]:
        assert script.count(b) >= 3  # backup, syntax-fail restore, watchdog


def test_append_lands_before_any_match_block():
    files = {lh.SSHD_CONFIG: "Port 22\nMatch User backup\n  X11Forwarding no\n"}
    tree = lh.flatten_sshd_tree(files)
    item = {"key": "k", "action": {"type": "sshd_config",
                                   "directive": "MaxAuthTries", "value": "4"}}
    e = lh.plan_sshd_edit(item, tree)
    assert e["targets"] == [] and e["insert_at"] == 2
    script, _ = lh.build_sshd_script([e], "tok", 90)
    assert "sed -i '2i MaxAuthTries 4'" in script


def test_apply_sshd_without_topology_refuses_to_guess(tmp_path):
    items = [it for it in supported_items(load_broken(), WEB)
             if it["key"] == "ssh.max_auth_tries"]
    store = lh.BackupStore(str(tmp_path), "run1")
    out = lh.apply_sshd(WEB, items, None, store, 90, tree=[])
    status, detail, _, _ = out["ssh.max_auth_tries"]
    assert status == lh.S_FAILED and "refusing to guess" in detail


def test_applied_detail_names_the_file_and_warns_about_shadows(monkeypatch,
                                                               tmp_path):
    items = [it for it in supported_items(load_broken(), WEB)
             if it["key"] == "ssh.permit_root_login"]
    meta = ("@@ITEM bk0\nFILE /etc/ssh/sshd_config.d/01-permitrootlogin.conf\n"
            "MODE 644:root:root\nB64 -\n@@ITEM meta\nRESULT reloaded\n"
            "@@ITEM sshdT\npermitrootlogin no\n@@END\n")
    monkeypatch.setattr(lh, "run_one", lambda h, s, c:
                        Result(WEB, ok=True, stdout="" if s.strip() in
                               ("true",) or s.startswith("rm -f") else meta))
    monkeypatch.setattr(lh, "clone_cfg", lambda c, escalate=None: c)
    store = lh.BackupStore(str(tmp_path), "run1")
    out = lh.apply_sshd(WEB, items, None, store, 90, SSHD_TREE)
    status, detail, _, post = out["ssh.permit_root_login"]
    assert status == lh.S_APPLIED and post == "no"
    assert "01-permitrootlogin.conf" in detail
    assert "--fix-shadowed" in detail and lh.SSHD_CONFIG in detail


def test_disarm_failure_is_reported_as_reverted(monkeypatch, tmp_path):
    # If the watchdog cannot be disarmed it WILL revert; the report must not
    # claim success.
    items = [it for it in supported_items(load_broken(), WEB)
             if it["key"] == "ssh.max_auth_tries"]
    meta = ("@@ITEM bk0\nFILE /etc/ssh/sshd_config\nMODE 600:root:root\n"
            "B64 -\n@@ITEM meta\nRESULT reloaded\n"
            "@@ITEM sshdT\nmaxauthtries 4\n@@END\n")

    def fake(host, script, cfg):
        if script.strip() == "true":
            return Result(WEB, ok=True, stdout="")
        if script.startswith("rm -f"):
            return Result(WEB, error="connection reset by peer")
        return Result(WEB, ok=True, stdout=meta)

    monkeypatch.setattr(lh, "run_one", fake)
    monkeypatch.setattr(lh, "clone_cfg", lambda c, escalate=None: c)
    monkeypatch.setattr(lh.time, "sleep", lambda s: None)
    store = lh.BackupStore(str(tmp_path), "run1")
    out = lh.apply_sshd(WEB, items, None, store, 90, SSHD_TREE)
    status, detail, _, _ = out["ssh.max_auth_tries"]
    assert status == lh.S_REVERTED and "disarm" in detail


def test_password_login_warns_on_lockout_directives():
    g = {"key": "ssh.pw", "check_id": "5.2.x", "title": "Password auth off",
         "expected": "no", "disruptive": False, "caution": None,
         "action_type": "sshd_config", "supported": True,
         "hosts": [{"host": WEB, "item": {
             "key": "ssh.pw", "observed": "yes",
             "action": {"type": "sshd_config",
                        "directive": "PasswordAuthentication",
                        "value": "no"}}}]}
    st = {WEB: {"ok": True, "current": {"ssh.pw": "yes"},
                "cls": {"ssh.pw": "as_planned"}, "sshd_tree": SSHD_TREE}}
    lines = []
    lh.approve([g], st, input_fn=lambda p: "n", echo=lines.append,
               pw_login=True)
    assert any("logged in with a password" in ln for ln in lines)


# ------------------------------------------- backups the rollback depends on

def test_fresh_sysctl_file_is_removed_on_rollback(tmp_path):
    # /etc/sysctl.d/60-linux-harden.conf did not exist before the run:
    # restoring only the runtime value would let it return after a reboot.
    store = lh.BackupStore(str(tmp_path), "run1")
    store.add_absent(WEB, lh.SYSCTL_FILE)
    store.add_sysctl(WEB, "net.ipv4.conf.all.accept_redirects", "1")
    store.save()
    _rid, man = lh.load_manifest(str(tmp_path), "run1")
    script, _ = lh.build_rollback_script(man["hosts"][WEB], str(tmp_path),
                                         "run1", WEB)
    assert "rm -f '%s'" % lh.SYSCTL_FILE in script
    assert "sysctl -w 'net.ipv4.conf.all.accept_redirects=1'" in script


def test_truncated_apply_still_keeps_the_backup(monkeypatch, tmp_path):
    items = [it for it in supported_items(load_broken(), WEB)
             if it["key"] == "login_defs.pass_max_days"]
    b64 = base64.b64encode(b"PASS_MAX_DAYS 99999\n").decode()
    # backup arrived, then the stream was cut: no @@END
    out = ("@@ITEM 0\nFILE /etc/login.defs\nMODE 644:root:root\nB64 %s\n"
           "PRIOR 99999\n" % b64)
    monkeypatch.setattr(lh, "run_one",
                        lambda h, s, c: Result(WEB, ok=True, stdout=out))
    store = lh.BackupStore(str(tmp_path), "run1")
    res = lh.apply_host(WEB, items, None, store, 90)
    status, detail, _, _ = res["login_defs.pass_max_days"]
    assert status == lh.S_FAILED and "truncated" in detail
    entry = store.manifest["hosts"][WEB][0]
    saved = open(os.path.join(store.dir, entry["local"]), "rb").read()
    assert saved == b"PASS_MAX_DAYS 99999\n"
