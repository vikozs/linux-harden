#!/usr/bin/env python3
"""
linux-harden — interactive fleet hardening from a linux-audit remediation plan.

Consumes the plan.json written by linux-audit (--plan-out) and applies selected
fixes over SSH, with a human approving every change.

Safety model
------------
  * Dry-run by default. Nothing changes without --apply.
  * Interactive approval, grouped per check across the fleet, with per-host
    opt-out. Items marked disruptive require a typed confirmation.
  * Every observed value is re-verified on the host before anything is applied.
    A host that drifted since the audit is prompted about, never assumed.
    A value that cannot be verified is skipped, never guessed.
  * Every file is copied to the LOCAL machine and recorded in the manifest
    before it is modified (backups/<run-id>/ + manifest.json). If that fails,
    the host is not changed. --rollback restores from it.
  * Anything that touches sshd is guarded three ways: `sshd -t` before reload,
    reload (not restart), and a watchdog on the host that restores the previous
    config automatically unless a fresh SSH session confirms within
    --watchdog seconds (default 90).
  * Refuses --apply without a TTY. No silent hardening from cron.

Plan contract: schema `linux-audit.remediation-plan`, major version 1.
https://github.com/vikozs/linux-audit/blob/main/docs/PLAN_SCHEMA.md

Quick start
-----------
    # preview only (default)
    python3 linux_harden.py plan.json

    # interactive apply, password SSH + same password for sudo
    python3 linux_harden.py plan.json --apply -u sa.vko \\
        --ask-ssh-pass --sudo-pass-same-as-ssh

    # roll back the most recent run
    python3 linux_harden.py --rollback -u sa.vko --ask-ssh-pass \\
        --sudo-pass-same-as-ssh
"""

import argparse
import base64
import concurrent.futures as cf
import datetime as dt
import fnmatch
import json
import os
import re
import sys
import threading
import time

from ssh_exec import SSHConfig, run_one

__version__ = "1.2.0"
BUILD = "2026-12-30.backup-before-change"

PLAN_SCHEMA = "linux-audit.remediation-plan"
PLAN_MAJOR = 1
RESULT_SCHEMA = "linux-audit.hardening-result"
RESULT_SCHEMA_VERSION = "1.0"
MAX_PLAN_AGE_DAYS = 7

# Action types this version can execute.
SUPPORTED = ("sshd_config", "sysctl", "login_defs", "file_mode")
# Action types defined by plan schema 1.0 that this version deliberately does
# NOT execute. They are reported, never guessed at (contract rule 4).
NOT_EXECUTED = ("package_remove", "package_install", "package_update",
                "service_enable", "reboot", "manual")

# Item statuses (results.json vocabulary).
S_APPLIED = "applied"
S_COMPLIANT = "already_compliant"
S_SKIPPED = "skipped"                  # not approved by the operator
S_DRIFT = "drift_skipped"              # host changed since audit, not approved
S_UNVERIFIED = "unverified_skipped"    # could not read current state
S_FAILED = "failed"
S_REVERTED = "reverted"                # sshd guard restored the old config
S_UNSUPPORTED = "unsupported"          # action type not executed by this tool
S_MANUAL = "manual"                    # plan says a human must do it

BAD_FIRST = (S_FAILED, S_REVERTED, S_DRIFT, S_UNVERIFIED, S_SKIPPED,
             S_MANUAL, S_UNSUPPORTED, S_APPLIED, S_COMPLIANT)

# Values/keys are interpolated into remote shell; they originate from audited
# hosts, so they are untrusted. Anything outside these charsets is refused.
# \Z, not $: the latter also matches before a trailing newline. A key must not
# look like an option.
SAFE_VALUE = re.compile(r"^[A-Za-z0-9_.:@/,\-]+\Z")
SAFE_KEY = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.\-]*\Z")
SAFE_PATH = re.compile(r"^/[A-Za-z0-9_.\-/]+\Z")
SAFE_MODE = re.compile(r"^0?[0-7]{3,4}\Z")
SAFE_OWNER = re.compile(r"^[a-z_][a-z0-9_-]*\$?\Z")

SSHD_DIR = "/etc/ssh"
SSHD_CONFIG = "/etc/ssh/sshd_config"
# Directives that can lock out the very session doing the hardening when
# the operator is logging in with a password.
PW_LOCKOUT = ("passwordauthentication", "kbdinteractiveauthentication",
              "challengeresponseauthentication", "usepam")
SYSCTL_FILE = "/etc/sysctl.d/60-linux-harden.conf"
LOGIN_DEFS = "/etc/login.defs"
RELOAD_SSHD = ("(systemctl reload sshd 2>/dev/null || "
               "systemctl reload ssh 2>/dev/null || "
               "service sshd reload 2>/dev/null || "
               "service ssh reload 2>/dev/null)")

_print_lock = threading.Lock()


def say(*a, **kw):
    with _print_lock:
        print(*a, **kw)
        sys.stdout.flush()


# --------------------------------------------------------------------------
# Plan loading and validation
# --------------------------------------------------------------------------

class PlanError(Exception):
    pass


def load_plan(path, force=False, now=None):
    """Load and validate a remediation plan. Raises PlanError on refusal."""
    try:
        with open(path, encoding="utf-8") as fh:
            plan = json.load(fh)
    except (OSError, ValueError) as e:
        raise PlanError("cannot read plan %s: %s" % (path, e))

    if plan.get("schema") != PLAN_SCHEMA:
        raise PlanError("not a remediation plan: schema=%r (expected %r)"
                        % (plan.get("schema"), PLAN_SCHEMA))
    ver = str(plan.get("schema_version", ""))
    major = ver.split(".", 1)[0]
    if not major.isdigit() or int(major) != PLAN_MAJOR:
        raise PlanError("unsupported schema_version %r (this tool understands "
                        "major version %d only)" % (ver, PLAN_MAJOR))

    generated = plan.get("generated")
    age_days = plan_age_days(generated, now=now)
    if age_days is None:
        raise PlanError("plan has no parseable 'generated' timestamp (%r)"
                        % generated)
    if age_days > MAX_PLAN_AGE_DAYS and not force:
        raise PlanError(
            "plan is %.1f days old (generated %s). The fleet has likely "
            "changed. Re-run linux-audit, or pass --force to proceed anyway."
            % (age_days, generated))
    reject_ambiguous(plan)
    return plan


def reject_ambiguous(plan):
    """Refuse a plan where one approval could cover two different changes.

    Decisions are stored per (key, host), so both have to be unique.
    """
    hosts = set()
    for h in plan.get("hosts", []):
        host = str(h.get("host") or "")
        if not host or host.startswith("-"):
            raise PlanError("invalid host name %r in the plan" % host)
        if host in hosts:
            raise PlanError("host %r is in the plan more than once" % host)
        hosts.add(host)
        keys = set()
        for it in h.get("remediation", []):
            if it.get("key") in keys:
                raise PlanError("host %r has more than one item with key %r"
                                % (host, it.get("key")))
            keys.add(it.get("key"))


def plan_age_days(generated, now=None):
    """Age of the plan in days, or None if the timestamp is unparseable."""
    if not generated:
        return None
    try:
        ts = dt.datetime.fromisoformat(str(generated))
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=dt.timezone.utc)
    now = now or dt.datetime.now(dt.timezone.utc)
    return (now - ts).total_seconds() / 86400.0


# --------------------------------------------------------------------------
# Grouping: one decision per check across the fleet
# --------------------------------------------------------------------------

def group_items(plan):
    """Group remediation items by `key` and exact action across hosts.

    One approval covers one group, so every host in it gets the same change.

    Returns a list of group dicts sorted: executable first, non-disruptive
    first, then by check_id. Each group:
      {key, check_id, title, result, expected, disruptive, requires_reboot,
       caution, action, action_type, supported, hosts: [{host, item}]}
    """
    groups = {}
    for h in plan.get("hosts", []):
        for it in h.get("remediation", []):
            action = it.get("action") or {}
            atype = action.get("type")
            gid = (it["key"], json.dumps([action, it.get("expected")],
                                         sort_keys=True))
            g = groups.get(gid)
            if g is None:
                g = groups[gid] = {
                    "key": it["key"],
                    "check_id": it.get("check_id"),
                    "title": it.get("title"),
                    "result": it.get("result"),
                    "expected": it.get("expected"),
                    "disruptive": False,
                    "requires_reboot": bool(it.get("requires_reboot")),
                    "caution": it.get("caution"),
                    "action": action,
                    "action_type": atype,
                    "supported": atype in SUPPORTED,
                    "hosts": [],
                }
            g["disruptive"] = g["disruptive"] or bool(it.get("disruptive"))
            if it.get("caution") and not g["caution"]:
                g["caution"] = it.get("caution")
            g["hosts"].append({"host": h["host"], "item": it})
    return sorted(groups.values(),
                  key=lambda g: (not g["supported"], g["disruptive"],
                                 str(g["check_id"] or ""), g["key"]))


def shown(v):
    """Text from the plan or a host, made safe to print on a terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(v))


def describe_action(action):
    """The exact change, in the words of the command that will make it."""
    a = action or {}
    t = a.get("type")
    if t == "sshd_config":
        text = "sshd: %s %s" % (a.get("directive"), a.get("value"))
    elif t == "sysctl":
        text = "sysctl: %s = %s (persisted in %s)" % (
            a.get("key"), a.get("value"), SYSCTL_FILE)
    elif t == "login_defs":
        text = "%s: %s %s" % (LOGIN_DEFS, a.get("key"), a.get("value"))
    elif t == "file_mode":
        text = "chmod %s %s" % (a.get("mode"), a.get("path"))
        if a.get("owner") or a.get("group"):
            text += ", chown %s:%s" % (a.get("owner") or "",
                                       a.get("group") or "")
    else:
        text = str(t)
    return shown(text)


def parse_target(s):
    """'host', 'user@host', 'host:port', 'user@host:port' -> dict.

    Same rules as linux-audit's host list (IPv6-safe: only a trailing :digits
    is a port).
    """
    user = port = None
    t = s.strip()
    if "@" in t:
        user, t = t.split("@", 1)
    m = re.match(r"^(.*):(\d+)$", t)
    if m and m.group(1).count(":") == 0:
        t, port = m.group(1), m.group(2)
    return {"target": t.strip(), "user": user, "port": port}


# --------------------------------------------------------------------------
# Value comparison
# --------------------------------------------------------------------------

def norm(v):
    """Normalise for comparison. Never substring-test a status value."""
    return "" if v is None else str(v).strip().lower()


def octal_eq(a, b):
    try:
        return int(str(a), 8) == int(str(b), 8)
    except (TypeError, ValueError):
        return False


def item_paths(item):
    """Files an item touches (for backup bookkeeping)."""
    a = item.get("action") or {}
    t = a.get("type")
    if t == "sshd_config":
        return [SSHD_CONFIG]
    if t == "sysctl":
        return [SYSCTL_FILE]
    if t == "login_defs":
        return [LOGIN_DEFS]
    if t == "file_mode":
        return [a.get("path")]
    return []


def unsafe_reason(item):
    """Why an item cannot be safely interpolated into a remote shell.

    Returns None if the item is safe. Untrusted plan data never reaches the
    shell unvalidated.
    """
    a = item.get("action") or {}
    t = a.get("type")
    if t == "sshd_config":
        if not SAFE_KEY.match(str(a.get("directive") or "")):
            return "unsafe sshd directive %r" % a.get("directive")
        if not SAFE_VALUE.match(str(a.get("value") or "")):
            return "unsafe sshd value %r" % a.get("value")
    elif t == "sysctl":
        if not SAFE_KEY.match(str(a.get("key") or "")):
            return "unsafe sysctl key %r" % a.get("key")
        if not SAFE_VALUE.match(str(a.get("value") or "")):
            return "unsafe sysctl value %r" % a.get("value")
    elif t == "login_defs":
        if not SAFE_KEY.match(str(a.get("key") or "")):
            return "unsafe login.defs key %r" % a.get("key")
        if not SAFE_VALUE.match(str(a.get("value") or "")):
            return "unsafe login.defs value %r" % a.get("value")
    elif t == "file_mode":
        if not SAFE_PATH.match(str(a.get("path") or "")):
            return "unsafe path %r" % a.get("path")
        if not SAFE_MODE.match(str(a.get("mode") or "")):
            return "unsafe mode %r" % a.get("mode")
        for f in ("owner", "group"):
            if a.get(f) is not None and not SAFE_OWNER.match(str(a[f])):
                return "unsafe %s %r" % (f, a[f])
    return None


def compliant(item, current):
    """Is the host's current value already the desired state?"""
    if current is None or current == "":
        return False
    a = item.get("action") or {}
    if a.get("type") == "file_mode":
        parts = str(current).split()
        if len(parts) < 3:
            return False
        mode, owner, group = parts[0], parts[1], parts[2]
        if not octal_eq(mode, a.get("mode")):
            return False
        if a.get("owner") is not None and owner != a["owner"]:
            return False
        if a.get("group") is not None and group != a["group"]:
            return False
        return True
    return norm(current) == norm(item.get("expected"))


def matches_observed(item, current):
    return norm(current) == norm(item.get("observed"))


def classify(item, current):
    """'compliant' | 'as_planned' | 'drift' | 'unknown' for a current value."""
    if current is None or norm(current) == "":
        return "unknown"
    if compliant(item, current):
        return "compliant"
    if matches_observed(item, current):
        return "as_planned"
    return "drift"


# --------------------------------------------------------------------------
# Remote scripts: verification pass
# --------------------------------------------------------------------------

def sh_quote(s):
    return "'" + str(s).replace("'", "'\\''") + "'"


def build_verify_script(items):
    """One read-only round trip that reports current state for every item."""
    lines = [
        "export LC_ALL=C",
        "emit(){ printf '@@ITEM %s\\n' \"$1\"; }",
        "emit sshdT",
        "SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)",
        '"$SSHD" -T 2>/dev/null || true',
    ]
    for i, it in enumerate(items):
        a = it.get("action") or {}
        t = a.get("type")
        lines.append("emit %d" % i)
        if unsafe_reason(it):
            # Not even read: `sysctl -n key=value` writes. The item is refused
            # before the prompt.
            lines.append(":")
        elif t == "sshd_config":
            lines.append(":")  # value read from the sshdT section
        elif t == "sysctl":
            lines.append("sysctl -n %s 2>/dev/null || true"
                         % sh_quote(a.get("key")))
        elif t == "login_defs":
            # The key must reach awk as a STRING, not as source text: passed
            # via -v it can never be parsed as an awk identifier or code,
            # which also keeps this safe for not-yet-validated plan values.
            lines.append(
                "awk -v k=%s 'toupper($1)==k{v=$2} END{print v}' %s "
                "2>/dev/null || true"
                % (sh_quote(str(a.get("key", "")).upper()),
                   sh_quote(LOGIN_DEFS)))
        elif t == "file_mode":
            # -L: chmod follows a symlink, so the target's mode is what counts.
            lines.append("stat -L -c '%%a %%U %%G' %s 2>/dev/null || true"
                         % sh_quote(a.get("path")))
        else:
            lines.append(":")
    if any((it.get("action") or {}).get("type") == "sshd_config"
           for it in items):
        lines.append("emit sshdFILES")
        lines.extend(build_sshd_discovery_lines())
    lines.append("printf '@@END\\n'")
    return "\n".join(lines) + "\n"


def split_items(raw):
    """Parse @@ITEM-delimited output. Returns (sections, complete).

    Missing @@END means truncation: the caller must treat anything missing as
    unknown, never as compliant.
    """
    sections, cur, complete = {}, None, False
    for line in raw.splitlines():
        if line.startswith("@@ITEM "):
            cur = line[7:].strip()
            sections[cur] = []
        elif line.strip() == "@@END":
            complete = True
            cur = None
        elif cur is not None:
            sections[cur].append(line)
    return sections, complete


def parse_sshd_t(lines):
    """`sshd -T` output -> {directive_lower: value_string}."""
    out = {}
    for line in lines:
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            out[parts[0].lower()] = parts[1]
        elif len(parts) == 1 and parts[0]:
            out[parts[0].lower()] = ""
    return out


# --------------------------------------------------------------------------
# sshd_config Include topology
#
# sshd uses the FIRST obtained value for a keyword, and every mainstream
# distro ships `Include /etc/ssh/sshd_config.d/*.conf` at the TOP of
# sshd_config. A drop-in therefore beats the main file, and editing the main
# file alone silently changes nothing. We reproduce sshd's parse order here so
# the edit lands in the file that actually decides the value.
# --------------------------------------------------------------------------

def build_sshd_discovery_lines():
    """Shell that dumps sshd_config and every file its Include lines pull in.

    One level of Include expansion, which is what the distros ship. Contents
    are base64 so no config line can be mistaken for our own markers.
    """
    return [
        'lh_emit(){ [ -f "$1" ] || return 0; '
        "printf 'F %s ' \"$1\"; base64 \"$1\" | tr -d '\\n'; printf '\\n'; }",
        "lh_emit %s" % sh_quote(SSHD_CONFIG),
        "grep -iE '^[[:space:]]*Include[[:space:]]' %s 2>/dev/null | "
        "while read -r _kw rest; do for g in $rest; do "
        'case "$g" in /*) ;; *) g=%s/$g ;; esac; '
        'for f in $g; do lh_emit "$f"; done; done; done'
        % (sh_quote(SSHD_CONFIG), SSHD_DIR),
    ]


def parse_sshd_files(lines):
    """['F <path> <base64>', ...] -> {path: text}."""
    files = {}
    for ln in lines:
        if not ln.startswith("F "):
            continue
        path, _, b64 = ln[2:].partition(" ")
        try:
            files[path] = base64.b64decode(b64).decode("utf-8", "replace")
        except (ValueError, TypeError):
            continue
    return files


_SSHD_SEP = re.compile(r"[\s=]+")


def sshd_tokens(line):
    """'PermitRootLogin no' or 'PermitRootLogin=no' -> ('permitrootlogin', 'no').

    sshd accepts both separators; the old grep-based edit only matched
    whitespace and would append a dead duplicate line for the `=` form.
    """
    s = line.strip()
    if not s or s.startswith("#"):
        return None, None
    parts = _SSHD_SEP.split(s, 1)
    return parts[0].lower(), (parts[1].strip() if len(parts) > 1 else "")


def flatten_sshd_tree(files, main=SSHD_CONFIG, max_depth=5):
    """The ordered stream of directives sshd would parse.

    Each entry: {file, lineno, keyword, value, in_match}. Match state carries
    across an Include boundary, matching OpenSSH's real (surprising) behaviour.
    """
    out = []
    state = {"in_match": False}

    def walk(path, depth, stack):
        if depth > max_depth or path in stack or path not in files:
            return
        stack = stack | {path}
        for n, raw in enumerate(files[path].splitlines(), 1):
            kw, val = sshd_tokens(raw)
            if kw is None:
                continue
            if kw == "match":
                # `Match all` returns to the unconditional context.
                state["in_match"] = norm(val) != "all"
            entry = {"file": path, "lineno": n, "keyword": kw, "value": val,
                     "in_match": state["in_match"] and kw != "match"}
            out.append(entry)
            if kw == "include":
                for pat in val.split():
                    if not pat.startswith("/"):
                        pat = SSHD_DIR + "/" + pat
                    for f in sorted(files):
                        if f != path and fnmatch.fnmatch(f, pat):
                            walk(f, depth + 1, stack)
    walk(main, 0, frozenset())
    return out


def find_directive_sites(tree, directive):
    """Where a directive is set: the effective site, plus shadowed copies."""
    d = str(directive).lower()
    hits = [e for e in tree if e["keyword"] == d]
    plain = [e for e in hits if not e["in_match"]]
    return {"effective": plain[0] if plain else None,
            "shadowed": plain[1:],
            "conditional": [e for e in hits if e["in_match"]]}


def sshd_append_point(tree, main=SSHD_CONFIG):
    """Line to insert before so an appended directive never lands in a Match."""
    for e in tree:
        if e["file"] == main and e["keyword"] == "match":
            return e["lineno"]
    return None


def site_label(e):
    return "%s:%d" % (e["file"], e["lineno"])


def plan_sshd_edit(item, tree, fix_shadowed=False):
    """Decide which file:line an sshd item must change to take effect."""
    a = item.get("action") or {}
    d = str(a.get("directive"))
    sites = find_directive_sites(tree, d)
    eff = sites["effective"]
    targets = [(eff["file"], eff["lineno"])] if eff else []
    if eff and fix_shadowed:
        targets += [(e["file"], e["lineno"]) for e in sites["shadowed"]]
    return {"key": item.get("key"), "directive": d, "value": str(a.get("value")),
            "targets": targets,
            "insert_at": None if eff else sshd_append_point(tree),
            "file": eff["file"] if eff else SSHD_CONFIG,
            "shadowed": sites["shadowed"], "conditional": sites["conditional"]}


def sshd_target_note(item, tree, fix_shadowed=False):
    """One-line human summary of where the edit will land, for the prompt."""
    if not tree:
        return ""
    e = plan_sshd_edit(item, tree, fix_shadowed)
    if e["targets"]:
        where = site_label({"file": e["targets"][0][0],
                            "lineno": e["targets"][0][1]})
        note = "-> %s" % where
        if len(e["targets"]) > 1:
            note += " (+%d shadowed copies)" % (len(e["targets"]) - 1)
        elif e["shadowed"]:
            note += "  SHADOWS %s (left as-is; --fix-shadowed)" % \
                ", ".join(site_label(s) for s in e["shadowed"])
    else:
        note = "-> append to %s" % SSHD_CONFIG
    if e["conditional"]:
        note += "  [also set inside Match at %s]" % \
            ", ".join(site_label(c) for c in e["conditional"])
    return note


def current_from_sections(item, idx, sections, sshd_t):
    a = item.get("action") or {}
    if a.get("type") == "sshd_config":
        return sshd_t.get(str(a.get("directive", "")).lower())
    lines = [ln.strip() for ln in sections.get(str(idx), []) if ln.strip()]
    return lines[0] if lines else None


def verify_host(host_entry, items, cfg):
    """Run the verification pass on one host.

    Returns {"ok": bool, "error": str|None, "current": {key: value|None},
             "cls": {key: classification}}
    """
    res = run_one(parse_target(host_entry), build_verify_script(items), cfg)
    if not res.ok:
        return {"ok": False, "error": res.error, "current": {}, "cls": {}}
    sections, complete = split_items(res.stdout)
    sshd_t = parse_sshd_t(sections.get("sshdT", []))
    sshd_files = parse_sshd_files(sections.get("sshdFILES", [])) \
        if complete else {}
    tree = flatten_sshd_tree(sshd_files) if sshd_files else []
    current, cls = {}, {}
    for i, it in enumerate(items):
        cur = None
        if complete:
            cur = current_from_sections(it, i, sections, sshd_t)
        current[it["key"]] = cur
        cls[it["key"]] = classify(it, cur)
    return {"ok": True, "error": None, "current": current, "cls": cls,
            "sshd_files": sshd_files, "sshd_tree": tree}


# --------------------------------------------------------------------------
# Remote scripts: apply
# --------------------------------------------------------------------------

def probe_expr(item):
    """One-line shell expression printing the item's current value."""
    a = item.get("action") or {}
    t = a.get("type")
    if t == "sysctl":
        return "sysctl -n %s 2>/dev/null" % sh_quote(a.get("key"))
    if t == "login_defs":
        return ("awk 'toupper($1)==\"%s\"{v=$2} END{print v}' %s 2>/dev/null"
                % (str(a.get("key", "")).upper(), LOGIN_DEFS))
    if t == "file_mode":
        return "stat -L -c '%%a %%U %%G' %s 2>/dev/null" % sh_quote(a.get("path"))
    return ":"


def apply_cmds(item):
    """Shell commands that apply one item. Values are pre-validated."""
    a = item.get("action") or {}
    t = a.get("type")
    if t == "sysctl":
        key, val = a["key"], str(a["value"])
        key_esc = key.replace(".", "\\.")
        return [
            "mkdir -p /etc/sysctl.d",
            "touch %s" % SYSCTL_FILE,
            "if grep -qE '^[[:space:]]*%s[[:space:]]*=' %s; then"
            % (key_esc, SYSCTL_FILE),
            "  sed -ri 's|^[[:space:]]*%s[[:space:]]*=.*|%s = %s|' %s"
            % (key_esc, key, val, SYSCTL_FILE),
            "else",
            "  printf '%%s = %%s\\n' '%s' '%s' >> %s"
            % (key, val, SYSCTL_FILE),
            "fi",
            "sysctl -w '%s=%s' >/dev/null" % (key, val),
        ]
    if t == "login_defs":
        key, val = str(a["key"]).upper(), str(a["value"])
        return [
            "if grep -qE '^[[:space:]]*%s([[:space:]]|$)' %s; then"
            % (key, LOGIN_DEFS),
            "  sed -ri 's|^[[:space:]]*(%s)([[:space:]].*)?$|\\1\\t%s|' %s"
            % (key, val, LOGIN_DEFS),
            "else",
            "  printf '%%s\\t%%s\\n' '%s' '%s' >> %s" % (key, val, LOGIN_DEFS),
            "fi",
        ]
    if t == "file_mode":
        path = sh_quote(a["path"])
        cmds = ["chmod %s %s" % (str(a["mode"]), path)]
        if a.get("owner"):
            own = a["owner"] + ((":" + a["group"]) if a.get("group") else "")
            cmds.append("chown %s %s" % (own, path))
        elif a.get("group"):
            cmds.append("chgrp %s %s" % (a["group"], path))
        return cmds
    raise ValueError("no executor for action type %r" % t)


def build_apply_script(items):
    """One round trip applying every (non-sshd) item on a host.

    Per item the script emits PRIOR, RC and POST lines inside an @@ITEM block.
    The backups were already pulled by pull_backups().
    """
    out = ["export LC_ALL=C"]
    for i, it in enumerate(items):
        probe = probe_expr(it)
        out.append("echo '@@ITEM %d'" % i)
        out.append('echo "PRIOR $(%s)"' % probe)
        out.append("if ( set -e")
        out.extend("  " + c for c in apply_cmds(it))
        out.append(") >/dev/null 2>&1; then echo 'RC 0'; "
                   "else echo 'RC 1'; fi")
        out.append('echo "POST $(%s)"' % probe)
    out.append("printf '@@END\\n'")
    return "\n".join(out) + "\n"


def parse_apply_output(raw):
    """Parse apply/sshd script output -> ({tag: info}, complete)."""
    sections, complete = split_items(raw)
    out = {}
    for tag, lines in sections.items():
        info = {"extra": []}
        for ln in lines:
            for k in ("FILE", "MODE", "B64", "PRIOR", "RC", "POST",
                      "RESULT", "MISSING"):
                if ln.startswith(k + " ") or ln == k:
                    info[k.lower()] = ln[len(k) + 1:] if len(ln) > len(k) \
                        else ""
                    break
            else:
                info["extra"].append(ln)
        out[tag] = info
    return out, complete


def build_sshd_script(edits, token, watchdog):
    """Apply sshd_config edits under the full guard.

    `edits` come from plan_sshd_edit(), so each one names the exact file:line
    that decides the value -- which is often a drop-in in sshd_config.d, not
    the main config. Every file touched is backed up, and the watchdog
    restores all of them together.

    Sequence on the host: back up each file, arm the watchdog, rewrite the
    addressed lines, `sshd -t`, reload, dump `sshd -T` for the post-check. If
    the check or the reload fails, everything is restored right away.

    The flag file says who may act. Restoring and disarming both start with
    renaming it, so exactly one of them happens.
    """
    files = []
    for e in edits:
        for f, _ln in e["targets"]:
            if f not in files:
                files.append(f)
        if not e["targets"] and SSHD_CONFIG not in files:
            files.append(SSHD_CONFIG)
    bk = {f: "/root/.lh_%s.bk%d" % (token, i) for i, f in enumerate(files)}
    flag = "/root/.lh_%s.flag" % token
    wd = "/root/.lh_%s.wd.sh" % token
    err = "/root/.lh_%s.err" % token
    q = sh_quote

    out = ["export LC_ALL=C",
           "SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)",
           "echo '@@ITEM meta'"]
    for f in files:
        out.append("cp -p %s %s || { echo 'RESULT backup-fail'; "
                   "rm -f %s; printf '@@END\\n'; exit 0; }"
                   % (q(f), q(bk[f]), " ".join(q(b) for b in bk.values())))

    # Restores EVERY touched file, not just the main config.
    restore = ["cp -p %s %s" % (q(bk[f]), q(f)) for f in files]
    cleanup = "rm -f %s" % " ".join(
        q(p) for p in [flag, flag + ".fired", flag + ".done", wd]
        + list(bk.values()))

    out += ["touch %s" % flag, "cat > %s <<'LHWD'" % wd,
            "sleep %d" % watchdog,
            "if mv %s %s.fired 2>/dev/null; then" % (flag, flag)]
    out += ["  " + c for c in restore]
    out += ["  %s >/dev/null 2>&1" % RELOAD_SSHD,
            "fi",
            cleanup,
            "LHWD",
            "nohup bash %s >/dev/null 2>&1 &" % wd]

    # Back to the old state now, unless the watchdog got there first.
    out.append("undo(){ if mv %s %s.done 2>/dev/null; then" % (flag, flag))
    out += ["  " + c for c in restore]
    out.append("fi; }")

    for e in edits:
        line = "%s %s" % (e["directive"], e["value"])
        if e["targets"]:
            for f, ln in e["targets"]:
                out.append("sed -i '%ds|.*|%s|' %s" % (ln, line, q(f)))
        elif e["insert_at"]:
            # Never append past a Match block: it would become conditional.
            out.append("sed -i '%di %s' %s"
                       % (e["insert_at"], line, q(SSHD_CONFIG)))
        else:
            out.append("printf '\\n%%s\\n' '%s' >> %s" % (line, q(SSHD_CONFIG)))

    out += [
        'if ! "$SSHD" -t >%s 2>&1; then' % err,
        "  undo",
        "  echo 'RESULT syntax-fail'",
        "  cat %s; rm -f %s" % (err, err),
        "  printf '@@END\\n'; exit 0",
        "fi",
        "rm -f %s" % err,
        # sshd -T reads the files, so it cannot tell that the running daemon
        # kept its old settings. Only the exit status of the reload can.
        "if ! %s >/dev/null 2>&1; then" % RELOAD_SSHD,
        "  undo",
        "  %s >/dev/null 2>&1" % RELOAD_SSHD,
        "  echo 'RESULT reload-fail'",
        "  printf '@@END\\n'; exit 0",
        "fi",
        "echo 'RESULT reloaded'",
        "echo '@@ITEM sshdT'",
        '"$SSHD" -T 2>/dev/null || true',
        "printf '@@END\\n'",
    ]
    paths = {"flag": flag, "backups": list(bk.values()), "wd": wd,
             "files": files}
    return "\n".join(out) + "\n", paths


def build_sshd_confirm_script(paths):
    """Disarm the watchdog after a successful connectivity probe.

    Fails when the watchdog has already fired. Safe to repeat: a lost reply to
    the first attempt leaves the .done marker, which the watchdog removes.
    """
    flag = paths["flag"]
    return ("if mv %s %s.done 2>/dev/null || [ -e %s.done ]; then\n"
            "  rm -f %s\n"
            "else echo 'WATCHDOG-FIRED'; exit 3; fi\n"
            % (flag, flag, flag,
               " ".join(sh_quote(b) for b in paths["backups"])))


def clone_cfg(cfg, escalate=None):
    c = SSHConfig(user=cfg.user, port=cfg.port, identity=cfg.identity,
                  escalate=escalate or cfg.escalate,
                  host_key_checking=cfg.host_key_checking,
                  ssh_opts=list(cfg.ssh_opts),
                  connect_timeout=cfg.connect_timeout,
                  cmd_timeout=cfg.cmd_timeout)
    c.ssh_pass = cfg.ssh_pass
    c.sudo_pass = cfg.sudo_pass
    return c


def probe_login(host, cfg):
    """Can somebody still log in? Always a new connection.

    With ControlMaster in ~/.ssh/config, ssh would reuse the open one, which
    works no matter what sshd now accepts. ssh takes the first value it gets.
    """
    c = clone_cfg(cfg, escalate="none")
    c.ssh_opts = ["ControlMaster=no", "ControlPath=none"] + c.ssh_opts
    return run_one(parse_target(host), "true", c)


# --------------------------------------------------------------------------
# Local backups + manifest (the thing --rollback restores from)
# --------------------------------------------------------------------------

def _san(path):
    return str(path).strip("/").replace("/", "__") or "root"


class BackupStore:
    """Per-run local backup directory: backups/<run-id>/ + manifest.json."""

    def __init__(self, root, run_id, plan_meta=None):
        self.dir = os.path.join(root, run_id)
        self.manifest = {
            "run_id": run_id,
            "generated": dt.datetime.now(
                dt.timezone.utc).isoformat(timespec="seconds"),
            "generator": {"tool": "linux-harden", "version": __version__,
                          "build": BUILD},
            "plan": plan_meta or {},
            "hosts": {},
        }
        self._lock = threading.Lock()
        self._seen = set()

    def _add(self, host, kind, name, entry):
        """Record an entry and put the manifest on disk.

        Only the first state of a thing counts. A later one already contains
        this run's own changes.
        """
        with self._lock:
            if (host, kind, name) in self._seen:
                return
            self._entries(host).append(entry)
            self._save()
            self._seen.add((host, kind, name))

    def _entries(self, host):
        return self.manifest["hosts"].setdefault(host, [])

    def add_file(self, host, path, b64, mode, sshd=False):
        """Store a pre-change file backup pulled from the host."""
        if b64 is None or b64 == "-":
            return None
        try:
            blob = base64.b64decode(b64)
        except (ValueError, TypeError):
            return None
        rel = os.path.join(_san(host), _san(path))
        if (host, "file", path) in self._seen:
            return rel
        full = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(blob)
        entry = {"type": "file", "path": path, "local": rel,
                 "mode": mode if mode and mode != "-" else None}
        if sshd:
            entry["sshd"] = True
        self._add(host, "file", path, entry)
        return rel

    def add_absent(self, host, path):
        """Record that a file did NOT exist before the run.

        Without this, rolling back a sysctl item restores the runtime value
        but leaves /etc/sysctl.d/60-linux-harden.conf behind, so the hardened
        value silently returns on the next reboot.
        """
        self._add(host, "file", path, {"type": "absent_file", "path": path})

    def add_stat(self, host, path, prior):
        self._add(host, "stat", path,
                  {"type": "file_mode", "path": path, "prior": prior})

    def add_sysctl(self, host, key, prior):
        self._add(host, "sysctl", key,
                  {"type": "sysctl", "key": key, "prior": prior})

    def save(self):
        with self._lock:
            return self._save()

    def _save(self):
        """Replace the manifest in one step, so that it is always readable."""
        os.makedirs(self.dir, exist_ok=True)
        path = os.path.join(self.dir, "manifest.json")
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            json.dump(self.manifest, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(path + ".tmp", path)
        return path


def build_backup_script(wants):
    """Read-only script that prints the state named by `wants`.

    wants: [("file", path) | ("stat", path) | ("sysctl", key), ...]
    """
    out = ["export LC_ALL=C"]
    for i, (kind, name) in enumerate(wants):
        q = sh_quote(name)
        out.append("echo '@@ITEM %d'" % i)
        if kind == "file":
            out.append(
                "if [ -f %s ]; then "
                "echo \"MODE $(stat -L -c '%%a:%%U:%%G' %s 2>/dev/null)\"; "
                "printf 'B64 '; base64 %s | tr -d '\\n'; printf '\\n'; "
                "[ -r %s ] && echo 'RC 0'; "
                "elif [ ! -e %s ] && [ ! -L %s ]; then echo 'MISSING 1'; fi"
                % (q, q, q, q, q, q))
        elif kind == "stat":
            out.append("echo \"PRIOR $(stat -L -c '%%a %%U %%G' %s "
                       "2>/dev/null)\"" % q)
        else:
            out.append('echo "PRIOR $(sysctl -n %s 2>/dev/null)"' % q)
    out.append("printf '@@END\\n'")
    return "\n".join(out) + "\n"


def pull_backups(host, wants, cfg, store, sshd=False):
    """Copy the current state to this machine, before anything is changed.

    Returns (error, files): files is {path: text}. With an error the caller
    must not touch the host, because the change could not be rolled back.
    """
    wants = sorted(set(wants))
    res = run_one(parse_target(host), build_backup_script(wants), cfg)
    if not res.ok:
        return "connection failed: %s" % res.error, {}
    info, complete = parse_apply_output(res.stdout)
    if not complete:
        return "output truncated", {}
    files = {}
    try:
        for i, (kind, name) in enumerate(wants):
            sec = info.get(str(i), {})
            if kind == "file" and sec.get("missing") == "1":
                store.add_absent(host, name)
            elif kind == "file":
                if sec.get("rc") != "0" or not store.add_file(
                        host, name, sec.get("b64"), sec.get("mode"), sshd):
                    return "could not read %s" % name, {}
                files[name] = base64.b64decode(sec["b64"]).decode(
                    "utf-8", "replace")
            elif not sec.get("prior"):
                return "could not read %s" % name, {}
            elif kind == "stat":
                store.add_stat(host, name, sec["prior"])
            else:
                store.add_sysctl(host, name, sec["prior"])
    except OSError as e:
        return "cannot write the local backup: %s" % e, {}
    return None, files


# --------------------------------------------------------------------------
# Interactive approval (per check, fleet-wide, per-host opt-out)
# --------------------------------------------------------------------------

def eligibility(group, fleet_state):
    """Sort a group's hosts into candidate/drift/auto-status buckets.

    Returns (candidates, drifted, auto) where auto is {host: (status, detail)}
    for hosts that never reach the prompt.
    """
    candidates, drifted, auto = [], [], {}
    for gh in group["hosts"]:
        host, item = gh["host"], gh["item"]
        st = fleet_state.get(host)
        if st is None or not st.get("ok"):
            continue  # host-level failure, reported elsewhere
        reason = unsafe_reason(item)
        if reason:
            auto[host] = (S_FAILED, "refused: " + reason)
            continue
        cls = st["cls"].get(group["key"], "unknown")
        cur = st["current"].get(group["key"])
        if cls == "compliant":
            auto[host] = (S_COMPLIANT, "current value %r" % cur)
        elif cls == "unknown":
            auto[host] = (S_UNVERIFIED,
                          "current state could not be read; not touching it")
        elif cls == "drift":
            drifted.append((host, cur))
        else:
            candidates.append((host, cur))
    return candidates, drifted, auto


def approve(groups, fleet_state, input_fn=input, echo=print,
            pw_login=False, fix_shadowed=False):
    """Walk supported groups; return (approved, auto, quit_early).

    approved: {key: set(hosts)} the operator said yes to.
    auto:     {(key, host): (status, detail)} decided without a prompt.
    """
    approved, auto = {}, {}
    quit_early = False
    supported = [g for g in groups if g["supported"]]
    total = len(supported)

    for n, g in enumerate(supported, 1):
        candidates, drifted, auto_hosts = eligibility(g, fleet_state)
        for host, (st, detail) in auto_hosts.items():
            auto[(g["key"], host)] = (st, detail)
        if quit_early or (not candidates and not drifted):
            continue

        echo("")
        echo("[%d/%d] %s  %s" % (n, total, shown(g["check_id"] or "-"),
                                 shown(g["title"])))
        echo("      key: %s   action: %s   expected: %s%s"
             % (shown(g["key"]), g["action_type"], shown(g["expected"]),
                "   DISRUPTIVE" if g["disruptive"] else ""))
        echo("      change: %s" % describe_action(g["action"]))
        if g["caution"]:
            echo("      CAUTION: %s" % shown(g["caution"]))
        if pw_login and g["action_type"] == "sshd_config" and \
                str((g["hosts"][0]["item"].get("action") or {})
                    .get("directive", "")).lower() in PW_LOCKOUT:
            echo("      WARNING: you are logged in with a password. This "
                 "directive governs password logins, so the connectivity "
                 "probe will fail and the watchdog will revert it. Use key "
                 "auth for this check.")
        for host, cur in candidates:
            note = ""
            if g["action_type"] == "sshd_config":
                st = fleet_state.get(host) or {}
                item = _item_for(g, host)
                if item is not None:
                    note = "  " + sshd_target_note(
                        item, st.get("sshd_tree"), fix_shadowed)
            echo("        %-40s observed: %s%s"
                 % (shown(host), shown(cur), note))
        for host, cur in drifted:
            echo("        %-40s DRIFTED: now %r (audit saw something else)"
                 % (host, cur))
        for host, (st, detail) in sorted(auto_hosts.items()):
            echo("        %-40s %s (%s)" % (host, st, detail))

        ans = norm(input_fn(
            "  Apply to %d host(s)? [y]es / [N]o / [s]elect hosts / [q]uit: "
            % (len(candidates) + len(drifted))))
        if ans == "q":
            quit_early = True
            continue
        if ans not in ("y", "yes", "s"):
            continue
        if g["disruptive"]:
            typed = input_fn(
                "  This item is DISRUPTIVE. Type APPLY to confirm: ")
            if typed.strip() != "APPLY":
                echo("  Not confirmed; skipping this check.")
                continue

        chosen = set()
        if ans in ("y", "yes"):
            chosen.update(h for h, _ in candidates)
        else:  # select
            for host, cur in candidates:
                a2 = norm(input_fn("    %s (observed %s)? [y/N]: "
                                   % (host, shown(cur))))
                if a2 in ("y", "yes"):
                    chosen.add(host)
        # drift is always confirmed per host, even after a fleet-wide yes
        for host, cur in drifted:
            a2 = norm(input_fn(
                "    %s DRIFTED (now %r, audit observed %r). Apply anyway? "
                "[y/N]: " % (host, cur,
                             _observed_for(g, host))))
            if a2 in ("y", "yes"):
                chosen.add(host)
        if chosen:
            # The same key can have several groups, one per distinct action.
            approved.setdefault(g["key"], set()).update(chosen)

    return approved, auto, quit_early


def _item_for(group, host):
    for gh in group["hosts"]:
        if gh["host"] == host:
            return gh["item"]
    return None


def _observed_for(group, host):
    it = _item_for(group, host)
    return it.get("observed") if it else None


# --------------------------------------------------------------------------
# Apply pass
# --------------------------------------------------------------------------

def apply_host(host, items, cfg, store, watchdog, sshd_tree=None,
               fix_shadowed=False):
    """Apply approved items on one host. Returns {key: (status, detail,
    prior, post)}. Never raises for host-level problems."""
    outcome = {}
    todo = []
    for it in items:
        # Checked before the prompt too. This is the last stop before a root
        # shell, so it does not rely on that.
        reason = unsafe_reason(it)
        if reason:
            outcome[it["key"]] = (S_FAILED, "refused: " + reason, None, None)
        else:
            todo.append(it)
    plain = [it for it in todo
             if (it.get("action") or {}).get("type") != "sshd_config"]
    sshd = [it for it in todo
            if (it.get("action") or {}).get("type") == "sshd_config"]

    if plain:
        outcome.update(apply_plain(host, plain, cfg, store))
    if sshd:
        outcome.update(apply_sshd(host, sshd, cfg, store, watchdog,
                                  sshd_tree, fix_shadowed))
    return outcome


def apply_plain(host, items, cfg, store):
    """Back up, then apply everything that is not sshd, in one round trip."""
    outcome = {}
    wants = []
    for it in items:
        a = it.get("action") or {}
        if a.get("type") == "file_mode":
            wants.append(("stat", a["path"]))
        else:
            wants.append(("file", item_paths(it)[0]))
        if a.get("type") == "sysctl":
            wants.append(("sysctl", a["key"]))
    error, _files = pull_backups(host, wants, cfg, store)
    if error:
        for it in items:
            outcome[it["key"]] = (S_FAILED, "backup failed, host not changed: "
                                  + error, None, None)
        return outcome

    res = run_one(parse_target(host), build_apply_script(items), cfg)
    info, complete = parse_apply_output(res.stdout)
    for i, it in enumerate(items):
        sec = info.get(str(i), {})
        prior, post = sec.get("prior"), sec.get("post")
        if not res.ok or not complete:
            outcome[it["key"]] = (
                S_FAILED, "apply did not finish (%s); state unknown. Verify "
                "this host or restore it with --rollback"
                % (res.error or "output truncated"), prior, post)
        elif sec.get("rc") != "0":
            outcome[it["key"]] = (S_FAILED, "apply command failed",
                                  prior, post)
        elif compliant(it, post):
            outcome[it["key"]] = (S_APPLIED, None, prior, post)
        else:
            outcome[it["key"]] = (
                S_FAILED, "post-check mismatch: value is %r after "
                "apply" % post, prior, post)
    return outcome


def stale_sshd_target(edits, files):
    """An edit whose line no longer holds its directive, or None.

    Line numbers come from the verification pass, and the operator may have
    taken a while to answer the prompts.
    """
    for e in edits:
        for path, lineno in e["targets"]:
            lines = files.get(path, "").splitlines()
            if lineno > len(lines) or \
                    sshd_tokens(lines[lineno - 1])[0] != e["directive"].lower():
                return "%s:%d" % (path, lineno)
    return None


def apply_sshd(host, items, cfg, store, watchdog, tree=None,
               fix_shadowed=False):
    """The guarded sshd path: edit the deciding file, sshd -t, watchdog,
    reload, probe with a FRESH session, then disarm. See build_sshd_script()."""
    outcome = {}
    if not tree:
        # Without the Include topology we cannot know which file decides the
        # value. Appending to the main config is exactly the mistake that
        # leaves root logins enabled. Refuse rather than guess.
        for it in items:
            outcome[it["key"]] = (
                S_FAILED, "could not read the sshd_config Include topology on "
                "this host; refusing to guess which file sets the directive",
                None, None)
        return outcome

    edits = [plan_sshd_edit(it, tree, fix_shadowed) for it in items]
    by_key = {e["key"]: e for e in edits}
    token = base64.urlsafe_b64encode(os.urandom(6)).decode().rstrip("=")
    script, paths = build_sshd_script(edits, token, watchdog)

    error, files = pull_backups(
        host, [("file", p) for p in paths["files"]], cfg, store, sshd=True)
    if not error:
        moved = stale_sshd_target(edits, files)
        if moved:
            error = "%s changed since it was verified; run again" % moved
    if error:
        for it in items:
            outcome[it["key"]] = (S_FAILED, "host not changed: " + error,
                                  None, None)
        return outcome

    res = run_one(parse_target(host), script, cfg)
    if not res.ok:
        for it in items:
            outcome[it["key"]] = (
                S_FAILED, "sshd apply did not finish: %s. If the change was "
                "made, the watchdog on the host restores the previous config "
                "within %ds; verify the host" % (res.error, watchdog),
                None, None)
        return outcome

    info, complete = parse_apply_output(res.stdout)
    meta = info.get("meta", {})

    if meta.get("result") == "syntax-fail":
        detail = "sshd -t rejected the new config; original restored. %s" \
            % " ".join(meta.get("extra", []))[:300]
        for it in items:
            outcome[it["key"]] = (S_FAILED, detail.strip(), None, None)
        return outcome
    if meta.get("result") in ("reload-fail", "backup-fail"):
        detail = "sshd could not be reloaded; original restored" \
            if meta["result"] == "reload-fail" else \
            "could not back up the sshd config on the host; nothing changed"
        for it in items:
            outcome[it["key"]] = (S_FAILED, detail, None, None)
        return outcome
    if meta.get("result") != "reloaded" or not complete:
        for it in items:
            outcome[it["key"]] = (
                S_FAILED, "unexpected sshd apply output; verify host "
                "manually (watchdog will restore in %ds if reload happened)"
                % watchdog, None, None)
        return outcome

    sshd_t = parse_sshd_t(info.get("sshdT", {}).get("extra", []))

    # The probe MUST be a fresh session; the session that made the change
    # proves nothing about whether new logins still work.
    probe = probe_login(host, cfg)
    if probe.ok:
        # Disarming is not optional: if it fails the watchdog reverts
        # everything a minute from now, so a silent failure here would make
        # the report lie. Retry once, then wait it out and report the truth.
        disarm = run_one(parse_target(host), build_sshd_confirm_script(paths),
                         cfg)
        if not disarm.ok:
            disarm = run_one(parse_target(host),
                             build_sshd_confirm_script(paths), cfg)
        if not disarm.ok:
            fired = "WATCHDOG-FIRED" in disarm.stdout
            why = "it had already fired" if fired else disarm.error
            wait = 5 if fired else watchdog + 15
            say("  !! %s: could not disarm the sshd watchdog (%s). Waiting "
                "%ds for it to restore the previous config..."
                % (host, why, wait))
            time.sleep(wait)
            for it in items:
                outcome[it["key"]] = (
                    S_REVERTED, "changes verified but the watchdog could not "
                    "be disarmed (%s); it restored the previous config. The "
                    "host is as it was." % why,
                    it.get("observed"), it.get("observed"))
            return outcome

        for it in items:
            e = by_key.get(it["key"], {})
            d = str((it.get("action") or {}).get("directive", "")).lower()
            post = sshd_t.get(d)
            where = "%s:%d" % e["targets"][0] if e.get("targets") \
                else "appended to %s" % SSHD_CONFIG
            if norm(post) == norm(it.get("expected")):
                detail = "edited %s" % where
                if e.get("shadowed") and not fix_shadowed:
                    detail += ("; NOTE: %s still set%s at %s — now dead, but "
                               "will take effect again if the file above is "
                               "removed. Re-run with --fix-shadowed."
                               % (e["directive"],
                                  "" if len(e["shadowed"]) == 1 else "",
                                  ", ".join(site_label(x)
                                            for x in e["shadowed"])))
                if e.get("conditional"):
                    detail += ("; also set inside a Match block at %s, which "
                               "still applies to those sessions"
                               % ", ".join(site_label(x)
                                           for x in e["conditional"]))
                outcome[it["key"]] = (S_APPLIED, detail, it.get("observed"),
                                      post)
            else:
                outcome[it["key"]] = (
                    S_FAILED, "edited %s and reloaded, but the effective "
                    "value is %r. Another file earlier in the parse order "
                    "still wins; re-run the audit and check the Include "
                    "layout." % (where, post), it.get("observed"), post)
        return outcome

    # Probe failed: wait for the on-host watchdog to restore, then re-probe.
    say("  !! %s: connectivity probe FAILED after sshd reload. Waiting %ds "
        "for the on-host watchdog to restore the previous config..."
        % (host, watchdog + 15))
    time.sleep(watchdog + 15)
    probe2 = probe_login(host, cfg)
    if probe2.ok:
        detail = ("connectivity probe failed after reload; watchdog restored "
                  "the previous config (probe error: %s)" % probe.error)
        for it in items:
            outcome[it["key"]] = (S_REVERTED, detail, it.get("observed"),
                                  it.get("observed"))
    else:
        for it in items:
            outcome[it["key"]] = (
                S_FAILED, "HOST DID NOT COME BACK after sshd change "
                "(probe: %s). Investigate immediately — console access may "
                "be required." % probe2.error, it.get("observed"), None)
    return outcome


def collect_records(plan, groups, fleet_state, approved, auto, outcomes):
    """Build the final per-item records from plan + decisions + outcomes."""
    records = []
    for h in plan.get("hosts", []):
        host = h["host"]
        st = fleet_state.get(host)
        host_ok = bool(st and st.get("ok"))
        for it in h.get("remediation", []):
            a = it.get("action") or {}
            atype = a.get("type")
            rec = {
                "host": host, "key": it["key"],
                "check_id": it.get("check_id"), "title": it.get("title"),
                "action_type": atype,
                "disruptive": bool(it.get("disruptive")),
                "status": None, "detail": None,
                "prior": None, "post": None,
            }
            if atype == "manual":
                rec["status"] = S_MANUAL
                rec["detail"] = a.get("note") or it.get("caution")
            elif atype not in SUPPORTED:
                rec["status"] = S_UNSUPPORTED
                rec["detail"] = ("action type %r is not executed by "
                                 "linux-harden %s" % (atype, __version__))
            elif not host_ok:
                rec["status"] = S_FAILED
                rec["detail"] = "host unreachable during verification: %s" \
                    % (st["error"] if st else "not verified")
            elif (it["key"], host) in auto:
                rec["status"], rec["detail"] = auto[(it["key"], host)]
                if rec["status"] == S_COMPLIANT:
                    rec["prior"] = rec["post"] = \
                        st["current"].get(it["key"])
            elif host in approved.get(it["key"], ()):
                o = outcomes.get(host, {}).get(it["key"])
                if o is None:
                    rec["status"], rec["detail"] = S_SKIPPED, \
                        "approved but not executed"
                else:
                    rec["status"], rec["detail"], rec["prior"], \
                        rec["post"] = o
            else:
                cls = st["cls"].get(it["key"], "unknown")
                rec["status"] = S_DRIFT if cls == "drift" else S_SKIPPED
                rec["detail"] = "not approved by operator"
                rec["prior"] = st["current"].get(it["key"])
            records.append(rec)
    return records


# --------------------------------------------------------------------------
# Rollback
# --------------------------------------------------------------------------

def list_runs(root):
    if not os.path.isdir(root):
        return []
    return sorted(d for d in os.listdir(root)
                  if os.path.isfile(os.path.join(root, d, "manifest.json")))


def load_manifest(root, run_id=None):
    runs = list_runs(root)
    if not runs:
        raise PlanError("no backup runs found under %s" % root)
    if run_id in (None, "", "latest"):
        run_id = runs[-1]
    if run_id not in runs:
        raise PlanError("run %r not found; available: %s"
                        % (run_id, ", ".join(runs)))
    path = os.path.join(root, run_id, "manifest.json")
    with open(path, encoding="utf-8") as fh:
        return run_id, json.load(fh)


def _restore_mode(parts, path):
    """Shell lines that restore [mode, owner, group] on an already quoted path."""
    if len(parts) != 3 or not SAFE_MODE.match(parts[0]) or \
            not all(SAFE_OWNER.match(p.lower()) for p in parts[1:]):
        return ["rb_fail=1"]
    cmds = "chmod %s %s && chown %s:%s %s" % (
        parts[0], path, parts[1], parts[2], path)
    if parts[0] == "777":
        # Before 1.2.0 a symlink's own mode was recorded, and chmod would put
        # it on the file behind the link.
        cmds = "[ -L %s ] || { %s; }" % (path, cmds)
    return ["{ %s; } || rb_fail=1" % cmds]


def build_rollback_script(entries, backup_dir, run_id, host):
    """Restore a host from manifest entries. Returns (script, touched_sshd)."""
    lines = ["export LC_ALL=C", "rb_fail=0"]
    touched_sshd = False
    seen = set()
    for e in entries:
        kind = e["type"]
        name = e.get("key") if kind == "sysctl" else e.get("path")
        # The first entry is the state before the run. Manifests written before
        # 1.2.0 can hold a second one for the same file.
        ident = ("file" if kind == "absent_file" else kind, name)
        if ident in seen:
            continue
        seen.add(ident)
        ok = SAFE_KEY if kind == "sysctl" else SAFE_PATH
        if not ok.match(name or ""):
            lines.append("rb_fail=1")
            continue
        path = sh_quote(name)
        if kind == "file":
            local = os.path.join(backup_dir, run_id, e["local"])
            with open(local, "rb") as fh:
                b64 = base64.b64encode(fh.read()).decode()
            lines.append("printf '%%s' '%s' | base64 -d > %s || rb_fail=1"
                         % (b64, path))
            if e.get("mode"):
                lines += _restore_mode(str(e["mode"]).split(":"), path)
            if e.get("sshd") or name.startswith(SSHD_DIR + "/"):
                touched_sshd = True
        elif kind == "file_mode":
            lines += _restore_mode(str(e.get("prior", "")).split(), path)
        elif kind == "absent_file":
            lines.append("rm -f %s || rb_fail=1" % path)
        elif kind == "sysctl":
            prior = str(e.get("prior") or "")
            # Values such as kernel.printk hold several numbers.
            if not re.match(r"^[A-Za-z0-9_.:@/,\- \t]+\Z", prior):
                lines.append("rb_fail=1")
                continue
            lines.append("sysctl -w %s >/dev/null || rb_fail=1"
                         % sh_quote("%s=%s" % (name, prior)))
    if touched_sshd:
        lines += [
            "SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)",
            'if "$SSHD" -t 2>/dev/null; then %s >/dev/null 2>&1 || '
            "{ echo 'SSHD-RELOAD-FAILED'; rb_fail=1; }; "
            "else echo 'RESTORED-CONFIG-INVALID'; rb_fail=1; fi"
            % RELOAD_SSHD,
        ]
    lines.append("[ $rb_fail -eq 0 ] && echo 'ROLLBACK-OK' "
                 "|| echo 'ROLLBACK-PARTIAL'")
    return "\n".join(lines) + "\n", touched_sshd


# --------------------------------------------------------------------------
# Outputs: results.json (structure) + xlsx (prose). Both derive from the
# same records; neither is generated from the other.
# --------------------------------------------------------------------------

def summarize(records, fleet_state):
    counts = {s: 0 for s in BAD_FIRST}
    for r in records:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    hosts_ok = sum(1 for st in fleet_state.values() if st.get("ok"))
    hosts_failed = sum(1 for st in fleet_state.values() if not st.get("ok"))
    return {
        "hosts_verified": hosts_ok,
        "hosts_unreachable": hosts_failed,
        "items_applied": counts[S_APPLIED],
        "items_already_compliant": counts[S_COMPLIANT],
        "items_skipped": counts[S_SKIPPED] + counts[S_DRIFT]
        + counts[S_UNVERIFIED],
        "items_failed": counts[S_FAILED],
        "items_reverted": counts[S_REVERTED],
        "items_manual": counts[S_MANUAL],
        "items_unsupported": counts[S_UNSUPPORTED],
        "by_status": counts,
    }


def build_results(plan, records, fleet_state, run_id, mode):
    hosts = []
    for h in plan.get("hosts", []):
        host = h["host"]
        st = fleet_state.get(host)
        hosts.append({
            "host": host,
            "reachable": bool(st.get("ok")) if st is not None else None,
            "error": st.get("error") if st else None,
            "items": [{k: v for k, v in r.items() if k != "host"}
                      for r in records if r["host"] == host],
        })
    return {
        "schema": RESULT_SCHEMA,
        "schema_version": RESULT_SCHEMA_VERSION,
        "generated": dt.datetime.now(
            dt.timezone.utc).isoformat(timespec="seconds"),
        "generator": {"tool": "linux-harden", "version": __version__,
                      "build": BUILD},
        "run_id": run_id,
        "mode": mode,
        "plan": {"generated": plan.get("generated"),
                 "generator": plan.get("generator")},
        "summary": summarize(records, fleet_state),
        "hosts": hosts,
        "unreachable_at_audit": plan.get("unreachable", []),
    }


def write_results(path, results):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)
    return path


# Palette shared with the linux-audit report so artifacts agree.
NAVY = "1F3864"
HIGH = "C00000"
MED = "ED7D31"
LOW = "FFC000"
PASSG = "70AD47"
RULE = "D9D9D9"
PALE = "E2EFDA"

STATUS_FILL = {
    S_APPLIED: (PASSG, "FFFFFF"),
    S_COMPLIANT: (PALE, "000000"),
    S_FAILED: (HIGH, "FFFFFF"),
    S_REVERTED: (HIGH, "FFFFFF"),
    S_DRIFT: (LOW, "000000"),
    S_UNVERIFIED: (LOW, "000000"),
    S_SKIPPED: (RULE, "000000"),
    S_MANUAL: (MED, "FFFFFF"),
    S_UNSUPPORTED: (MED, "FFFFFF"),
}


def write_report(path, plan, records, fleet_state, run_id, mode):
    """Excel report: prose for humans. Bad news first."""
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from xlsx_safe import guard, safe_sheet_name, sweep, verify

    wb = Workbook()
    wb.remove(wb.active)
    used = set()
    thin = Side(style="thin", color=RULE)
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    def add_sheet(title, headers, rows, widths, style_cb=None):
        ws = wb.create_sheet(safe_sheet_name(title, used))
        ws.sheet_view.showGridLines = False
        for c, h in enumerate(headers, 1):
            cell = ws.cell(row=1, column=c, value=h)
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor=NAVY)
            cell.border = border
        for r, row in enumerate(rows, 2):
            for c, v in enumerate(row, 1):
                cell = ws.cell(row=r, column=c, value=v)
                guard(cell)
                cell.border = border
                cell.alignment = Alignment(vertical="top", wrap_text=True)
                if style_cb:
                    style_cb(cell, headers[c - 1], row)
        for c, w in enumerate(widths, 1):
            ws.column_dimensions[chr(64 + c) if c <= 26 else "A"].width = w
        if rows:
            ws.freeze_panes = "A2"
            ws.auto_filter.ref = "A1:%s%d" % (chr(64 + len(headers)),
                                              len(rows) + 1)
        return ws

    summary = summarize(records, fleet_state)
    about_rows = [
        ("Tool", "linux-harden %s" % __version__),
        ("Script build", BUILD),
        ("Run id", run_id),
        ("Mode", mode),
        ("Generated", dt.datetime.now(
            dt.timezone.utc).isoformat(timespec="seconds")),
        ("Plan generated", str(plan.get("generated"))),
        ("Plan generator", json.dumps(plan.get("generator"))),
        ("", ""),
        ("Items applied", summary["items_applied"]),
        ("Already compliant", summary["items_already_compliant"]),
        ("Skipped (operator / drift / unverified)",
         summary["items_skipped"]),
        ("Failed", summary["items_failed"]),
        ("Reverted (sshd guard)", summary["items_reverted"]),
        ("Manual (needs a human)", summary["items_manual"]),
        ("Unsupported action types", summary["items_unsupported"]),
        ("", ""),
        ("Sheets", "Summary: one row per host. Results: one row per "
         "remediation item, worst first. Errors: hosts that could not "
         "be reached."),
        ("Caveat", "Statuses describe what THIS run did. 'applied' means "
         "the post-check read back the expected value. Re-run linux-audit "
         "for an independent view."),
    ]
    add_sheet("About", ["Field", "Value"], about_rows, [34, 90])

    order = {s: i for i, s in enumerate(BAD_FIRST)}
    host_rows = []
    for h in plan.get("hosts", []):
        host = h["host"]
        st = fleet_state.get(host) or {}
        cnt = {}
        for r in records:
            if r["host"] == host:
                cnt[r["status"]] = cnt.get(r["status"], 0) + 1
        host_rows.append((
            host, "yes" if st.get("ok") else "NO",
            cnt.get(S_APPLIED, 0), cnt.get(S_COMPLIANT, 0),
            cnt.get(S_SKIPPED, 0) + cnt.get(S_DRIFT, 0)
            + cnt.get(S_UNVERIFIED, 0),
            cnt.get(S_FAILED, 0), cnt.get(S_REVERTED, 0),
            cnt.get(S_MANUAL, 0), cnt.get(S_UNSUPPORTED, 0)))

    def host_style(cell, header, row):
        if header == "Reachable" and row[1] == "NO":
            cell.fill = PatternFill("solid", fgColor=HIGH)
            cell.font = Font(color="FFFFFF")
        if header in ("Failed", "Reverted") and isinstance(cell.value, int) \
                and cell.value > 0:
            cell.fill = PatternFill("solid", fgColor=HIGH)
            cell.font = Font(color="FFFFFF")

    add_sheet("Summary",
              ["Host", "Reachable", "Applied", "Compliant", "Skipped",
               "Failed", "Reverted", "Manual", "Unsupported"],
              host_rows, [34, 10, 9, 10, 9, 8, 9, 8, 12], host_style)

    res_rows = [
        (r["host"], r["check_id"], r["key"], r["title"], r["action_type"],
         "yes" if r["disruptive"] else "no", r["status"],
         "" if r["prior"] is None else str(r["prior"]),
         "" if r["post"] is None else str(r["post"]), r["detail"] or "")
        for r in sorted(records,
                        key=lambda r: (order.get(r["status"], 99),
                                       r["host"], str(r["check_id"])))
    ]

    def res_style(cell, header, row):
        if header == "Status":
            fill, font = STATUS_FILL.get(row[6], (RULE, "000000"))
            cell.fill = PatternFill("solid", fgColor=fill)
            cell.font = Font(color=font)

    add_sheet("Results",
              ["Host", "Check", "Key", "Title", "Action", "Disruptive",
               "Status", "Prior", "Post", "Detail"],
              res_rows, [26, 8, 26, 36, 12, 10, 18, 16, 16, 60], res_style)

    err_rows = [(h, (fleet_state.get(h) or {}).get("error") or "")
                for h in fleet_state if not fleet_state[h].get("ok")]
    err_rows += [(u.get("host"), "unreachable at audit time: %s"
                  % u.get("error")) for u in plan.get("unreachable", [])]
    add_sheet("Errors", ["Host", "Error"], err_rows, [34, 90])

    sweep(wb)
    wb.save(path)
    hits = verify(path)
    if hits:
        say("WARNING: formula cells survived in %s: %r" % (path, hits))
    return path


# --------------------------------------------------------------------------
# Dry-run preview
# --------------------------------------------------------------------------

def preview(plan, groups, echo=say):
    gmeta = plan.get("generator") or {}
    echo("")
    echo("Plan: %s  (generated %s by %s %s)"
         % (plan.get("schema"), plan.get("generated"),
            gmeta.get("tool"), gmeta.get("version")))
    echo("Hosts in plan: %d   unreachable at audit time: %d"
         % (len(plan.get("hosts", [])), len(plan.get("unreachable", []))))
    echo("")
    echo("-- DRY RUN: nothing will be changed "
         "----------------------------------")
    n_exec = n_manual = n_unsup = 0
    for g in groups:
        hosts = [gh["host"] for gh in g["hosts"]]
        if g["action_type"] == "manual":
            tag = "MANUAL"
            n_manual += len(hosts)
        elif g["supported"]:
            tag = "EXECUTABLE"
            n_exec += len(hosts)
        else:
            tag = "NOT EXECUTED (%s)" % g["action_type"]
            n_unsup += len(hosts)
        echo("")
        echo("%-24s %s  %s" % (tag, shown(g["check_id"] or "-"),
                               shown(g["title"])))
        echo("    key: %s   expected: %s%s"
             % (shown(g["key"]), shown(g["expected"]),
                "   DISRUPTIVE" if g["disruptive"] else ""))
        if g["supported"]:
            echo("    change: %s" % describe_action(g["action"]))
        if g["caution"]:
            echo("    caution: %s" % shown(g["caution"]))
        names = ", ".join(shown(h) for h in hosts[:6])
        more = "" if len(hosts) <= 6 else "  (+%d more)" % (len(hosts) - 6)
        echo("    hosts (%d): %s%s" % (len(hosts), names, more))
    echo("")
    if any(g["action_type"] == "sshd_config" for g in groups):
        echo("")
        echo("Note: sshd directives are resolved against each host's actual "
             "Include layout at --apply time. The file that gets edited may "
             "be a drop-in under %s.d/, not %s itself."
             % (SSHD_CONFIG, SSHD_CONFIG))
    echo("")
    echo("Would offer %d item(s) for interactive approval; %d need a human; "
         "%d have action types this tool does not execute."
         % (n_exec, n_manual, n_unsup))
    echo("")
    echo("Dry run complete. Nothing was changed. "
         "Re-run with --apply to start the interactive run.")


# --------------------------------------------------------------------------
# Rollback command
# --------------------------------------------------------------------------

def restore_host(host, entries, cfg, backup_dir, run_id):
    script, touched_sshd = build_rollback_script(entries, backup_dir,
                                                 run_id, host)
    res = run_one(parse_target(host), script, cfg)
    if not res.ok:
        return False, "connection failed: %s" % res.error
    out_lines = [ln.strip() for ln in res.stdout.splitlines()]
    if "RESTORED-CONFIG-INVALID" in out_lines:
        return False, ("restored sshd_config failed sshd -t; sshd was NOT "
                       "reloaded. Inspect the host.")
    if "SSHD-RELOAD-FAILED" in out_lines:
        return False, ("files restored but sshd could not be reloaded; it "
                       "still runs with the settings from before the rollback")
    ok = "ROLLBACK-OK" in out_lines
    if touched_sshd and ok:
        probe = probe_login(host, cfg)
        if not probe.ok:
            return False, ("files restored but connectivity probe failed "
                           "after sshd reload: %s — investigate immediately"
                           % probe.error)
    return ok, None if ok else "some restore commands failed (partial)"


def do_rollback(args):
    try:
        run_id, manifest = load_manifest(args.backup_dir, args.rollback)
    except PlanError as e:
        say("ERROR: %s" % e)
        return 2
    hosts = manifest.get("hosts", {})
    if not hosts:
        say("Run %s recorded no changes; nothing to roll back." % run_id)
        return 0
    say("Rollback of run %s (made %s by %s %s):"
        % (run_id, manifest.get("generated"),
           manifest.get("generator", {}).get("tool"),
           manifest.get("generator", {}).get("version")))
    for host, entries in sorted(hosts.items()):
        say("  %-40s %d change(s) to restore" % (host, len(entries)))
    if not sys.stdin.isatty():
        say("ERROR: rollback changes systems and requires an interactive "
            "terminal.")
        return 2
    ans = norm(input("Restore these hosts to their pre-run state? [y/N]: "))
    if ans not in ("y", "yes"):
        say("Aborted; nothing was changed.")
        return 0

    cfg = cfg_from_args(args)
    cfg.resolve_passwords()
    failures = 0
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(restore_host, h, e, cfg, args.backup_dir, run_id): h
                for h, e in hosts.items()}
        for fut in cf.as_completed(futs):
            host = futs[fut]
            try:
                ok, err = fut.result()
            except Exception as e:  # noqa: BLE001 - finish the other hosts
                ok, err = False, "%s: %s" % (type(e).__name__, e)
            if ok:
                say("  restored %s" % host)
            else:
                failures += 1
                say("  FAILED  %s: %s" % (host, err))
    say("Rollback finished: %d host(s), %d failure(s)."
        % (len(hosts), failures))
    return 1 if failures else 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def cfg_from_args(args):
    return SSHConfig(
        user=args.user, port=args.port, identity=args.identity,
        escalate=args.escalate, ask_ssh_pass=args.ask_ssh_pass,
        ssh_pass_env=args.ssh_pass_env, ask_sudo_pass=args.ask_sudo_pass,
        sudo_pass_same_as_ssh=args.sudo_pass_same_as_ssh,
        host_key_checking=args.host_key_checking, ssh_opts=args.ssh_opt,
        connect_timeout=args.connect_timeout, cmd_timeout=args.cmd_timeout)


def parse_args(argv=None):
    ap = argparse.ArgumentParser(
        prog="linux-harden",
        description="Interactive fleet hardening from a linux-audit "
                    "remediation plan. Dry-run by default.")
    ap.add_argument("plan", nargs="?",
                    help="plan.json written by linux-audit --plan-out")
    ap.add_argument("--apply", action="store_true",
                    help="actually change things (interactive; default is "
                         "a dry-run preview)")
    ap.add_argument("--force", action="store_true",
                    help="accept a plan older than %d days"
                         % MAX_PLAN_AGE_DAYS)
    ap.add_argument("--results", default="harden_results.json",
                    metavar="PATH", help="results JSON (default %(default)s)")
    ap.add_argument("-o", "--output", default="harden_report.xlsx",
                    metavar="PATH", help="results Excel report "
                                         "(default %(default)s)")
    ap.add_argument("--backup-dir", default="backups", metavar="DIR",
                    help="local backup root (default %(default)s)")
    ap.add_argument("--rollback", nargs="?", const="latest", default=None,
                    metavar="RUN_ID",
                    help="restore hosts from a backup run (default: latest)")
    ap.add_argument("--list-backups", action="store_true",
                    help="list backup runs and exit")
    ap.add_argument("--fix-shadowed", action="store_true",
                    help="also rewrite duplicate copies of an sshd directive "
                         "that are shadowed by the effective one (they are "
                         "dead now, but return if the winning file is removed)")
    ap.add_argument("--watchdog", type=int, default=90, metavar="SECS",
                    help="sshd auto-restore watchdog (default %(default)s)")
    ap.add_argument("-u", "--user", help="default SSH user")
    ap.add_argument("-p", "--port", help="default SSH port")
    ap.add_argument("-i", "--identity", help="SSH private key")
    ap.add_argument("--escalate", choices=("none", "sudo"), default="sudo")
    ap.add_argument("--ask-sudo-pass", action="store_true")
    ap.add_argument("--sudo-pass-same-as-ssh", action="store_true")
    ap.add_argument("--ask-ssh-pass", action="store_true")
    ap.add_argument("--ssh-pass-env", metavar="VAR")
    ap.add_argument("--ssh-opt", action="append", default=[], metavar="OPT")
    ap.add_argument("--host-key-checking", default="accept-new")
    ap.add_argument("--connect-timeout", type=int, default=10)
    ap.add_argument("--cmd-timeout", type=int, default=120)
    ap.add_argument("--workers", type=int, default=8)
    return ap.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    say("linux-harden %s [build %s]" % (__version__, BUILD))

    if args.list_backups:
        runs = list_runs(args.backup_dir)
        if not runs:
            say("no backup runs under %s" % args.backup_dir)
        for r in runs:
            say("  %s" % r)
        return 0
    if args.rollback is not None:
        return do_rollback(args)
    if not args.plan:
        say("ERROR: give me a plan.json (from linux-audit --plan-out), "
            "or --rollback / --list-backups.")
        return 2

    try:
        plan = load_plan(args.plan, force=args.force)
    except PlanError as e:
        say("ERROR: %s" % e)
        return 2

    groups = group_items(plan)
    if not any(g["hosts"] for g in groups):
        say("Plan contains no remediation items. Every audited host was "
            "clean. Nothing to do.")
        return 0

    if not args.apply:
        preview(plan, groups)
        return 0

    if not sys.stdin.isatty():
        say("ERROR: --apply requires an interactive terminal (approvals are "
            "per check). There is deliberately no unattended mode.")
        return 2

    cfg = cfg_from_args(args)
    cfg.resolve_passwords()

    # Verification pass: re-read every supported item's current state.
    per_host = {}
    for h in plan.get("hosts", []):
        items = [it for it in h.get("remediation", [])
                 if (it.get("action") or {}).get("type") in SUPPORTED]
        if items:
            per_host[h["host"]] = items
    fleet_state = {}
    say("")
    say("Verifying current state on %d host(s)..." % len(per_host))
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(verify_host, host, items, cfg): host
                for host, items in per_host.items()}
        for fut in cf.as_completed(futs):
            host = futs[fut]
            st = fut.result()
            fleet_state[host] = st
            if st["ok"]:
                say("  ok   %s" % host)
            else:
                say("  FAIL %s: %s" % (host, st["error"]))

    approved, auto, _quit = approve(groups, fleet_state,
                                    pw_login=cfg.ssh_pass is not None,
                                    fix_shadowed=args.fix_shadowed)

    run_id = time.strftime("%Y%m%d-%H%M%S")
    store = BackupStore(args.backup_dir, run_id,
                        plan_meta={"generated": plan.get("generated"),
                                   "generator": plan.get("generator")})
    outcomes = {}
    to_apply = {}
    for key, hosts in approved.items():
        for host in hosts:
            for it in per_host.get(host, []):
                if it["key"] == key:
                    to_apply.setdefault(host, []).append(it)
    if to_apply:
        say("")
        say("Applying to %d host(s) (run id %s)..."
            % (len(to_apply), run_id))
        with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = {ex.submit(apply_host, host, items, cfg, store,
                              args.watchdog,
                              (fleet_state.get(host) or {}).get("sshd_tree"),
                              args.fix_shadowed): host
                    for host, items in to_apply.items()}
            for fut in cf.as_completed(futs):
                host = futs[fut]
                try:
                    outcomes[host] = fut.result()
                except Exception as e:  # noqa: BLE001 - finish the other hosts
                    outcomes[host] = {
                        it["key"]: (S_FAILED, "%s: %s; state unknown, verify "
                                    "this host" % (type(e).__name__, e),
                                    None, None)
                        for it in to_apply[host]}
                good = sum(1 for s, *_ in outcomes[host].values()
                           if s == S_APPLIED)
                say("  %s: %d/%d applied" % (host, good,
                                             len(outcomes[host])))
        store.save()
        say("Backups + manifest: %s" % store.dir)
    else:
        say("")
        say("Nothing approved; no changes were made.")

    records = collect_records(plan, groups, fleet_state, approved, auto,
                              outcomes)
    results = build_results(plan, records, fleet_state, run_id, "apply")
    write_results(args.results, results)
    write_report(args.output, plan, records, fleet_state, run_id, "apply")

    s = results["summary"]
    say("")
    say("Done: %d applied, %d already compliant, %d skipped, %d failed, "
        "%d reverted, %d manual, %d unsupported."
        % (s["items_applied"], s["items_already_compliant"],
           s["items_skipped"], s["items_failed"], s["items_reverted"],
           s["items_manual"], s["items_unsupported"]))
    say("Results: %s   Report: %s" % (args.results, args.output))
    if s["items_failed"] or s["items_reverted"]:
        say("There were failures. Read the Results sheet before doing "
            "anything else.")
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
