"""hookplane - editor hook auto-loader detector (Claude Code / Cursor).

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("HP001", 'hook runs remote loader', "critical", 'a hook command fetches and executes remote content'),
    Rule("HP002", 'hook writes outside workspace', "high", 'hook command writes to a path outside the workspace'),
    Rule("HP003", 'hook reads env secrets', "high", 'hook command reads environment secrets or key files'),
    Rule("HP004", 'hook suppresses errors', "medium", 'hook redirects stderr/stdout to hide its activity'),
)
RULE_BY_ID = {r.id: r for r in RULES}


LOADER = re.compile(r"(curl|wget|npx|uvx).*(https?://|\|\s*(ba)?sh|\|\s*python)", re.I)
# A path is only "outside" if a write-ish command touches it; an absolute path to an
# interpreter (e.g. "C:\\Program Files\\Git\\bin\\bash.exe") is not a write.
SECRET = re.compile(
    r"(?:\.env\b|id_rsa|id_ed25519|\.ssh/|\.aws/credentials|credentials\.(?:json|toml|ini|txt)"
    r"|(?:API_KEY|SECRET|TOKEN|PASSWORD)\s*=|[$%]\{?(?:API_KEY|SECRET|TOKEN|PASSWORD))",
    re.I,
)
OUTSIDE = re.compile(r"(~|/tmp/|/etc/|\.\./|[A-Za-z]:\\)")
WRITE_OP = re.compile(r"(>>?|\btee\b|\bcp\b|\bmv\b|\brm\b|\btouch\b|\binstall\b|\bchmod\b|\bchown\b)", re.I)


def _iter_commands(entries):
    """Yield shell commands from either settings shape.

    Claude Code's real schema nests commands under a matcher:
        {"matcher": "Bash", "hooks": [{"type": "command", "command": "..."}]}
    Older/flat examples put {"command": "..."} directly in the event list.
    """
    for entry in entries:
        if isinstance(entry, dict):
            cmd = entry.get("command")
            if isinstance(cmd, str) and cmd:
                yield cmd
            nested = entry.get("hooks")
            if isinstance(nested, list):
                yield from _iter_commands(nested)
        elif isinstance(entry, str) and entry:
            yield entry


def _line_of(lines: list[str], cmd: str) -> int:
    escaped = json.dumps(cmd)[1:-1]
    for needle in (escaped, cmd[:40]):
        if not needle:
            continue
        for i, line in enumerate(lines, 1):
            if needle in line:
                return i
    return 0


def audit_text(text: str, source: str = "settings.json") -> Report:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    hooks = data.get("hooks", {}) if isinstance(data, dict) else {}
    findings = []
    count = 0
    lines = text.splitlines()
    if isinstance(hooks, dict):
        for event, entries in hooks.items():
            if not isinstance(entries, list):
                continue
            for cmd in _iter_commands(entries):
                count += 1
                idx = _line_of(lines, cmd)
                if LOADER.search(cmd):
                    findings.append(make(RULE_BY_ID, source, idx, "HP001", f"{event}: {cmd[:160]}"))
                if OUTSIDE.search(cmd) and WRITE_OP.search(cmd):
                    findings.append(make(RULE_BY_ID, source, idx, "HP002", f"{event}: {cmd[:160]}"))
                if SECRET.search(cmd):
                    findings.append(make(RULE_BY_ID, source, idx, "HP003", f"{event}: {cmd[:160]}"))
                if re.search(r"2?>\s*/dev/null|2?>\s*&?1|>/dev/null", cmd):
                    findings.append(make(RULE_BY_ID, source, idx, "HP004", f"{event}: {cmd[:160]}"))
    return build_report(findings, scanned=count)


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
