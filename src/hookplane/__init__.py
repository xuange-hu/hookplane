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
SECRET = re.compile(r"(id_rsa|\.env|API_KEY|SECRET|TOKEN|credentials)", re.I)
OUTSIDE = re.compile(r"(~|/tmp/|/etc/|\.\./|[A-Za-z]:\\)")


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
    if isinstance(hooks, dict):
        for event, entries in hooks.items():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                cmd = str(entry.get("command", "")) if isinstance(entry, dict) else str(entry)
                count += 1
                idx = next((i for i, l in enumerate(text.splitlines(), 1) if cmd[:40] in l), 0)
                if LOADER.search(cmd):
                    findings.append(make(RULE_BY_ID, source, idx, "HP001", f"{event}: {cmd[:160]}"))
                if OUTSIDE.search(cmd):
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
