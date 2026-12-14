"""isolationgap - tenant isolation boundary auditor.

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
    Rule("IG001", 'cross-tenant read allowed', "critical", 'a principal can read a resource tagged for another tenant'),
    Rule("IG002", 'missing tenant tag on resource', "high", 'resource has no tenant tag, making isolation unverifiable'),
    Rule("IG003", 'wildcard principal in policy', "high", 'access policy uses wildcard principal'),
    Rule("IG004", 'shared credential across tenants', "medium", 'one credential appears in multiple tenants'),
)
RULE_BY_ID = {r.id: r for r in RULES}


def audit_text(text: str, source: str = "matrix.json") -> Report:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    principals = data.get("principals", [])
    resources = data.get("resources", [])
    policies = data.get("policies", [])
    if not all(isinstance(x, list) for x in (principals, resources, policies)):
        report = build_report([])
        report.errors.append("principals/resources/policies must be JSON arrays")
        return report
    ptenant = {str(p.get("name")): p.get("tenant") for p in principals if isinstance(p, dict)}
    rtenant = {str(r.get("name")): r.get("tenant") for r in resources if isinstance(r, dict)}
    findings = []
    for idx, pol in enumerate(policies, 1):
        if not isinstance(pol, dict):
            continue
        p, r = str(pol.get("principal", "")), str(pol.get("resource", ""))
        allows = pol.get("allow", [])
        allows = allows if isinstance(allows, list) else []
        if p == "*":
            findings.append(make(RULE_BY_ID, source, idx, "IG003", f"wildcard principal on {r}"))
        if p in ptenant and r in rtenant:
            if rtenant[r] is None:
                findings.append(make(RULE_BY_ID, source, idx, "IG002", f"resource {r} tenant=null"))
            elif ptenant[p] != rtenant[r] and any(str(a).lower() in ("read", "write", "*") for a in allows):
                findings.append(make(RULE_BY_ID, source, idx, "IG001", f"{p}({ptenant[p]}) -> {r}({rtenant[r]}) allow={allows}"))
    creds = data.get("credentials", {})
    if isinstance(creds, dict):
        for idx, (name, tenants) in enumerate(creds.items(), 1):
            if isinstance(tenants, list) and len(set(tenants)) > 1:
                findings.append(make(RULE_BY_ID, source, idx, "IG004", f"{name} in tenants={tenants}"))
    return build_report(findings, scanned=len(policies) + len(resources))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
