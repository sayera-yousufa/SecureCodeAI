from __future__ import annotations

import csv
import html
import io
import json

from app import __version__
from app.verification import gate_summary


def _cell(value):
    text = str(value)
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r")) else text


def csv_report(report):
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    fields = ["id", "rule_id", "title", "cwe", "severity", "confidence", "risk_score", "file", "line", "source", "description", "recommendation"]
    writer.writerow(fields + ["ai_verdict", "ai_reason"])
    for f in report["findings"]:
        review = f.get("triage", {})
        writer.writerow([_cell(f.get(k, "")) for k in fields] + [_cell(review.get(k, "")) for k in ("verdict", "reason")])
    return out.getvalue()


def sarif_report(report):
    rules = {}
    for f in report["findings"]:
        rules[f["rule_id"]] = {"id": f["rule_id"], "shortDescription": {"text": f["title"]},
                                "fullDescription": {"text": f["description"]},
                                "help": {"text": f["recommendation"]},
                                "properties": {"tags": ["security", f["cwe"]]}}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "SecureCodeAI", "version": __version__, "rules": list(rules.values())}},
                      "invocations": [{"executionSuccessful": all(s["status"] not in {"error", "blocked"} for s in report["stages"]),
                                       "properties": {"stages": [{"name": s["name"], "status": s["status"]} for s in report["stages"]]}}],
                      "results": [{"ruleId": f["rule_id"], "level": "error" if f["severity"] in {"critical", "high"} else "warning" if f["severity"] == "medium" else "note",
                                   "message": {"text": f["title"] + ": " + f["description"]},
                                   "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]}, "region": {"startLine": max(1, f["line"])}}}],
                                   "properties": {"triage": f.get("triage", {}), "cwe": f["cwe"], "confidence": f["confidence"], "risk_score": f["risk_score"], "sources": f.get("sources", [f["source"]])}}
                                  for f in report["findings"]]}]}


def html_report(report):
    esc = lambda x: html.escape(str(x), quote=True)
    def review_note(f):
        note = f.get("triage")
        if not note:
            return ""
        return f"<p><strong>AI review · {esc(note['verdict']).replace('_', ' ')}</strong> {esc(note['reason'])}</p>"
    findings = "".join(f'''<article><div class="label">{esc(f['severity']).upper()} · {esc(f['cwe'])} · risk {esc(f['risk_score'])}/100</div>
        <h2>{esc(f['title'])}</h2><p class="location">{esc(f['file'])}:{esc(f['line'])} · {esc(', '.join(f.get('sources',[f['source']])))}</p>
        <p>{esc(f['description'])}</p>{review_note(f)}<pre>{esc(f.get('evidence',''))}</pre><p><strong>Remediation:</strong> {esc(f['recommendation'])}</p></article>''' for f in report["findings"])
    stages = "".join(f"<tr><td>{esc(s['name'])}</td><td>{esc(s['status'])}</td><td>{esc(s['message'])}</td></tr>" for s in report["stages"])
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>SecureCodeAI security report</title><style>body{{font:15px/1.6 system-ui,sans-serif;background:#f6f8fc;color:#19253b;max-width:1050px;margin:40px auto;padding:0 24px}}header{{background:#142443;color:white;padding:32px;border-radius:16px}}h1{{margin:8px 0;font-size:30px}}.label{{font-size:12px;letter-spacing:.08em;font-weight:700;color:#7164e9}}header .label{{color:#9de3d9}}h2{{font-size:20px;margin:8px 0}}article,section{{background:white;margin-top:20px;padding:25px;border:1px solid #dde3ef;border-radius:12px}}table{{border-collapse:collapse;width:100%}}td,th{{padding:10px;text-align:left;border-bottom:1px solid #eee}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f0f3f9;padding:16px;border-radius:8px}}.location{{color:#58667e}}@media print{{body{{margin:0;background:white}}article{{break-inside:avoid}}}}</style></head>
    <body><header><div class="label">SECURECODEAI / EVIDENCE REPORT</div><h1>{esc(report.get('project_name','Project security report'))}</h1>
    <p>{esc(report['created_at'])} · revision {esc(report['revision'])} · {report['summary']['files_scanned']} files · {report['summary']['total']} findings</p>
    <p>Maximum finding risk: {report['summary']['risk_score']}/100. Heuristic score, not CVSS.</p></header>
    <section><h2>Analysis coverage</h2><table><thead><tr><th>Engine</th><th>Status</th><th>Evidence</th></tr></thead><tbody>{stages}</tbody></table>
    <p>Skipped checks are not passing checks. No detected finding is not proof of security. This report does not claim runtime verification.</p>
    <p>Source SHA-256: <code>{esc(report['files_hash'])}</code></p></section>
    {findings or '<section>No findings from the completed engines. Review coverage before interpreting this result.</section>'}</body></html>'''


def export_report(report, format):
    if format == "json":
        return json.dumps(report, indent=2), "application/json", "json"
    if format == "sarif":
        return json.dumps(sarif_report(report), indent=2), "application/sarif+json", "sarif"
    if format == "csv":
        return csv_report(report), "text/csv", "csv"
    if format == "html":
        return html_report(report), "text/html", "html"
    raise ValueError("Choose json, sarif, csv or html.")


def benchmark_csv(result):
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    fields = ["id", "generator", "complexity", "expected_vulnerable", "predicted_vulnerable", "status", "finding_count", "duration_ms"]
    writer.writerow(fields)
    for case in result["cases"]:
        writer.writerow([_cell(case.get(k, "")) for k in fields])
    return out.getvalue()


def validation_summary(patch):
    """Compact evidence summary, leaving out source, console logs and test data."""
    validation = patch.get("validation") or {}
    evidence = validation.get("evidence") or {}
    before = validation.get("before_report", {})
    after = validation.get("after_report", {})
    return {
        "version": __version__, "patch_id": patch["id"], "strategy": patch["strategy"],
        "revision": patch["base_revision"], "original_sha256": patch["base_hash"],
        "proposed_sha256": validation.get("candidate_hash"), "applied": patch.get("applied", False),
        "applied_revision": patch.get("applied_revision"), "validated_at": validation.get("created_at"),
        "decision": validation.get("status", "pending"), "message": validation.get("message"),
        "warnings": {"before": validation.get("before_count"), "after": validation.get("after_count"),
                     **{k: len(validation.get(k, [])) for k in ("resolved", "remaining", "introduced")}},
        "review_labels": before.get("triage", {}).get("counts"),
        "checks": [{"name": c["name"], "status": c["status"]} for c in validation.get("checks", [])],
        "gates": gate_summary(validation, has_change=bool(patch.get("diff"))),
        "engines": {name: {s["name"]: s["status"] for s in report.get("stages", [])}
                    for name, report in (("original", before), ("proposed", after))},
        "behavior": {k: evidence.get(k) for k in ("origin", "status", "count", "before", "after")},
        "checks_sha256": evidence.get("details", {}).get("checks_hash"),
        "regression_baseline": evidence.get("details", {}).get("baseline"),
        "feature_checks": {k: validation.get("regression", {}).get(k)
                           for k in ("status", "expected", "passed")},
        "attempts": patch.get("attempts", []),
        "scope": "Counts describe this proposal and the checks that ran. They do not establish general security."
    }
