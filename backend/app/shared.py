"""Shared JSON records, stable identifiers and transparent heuristic risk scores."""
from __future__ import annotations

import hashlib

SEVERITY_WEIGHT = {"critical": 10, "high": 8, "medium": 5, "low": 2, "info": 0.5}


def make_finding(rule_id, title, description="", cwe="CWE-unknown", severity="medium",
                 confidence=0.8, file="", line=1, column=1, evidence="",
                 recommendation="", source="builtin", auto_fixable=False,
                 exploitability=0.7, exposure=0.7, **extra):
    severity = str(severity).lower()
    if severity not in SEVERITY_WEIGHT:
        severity = "medium"
    confidence = max(0.0, min(1.0, float(confidence)))
    exploitability = max(0.0, min(1.0, float(exploitability)))
    exposure = max(0.0, min(1.0, float(exposure)))
    # A prioritization heuristic, not CVSS and not a security guarantee.
    risk = round(10 * SEVERITY_WEIGHT[severity] *
                 (0.4 + 0.3 * exploitability + 0.3 * exposure) * confidence, 1)
    key = f"{source}|{rule_id}|{file}|{line}"
    return {"id": hashlib.sha256(key.encode()).hexdigest()[:20],
            "rule_id": str(rule_id), "title": str(title), "description": str(description),
            "cwe": str(cwe), "severity": severity, "confidence": confidence,
            "file": str(file), "line": max(1, int(line or 1)), "column": max(1, int(column or 1)),
            "evidence": str(evidence)[:1200], "recommendation": str(recommendation),
            "source": str(source), "risk_score": risk, "auto_fixable": bool(auto_fixable),
            "exploitability": exploitability, "exposure": exposure, **extra}


def stage(name, status, message="", findings=None, details=None, duration_ms=0):
    return {"name": name, "status": status, "message": message,
            "findings": findings or [], "details": details or {}, "duration_ms": round(duration_ms, 2)}
