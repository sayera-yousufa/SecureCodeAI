"""Conservative, reviewable source-span repairs; no submitted code is executed."""
from __future__ import annotations
from app import js_lab

import ast

from app.engines.static import analyze_python


def propose(files, findings):
    result = dict(files)
    changes, changed_keys, notes = [], set(), []
    requested = {(f.get("file"), f.get("rule_id"), f.get("line")) for f in findings if f.get("source") == "builtin"}
    for path, text in files.items():
        if path == "app.js" and text == js_lab.SOURCE:
            keys = {k for k in requested if k[0] == path}
            if {k[1] for k in keys} == {"SC-JS-001", "SC-JS-002", "SC-JS-006"}:
                result[path] = js_lab.FIXED
                changed_keys.update(keys)
                for _, rule, line in sorted(keys):
                    changes.append({"file": path, "rule_id": rule, "line": line,
                                    "description": {"SC-JS-001": "Limit calculation to two numbers and one arithmetic operator.",
                                                    "SC-JS-002": "Display plain text.",
                                                    "SC-JS-006": "Validate the host and pass it as one argument without a shell."}[rule]})
            continue
        if not path.lower().endswith(".py"):
            continue
        try:
            analyzer = analyze_python(path, text)
        except (SyntaxError, ValueError, RecursionError):
            notes.append(f"{path}: cannot safely rewrite Python that does not parse.")
            continue
        edits = [e for e in analyzer.edits if (path, e["rule_id"], e["line"]) in requested]
        # Keep inner edits when fixes overlap, then let another scan expose the
        # outer issue. Rewriting overlapping ranges would produce invalid text.
        selected = []
        for item in sorted(edits, key=lambda e: (e["end"] - e["start"], e["start"])):
            if any(item["start"] < other["end"] and item["end"] > other["start"] for other in selected):
                notes.append(f"{path}:{item['line']}: overlapping repair deferred to the next scan.")
            else:
                selected.append(item)
        edited = text
        for item in sorted(selected, key=lambda e: e["start"], reverse=True):
            edited = edited[:item["start"]] + item["replacement"] + edited[item["end"]:]
        try:
            ast.parse(edited, filename=path)
        except (SyntaxError, ValueError, RecursionError):
            notes.append(f"{path}: generated repair failed syntax validation; the original file is preserved.")
            continue
        result[path] = edited
        for item in selected:
            changed_keys.add((path, item["rule_id"], item["line"]))
            changes.append({"file": path, "rule_id": item["rule_id"], "line": item["line"], "description": item["description"]})
    unfixed = [f["id"] for f in findings if (f.get("file"), f.get("rule_id"), f.get("line")) not in changed_keys]
    notes.append("The original files stay unchanged until you apply the reviewed change.")
    if unfixed:
        notes.append("Unsupported or context-dependent findings remain explicit. An LLM patch can be requested with a configured provider, then validated independently.")
    return {"files": result, "changes": changes, "unfixed": unfixed, "notes": notes}
