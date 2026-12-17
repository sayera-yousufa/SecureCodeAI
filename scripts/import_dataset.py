#!/usr/bin/env python3
"""Convert a bounded local CSV/TSV/JSONL sample to SecureCodeAI benchmark JSON.

This generic importer does not download, authenticate, verify dataset provenance,
reconstruct repositories, or claim that a published benchmark has been evaluated.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from pathlib import Path

from research import atomic_json
from app.files import normalize_files, files_hash
from app.storage import now

EXTENSIONS = {"python": ".py", "javascript": ".js", "typescript": ".ts", "java": ".java", "c": ".c", "cpp": ".cpp"}
MAX_RECORD_BYTES = 2_000_000


def label_value(value, positive, negative):
    if type(value) is bool:
        return value
    text = str(value).strip()
    if text == positive:
        return True
    if text == negative:
        return False
    # JSON-native boolean labels are also represented this way by CSV exports.
    if positive == "1" and negative == "0" and text.lower() in {"true", "false"}:
        return text.lower() == "true"
    raise ValueError(f"Unrecognized label {text[:80]!r}; configure --positive-label and --negative-label explicitly.")


def records(path, file_format, limit):
    if file_format in {"csv", "tsv"}:
        csv.field_size_limit(1_000_000)
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream, delimiter="\t" if file_format == "tsv" else ",")
            if not reader.fieldnames or len(reader.fieldnames) != len(set(reader.fieldnames)) or len(reader.fieldnames) > 100:
                raise ValueError("CSV requires a unique header row.")
            for number, row in enumerate(reader, 1):
                if number > limit:
                    break
                if None in row:
                    raise ValueError(f"CSV record {number} has more fields than its header.")
                yield number, row
    else:
        with path.open("r", encoding="utf-8-sig") as stream:
            number, emitted = 0, 0
            while emitted < limit:
                line = stream.readline(MAX_RECORD_BYTES + 1)
                if not line:
                    break
                number += 1
                if len(line.encode("utf-8")) > MAX_RECORD_BYTES:
                    raise ValueError(f"JSONL record {number} exceeds the 2 MB limit.")
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"JSONL record {number} is invalid JSON.") from exc
                if not isinstance(row, dict):
                    raise ValueError(f"JSONL record {number} must be an object.")
                emitted += 1
                yield number, row


def import_dataset(args):
    source = Path(args.input).expanduser().resolve()
    target = Path(args.out).expanduser().resolve()
    if not source.is_file():
        raise ValueError("Input file does not exist.")
    if source == target:
        raise ValueError("Output must be separate from the source dataset.")
    if target.exists() and not args.overwrite:
        raise ValueError("Output already exists. Choose a new --out path or explicitly use --overwrite.")
    if args.positive_label == args.negative_label:
        raise ValueError("Positive and negative labels must differ.")
    file_format = args.format or source.suffix.lower().lstrip(".")
    if file_format not in {"csv", "tsv", "jsonl"}:
        raise ValueError("Choose CSV, TSV or JSONL input, or specify --format.")
    cases, identifiers, total = [], set(), 0
    for row_number, row in records(source, file_format, args.limit):
        required = [args.code_column, args.label_column]
        required += [column for column in (args.id_column, args.project_column, args.filename_column, args.cwe_column) if column]
        absent = [column for column in required if column not in row]
        if absent:
            raise ValueError(f"Record {row_number} is missing requested columns: {', '.join(absent)}")
        code = row[args.code_column]
        if not isinstance(code, str) or not code.strip():
            raise ValueError(f"Record {row_number} has no source text.")
        raw_id = row[args.id_column] if args.id_column else row_number
        if raw_id is None or isinstance(raw_id, (dict, list, bool)):
            raise ValueError(f"Record {row_number} has an invalid sample identifier.")
        external_id = str(raw_id).strip()
        if not external_id or len(external_id) > 240 or any(ord(c) < 32 for c in external_id):
            raise ValueError(f"Record {row_number} has an invalid sample identifier.")
        identifier = f"import-{external_id}"
        if identifier in identifiers:
            raise ValueError(f"Duplicate sample id: {external_id}")
        identifiers.add(identifier)
        filename = row[args.filename_column] if args.filename_column else "sample" + EXTENSIONS[args.language]
        files = normalize_files({filename: code})
        total += sum(len(content.encode("utf-8")) for content in files.values())
        if total > 16_000_000:
            raise ValueError("Imported source exceeds the 16 MB benchmark limit; choose a smaller sample.")
        vulnerable = label_value(row[args.label_column], args.positive_label, args.negative_label)
        raw_project = row[args.project_column] if args.project_column else None
        if args.project_column and (raw_project is None or isinstance(raw_project, (dict, list, bool))):
            raise ValueError(f"Record {row_number} has an invalid repository/group value.")
        repository = str(raw_project).strip() if args.project_column else None
        if args.project_column and not repository:
            raise ValueError(f"Record {row_number} lacks a repository/group value in {args.project_column!r}.")
        cwes = []
        if args.cwe_column:
            raw_cwes = row[args.cwe_column]
            if isinstance(raw_cwes, list):
                cwes = raw_cwes
            elif isinstance(raw_cwes, str) and raw_cwes.strip():
                if raw_cwes.lstrip().startswith("["):
                    try:
                        cwes = json.loads(raw_cwes)
                    except json.JSONDecodeError as exc:
                        raise ValueError(f"Record {row_number} has an invalid CWE array.") from exc
                else:
                    cwes = [item.strip() for item in re.split(r"[,;]", raw_cwes) if item.strip()]
            if not isinstance(cwes, list) or any(not isinstance(cwe, str) or not re.fullmatch(r"CWE-\d+", cwe) for cwe in cwes):
                raise ValueError(f"Record {row_number} CWE values must use the CWE-89 form.")
        cases.append({
            "id": identifier, "files": files, "files_hash": files_hash(files),
            "vulnerable": vulnerable, "expected_cwes": sorted(set(cwes)),
            "generator": args.generator, "language": args.language, "complexity": args.complexity,
            "repository": repository, "group_id": repository,
            "review": {"status": "label_imported_from_source", "reviewer": None, "reviewed_at": None,
                       "rationale": "Original label imported as data; correctness has not been independently verified by this tool."},
            "source_metadata": {"dataset": args.dataset_name or source.stem, "source_file": source.name,
                                "source_record": row_number, "original_id": external_id,
                                "label_column": args.label_column, "original_label": row[args.label_column],
                                "project_column": args.project_column, "original_project": repository},
        })
    if not cases:
        raise ValueError("No nonempty records were imported.")
    corpus = {"schema": "securecodeai.imported-corpus.v1", "created_at": now(), "cases": cases,
              "import": {"source_file": source.name, "format": file_format, "limit": args.limit,
                         "imported_count": len(cases), "source_total_count": None,
                         "positive_label": args.positive_label, "negative_label": args.negative_label,
                         "repository_grouping_available": args.project_column is not None},
              "limitations": ["This is a bounded local sample, not a complete published-dataset evaluation.",
                              "Labels are copied from the source and are not verified by the importer.",
                              "One source record becomes one sample file; surrounding repository context is not reconstructed.",
                              "Keep all records from the same repository/group together when creating research splits."]}
    atomic_json(target, corpus)
    print(f"Imported {len(cases)} labeled samples into {target}")
    if not args.project_column:
        print("Repository grouping is unavailable. Supply --project-column before making leakage-controlled research claims.")
    return 0


def parser():
    command = argparse.ArgumentParser(description=__doc__)
    command.add_argument("--input", required=True)
    command.add_argument("--out", required=True)
    command.add_argument("--format", choices=("csv", "tsv", "jsonl"))
    command.add_argument("--code-column", default="code")
    command.add_argument("--label-column", default="label")
    command.add_argument("--id-column")
    command.add_argument("--project-column", help="Repository/project identifier retained for group-based splitting.")
    command.add_argument("--filename-column", help="Optional relative path; otherwise sample.<language extension> is used.")
    command.add_argument("--cwe-column", help="Optional CWE list, JSON array, or comma-separated CWE-... values.")
    command.add_argument("--positive-label", default="1")
    command.add_argument("--negative-label", default="0")
    command.add_argument("--language", choices=tuple(EXTENSIONS), default="c")
    command.add_argument("--complexity", choices=("function", "file"), default="function")
    command.add_argument("--generator", default="external-labeled-corpus")
    command.add_argument("--dataset-name")
    command.add_argument("--limit", type=int, default=100)
    command.add_argument("--overwrite", action="store_true")
    return command


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if not 1 <= args.limit <= 100:
            raise ValueError("--limit must be between 1 and 100.")
        return import_dataset(args)
    except (ValueError, OSError, UnicodeDecodeError, csv.Error) as exc:
        print("Error: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
