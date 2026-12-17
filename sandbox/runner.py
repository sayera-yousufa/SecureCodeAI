"""Trusted container entrypoint. Never imported from a submitted project."""
import base64
import io
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET

PREFIX = "SECURECODEAI_RESULT::"


def emit(value):
    print("\n" + PREFIX + base64.b64encode(json.dumps(value).encode()).decode(), flush=True)


def _pytest_main(args):
    """Record call-phase assertion failures separately from application exceptions."""
    import pytest

    class CaseInfo:
        @pytest.hookimpl(hookwrapper=True)
        def pytest_runtest_makereport(self, item, call):
            outcome = yield
            if call.when != "call":
                return
            report = outcome.get_result()
            failure = call.excinfo
            # Do not count an AssertionError raised by application code. The
            # assertion must belong to the test module that pytest collected.
            assertion = bool(report.failed and failure and failure.errisinstance(AssertionError)
                             and failure.traceback and failure.traceback[-1].path == item.path)
            # Pytest emits the item's properties when it finalizes the XML case.
            props = item.user_properties
            props.append(("scai_assertion", "1" if assertion else "0"))
            props.append(("scai_file", item.path.relative_to(item.config.rootpath).as_posix()))
            props.append(("scai_xfail", "1" if hasattr(report, "wasxfail") else "0"))

    return int(pytest.main(args, plugins=[CaseInfo()]))


def _case_info(case):
    props = {p.get("name"): p.get("value") for p in case.findall("properties/property")}
    status = ("skipped" if case.find("skipped") is not None else
              "error" if case.find("error") is not None else
              "failed" if case.find("failure") is not None else "passed")
    return {"id": case.get("classname", "") + "::" + case.get("name", ""),
            "status": status, "file": props.get("scai_file"),
            "assertion": status == "failed" and props.get("scai_assertion") == "1",
            "xfail": props.get("scai_xfail") == "1"}


def main():
    summary = {"returncode": 2, "tests": 0, "failures": 0, "errors": 0, "skipped": 0, "valid_report": False, "test_ids": [], "test_cases": []}
    root = Path("/work/project")
    root.mkdir(mode=0o700)
    data = sys.stdin.buffer.read(12_000_001)
    if len(data) > 12_000_000:
        print("Source archive exceeds sandbox limit.")
        emit(summary)
        return 2
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            members = archive.getmembers()
            if len(members) > 500:
                raise ValueError("too many files")
            total = 0
            for member in members:
                p = PurePosixPath(member.name)
                if not member.isfile() or p.is_absolute() or any(x in ("", ".", "..") for x in member.name.split("/")) or "\\" in member.name or ":" in member.name:
                    raise ValueError("unsafe archive member")
                total += member.size
                if member.size > 2_000_000 or total > 8_000_000:
                    raise ValueError("source limit exceeded")
                target = root.joinpath(*p.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(member) as incoming:
                    target.write_bytes(incoming.read())
    except (ValueError, OSError, tarfile.TarError) as exc:
        print("Source archive rejected: " + type(exc).__name__)
        emit(summary)
        return 2
    timeout = max(5, min(120, int(sys.argv[1])))
    descriptor, report_path = tempfile.mkstemp(prefix="securecodeai-report-", suffix=".xml", dir="/work")
    os.close(descriptor)
    command = [sys.executable, "-I", str(Path(__file__).resolve()), "--pytest", "-q", "-c", "/opt/securecodeai/pytest.ini",
               "-o", "pythonpath=/work/project", "-p", "no:cacheprovider", "--rootdir=/work/project",
               "--basetemp=/tmp/pytest-work", "--junitxml=" + report_path, "/work/project"]
    try:
        # Container memory/time bounds also limit malicious test output. Host
        # supervises the whole container and forcibly removes it on timeout.
        with open("/work/output.txt", "w+b") as output:
            process = subprocess.run(command, cwd=root, stdin=subprocess.DEVNULL, stdout=output,
                                     stderr=subprocess.STDOUT, timeout=timeout,
                                     env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp",
                                          "PYTHONDONTWRITEBYTECODE": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"})
            summary["returncode"] = process.returncode
            output.seek(0)
            shown = output.read(500_001)
            if len(shown) > 500_000:
                print("Test output exceeded its limit.")
                summary["returncode"] = 2
            else:
                print(shown.decode("utf-8", "replace"), end="", flush=True)
        report = Path(report_path)
        if report.exists() and report.stat().st_size <= 2_000_000:
            tree = ET.parse(report).getroot()
            suites = [tree] if tree.tag == "testsuite" else list(tree.findall("testsuite"))
            if suites:
                for key in ("tests", "failures", "errors", "skipped"):
                    summary[key] = sum(int(s.get(key, "0")) for s in suites)
                cases = [case for suite in suites for case in suite.findall("testcase")]
                summary["test_cases"] = [_case_info(case) for case in cases[:10000]]
                summary["runner_version"] = 2
                summary["test_ids"] = [case["id"] for case in summary["test_cases"]]
                summary["valid_report"] = len(cases) == summary["tests"] and len(cases) <= 10000
    except subprocess.TimeoutExpired:
        print("Test process reached the timeout.")
        summary["returncode"] = 124
    except (ValueError, OSError, ET.ParseError):
        print("Test runner could not produce a valid report.")
        summary["returncode"] = 2
    emit(summary)
    return summary["returncode"]


if __name__ == "__main__":
    if sys.argv[1:2] == ["--pytest"]:
        raise SystemExit(_pytest_main(sys.argv[2:]))
    raise SystemExit(main())
