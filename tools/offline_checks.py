"""Narrow offline-boundary checks and fail-closed local CodeQL result gate."""
import argparse
import ast
import json
from pathlib import Path
import sys

ALLOWED_IMPORTS = {"__future__", "argparse", "collections", "hashlib", "json", "os",
                   "pathlib", "re", "stat", "sys"}
ALLOWED_OS = {"O_RDONLY", "O_DIRECTORY", "O_CLOEXEC", "O_NOFOLLOW", "O_PATH",
              "O_NONBLOCK", "open", "close", "fstat", "read"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "open"}


class GateError(Exception):
    pass


def static_boundary(root):
    """Supplementary source checks; not a proof of sandboxing or absence of bugs."""
    files = sorted(root.rglob("*.py"))
    if not files:
        raise GateError("No production Python source found.")
    for file in files:
        source = file.read_text(encoding="utf-8")
        tree = ast.parse(source)
        compile(tree, str(file), "exec")
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                if any(alias.name not in ALLOWED_IMPORTS or alias.asname is not None
                       for alias in node.names):
                    raise GateError("Production import outside offline allowlist.")
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and (node.module not in ALLOWED_IMPORTS or node.module == "os"):
                    raise GateError("Production import outside offline allowlist.")
            elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os":
                if node.attr not in ALLOWED_OS:
                    raise GateError("Production OS API outside file-only allowlist.")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in FORBIDDEN_CALLS:
                    raise GateError("Production direct dynamic/file execution call rejected.")
    return len(files)


def unique_pairs(items):
    value = {}
    for key, item in items:
        if key in value:
            raise GateError("Duplicate SARIF JSON key.")
        value[key] = item
    return value


NOTIFICATIONS = ("toolExecutionNotifications", "toolConfigurationNotifications")
LEVELS = {"none", "note", "warning", "error"}


def reject_nonfinite(_):
    raise GateError("Nonfinite SARIF JSON value.")


def check_invocations(run):
    # These are SARIF invocation fields, not run fields. Reject misplaced
    # metadata rather than accidentally treating a failed analysis as clean.
    if any(field in run for field in NOTIFICATIONS):
        raise GateError("Misplaced CodeQL notification metadata.")
    invocations = run.get("invocations", [])
    if type(invocations) is not list:
        raise GateError("Malformed CodeQL invocations.")
    for invocation in invocations:
        if type(invocation) is not dict or invocation.get("executionSuccessful") is not True:
            raise GateError("CodeQL invocation was unsuccessful or malformed.")
        for field in NOTIFICATIONS:
            notices = invocation.get(field, [])
            if type(notices) is not list:
                raise GateError("Malformed CodeQL notification list.")
            for notice in notices:
                if type(notice) is not dict:
                    raise GateError("Malformed CodeQL notification.")
                # SARIF defaults an omitted notification level to warning.
                level = notice.get("level", "warning")
                if type(level) is not str or level not in LEVELS:
                    raise GateError("Malformed CodeQL notification level.")
                if level == "error":
                    raise GateError("CodeQL reported an error notification.")
                # Message content is descriptive, not a severity signal. CodeQL
                # may emit notices with omitted/empty message metadata. Reject
                # malformed present structures; never infer level from prose.
                if "message" in notice:
                    message = notice["message"]
                    if type(message) is not dict or any(
                        key in message and type(message[key]) is not str
                        for key in ("text", "markdown", "id")
                    ):
                        raise GateError("Malformed CodeQL notification message.")


def codeql_gate(directory):
    files = sorted(directory.rglob("*.sarif"))
    if not 1 <= len(files) <= 8:
        raise GateError("Missing or excessive CodeQL result files.")
    total = 0
    for file in files:
        if not 0 < file.stat().st_size <= 64 * 1024 * 1024:
            raise GateError("Invalid CodeQL result size.")
        report = json.loads(file.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs,
                            parse_constant=reject_nonfinite)
        if (type(report) is not dict or report.get("version") != "2.1.0"
                or type(report.get("runs")) is not list or not 1 <= len(report["runs"]) <= 16):
            raise GateError("Invalid CodeQL SARIF envelope.")
        for run in report["runs"]:
            if type(run) is not dict or type(run.get("tool")) is not dict:
                raise GateError("Malformed CodeQL run metadata.")
            driver = run["tool"].get("driver")
            if type(driver) is not dict or driver.get("name") != "CodeQL":
                raise GateError("Unexpected SARIF tool.")
            if type(run.get("results")) is not list:
                raise GateError("Missing or malformed CodeQL results.")
            check_invocations(run)
            total += len(run["results"])
    if total:
        raise GateError(f"CodeQL returned {total} result(s); independent review required.")
    return len(files)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("gate", choices=("static", "sarif"))
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        count = static_boundary(args.path) if args.gate == "static" else codeql_gate(args.path)
        print(f"{args.gate}: passed ({count} files).")
    except (GateError, OSError, ValueError, SyntaxError, KeyError, TypeError, AttributeError) as exc:
        print(str(exc) if isinstance(exc, GateError) else "Gate input invalid.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
