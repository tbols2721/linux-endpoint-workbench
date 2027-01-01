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


def codeql_gate(directory):
    files = sorted(directory.rglob("*.sarif"))
    if not 1 <= len(files) <= 8:
        raise GateError("Missing or excessive CodeQL result files.")
    total = 0
    for file in files:
        if not 0 < file.stat().st_size <= 64 * 1024 * 1024:
            raise GateError("Invalid CodeQL result size.")
        report = json.loads(file.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)
        if report.get("version") != "2.1.0" or not 1 <= len(report["runs"]) <= 16:
            raise GateError("Invalid CodeQL SARIF envelope.")
        for run in report["runs"]:
            if run["tool"]["driver"]["name"] != "CodeQL":
                raise GateError("Unexpected SARIF tool.")
            if type(run["results"]) is not list:
                raise GateError("Missing or malformed CodeQL results.")
            if any(item.get("executionSuccessful") is not True for item in run.get("invocations", [])):
                raise GateError("CodeQL invocation was unsuccessful.")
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
