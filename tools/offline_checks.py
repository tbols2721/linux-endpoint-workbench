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


def checked_level(level):
    if type(level) is not str or level not in LEVELS:
        raise GateError("Malformed CodeQL notification level.")
    return level


def reference_index(reference):
    index = reference.get("index", -1)
    if type(index) is not int or index < -1:
        raise GateError("Malformed SARIF reference index.")
    return None if index == -1 else index


def resolve_reference(items, reference, identifiers):
    if type(items) is not list or any(type(item) is not dict for item in items):
        raise GateError("Malformed SARIF descriptor list.")
    index = reference_index(reference)
    values = {key: reference[key] for key in identifiers if key in reference}
    if any(type(value) is not str or not value for value in values.values()):
        raise GateError("Malformed SARIF reference identifier.")
    if index is None:
        if not values:
            raise GateError("Missing SARIF descriptor identity.")
        matches = [item for item in items if all(item.get(k) == v for k, v in values.items())]
        if len(matches) != 1:
            raise GateError("Unresolved or ambiguous SARIF descriptor.")
        return matches[0]
    if index >= len(items) or any(items[index].get(k) != v for k, v in values.items()):
        raise GateError("Inconsistent SARIF descriptor reference.")
    return items[index]


def notification_descriptor(tool, reference):
    if (type(reference) is not dict
            or not reference.keys() <= {"id", "index", "guid", "toolComponent", "properties"}
            or ("properties" in reference and type(reference["properties"]) is not dict)):
        raise GateError("Malformed notification descriptor reference.")
    component_ref = reference.get("toolComponent", {})
    extensions = tool.get("extensions", [])
    if (type(component_ref) is not dict
            or not component_ref.keys() <= {"name", "index", "guid", "properties"}
            or ("properties" in component_ref and type(component_ref["properties"]) is not dict)
            or type(extensions) is not list or any(type(item) is not dict for item in extensions)):
        raise GateError("Malformed SARIF tool component metadata.")
    driver = tool["driver"]
    if reference_index(component_ref) is not None:
        component = resolve_reference(extensions, component_ref, ("guid", "name"))
    elif "guid" in component_ref or "name" in component_ref:
        component = resolve_reference([driver, *extensions], component_ref, ("guid", "name"))
    else:
        component = driver
    return resolve_reference(component.get("notifications", []), reference, ("id", "guid"))


def configuration_level(configuration):
    if type(configuration) is not dict:
        raise GateError("Malformed SARIF notification configuration.")
    return checked_level(configuration["level"]) if "level" in configuration else None


def notification_level(tool, notice, overrides):
    # OASIS SARIF 2.1.0 Plus Errata 01 §§3.58.6, 3.27.10:
    # https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
    # explicit level, invocation notification override, descriptor default, warning.
    # Any descriptor needed for severity must resolve unambiguously.
    if "descriptor" in notice and type(notice["descriptor"]) is not dict:
        raise GateError("Malformed notification descriptor reference.")
    if "level" in notice:
        return checked_level(notice["level"]), "explicit"
    if "descriptor" not in notice:
        return "warning", "default"
    descriptor = notification_descriptor(tool, notice["descriptor"])
    matched = [level for target, level in overrides if target is descriptor]
    if len(matched) > 1:
        raise GateError("Ambiguous SARIF notification configuration override.")
    if matched and matched[0] is not None:
        return matched[0], "descriptor"
    default = configuration_level(descriptor.get("defaultConfiguration", {}))
    return default if default is not None else "warning", "descriptor"


def check_invocations(run, counts):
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
        raw_overrides = invocation.get("notificationConfigurationOverrides", [])
        if type(raw_overrides) is not list:
            raise GateError("Malformed SARIF notification configuration overrides.")
        overrides = []
        for override in raw_overrides:
            if type(override) is not dict or "descriptor" not in override or "configuration" not in override:
                raise GateError("Malformed SARIF notification configuration override.")
            target = notification_descriptor(run["tool"], override["descriptor"])
            if any(prior is target for prior, _ in overrides):
                raise GateError("Ambiguous SARIF notification configuration override.")
            overrides.append((target, configuration_level(override["configuration"])))
        for field in NOTIFICATIONS:
            notices = invocation.get(field, [])
            if type(notices) is not list:
                raise GateError("Malformed CodeQL notification list.")
            for notice in notices:
                if type(notice) is not dict:
                    raise GateError("Malformed CodeQL notification.")
                level, resolution = notification_level(run["tool"], notice, overrides)
                counts[resolution] += 1
                if level == "error":
                    raise GateError("CodeQL reported an error notification.")
                # Message prose is not used to decide severity. Validate
                # present fields, including ID/arguments-based messages; do
                # not display or dereference descriptive content.
                if "message" in notice:
                    message = notice["message"]
                    if type(message) is not dict or any(
                        key in message and type(message[key]) is not str
                        for key in ("text", "markdown", "id")
                    ):
                        raise GateError("Malformed CodeQL notification message.")
                    if "arguments" in message and (type(message["arguments"]) is not list
                            or any(type(arg) is not str for arg in message["arguments"])):
                        raise GateError("Malformed CodeQL notification message arguments.")
                    if not any(message.get(key) for key in ("text", "markdown", "id")):
                        counts["sparse_message"] += 1
                else:
                    counts["sparse_message"] += 1


def codeql_gate(directory):
    files = sorted(directory.rglob("*.sarif"))
    if not 1 <= len(files) <= 8:
        raise GateError("Missing or excessive CodeQL result files.")
    total = 0
    counts = {"explicit": 0, "default": 0, "descriptor": 0, "sparse_message": 0}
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
            check_invocations(run, counts)
            total += len(run["results"])
    if total:
        raise GateError(f"CodeQL returned {total} result(s); independent review required.")
    print("CodeQL notification metadata counts: " +
          ", ".join(f"{key}={value}" for key, value in counts.items()))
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
