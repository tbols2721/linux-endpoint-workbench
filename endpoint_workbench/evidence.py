"""Bounded file loading and strict allowlisted evidence schema."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat

MAX_BYTES = 512 * 1024
MAX_DEPTH = 8
MAX_ASSETS = 128
MAX_TELEMETRY = 512
MAX_EVENTS = 2000
MAX_TIME = 4102444800  # Exclusive UTC 2100-01-01
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
ACTIONS = frozenset({"read_workspace", "write_workspace", "network_request",
                     "exec_local", "read_config"})
STATES = frozenset({"available", "missing", "denied", "unsupported", "timeout"})
EXPECTED = {
    "host": frozenset({"activity", "performance"}),
    "executable": frozenset({"integrity"}),
    "dependency": frozenset({"integrity"}),
    "model_artifact": frozenset({"integrity"}),
    "ai_agent": frozenset({"tool_request", "activity", "performance"}),
}
PAYLOAD = {"integrity": "observed_sha256", "tool_request": "action",
           "activity": "count", "performance": "cpu_percent"}


class EvidenceError(ValueError):
    """Safe error message, never includes input values or paths."""

    def __init__(self, message):
        super().__init__(message)
        self.stage = None


def at_stage(stage, operation, *args):
    """Annotate the first failing validation stage without copying input data."""
    try:
        return operation(*args)
    except EvidenceError as exc:
        if exc.stage is None:
            exc.stage = stage
        raise


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def read_file(filename):
    """Read a regular explicit JSON file without following symlink components."""
    path = Path(filename)
    require(path.suffix == ".json" and ".." not in path.parts,
            "Use an explicit .json path without parent traversal.")
    if not path.is_absolute():
        path = Path.cwd() / path
    require(len(path.parts) > 1 and path.parts[1] not in {"proc", "sys", "dev"},
            "Virtual host interfaces are not accepted as evidence inputs.")
    directory = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in path.parts[1:-1]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                              os.O_CLOEXEC, dir_fd=directory)
            os.close(directory)
            directory = next_fd
        # O_PATH obtains identity without opening a device or pipe for I/O.
        # Linux /proc/self/fd reopens that exact regular file, not its mutable name.
        handle = os.open(path.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=directory)
        try:
            before = os.fstat(handle)
            require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= MAX_BYTES,
                    "Evidence must be a nonempty regular file under the size limit.")
            fd = os.open(f"/proc/self/fd/{handle}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                def signature(info):
                    return (info.st_dev, info.st_ino, info.st_size,
                            info.st_mtime_ns, info.st_ctime_ns)

                require(signature(os.fstat(fd)) == signature(before),
                        "Evidence changed before reading.")
                chunks = bytearray()
                while len(chunks) <= MAX_BYTES:
                    chunk = os.read(fd, min(65536, MAX_BYTES + 1 - len(chunks)))
                    if not chunk:
                        break
                    chunks.extend(chunk)
                require(len(chunks) <= MAX_BYTES and len(chunks) == before.st_size
                        and signature(os.fstat(fd)) == signature(before),
                        "Evidence changed during reading or exceeds the size limit.")
                return bytes(chunks)
            finally:
                os.close(fd)
        finally:
            os.close(handle)
    finally:
        os.close(directory)


def bound_depth(text):
    depth = 0
    quoted = escaped = False
    for ch in text:
        if quoted:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quoted = False
        elif ch == '"':
            quoted = True
        elif ch in "[{":
            depth += 1
            require(depth <= MAX_DEPTH, "JSON nesting exceeds the limit.")
        elif ch in "]}":
            depth -= 1
            require(depth >= 0, "Malformed JSON.")


def pairs(items):
    require(len(items) <= 16, "JSON object exceeds field limit.")
    result = {}
    for key, value in items:
        require(key not in result, "Duplicate JSON key.")
        result[key] = value
    return result


def integer(value):
    require(len(value) <= 11, "JSON integer exceeds digit limit.")
    return int(value)


def unsupported_number(_):
    raise EvidenceError("Only bounded integer JSON numbers are accepted.")


def fields(value, mandatory, optional=frozenset()):
    require(type(value) is dict and mandatory <= value.keys()
            and value.keys() <= mandatory | optional,
            "Object has missing or unknown fields.")


def identifier(value):
    require(type(value) is str and ID.fullmatch(value), "Invalid evidence identifier.")
    return value


def enum(value, allowed):
    require(type(value) is str and value in allowed, "Unsupported enum value.")
    return value


def bounded_int(value, low, high):
    require(type(value) is int and low <= value <= high, "Invalid integer field.")
    return value


def digest(value):
    require(type(value) is str and DIGEST.fullmatch(value), "Invalid SHA-256 digest.")


def rows(value, maximum, minimum=0):
    require(type(value) is list and minimum <= len(value) <= maximum,
            "Invalid evidence row count.")
    return value


def decode(data):
    require(type(data) is bytes and 0 < len(data) <= MAX_BYTES, "Invalid byte count.")
    try:
        text = data.decode("utf-8")
        bound_depth(text)
        return json.loads(text, object_pairs_hook=pairs, parse_int=integer,
                          parse_float=unsupported_number, parse_constant=unsupported_number)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise EvidenceError("Invalid UTF-8 JSON evidence.") from None


def parse(data):
    bundle = at_stage("json", decode, data)
    validate(bundle)
    return bundle, hashlib.sha256(data).hexdigest()


def validate_root(bundle):
    fields(bundle, {"schema_version", "bundle_id", "analysis_at", "assets",
                    "telemetry", "events"})
    bounded_int(bundle["schema_version"], 1, 1)
    identifier(bundle["bundle_id"])
    return bounded_int(bundle["analysis_at"], 0, MAX_TIME - 1)


def validate_assets(bundle):
    assets = {}
    for asset in rows(bundle["assets"], MAX_ASSETS, 1):
        fields(asset, {"id", "kind"}, {"approved_sha256", "allowed_actions"})
        aid = identifier(asset["id"])
        kind = enum(asset["kind"], EXPECTED)
        require(aid not in assets, "Duplicate asset ID.")
        if "approved_sha256" in asset:
            require("integrity" in EXPECTED[kind], "Digest baseline is not applicable.")
            digest(asset["approved_sha256"])
        if "allowed_actions" in asset:
            require(kind == "ai_agent", "Tool policy is not applicable.")
            actions = rows(asset["allowed_actions"], len(ACTIONS))
            normalized = [enum(action, ACTIONS) for action in actions]
            require(len(set(normalized)) == len(normalized), "Duplicate tool policy action.")
        assets[aid] = asset

    return assets


def validate_telemetry(bundle, assets, now):
    telemetry = {}
    coverage = set()
    for item in rows(bundle["telemetry"], MAX_TELEMETRY):
        fields(item, {"id", "asset_id", "signal", "state"}, {"observed_at"})
        tid, aid = identifier(item["id"]), identifier(item["asset_id"])
        require(tid not in telemetry and aid in assets, "Invalid telemetry identity or reference.")
        signal = enum(item["signal"], EXPECTED[assets[aid]["kind"]])
        require((aid, signal) not in coverage, "Duplicate telemetry signal for asset.")
        coverage.add((aid, signal))
        state = enum(item["state"], STATES)
        require(("observed_at" in item) == (state == "available"),
                "Only available telemetry has an observation timestamp.")
        if state == "available":
            bounded_int(item["observed_at"], 0, now)
        telemetry[tid] = item

    return telemetry


def validate_events(bundle, assets, telemetry):
    seen, samples = set(), set()
    for event in rows(bundle["events"], MAX_EVENTS):
        fields(event, {"id", "asset_id", "telemetry_id", "kind", "observed_at",
                       "payload"})
        eid, aid, tid = (identifier(event[k]) for k in ("id", "asset_id", "telemetry_id"))
        kind = enum(event["kind"], PAYLOAD)
        require(eid not in seen and aid in assets and tid in telemetry, "Invalid event identity or reference.")
        seen.add(eid)
        source = telemetry[tid]
        require(source["asset_id"] == aid and source["signal"] == kind
                and source["state"] == "available", "Inconsistent event telemetry reference.")
        when = bounded_int(event["observed_at"], 0, source["observed_at"])
        value = event["payload"]
        fields(value, {PAYLOAD[kind]})
        if kind == "integrity":
            digest(value["observed_sha256"])
        elif kind == "tool_request":
            enum(value["action"], ACTIONS)
        else:
            key = (aid, kind, when)
            require(key not in samples, "Duplicate activity or performance sample time.")
            samples.add(key)
            if kind == "activity":
                bounded_int(value["count"], 0, 1_000_000)
            else:
                bounded_int(value["cpu_percent"], 0, 100)


def validate(bundle):
    # Fixed stage order; the first rejected stage cannot be mistaken for a
    # partial acceptance of the remaining bundle.
    now = at_stage("bundle", validate_root, bundle)
    assets = at_stage("assets", validate_assets, bundle)
    telemetry = at_stage("telemetry", validate_telemetry, bundle, assets, now)
    at_stage("events", validate_events, bundle, assets, telemetry)
