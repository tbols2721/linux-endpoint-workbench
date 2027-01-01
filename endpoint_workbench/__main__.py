"""Analyze only an explicitly supplied local JSON evidence file."""
import argparse
import json
import sys

from .analysis import analyze, markdown
from .evidence import EvidenceError, parse, read_file


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default can echo arbitrary invalid arguments.
        self.exit(2, "Invalid arguments. Use --help.\n")


def main(argv=None):
    parser = SafeParser(prog="python3 -m endpoint_workbench",
                        description="Offline supplied-evidence analysis; no live collection.")
    parser.add_argument("command", choices=["analyze"])
    parser.add_argument("--input", required=True, help="explicit local JSON file")
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    args = parser.parse_args(argv)
    try:
        bundle, digest = parse(read_file(args.input))
        report = analyze(bundle, digest)
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True)
              if args.format == "json" else markdown(report))
    except EvidenceError as exc:
        print(f"Evidence rejected: {exc}", file=sys.stderr)
        return 1
    except OSError:
        print("Local evidence input/output failed.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
