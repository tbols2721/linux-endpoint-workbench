"""Analyze only an explicitly supplied local JSON evidence file."""
import argparse
import json
import sys

from .analysis import analyze, markdown
from .evidence import EvidenceError, parse, read_file
from .quality import quality, markdown as quality_markdown
from .explanation import explain, markdown as explanation_markdown
from .intake import inspect_intake, markdown as intake_markdown


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default can echo arbitrary invalid arguments.
        self.exit(2, "Invalid arguments. Use --help.\n")


def main(argv=None):
    parser = SafeParser(prog="python3 -m endpoint_workbench",
                        description="Offline supplied-evidence analysis; no live collection.")
    parser.add_argument("command", choices=["analyze", "quality", "explain", "validate"])
    parser.add_argument("--input", required=True, help="explicit local JSON file")
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    args = parser.parse_args(argv)
    if args.command == "validate":
        receipt = inspect_intake(args.input)
        accepted = receipt["status"] == "accepted"
        try:
            print(json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=True)
                  if args.format == "json" else intake_markdown(receipt),
                  file=sys.stdout if accepted else sys.stderr)
        except OSError:
            print("Local evidence input/output failed.", file=sys.stderr)
            return 1
        return 0 if accepted else 1
    try:
        bundle, digest = parse(read_file(args.input))
        operation, render = {
            "analyze": (analyze, markdown),
            "quality": (quality, quality_markdown),
            "explain": (explain, explanation_markdown),
        }[args.command]
        report = operation(bundle, digest)
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True)
              if args.format == "json" else render(report))
    except EvidenceError as exc:
        print(f"Evidence rejected: {exc}", file=sys.stderr)
        return 1
    except OSError:
        print("Local evidence input/output failed.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
