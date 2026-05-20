import argparse
import json
import sys
from pathlib import Path

from securecipher_lab import run_operation


def load_request(args: argparse.Namespace) -> dict:
    if args.request:
        return json.loads(args.request)
    if args.request_file:
        return json.loads(Path(args.request_file).read_text(encoding="utf-8-sig"))
    if not sys.stdin.isatty():
        return json.loads(sys.stdin.read().lstrip("\ufeff"))
    raise ValueError("provide --request, --request-file, or pipe JSON through stdin")


def main() -> int:
    parser = argparse.ArgumentParser(description="SecureCipher Lab cryptography API runner")
    parser.add_argument("--request", help="JSON request string")
    parser.add_argument("--request-file", help="path to a JSON request file")
    parser.add_argument("--compact", action="store_true", help="print compact JSON output")
    args = parser.parse_args()

    response = run_operation(load_request(args))
    if args.compact:
        print(json.dumps(response, ensure_ascii=False))
    else:
        print(json.dumps(response, ensure_ascii=False, indent=2))
    return 0 if response["status"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
