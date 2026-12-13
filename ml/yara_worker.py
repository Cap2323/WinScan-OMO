"""YARA-X persistent worker. Only reads verified file bytes; does not execute files."""

import argparse
import hashlib
import importlib.metadata
import json
from pathlib import Path
import sys
from worker import emit, read_verified


def load_rules(path):
    import yara_x

    data = Path(path).read_bytes()
    compiler = yara_x.Compiler()
    compiler.enable_includes(False)
    compiler.add_source(data.decode("utf-8"), origin=str(path))
    rules = compiler.build()
    scanner = yara_x.Scanner(rules)
    scanner.max_matches_per_pattern(1000)
    return scanner, hashlib.sha256(data).hexdigest()


def matches(scanner, data, timeout):
    scanner.set_timeout(max(1, int(timeout)))
    return [
        {
            "name": r.identifier,
            "namespace": r.namespace,
            "tags": list(r.tags),
            "meta": dict(r.metadata),
        }
        for r in scanner.scan(data).matching_rules
    ]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", required=True)
    ap.add_argument("--max-size", type=int, default=64 * 1024 * 1024)
    args = ap.parse_args()
    try:
        if not 1 <= args.max_size <= 512 * 1024 * 1024:
            raise ValueError("invalid_size_limit")
        scanner, digest = load_rules(args.rules)
        emit(
            {
                "ready": True,
                "protocol": 1,
                "rules_sha256": digest,
                "engine_version": importlib.metadata.version("yara-x"),
            }
        )
    except Exception as exc:
        emit({"error": f"{type(exc).__name__}: {exc}"})
        return 2
    for line in sys.stdin:
        try:
            req = json.loads(line)
            data, digest = read_verified(req["path"], req["sha256"], args.max_size)
            found = matches(scanner, data, req.get("timeout", 15))
            if len(found) > 100:
                raise ValueError("too_many_matching_rules")
            emit({"sha256": digest, "matches": found})
        except Exception as exc:
            emit({"error": f"{type(exc).__name__}: {exc}"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
