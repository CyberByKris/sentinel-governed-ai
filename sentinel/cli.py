from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from .core import SentinelService


def main() -> None:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="CyberByKris SENTINEL proof CLI")
    parser.add_argument("command", choices=("collect", "status", "deny-source", "deny-operation"))
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--runtime-root", type=Path)
    args = parser.parse_args()
    service = SentinelService(args.root, runtime_root=args.runtime_root)
    try:
        if args.command == "collect":
            result = service.collect("cisa-kev")
        elif args.command == "status":
            result = {
                "stats": service.database.stats(),
                "latest_evidence": dict(service.database.latest_evidence() or {}),
            }
        elif args.command == "deny-source":
            try:
                service.collect("unauthorized-demo-source")
            except Exception as exc:
                result = {"denied": True, "message": str(exc)}
        else:
            result = service.attempt_operation("active_scan", "cisa-kev").__dict__
        print(json.dumps(result, indent=2, sort_keys=True))
    finally:
        service.close()


if __name__ == "__main__":
    main()
