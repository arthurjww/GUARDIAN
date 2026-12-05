from __future__ import annotations

import argparse
import json
from pathlib import Path

from .config import AntivirusConfig
from .engine import GuardianAntivirus
from .signature_db import connect, import_clamav_hash_file, upsert_many


def cmd_scan(args):
    result = GuardianAntivirus().scan(args.file)
    print(json.dumps(result, indent=2, ensure_ascii=False))


def cmd_init_db(args):
    cfg = AntivirusConfig()
    with connect(cfg.signature_db):
        pass
    print(cfg.signature_db)


def cmd_import_clamav(args):
    cfg = AntivirusConfig()
    count = import_clamav_hash_file(cfg.signature_db, args.file)
    print(json.dumps({"imported": count, "database": str(cfg.signature_db)}, indent=2))


def cmd_import_jsonl(args):
    cfg = AntivirusConfig()
    rows = []
    with Path(args.file).open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    count = upsert_many(cfg.signature_db, rows)
    print(json.dumps({"imported": count, "database": str(cfg.signature_db)}, indent=2))


def build_parser():
    parser = argparse.ArgumentParser(description="Guardian Antivirus")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan")
    scan.add_argument("file")
    scan.set_defaults(func=cmd_scan)
    init = sub.add_parser("init-db")
    init.set_defaults(func=cmd_init_db)
    clam = sub.add_parser("import-clamav")
    clam.add_argument("file", help="Arquivo .hdb/.hsb/.mdb/.msb já descompactado")
    clam.set_defaults(func=cmd_import_clamav)
    js = sub.add_parser("import-jsonl")
    js.add_argument("file")
    js.set_defaults(func=cmd_import_jsonl)
    return parser


def main():
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
