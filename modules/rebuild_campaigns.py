"""Recupera fingerprints do histórico sem enviar e-mails. Faça backup antes de executar."""

import argparse
import json
import logging
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(os.getenv("GUARDIAN_ENV_PATH") or None)
from db import init_db
from guardian_db_extensions import get_conn, init_intelligence_tables
from campaign_engine import correlate_email


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--include-public-eml",
        action="store_true",
        help="Reanalisa uploads .eml ainda disponíveis no disco e não importados anteriormente",
    )
    args = parser.parse_args()
    init_db()
    init_intelligence_tables()
    failed = 0
    correlated = 0
    imported = 0
    with get_conn() as conn:
        emails = [
            r[0] for r in conn.execute("SELECT id FROM guardian_emails ORDER BY id")
        ]
    for eid in emails:
        try:
            with get_conn() as conn:
                row = conn.execute(
                    "SELECT report_json FROM guardian_reports WHERE email_id=? ORDER BY id DESC LIMIT 1",
                    (eid,),
                ).fetchone()
            correlate_email(eid, json.loads(row[0]) if row else {})
            correlated += 1
        except Exception:
            logging.exception("Falha ao correlacionar email_id=%s", eid)
            failed += 1
    if args.include_public_eml:
        from guardian_submission_service import analyze_eml_upload

        with get_conn() as conn:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='public_uploads'"
            ).fetchone()
            uploads = (
                [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM public_uploads WHERE file_ext='eml' ORDER BY id"
                    )
                ]
                if exists
                else []
            )
        for upload in uploads:
            path = Path(upload["storage_path"])
            with get_conn() as conn:
                saved = conn.execute(
                    "SELECT result_json FROM public_reports WHERE code=?",
                    (upload["report_code"],),
                ).fetchone()
                payload = json.loads(saved[0]) if saved else {}
                done = payload.get("input_format") == "eml" and payload.get("email_id")
            if done:
                continue
            if not path.is_file():
                logging.warning("Upload %s indisponível no disco", upload["id"])
                failed += 1
                continue
            try:
                # A stable source key makes this operation safe to rerun.
                report = analyze_eml_upload(
                    str(path),
                    str(path.parent / "attachments"),
                    source="legacy_upload",
                    source_key=str(upload["id"]),
                )
                from api_routes import normalize_result

                normalized = normalize_result(
                    report, "file", upload.get("original_filename") or "E-mail"
                )
                with get_conn() as conn:
                    conn.execute(
                        "UPDATE public_reports SET result_json=?,score=?,risk_level=?,summary=? WHERE code=?",
                        (
                            json.dumps(normalized, ensure_ascii=False),
                            normalized["score"],
                            normalized["risk_level"],
                            normalized["summary"],
                            upload["report_code"],
                        ),
                    )
                    conn.commit()
                imported += 1
            except Exception:
                logging.exception("Falha ao importar upload %s", upload["id"])
                failed += 1
    print(
        json.dumps(
            {
                "emails_correlated": correlated,
                "uploads_imported": imported,
                "failures": failed,
            }
        )
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
