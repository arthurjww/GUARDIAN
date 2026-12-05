"""Orquestra entradas públicas com os mesmos registros de análise/campanha do IMAP."""

from __future__ import annotations
import logging
from guardian_ingestion import register_submission, parse_eml, persist_attachments

logger = logging.getLogger(__name__)


def analyze_submission(
    *,
    analysis_type="email",
    sender="",
    subject="",
    body="",
    links=None,
    pdf_paths=None,
    image_paths=None,
    file_paths=None,
):
    from guardian_analyzer import analyze_guardian_email, save_analysis_and_report
    from guardian_ingestion import extract_urls

    urls = list(
        dict.fromkeys(list(links or []) + extract_urls(body) + extract_urls(subject))
    )
    if analysis_type not in {"email", "text"}:
        return analyze_guardian_email(
            analysis_type=analysis_type,
            sender=sender,
            subject=subject,
            body=body,
            links=urls,
            pdf_paths=pdf_paths,
            image_paths=image_paths,
            file_paths=file_paths,
            save_result=False,
        )
    submission = register_submission(
        source="web_" + analysis_type,
        sender=sender,
        subject=subject,
        body=body,
        links=urls,
    )
    result = analyze_guardian_email(
        analysis_type=analysis_type,
        sender=sender,
        subject=subject,
        body=body,
        links=urls,
        pdf_paths=pdf_paths,
        image_paths=image_paths,
        file_paths=file_paths,
        save_result=False,
    )
    result["email_id"] = submission["email_id"]
    result["submission"] = submission
    return save_analysis_and_report(submission["email_id"], result)


def analyze_eml_upload(path, attachment_root, *, source="web_eml", source_key=None):
    from guardian_analyzer import AnalyzerInput, analyze_input, save_analysis_and_report
    from email_header_analyzer import analyze_message_headers, save_email_headers

    parsed = parse_eml(path, attachment_root)
    submission = register_submission(
        source=source,
        source_key=source_key,
        sender=parsed["sender"],
        subject=parsed["subject"],
        body=parsed["body"],
        links=parsed["links"],
        message_id=str(parsed["msg"].get("Message-ID") or ""),
        raw_sha256=parsed["raw_sha256"],
    )
    eid = submission["email_id"]
    save_email_headers(eid, parsed["msg"])
    persist_attachments(eid, parsed)
    result = analyze_input(
        AnalyzerInput(
            analysis_type="email",
            email_id=eid,
            sender=parsed["sender"],
            subject=parsed["subject"],
            body=parsed["body"],
            links=parsed["links"],
            pdfs=parsed["pdfs"],
            images=parsed["images"],
            files=parsed["files"],
            headers=analyze_message_headers(parsed["msg"]),
            limitations=parsed["limitations"],
        )
    )
    result["submission"] = submission
    result["input_format"] = "eml"
    return save_analysis_and_report(eid, result)
