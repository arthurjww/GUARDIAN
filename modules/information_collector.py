import re
import traceback
from email.message import Message

try:
    from modules.website_collector import crawl_website
except Exception:
    try:
        from website_collector import crawl_website
    except Exception:
        crawl_website = None


URL_REGEX = re.compile(
    r"https?://[^\s<>\"]+|www\.[^\s<>\"]+",
    re.IGNORECASE,
)


def extract_body(msg: Message) -> str:
    texts = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = str(part.get("Content-Disposition", "")).lower()

            if "attachment" in disposition:
                continue

            if content_type in ("text/plain", "text/html"):
                payload = part.get_payload(decode=True)

                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    texts.append(payload.decode(charset, errors="ignore"))
    else:
        payload = msg.get_payload(decode=True)

        if payload:
            charset = msg.get_content_charset() or "utf-8"
            texts.append(payload.decode(charset, errors="ignore"))

    return "\n".join(texts).strip()


def extract_links(text: str) -> list[str]:
    if not text:
        return []

    links = URL_REGEX.findall(text)
    cleaned = []

    for link in links:
        link = link.strip().rstrip(".,);]}>\"'")
        cleaned.append(link)

    return list(dict.fromkeys(cleaned))


def is_pdf_part(part: Message) -> bool:
    filename = part.get_filename()
    content_type = part.get_content_type()

    return (
        content_type == "application/pdf"
        or bool(filename and filename.lower().endswith(".pdf"))
    )


def is_image_part(part: Message) -> bool:
    return part.get_content_type().startswith("image/")


def collect_pdf_parts(msg: Message) -> list[dict]:
    pdfs = []

    if not msg.is_multipart():
        return pdfs

    for part in msg.walk():
        if not is_pdf_part(part):
            continue

        payload = part.get_payload(decode=True)

        if not payload:
            continue

        pdfs.append({
            "filename": part.get_filename() or "arquivo.pdf",
            "content_type": part.get_content_type(),
            "payload": payload,
            "size_bytes": len(payload),
        })

    return pdfs


def collect_image_parts(msg: Message) -> list[dict]:
    images = []

    if not msg.is_multipart():
        return images

    for part in msg.walk():
        if not is_image_part(part):
            continue

        payload = part.get_payload(decode=True)

        if not payload:
            continue

        images.append({
            "filename": part.get_filename() or "imagem",
            "content_type": part.get_content_type(),
            "payload": payload,
            "size_bytes": len(payload),
        })

    return images


def analyze_links(links: list[str], email_id=None, max_pages: int = 5) -> list[dict]:
    results = []

    if not links:
        return results

    if crawl_website is None:
        print("website_collector não disponível.")
        return results

    for link in links:
        try:
            print(f"Coletando dados do website: {link}")

            result = crawl_website(
                start_url=link,
                email_id=email_id,
                max_pages=max_pages,
            )

            results.append(result)

        except Exception:
            print(f"Erro ao coletar website: {link}")
            traceback.print_exc()

    return results


def collect_email_info(
    msg: Message,
    email_id=None,
    analyze_websites: bool = False,
    max_pages_per_link: int = 5,
) -> dict:
    body = extract_body(msg)
    links = extract_links(body)
    pdf_parts = collect_pdf_parts(msg)
    image_parts = collect_image_parts(msg)

    has_pdf = len(pdf_parts) > 0
    has_image = len(image_parts) > 0
    has_link = len(links) > 0

    if has_link:
        print("link")

    if has_pdf:
        print("pdf")

    if has_image:
        print("imagem")

    website_results = []

    if analyze_websites and has_link:
        website_results = analyze_links(
            links=links,
            email_id=email_id,
            max_pages=max_pages_per_link,
        )

    return {
        "body": body,
        "links": links,
        "pdf_parts": pdf_parts,
        "image_parts": image_parts,
        "has_link": has_link,
        "has_pdf": has_pdf,
        "has_image": has_image,
        "website_results": website_results,
    }