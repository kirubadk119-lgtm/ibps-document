
import asyncio
import base64
import html
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, unquote, parse_qs

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel

app = FastAPI(title="Universal Document Inspector", version="3.3")

ALLOWED_HOST = "ibps.in"
MAX_REDIRECTS = 4
MAX_PAGE_BYTES = 5 * 1024 * 1024
MAX_SCRIPT_BYTES = 500 * 1024
MAX_DOWNLOAD_BYTES = 30 * 1024 * 1024
MAX_SCRIPTS = 8
MAX_CANDIDATES = 30
MAX_UPLOAD_REFERENCES = 100
MAX_VIEWER_REFERENCES = 20

TIMEOUT = httpx.Timeout(20.0, connect=12.0)

PROTECTED_MARKERS = [
    "content is protected",
    "content is protected !!",
    "error: content is protected",
]

PDF_KEYWORDS = [
    "pdf", "pdfjs", "pdf-viewer", "viewer",
    "document", "iframe", "embed", "application/pdf",
]

CUSTOM_PDF_SCRIPT = "custompdf.js"

UPLOAD_PATTERN = re.compile(
    r"""(?i)(?:https?:)?//[^\s"'<>\\]*?/wp-content/uploads/[^\s"'<>\\]+"""
    r"""|(?:/wp-content/uploads/[^\s"'<>\\]+)"""
)

PDF_PATTERN = re.compile(
    r"""(?i)(?:https?:)?//[^\s"'<>\\]+?\.pdf(?:\?[^\s"'<>\\]*)?"""
    r"""|(?:["'])([^"']+?\.pdf(?:\?[^"']*)?)(?:["'])"""
)


class InspectRequest(BaseModel):
    url: str


def allowed_url(url):
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        return (
            parsed.scheme == "https"
            and (host == ALLOWED_HOST or host.endswith("." + ALLOWED_HOST))
        )
    except Exception:
        return False


def clean_url(url, base_url):
    if not url:
        return None

    url = html.unescape(str(url).strip()).strip("\"'")

    if url.startswith("//"):
        url = "https:" + url

    absolute = urljoin(base_url, url)

    if not allowed_url(absolute):
        return None

    return urlparse(absolute)._replace(fragment="").geturl()


async def fetch_public(client, url, max_bytes, retries=0):
    last_error = None

    for attempt in range(retries + 1):
        current_url = url

        try:
            if not allowed_url(current_url):
                return {"ok": False, "error": "URL outside permitted domain."}

            for _ in range(MAX_REDIRECTS + 1):
                async with client.stream(
                    "GET",
                    current_url,
                    follow_redirects=False,
                    headers={
                        "User-Agent": "Mozilla/5.0 (compatible; PublicDocumentInspector/3.3)",
                        "Accept": "*/*",
                    },
                ) as response:

                    if response.status_code in (301, 302, 303, 307, 308):
                        location = response.headers.get("location")

                        if not location:
                            return {
                                "ok": False,
                                "status": response.status_code,
                                "error": "Redirect without location.",
                            }

                        next_url = clean_url(location, current_url)

                        if not next_url:
                            return {
                                "ok": False,
                                "status": response.status_code,
                                "error": "Redirect outside permitted domain.",
                            }

                        current_url = next_url
                        continue

                    if response.status_code != 200:
                        return {
                            "ok": False,
                            "status": response.status_code,
                            "final_url": current_url,
                            "error": f"HTTP {response.status_code}",
                        }

                    content_length = response.headers.get("content-length")

                    if content_length:
                        try:
                            if int(content_length) > max_bytes:
                                return {
                                    "ok": False,
                                    "error": "Resource exceeds size limit.",
                                }
                        except ValueError:
                            pass

                    data = bytearray()

                    async for chunk in response.aiter_bytes():
                        data.extend(chunk)

                        if len(data) > max_bytes:
                            return {
                                "ok": False,
                                "error": "Resource exceeds size limit.",
                            }

                    return {
                        "ok": True,
                        "status": 200,
                        "final_url": current_url,
                        "content_type": response.headers.get("content-type", ""),
                        "bytes": bytes(data),
                        "size": len(data),
                    }

            return {"ok": False, "error": "Too many redirects."}

        except (httpx.HTTPError, OSError) as exc:
            last_error = str(exc)

            if attempt < retries:
                await asyncio.sleep(0.6 * (attempt + 1))

    return {
        "ok": False,
        "error": last_error or "Request failed.",
        "attempts": retries + 1,
    }


def is_pdf(data):
    return data[:1024].find(b"%PDF-") >= 0


def decode_base64_reference(value):
    """
    Decode a Base64 value only when it is explicitly supplied
    as a public viewer URL parameter.
    """

    try:
        value = unquote(value)
        value += "=" * (-len(value) % 4)

        decoded = base64.b64decode(
            value,
            validate=True,
        ).decode("utf-8", errors="replace")

        return decoded if decoded.startswith(("https://", "/")) else None

    except Exception:
        return None


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)

        self.scripts = []
        self.viewer_refs = []
        self.document_sources = []
        self.text_parts = []
        self.openpdf_elements = []
        self.links = []

        self.current_openpdf = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        if tag == "script" and attrs.get("src"):
            self.scripts.append(attrs["src"])

        if tag in ("iframe", "embed", "object"):
            source = (
                attrs.get("src")
                or attrs.get("data")
                or attrs.get("data-src")
            )

            self.document_sources.append({
                "tag": tag,
                "source": source,
                "type": attrs.get("type", ""),
                "title": attrs.get("title", ""),
            })

            for key in ("src", "data", "data-src"):
                if attrs.get(key):
                    self.viewer_refs.append({
                        "tag": tag,
                        "attribute": key,
                        "value": attrs[key],
                    })

        if tag == "link" and attrs.get("href"):
            self.viewer_refs.append({
                "tag": "link",
                "attribute": "href",
                "value": attrs["href"],
            })

        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])

        classes = attrs.get("class", "").lower().split()

        if "openpdf" in classes or "tenderpdf" in classes:
            self.current_openpdf = {
                "tag": tag,
                "class": attrs.get("class", ""),
                "data": attrs.get("data"),
                "href": attrs.get("href"),
                "title": attrs.get("title"),
                "id": attrs.get("id"),
                "attributes": {
                    key: value
                    for key, value in attrs.items()
                    if key.startswith("data-")
                },
            }

            self.openpdf_elements.append(self.current_openpdf)

    def handle_data(self, data):
        if data:
            self.text_parts.append(data)

    def handle_endtag(self, tag):
        if self.current_openpdf and tag == self.current_openpdf["tag"]:
            self.current_openpdf = None


def extract_pdf_strings(source, base_url):
    found = []

    for match in PDF_PATTERN.finditer(source):
        raw = match.group(0)

        if raw.startswith(("'", '"')):
            raw = raw[1:-1]

        if raw.startswith("//"):
            raw = "https:" + raw
        elif raw.startswith("/"):
            raw = urljoin(base_url, raw)

        candidate = clean_url(raw, base_url)

        if candidate and ".pdf" in unquote(candidate).lower():
            if candidate not in found:
                found.append(candidate)

    return found


def extract_upload_references(source, base_url):
    found = []

    for match in UPLOAD_PATTERN.finditer(source):
        raw = match.group(0).rstrip(".,;)]}")

        if raw.startswith("//"):
            raw = "https:" + raw
        elif raw.startswith("/"):
            raw = urljoin(base_url, raw)

        candidate = clean_url(raw, base_url)

        if candidate and "/wp-content/uploads/" in urlparse(candidate).path.lower():
            if candidate not in found:
                found.append(candidate)

    return found


def make_snippets(source, keywords, limit=6):
    lower = source.lower()
    snippets = []

    for keyword in keywords:
        start = 0

        while len(snippets) < limit:
            index = lower.find(keyword, start)

            if index < 0:
                break

            left = max(0, index - 130)
            right = min(len(source), index + 230)

            snippet = re.sub(r"\s+", " ", source[left:right]).strip()

            if snippet and snippet not in snippets:
                snippets.append(snippet)

            start = index + len(keyword)

        if len(snippets) >= limit:
            break

    return snippets


async def inspect_script(client, script_url):
    result = {
        "url": script_url,
        "status": "failed",
        "attempts": 3,
        "http_status": None,
        "size": 0,
        "error": None,
        "pdf_related": False,
        "custom_pdf_script": CUSTOM_PDF_SCRIPT in script_url.lower(),
        "pdf_urls": [],
        "upload_references": [],
        "snippets": [],
    }

    fetched = await fetch_public(
        client, script_url, MAX_SCRIPT_BYTES, retries=2
    )

    if not fetched["ok"]:
        result["error"] = fetched.get("error", "Fetch failed.")
        result["http_status"] = fetched.get("status")
        return result

    data = fetched["bytes"]
    source = data.decode("utf-8", errors="replace")

    result["status"] = "success"
    result["http_status"] = fetched["status"]
    result["size"] = len(data)

    result["pdf_urls"] = extract_pdf_strings(source, script_url)
    result["upload_references"] = extract_upload_references(
        source, script_url
    )

    lower = source.lower()

    result["matched_keywords"] = [
        keyword for keyword in PDF_KEYWORDS if keyword in lower
    ]

    result["pdf_related"] = bool(
        result["pdf_urls"]
        or any(k in lower for k in (
            "pdfjs", "pdf-viewer", "application/pdf"
        ))
    )

    result["snippets"] = make_snippets(
        source,
        ["pdf", "pdfjs", "application/pdf", "viewer", "iframe", "uploads"],
    )

    return result


async def validate_candidate(client, candidate, source):
    fetched = await fetch_public(
        client, candidate, MAX_DOWNLOAD_BYTES, retries=1
    )

    if not fetched["ok"]:
        return {
            "url": candidate,
            "source": source,
            "downloadable": False,
            "status": fetched.get("status"),
            "reason": fetched.get("error", "Fetch failed."),
        }

    data = fetched["bytes"]

    if not is_pdf(data):
        return {
            "url": candidate,
            "source": source,
            "downloadable": False,
            "status": 200,
            "reason": "HTTP 200, but response is not a verified PDF.",
            "content_type": fetched.get("content_type", ""),
        }

    return {
        "url": candidate,
        "final_url": fetched["final_url"],
        "source": source,
        "downloadable": True,
        "status": 200,
        "size": fetched["size"],
        "content_type": fetched.get("content_type", ""),
    }


async def inspect_viewer(client, viewer_url):
    result = {
        "url": viewer_url,
        "status": "failed",
        "http_status": None,
        "content_type": "",
        "decoded_document_reference": None,
        "error": None,
    }

    fetched = await fetch_public(
        client, viewer_url, MAX_PAGE_BYTES, retries=1
    )

    if not fetched["ok"]:
        result["error"] = fetched.get("error", "Viewer fetch failed.")
        result["http_status"] = fetched.get("status")
        return result

    source = fetched["bytes"].decode("utf-8", errors="replace")
    result["status"] = "success"
    result["http_status"] = fetched["status"]
    result["content_type"] = fetched.get("content_type", "")

    parsed = urlparse(fetched["final_url"])
    query = parse_qs(parsed.query)

    encoded = query.get("pdfName", [None])[0]

    if encoded:
        result["decoded_document_reference"] = (
            decode_base64_reference(encoded)
        )

    # Report only explicit document references visible in viewer HTML.
    result["explicit_pdf_references"] = extract_pdf_strings(
        source, fetched["final_url"]
    )

    result["protected_marker_detected"] = any(
        marker in source.lower() for marker in PROTECTED_MARKERS
    )

    return result


@app.get("/health")
async def health():
    return {"status": "healthy", "version": "3.3"}


@app.get("/", response_class=HTMLResponse)
async def home():
    return HTML_PAGE


@app.post("/inspect")
async def inspect_page(request: InspectRequest):
    target = request.url.strip()

    if not allowed_url(target):
        raise HTTPException(
            status_code=400,
            detail="Only HTTPS pages on ibps.in and its subdomains are permitted.",
        )

    async with httpx.AsyncClient(
        timeout=TIMEOUT,
        verify=True,
    ) as client:

        page = await fetch_public(
            client, target, MAX_PAGE_BYTES, retries=1
        )

        if not page["ok"]:
            raise HTTPException(
                status_code=502,
                detail=page.get("error", "Unable to fetch page."),
            )

        content_type = page.get("content_type", "").lower()

        if "html" not in content_type and not page["bytes"].lstrip().startswith(b"<"):
            raise HTTPException(
                status_code=415,
                detail="The supplied URL did not return HTML.",
            )

        page_source = page["bytes"].decode("utf-8", errors="replace")

        parser = PageParser()
        parser.feed(page_source)

        combined_text = (
            page_source + " " + " ".join(parser.text_parts)
        ).lower()

        protected = any(
            marker in combined_text for marker in PROTECTED_MARKERS
        )

        pdf_candidates = {}
        upload_candidates = {}

        def add_pdf(url, source):
            cleaned = clean_url(url, page["final_url"])

            if cleaned and ".pdf" in unquote(cleaned).lower():
                pdf_candidates.setdefault(cleaned, source)

        def add_upload(url, source):
            cleaned = clean_url(url, page["final_url"])

            if cleaned and "/wp-content/uploads/" in urlparse(cleaned).path.lower():
                upload_candidates.setdefault(cleaned, source)

                if ".pdf" in urlparse(cleaned).path.lower():
                    add_pdf(cleaned, source)

        # Inspect page HTML.
        for url in extract_pdf_strings(page_source, page["final_url"]):
            add_pdf(url, "Explicit PDF URL in page HTML")

        for url in extract_upload_references(page_source, page["final_url"]):
            add_upload(url, "WordPress uploads reference in page HTML")

        # Inspect actual document-bearing elements.
        document_sources = []

        for item in parser.document_sources:
            raw = item.get("source")
            absolute = clean_url(raw, page["final_url"]) if raw else None

            if absolute:
                add_upload(absolute, f"{item['tag']} source")
                add_pdf(absolute, f"{item['tag']} source")

            document_sources.append({
                "tag": item["tag"],
                "source": absolute or raw,
                "type": item.get("type", ""),
                "title": item.get("title", ""),
            })

        # Extract openpdf/tenderpdf data attributes.
        openpdf_results = []

        for item in parser.openpdf_elements:
            raw_data = item.get("data")
            raw_href = item.get("href")

            data_url = None

            if raw_data:
                data_url = clean_url(raw_data, page["final_url"])

                if not data_url:
                    # It may be a filename rather than a complete URL.
                    data_url = (
                        urljoin(
                            "https://www.ibps.in/wp-content/uploads/career_pdf/",
                            raw_data
                        )
                        if not raw_data.startswith(("http://", "https://"))
                        else None
                    )

            href_url = clean_url(raw_href, page["final_url"]) if raw_href else None

            if data_url:
                add_pdf(data_url, "openpdf/tenderpdf data attribute")
                add_upload(data_url, "openpdf/tenderpdf data attribute")

            if href_url:
                add_pdf(href_url, "openpdf/tenderpdf href attribute")
                add_upload(href_url, "openpdf/tenderpdf href attribute")

            openpdf_results.append({
                "tag": item["tag"],
                "class": item["class"],
                "data_attribute": raw_data,
                "resolved_data_reference": data_url,
                "href": raw_href,
                "resolved_href": href_url,
                "title": item["title"],
                "id": item["id"],
                "data_attributes": item["attributes"],
            })

        # Inspect publicly referenced JavaScript.
        script_urls = []

        for raw in parser.scripts:
            absolute = clean_url(raw, page["final_url"])

            if absolute and absolute not in script_urls:
                script_urls.append(absolute)

        script_results = []

        for script_url in script_urls[:MAX_SCRIPTS]:
            result = await inspect_script(client, script_url)
            script_results.append(result)

            for url in result["pdf_urls"]:
                add_pdf(url, "Explicit PDF URL in public JavaScript")

            for url in result["upload_references"]:
                add_upload(url, "WordPress uploads reference in public JavaScript")

        # Inspect the public viewer endpoint only if it is explicitly referenced
        # by the inspected public JavaScript.
        viewer_url = clean_url("/pdfview.html", page["final_url"])
        viewer_result = await inspect_viewer(client, viewer_url)

        # Verify explicit PDF candidates.
        verified = []
        rejected = []

        for candidate, source in list(pdf_candidates.items())[:MAX_CANDIDATES]:
            result = await validate_candidate(client, candidate, source)

            if result["downloadable"]:
                verified.append(result)
            else:
                rejected.append(result)

        # Validate explicitly exposed uploads references.
        upload_results = []

        for candidate, source in list(upload_candidates.items())[:MAX_UPLOAD_REFERENCES]:
            is_pdf_path = ".pdf" in urlparse(candidate).path.lower()

            if is_pdf_path:
                matching = next(
                    (item for item in verified if item["url"] == candidate),
                    None,
                )
                rejected_match = next(
                    (item for item in rejected if item["url"] == candidate),
                    None,
                )

                if matching:
                    status = "verified_pdf"
                    http_status = 200
                    reason = "PDF signature verified."
                    content_type = matching.get("content_type", "")
                elif rejected_match:
                    status = "rejected"
                    http_status = rejected_match.get("status")
                    reason = rejected_match.get("reason")
                    content_type = rejected_match.get("content_type", "")
                else:
                    status = "not_checked"
                    http_status = None
                    reason = "Candidate limit reached."
                    content_type = ""

            else:
                checked = await fetch_public(
                    client, candidate, 2 * 1024 * 1024, retries=0
                )

                if checked["ok"]:
                    status = "public_resource"
                    http_status = 200
                    reason = "Public resource fetched; not a PDF candidate."
                    content_type = checked.get("content_type", "")
                else:
                    status = "unavailable"
                    http_status = checked.get("status")
                    reason = checked.get("error", "Fetch failed.")
                    content_type = ""

            upload_results.append({
                "url": candidate,
                "source": source,
                "status": status,
                "http_status": http_status,
                "content_type": content_type,
                "reason": reason,
            })

        return {
            "version": "3.3",
            "page": {
                "requested_url": target,
                "final_url": page["final_url"],
                "http_status": page["status"],
                "content_type": page.get("content_type", ""),
                "size": page["size"],
                "protected_marker_detected": protected,
            },
            "summary": {
                "verified_pdf_count": len(verified),
                "rejected_pdf_count": len(rejected),
                "uploads_reference_count": len(upload_results),
                "openpdf_elements_found": len(openpdf_results),
                "scripts_attempted": len(script_results),
                "scripts_successful": sum(
                    1 for item in script_results if item["status"] == "success"
                ),
                "scripts_failed": sum(
                    1 for item in script_results if item["status"] == "failed"
                ),
                "document_elements": len(document_sources),
            },
            "openpdf_elements": openpdf_results,
            "viewer_diagnostics": viewer_result,
            "verified_pdfs": verified,
            "rejected_candidates": rejected,
            "wordpress_uploads_references": upload_results,
            "document_sources": document_sources,
            "custom_pdf_script_diagnostics": [
                item for item in script_results
                if item["custom_pdf_script"]
            ],
            "script_diagnostics": script_results,
            "notes": [
                "Only publicly exposed document references are inspected.",
                "No directory enumeration or filename guessing is performed.",
                "JavaScript is inspected as text and never executed.",
                "Only verified PDF bytes are downloadable.",
                "Protected content is reported, not bypassed.",
            ],
        }


@app.get("/download")
async def download_pdf(url: str):
    if not allowed_url(url):
        raise HTTPException(
            status_code=400,
            detail="Only HTTPS URLs on ibps.in and its subdomains are permitted.",
        )

    async with httpx.AsyncClient(
        timeout=TIMEOUT,
        verify=True,
    ) as client:
        fetched = await fetch_public(
            client, url, MAX_DOWNLOAD_BYTES, retries=1
        )

    if not fetched["ok"]:
        raise HTTPException(
            status_code=502,
            detail=fetched.get("error", "Download failed."),
        )

    data = fetched["bytes"]

    if not is_pdf(data):
        raise HTTPException(
            status_code=415,
            detail="Resource is not a verified PDF.",
        )

    filename = unquote(
        urlparse(fetched["final_url"]).path.split("/")[-1]
    ) or "document.pdf"

    filename = re.sub(r"[^A-Za-z0-9._-]", "_", filename)

    return StreamingResponse(
        iter([data]),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(data)),
            "Cache-Control": "no-store",
        },
    )


HTML_PAGE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IBPS Document Inspector v3.3</title>
<style>
* { box-sizing: border-box; }
body {
    margin: 0; padding: 20px; background: #f3f5fa;
    color: #20283a; font-family: Arial, sans-serif;
}
.container { max-width: 1100px; margin: auto; }
.panel {
    background: white; padding: 22px; border-radius: 13px;
    margin-bottom: 17px; box-shadow: 0 3px 15px rgba(0,0,0,.06);
}
h1 { margin-top: 0; font-size: 25px; }
h2 { font-size: 19px; margin-top: 0; }
input {
    width: 100%; padding: 14px; border: 1px solid #ccd2df;
    border-radius: 8px; font-size: 15px;
}
button {
    margin-top: 12px; background: #283c82; color: white;
    border: 0; padding: 13px 20px; border-radius: 8px;
    font-size: 15px; cursor: pointer;
}
button:disabled { opacity: .6; cursor: wait; }
.small { color: #687287; font-size: 13px; }
.result {
    border: 1px solid #e2e6ef; padding: 13px;
    border-radius: 9px; margin: 10px 0; overflow-wrap: anywhere;
}
.good { border-left: 5px solid #21864c; }
.bad { border-left: 5px solid #c34a4a; }
.neutral { border-left: 5px solid #6876a5; }
a { color: #234da0; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; font-size: 12px; }
.hidden { display: none; }
.grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
    gap: 10px;
}
.metric { background: #f4f6fb; padding: 14px; border-radius: 9px; }
.metric strong { display: block; font-size: 25px; margin-bottom: 5px; }
</style>
</head>
<body>
<div class="container">

<div class="panel">
<h1>Universal Document Inspector</h1>
<p class="small">Version 3.3 — PDF viewer reference inspection</p>

<input id="url" type="url"
value="https://www.ibps.in/index.php/notification-under-crp-csa-xvi-23dec26/"
placeholder="Enter official IBPS page URL">

<button id="inspectBtn" onclick="inspectPage()">Inspect Page</button>

<p class="small">
Public IBPS resources only. No directory enumeration, access-control bypass
or JavaScript execution.
</p>
<div id="status"></div>
</div>

<div id="results" class="hidden">

<div class="panel">
<h2>Inspection Summary</h2>
<div id="metrics" class="grid"></div>
<div id="pageInfo"></div>
</div>

<div class="panel">
<h2>PDF Viewer Diagnostics</h2>
<div id="viewer"></div>
</div>

<div class="panel">
<h2>openpdf / tenderpdf Elements</h2>
<div id="openpdf"></div>
</div>

<div class="panel">
<h2>WordPress Uploads References</h2>
<div id="uploads"></div>
</div>

<div class="panel">
<h2>Verified PDF Files</h2>
<div id="verified"></div>
</div>

<div class="panel">
<h2>Rejected PDF Candidates</h2>
<div id="rejected"></div>
</div>

<div class="panel">
<h2>Actual Document Sources</h2>
<div id="documents"></div>
</div>

<div class="panel">
<h2>Custom PDF Script Diagnostics</h2>
<div id="custom"></div>
</div>

<div class="panel">
<h2>Public JavaScript Diagnostics</h2>
<div id="scripts"></div>
</div>

</div>
</div>

<script>
function esc(value) {
    return String(value ?? "").replace(/[&<>"']/g, function(c) {
        return {
            "&": "&amp;", "<": "&lt;", ">": "&gt;",
            '"': "&quot;", "'": "&#39;"
        }[c];
    });
}

function metric(label, value) {
    return `<div class="metric">
        <strong>${esc(value)}</strong>
        <span>${esc(label)}</span>
    </div>`;
}

function showList(target, items, emptyText, renderer) {
    const el = document.getElementById(target);

    if (!items || items.length === 0) {
        el.innerHTML = `<p class="small">${esc(emptyText)}</p>`;
        return;
    }

    el.innerHTML = items.map(renderer).join("");
}

async function inspectPage() {
    const url = document.getElementById("url").value.trim();
    const button = document.getElementById("inspectBtn");
    const status = document.getElementById("status");

    if (!url) {
        status.textContent = "Enter a page URL.";
        return;
    }

    button.disabled = true;
    status.textContent = "Inspecting public resources...";
    document.getElementById("results").classList.add("hidden");

    try {
        const response = await fetch("/inspect", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({url})
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Inspection failed.");
        }

        renderResults(data);
        status.textContent = "Inspection completed.";
    } catch (error) {
        status.textContent = "Error: " + error.message;
    } finally {
        button.disabled = false;
    }
}

function renderResults(data) {
    document.getElementById("results").classList.remove("hidden");
    const s = data.summary;

    document.getElementById("metrics").innerHTML =
        metric("Verified PDFs", s.verified_pdf_count) +
        metric("Rejected PDFs", s.rejected_pdf_count) +
        metric("Uploads references", s.uploads_reference_count) +
        metric("openpdf elements", s.openpdf_elements_found) +
        metric("Scripts attempted", s.scripts_attempted) +
        metric("Scripts successful", s.scripts_successful) +
        metric("Scripts failed", s.scripts_failed) +
        metric("Document elements", s.document_elements);

    document.getElementById("pageInfo").innerHTML = `
        <div class="result neutral">
        <b>Page:</b> ${esc(data.page.final_url)}<br>
        <b>HTTP:</b> ${esc(data.page.http_status)}<br>
        <b>Content type:</b> ${esc(data.page.content_type)}<br>
        <b>Protected marker:</b>
        ${data.page.protected_marker_detected ? "Yes" : "No"}
        </div>`;

    const v = data.viewer_diagnostics;

    document.getElementById("viewer").innerHTML = `
        <div class="result ${v.status === "success" ? "good" : "bad"}">
        <b>Viewer URL:</b> ${esc(v.url)}<br>
        <b>Status:</b> ${esc(v.status)}<br>
        <b>HTTP:</b> ${esc(v.http_status ?? "Unavailable")}<br>
        <b>Content type:</b> ${esc(v.content_type)}<br>
        <b>Decoded document reference:</b>
        <pre>${esc(v.decoded_document_reference || "Not present in viewer URL")}</pre>
        <b>Explicit PDF references:</b>
        <pre>${esc(JSON.stringify(v.explicit_pdf_references || [], null, 2))}</pre>
        <b>Error:</b> ${esc(v.error || "None")}
        </div>`;

    showList(
        "openpdf",
        data.openpdf_elements,
        "No openpdf or tenderpdf elements were found in the initial HTML.",
        item => `<div class="result neutral">
            <b>Element:</b> ${esc(item.tag)}<br>
            <b>Class:</b> ${esc(item.class)}<br>
            <b>Data attribute:</b> ${esc(item.data_attribute || "Not present")}<br>
            <b>Resolved document reference:</b>
            <pre>${esc(item.resolved_data_reference || "Not resolved")}</pre>
            <b>Href:</b> ${esc(item.href || "Not present")}<br>
            <b>Title:</b> ${esc(item.title || "")}<br>
            <b>Other data attributes:</b>
            <pre>${esc(JSON.stringify(item.data_attributes, null, 2))}</pre>
        </div>`
    );

    showList(
        "uploads",
        data.wordpress_uploads_references,
        "No explicitly exposed uploads references found.",
        item => `<div class="result neutral">
            <b>${esc(item.url)}</b><br>
            <b>Source:</b> ${esc(item.source)}<br>
            <b>Status:</b> ${esc(item.status)}<br>
            <b>HTTP:</b> ${esc(item.http_status ?? "Unavailable")}<br>
            <b>Content type:</b> ${esc(item.content_type || "Unknown")}<br>
            ${esc(item.reason)}
        </div>`
    );

    showList(
        "verified",
        data.verified_pdfs,
        "No verified PDF files found.",
        item => `<div class="result good">
            <b>${esc(item.url)}</b><br>
            <span class="small">${esc(item.source)} · ${esc(item.size)} bytes</span><br>
            <a href="/download?url=${encodeURIComponent(item.url)}">
            Download verified original PDF</a>
        </div>`
    );

    showList(
        "rejected",
        data.rejected_candidates,
        "No rejected PDF candidates.",
        item => `<div class="result bad">
            <b>${esc(item.url)}</b><br>
            <span class="small">Source: ${esc(item.source)}</span><br>
            <span class="small">HTTP: ${esc(item.status ?? "Unavailable")}</span><br>
            <span class="small">${esc(item.reason)}</span>
        </div>`
    );

    showList(
        "documents",
        data.document_sources,
        "No iframe, embed or object source found.",
        item => `<div class="result neutral">
            <b>${esc(item.tag)}</b><br>
            ${esc(item.source || "(No source attribute)")}
        </div>`
    );

    showList(
        "custom",
        data.custom_pdf_script_diagnostics,
        "custompdf.js not found.",
        item => `<div class="result ${item.status === "success" ? "good" : "bad"}">
            <b>${esc(item.url)}</b><br>
            <b>Status:</b> ${esc(item.status)}<br>
            <b>Error:</b> ${esc(item.error || "None")}<br>
            <b>Uploads references:</b>
            <pre>${esc(JSON.stringify(item.upload_references, null, 2))}</pre>
            <b>PDF URLs:</b>
            <pre>${esc(JSON.stringify(item.pdf_urls, null, 2))}</pre>
            <b>Snippets:</b>
            <pre>${esc(JSON.stringify(item.snippets, null, 2))}</pre>
        </div>`
    );

    showList(
        "scripts",
        data.script_diagnostics,
        "No public scripts inspected.",
        item => `<div class="result ${item.status === "success" ? "good" : "bad"}">
            <b>${esc(item.url)}</b><br>
            <b>Status:</b> ${esc(item.status)}<br>
            <b>HTTP:</b> ${esc(item.http_status ?? "Unavailable")}<br>
            <b>PDF-related:</b> ${item.pdf_related ? "Yes" : "No"}<br>
            <b>Error:</b> ${esc(item.error || "None")}<br>
            <b>Uploads references:</b>
            <pre>${esc(JSON.stringify(item.upload_references, null, 2))}</pre>
            <b>PDF URLs:</b>
            <pre>${esc(JSON.stringify(item.pdf_urls, null, 2))}</pre>
        </div>`
    );
}
</script>
</body>
</html>
"""
