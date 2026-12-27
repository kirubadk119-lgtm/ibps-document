
import asyncio
import hashlib
import io
import json
import re
import zipfile

from html import escape
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, unquote, urlunparse

import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel
from pypdf import PdfReader


APP_VERSION = "3.6"

ALLOWED_HOSTS = {"ibps.in", "www.ibps.in"}
MAX_HTML_BYTES = 5 * 1024 * 1024
MAX_PDF_BYTES = 40 * 1024 * 1024
MAX_BATCH_FILES = 20

TIMEOUT = httpx.Timeout(30.0, connect=15.0)

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

app = FastAPI(
    title="IBPS PDF Extractor",
    version=APP_VERSION
)


# =========================================================
# URL VALIDATION AND HOSTNAME FALLBACK
# =========================================================

def allowed_url(url: str) -> bool:
    try:
        parsed = urlparse(url)

        return (
            parsed.scheme == "https"
            and parsed.hostname in ALLOWED_HOSTS
            and not parsed.username
            and not parsed.password
        )
    except Exception:
        return False


def alternate_hostname(url: str):
    """
    Return the same public resource using the other official
    IBPS hostname. Path and query remain unchanged.
    """

    parsed = urlparse(url)

    if parsed.hostname == "www.ibps.in":
        new_netloc = "ibps.in"
    elif parsed.hostname == "ibps.in":
        new_netloc = "www.ibps.in"
    else:
        return None

    return urlunparse((
        parsed.scheme,
        new_netloc,
        parsed.path,
        parsed.params,
        parsed.query,
        parsed.fragment,
    ))


def candidate_host_urls(url: str, try_alternate=True):
    urls = [url]

    if try_alternate:
        alternate = alternate_hostname(url)

        if alternate and alternate not in urls:
            urls.append(alternate)

    return urls


# =========================================================
# PUBLIC RESOURCE FETCHER
# =========================================================

async def fetch_one_host(
    url: str,
    max_bytes: int,
    attempts: int = 2
):
    """
    Each retry uses a new HTTP client and connection pool.
    Every redirect is validated before it is followed.
    """

    if not allowed_url(url):
        raise ValueError("URL is outside the permitted IBPS domain.")

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Connection": "close",
    }

    last_error = None

    for attempt in range(attempts):
        try:
            async with httpx.AsyncClient(
                timeout=TIMEOUT,
                follow_redirects=False,
                headers=headers,
                trust_env=False
            ) as client:

                current_url = url
                response = None

                for _ in range(6):
                    if not allowed_url(current_url):
                        raise ValueError(
                            "Redirect destination is outside the permitted domain."
                        )

                    response = await client.get(current_url)

                    if response.status_code in (
                        301, 302, 303, 307, 308
                    ):
                        location = response.headers.get("location")

                        if not location:
                            break

                        current_url = urljoin(current_url, location)
                        continue

                    break

                if response is None:
                    raise ValueError("No HTTP response received.")

                body = response.content

                if len(body) > max_bytes:
                    raise ValueError(
                        f"Response exceeded {max_bytes} bytes."
                    )

                return {
                    "status_code": response.status_code,
                    "url": str(response.url),
                    "content_type": response.headers.get(
                        "content-type", ""
                    ),
                    "content": body,
                    "attempted_url": url,
                    "error": None,
                }

        except Exception as exc:
            last_error = str(exc)

            if attempt + 1 < attempts:
                await asyncio.sleep(1.2)

    return {
        "status_code": None,
        "url": url,
        "content_type": None,
        "content": None,
        "attempted_url": url,
        "error": last_error or "Connection failed.",
    }


async def fetch_public(
    url: str,
    max_bytes: int = MAX_HTML_BYTES,
    attempts: int = 2,
    try_alternate: bool = False
):
    """
    Fetch a public IBPS resource.

    For PDF candidates, try_alternate=True enables a second
    attempt using the other official IBPS hostname.
    """

    if not allowed_url(url):
        raise ValueError("Only HTTPS resources on ibps.in are permitted.")

    attempts_log = []

    host_urls = candidate_host_urls(
        url,
        try_alternate=try_alternate
    )

    for host_url in host_urls:
        result = await fetch_one_host(
            host_url,
            max_bytes=max_bytes,
            attempts=attempts
        )

        attempts_log.append({
            "url": host_url,
            "status_code": result["status_code"],
            "error": result["error"],
        })

        # A successful HTTP response is returned even if it is
        # a 404. Do not hide a real HTTP result with another host.
        if result["status_code"] is not None:
            result["attempts"] = attempts_log
            return result

    return {
        "status_code": None,
        "url": url,
        "content_type": None,
        "content": None,
        "error": "All permitted hostname attempts failed.",
        "attempts": attempts_log,
    }


# =========================================================
# PDF HELPERS
# =========================================================

def is_pdf(data: bytes) -> bool:
    return bool(data) and data[:1024].find(b"%PDF-") >= 0


def safe_filename(name: str) -> str:
    name = unquote(name or "document.pdf")
    name = name.replace("\\", "/").split("/")[-1]
    name = re.sub(r"[^A-Za-z0-9._() -]", "_", name)
    name = name.strip(" .")

    if not name:
        name = "document.pdf"

    if not name.lower().endswith(".pdf"):
        name += ".pdf"

    return name[:150]


def pdf_details(data: bytes, fallback_name: str):
    details = {
        "title": fallback_name,
        "page_count": None,
        "metadata_available": False,
    }

    try:
        reader = PdfReader(io.BytesIO(data), strict=False)

        details["page_count"] = len(reader.pages)

        metadata = reader.metadata

        if metadata and metadata.title:
            title = str(metadata.title).strip()

            if title:
                details["title"] = title
                details["metadata_available"] = True

    except Exception as exc:
        details["metadata_error"] = str(exc)

    return details


def file_record(url: str, data: bytes, source: str, served_url=None):
    filename = safe_filename(
        urlparse(url).path.split("/")[-1]
    )

    details = pdf_details(data, filename)

    return {
        "url": url,
        "served_url": served_url or url,
        "filename": filename,
        "title": details["title"],
        "page_count": details["page_count"],
        "metadata_available": details["metadata_available"],
        "size_bytes": len(data),
        "size_kb": round(len(data) / 1024, 2),
        "sha256": hashlib.sha256(data).hexdigest(),
        "source": source,
        "download_api": "/api/download?url=" + url,
    }


# =========================================================
# HTML AND WORDPRESS PARSER
# =========================================================

class IBPSPageParser(HTMLParser):

    def __init__(self):
        super().__init__()

        self.iframes = []
        self.scripts = []
        self.pdf_elements = []
        self.special_elements = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)

        if tag == "iframe":
            self.iframes.append({
                "src": a.get("src", ""),
                "id": a.get("id", ""),
                "name": a.get("name", ""),
                "title": a.get("title", ""),
            })

        if tag == "script":
            src = a.get("src")

            if src:
                self.scripts.append(src)

        element_id = a.get("id", "")

        if element_id in (
            "pdfNameD",
            "protectPdfD",
            "pdfNameT",
            "protectPdfT"
        ):
            self.special_elements.append({
                "tag": tag,
                "id": element_id,
                "title": a.get("title", ""),
                "src": a.get("src", ""),
                "name": a.get("name", ""),
                "attributes": a,
            })

        classes = a.get("class", "").split()

        if "openpdf" in classes or "tenderpdf" in classes:
            self.pdf_elements.append({
                "type": (
                    "openpdf" if "openpdf" in classes
                    else "tenderpdf"
                ),
                "attributes": a,
            })


def extract_page_id(html: str):
    patterns = [
        r"page-id-(\d+)",
        r"postid-(\d+)",
        r"""wp-json/wp/v2/pages/(\d+)""",
    ]

    for pattern in patterns:
        match = re.search(pattern, html, flags=re.I)

        if match:
            return match.group(1)

    return None


def extract_js_paths(js_text: str):
    result = {}

    names = {
        "PDFPath": "career_pdf_path",
        "TenderPDFPath": "tender_pdf_path",
        "UPLOADEDFILEPath": "uploaded_file_path",
    }

    for variable, output_name in names.items():
        pattern = (
            r"""(?:var|let|const)\s+"""
            + re.escape(variable)
            + r"""\s*=\s*["']([^"']+)["']"""
        )

        match = re.search(pattern, js_text)

        if match:
            result[output_name] = match.group(1)

    return result


def extract_pdf_urls(text: str, base_url: str):
    found = []

    if not text:
        return found

    patterns = [
        r"""https?://[^\s"'<>]+?\.pdf(?:\?[^\s"'<>]*)?""",
        r"""["']([^"'<>]+?\.pdf(?:\?[^"'<>]*)?)["']""",
    ]

    for pattern in patterns:
        for match in re.findall(pattern, text, flags=re.I):
            value = match if isinstance(match, str) else match[0]
            value = value.strip().rstrip("),;")
            absolute = urljoin(base_url, value)

            if allowed_url(absolute) and absolute not in found:
                found.append(absolute)

    return found


def extract_metadata_filenames(elements):
    filenames = []

    for element in elements:
        element_id = element.get("id", "")
        title = element.get("title", "")

        if (
            element_id in ("pdfNameD", "pdfNameT")
            and title
            and title.lower().endswith(".pdf")
        ):
            filenames.append({
                "filename": safe_filename(title),
                "source": f"public HTML element #{element_id}",
            })

    return filenames


# =========================================================
# REQUEST MODELS
# =========================================================

class InspectRequest(BaseModel):
    url: str


class DownloadAllRequest(BaseModel):
    urls: list[str]


# =========================================================
# HOME PAGE
# =========================================================

@app.get("/", response_class=HTMLResponse)
async def home():

    return """
<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IBPS PDF Extractor v3.6</title>

<style>
* { box-sizing: border-box; }

body {
    margin: 0;
    padding: 22px;
    background: #f3f5fa;
    color: #20283a;
    font-family: Arial, sans-serif;
}

.container {
    max-width: 1000px;
    margin: auto;
}

.header {
    background: linear-gradient(120deg, #182c61, #3856a5);
    color: white;
    padding: 25px;
    border-radius: 14px;
    margin-bottom: 20px;
}

.header h2 { margin: 0 0 8px; }

.panel {
    background: white;
    padding: 22px;
    border-radius: 12px;
    box-shadow: 0 3px 15px #17255410;
    margin-bottom: 18px;
}

input {
    width: 100%;
    padding: 14px;
    border: 1px solid #cbd2df;
    border-radius: 8px;
    font-size: 14px;
    margin: 12px 0;
}

button, .download-link {
    border: 0;
    border-radius: 8px;
    padding: 12px 16px;
    background: #263e80;
    color: white;
    cursor: pointer;
    font-size: 14px;
    text-decoration: none;
    display: inline-block;
}

button:disabled { opacity: .5; cursor: wait; }

.secondary { background: #e9edf7; color: #263e80; }

.success { color: #147a48; font-weight: bold; }

.muted { color: #6b7280; font-size: 13px; }

#status { margin-top: 14px; white-space: pre-wrap; }

.stats {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 10px;
    margin: 16px 0;
}

.stat {
    background: #f2f5fb;
    border-radius: 9px;
    padding: 14px;
}

.stat strong {
    display: block;
    font-size: 23px;
    margin-bottom: 4px;
}

.pdf-card {
    border: 1px solid #dfe4ed;
    border-radius: 11px;
    padding: 17px;
    margin: 13px 0;
    background: white;
}

.pdf-title {
    font-weight: bold;
    font-size: 16px;
    overflow-wrap: anywhere;
}

.pdf-meta {
    color: #626d80;
    font-size: 13px;
    line-height: 1.8;
    margin: 9px 0;
    white-space: pre-line;
}

.pdf-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
}

details { margin-top: 18px; }

pre {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    background: #f1f3f8;
    padding: 14px;
    border-radius: 8px;
    font-size: 12px;
}

.hidden { display: none; }

@media(max-width:600px) {
    body { padding: 12px; }
    .stats { grid-template-columns: 1fr; }
    .panel { padding: 16px; }
}
</style>
</head>

<body>
<div class="container">

<div class="header">
    <h2>IBPS PDF Extractor</h2>
    <div>Universal Document Inspector & Download Manager</div>
    <div style="color:#dbe5ff;margin-top:8px">Version 3.6</div>
</div>

<div class="panel">
    <h3>Inspect IBPS Notification</h3>
    <p class="muted">
        Enter a publicly accessible IBPS notification page.
        Only verified public PDFs will be offered for download.
    </p>

    <input id="url" type="url"
      placeholder="Paste IBPS notification page URL">

    <button id="inspectBtn" onclick="inspectPage()">
        Inspect Page
    </button>

    <div id="status" class="muted"></div>
</div>

<div id="results" class="hidden">

    <div class="panel">
        <h3>Inspection Summary</h3>

        <div class="stats">
            <div class="stat">
                <strong id="candidateCount">0</strong>
                <span class="muted">Candidates checked</span>
            </div>

            <div class="stat">
                <strong id="verifiedCount">0</strong>
                <span class="muted">Verified PDFs</span>
            </div>

            <div class="stat">
                <strong id="pageId">—</strong>
                <span class="muted">WordPress page ID</span>
            </div>
        </div>

        <div id="pageStatus" class="muted"></div>
    </div>

    <div class="panel">
        <h3>Verified Documents</h3>
        <p class="muted">
            Files below returned HTTP 200 and passed PDF signature verification.
        </p>

        <div id="pdfList"></div>

        <button id="downloadAllBtn"
          onclick="downloadAll()"
          class="hidden">
          Download All Verified PDFs (ZIP)
        </button>
    </div>

    <div class="panel">
        <h3>Inspection Diagnostics</h3>
        <details>
            <summary>View technical inspection report</summary>
            <pre id="diagnostics"></pre>
        </details>
    </div>

</div>
</div>

<script>
let verifiedFiles = [];

function formatSize(bytes) {
    if (bytes < 1024) return bytes + " bytes";
    if (bytes < 1024 * 1024)
        return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(2) + " MB";
}

async function inspectPage() {
    const url = document.getElementById("url").value.trim();
    const status = document.getElementById("status");
    const button = document.getElementById("inspectBtn");
    const results = document.getElementById("results");

    if (!url) {
        status.textContent = "Please enter an IBPS page URL.";
        return;
    }

    button.disabled = true;
    status.textContent = "Inspecting page and checking public PDF resources...";
    results.classList.add("hidden");

    try {
        const response = await fetch("/api/inspect", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({url})
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Inspection failed.");
        }

        verifiedFiles = data.verified_pdfs || [];

        document.getElementById("candidateCount").textContent =
            data.summary.candidate_count;

        document.getElementById("verifiedCount").textContent =
            data.summary.verified_pdf_count;

        document.getElementById("pageId").textContent =
            data.wordpress_api.page_id || "Not found";

        document.getElementById("pageStatus").textContent =
            "Page HTTP status: " + data.page.http_status +
            " | Protected-content marker: " +
            (data.protected_content_marker ? "Detected" : "Not detected");

        const list = document.getElementById("pdfList");
        list.innerHTML = "";

        if (verifiedFiles.length === 0) {
            list.textContent = "No verified public PDFs were found.";
        }

        verifiedFiles.forEach(file => {
            const card = document.createElement("div");
            card.className = "pdf-card";

            const title = document.createElement("div");
            title.className = "pdf-title";
            title.textContent = file.title || file.filename;

            const badge = document.createElement("div");
            badge.className = "success";
            badge.textContent = "✓ PDF signature verified";

            const meta = document.createElement("div");
            meta.className = "pdf-meta";
            meta.textContent =
                "Filename: " + file.filename +
                "\\nFile size: " + formatSize(file.size_bytes) +
                "\\nPages: " +
                (file.page_count === null ? "Not available" : file.page_count) +
                "\\nServed hostname: " + (new URL(file.served_url)).hostname +
                "\\nSHA-256: " + file.sha256;

            const actions = document.createElement("div");
            actions.className = "pdf-actions";

            const download = document.createElement("a");
            download.className = "download-link";
            download.textContent = "Download PDF";
            download.href = "/api/download?url=" +
                encodeURIComponent(file.url);

            const open = document.createElement("a");
            open.className = "download-link secondary";
            open.textContent = "Open Original";
            open.href = file.served_url;
            open.target = "_blank";
            open.rel = "noopener noreferrer";

            actions.appendChild(download);
            actions.appendChild(open);

            card.appendChild(title);
            card.appendChild(badge);
            card.appendChild(meta);
            card.appendChild(actions);

            list.appendChild(card);
        });

        const allButton = document.getElementById("downloadAllBtn");

        if (verifiedFiles.length > 0) {
            allButton.classList.remove("hidden");
        } else {
            allButton.classList.add("hidden");
        }

        document.getElementById("diagnostics").textContent =
            JSON.stringify(data, null, 2);

        results.classList.remove("hidden");
        status.textContent = "Inspection completed.";

    } catch (error) {
        status.textContent = "Error: " + error.message;
    } finally {
        button.disabled = false;
    }
}

async function downloadAll() {
    const button = document.getElementById("downloadAllBtn");
    const status = document.getElementById("status");

    if (!verifiedFiles.length) {
        status.textContent = "No verified PDFs available.";
        return;
    }

    button.disabled = true;
    status.textContent = "Preparing ZIP file...";

    try {
        const response = await fetch("/api/download-all", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({
                urls: verifiedFiles.map(file => file.url)
            })
        });

        if (!response.ok) {
            const error = await response.json();
            throw new Error(error.detail || "ZIP generation failed.");
        }

        const blob = await response.blob();
        const objectUrl = URL.createObjectURL(blob);

        const link = document.createElement("a");
        link.href = objectUrl;
        link.download = "IBPS_Verified_PDFs.zip";

        document.body.appendChild(link);
        link.click();
        link.remove();

        URL.revokeObjectURL(objectUrl);
        status.textContent = "ZIP download started.";

    } catch (error) {
        status.textContent = "Download error: " + error.message;
    } finally {
        button.disabled = false;
    }
}
</script>
</body>
</html>
"""


# =========================================================
# HEALTH
# =========================================================

@app.get("/health")
async def health():
    return {
        "status": "ok",
        "application": "IBPS PDF Extractor",
        "version": APP_VERSION,
    }


# =========================================================
# INSPECTION ENGINE
# =========================================================

@app.post("/api/inspect")
async def inspect_page(request: InspectRequest):

    page_url = request.url.strip()

    if not allowed_url(page_url):
        raise HTTPException(
            status_code=400,
            detail="Only HTTPS URLs on ibps.in are permitted."
        )

    page_response = await fetch_public(
        page_url,
        max_bytes=MAX_HTML_BYTES,
        try_alternate=True
    )

    if page_response["status_code"] != 200:
        raise HTTPException(
            status_code=502,
            detail=(
                "Page could not be loaded. "
                + str(page_response.get("error"))
            )
        )

    if "html" not in page_response["content_type"].lower():
        raise HTTPException(
            status_code=400,
            detail="The supplied resource is not an HTML page."
        )

    html = page_response["content"].decode(
        "utf-8", errors="replace"
    )

    final_url = page_response["url"]

    parser = IBPSPageParser()
    parser.feed(html)

    result = {
        "application": "IBPS PDF Extractor",
        "version": APP_VERSION,
        "page": {
            "requested_url": page_url,
            "final_url": final_url,
            "http_status": page_response["status_code"],
            "content_type": page_response["content_type"],
            "connection_attempts": page_response.get("attempts", []),
        },
        "wordpress_api": {
            "detected": False,
            "page_id": None,
            "api_url": None,
            "http_status": None,
            "metadata_filenames": [],
            "metadata_elements": [],
            "error": None,
        },
        "public_javascript": {
            "scripts_found": 0,
            "scripts_checked": 0,
            "paths": {},
            "errors": [],
        },
        "page_elements": {
            "iframes": parser.iframes,
            "pdf_buttons": parser.pdf_elements,
            "special_elements": parser.special_elements,
        },
        "protected_content_marker": bool(
            re.search(
                r"content\s+is\s+protected",
                html,
                flags=re.I
            )
        ),
        "candidates": [],
        "candidate_checks": [],
        "verified_pdfs": [],
    }

    # -----------------------------------------------------
    # Public WordPress REST API
    # -----------------------------------------------------

    page_id = extract_page_id(html)
    result["wordpress_api"]["page_id"] = page_id

    if page_id:
        api_url = urljoin(
            final_url,
            f"/index.php/wp-json/wp/v2/pages/{page_id}"
        )

        result["wordpress_api"]["detected"] = True
        result["wordpress_api"]["api_url"] = api_url

        try:
            api_response = await fetch_public(
                api_url,
                max_bytes=MAX_HTML_BYTES,
                try_alternate=True
            )

            result["wordpress_api"]["http_status"] = (
                api_response["status_code"]
            )

            if (
                api_response["status_code"] == 200
                and "json" in api_response["content_type"].lower()
            ):
                api_data = json.loads(
                    api_response["content"].decode(
                        "utf-8", errors="replace"
                    )
                )

                rendered = (
                    api_data.get("content", {}).get("rendered", "")
                )

                api_parser = IBPSPageParser()
                api_parser.feed(rendered)

                metadata = extract_metadata_filenames(
                    api_parser.special_elements
                )

                result["wordpress_api"]["metadata_filenames"] = metadata
                result["wordpress_api"]["metadata_elements"] = (
                    api_parser.special_elements
                )

                for pdf_url in extract_pdf_urls(rendered, final_url):
                    result["candidates"].append({
                        "url": pdf_url,
                        "source": "public WordPress REST API rendered content",
                    })

            else:
                result["wordpress_api"]["error"] = (
                    "REST API did not return a JSON page record."
                )

        except Exception as exc:
            result["wordpress_api"]["error"] = str(exc)

    else:
        result["wordpress_api"]["error"] = (
            "No WordPress page ID found in public HTML."
        )

    # -----------------------------------------------------
    # Public JavaScript inspection
    # -----------------------------------------------------

    script_urls = []

    for script in parser.scripts:
        absolute = urljoin(final_url, script)

        if allowed_url(absolute) and absolute not in script_urls:
            script_urls.append(absolute)

    result["public_javascript"]["scripts_found"] = len(script_urls)

    discovered_paths = {}

    for script_url in script_urls[:12]:
        try:
            script_response = await fetch_public(
                script_url,
                max_bytes=MAX_HTML_BYTES,
                try_alternate=True
            )

            if script_response["status_code"] != 200:
                result["public_javascript"]["errors"].append({
                    "url": script_url,
                    "status": script_response["status_code"],
                    "error": script_response.get("error"),
                })
                continue

            js_text = script_response["content"].decode(
                "utf-8", errors="replace"
            )

            result["public_javascript"]["scripts_checked"] += 1

            discovered_paths.update(extract_js_paths(js_text))

            for pdf_url in extract_pdf_urls(js_text, script_url):
                result["candidates"].append({
                    "url": pdf_url,
                    "source": "explicit PDF reference in public JavaScript",
                })

        except Exception as exc:
            result["public_javascript"]["errors"].append({
                "url": script_url,
                "error": str(exc),
            })

    custom_js_url = urljoin(
        final_url,
        "/wp-content/themes/twentytwentythree/assets/js/custompdf.js"
    )

    if custom_js_url not in script_urls:
        try:
            custom_response = await fetch_public(
                custom_js_url,
                max_bytes=MAX_HTML_BYTES,
                try_alternate=True
            )

            if custom_response["status_code"] == 200:
                custom_text = custom_response["content"].decode(
                    "utf-8", errors="replace"
                )

                result["public_javascript"]["scripts_checked"] += 1

                discovered_paths.update(
                    extract_js_paths(custom_text)
                )

                for pdf_url in extract_pdf_urls(
                    custom_text, custom_js_url
                ):
                    result["candidates"].append({
                        "url": pdf_url,
                        "source": "explicit PDF reference in public custompdf.js",
                    })

        except Exception as exc:
            result["public_javascript"]["errors"].append({
                "url": custom_js_url,
                "error": str(exc),
            })

    result["public_javascript"]["paths"] = discovered_paths

    # -----------------------------------------------------
    # Candidates from public metadata and public paths
    # -----------------------------------------------------

    for item in result["wordpress_api"]["metadata_filenames"]:
        filename = item["filename"]

        for path_key in (
            "career_pdf_path",
            "tender_pdf_path",
            "uploaded_file_path"
        ):
            folder = discovered_paths.get(path_key)

            if not folder:
                continue

            candidate_url = urljoin(
                final_url,
                folder.rstrip("/") + "/" + filename
            )

            if allowed_url(candidate_url):
                result["candidates"].append({
                    "url": candidate_url,
                    "source": (
                        f"{item['source']} + public JavaScript "
                        f"directory setting ({path_key})"
                    ),
                })

    # -----------------------------------------------------
    # Candidate validation with hostname fallback
    # -----------------------------------------------------

    unique_candidates = []
    seen = set()

    for candidate in result["candidates"]:
        url = candidate["url"]

        if url not in seen and allowed_url(url):
            seen.add(url)
            unique_candidates.append(candidate)

    result["candidates"] = unique_candidates

    for candidate in unique_candidates[:20]:
        url = candidate["url"]

        check = {
            "url": url,
            "source": candidate["source"],
            "http_status": None,
            "content_type": None,
            "is_pdf": False,
            "size_bytes": None,
            "served_url": None,
            "attempts": [],
            "message": None,
        }

        try:
            response = await fetch_public(
                url,
                max_bytes=MAX_PDF_BYTES,
                attempts=2,
                try_alternate=True
            )

            check["http_status"] = response["status_code"]
            check["content_type"] = response["content_type"]
            check["served_url"] = response.get("url")
            check["attempts"] = response.get("attempts", [])

            if response["content"] is not None:
                check["size_bytes"] = len(response["content"])

            if (
                response["status_code"] == 200
                and is_pdf(response["content"])
            ):
                check["is_pdf"] = True
                check["message"] = (
                    "Verified PDF: HTTP 200 and PDF signature confirmed."
                )

                result["verified_pdfs"].append(
                    file_record(
                        url,
                        response["content"],
                        candidate["source"],
                        served_url=response["url"]
                    )
                )

            elif response["status_code"] is None:
                check["message"] = (
                    "Connection failed on permitted hostnames: "
                    + str(response.get("attempts", []))
                )

            elif response["status_code"] != 200:
                check["message"] = (
                    f"HTTP {response['status_code']}; not verified."
                )

            else:
                check["message"] = (
                    "HTTP 200, but response did not contain a PDF signature."
                )

        except Exception as exc:
            check["message"] = str(exc)

        result["candidate_checks"].append(check)

    result["summary"] = {
        "candidate_count": len(unique_candidates),
        "verified_pdf_count": len(result["verified_pdfs"]),
        "rejected_or_unverified_count": (
            len(result["candidate_checks"])
            - len(result["verified_pdfs"])
        ),
        "iframe_count": len(parser.iframes),
        "pdf_button_count": len(parser.pdf_elements),
        "special_element_count": len(parser.special_elements),
        "javascript_found": len(script_urls),
        "javascript_checked": (
            result["public_javascript"]["scripts_checked"]
        ),
        "protected_marker_found": result[
            "protected_content_marker"
        ],
    }

    return result


# =========================================================
# INDIVIDUAL PDF DOWNLOAD
# =========================================================

@app.get("/api/download")
async def download_pdf(
    url: str = Query(..., description="Public IBPS PDF URL")
):

    if not allowed_url(url):
        raise HTTPException(
            status_code=400,
            detail="Only HTTPS URLs on ibps.in are permitted."
        )

    response = await fetch_public(
        url,
        max_bytes=MAX_PDF_BYTES,
        attempts=2,
        try_alternate=True
    )

    if response["status_code"] != 200:
        raise HTTPException(
            status_code=404,
            detail=(
                "PDF could not be fetched. "
                + str(response.get("attempts", []))
            )
        )

    data = response["content"]

    if not is_pdf(data):
        raise HTTPException(
            status_code=415,
            detail="Resource is not a verified PDF."
        )

    filename = safe_filename(
        urlparse(response["url"]).path.split("/")[-1]
    )

    return StreamingResponse(
        iter([data]),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(data)),
            "X-Content-SHA256": hashlib.sha256(data).hexdigest(),
        }
    )


# =========================================================
# DOWNLOAD ALL VERIFIED PDFS AS ZIP
# =========================================================

@app.post("/api/download-all")
async def download_all(request: DownloadAllRequest):

    urls = list(dict.fromkeys(request.urls))

    if not urls:
        raise HTTPException(
            status_code=400,
            detail="No PDF URLs were supplied."
        )

    if len(urls) > MAX_BATCH_FILES:
        raise HTTPException(
            status_code=400,
            detail=f"Maximum {MAX_BATCH_FILES} PDFs per ZIP."
        )

    for url in urls:
        if not allowed_url(url):
            raise HTTPException(
                status_code=400,
                detail="Only HTTPS URLs on ibps.in are permitted."
            )

    zip_buffer = io.BytesIO()
    downloaded_count = 0
    used_names = set()

    try:
        with zipfile.ZipFile(
            zip_buffer,
            mode="w",
            compression=zipfile.ZIP_DEFLATED
        ) as archive:

            for url in urls:
                response = await fetch_public(
                    url,
                    max_bytes=MAX_PDF_BYTES,
                    attempts=2,
                    try_alternate=True
                )

                if response["status_code"] != 200:
                    continue

                data = response["content"]

                if not is_pdf(data):
                    continue

                filename = safe_filename(
                    urlparse(response["url"]).path.split("/")[-1]
                )

                original = filename
                counter = 2

                while filename.lower() in used_names:
                    stem = original[:-4]
                    filename = f"{stem}_{counter}.pdf"
                    counter += 1

                used_names.add(filename.lower())

                archive.writestr(filename, data)
                downloaded_count += 1

        if downloaded_count == 0:
            raise HTTPException(
                status_code=404,
                detail="No PDFs passed verification during ZIP creation."
            )

        zip_buffer.seek(0)

        return StreamingResponse(
            zip_buffer,
            media_type="application/zip",
            headers={
                "Content-Disposition":
                    'attachment; filename="IBPS_Verified_PDFs.zip"'
            }
        )

    except HTTPException:
        raise

    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"ZIP creation failed: {str(exc)}"
        )
