
import re
import html
from io import BytesIO
from urllib.parse import urljoin, urlparse, urldefrag
from html.parser import HTMLParser

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel

app = FastAPI(title="Universal Document Inspector")

ALLOWED_HOST = "ibps.in"
TIMEOUT = 25
MAX_BYTES = 25 * 1024 * 1024
MAX_CANDIDATES = 20

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 Chrome/120 Safari/537.36"
    ),
    "Accept": "text/html,application/pdf,*/*",
}


# --------------------------------------------------
# URL VALIDATION
# --------------------------------------------------

def allowed_url(url):
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()

        return (
            parsed.scheme == "https"
            and (host == ALLOWED_HOST or host.endswith("." + ALLOWED_HOST))
            and not parsed.username
            and not parsed.password
        )
    except Exception:
        return False


def clean_url(base_url, value):
    value = html.unescape(str(value).strip().strip("\"'"))

    if not value:
        return None

    if value.lower().startswith(
        ("javascript:", "data:", "mailto:", "#")
    ):
        return None

    absolute = urldefrag(urljoin(base_url, value))[0]

    if not allowed_url(absolute):
        return None

    return absolute


# --------------------------------------------------
# HTML PARSER
# --------------------------------------------------

class PageParser(HTMLParser):

    def __init__(self, base_url):
        super().__init__()
        self.base_url = base_url
        self.candidates = []
        self.scripts = []
        self.viewer_refs = []

    def add_candidate(self, value, source, tag=None, attribute=None):
        url = clean_url(self.base_url, value)

        if not url:
            return

        if not urlparse(url).path.lower().endswith(".pdf"):
            return

        self.candidates.append({
            "url": url,
            "source": source,
            "tag": tag,
            "attribute": attribute,
        })

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        for attr in ("href", "src", "data", "data-src", "data-url"):
            value = attrs.get(attr)

            if not value:
                continue

            if tag in (
                "a", "iframe", "embed", "object",
                "form", "script", "link"
            ):
                self.add_candidate(
                    value,
                    "HTML element attribute",
                    tag,
                    attr,
                )

            url = clean_url(self.base_url, value)

            if url and any(
                word in url.lower()
                for word in ("pdf", "viewer", "document", "iframe")
            ):
                self.viewer_refs.append({
                    "url": url,
                    "tag": tag,
                    "attribute": attr,
                })

        if tag == "script" and attrs.get("src"):
            script_url = clean_url(
                self.base_url,
                attrs["src"]
            )

            if script_url:
                self.scripts.append(script_url)


# --------------------------------------------------
# SCRIPT / SOURCE CANDIDATE EXTRACTION
# --------------------------------------------------

def extract_script_candidates(source, base_url):

    found = []

    pattern = re.compile(
        r"""["']([^"'<>\\\s]+\.pdf(?:\?[^"'<>\\\s]*)?)["']""",
        re.IGNORECASE,
    )

    for match in pattern.finditer(source):

        url = clean_url(base_url, match.group(1))

        if url:
            found.append({
                "url": url,
                "source": "Explicit .pdf string in page source",
                "tag": None,
                "attribute": None,
            })

    return found


# --------------------------------------------------
# PROTECTED CONTENT DETECTION
# --------------------------------------------------

def protected_marker(source):

    markers = [
        "content is protected",
        "content protected",
        "access denied",
        "you are not authorized",
    ]

    lower = source.lower()

    return [
        marker for marker in markers
        if marker in lower
    ]


# --------------------------------------------------
# FETCH OFFICIAL PAGE
# --------------------------------------------------

async def fetch_page(url):

    if not allowed_url(url):
        raise HTTPException(
            status_code=400,
            detail="Only HTTPS IBPS URLs are supported."
        )

    try:
        async with httpx.AsyncClient(
            headers=HEADERS,
            timeout=TIMEOUT,
            follow_redirects=True,
            max_redirects=6,
        ) as client:

            response = await client.get(url)

    except httpx.TimeoutException:
        raise HTTPException(
            status_code=504,
            detail="The IBPS server timed out."
        )

    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Could not reach the IBPS server: {exc}"
        )

    if not allowed_url(str(response.url)):
        raise HTTPException(
            status_code=400,
            detail="Redirect outside the permitted IBPS domain."
        )

    return response


# --------------------------------------------------
# VERIFY PDF CANDIDATE
# --------------------------------------------------

async def validate_candidate(url):

    result = {
        "url": url,
        "status": None,
        "content_type": "",
        "is_pdf": False,
        "downloadable": False,
        "message": "",
    }

    try:
        async with httpx.AsyncClient(
            headers=HEADERS,
            timeout=TIMEOUT,
            follow_redirects=True,
            max_redirects=6,
        ) as client:

            async with client.stream(
                "GET",
                url,
                headers={
                    **HEADERS,
                    "Range": "bytes=0-1023",
                },
            ) as response:

                result["status"] = response.status_code
                result["content_type"] = response.headers.get(
                    "content-type", ""
                )

                if not allowed_url(str(response.url)):
                    result["message"] = (
                        "Redirect outside IBPS domain rejected."
                    )
                    return result

                if response.status_code == 404:
                    result["message"] = "Not found (HTTP 404)."
                    return result

                if response.status_code in (401, 403):
                    result["message"] = (
                        "Access restricted by the server."
                    )
                    return result

                if response.status_code not in (200, 206):
                    result["message"] = (
                        f"Unexpected HTTP status: {response.status_code}."
                    )
                    return result

                first_bytes = await response.aread()

                if first_bytes.startswith(b"%PDF-"):
                    result["is_pdf"] = True
                    result["downloadable"] = True
                    result["message"] = "Verified PDF signature."
                else:
                    result["message"] = (
                        "Response does not contain a PDF signature."
                    )

    except httpx.TimeoutException:
        result["message"] = "Candidate validation timed out."

    except httpx.RequestError as exc:
        result["message"] = f"Validation failed: {exc}"

    return result


# --------------------------------------------------
# MAIN WEB INTERFACE
# --------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def home():

    return HTMLResponse("""
<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>Universal Document Inspector</title>

<style>
body {
    font-family: Arial, sans-serif;
    background: #f3f5f9;
    color: #202633;
    margin: 0;
    padding: 18px;
}

.container {
    max-width: 850px;
    margin: auto;
    background: white;
    padding: 22px;
    border-radius: 14px;
    box-shadow: 0 3px 16px #0001;
}

h2 { color: #263c70; }

input {
    box-sizing: border-box;
    width: 100%;
    padding: 14px;
    border: 1px solid #bbb;
    border-radius: 8px;
    font-size: 16px;
}

button {
    padding: 13px 18px;
    border: 0;
    border-radius: 8px;
    background: #263c70;
    color: white;
    font-size: 15px;
    margin-top: 12px;
    cursor: pointer;
}

button:disabled {
    opacity: .4;
    cursor: not-allowed;
}

.result {
    margin-top: 20px;
    overflow-wrap: anywhere;
    line-height: 1.5;
}

.item {
    border: 1px solid #ddd;
    border-radius: 9px;
    padding: 12px;
    margin: 12px 0;
}

.good {
    color: #14733d;
    font-weight: bold;
}

.bad {
    color: #b3261e;
    font-weight: bold;
}

.small {
    color: #687386;
    font-size: 13px;
}
</style>
</head>

<body>

<div class="container">

<h2>Universal Document Inspector</h2>

<p>
Inspect publicly accessible IBPS pages and verify PDF resources.
</p>

<input
    id="url"
    type="url"
    placeholder="Paste the official IBPS page URL"
>

<button onclick="inspectPage()">Inspect Page</button>

<div id="result" class="result"></div>

</div>

<script>

function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, c => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    }[c]));
}


async function inspectPage() {

    const url = document.getElementById("url").value.trim();
    const out = document.getElementById("result");

    if (!url) {
        out.textContent = "Please enter a URL.";
        return;
    }

    out.textContent = "Inspecting page and validating PDF candidates...";

    try {

        const response = await fetch("/api/inspect", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({url})
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Inspection failed.");
        }

        let output = `
        <div class="item">

        <b>Page status:</b>
        ${escapeHtml(data.status)}<br>

        <b>Final URL:</b>
        ${escapeHtml(data.final_url)}<br>

        <b>Content type:</b>
        ${escapeHtml(data.content_type)}<br>

        <b>PDF response:</b>
        ${data.is_pdf ? "Yes" : "No"}<br>

        <b>Protected markers:</b>
        ${escapeHtml(
            (data.protected_markers || []).join(", ") || "None detected"
        )}

        </div>
        `;

        if (data.is_pdf) {
            output += `
            <p class="good">The page returned a verified PDF.</p>
            <button onclick="downloadUrl('${encodeURIComponent(data.final_url)}')">
            Download verified PDF
            </button>
            `;
        }

        const candidates = data.pdf_candidates || [];

        const verified = candidates.filter(c => c.downloadable);
        const rejected = candidates.filter(c => !c.downloadable);

        output += `<h3>Verified PDF files (${verified.length})</h3>`;

        if (verified.length === 0) {

            output += `
            <div class="item">
                <span class="bad">
                No publicly accessible PDF found.
                </span>

                <p class="small">
                No candidate returned a verified PDF signature.
                </p>
            </div>
            `;
        }

        verified.forEach((candidate, index) => {

            output += `
            <div class="item">

                <b>Verified PDF ${index + 1}</b><br>

                <span class="good">
                PDF signature verified
                </span><br>

                <span class="small">
                ${escapeHtml(candidate.url)}
                </span><br>

                <button onclick="downloadUrl('${encodeURIComponent(candidate.url)}')">
                Download original PDF
                </button>

            </div>
            `;

        });

        output += `<h3>Rejected candidates (${rejected.length})</h3>`;

        rejected.forEach((candidate, index) => {

            output += `
            <div class="item">

                <b>Rejected candidate ${index + 1}</b><br>

                <span class="bad">
                ${escapeHtml(candidate.message)}
                </span><br>

                <span class="small">
                HTTP: ${escapeHtml(candidate.status)}
                | Type: ${escapeHtml(candidate.content_type)}
                </span><br>

                <span class="small">
                ${escapeHtml(candidate.url)}
                </span><br>

                <span class="small">
                Source: ${escapeHtml(candidate.source)}
                </span>

            </div>
            `;

        });

        output += `<h3>Viewer references</h3>`;

        const viewers = data.viewer_references || [];

        output += `<p>${viewers.length} reference(s) found.</p>`;

        viewers.forEach(viewer => {

            output += `
            <div class="item small">
                ${escapeHtml(viewer.tag)}
                /
                ${escapeHtml(viewer.attribute)}
                <br>
                ${escapeHtml(viewer.url)}
            </div>
            `;

        });

        output += `
        <h3>Page diagnosis</h3>
        <p>${escapeHtml(data.message)}</p>
        `;

        out.innerHTML = output;

    } catch (error) {

        out.textContent = "Error: " + error.message;

    }
}


function downloadUrl(url) {
    window.location.href = "/api/download?url=" + url;
}

</script>

</body>
</html>
""")


# --------------------------------------------------
# INSPECTION API
# --------------------------------------------------

class InspectRequest(BaseModel):
    url: str


@app.post("/api/inspect")
async def inspect(request: InspectRequest):

    page = await fetch_page(request.url)

    content_type = page.headers.get("content-type", "")
    raw = page.content

    if raw.startswith(b"%PDF-"):

        return {
            "requested_url": request.url,
            "final_url": str(page.url),
            "status": page.status_code,
            "content_type": content_type,
            "is_pdf": True,
            "protected_markers": [],
            "pdf_candidates": [],
            "viewer_references": [],
            "message": "The requested page returned an actual PDF.",
        }

    raw = raw[:MAX_BYTES]

    source = raw.decode("utf-8", errors="replace")

    parser = PageParser(str(page.url))
    parser.feed(source)

    candidates = (
        parser.candidates
        + extract_script_candidates(source, str(page.url))
    )

    unique = {}

    for item in candidates:
        key = item["url"]

        if key not in unique:
            unique[key] = item

    validated = []

    for item in list(unique.values())[:MAX_CANDIDATES]:

        result = await validate_candidate(item["url"])

        result["source"] = item["source"]
        result["tag"] = item["tag"]
        result["attribute"] = item["attribute"]

        validated.append(result)

    markers = protected_marker(source)

    verified_count = sum(
        1 for item in validated
        if item["downloadable"]
    )

    if markers and verified_count == 0:

        message = (
            "PROTECTED HTML RESPONSE: The page contains a "
            "protected-content marker. No publicly accessible "
            "PDF was verified."
        )

    elif verified_count > 0:

        message = (
            f"{verified_count} publicly accessible PDF resource(s) "
            "verified successfully."
        )

    elif markers:

        message = (
            "Protected-content marker detected. "
            "No verified PDF resource found."
        )

    else:

        message = (
            "No publicly accessible PDF resource was verified on this page."
        )

    return {

        "requested_url": request.url,
        "final_url": str(page.url),

        "status": page.status_code,
        "content_type": content_type,

        "content_length": page.headers.get("content-length"),

        "is_pdf": False,

        "protected_markers": markers,

        "pdf_candidates": validated,

        "viewer_references": parser.viewer_refs[:30],

        "script_files": parser.scripts[:30],

        "html_bytes_inspected": len(raw),

        "message": message,

    }


# --------------------------------------------------
# ORIGINAL PDF DOWNLOAD API
# --------------------------------------------------

@app.get("/api/download")
async def download(url: str):

    if not allowed_url(url):
        raise HTTPException(
            status_code=400,
            detail="Only HTTPS IBPS URLs are supported."
        )

    try:

        async with httpx.AsyncClient(
            headers=HEADERS,
            timeout=TIMEOUT,
            follow_redirects=True,
            max_redirects=6,
        ) as client:

            response = await client.get(url)

    except httpx.RequestError as exc:

        raise HTTPException(
            status_code=502,
            detail=f"Download request failed: {exc}"
        )

    if not allowed_url(str(response.url)):

        raise HTTPException(
            status_code=400,
            detail="Redirect outside IBPS domain rejected."
        )

    if response.status_code != 200:

        raise HTTPException(
            status_code=response.status_code,
            detail=f"Server returned HTTP {response.status_code}."
        )

    if not response.content.startswith(b"%PDF-"):

        raise HTTPException(
            status_code=415,
            detail="The server did not return a verified PDF file."
        )

    if len(response.content) > MAX_BYTES:

        raise HTTPException(
            status_code=413,
            detail="PDF exceeds the configured size limit."
        )

    filename = urlparse(str(response.url)).path.split("/")[-1]

    filename = re.sub(
        r"[^A-Za-z0-9._-]",
        "_",
        filename
    ) or "document.pdf"

    return StreamingResponse(
        BytesIO(response.content),
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{filename}"'
            )
        },
    )


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.get("/health")
async def health():

    return {
        "status": "ok",
        "service": "Universal Document Inspector"
    }
