
import asyncio
import hashlib
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, unquote

import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel


APP_VERSION = "3.4"

ALLOWED_HOSTS = {"ibps.in", "www.ibps.in"}
MAX_HTML_BYTES = 5 * 1024 * 1024
MAX_PDF_BYTES = 40 * 1024 * 1024
TIMEOUT = httpx.Timeout(25.0, connect=12.0)
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

app = FastAPI(
    title="IBPS PDF Extractor",
    version=APP_VERSION
)


# ---------------------------------------------------------
# SECURITY AND FETCHING
# ---------------------------------------------------------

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


async def fetch_public(
    url: str,
    max_bytes: int = MAX_HTML_BYTES,
    attempts: int = 2
):
    """
    Fetch only publicly accessible HTTPS resources on ibps.in.
    Redirects are checked individually.
    """

    if not allowed_url(url):
        raise ValueError("URL is outside the permitted IBPS domain.")

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
    }

    last_error = None

    for attempt in range(attempts):
        try:
            async with httpx.AsyncClient(
                timeout=TIMEOUT,
                follow_redirects=False,
                headers=headers
            ) as client:

                current_url = url
                response = None

                for _ in range(6):
                    if not allowed_url(current_url):
                        raise ValueError(
                            "Redirect destination is outside the permitted domain."
                        )

                    response = await client.get(
                        current_url,
                        headers=headers
                    )

                    if response.status_code in (301, 302, 303, 307, 308):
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
                        f"Response exceeded the {max_bytes} byte limit."
                    )

                return {
                    "status_code": response.status_code,
                    "url": str(response.url),
                    "content_type": response.headers.get(
                        "content-type", ""
                    ),
                    "content": body,
                    "headers": dict(response.headers),
                }

        except Exception as exc:
            last_error = str(exc)

            if attempt + 1 < attempts:
                await asyncio.sleep(1.0)

    raise ValueError(last_error or "Unable to fetch public resource.")


def is_pdf(data: bytes) -> bool:
    return data[:1024].find(b"%PDF-") >= 0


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


# ---------------------------------------------------------
# HTML PARSER
# ---------------------------------------------------------

class IBPSPageParser(HTMLParser):

    def __init__(self):
        super().__init__()

        self.links = []
        self.iframes = []
        self.embeds = []
        self.objects = []
        self.scripts = []
        self.stylesheets = []
        self.forms = []
        self.pdf_elements = []
        self.special_elements = []

        self.page_classes = []
        self.current_script = False
        self.script_buffer = []

        self.current_special = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)

        if tag == "body":
            self.page_classes = a.get("class", "").split()

        if tag == "a":
            href = a.get("href")
            if href:
                self.links.append({
                    "href": href,
                    "text": a.get("title", ""),
                    "download": a.get("download", ""),
                })

        if tag == "iframe":
            self.iframes.append({
                "src": a.get("src", ""),
                "id": a.get("id", ""),
                "name": a.get("name", ""),
                "title": a.get("title", ""),
            })

        if tag == "embed":
            self.embeds.append({
                "src": a.get("src", ""),
                "type": a.get("type", ""),
            })

        if tag == "object":
            self.objects.append({
                "data": a.get("data", ""),
                "type": a.get("type", ""),
            })

        if tag == "script":
            src = a.get("src")
            if src:
                self.scripts.append(src)
            else:
                self.current_script = True
                self.script_buffer = []

        if tag == "link":
            href = a.get("href", "")
            rel = a.get("rel", "").lower()
            if href and ("stylesheet" in rel or "alternate" in rel):
                self.stylesheets.append({
                    "href": href,
                    "rel": rel,
                    "type": a.get("type", ""),
                })

        if tag == "form":
            self.forms.append({
                "action": a.get("action", ""),
                "method": a.get("method", ""),
            })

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
                "data": a.get("data", ""),
                "attributes": a,
            })

        if "openpdf" in a.get("class", "").split():
            self.pdf_elements.append({
                "type": "openpdf",
                "attributes": a,
            })

        if "tenderpdf" in a.get("class", "").split():
            self.pdf_elements.append({
                "type": "tenderpdf",
                "attributes": a,
            })

        if tag not in ("script", "iframe", "embed", "object"):
            if self.current_special:
                self.current_special["text"] += ""

    def handle_data(self, data):
        if self.current_script:
            self.script_buffer.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self.current_script:
            self.scripts.append({
                "inline": "".join(self.script_buffer)
            })
            self.current_script = False
            self.script_buffer = []


# ---------------------------------------------------------
# URL AND PDF REFERENCE HELPERS
# ---------------------------------------------------------

def extract_pdf_urls(text: str, base_url: str):
    found = []

    if not text:
        return found

    patterns = [
        r"""https?://[^\s"'<>]+?\.pdf(?:\?[^\s"'<>]*)?""",
        r"""["']([^"'<>]+?\.pdf(?:\?[^"'<>]*)?)["']""",
        r"""(?:href|src|data)\s*=\s*["']([^"']+?\.pdf(?:\?[^"']*)?)["']""",
    ]

    for pattern in patterns:
        for match in re.findall(pattern, text, flags=re.I):
            value = match if isinstance(match, str) else match[0]
            value = value.strip().rstrip("),;")

            absolute = urljoin(base_url, value)

            if allowed_url(absolute) and absolute not in found:
                found.append(absolute)

    return found


def extract_wp_page_id(html: str, parser: IBPSPageParser):
    """
    Discover a WordPress page ID from public HTML metadata.
    """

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
    """
    Read static public path declarations only.
    JavaScript is never executed.
    """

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


def find_filename_from_metadata(elements):
    filenames = []

    for element in elements:
        element_id = element.get("id", "")
        title = element.get("title", "")
        data = element.get("data", "")

        if element_id in ("pdfNameD", "pdfNameT"):
            value = title or data

            if value and value.lower().endswith(".pdf"):
                filenames.append({
                    "filename": safe_filename(value),
                    "source": f"public HTML element #{element_id}",
                })

    return filenames


# ---------------------------------------------------------
# MAIN INSPECTION
# ---------------------------------------------------------

class InspectRequest(BaseModel):
    url: str


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "application": "IBPS PDF Extractor",
        "version": APP_VERSION,
    }


@app.get("/", response_class=HTMLResponse)
async def home():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>IBPS PDF Extractor v3.4</title>
        <style>
            body {
                font-family: Arial, sans-serif;
                max-width: 900px;
                margin: 35px auto;
                padding: 0 18px;
                background: #f5f6fa;
                color: #202533;
            }
            .card {
                background: white;
                padding: 24px;
                border-radius: 12px;
                box-shadow: 0 3px 14px #0001;
            }
            input {
                box-sizing: border-box;
                width: 100%;
                padding: 13px;
                border: 1px solid #ccd1dc;
                border-radius: 7px;
                margin: 12px 0;
                font-size: 15px;
            }
            button {
                padding: 12px 20px;
                border: 0;
                background: #263d79;
                color: white;
                border-radius: 7px;
                cursor: pointer;
                font-size: 15px;
            }
            pre {
                white-space: pre-wrap;
                overflow-wrap: anywhere;
                background: #f0f2f7;
                padding: 15px;
                border-radius: 8px;
            }
            .muted { color: #667085; }
        </style>
    </head>
    <body>
        <div class="card">
            <h2>IBPS PDF Extractor</h2>
            <p class="muted">Universal Document Inspector — Version 3.4</p>
            <label>IBPS notification page URL</label>
            <input id="url" type="url"
              placeholder="https://www.ibps.in/index.php/notification-page/"
              value="https://www.ibps.in/index.php/notification-under-crp-csa-xvi-23dec26/">
            <button onclick="inspectPage()">Inspect Page</button>
            <h3>Inspection Results</h3>
            <pre id="result">Enter a public IBPS page URL and select Inspect Page.</pre>
        </div>
        <script>
            async function inspectPage() {
                const url = document.getElementById("url").value.trim();
                const result = document.getElementById("result");

                result.textContent = "Inspecting public page...";

                try {
                    const response = await fetch("/api/inspect", {
                        method: "POST",
                        headers: {"Content-Type": "application/json"},
                        body: JSON.stringify({url})
                    });

                    const data = await response.json();

                    if (!response.ok) {
                        result.textContent = JSON.stringify(data, null, 2);
                        return;
                    }

                    result.textContent = JSON.stringify(data, null, 2);

                } catch (error) {
                    result.textContent = "Error: " + error;
                }
            }
        </script>
    </body>
    </html>
    """


@app.post("/api/inspect")
async def inspect_page(request: InspectRequest):

    page_url = request.url.strip()

    if not allowed_url(page_url):
        raise HTTPException(
            status_code=400,
            detail="Only HTTPS URLs on ibps.in are permitted."
        )

    try:
        page_response = await fetch_public(
            page_url,
            max_bytes=MAX_HTML_BYTES
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc))

    if page_response["status_code"] != 200:
        raise HTTPException(
            status_code=502,
            detail=f"Page returned HTTP {page_response['status_code']}."
        )

    content_type = page_response["content_type"].lower()

    if "html" not in content_type:
        raise HTTPException(
            status_code=400,
            detail="The supplied URL did not return an HTML page."
        )

    html = page_response["content"].decode(
        "utf-8", errors="replace"
    )

    parser = IBPSPageParser()
    parser.feed(html)

    final_page_url = page_response["url"]

    result = {
        "application": "IBPS PDF Extractor",
        "version": APP_VERSION,
        "page": {
            "requested_url": page_url,
            "final_url": final_page_url,
            "http_status": page_response["status_code"],
            "content_type": page_response["content_type"],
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
            "embeds": parser.embeds,
            "objects": parser.objects,
            "pdf_buttons": parser.pdf_elements,
            "special_elements": parser.special_elements,
            "forms": parser.forms,
            "page_classes": parser.page_classes,
        },
        "protected_content_marker": bool(
            re.search(
                r"content\s+is\s+protected",
                html,
                flags=re.I
            )
        ),
        "candidates": [],
        "verified_pdfs": [],
        "summary": {},
    }

    # -----------------------------------------------------
    # 1. Public WordPress REST API inspection
    # -----------------------------------------------------

    page_id = extract_wp_page_id(html, parser)

    result["wordpress_api"]["page_id"] = page_id

    if page_id:
        api_url = urljoin(
            final_page_url,
            f"/index.php/wp-json/wp/v2/pages/{page_id}"
        )

        result["wordpress_api"]["detected"] = True
        result["wordpress_api"]["api_url"] = api_url

        try:
            api_response = await fetch_public(
                api_url,
                max_bytes=MAX_HTML_BYTES
            )

            result["wordpress_api"]["http_status"] = (
                api_response["status_code"]
            )

            if (
                api_response["status_code"] == 200
                and "json" in api_response["content_type"].lower()
            ):
                import json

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

                metadata_filenames = find_filename_from_metadata(
                    api_parser.special_elements
                )

                result["wordpress_api"][
                    "metadata_filenames"
                ] = metadata_filenames

                result["wordpress_api"][
                    "metadata_elements"
                ] = api_parser.special_elements

                # Also retain any PDF references explicitly present
                # in the public rendered page content.
                for pdf_url in extract_pdf_urls(
                    rendered, final_page_url
                ):
                    result["candidates"].append({
                        "url": pdf_url,
                        "source": "public WordPress REST API rendered content",
                    })

            else:
                result["wordpress_api"]["error"] = (
                    "The REST API did not return a JSON page record."
                )

        except Exception as exc:
            result["wordpress_api"]["error"] = str(exc)

    else:
        result["wordpress_api"]["error"] = (
            "No WordPress page ID was discovered in the public HTML."
        )

    # -----------------------------------------------------
    # 2. Inspect public JavaScript files
    # -----------------------------------------------------

    script_urls = []

    for item in parser.scripts:
        if isinstance(item, str):
            absolute = urljoin(final_page_url, item)

            if allowed_url(absolute) and absolute not in script_urls:
                script_urls.append(absolute)

    result["public_javascript"]["scripts_found"] = len(script_urls)

    discovered_paths = {}

    for script_url in script_urls[:12]:
        try:
            script_response = await fetch_public(
                script_url,
                max_bytes=MAX_HTML_BYTES
            )

            if script_response["status_code"] != 200:
                result["public_javascript"]["errors"].append({
                    "url": script_url,
                    "status": script_response["status_code"],
                })
                continue

            js_text = script_response["content"].decode(
                "utf-8", errors="replace"
            )

            result["public_javascript"]["scripts_checked"] += 1

            paths = extract_js_paths(js_text)

            for key, value in paths.items():
                discovered_paths[key] = value

            for pdf_url in extract_pdf_urls(
                js_text, script_url
            ):
                result["candidates"].append({
                    "url": pdf_url,
                    "source": "explicit PDF reference in public JavaScript",
                })

        except Exception as exc:
            result["public_javascript"]["errors"].append({
                "url": script_url,
                "error": str(exc),
            })

    # Also inspect the publicly referenced custompdf.js if the
    # page did not include it in its script list.
    custom_js_url = urljoin(
        final_page_url,
        "/wp-content/themes/twentytwentythree/assets/js/custompdf.js"
    )

    if custom_js_url not in script_urls:
        try:
            custom_response = await fetch_public(
                custom_js_url,
                max_bytes=MAX_HTML_BYTES
            )

            if custom_response["status_code"] == 200:
                custom_text = custom_response["content"].decode(
                    "utf-8", errors="replace"
                )

                result["public_javascript"]["scripts_checked"] += 1

                paths = extract_js_paths(custom_text)

                for key, value in paths.items():
                    discovered_paths[key] = value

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
    # 3. Build candidates from explicit metadata + public path
    # -----------------------------------------------------

    metadata_filenames = result["wordpress_api"][
        "metadata_filenames"
    ]

    for item in metadata_filenames:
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
                final_page_url,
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
    # 4. Validate each candidate using actual PDF signature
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

        validation = {
            "url": url,
            "source": candidate["source"],
            "http_status": None,
            "content_type": None,
            "is_pdf": False,
            "size_bytes": None,
            "sha256": None,
            "message": None,
        }

        try:
            response = await fetch_public(
                url,
                max_bytes=MAX_PDF_BYTES
            )

            validation["http_status"] = response["status_code"]
            validation["content_type"] = response["content_type"]
            validation["size_bytes"] = len(response["content"])

            if (
                response["status_code"] == 200
                and is_pdf(response["content"])
            ):
                validation["is_pdf"] = True
                validation["sha256"] = hashlib.sha256(
                    response["content"]
                ).hexdigest()
                validation["message"] = (
                    "Verified PDF: HTTP 200 and PDF signature found."
                )

                result["verified_pdfs"].append({
                    "url": url,
                    "filename": safe_filename(
                        urlparse(url).path.split("/")[-1]
                    ),
                    "size_bytes": len(response["content"]),
                    "sha256": validation["sha256"],
                    "download_api": (
                        "/api/download?url="
                        + url
                    ),
                    "source": candidate["source"],
                })

            elif response["status_code"] != 200:
                validation["message"] = (
                    f"HTTP {response['status_code']}; not verified."
                )

            else:
                validation["message"] = (
                    "HTTP 200, but response does not contain a PDF signature."
                )

        except Exception as exc:
            validation["message"] = str(exc)

        result.setdefault("candidate_checks", []).append(validation)

    # -----------------------------------------------------
    # 5. Summary
    # -----------------------------------------------------

    result["summary"] = {
        "candidate_count": len(unique_candidates),
        "verified_pdf_count": len(result["verified_pdfs"]),
        "rejected_or_unverified_count": (
            len(result.get("candidate_checks", []))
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


# ---------------------------------------------------------
# DOWNLOAD ONLY A VERIFIED PUBLIC PDF
# ---------------------------------------------------------

@app.get("/api/download")
async def download_pdf(
    url: str = Query(..., description="Public IBPS PDF URL")
):

    if not allowed_url(url):
        raise HTTPException(
            status_code=400,
            detail="Only HTTPS URLs on ibps.in are permitted."
        )

    try:
        response = await fetch_public(
            url,
            max_bytes=MAX_PDF_BYTES
        )

    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=str(exc)
        )

    if response["status_code"] != 200:
        raise HTTPException(
            status_code=404,
            detail=f"PDF resource returned HTTP {response['status_code']}."
        )

    data = response["content"]

    if not is_pdf(data):
        raise HTTPException(
            status_code=415,
            detail=(
                "The resource is not a verified PDF. "
                "The server did not return a PDF signature."
            )
        )

    filename = safe_filename(
        urlparse(response["url"]).path.split("/")[-1]
    )

    return StreamingResponse(
        iter([data]),
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{filename}"'
            ),
            "Content-Length": str(len(data)),
            "X-Content-SHA256": hashlib.sha256(data).hexdigest(),
        }
    )
