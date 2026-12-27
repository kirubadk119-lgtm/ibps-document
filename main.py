
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel, HttpUrl
from urllib.parse import urljoin, urlparse
import httpx
import re
import hashlib
import io

app = FastAPI(
    title="IBPS Universal Document Inspector",
    version="2.0.0"
)

MAX_BYTES = 25 * 1024 * 1024


class InspectRequest(BaseModel):
    url: HttpUrl


def allowed_url(value: str) -> bool:
    p = urlparse(value)
    host = (p.hostname or "").lower().rstrip(".")

    return (
        p.scheme == "https"
        and (host == "ibps.in" or host.endswith(".ibps.in"))
    )


async def fetch(url: str):
    if not allowed_url(url):
        raise HTTPException(
            400,
            "Only HTTPS URLs on ibps.in are allowed."
        )

    timeout = httpx.Timeout(
        25,
        connect=12,
        read=25
    )

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        headers={
            "User-Agent":
            "Mozilla/5.0 (compatible; IBPS-Document-Inspector/2.0)"
        }
    ) as client:

        current = url
        redirects = []

        for _ in range(6):

            if not allowed_url(current):
                raise HTTPException(
                    403,
                    "Redirect leaves the allowed IBPS domain."
                )

            response = await client.get(current)

            redirects.append({
                "url": current,
                "status": response.status_code
            })

            if response.is_redirect:
                current = urljoin(
                    current,
                    response.headers.get("location", "")
                )
                continue

            return response, redirects

    raise HTTPException(502, "Too many redirects.")


def resolve_candidate(base_url, raw):

    raw = raw.strip().strip("'\"")

    if not raw or raw.startswith((
        "javascript:", "data:", "#", "mailto:"
    )):
        return None

    candidate = urljoin(base_url, raw)

    return candidate if allowed_url(candidate) else None


@app.get("/", response_class=HTMLResponse)
async def home():
    return HTML


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/manifest.webmanifest")
async def manifest():
    return {
        "name": "IBPS Universal Document Inspector",
        "short_name": "IBPS Docs",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#f4f6fa",
        "theme_color": "#2458b8"
    }


@app.post("/api/inspect")
async def inspect(req: InspectRequest):

    requested = str(req.url)

    response, redirects = await fetch(requested)

    body = response.content

    if len(body) > MAX_BYTES:
        raise HTTPException(
            413,
            "Response exceeds inspection size limit."
        )

    ctype = response.headers.get("content-type", "")

    is_pdf = (
        body.startswith(b"%PDF-")
        or "application/pdf" in ctype.lower()
    )

    if is_pdf:
        return {
            "requested_url": requested,
            "final_url": str(response.url),
            "redirects": redirects,
            "status": response.status_code,
            "content_type": ctype,
            "content_length": response.headers.get(
                "content-length"
            ),
            "is_pdf": True,
            "pdf_links": [],
            "viewer_references": [],
            "message": "Original PDF bytes are publicly accessible."
        }

    html = body.decode(
        response.encoding or "utf-8",
        errors="replace"
    )

    candidates = {}

    def add(raw, kind):

        url = resolve_candidate(
            str(response.url),
            raw
        )

        if url:
            candidates.setdefault(
                url, set()
            ).add(kind)

    patterns = [
        (
            "iframe",
            r"<iframe\b[^>]*\bsrc\s*=\s*['\"]([^'\"]+)"
        ),
        (
            "embed",
            r"<embed\b[^>]*\bsrc\s*=\s*['\"]([^'\"]+)"
        ),
        (
            "object",
            r"<object\b[^>]*\bdata\s*=\s*['\"]([^'\"]+)"
        ),
        (
            "script",
            r"<script\b[^>]*\bsrc\s*=\s*['\"]([^'\"]+)"
        ),
        (
            "link",
            r"<link\b[^>]*\bhref\s*=\s*['\"]([^'\"]+)"
        ),
        (
            "anchor",
            r"<a\b[^>]*\bhref\s*=\s*['\"]([^'\"]+)"
        ),
        (
            "form",
            r"<form\b[^>]*\baction\s*=\s*['\"]([^'\"]+)"
        )
    ]

    for kind, pattern in patterns:

        for match in re.finditer(
            pattern, html, re.I
        ):
            add(match.group(1), kind)

    quoted_string_pattern = r"""['"]([^'"\\\s<>]{1,1000})['"]"""

    for match in re.finditer(
        quoted_string_pattern, html
    ):

        value = match.group(1)

        if re.search(
            r"(?:[.]pdf(?:[?#]|$)|document|viewer|handout|download|file)",
            value,
            re.I
        ):
            add(value, "script/config reference")

    pdf_links = []
    viewer_refs = []

    for url, kinds in candidates.items():

        item = {
            "url": url,
            "found_in": sorted(kinds)
        }

        if re.search(
            r"[.]pdf(?:$|[?#])",
            url,
            re.I
        ):
            pdf_links.append(item)

        elif any(
            k in kinds
            for k in (
                "iframe",
                "embed",
                "object",
                "script",
                "script/config reference",
                "link"
            )
        ):
            viewer_refs.append(item)

    protected_markers = [
        marker
        for marker in (
            "content is protected",
            "protected content",
            "access denied",
            "unauthorized"
        )
        if marker in html.lower()
    ]

    return {
        "requested_url": requested,
        "final_url": str(response.url),
        "redirects": redirects,
        "status": response.status_code,
        "content_type": ctype,
        "content_length": response.headers.get(
            "content-length"
        ),
        "cache_control": response.headers.get(
            "cache-control"
        ),
        "etag": response.headers.get("etag"),
        "last_modified": response.headers.get(
            "last-modified"
        ),
        "is_pdf": False,
        "pdf_links": pdf_links[:50],
        "viewer_references": viewer_refs[:50],
        "protected_markers": protected_markers,
        "html_bytes_inspected": len(body),
        "message": (
            "Protected/access-denied text appears in HTML."
            if protected_markers
            else
            "HTML inspected. Public references are listed."
        )
    }


@app.get("/api/download")
async def download(url: str):

    response, _ = await fetch(url)

    if response.status_code != 200:
        raise HTTPException(
            response.status_code,
            f"Server returned HTTP {response.status_code}."
        )

    data = response.content

    if len(data) > MAX_BYTES:
        raise HTTPException(
            413,
            "PDF exceeds download size limit."
        )

    if not data.startswith(b"%PDF-"):
        raise HTTPException(
            415,
            "Endpoint did not return original PDF bytes."
        )

    digest = hashlib.sha256(data).hexdigest()

    return StreamingResponse(
        io.BytesIO(data),
        media_type="application/pdf",
        headers={
            "Content-Disposition":
            'attachment; filename="IBPS-original.pdf"',
            "X-Content-SHA256": digest
        }
    )


HTML = r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#2458b8">
<link rel="manifest" href="/manifest.webmanifest">
<title>IBPS Universal Document Inspector</title>

<style>
*{box-sizing:border-box}
body{
 margin:0;background:#f4f6fa;color:#172033;
 font-family:system-ui,Arial
}
main{max-width:820px;margin:22px auto;padding:16px}
.card{
 background:white;border:1px solid #dce2ea;
 border-radius:15px;padding:17px;margin:14px 0
}
h1{font-size:25px;margin:0 0 6px}
p,.muted{color:#667085;font-size:14px}
input{
 width:100%;padding:13px;border:1px solid #cbd5e1;
 border-radius:9px;font-size:14px
}
button{
 padding:12px 16px;border:0;border-radius:9px;
 background:#2458b8;color:#fff;font-weight:650;
 margin-top:10px;cursor:pointer
}
button.alt{background:#e9eef8;color:#173d78}
pre{
 white-space:pre-wrap;overflow-wrap:anywhere;
 max-height:360px;overflow:auto;
 background:#f6f8fc;padding:12px;
 border-radius:9px;font-size:12px
}
.status{
 padding:12px;background:#eef3fb;
 border-radius:9px;margin-top:12px;font-size:14px
}
.item{
 padding:10px 0;border-bottom:1px solid #e5eaf1;
 overflow-wrap:anywhere
}
.warn{
 background:#fff8e8;border-left:4px solid #d28b16;
 padding:12px;border-radius:8px;font-size:13px
}
</style>
</head>

<body>
<main>

<h1>📄 IBPS Universal Document Inspector</h1>

<p>
Inspect any public IBPS recruitment or examination
document page.
</p>

<section class="card">

<b>IBPS page URL</b>

<p>
<input id="url"
value="https://www.ibps.in/index.php/information-handout-for-online-exam-for-assistant/">
</p>

<button id="inspect">
Inspect document source
</button>

<div id="status" class="status">
Ready.
</div>

</section>

<section class="card">
<b>Inspection details</b>
<div id="results" class="muted">
No inspection yet.
</div>
</section>

<section class="card">
<b>PDF links found</b>
<div id="pdfs" class="muted">
No links found yet.
</div>
</section>

<section class="card">
<b>Viewer / embedded references</b>
<div id="viewers" class="muted">
No references found yet.
</div>
</section>

<section class="card warn">
This inspector identifies references exposed in
public HTML. It does not bypass authentication,
encryption, DRM, anti-bot measures or other
access restrictions.
</section>

</main>

<script>

const $=id=>document.getElementById(id);

function esc(s){
 return String(s??'').replace(/[&<>"']/g,c=>({
 '&':'&amp;',
 '<':'&lt;',
 '>':'&gt;',
 '"':'&quot;',
 "'":'&#39;'
 }[c]));
}

function renderItems(target,items){

 if(!items.length){
  $(target).textContent=
  'No publicly exposed references found.';
  return;
 }

 $(target).innerHTML=items.map(x=>
  '<div class="item">'+
  '<div>'+esc(x.url)+'</div>'+
  '<small class="muted">Found in: '+
  esc(x.found_in.join(', '))+'</small><br>'+
  '<button class="alt" data-inspect="'+
  encodeURIComponent(x.url)+
  '">Inspect this reference</button> '+
  (target==='pdfs'?
  '<button data-download="'+
  encodeURIComponent(x.url)+
  '">Download original PDF</button>':'')+
  '</div>'
 ).join('');

 $(target).querySelectorAll('[data-inspect]')
 .forEach(b=>b.onclick=()=>{
  $('url').value=decodeURIComponent(b.dataset.inspect);
  $('inspect').click();
 });

 $(target).querySelectorAll('[data-download]')
 .forEach(b=>b.onclick=()=>{
  location.href='/api/download?url='+b.dataset.download;
 });
}

$('inspect').onclick=async()=>{

 $('status').textContent=
 'Inspecting public IBPS page…';

 $('results').textContent='';
 $('pdfs').textContent='';
 $('viewers').textContent='';

 try{

  const r=await fetch('/api/inspect',{
   method:'POST',
   headers:{'Content-Type':'application/json'},
   body:JSON.stringify({
    url:$('url').value.trim()
   })
  });

  const d=await r.json();

  if(!r.ok)throw Error(
   d.detail||'Inspection failed'
  );

  $('status').textContent=d.message;

  $('results').innerHTML=
   '<pre>'+esc(
    JSON.stringify(d,null,2)
   )+'</pre>';

  if(d.is_pdf){

   $('pdfs').innerHTML=
   '<button id="directDownload">'+
   'Download exact original PDF</button>';

   $('directDownload').onclick=()=>{
    location.href=
    '/api/download?url='+
    encodeURIComponent(d.final_url);
   };

  }else{

   renderItems('pdfs',d.pdf_links||[]);
   renderItems('viewers',d.viewer_references||[]);

  }

 }catch(e){

  $('status').textContent=
  'Inspection failed: '+e.message;

 }

};

</script>

</body>
</html>'''
