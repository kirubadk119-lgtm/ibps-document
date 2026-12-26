from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel, HttpUrl
from urllib.parse import urljoin, urlparse
import httpx, re, hashlib, io, socket, ipaddress

app = FastAPI(title="IBPS PDF Recovery & Source Finder", version="1.0.0")
ALLOWED_HOSTS = {"ibps.in", "www.ibps.in"}
MAX_BYTES = 50 * 1024 * 1024

class InspectRequest(BaseModel):
    url: HttpUrl

def allowed_host(host):
    host = (host or "").lower().rstrip(".")
    return host in ALLOWED_HOSTS or host.endswith(".ibps.in")

async def safe_get(url):
    parsed = urlparse(url)
    if parsed.scheme != "https" or not allowed_host(parsed.hostname):
        raise HTTPException(400, "Only HTTPS URLs on ibps.in are allowed.")
    try:
        infos = await socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)
        for info in infos:
            if not ipaddress.ip_address(info[4][0]).is_global:
                raise HTTPException(400, "Non-public network destinations are blocked.")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(502, "Could not resolve the IBPS host.")
    async with httpx.AsyncClient(timeout=httpx.Timeout(20, read=30), follow_redirects=False,
        headers={"User-Agent": "Mozilla/5.0 (compatible; IBPS-PDF-Source-Finder/1.0)"}) as client:
        current, history = url, []
        for _ in range(6):
            r = await client.get(current)
            history.append({"url": current, "status": r.status_code})
            if r.is_redirect:
                target = urljoin(current, r.headers.get("location", ""))
                tp = urlparse(target)
                if tp.scheme != "https" or not allowed_host(tp.hostname):
                    raise HTTPException(403, "Redirect leaves the allowed IBPS domain.")
                current = target
                continue
            return r, history
        raise HTTPException(502, "Too many redirects.")

@app.get("/", response_class=HTMLResponse)
async def home():
    return HTMLResponse(HTML)

@app.get("/manifest.webmanifest")
async def manifest():
    return {
        "name": "IBPS PDF Extractor",
        "short_name": "IBPS PDF",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#f4f6fa",
        "theme_color": "#2458b8",
        "icons": []
    }

@app.get("/health")
async def health():
    return {"status": "ok"}

@app.post("/api/inspect")
async def inspect(req: InspectRequest):
    url = str(req.url)
    r, history = await safe_get(url)
    body = r.content
    if len(body) > MAX_BYTES:
        raise HTTPException(413, "Response exceeds the 50 MB safety limit.")
    ctype = r.headers.get("content-type", "")
    is_pdf = "pdf" in ctype.lower() or body.startswith(b"%PDF-")
    links = []
    if not is_pdf:
        html = body.decode(r.encoding or "utf-8", errors="replace")
        for m in re.finditer(r'''(?:href|src)\s*=\s*["']([^"'<>]+)["']''', html, re.I):
            candidate = urljoin(str(r.url), m.group(1))
            p = urlparse(candidate)
            if p.scheme == "https" and allowed_host(p.hostname) and re.search(r"\.pdf(?:$|[?#])", candidate, re.I) and candidate not in links:
                links.append(candidate)
        for m in re.finditer(r'''<a\b[^>]*href\s*=\s*["']([^"'<>]+)["'][^>]*>(.*?)</a>''', html, re.I | re.S):
            label = re.sub("<[^>]+>", " ", m.group(2))
            candidate = urljoin(str(r.url), m.group(1))
            p = urlparse(candidate)
            if re.search(r"\b(pdf|download|handout)\b", label, re.I) and p.scheme == "https" and allowed_host(p.hostname) and candidate not in links:
                links.append(candidate)
    return {
        "requested_url": url, "final_url": str(r.url), "redirects": history,
        "status": r.status_code, "content_type": ctype,
        "content_length": r.headers.get("content-length"),
        "cache_control": r.headers.get("cache-control"),
        "etag": r.headers.get("etag"), "last_modified": r.headers.get("last-modified"),
        "is_pdf": is_pdf, "pdf_links": links[:30],
        "message": "An accessible PDF response was found." if is_pdf else
        "No PDF bytes were exposed. The page may use a protected viewer or block automated retrieval."
    }

@app.get("/api/download")
async def download(url: str):
    r, _ = await safe_get(url)
    if r.status_code != 200:
        raise HTTPException(r.status_code, f"Server returned HTTP {r.status_code}.")
    data = r.content
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "PDF exceeds the 50 MB safety limit.")
    if not data.startswith(b"%PDF-"):
        raise HTTPException(415, "The server did not return PDF bytes.")
    digest = hashlib.sha256(data).hexdigest()
    return StreamingResponse(io.BytesIO(data), media_type="application/pdf", headers={
        "Content-Disposition": 'attachment; filename="IBPS-original.pdf"',
        "X-Content-SHA256": digest, "X-Original-URL": str(r.url)
    })

HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>IBPS PDF Recovery & Source Finder</title><meta name="theme-color" content="#2458b8"><link rel="manifest" href="/manifest.webmanifest">
<style>
:root{font-family:system-ui,Arial;color:#182230;background:#f4f6fa}*{box-sizing:border-box}
main{max-width:850px;margin:30px auto;padding:18px}.card{background:white;border:1px solid #dce2ea;border-radius:14px;padding:18px;margin:14px 0}
h1{font-size:25px;margin:0 0 5px}p,.muted{color:#64748b;font-size:14px}input{width:100%;padding:12px;border:1px solid #cbd5e1;border-radius:9px;font-size:14px}
button{padding:11px 15px;border:0;border-radius:9px;background:#2458b8;color:white;font-weight:650;cursor:pointer;margin-top:10px}button.alt{background:#e8eef8;color:#173d78}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f7f9fc;padding:12px;border-radius:9px;font-size:12px;max-height:300px;overflow:auto}
.status{padding:10px;background:#eef3fb;border-radius:9px;font-size:14px}.warning{border-left:4px solid #d28b16;padding:10px;background:#fff8e8;font-size:13px}
a{color:#2458b8;overflow-wrap:anywhere}
</style></head><body><main>
<h1>📄 IBPS PDF Recovery & Source Finder</h1><p>Inspect publicly accessible IBPS endpoints and download original PDF bytes when available.</p>
<div class="card"><b>Source URL</b><p><input id="url" value="https://www.ibps.in/index.php/information-handout-for-online-exam-for-assistant/"></p>
<button id="inspect">Inspect source</button><div id="status" class="status" style="margin-top:12px">Ready.</div></div>
<div class="card"><b>Inspection results</b><div id="results" class="muted">No inspection performed yet.</div></div>
<div class="card"><b>PDF candidates</b><div id="candidates" class="muted">No candidates found.</div></div>
<div class="card warning">This tool only requests public HTTPS resources on ibps.in. It does not defeat login checks, encryption, DRM, anti-bot controls or other access restrictions.</div>
<p>For a public copy, verify its source and permissions before use.</p>
</main><script>
const $=id=>document.getElementById(id);
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
$('inspect').onclick=async()=>{
 const url=$('url').value.trim();$('status').textContent='Inspecting public endpoint…';$('results').textContent='';$('candidates').textContent='';
 try{
  const r=await fetch('/api/inspect',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url})});
  const d=await r.json();if(!r.ok)throw Error(d.detail||'Inspection failed');
  $('status').textContent=d.message;$('results').innerHTML='<pre>'+esc(JSON.stringify(d,null,2))+'</pre>';
  if(d.is_pdf){
   $('candidates').innerHTML='<button id="download">Download exact original PDF</button>';
   $('download').onclick=()=>location.href='/api/download?url='+encodeURIComponent(d.final_url);
  }else if(d.pdf_links.length){
   $('candidates').innerHTML=d.pdf_links.map(u=>'<div style="margin:9px 0"><a href="#" data-url="'+encodeURIComponent(u)+'">'+esc(u)+'</a> <button class="alt" data-download="'+encodeURIComponent(u)+'">Download</button></div>').join('');
   $('candidates').querySelectorAll('[data-url]').forEach(a=>a.onclick=e=>{e.preventDefault();$('url').value=decodeURIComponent(a.dataset.url);$('inspect').click()});
   $('candidates').querySelectorAll('[data-download]').forEach(b=>b.onclick=()=>location.href='/api/download?url='+b.dataset.download);
  }else $('candidates').textContent='No publicly exposed PDF link was found in accessible HTML.';
 }catch(e){$('status').textContent='Unable to retrieve: '+e.message;$('results').textContent='The server may block public retrieval or expose only a protected viewer.'}
};
</script></body></html>'''
