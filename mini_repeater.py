#!/usr/bin/env python3
"""
Mini Repeater — HTTP Reverse Proxy & Request Tampering Tool.
Dirancang khusus untuk pembelajaran IDOR & manipulasi request web/API.

Dukungan Ganda:
- Mode Desktop GUI (Tkinter) jika display/desktop tersedia
- Mode Web UI & Headless otomatis jika display tidak tersedia (SSH / VPS / Container)
Web UI dapat diakses langsung melalui browser di: http://<IP>:8081/__repeater
"""
import argparse
import json
import os
import queue
import signal
import socket
import sys
import threading
import time
import urllib.parse
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests
import urllib3

urllib3.disable_warnings()

HOST = "0.0.0.0"
DEFAULT_PORT = 8081
DEFAULT_TARGET = "http://127.0.0.1:9000"
LOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")

HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "content-length",
    "content-encoding"
}


class Engine:
    """Mesin proxy yang menyimpan riwayat dan meneruskan request ke target."""

    def __init__(self, target_url=DEFAULT_TARGET):
        self.base = None
        self.target_hosts = set()
        self.records = []
        self.lock = threading.Lock()
        self.seq = 0
        if target_url:
            self.set_target(target_url)

    def set_target(self, url):
        url = url.strip()
        if not url:
            raise ValueError("Target URL kosong.")
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        p = urllib.parse.urlparse(url)
        if not p.netloc:
            raise ValueError("URL tidak valid. Contoh: http://127.0.0.1:9000")
        self.base = f"{p.scheme}://{p.netloc}"
        self.target_hosts = {p.netloc, f"127.0.0.1:{p.port or 80}", f"localhost:{p.port or 80}"}
        return self.base

    def forward(self, method, path, headers, body):
        if not self.base:
            raise RuntimeError("Belum terhubung ke target URL.")
        if not path.startswith("/"):
            path = "/" + path
        url = self.base + path
        h = {k: v for k, v in headers.items()
             if k.lower() not in {"host", "content-length", "accept-encoding",
                                  "connection", "proxy-connection"}}
        h["Accept-Encoding"] = "identity"

        t0 = time.time()
        try:
            with requests.Session() as s:
                s.trust_env = False
                r = s.request(
                    method, url, headers=h, data=body,
                    allow_redirects=False, timeout=30, verify=False
                )
            ms = int((time.time() - t0) * 1000)

            # Ekstrak semua cookies secara terpisah
            raw_cookies = []
            if hasattr(r, "raw") and hasattr(r.raw, "headers"):
                raw_cookies = r.raw.headers.getlist("Set-Cookie")
            if not raw_cookies and "set-cookie" in r.headers:
                raw_cookies = [r.headers["set-cookie"]]

            return r.status_code, dict(r.headers), raw_cookies, r.content, ms
        except Exception as e:
            ms = int((time.time() - t0) * 1000)
            msg = f"Mini Repeater Error: {e}".encode()
            return 502, {"Content-Type": "text/plain; charset=utf-8"}, [], msg, ms

    def add(self, rec):
        with self.lock:
            self.seq += 1
            rec["id"] = self.seq
            self.records.append(rec)
        return rec["id"]

    def get_records(self, limit=100):
        with self.lock:
            return list(reversed(self.records[-limit:]))

    def get_record(self, rid):
        with self.lock:
            return next((r for r in self.records if r["id"] == rid), None)


class Pending:
    def __init__(self, method, path, headers, body):
        self.method = method
        self.path = path
        self.headers = headers
        self.body = body
        self.drop = False
        self.event = threading.Event()

    def raw(self):
        lines = [f"{self.method} {self.path} HTTP/1.1"]
        lines += [f"{k}: {v}" for k, v in self.headers.items()]
        head = "\n".join(lines) + "\n\n"
        try:
            return head + (self.body or b"").decode("utf-8", "replace")
        except Exception:
            return head


def parse_raw(text, fallback_method="GET", fallback_path="/"):
    lines = text.replace("\r\n", "\n").split("\n")
    first = lines[0].strip().split()
    method = first[0].upper() if len(first) >= 1 and first[0].isalpha() else fallback_method
    path = first[1] if len(first) >= 2 else fallback_path
    headers, body_lines, in_body = {}, [], False
    for ln in lines[1:]:
        if in_body:
            body_lines.append(ln)
        elif ln.strip() == "":
            in_body = True
        elif ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()
    body = "\n".join(body_lines).strip("\n")
    return method, path, headers, (body.encode() if body else None)


# ------------------------------------------------------------------ Web UI HTML
WEB_UI_HTML = r"""<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mini Repeater — Web Console</title>
<style>
:root{--bg:#0b0f14;--panel:#111720;--panel2:#161f2b;--line:#212e3e;--txt:#e4edf5;--muted:#8b9bab;--acc:#4f9cf9;--ok:#3fb950;--warn:#d29922;--bad:#f85149}
*{box-sizing:border-box}html,body{margin:0;padding:0;background:var(--bg);color:var(--txt);font:13.5px/1.5 -apple-system,"Segoe UI",Roboto,Arial,sans-serif}
header{background:var(--panel);border-bottom:1px solid var(--line);padding:10px 18px;display:flex;align-items:center;gap:16px;flex-wrap:wrap}
.brand{font-size:15px;font-weight:700;display:flex;align-items:center;gap:8px;color:var(--acc)}
.brand span{background:var(--acc);color:#08131d;padding:2px 7px;border-radius:5px;font-size:11px}
nav{display:flex;gap:6px}
nav button{background:transparent;border:0;color:var(--muted);padding:7px 14px;border-radius:6px;cursor:pointer;font-weight:600;font-size:13px}
nav button:hover{color:var(--txt);background:var(--panel2)}
nav button.on{color:var(--txt);background:var(--panel2);border-bottom:2px solid var(--acc)}
.status-bar{margin-left:auto;font-size:12px;color:var(--muted);display:flex;align-items:center;gap:12px}
.badge{padding:3px 8px;border-radius:99px;font-size:11px;font-weight:700}
.badge.ok{background:#112a1a;color:#7fe39e;border:1px solid #1c4b2b}
.badge.warn{background:#2b220d;color:#e8c688;border:1px solid #4a3a14}
.badge.bad{background:#2b1214;color:#ff9999;border:1px solid #4a1e22}
main{padding:16px;max-width:1400px;margin:0 auto}
.tab-content{display:none}
.tab-content.on{display:block}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th{text-align:left;padding:8px 10px;background:#141c26;color:var(--muted);border-bottom:1px solid var(--line);font-size:11.5px;text-transform:uppercase}
td{padding:8px 10px;border-bottom:1px solid #1a2533;cursor:pointer}
tr:hover td{background:#172230}
tr.selected td{background:#1e2d40;color:#fff}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace}
input,select,textarea{width:100%;background:#090d12;border:1px solid var(--line);border-radius:6px;color:var(--txt);padding:8px 10px;font-size:13px;outline:0}
input:focus,textarea:focus{border-color:var(--acc)}
textarea{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;line-height:1.45;resize:vertical}
.btn{background:var(--panel2);border:1px solid var(--line);color:var(--txt);border-radius:6px;padding:7px 14px;font-size:12.5px;font-weight:600;cursor:pointer}
.btn:hover{border-color:#395473}
.btn.pri{background:var(--acc);border-color:var(--acc);color:#08131d}
.btn.pri:hover{background:#75b3ff}
.btn.bad{background:#7a1d24;border-color:#99242d;color:#fff}
.flex{display:flex;gap:8px;align-items:center}
</style>
</head>
<body>
<header>
  <div class="brand"><span>MINI</span> Mini Repeater</div>
  <nav>
    <button class="on" onclick="tab('history')">History</button>
    <button onclick="tab('repeater')">Repeater</button>
    <button onclick="tab('intercept')">Intercept <span id="int-badge" class="badge warn" style="display:none">1</span></button>
  </nav>
  <div class="status-bar">
    <span>Target: <b id="target-lbl" style="color:var(--acc)">http://127.0.0.1:9000</b></span>
    <span>Proxy: <b class="mono">port 8081</b></span>
    <a href="/" target="_blank" class="btn" style="padding:4px 10px;font-size:11.5px">Buka Target di Tab Baru ↗</a>
  </div>
</header>
<main>
  <!-- TAB HISTORY -->
  <div id="tab-history" class="tab-content on">
    <div class="flex" style="margin-bottom:12px;justify-content:space-between">
      <div class="flex">
        <button class="btn pri" onclick="loadHistory()">Refresh History</button>
        <button class="btn" onclick="sendSelectedToRepeater()">Kirim ke Repeater →</button>
        <button class="btn" onclick="clearHistory()">Hapus Riwayat</button>
      </div>
      <span class="muted" id="hist-count">0 request terekam</span>
    </div>
    <div class="grid2">
      <div class="card" style="padding:0;overflow:auto;max-height:74vh">
        <table>
          <thead><tr><th>#</th><th>Waktu</th><th>Method</th><th>Path</th><th>Status</th><th>ms</th></tr></thead>
          <tbody id="hist-table"><tr><td colspan="6" class="muted" style="text-align:center;padding:20px">Memuat riwayat...</td></tr></tbody>
        </table>
      </div>
      <div class="card">
        <h4 style="margin:0 0 8px;font-size:13px;color:var(--muted)">Detail Request &amp; Response</h4>
        <textarea id="detail-box" style="height:68vh" readonly placeholder="Klik salah satu baris di tabel sebelah kiri untuk melihat request dan response lengkap."></textarea>
      </div>
    </div>
  </div>

  <!-- TAB REPEATER -->
  <div id="tab-repeater" class="tab-content">
    <div class="card" style="margin-bottom:12px">
      <div class="flex" style="gap:10px">
        <select id="rep-method" style="width:110px;font-weight:700">
          <option>GET</option><option>POST</option><option>PUT</option><option>DELETE</option><option>PATCH</option><option>OPTIONS</option>
        </select>
        <input id="rep-path" value="/api/v1/orders" placeholder="/path/endpoint">
        <button class="btn pri" style="min-width:110px" onclick="execRepeater()">Send Request</button>
      </div>
    </div>
    <div class="grid2">
      <div>
        <div class="card" style="margin-bottom:12px">
          <label class="muted" style="font-size:12px;font-weight:700;display:block;margin-bottom:4px">HTTP Headers (Key: Value per baris):</label>
          <textarea id="rep-headers" style="height:26vh" placeholder="Cookie: session=...&#10;X-User-Id: 6&#10;Content-Type: application/json"></textarea>
        </div>
        <div class="card">
          <label class="muted" style="font-size:12px;font-weight:700;display:block;margin-bottom:4px">Request Body (JSON / Form / Raw Text):</label>
          <textarea id="rep-body" style="height:32vh" placeholder='{"order_id": 1002, "reason": "rusak", "items": [{"order_id": 1004}]}'></textarea>
        </div>
      </div>
      <div class="card">
        <div class="flex" style="justify-content:space-between;margin-bottom:6px">
          <label class="muted" style="font-size:12px;font-weight:700">Server Response:</label>
          <span id="rep-status-badge" class="badge">Belum dikirim</span>
        </div>
        <textarea id="rep-res" style="height:66vh" readonly placeholder="Klik 'Send Request' untuk melihat response dari server target."></textarea>
      </div>
    </div>
  </div>

  <!-- TAB INTERCEPT -->
  <div id="tab-intercept" class="tab-content">
    <div class="card" style="margin-bottom:12px">
      <div class="flex" style="justify-content:space-between">
        <label class="flex" style="font-size:14px;font-weight:700;cursor:pointer">
          <input type="checkbox" id="int-toggle" onchange="toggleIntercept()" style="width:18px;height:18px">
          Aktifkan Intercept (Tahan request dari browser)
        </label>
        <span class="muted" id="int-status">Intercept mati (Request langsung diteruskan)</span>
      </div>
    </div>
    <div class="card">
      <div class="flex" style="margin-bottom:8px;gap:8px">
        <button class="btn pri" onclick="forwardIntercept()">Forward (Kirim)</button>
        <button class="btn bad" onclick="dropIntercept()">Drop (Batalkan)</button>
      </div>
      <textarea id="int-box" style="height:60vh" placeholder="Tidak ada request yang ditahan saat ini. Nyalakan 'Aktifkan Intercept' lalu buka halaman di browser."></textarea>
    </div>
  </div>
</main>

<script>
let activeTab = 'history';
let selectedRecord = null;
let currentRecords = [];

function tab(name){
  activeTab = name;
  document.querySelectorAll('nav button').forEach(b => b.classList.remove('on'));
  document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('on'));
  event.target.classList.add('on');
  document.getElementById('tab-' + name).classList.add('on');
  if(name === 'history') loadHistory();
}

function loadHistory(){
  fetch('/__repeater/api/history').then(r=>r.json()).then(data=>{
    currentRecords = data.records || [];
    document.getElementById('target-lbl').textContent = data.target || 'http://127.0.0.1:9000';
    document.getElementById('hist-count').textContent = currentRecords.length + ' request terekam';
    let tbody = document.getElementById('hist-table');
    tbody.innerHTML = '';
    if(!currentRecords.length){
      tbody.innerHTML = '<tr><td colspan="6" class="muted" style="text-align:center;padding:24px">Belum ada request. Silakan buka halaman target lewat proxy!</td></tr>';
      return;
    }
    currentRecords.forEach((r, idx)=>{
      let tr = document.createElement('tr');
      let badgeCls = r.status >= 500 ? 'bad' : (r.status >= 400 ? 'warn' : 'ok');
      tr.innerHTML = `<td class="mono">${r.id}</td><td>${r.time}</td><td class="mono"><b>${r.method}</b></td><td class="mono" style="max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(r.path)}</td><td><span class="badge ${badgeCls}">${r.status}</span></td><td class="mono">${r.ms}</td>`;
      tr.onclick = ()=> selectRecord(r, tr);
      tbody.appendChild(tr);
      if(idx === 0 && !selectedRecord) selectRecord(r, tr);
    });
  }).catch(()=>{});
}

function selectRecord(r, tr){
  selectedRecord = r;
  document.querySelectorAll('#hist-table tr').forEach(row => row.classList.remove('selected'));
  if(tr) tr.classList.add('selected');
  let headReq = `${r.method} ${r.path} HTTP/1.1\n` + Object.entries(r.req_headers||{}).map(([k,v])=>`${k}: ${v}`).join('\n') + '\n\n' + (r.req_body||'');
  let headRes = Object.entries(r.res_headers||{}).map(([k,v])=>`${k}: ${v}`).join('\n') + '\n\n' + (r.res_body||'');
  document.getElementById('detail-box').value = `=== RAW REQUEST ===\n${headReq}\n\n=== RESPONSE (${r.status} · ${r.ms} ms) ===\n${headRes}`;
}

function sendSelectedToRepeater(){
  if(!selectedRecord){ alert('Pilih satu request dari tabel History terlebih dahulu.'); return; }
  document.getElementById('rep-method').value = selectedRecord.method;
  document.getElementById('rep-path').value = selectedRecord.path;
  let filtered = Object.entries(selectedRecord.req_headers||{}).filter(([k])=>!['host','content-length','connection','accept-encoding'].includes(k.toLowerCase()));
  document.getElementById('rep-headers').value = filtered.map(([k,v])=>`${k}: ${v}`).join('\n');
  document.getElementById('rep-body').value = selectedRecord.req_body || '';
  tab('repeater');
  document.querySelectorAll('nav button')[1].classList.add('on');
}

function execRepeater(){
  let method = document.getElementById('rep-method').value;
  let path = document.getElementById('rep-path').value;
  let headers = document.getElementById('rep-headers').value;
  let body = document.getElementById('rep-body').value;
  document.getElementById('rep-status-badge').textContent = 'Mengirim...';
  document.getElementById('rep-status-badge').className = 'badge';

  fetch('/__repeater/api/repeat', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({method, path, headers, body})
  }).then(r=>r.json()).then(data=>{
    let badgeCls = data.status >= 500 ? 'bad' : (data.status >= 400 ? 'warn' : 'ok');
    document.getElementById('rep-status-badge').className = 'badge ' + badgeCls;
    document.getElementById('rep-status-badge').textContent = `${data.status} OK (${data.ms} ms)`;
    let resHeaders = Object.entries(data.headers||{}).map(([k,v])=>`${k}: ${v}`).join('\n');
    document.getElementById('rep-res').value = `HTTP/1.1 ${data.status}\n${resHeaders}\n\n${data.body||''}`;
  }).catch(e=>{
    document.getElementById('rep-status-badge').className = 'badge bad';
    document.getElementById('rep-status-badge').textContent = 'Error';
    document.getElementById('rep-res').value = 'Gagal mengirim request: ' + e;
  });
}

function clearHistory(){
  if(!confirm('Hapus seluruh riwayat request?')) return;
  fetch('/__repeater/api/clear', {method:'POST'}).then(()=> loadHistory());
}

function toggleIntercept(){
  let on = document.getElementById('int-toggle').checked;
  fetch('/__repeater/api/intercept/toggle', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({enabled: on})
  }).then(r=>r.json()).then(d=>{
    document.getElementById('int-status').textContent = d.enabled ? 'Intercept AKTIF — Request berikutnya ditahan' : 'Intercept mati (Request langsung diteruskan)';
  });
}

function pollIntercept(){
  fetch('/__repeater/api/intercept/pending').then(r=>r.json()).then(d=>{
    let b = document.getElementById('int-badge');
    if(d.has_pending){
      b.style.display = 'inline-block';
      document.getElementById('int-box').value = d.raw;
    } else {
      b.style.display = 'none';
      if(!document.getElementById('int-toggle').checked) document.getElementById('int-box').value = '';
    }
  }).catch(()=>{});
}

function forwardIntercept(){
  let raw = document.getElementById('int-box').value;
  fetch('/__repeater/api/intercept/forward', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({raw})
  }).then(()=>{
    document.getElementById('int-box').value = '';
    pollIntercept();
  });
}

function dropIntercept(){
  fetch('/__repeater/api/intercept/drop', {method: 'POST'}).then(()=>{
    document.getElementById('int-box').value = '';
    pollIntercept();
  });
}

function escapeHtml(s){ return (s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }

setInterval(()=>{
  if(activeTab === 'history') loadHistory();
  pollIntercept();
}, 2000);

loadHistory();
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    engine = None
    app = None
    intercept_on = False
    pending_intercept = None
    intercept_lock = threading.Lock()

    def log_message(self, format, *args):
        # Format log ringkas untuk konsol/terminal
        sys.stderr.write(f"[{datetime.now().strftime('%H:%M:%S')}] [Proxy] {format % args}\n")

    def _read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else None

    def _send_json(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _handle_internal_routes(self):
        """Menangani Web UI console Mini Repeater di /__repeater."""
        p = urllib.parse.urlparse(self.path).path

        if p in ("/__repeater", "/_repeater", "/__repeater/", "/_repeater/"):
            body = WEB_UI_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return True

        if p == "/__repeater/api/history":
            records = self.engine.get_records(limit=150)
            self._send_json({"target": self.engine.base, "records": records})
            return True

        if p == "/__repeater/api/clear":
            with self.engine.lock:
                self.engine.records.clear()
            self._send_json({"status": "cleared"})
            return True

        if p == "/__repeater/api/repeat" and self.command == "POST":
            raw_body = self._read_body()
            try:
                req_data = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                m = req_data.get("method", "GET").upper()
                pth = req_data.get("path", "/")
                hdrs = {}
                for line in (req_data.get("headers") or "").splitlines():
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip()] = v.strip()
                b = req_data.get("body", "")
                data = b.encode("utf-8") if b else None

                status, rh, cookies, rbody, ms = self.engine.forward(m, pth, hdrs, data)
                res_text = rbody.decode("utf-8", "replace")

                # Catat ke history
                rec = {
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "method": m, "path": pth, "status": status, "ms": ms,
                    "req_headers": hdrs, "req_body": b[:20000],
                    "res_headers": rh, "res_body": res_text[:120000],
                    "source": "repeater_web",
                }
                rid = self.engine.add(rec)
                if self.app:
                    self.app.on_record(rid)

                self._send_json({
                    "status": status,
                    "ms": ms,
                    "headers": rh,
                    "body": res_text[:120000]
                })
            except Exception as exc:
                self._send_json({"status": 500, "error": str(exc)}, 500)
            return True

        if p == "/__repeater/api/intercept/toggle" and self.command == "POST":
            raw_body = self._read_body()
            data = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            Handler.intercept_on = bool(data.get("enabled", False))
            if self.app:
                self.app.intercept_var.set(Handler.intercept_on)
                self.app.toggle_intercept()
            self._send_json({"enabled": Handler.intercept_on})
            return True

        if p == "/__repeater/api/intercept/pending":
            with Handler.intercept_lock:
                pend = Handler.pending_intercept
                if pend:
                    self._send_json({"has_pending": True, "raw": pend.raw()})
                else:
                    self._send_json({"has_pending": False})
            return True

        if p == "/__repeater/api/intercept/forward" and self.command == "POST":
            raw_body = self._read_body()
            data = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            with Handler.intercept_lock:
                pend = Handler.pending_intercept
                if pend:
                    m, pth, hdrs, b = parse_raw(data.get("raw", ""), pend.method, pend.path)
                    pend.method, pend.path, pend.headers, pend.body = m, pth, hdrs, b
                    pend.drop = False
                    pend.event.set()
                    Handler.pending_intercept = None
            self._send_json({"status": "forwarded"})
            return True

        if p == "/__repeater/api/intercept/drop" and self.command == "POST":
            with Handler.intercept_lock:
                pend = Handler.pending_intercept
                if pend:
                    pend.drop = True
                    pend.event.set()
                    Handler.pending_intercept = None
            self._send_json({"status": "dropped"})
            return True

        return False

    def _handle(self):
        # Cek apakah request ditujukan untuk internal console /__repeater
        if self._handle_internal_routes():
            return

        body = self._read_body()
        hdrs = {k: v for k, v in self.headers.items()}
        method, path = self.command, self.path

        # Mode Intercept
        if Handler.intercept_on or (self.app and self.app.intercept_on):
            p = Pending(method, path, hdrs, body)
            with Handler.intercept_lock:
                Handler.pending_intercept = p
            if self.app:
                self.app.request_intercept(p)
            else:
                p.event.wait(timeout=300)

            with Handler.intercept_lock:
                if Handler.pending_intercept == p:
                    Handler.pending_intercept = None

            if p.drop or not p.event.is_set():
                msg = b"Request dibatalkan / di-drop oleh Mini Repeater."
                self.send_response(403)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                self.wfile.write(msg)
                return
            method, path, hdrs, body = p.method, p.path, p.headers, p.body

        # Meneruskan request ke target
        status, rh, raw_cookies, rbody, ms = self.engine.forward(method, path, hdrs, body)
        host_header = self.headers.get("Host") or f"127.0.0.1:{DEFAULT_PORT}"
        proxy_base = f"http://{host_header}"
        ctype = rh.get("Content-Type", "")

        # Rewrite redirect location agar browser tetap berada di proxy
        loc = rh.get("Location") or rh.get("location")
        if loc:
            for th in self.engine.target_hosts:
                for scheme in ("http://", "https://"):
                    target_prefix = f"{scheme}{th}"
                    if loc.startswith(target_prefix):
                        loc = proxy_base + loc[len(target_prefix):]
                        break
            rh["Location"] = loc

        # Rewrite tautan dalam dokumen HTML & sisipkan floating bar Mini Repeater
        if "text/html" in ctype and rbody:
            for th in self.engine.target_hosts:
                for scheme in ("http://", "https://"):
                    rbody = rbody.replace(f"{scheme}{th}".encode(), proxy_base.encode())

            # Sisipkan tombol akses cepat Mini Repeater di pojok kanan bawah
            floating_btn = f"""
            <div style="position:fixed;bottom:12px;right:12px;z-index:999999;font-family:sans-serif">
              <a href="{proxy_base}/__repeater" target="_blank"
                 style="background:#131c26;color:#58a6ff;border:1px solid #2d445e;padding:6px 12px;
                        border-radius:20px;font-size:12px;font-weight:700;text-decoration:none;
                        box-shadow:0 4px 12px rgba(0,0,0,0.4);display:inline-flex;align-items:center;gap:6px">
                <span>🛠️ Mini Repeater</span>
              </a>
            </div></body>""".encode("utf-8")
            if b"</body>" in rbody:
                rbody = rbody.replace(b"</body>", floating_btn, 1)

        # Simpan rekaman transaksi ke History
        rec = {
            "time": datetime.now().strftime("%H:%M:%S"),
            "method": method, "path": path, "status": status, "ms": ms,
            "req_headers": hdrs,
            "req_body": (body or b"").decode("utf-8", "replace")[:20000],
            "res_headers": rh,
            "res_body": rbody.decode("utf-8", "replace")[:120000],
            "source": "browser",
        }
        rid = self.engine.add(rec)
        if self.app:
            self.app.on_record(rid)

        # Kirim respons kembali ke browser klien
        self.send_response(status)
        for k, v in rh.items():
            if k.lower() in HOP_HEADERS or k.lower() == "set-cookie":
                continue
            self.send_header(k, v)

        # Kirim semua header Set-Cookie secara terpisah dan hilangkan flag Secure/Domain
        for c in raw_cookies:
            c = c.replace("; Secure", "").replace("; secure", "")
            c = c.replace("; SameSite=None", "; SameSite=Lax")
            parts = [x for x in c.split(";") if not x.strip().lower().startswith("domain=")]
            self.send_header("Set-Cookie", ";".join(parts))

        self.send_header("Content-Length", str(len(rbody)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(rbody)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = _handle


class ProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_server(engine, app=None, port=DEFAULT_PORT):
    Handler.engine = engine
    Handler.app = app
    srv = ProxyServer((HOST, port), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


# ------------------------------------------------------------------ Desktop GUI (Tkinter)
BG, PANEL, LINE, FG, MUTED, ACC = "#0f151b", "#151d26", "#243240", "#dfe8f0", "#8b9bab", "#4f9cf9"


class MiniRepeaterGUI:
    def __init__(self, root, engine=None, port=DEFAULT_PORT):
        import tkinter as tk
        from tkinter import ttk

        self.root = root
        self.port = port
        self.engine = engine or Engine(DEFAULT_TARGET)
        self.intercept_on = False
        self.server = None
        self.records = {}
        self.current = None
        self.ui_queue = queue.Queue()

        root.title("Mini Repeater — Intercept & Repeater (IDOR Lab v2)")
        root.geometry("1100x700")
        root.minsize(920, 600)
        root.configure(bg=BG)

        self._style(ttk)
        self._build(tk, ttk)

        # Otomatis aktifkan koneksi proxy pada saat startup
        self.toggle_connect(auto=True)
        root.after(100, self._drain)

    def _drain(self):
        try:
            while True:
                kind, payload = self.ui_queue.get_nowait()
                if kind == "record":
                    self._insert(payload)
                elif kind == "intercept":
                    self._open_intercept(payload)
        except queue.Empty:
            pass
        self.root.after(100, self._drain)

    def _style(self, ttk):
        s = ttk.Style()
        try:
            s.theme_use("clam")
        except Exception:
            pass
        s.configure(".", background=BG, foreground=FG, fieldbackground=PANEL, bordercolor=LINE)
        s.configure("TFrame", background=BG)
        s.configure("TLabel", background=BG, foreground=FG)
        s.configure("Muted.TLabel", background=BG, foreground=MUTED)
        s.configure("TButton", background=PANEL, foreground=FG, bordercolor=LINE, padding=6)
        s.map("TButton", background=[("active", "#1c2733")])
        s.configure("Accent.TButton", background=ACC, foreground="#06111d", bordercolor=ACC, padding=6)
        s.map("Accent.TButton", background=[("active", "#79b8ff")])
        s.configure("TEntry", fieldbackground=PANEL, foreground=FG, insertcolor=FG, padding=4)
        s.configure("TCheckbutton", background=BG, foreground=FG)
        s.map("TCheckbutton", background=[("active", BG)])
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(14, 7))
        s.map("TNotebook.Tab", background=[("selected", "#1b2632")], foreground=[("selected", FG)])
        s.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=FG, rowheight=23, borderwidth=0)
        s.configure("Treeview.Heading", background="#18222d", foreground=MUTED, borderwidth=0)
        s.map("Treeview", background=[("selected", "#1f3a52")], foreground=[("selected", "#ffffff")])

    def _text(self, tk, parent, height=6):
        return tk.Text(parent, height=height, bg="#0b1117", fg="#cfdae4", insertbackground=FG,
                       relief="flat", highlightthickness=1, highlightbackground=LINE,
                       highlightcolor=ACC, wrap="none", padx=8, pady=6,
                       font=("DejaVu Sans Mono", 9))

    def _build(self, tk, ttk):
        top = ttk.Frame(self.root, padding=(12, 10, 12, 6))
        top.pack(fill="x")
        ttk.Label(top, text="Target URL:").pack(side="left")
        self.url_var = tk.StringVar(value=self.engine.base or DEFAULT_TARGET)
        ent = ttk.Entry(top, textvariable=self.url_var, width=32)
        ent.pack(side="left", padx=(6, 8))
        self.btn_conn = ttk.Button(top, text="Connect", style="Accent.TButton", command=self.toggle_connect)
        self.btn_conn.pack(side="left")
        ttk.Button(top, text="Buka di Browser", command=self.open_browser).pack(side="left", padx=6)
        ttk.Button(top, text="Web Console (/__repeater)", command=self.open_web_console).pack(side="left")
        self.intercept_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(top, text="Intercept", variable=self.intercept_var,
                        command=self.toggle_intercept).pack(side="left", padx=(14, 0))
        self.status = ttk.Label(top, text="Memulai...", style="Muted.TLabel")
        self.status.pack(side="right")

        bar = ttk.Frame(self.root, padding=(12, 0, 12, 6))
        bar.pack(fill="x")
        ttk.Label(bar, text="Browser Proxy:", style="Muted.TLabel").pack(side="left")
        self.url_label = ttk.Label(bar, text=f"http://127.0.0.1:{self.port}", foreground=ACC)
        self.url_label.pack(side="left", padx=6)
        ttk.Label(bar, text="· semua request browser ke port 8081 terekam otomatis", style="Muted.TLabel").pack(side="left")

        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        self._tab_history(tk, ttk)
        self._tab_repeater(tk, ttk)
        self._tab_help(tk, ttk)
        ttk.Label(self.root, text="Mini Repeater · Lab IDOR v2 NusaMart · Web & GUI siap pakai",
                  style="Muted.TLabel", padding=(12, 0, 12, 8)).pack(fill="x")

    def _tab_history(self, tk, ttk):
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="History")
        tools = ttk.Frame(tab, padding=(0, 8))
        tools.pack(fill="x")
        ttk.Button(tools, text="Kirim ke Repeater", command=self.to_repeater).pack(side="left")
        ttk.Button(tools, text="Export JSON", command=self.export).pack(side="left", padx=6)
        ttk.Button(tools, text="Hapus Riwayat", command=self.clear).pack(side="left")

        pane = ttk.Panedwindow(tab, orient="horizontal")
        pane.pack(fill="both", expand=True)
        left = ttk.Frame(pane)
        right = ttk.Frame(pane)
        pane.add(left, weight=3)
        pane.add(right, weight=4)

        cols = ("id", "time", "method", "path", "status", "ms")
        self.tree = ttk.Treeview(left, columns=cols, show="headings", selectmode="browse")
        for c, w, t in [("id", 40, "#"), ("time", 65, "Waktu"), ("method", 65, "Method"),
                        ("path", 320, "Path"), ("status", 60, "Status"), ("ms", 60, "ms")]:
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w, anchor="w" if c == "path" else "center")
        sb = ttk.Scrollbar(left, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self.on_select)

        self.detail = tk.Text(right, bg="#0b1117", fg="#cfdae4", relief="flat", wrap="none",
                              padx=10, pady=8, highlightthickness=1, highlightbackground=LINE,
                              font=("DejaVu Sans Mono", 9))
        dsb = ttk.Scrollbar(right, orient="vertical", command=self.detail.yview)
        self.detail.configure(yscrollcommand=dsb.set, state="disabled")
        self.detail.pack(side="left", fill="both", expand=True)
        dsb.pack(side="right", fill="y")

    def _tab_repeater(self, tk, ttk):
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Repeater")
        top = ttk.Frame(tab, padding=(0, 8))
        top.pack(fill="x")
        self.rep_method = ttk.Combobox(top, values=["GET", "POST", "PUT", "DELETE", "PATCH"],
                                       width=8, state="readonly")
        self.rep_method.set("GET")
        self.rep_method.pack(side="left")
        self.rep_path = ttk.Entry(top)
        self.rep_path.insert(0, "/api/v1/orders")
        self.rep_path.pack(side="left", fill="x", expand=True, padx=8)
        self.btn_send = ttk.Button(top, text="Send Request", style="Accent.TButton", command=self.send_repeater)
        self.btn_send.pack(side="left")

        bodyf = ttk.Frame(tab)
        bodyf.pack(fill="both", expand=True)
        lf = ttk.Frame(bodyf)
        lf.pack(side="left", fill="both", expand=True, padx=(0, 6))
        ttk.Label(lf, text="Headers (Key: Value per baris)", style="Muted.TLabel").pack(anchor="w")
        self.rep_headers = self._text(tk, lf, height=6)
        self.rep_headers.pack(fill="both", expand=True)

        cf = ttk.Frame(bodyf)
        cf.pack(side="left", fill="both", expand=True, padx=(0, 6))
        ttk.Label(cf, text="Body (JSON / Raw Form)", style="Muted.TLabel").pack(anchor="w")
        self.rep_body = self._text(tk, cf, height=6)
        self.rep_body.pack(fill="both", expand=True)

        rf = ttk.Frame(bodyf)
        rf.pack(side="left", fill="both", expand=True)
        ttk.Label(rf, text="Response", style="Muted.TLabel").pack(anchor="w")
        self.rep_res = self._text(tk, rf, height=6)
        self.rep_res.pack(fill="both", expand=True)
        self.rep_status = ttk.Label(tab, text="", style="Muted.TLabel")
        self.rep_status.pack(fill="x", pady=(6, 0))

    def _tab_help(self, tk, ttk):
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Panduan")
        txt = tk.Text(tab, bg="#0b1117", fg="#cfdae4", relief="flat", wrap="word",
                      padx=16, pady=12, highlightthickness=0, font=("DejaVu Sans", 10))
        txt.pack(fill="both", expand=True)
        txt.insert("1.0", """CARA MENGGUNAKAN MINI REPEATER:

1. Mode Proxy:
   - Akses target melalui browser di http://127.0.0.1:8081.
   - Semua aktivitas login, checkout, invoice, dan profil terekam di tab History.

2. Mode Repeater:
   - Pilih salah satu request dari tab History, klik 'Kirim ke Repeater'.
   - Ganti ID pada Path, Header (misal X-User-Id: 6), atau Body JSON.
   - Klik 'Send Request' untuk melihat respons server seketika.

3. Mode Intercept:
   - Centang 'Intercept' di toolbar atas untuk menahan request sebelum dikirim.
   - Modifikasi request pada jendela pop-up, lalu klik Forward atau Drop.

4. Web Console:
   - Kamu juga bisa membuka antarmuka web di: http://127.0.0.1:8081/__repeater
""")
        txt.configure(state="disabled")

    def toggle_connect(self, auto=False):
        from tkinter import messagebox
        if self.server and not auto:
            self.server.shutdown()
            self.server = None
            self.btn_conn.configure(text="Connect")
            self.status.configure(text="Proxy Terhenti")
            return
        try:
            base = self.engine.set_target(self.url_var.get())
        except ValueError as e:
            if not auto:
                messagebox.showerror("Target Tidak Valid", str(e))
            return
        try:
            if not self.server:
                self.server = start_server(self.engine, self, self.port)
        except OSError as e:
            if not auto:
                messagebox.showerror("Gagal", f"Port {self.port} tidak bisa dipakai: {e}")
            return
        self.btn_conn.configure(text="Disconnect")
        self.status.configure(text=f"Terhubung ke {base} (Port :{self.port})")

    def toggle_intercept(self):
        self.intercept_on = bool(self.intercept_var.get())
        Handler.intercept_on = self.intercept_on
        self.status.configure(text=("Intercept ON — request akan ditahan"
                                    if self.intercept_on else f"Terhubung ke {self.engine.base or '-'}"))

    def open_browser(self):
        import webbrowser
        webbrowser.open(f"http://127.0.0.1:{self.port}")

    def open_web_console(self):
        import webbrowser
        webbrowser.open(f"http://127.0.0.1:{self.port}/__repeater")

    def on_record(self, rid):
        self.ui_queue.put(("record", rid))

    def _insert(self, rid):
        rec = next((r for r in self.engine.records if r["id"] == rid), None)
        if not rec:
            return
        self.records[rid] = rec
        tag = "err" if rec["status"] >= 500 else ("warn" if rec["status"] >= 400 else "")
        self.tree.insert("", 0, iid=str(rid), values=(rid, rec["time"], rec["method"],
                                                      rec["path"], rec["status"], rec["ms"]), tags=(tag,))
        self.tree.tag_configure("err", foreground="#f08a8a")
        self.tree.tag_configure("warn", foreground="#e0c48f")

    def on_select(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            return
        rec = self.records.get(int(sel[0]))
        if not rec:
            return
        self.current = rec
        req = f"{rec['method']} {rec['path']} HTTP/1.1\n" + "\n".join(
            f"{k}: {v}" for k, v in rec["req_headers"].items()) + "\n\n" + rec["req_body"]
        res_head = "\n".join(f"{k}: {v}" for k, v in rec["res_headers"].items())
        out = (f"=== REQUEST ===\n{req}\n\n=== RESPONSE ({rec['status']} · {rec['ms']} ms) ===\n"
               f"{res_head}\n\n{rec['res_body']}")
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", out)
        self.detail.configure(state="disabled")

    def to_repeater(self):
        from tkinter import messagebox
        rec = self.current
        if not rec:
            messagebox.showinfo("Repeater", "Pilih salah satu request di History terlebih dahulu.")
            return
        self.rep_method.set(rec["method"])
        self.rep_path.delete(0, "end")
        self.rep_path.insert(0, rec["path"])
        hdrs = {k: v for k, v in rec["req_headers"].items()
                if k.lower() not in ("host", "content-length", "accept-encoding", "connection")}
        self.rep_headers.delete("1.0", "end")
        self.rep_headers.insert("1.0", "\n".join(f"{k}: {v}" for k, v in hdrs.items()))
        self.rep_body.delete("1.0", "end")
        self.rep_body.insert("1.0", rec["req_body"])
        self.nb.select(1)

    def send_repeater(self):
        from tkinter import messagebox
        if not self.engine.base:
            messagebox.showinfo("Repeater", "Harap connect ke target URL terlebih dahulu.")
            return
        method = self.rep_method.get().upper()
        path = self.rep_path.get().strip() or "/"
        hdrs = {}
        for ln in self.rep_headers.get("1.0", "end").splitlines():
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip()] = v.strip()
        body = self.rep_body.get("1.0", "end").strip("\n")
        data = body.encode("utf-8") if body else None

        self.btn_send.configure(state="disabled")
        self.rep_status.configure(text="Mengirim request...")

        def _bg_send():
            status, rh, cookies, rbody, ms = self.engine.forward(method, path, hdrs, data)
            try:
                shown = rbody.decode("utf-8", "replace")
            except Exception:
                shown = str(rbody)[:2000]

            def _update():
                self.rep_res.delete("1.0", "end")
                self.rep_res.insert("1.0", "\n".join(f"{k}: {v}" for k, v in rh.items()) + "\n\n" + shown)
                self.rep_status.configure(text=f"{method} {path} → {status} · {ms} ms")
                self.btn_send.configure(state="normal")
                rec = {"time": datetime.now().strftime("%H:%M:%S"), "method": method, "path": path,
                       "status": status, "ms": ms, "req_headers": hdrs, "req_body": body[:20000],
                       "res_headers": rh, "res_body": shown[:120000], "source": "repeater_gui"}
                rid = self.engine.add(rec)
                self._insert(rid)

            self.root.after(0, _update)

        threading.Thread(target=_bg_send, daemon=True).start()

    def export(self):
        from tkinter import filedialog, messagebox
        if not self.engine.records:
            messagebox.showinfo("Export", "Belum ada riwayat request yang tercatat.")
            return
        os.makedirs(LOG_DIR, exist_ok=True)
        default = os.path.join(LOG_DIR, f"mini-repeater-{datetime.now():%Y%m%d-%H%M%S}.json")
        path = filedialog.asksaveasfilename(defaultextension=".json", initialfile=os.path.basename(default),
                                            initialdir=LOG_DIR, title="Simpan catatan request")
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"target": self.engine.base, "records": self.engine.records}, f,
                      ensure_ascii=False, indent=2)
        messagebox.showinfo("Export", f"Tersimpan:\n{path}")

    def clear(self):
        self.tree.delete(*self.tree.get_children())
        self.records.clear()
        self.engine.records.clear()
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.configure(state="disabled")

    def request_intercept(self, pending):
        self.ui_queue.put(("intercept", pending))
        pending.event.wait(timeout=300)
        if not pending.event.is_set():
            pending.drop = True
        return pending

    def _open_intercept(self, pending):
        import tkinter as tk
        from tkinter import ttk

        win = tk.Toplevel(self.root)
        win.title("Intercept — Edit Request")
        win.geometry("780x540")
        win.configure(bg=BG)
        ttk.Label(win, text="Request ditahan oleh Intercept. Edit request lalu klik Forward atau Drop.",
                  style="Muted.TLabel", padding=8).pack(fill="x")
        txt = tk.Text(win, bg="#0b1117", fg="#cfdae4", insertbackground=FG, wrap="none",
                      relief="flat", padx=10, pady=8, highlightthickness=1,
                      highlightbackground=LINE, font=("DejaVu Sans Mono", 9))
        txt.pack(fill="both", expand=True, padx=10)
        txt.insert("1.0", pending.raw())

        def forward():
            method, path, hdrs, body = parse_raw(txt.get("1.0", "end"), pending.method, pending.path)
            pending.method, path, pending.headers, pending.body = method, path, hdrs, body
            pending.drop = False
            pending.event.set()
            win.destroy()

        def drop():
            pending.drop = True
            pending.event.set()
            win.destroy()

        btns = ttk.Frame(win, padding=10)
        btns.pack(fill="x")
        ttk.Button(btns, text="Forward Request", style="Accent.TButton", command=forward).pack(side="left")
        ttk.Button(btns, text="Drop Request", command=drop).pack(side="left", padx=8)
        win.protocol("WM_DELETE_WINDOW", drop)


# ------------------------------------------------------------------ Headless / Console Mode
def run_headless(engine, port=DEFAULT_PORT):
    """Menjalankan Mini Repeater sebagai server konsol / headless tanpa GUI."""
    print("=" * 68)
    print(f"[*] MINI REPEATER AKTIF (MODE KONSOL / HEADLESS)")
    print("=" * 68)
    print(f"  Target Website : {engine.base}")
    print(f"  Proxy Server   : http://0.0.0.0:{port}")
    print(f"  Web Console    : http://127.0.0.1:{port}/__repeater")
    print("-" * 68)
    print("  Gunakan browser untuk mengakses http://127.0.0.1:8081 (NusaMart via Proxy)")
    print("  Buka http://127.0.0.1:8081/__repeater untuk Intercept & Repeater di Browser")
    print("=" * 68)
    print("[*] Menunggu lalu lintas request... Tekan [Ctrl+C] untuk berhenti.\n")

    server = start_server(engine, app=None, port=port)

    def shutdown_handler(_sig, _frame):
        print("\n[*] Menghentikan Mini Repeater...")
        server.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)

    while True:
        time.sleep(1)


# ------------------------------------------------------------------ Main Entry Point
def main():
    os.makedirs(LOG_DIR, exist_ok=True)

    parser = argparse.ArgumentParser(description="Mini Repeater — Reverse Proxy & Request Manipulation Tool")
    parser.add_argument("--target", default=os.environ.get("TARGET_URL", DEFAULT_TARGET), help="Target URL (default: http://127.0.0.1:9000)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("REPEATER_PORT", DEFAULT_PORT)), help="Port proxy (default: 8081)")
    parser.add_argument("--headless", action="store_true", help="Jalankan dalam mode konsol/headless (tanpa GUI Tkinter)")
    args = parser.parse_args()

    engine = Engine(args.target)

    # Deteksi apakah GUI dapat dijalankan
    has_display = bool(os.environ.get("DISPLAY") or sys.platform in ("win32", "darwin"))
    can_use_gui = not args.headless and has_display

    if can_use_gui:
        try:
            import tkinter as tk
            root = tk.Tk()
            MiniRepeaterGUI(root, engine=engine, port=args.port)
            root.mainloop()
            return
        except Exception as e:
            print(f"[!] Tidak dapat membuka GUI Desktop: {e}")
            print("[*] Beralih otomatis ke Mode Web Console & Headless...")

    # Jalankan mode Headless / Web Console
    run_headless(engine, port=args.port)


if __name__ == "__main__":
    main()
