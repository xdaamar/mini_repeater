#!/usr/bin/env python3
"""
Mini Repeater — proxy manipulasi request untuk kelas IDOR v2.
Tanpa sertifikat: browser membuka http://IP:8081, semua request diteruskan ke target.

Jalankan:  python3 mini_repeater.py
Butuh   :  python3-tk, flask/requests (sudah ada di Kali ini)
"""
import json
import os
import queue
import threading
import time
import tkinter as tk
import urllib.parse
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from tkinter import filedialog, messagebox, ttk

import requests
import urllib3

urllib3.disable_warnings()

HOST, PORT = "0.0.0.0", 8081
LOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
       "trailers", "transfer-encoding", "upgrade", "content-length", "content-encoding"}


class Engine:
    """Menyimpan target dan mengirim request atas nama klien."""

    def __init__(self):
        self.base = None
        self.records = []
        self.lock = threading.Lock()
        self.seq = 0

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
        return self.base

    def forward(self, method, path, headers, body):
        if not self.base:
            raise RuntimeError("Belum connect ke target.")
        if not path.startswith("/"):
            path = "/" + path
        url = self.base + path
        h = {k: v for k, v in headers.items()
             if k.lower() not in {"host", "content-length", "accept-encoding",
                                  "connection", "proxy-connection"}}
        h["Accept-Encoding"] = "identity"
        t0 = time.time()
        try:
            # Session baru per request: cookie tidak boleh bocor antar client/browser.
            with requests.Session() as s:
                s.trust_env = False
                r = s.request(method, url, headers=h, data=body,
                              allow_redirects=False, timeout=30, verify=False)
            ms = int((time.time() - t0) * 1000)
            return r.status_code, dict(r.headers), r.content, ms
        except Exception as e:
            ms = int((time.time() - t0) * 1000)
            msg = f"Mini Repeater error: {e}".encode()
            return 502, {"Content-Type": "text/plain; charset=utf-8"}, msg, ms

    def add(self, rec):
        with self.lock:
            self.seq += 1
            rec["id"] = self.seq
            self.records.append(rec)
        return rec["id"]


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
            return head + self.body.decode("utf-8", "replace")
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


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    engine = None
    app = None

    def log_message(self, *_a):
        pass

    def _read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else None

    def _handle(self):
        body = self._read_body()
        hdrs = {k: v for k, v in self.headers.items()}
        method, path = self.command, self.path
        if self.app and self.app.intercept_on:
            p = Pending(method, path, hdrs, body)
            self.app.request_intercept(p)
            if p.drop:
                msg = b"Request di-drop oleh Mini Repeater."
                self.send_response(403)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                self.wfile.write(msg)
                return
            method, path, hdrs, body = p.method, p.path, p.headers, p.body

        status, rh, rbody, ms = self.engine.forward(method, path, hdrs, body)
        proxy_base = "http://" + (self.headers.get("Host") or f"127.0.0.1:{PORT}")
        ctype = rh.get("Content-Type", "")

        if "text/html" in ctype and self.engine.base:
            rbody = rbody.replace(self.engine.base.encode(), proxy_base.encode())
        if rh.get("Location", "").startswith(self.engine.base or ""):
            rh["Location"] = proxy_base + rh["Location"][len(self.engine.base):]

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

        self.send_response(status)
        for k, v in rh.items():
            if k.lower() in HOP:
                continue
            if k.lower() == "set-cookie":
                v = v.replace("; Secure", "").replace("; SameSite=None", "; SameSite=Lax")
                parts = [x for x in v.split(";") if not x.strip().lower().startswith("domain=")]
                v = ";".join(parts)
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(rbody)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(rbody)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _handle


class ProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_server(engine, app=None):
    Handler.engine = engine
    Handler.app = app
    srv = ProxyServer((HOST, PORT), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


# ------------------------------------------------------------------ GUI
BG, PANEL, LINE, FG, MUTED, ACC = "#0f151b", "#151d26", "#243240", "#dfe8f0", "#8b9bab", "#4f9cf9"


class MiniRepeaterGUI:
    def __init__(self, root):
        self.root = root
        self.engine = Engine()
        self.intercept_on = False
        self.pending_queue = queue.Queue()
        self.dialog_open = False
        self.server = None
        self.records = {}
        self.current = None
        self.ui_queue = queue.Queue()

        root.title("Mini Repeater — Intercept & Repeater (IDOR Lab v2)")
        root.geometry("1080x680")
        root.minsize(900, 580)
        root.configure(bg=BG)
        self._style()
        self._build()
        root.after(100, self._drain)

    def _drain(self):
        """Ambil event dari thread server (tkinter tidak boleh disentuh dari thread lain)."""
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

    # ---------------------------------------------------------- styling
    def _style(self):
        s = ttk.Style()
        try:
            s.theme_use("clam")
        except Exception:
            pass
        s.configure(".", background=BG, foreground=FG, fieldbackground=PANEL, bordercolor=LINE)
        s.configure("TFrame", background=BG)
        s.configure("TLabel", background=BG, foreground=FG)
        s.configure("Muted.TLabel", background=BG, foreground=MUTED)
        s.configure("TButton", background=PANEL, foreground=FG, bordercolor=LINE,
                    focuscolor=ACC, padding=6)
        s.map("TButton", background=[("active", "#1c2733")])
        s.configure("Accent.TButton", background=ACC, foreground="#06111d", bordercolor=ACC, padding=6)
        s.map("Accent.TButton", background=[("active", "#79b8ff")])
        s.configure("TEntry", fieldbackground=PANEL, foreground=FG, insertcolor=FG, padding=4)
        s.configure("TCheckbutton", background=BG, foreground=FG)
        s.map("TCheckbutton", background=[("active", BG)])
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(14, 7))
        s.map("TNotebook.Tab", background=[("selected", "#1b2632")], foreground=[("selected", FG)])
        s.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=FG,
                    rowheight=23, borderwidth=0)
        s.configure("Treeview.Heading", background="#18222d", foreground=MUTED, borderwidth=0)
        s.map("Treeview", background=[("selected", "#1f3a52")], foreground=[("selected", "#ffffff")])

    def _text(self, parent, height=6, mono=True):
        box = tk.Text(parent, height=height, bg="#0b1117", fg="#cfdae4", insertbackground=FG,
                      relief="flat", highlightthickness=1, highlightbackground=LINE,
                      highlightcolor=ACC, wrap="none", padx=8, pady=6,
                      font=("DejaVu Sans Mono", 9) if mono else ("DejaVu Sans", 9))
        return box

    # ---------------------------------------------------------- layout
    def _build(self):
        top = ttk.Frame(self.root, padding=(12, 10, 12, 6))
        top.pack(fill="x")
        ttk.Label(top, text="Target URL").pack(side="left")
        self.url_var = tk.StringVar(value="http://127.0.0.1:9000")
        ent = ttk.Entry(top, textvariable=self.url_var, width=40)
        ent.pack(side="left", padx=(8, 8))
        self.btn_conn = ttk.Button(top, text="Connect", style="Accent.TButton", command=self.toggle_connect)
        self.btn_conn.pack(side="left")
        ttk.Button(top, text="Buka di Browser", command=self.open_browser).pack(side="left", padx=6)
        self.intercept_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(top, text="Intercept", variable=self.intercept_var,
                        command=self.toggle_intercept).pack(side="left", padx=(14, 0))
        self.status = ttk.Label(top, text="Belum connect", style="Muted.TLabel")
        self.status.pack(side="right")

        bar = ttk.Frame(self.root, padding=(12, 0, 12, 6))
        bar.pack(fill="x")
        ttk.Label(bar, text="Browser:", style="Muted.TLabel").pack(side="left")
        self.url_label = ttk.Label(bar, text="http://127.0.0.1:8081", foreground=ACC)
        self.url_label.pack(side="left", padx=6)
        ttk.Label(bar, text="· semua request lewat sini tercatat otomatis", style="Muted.TLabel").pack(side="left")

        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        self._tab_history()
        self._tab_repeater()
        self._tab_help()
        ttk.Label(self.root, text="Mini Repeater · untuk lab NusaMart · tanpa sertifikat",
                  style="Muted.TLabel", padding=(12, 0, 12, 8)).pack(fill="x")

    def _tab_history(self):
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="History")
        tools = ttk.Frame(tab, padding=(0, 8))
        tools.pack(fill="x")
        ttk.Button(tools, text="Kirim ke Repeater", command=self.to_repeater).pack(side="left")
        ttk.Button(tools, text="Export JSON", command=self.export).pack(side="left", padx=6)
        ttk.Button(tools, text="Hapus", command=self.clear).pack(side="left")

        pane = ttk.Panedwindow(tab, orient="horizontal")
        pane.pack(fill="both", expand=True)
        left = ttk.Frame(pane)
        right = ttk.Frame(pane)
        pane.add(left, weight=3)
        pane.add(right, weight=4)

        cols = ("id", "time", "method", "path", "status", "ms")
        self.tree = ttk.Treeview(left, columns=cols, show="headings", selectmode="browse")
        for c, w, t in [("id", 40, "#"), ("time", 62, "Waktu"), ("method", 62, "Method"),
                        ("path", 320, "Path"), ("status", 60, "Status"), ("ms", 60, "ms")]:
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w, anchor="w" if c in ("path",) else "center")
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

    def _tab_repeater(self):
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
        ttk.Button(top, text="Send", style="Accent.TButton", command=self.send_repeater).pack(side="left")
        ttk.Label(top, text="  header X-User-Id dst. bisa diedit di kotak Headers", style="Muted.TLabel").pack(side="left", padx=6)

        bodyf = ttk.Frame(tab)
        bodyf.pack(fill="both", expand=True)
        lf = ttk.Frame(bodyf)
        lf.pack(side="left", fill="both", expand=True, padx=(0, 6))
        ttk.Label(lf, text="Headers", style="Muted.TLabel").pack(anchor="w")
        self.rep_headers = self._text(lf, height=6)
        self.rep_headers.pack(fill="both", expand=True)
        cf = ttk.Frame(bodyf)
        cf.pack(side="left", fill="both", expand=True, padx=(0, 6))
        ttk.Label(cf, text="Body (JSON / form)", style="Muted.TLabel").pack(anchor="w")
        self.rep_body = self._text(cf, height=6)
        self.rep_body.pack(fill="both", expand=True)
        rf = ttk.Frame(bodyf)
        rf.pack(side="left", fill="both", expand=True)
        ttk.Label(rf, text="Response", style="Muted.TLabel").pack(anchor="w")
        self.rep_res = self._text(rf, height=6)
        self.rep_res.pack(fill="both", expand=True)
        self.rep_status = ttk.Label(tab, text="", style="Muted.TLabel")
        self.rep_status.pack(fill="x", pady=(6, 0))

    def _tab_help(self):
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Panduan")
        txt = tk.Text(tab, bg="#0b1117", fg="#cfdae4", relief="flat", wrap="word",
                      padx=16, pady=12, highlightthickness=0,
                      font=("DejaVu Sans", 10))
        txt.pack(fill="both", expand=True)
        txt.insert("1.0", """CARA PAKAI MINI REPEATER

1. Target URL diisi alamat web target (contoh http://127.0.0.1:9000), klik Connect.
2. Klik "Buka di Browser" (atau buka http://IP-KALI:8081 di browser mana pun).
   Semua yang kamu lakukan di browser terekam di tab History.
3. Login di web target seperti biasa (budi / nusa2026).

MENGUBAH REQUEST
- Dari History, pilih satu request lalu klik "Kirim ke Repeater".
- Ubah method, path (?user_id=4), atau baris di kotak Headers (X-User-Id: 6).
- Klik Send. Bandingkan status dan isi Response.

INTERCEPT (seperti Burp)
- Centang "Intercept". Request berikutnya akan ditahan dan muncul dialog.
- Edit teks request mentah, klik Forward untuk mengirim, atau Drop untuk membatalkan.
- Matikan Intercept kalau sudah selesai, supaya browsing lancar.

TIPS
- Tab History menyimpan semua request; klik baris untuk melihat request + response.
- "Export JSON" menyimpan bukti untuk laporan bug bounty.
- Tidak perlu install sertifikat karena target lab memakai HTTP.
""")
        txt.configure(state="disabled")

    # ---------------------------------------------------------- actions
    def toggle_connect(self):
        if self.server:
            self.server.shutdown()
            self.server = None
            self.engine.base = None
            self.btn_conn.configure(text="Connect")
            self.status.configure(text="Belum connect")
            return
        try:
            base = self.engine.set_target(self.url_var.get())
        except ValueError as e:
            messagebox.showerror("Target tidak valid", str(e))
            return
        try:
            self.server = start_server(self.engine, self)
        except OSError as e:
            messagebox.showerror("Gagal", f"Port {PORT} tidak bisa dipakai: {e}")
            self.engine.base = None
            return
        self.btn_conn.configure(text="Disconnect")
        self.status.configure(text=f"Connect ke {base} · proxy :{PORT}")
        hosts = set()
        try:
            import socket
            for info in socket.getaddrinfo(socket.gethostname(), None):
                hosts.add(info[4][0])
        except Exception:
            pass
        ips = [h for h in hosts if ":" not in h and not h.startswith("127.")]
        self.url_label.configure(text=f"http://{ips[0] if ips else '127.0.0.1'}:{PORT}")

    def toggle_intercept(self):
        self.intercept_on = bool(self.intercept_var.get())
        self.status.configure(text=("Intercept ON — request akan ditahan"
                                    if self.intercept_on else f"Connect ke {self.engine.base or '-'}"))

    def open_browser(self):
        webbrowser.open(self.url_label.cget("text"))

    # ---------------------------------------------------------- history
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
        self.tree.see(str(rid))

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
        rec = self.current
        if not rec:
            messagebox.showinfo("Repeater", "Pilih satu request di History dulu.")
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
        if not self.engine.base:
            messagebox.showinfo("Repeater", "Connect dulu ke target URL.")
            return
        method = self.rep_method.get().upper()
        path = self.rep_path.get().strip() or "/"
        hdrs = {}
        for ln in self.rep_headers.get("1.0", "end").splitlines():
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip()] = v.strip()
        body = self.rep_body.get("1.0", "end").strip("\n")
        data = body.encode() if body else None
        status, rh, rbody, ms = self.engine.forward(method, path, hdrs, data)
        try:
            shown = rbody.decode("utf-8", "replace")
        except Exception:
            shown = str(rbody)[:2000]
        self.rep_res.delete("1.0", "end")
        self.rep_res.insert("1.0", "\n".join(f"{k}: {v}" for k, v in rh.items()) + "\n\n" + shown)
        self.rep_status.configure(text=f"{method} {path} → {status} · {ms} ms")
        rec = {"time": datetime.now().strftime("%H:%M:%S"), "method": method, "path": path,
               "status": status, "ms": ms, "req_headers": hdrs, "req_body": body[:20000],
               "res_headers": rh, "res_body": shown[:120000], "source": "repeater"}
        rid = self.engine.add(rec)
        self._insert(rid)

    def export(self):
        if not self.engine.records:
            messagebox.showinfo("Export", "Belum ada request yang tercatat.")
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

    # ---------------------------------------------------------- intercept
    def request_intercept(self, pending):
        """Dipanggil dari thread server; menunggu user menekan Forward/Drop."""
        self.ui_queue.put(("intercept", pending))
        pending.event.wait(timeout=300)
        if not pending.event.is_set():
            pending.drop = True
        return pending

    def _open_intercept(self, pending):
        win = tk.Toplevel(self.root)
        win.title("Intercept — edit request")
        win.geometry("760x520")
        win.configure(bg=BG)
        ttk.Label(win, text="Request ditahan. Edit lalu Forward, atau Drop.",
                  style="Muted.TLabel", padding=8).pack(fill="x")
        txt = tk.Text(win, bg="#0b1117", fg="#cfdae4", insertbackground=FG, wrap="none",
                      relief="flat", padx=10, pady=8, highlightthickness=1,
                      highlightbackground=LINE, font=("DejaVu Sans Mono", 9))
        txt.pack(fill="both", expand=True, padx=10)
        txt.insert("1.0", pending.raw())

        def forward():
            method, path, hdrs, body = parse_raw(txt.get("1.0", "end"), pending.method, pending.path)
            pending.method, pending.path, pending.headers, pending.body = method, path, hdrs, body
            pending.drop = False
            pending.event.set()
            win.destroy()

        def drop():
            pending.drop = True
            pending.event.set()
            win.destroy()

        btns = ttk.Frame(win, padding=10)
        btns.pack(fill="x")
        ttk.Button(btns, text="Forward", style="Accent.TButton", command=forward).pack(side="left")
        ttk.Button(btns, text="Drop", command=drop).pack(side="left", padx=8)
        win.protocol("WM_DELETE_WINDOW", drop)


def main():
    os.makedirs(LOG_DIR, exist_ok=True)
    root = tk.Tk()
    MiniRepeaterGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()