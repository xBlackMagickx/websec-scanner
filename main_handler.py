"""HTTP request handler for the scanner."""
import json, os, threading, uuid
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse
import scanner as sc

results = {}
statuses = {}
lock = threading.Lock()

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    
    def _send_json(self, data, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())
    
    def _send_file(self, path):
        full = os.path.join(os.path.dirname(__file__), path)
        if os.path.isfile(full):
            ct = {"html": "text/html", "css": "text/css", "js": "application/javascript",
                  "svg": "image/svg+xml", "json": "application/json", "png": "image/png"}
            ext = path.split(".")[-1]
            self.send_response(200)
            self.send_header("Content-Type", ct.get(ext, "text/html"))
            self.end_headers()
            with open(full, "rb") as f:
                self.wfile.write(f.read())
        else:
            self._send_json({"error": "not found"}, 404)
    
    def do_GET(self):
        p = urlparse(self.path)
        if p.path == "/" or p.path == "":
            return self._send_file("static/index.html")
        if p.path.startswith("/static/"):
            return self._send_file(p.path[1:])
        if p.path == "/api/health":
            return self._send_json({"status": "healthy"})
        if p.path.startswith("/api/scan/") and p.path.count("/") == 3:
            sid = p.path.split("/")[-1]
            with lock:
                st = statuses.get(sid, "not_found")
                res = results.get(sid, {})
            if st == "not_found":
                return self._send_json({"error": "not found"}, 404)
            return self._send_json({"scan_id": sid, "status": st, "result": res})
        self._send_json({"error": "not found"}, 404)
    
    def do_POST(self):
        p = urlparse(self.path)
        if p.path == "/api/scan":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length) if length else b""
            try:
                data = json.loads(body)
            except:
                return self._send_json({"error": "Invalid JSON"}, 400)
            url = (data.get("url") or "").strip()
            if not url:
                return self._send_json({"error": "URL required"}, 400)
            sid = str(uuid.uuid4())
            with lock:
                statuses[sid] = "queued"
            
            def run():
                with lock:
                    statuses[sid] = "scanning"
                try:
                    r = sc.scan(url, min(int(data.get("timeout", 30)), 60))
                    with lock:
                        results[sid] = r
                        statuses[sid] = "completed"
                except Exception as e:
                    with lock:
                        results[sid] = {"error": str(e), "target_url": url}
                        statuses[sid] = "failed"
            
            threading.Thread(target=run, daemon=True).start()
            return self._send_json({"scan_id": sid, "status": "queued", "message": "Scan started"})
        self._send_json({"error": "not found"}, 404)
    
    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
