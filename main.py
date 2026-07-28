import json, os, threading, uuid, time
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import scanner as sc

results = {}
statuses = {}
lock = threading.Lock()

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send_json(self, data, code=200):
        self.send_response(code)
        self.send_header("Content-Type","application/json")
        self.send_header("Access-Control-Allow-Origin","*")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def _send_html(self, path):
        full = os.path.join(os.path.dirname(__file__), path)
        if os.path.isfile(full):
            self.send_response(200)
            self.send_header("Content-Type","text/html; charset=utf-8")
            self.end_headers()
            with open(full,"rb") as f:
                self.wfile.write(f.read())
        else:
            self._send_json({"error":"not found"}, 404)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/" or path == "":
            return self._send_html("static/index.html")

        if path.startswith("/static/"):
            fpath = path[1:]
            full = os.path.join(os.path.dirname(__file__), fpath)
            if os.path.isfile(full):
                ext = os.path.splitext(full)[1]
                ct = {"html":"text/html","css":"text/css","js":"application/javascript","png":"image/png","ico":"image/x-icon"}.get(ext[1:],"application/octet-stream")
                self.send_response(200)
                self.send_header("Content-Type", ct)
                self.end_headers()
                with open(full,"rb") as f:
                    self.wfile.write(f.read())
            else:
                self._send_json({"error":"not found"}, 404)
            return

        if path == "/api/health":
            with lock:
                active = sum(1 for s in statuses.values() if s in ("queued","scanning"))
            return self._send_json({"status":"healthy","active_scans":active})

        if path.startswith("/api/scan/") and path.count("/") == 3:
            scan_id = path.split("/")[-1]
            with lock:
                st = statuses.get(scan_id,"not_found")
                res = results.get(scan_id,{})
            if st == "not_found":
                return self._send_json({"error":"Scan ID not found"}, 404)
            return self._send_json({"scan_id":scan_id,"status":st,"result":res})

        self._send_json({"error":"not found"}, 404)

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/scan":
            length = int(self.headers.get("Content-Length",0))
            body = self.rfile.read(length) if length else b""
            try:
                data = json.loads(body)
            except:
                return self._send_json({"error":"Invalid JSON"}, 400)

            url = (data.get("url") or "").strip()
            timeout = min(int(data.get("timeout", 30)), 60)
            if not url:
                return self._send_json({"error":"URL is required"}, 400)

            scan_id = str(uuid.uuid4())
            with lock:
                statuses[scan_id] = "queued"

            def run():
                with lock:
                    statuses[scan_id] = "scanning"
                try:
                    result = sc.scan(url, timeout)
                    with lock:
                        results[scan_id] = result
                        statuses[scan_id] = "completed"
                except Exception as e:
                    with lock:
                        results[scan_id] = {"error": str(e), "target_url": url}
                        statuses[scan_id] = "failed"

            t = threading.Thread(target=run, daemon=True)
            t.start()

            return self._send_json({"scan_id":scan_id,"status":"queued","message":"Scan started."})

        self._send_json({"error":"not found"}, 404)

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin","*")
        self.send_header("Access-Control-Allow-Methods","GET,POST,OPTIONS")
        self.send_header("Access-Control-Allow-Headers","Content-Type")
        self.end_headers()

if __name__ == "__main__":
    host = "0.0.0.0"
    port = 8080
    server = HTTPServer((host, port), Handler)
    print(f"\n  WebSec Scanner running at http://0.0.0.0:{port}\n")
    print(f"  Open http://localhost:{port} in your mobile browser\n")
    print(f"  Created by Rowan Eberhard\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.shutdown()
