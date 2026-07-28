"""
WebSec Scanner — Launcher for APK
Starts the server and opens the browser/WebView
"""
import os, sys, threading, time, subprocess, webbrowser

# Make sure we can import from project dir
sys.path.insert(0, os.path.dirname(__file__))

def start_server():
    from http.server import HTTPServer
    from main import Handler
    server = HTTPServer(("127.0.0.1", 8080), Handler)
    server.serve_forever()

# Start server in background
t = threading.Thread(target=start_server, daemon=True)
t.start()
time.sleep(0.3)

# Open in system browser
webbrowser.open("http://127.0.0.1:8080")

# Keep running
try:
    while True:
        time.sleep(10)
except KeyboardInterrupt:
    pass
