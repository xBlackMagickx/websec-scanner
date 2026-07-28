"""
WebSec Scanner — Android APK entry point
Created by Rowan Eberhard
"""
import os, sys, threading, time

# Start the web server
def run_server():
    import main  # noqa

# For Buildozer APK: start server in background thread + open WebView
if __name__ == "__main__":
    # Start server in background
    import main as server_module
    
    from http.server import HTTPServer
    from main import Handler
    
    host = "127.0.0.1"
    port = 8080
    server = HTTPServer((host, port), Handler)
    
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    
    # Give server a moment to start
    time.sleep(0.5)
    
    # Open WebView via Python-for-Android's webview
    try:
        from android.webview import AndroidWebView
        webview = AndroidWebView()
        webview.load_url(f"http://{host}:{port}")
        webview.show()
    except ImportError:
        # Fallback: just print the URL
        print(f"Server running at http://{host}:{port}")
        print("Press Ctrl+C to stop")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            server.shutdown()
