"""
WebSec Scanner — Main entry point for Android APK
Created by Rowan Eberhard

This module is called when the user opens the app.
It starts the HTTP server in a background thread, then
the WebView bootstrap automatically loads the UI.
"""
import os, sys, threading

# Make sure we can import from the project directory
sys.path.insert(0, os.path.dirname(__file__))

def start_server():
    """Start the web server on localhost:8080."""
    from http.server import HTTPServer
    import main_handler as handler
    server = HTTPServer(("127.0.0.1", 8080), handler.Handler)
    server.serve_forever()

# Start server in background
t = threading.Thread(target=start_server, daemon=True)
t.start()

# The webview bootstrap will load this URL
import jnius
# Tell the WebView to navigate to our local server
from jnius import autoclass
PythonActivity = autoclass('org.kivy.android.PythonActivity')
activity = PythonActivity.mActivity
webview = activity.getWebView()
webview.getSettings().setJavaScriptEnabled(True)
webview.loadUrl("http://127.0.0.1:8080")
