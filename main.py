"""
WebSec Scanner — Android Launcher
Starts the HTTP server and opens the system browser to localhost:8080.
Created by Rowan Eberhard
"""
import os, sys, threading, time
sys.path.insert(0, os.path.dirname(__file__))

def start_server():
    from http.server import HTTPServer
    import main_handler as handler
    server = HTTPServer(("127.0.0.1", 8080), handler.Handler)
    server.serve_forever()

# Start server thread
t = threading.Thread(target=start_server, daemon=True)
t.start()
time.sleep(0.5)

# Open the URL in the system browser
try:
    import jnius
    from jnius import autoclass
    PythonActivity = autoclass('org.kivy.android.PythonActivity')
    activity = PythonActivity.mActivity
    Intent = autoclass('android.content.Intent')
    Uri = autoclass('android.net.Uri')
    intent = Intent(Intent.ACTION_VIEW, Uri.parse("http://127.0.0.1:8080"))
    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    activity.startActivity(intent)
except:
    # Fallback: use webbrowser module
    import webbrowser
    webbrowser.open("http://127.0.0.1:8080")

# Keep running until killed
try:
    while True:
        time.sleep(10)
except KeyboardInterrupt:
    pass
