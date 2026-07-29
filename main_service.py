"""
WebSec Scanner — Android Background Service
Keeps the HTTP server running even when the app is in background.
"""
import os, sys
sys.path.insert(0, os.path.dirname(__file__))

from http.server import HTTPServer
import main_handler as handler

server = HTTPServer(("127.0.0.1", 8080), handler.Handler)
server.serve_forever()
