"""
WebSec Scanner — Android Service (keeps server alive)
"""
import os, sys
sys.path.insert(0, os.path.dirname(__file__))

from http.server import HTTPServer
from main import Handler

host = "127.0.0.1"
port = 8080
server = HTTPServer((host, port), Handler)
server.serve_forever()
