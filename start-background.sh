#!/data/data/com.termux/files/usr/bin/bash
cd "$(dirname "$0")"
pkill -f "python3.*main.py" 2>/dev/null
python3 -c "from bs4 import BeautifulSoup" 2>/dev/null || pip install beautifulsoup4 -q
nohup python3 main.py > /dev/null 2>&1 &
echo "  [✓] WebSec Scanner running in background (PID: $!)"
echo "  [*] Open http://localhost:8080 in your browser"
