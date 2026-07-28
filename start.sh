#!/data/data/com.termux/files/usr/bin/bash
echo ""
echo "  ╔══════════════════════════════════════╗"
echo "  ║        WebSec Scanner                ║"
echo "  ║     by Rowan Eberhard               ║"
echo "  ╚══════════════════════════════════════╝"
echo ""

cd "$(dirname "$0")"

# Check if beautifulsoup4 is installed
python3 -c "from bs4 import BeautifulSoup" 2>/dev/null
if [ $? -ne 0 ]; then
    echo "  [*] Installing beautifulsoup4..."
    pip install beautifulsoup4 -q
fi

# Kill any existing instance
pkill -f "python3.*main.py" 2>/dev/null

# Get local IP
IP=$(ip route get 1 2>/dev/null | awk '{print $NF;exit}')
[ -z "$IP" ] && IP="127.0.0.1"

echo "  [*] Starting scanner server..."
echo "  [*] Open in browser: http://localhost:8080"
echo "  [*] Or from another device: http://$IP:8080"
echo ""
echo "  [*] Press Ctrl+C to stop"
echo ""

python3 main.py
