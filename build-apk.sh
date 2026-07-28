#!/data/data/com.termux/files/usr/bin/bash
set -e

echo ""
echo "  ╔══════════════════════════════════════╗"
echo "  ║    WebSec APK Builder                ║"
echo "  ║  by Rowan Eberhard                   ║"
echo "  ║  Time: 30-60 min first build         ║"
echo "  ╚══════════════════════════════════════╝"
echo ""

cd "$(dirname "$0")"

echo "  [1/8] Updating packages..."
pkg update -y -o Dpkg::Options::="--force-confold"
pkg upgrade -y -o Dpkg::Options::="--force-confold"

echo ""
echo "  [2/8] Installing build dependencies..."
pkg install -y \
  python \
  git \
  curl \
  openjdk-17 \
  python-pip \
  rust \
  binutils \
  autoconf \
  automake \
  libtool \
  pkg-config \
  make \
  cmake \
  zlib \
  libxml2 \
  libxslt

echo ""
echo "  [3/8] Installing Buildozer..."
pip install --force-reinstall buildozer cython==0.29.36

echo ""
echo "  [4/8] Initializing Buildozer..."
export ANDROID_HOME=$HOME/android

echo ""
echo "  [5/8] Building APK..."
echo "  Buildozer will now download Android SDK + NDK"
echo "  (~6GB total, only happens once)"
echo ""
buildozer android debug

echo ""
echo "  [6/8] APK built!"
echo ""
find . -name "*.apk" -type f

echo ""
echo "  [7/8] Copying to shared storage..."
mkdir -p bin
cp bin/*.apk /sdcard/Documents/ 2>/dev/null || true

echo ""
echo "  [8/8] Complete!"
echo "  APK location:"
ls -la bin/*.apk 2>/dev/null || echo "  Check bin/ folder"
echo ""
echo "  Share the .apk file — recipients tap to install."
echo "  No Termux, Python, or setup needed."
