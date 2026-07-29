[app]

title = WebSec Scanner
package.name = websecscanner
package.domain = com.rowaneberhard

source.dir = .
source.include_exts = py,png,jpg,svg,txt,json,css,js,html,md

version = 1.0.0
requirements = python3,beautifulsoup4

# Use webview bootstrap so the APK shows a full-screen WebView
# that loads the scanner's UI from localhost:8080
bootstrap = webview

# Start the HTTP server as a background service
services = websec:main_service.py
service.main = main_service.py

orientation = portrait

android.permissions = INTERNET, ACCESS_NETWORK_STATE, ACCESS_WIFI_STATE
android.api = 34
android.minapi = 24
android.ndk = 25c
android.accept_sdk_license = True

android.icon = static/icon-512.svg
android.app_name = WebSec Scanner

android.wakelock = True
android.allow_backup = False

# Foreground service notification
android.foreground = True
android.foreground_service = websec
android.notification_channel_name = WebSec Scanner
android.notification_channel_description = Website security scanning service

# WebView config
android.webview = True

[buildozer]
log_level = 2
warn_on_root = True

android.archs = arm64-v8a
