[app]

title = WebSec Scanner
package.name = websecscanner
package.domain = com.rowaneberhard

source.dir = .
source.include_exts = py,png,jpg,kv,atlas,svg,txt,json,css,js,html,md

version = 1.0.0

requirements = python3, beautifulsoup4

service.main = main_service.py
service.name = websec_service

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

android.foreground = True
android.foreground_service = websec_service
android.notification_channel_name = WebSec Scanner
android.notification_channel_description = Website security scanning service

[buildozer]
log_level = 2
warn_on_root = True

android.archs = arm64-v8a
