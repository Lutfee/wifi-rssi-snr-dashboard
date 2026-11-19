# Wi-Fi RSSI & SNR Live Dashboard (Windows & Android)

A real-time Wi-Fi diagnostics, Signal-to-Noise Ratio (SNR) monitor, Ping latency terminal, and MAC/OUI vendor analyzer — available as a **Windows web dashboard / standalone `.exe`** and a **native Android `.apk`**.

---

## Key Features

* **Plain-English Wi-Fi Health Summary & Live Insights:**
  * Computes an **Overall Health Score (0–100)** with simple grades (`Great`, `Good`, `Fair`, `Needs Attention`).
  * **Activity Readiness Badges** for Video Calls, Cloud/File Uploads, Web & Email, and Remote/Live Apps.
  * Translates technical RF metrics (RSSI, SNR, co-channel congestion, 2.4/5/6 GHz band, and stability) into clear, non-technical explanations and recommended next steps, with a **Copy Summary** button for IT support.
* **Real-Time Wi-Fi RF Telemetry:**
  * **Windows:** Native `wlanapi.dll` (`ctypes`) integration with `netsh wlan` fallback and Demo Mode.
  * **Android:** Native `WifiManager`, `ScanResult`, and `ConnectivityManager` telemetry with runtime permissions.
  * Live **RSSI (dBm)**, **SNR (dB)**, **Auto/Manual Noise Floor (dBm)**, **Channel/Band (2.4 / 5 / 6 GHz)**, **Rx/Tx Link Speeds**, and **Nearby Access Points** co-channel interference chart.
* **On-Demand Ping Monitor & Live Terminal Log:**
  * **Idle by default** (never auto-pings on startup until you click **Ping Now** or enable **Auto**).
  * Supports custom IP addresses/hostnames (persisted in `localStorage`), quick target chips, live packet loss/RTT/jitter stats, and a color-coded terminal log.
* **MAC Address & OUI Vendor Checker:**
  * Built-in offline database of 200+ networking/device OUI prefixes (Cisco, Meraki, Intel, Apple, Ubiquiti, TP-Link, Netgear, Aruba, etc.).
  * Bitwise IEEE 802 analysis detecting **Universally Administered (UAA)** hardware MACs vs. **Locally Administered (LAA)** randomized private MACs, plus Unicast/Multicast/Broadcast classification.
* **OTA Auto-Update:**
  * Checks GitHub Releases (`v*` tags) for newer versions and supports in-app `.apk` download & installation on Android.

---

## Security & Privacy

* **Zero Personal Data Collection:** All Wi-Fi telemetry, ping diagnostics, and MAC lookups run **100% locally** on your device. No analytics, tracking, or personal data are transmitted to external servers.
* **Local-Only Web Server:** The Python/Flask server binds strictly to `127.0.0.1` (loopback only).
* **Injection & XSS Hardening:**
  * Strict host regex (`^[a-zA-Z0-9.\-_]{1,255}$`) and shell-free `subprocess` / `ProcessBuilder` execution prevent command injection.
  * `escapeHtml()` sanitizes all SSIDs, BSSIDs, and vendor strings before DOM insertion.
* **Android Hardening:**
  * `android:allowBackup="false"` and `android:usesCleartextTraffic="false"` in `AndroidManifest.xml`.
  * `WebView` navigation is restricted to local `file:///android_asset/` content, with file-URL cross-access disabled.
  * OTA `.apk` downloads enforce HTTPS from trusted GitHub release hosts only.

---

## Quick Start

### 1. Windows Tech Support (Standalone `.exe` — No Python Required)
Download [`dist/WiFi_Dashboard.exe`](dist/WiFi_Dashboard.exe) and double-click it on any Windows 10/11 PC. It starts the local server and opens `http://127.0.0.1:5000` automatically.

### 2. Windows (From Python Source)
```bash
pip install flask
python wifi_dashboard.py
```
Then open `http://127.0.0.1:5000` in your browser.

### 3. Android APK
Download [`dist/android/WiFi_Dashboard.apk`](dist/android/WiFi_Dashboard.apk) from this repository (or from GitHub Actions artifacts / Releases) and install it on Android 8.0+ (API 26+). Grant **Location / Nearby Wi-Fi Devices** permission when prompted so Android can read live Wi-Fi RSSI and nearby APs.

### 4. iOS IPA (iPhone / iPad)
Download [`dist/ios/WiFi_Dashboard.ipa`](dist/ios/WiFi_Dashboard.ipa) (built automatically on GitHub Actions `macos-latest` from [`ios_app/`](ios_app/README.md)) and sideload it onto your iPhone using **[Sideloadly](https://sideloadly.io/)** or **[AltStore](https://altstore.io/)** on Windows with your Apple ID.

### 5. Run Automated UAT Tests
```bash
python -m unittest test_uat_wifi_dashboard.py
```
