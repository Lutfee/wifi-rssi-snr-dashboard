# WiFi Dashboard — Native iOS App (Swift + WKWebView)

Native iOS application (`iOS 15.0+`) wrapping the `WiFi Dashboard` UI in a hardened `WKWebView` with a native Swift bridge (`IosTelemetryEngine`, `IosPingEngine`, `IosMacAnalyzer`, and OTA Update Checker).

## Project Structure

- `project.yml` — [XcodeGen](https://github.com/yonaskolb/XcodeGen) specification that generates `WiFiDashboard.xcodeproj`.
- `Sources/AppDelegate.swift` — iOS app entry point.
- `Sources/MainViewController.swift` — Configures `WKWebView`, injects the synchronous `window.AndroidBridge` compatibility shim, enforces local-only file URL navigation, requests `WhenInUse` Location permission, and checks GitHub Releases for OTA updates.
- `Sources/IosTelemetryEngine.swift` — Reads the active `en0` Wi-Fi interface IP and subnet gateway via `getifaddrs`, queries connected SSID/BSSID via `CaptiveNetwork`, and computes SNR & RF telemetry.
- `Sources/IosPingEngine.swift` — Validates targets against argument injection (`^[a-zA-Z0-9][a-zA-Z0-9.\-_]{0,254}$`) and measures real IP round-trip latency using non-blocking POSIX TCP probes (`connect` + `poll`).
- `Sources/IosMacAnalyzer.swift` — IEEE 802 EUI-48 parser, 200+ vendor OUI lookup, and UAA vs. LAA (randomized private MAC) analyzer.
- `Sources/Assets.xcassets` — Custom 1024x1024 `WiFi Dashboard` iOS App Icon.

## How to Install `WiFi_Dashboard.ipa` on Your iPhone (From Windows)

1. Download `dist/ios/WiFi_Dashboard.ipa` from this repository (compiled automatically by GitHub Actions on `macos-latest`).
2. Install **[Sideloadly](https://sideloadly.io/)** or **[AltStore](https://altstore.io/)** on your Windows PC.
3. Connect your iPhone via USB, drag `WiFi_Dashboard.ipa` into Sideloadly, enter your Apple ID to sign it, and click **Start**.
4. On your iPhone, go to **Settings → General → VPN & Device Management**, trust your Apple ID developer certificate, and open **WiFi Dashboard**.
