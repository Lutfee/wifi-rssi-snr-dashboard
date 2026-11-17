# Wi-Fi RSSI & SNR Live Dashboard — Android App

Native Android application (Kotlin + Android WebView Bridge) that monitors real-time Wi-Fi telemetry, calculates SNR, executes live ICMP pings with custom IP targets, and performs IEEE 802 MAC/OUI vendor lookups directly on Android hardware.

## Project Structure

- `app/src/main/AndroidManifest.xml` — Permissions for Wi-Fi state, scanning, location (`ACCESS_FINE_LOCATION` / `NEARBY_WIFI_DEVICES`), and network access.
- `app/src/main/java/com/wifidashboard/app/MainActivity.kt` — Hosts the WebView UI, handles runtime location/Wi-Fi permissions, and exposes `AndroidBridge` (`@JavascriptInterface`).
- `app/src/main/java/com/wifidashboard/app/WifiTelemetryEngine.kt` — Native Android `WifiManager` & `ConnectivityManager` reader (RSSI, SNR, noise floor modeling, channel/band, Rx/Tx Mbps, nearby AP scan results, and default gateway detection).
- `app/src/main/java/com/wifidashboard/app/PingEngine.kt` — Native ICMP ping using `/system/bin/ping` via `ProcessBuilder` with input validation and demo fallback.
- `app/src/main/java/com/wifidashboard/app/MacAnalyzer.kt` — IEEE 802 EUI-48 parser, 200+ OUI vendor lookup, and UAA vs. LAA (randomized private MAC) analyzer.
- `app/src/main/assets/dashboard.html` — Mobile-responsive dashboard UI wired directly to `AndroidBridge`.

## How to Build the APK

1. Install **Android Studio** (includes JDK 17, Gradle, and Android SDK Platform 34).
2. Open Android Studio and select **Open** -> choose this `android_app` folder.
3. Wait for Gradle Sync to finish.
4. Click **Build > Build Bundle(s) / APK(s) > Build APK(s)** (or connect an Android phone via USB Debugging and click **Run**).
5. The generated APK will be located at:
   `app/build/outputs/apk/debug/app-debug.apk`

## Runtime Permissions Note

On Android 8.1+, reading the connected Wi-Fi **SSID**, **BSSID**, and **Nearby Access Points** requires granting **Location** (and **Nearby Devices** on Android 13+) permission when prompted on first launch. If denied, you can still use **Demo Mode**, the **Ping Monitor**, and the **MAC Address Checker**.
