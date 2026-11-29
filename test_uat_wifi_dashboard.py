"""
User Acceptance Testing (UAT) Suite for Web-Based Wi-Fi RSSI & SNR Dashboard
Covers Functional, Telemetry Accuracy, Security/Input Validation, Resilience, and Packaging tests.
"""

from __future__ import annotations

import ctypes
import math
import os
import time
import unittest
from unittest.mock import patch

import wifi_dashboard as wd


class TestWiFiDashboardUAT(unittest.TestCase):
    """End-to-End User Acceptance Test Suite for Wi-Fi RSSI & SNR Dashboard."""

    def setUp(self):
        wd.app.config["TESTING"] = True
        self.client = wd.app.test_client()

    # -------------------------------------------------------------------------
    # UAT-01: Dashboard Web UI Availability & Structure
    # -------------------------------------------------------------------------
    def test_uat_01_dashboard_ui_loads(self):
        """UAT-01: Verify web dashboard loads with HTTP 200 and all required UI sections."""
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        for required_element in [
            "Wi-Fi RSSI &amp; SNR Live Telemetry Dashboard",
            'id="rssiValue"',
            'id="snrValue"',
            'id="qualValue"',
            'id="noiseValue"',
            'id="pingValue"',
            'id="pingTargetSelect"',
            'id="pingNowBtn"',
            'id="timeSeriesChart"',
            'id="apBarChart"',
            'id="apTableBody"',
            'id="logTableBody"',
            'id="exportBtn"',
            'id="pingConsoleWindow"',
            'id="pingCustomIpInput"',
            'id="addCustomIpBtn"',
            'id="quickTargetChips"',
            'id="pingStatHost"',
            'id="pingAutoScroll"',
            'id="macCheckerPanel"',
            'id="macAddressInput"',
            'id="checkMacBtn"',
            'id="macResultContainer"',
            'id="inspectBssidBtn"',
            "function escapeHtml(",
        ]:
            self.assertIn(required_element, html)

    # -------------------------------------------------------------------------
    # UAT-02: Live / Simulated Telemetry API Contract & SNR Formula Accuracy
    # -------------------------------------------------------------------------
    def test_uat_02_telemetry_api_and_snr_calculation(self):
        """UAT-02: Verify /api/wifi returns complete JSON schema and SNR = RSSI - Noise Floor."""
        res = self.client.get("/api/wifi?simulate=1")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        required_keys = [
            "connected",
            "source",
            "timestamp",
            "epoch_ms",
            "interface",
            "ssid",
            "bssid",
            "phy_type",
            "channel",
            "band",
            "rssi_dbm",
            "noise_floor_dbm",
            "noise_mode",
            "snr_db",
            "signal_quality",
            "rx_rate_mbps",
            "tx_rate_mbps",
            "co_channel_count",
            "nearby_aps",
            "client_mac",
            "client_mac_vendor",
            "bssid_vendor",
        ]
        for k in required_keys:
            self.assertIn(k, data, f"Missing key in API response: {k}")

        self.assertTrue(data["connected"])
        self.assertTrue(-100 <= data["rssi_dbm"] <= -20)
        self.assertTrue(0 <= data["signal_quality"] <= 100)
        expected_snr = round(data["rssi_dbm"] - data["noise_floor_dbm"], 1)
        self.assertAlmostEqual(data["snr_db"], expected_snr, places=1)
        self.assertGreaterEqual(len(data["nearby_aps"]), 1)

    # -------------------------------------------------------------------------
    # UAT-03: Manual Noise Floor Calibration & Boundary Clamping
    # -------------------------------------------------------------------------
    def test_uat_03_manual_noise_floor_calibration_and_bounds(self):
        """UAT-03: Verify manual noise floor calibration and clamping against extreme/invalid inputs."""
        # Valid custom noise floor (-90 dBm)
        res = self.client.get("/api/wifi?simulate=1&noise_floor=-90")
        data = res.get_json()
        self.assertEqual(data["noise_mode"], "manual")
        self.assertEqual(data["noise_floor_dbm"], -90.0)
        self.assertAlmostEqual(data["snr_db"], round(data["rssi_dbm"] - (-90.0), 1), places=1)

        # Out-of-bounds low (-250 dBm -> clamped to -120.0 dBm)
        res_low = self.client.get("/api/wifi?simulate=1&noise_floor=-250").get_json()
        self.assertEqual(res_low["noise_floor_dbm"], -120.0)

        # Out-of-bounds high (-5 dBm -> clamped to -50.0 dBm)
        res_high = self.client.get("/api/wifi?simulate=1&noise_floor=-5").get_json()
        self.assertEqual(res_high["noise_floor_dbm"], -50.0)

        # Malformed / NaN / Infinity inputs fallback safely to auto mode
        for bad_input in ["nan", "inf", "-inf", "abc", ""]:
            res_bad = self.client.get(f"/api/wifi?simulate=1&noise_floor={bad_input}")
            self.assertEqual(res_bad.status_code, 200)
            bad_json = res_bad.get_json()
            self.assertEqual(bad_json["noise_mode"], "auto")
            self.assertTrue(math.isfinite(bad_json["snr_db"]))

    # -------------------------------------------------------------------------
    # UAT-04: Frequency Band & Channel Mapping (2.4 GHz, 5 GHz, 6 GHz)
    # -------------------------------------------------------------------------
    def test_uat_04_frequency_and_channel_mapping(self):
        """UAT-04: Verify accurate channel and band conversion across 2.4 GHz, 5 GHz, and 6 GHz."""
        self.assertEqual(wd.freq_khz_to_channel_and_band(2412000), (1, "2.4 GHz"))
        self.assertEqual(wd.freq_khz_to_channel_and_band(2437000), (6, "2.4 GHz"))
        self.assertEqual(wd.freq_khz_to_channel_and_band(2484000), (14, "2.4 GHz"))
        self.assertEqual(wd.freq_khz_to_channel_and_band(5180000), (36, "5 GHz"))
        self.assertEqual(wd.freq_khz_to_channel_and_band(5745000), (149, "5 GHz"))
        self.assertEqual(wd.freq_khz_to_channel_and_band(5975000), (5, "6 GHz"))

        self.assertEqual(wd.channel_to_band(11), "2.4 GHz")
        self.assertEqual(wd.channel_to_band(44), "5 GHz")
        self.assertEqual(wd.channel_to_band(195), "6 GHz")

    # -------------------------------------------------------------------------
    # UAT-05: Windows Native Wi-Fi C-Struct Layout & 64-Bit Pointer Prototypes
    # -------------------------------------------------------------------------
    def test_uat_05_windows_wlanapi_struct_and_prototypes(self):
        """UAT-05: Verify WLAN_BSS_ENTRY matches 360-byte Windows SDK layout and 64-bit argtypes."""
        self.assertEqual(ctypes.sizeof(wd.DOT11_SSID), 36)
        self.assertEqual(ctypes.sizeof(wd.WLAN_RATE_SET), 256)
        self.assertEqual(ctypes.sizeof(wd.WLAN_BSS_ENTRY), 360)

        wlanapi = ctypes.windll.wlanapi
        wd._configure_wlanapi(wlanapi)
        self.assertTrue(getattr(wlanapi, "_configured_types", False))
        self.assertEqual(len(wlanapi.WlanQueryInterface.argtypes), 7)
        self.assertEqual(len(wlanapi.WlanGetNetworkBssList.argtypes), 7)

    # -------------------------------------------------------------------------
    # UAT-06: Netsh Fallback Parser Verification
    # -------------------------------------------------------------------------
    def test_uat_06_netsh_fallback_parser(self):
        """UAT-06: Verify netsh fallback parser accurately extracts SSID, BSSID, Signal %, and SNR."""
        sample_netsh_output = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6E AX211 160MHz
    GUID                   : 12345678-1234-1234-1234-123456789abc
    Physical address       : aa:bb:cc:dd:ee:ff
    State                  : connected
    SSID                   : CorpNet-5G
    BSSID                  : 11:22:33:44:55:66
    Network type           : Infrastructure
    Radio type             : 802.11ax
    Authentication         : WPA3-Personal
    Cipher                 : CCMP
    Connection mode        : Auto Connect
    Band                   : 5 GHz
    Channel                : 48
    Receive rate (Mbps)    : 1201
    Transmit rate (Mbps)   : 1201
    Signal                 : 84%
    Rssi                   : -58
    Profile                : CorpNet-5G
"""
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            mock_run.return_value.stdout = sample_netsh_output
            parsed = wd.query_netsh_fallback()

        self.assertIsNotNone(parsed)
        self.assertTrue(parsed["connected"])
        self.assertEqual(parsed["ssid"], "CorpNet-5G")
        self.assertEqual(parsed["bssid"], "11:22:33:44:55:66")
        self.assertEqual(parsed["channel"], 48)
        self.assertEqual(parsed["band"], "5 GHz")
        self.assertEqual(parsed["signal_quality"], 84)
        self.assertEqual(parsed["rssi_dbm"], -58)
        self.assertEqual(parsed["noise_floor_dbm"], -95.0)
        self.assertEqual(parsed["snr_db"], 37.0)

    # -------------------------------------------------------------------------
    # UAT-07: Port Conflict Fallback & Standalone EXE Verification
    # -------------------------------------------------------------------------
    def test_uat_07_port_selection_and_standalone_exe_exists(self):
        """UAT-07: Verify dynamic port selection works and standalone WiFi_Dashboard.exe exists."""
        port = wd.find_available_port("127.0.0.1", 5000)
        self.assertTrue(5000 <= port < 5020)

        exe_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dist", "WiFi_Dashboard.exe")
        self.assertTrue(os.path.isfile(exe_path), f"Standalone EXE missing at {exe_path}")
        self.assertGreater(os.path.getsize(exe_path), 5 * 1024 * 1024)

    # -------------------------------------------------------------------------
    # UAT-08: Ping Functionality & Latency API
    # -------------------------------------------------------------------------
    def test_uat_08_ping_functionality_and_api(self):
        """UAT-08: Verify /api/ping returns latency, target, gateway, and status."""
        res = self.client.get("/api/ping?simulate=1&target=8.8.8.8")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        for k in ["success", "target", "latency_ms", "status", "timestamp", "detected_gateway"]:
            self.assertIn(k, data, f"Missing key in ping response: {k}")

        self.assertTrue(data["success"])
        self.assertEqual(data["target"], "8.8.8.8")
        self.assertIsInstance(data["latency_ms"], (int, float))
        self.assertGreater(data["latency_ms"], 0)

        # Test gateway auto-resolution
        res_gw = self.client.get("/api/ping?simulate=1&target=gateway")
        self.assertEqual(res_gw.status_code, 200)
        data_gw = res_gw.get_json()
        self.assertTrue(data_gw["success"])
        self.assertTrue(len(data_gw["target"]) > 0)

    # -------------------------------------------------------------------------
    # UAT-09: Ping Security & Target Input Validation
    # -------------------------------------------------------------------------
    def test_uat_09_ping_security_input_validation(self):
        """UAT-09: Verify illegal characters or command injection in ping target are rejected safely."""
        malicious_targets = [
            "8.8.8.8; whoami",
            "8.8.8.8 & dir",
            "127.0.0.1 | calc.exe",
            "`whoami`",
            "$(whoami)",
            "",
            "   ",
        ]
        for bad_target in malicious_targets:
            res = self.client.get("/api/ping", query_string={"target": bad_target})
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertFalse(data["success"])
            if not bad_target.strip():
                self.assertEqual(data["status"], "invalid_target")
            else:
                self.assertIn(data["status"], ["invalid_target", "failed", "error"])

    # -------------------------------------------------------------------------
    # UAT-10: Custom IP Pinging & Real-Time Terminal Log Formatting
    # -------------------------------------------------------------------------
    def test_uat_10_ping_custom_ip_and_realtime_log_format(self):
        """UAT-10: Verify custom IP address input and real-time terminal log stream formatting."""
        custom_ips = ["192.168.1.1", "10.0.0.1", "1.0.0.1", "router.internal"]
        for target in custom_ips:
            res = self.client.get("/api/ping", query_string={"target": target, "simulate": "1"})
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertTrue(data["success"])
            self.assertEqual(data["target"], target)
            self.assertIn("message", data)
            self.assertTrue(data["message"].startswith(f"Reply from {target}"))
            self.assertIn("bytes", data)
            self.assertEqual(data["bytes"], 32)
            self.assertIn("ttl", data)
            self.assertEqual(data["ttl"], 64)
            self.assertIn("timestamp", data)
            # Timestamp format check: HH:MM:SS.mmm
            self.assertRegex(data["timestamp"], r"^\d{2}:\d{2}:\d{2}\.\d{3}$")

    # -------------------------------------------------------------------------
    # UAT-11: MAC Address & OUI Vendor Checker Verification
    # -------------------------------------------------------------------------
    def test_uat_11_mac_address_checker_and_oui_analysis(self):
        """UAT-11: Verify MAC address parsing, OUI vendor resolution, LAA vs UAA, and format conversion."""
        # Test 1: Standard Cisco MAC address
        res = self.client.get("/api/mac-lookup", query_string={"mac": "20:58:69:2B:58:8C"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["valid"])
        self.assertEqual(data["oui"], "20:58:69")
        self.assertIn("Cisco Systems", data["vendor"])
        self.assertFalse(data["is_local"])
        self.assertFalse(data["is_multicast"])
        self.assertEqual(data["mac_colon"], "20:58:69:2B:58:8C")
        self.assertEqual(data["mac_hyphen"], "20-58-69-2B-58-8C")
        self.assertEqual(data["mac_cisco"], "2058.692B.588C")
        self.assertEqual(data["mac_bare"], "2058692B588C")

        # Test 2: Standard Intel MAC address with hyphen separation
        res2 = self.client.get("/api/mac-lookup", query_string={"mac": "64-4a-7d-9e-1e-66"})
        data2 = res2.get_json()
        self.assertTrue(data2["valid"])
        self.assertIn("Intel Corporation", data2["vendor"])
        self.assertFalse(data2["is_local"])

        # Test 3: Apple dot notation
        res3 = self.client.get("/api/mac-lookup", query_string={"mac": "bc52.b711.2233"})
        data3 = res3.get_json()
        self.assertTrue(data3["valid"])
        self.assertIn("Apple", data3["vendor"])

        # Test 4: Locally Administered Address (LAA - Randomized Private MAC)
        res4 = self.client.get("/api/mac-lookup", query_string={"mac": "DA:A1:19:12:34:56"})
        data4 = res4.get_json()
        self.assertTrue(data4["valid"])
        self.assertTrue(data4["is_local"])
        self.assertIn("Randomized", data4["privacy_status"])
        self.assertIn("Locally Administered", data4["admin_type"])

        # Test 5: Broadcast and Multicast
        res_bcast = self.client.get("/api/mac-lookup", query_string={"mac": "FF:FF:FF:FF:FF:FF"})
        self.assertTrue(res_bcast.get_json()["is_broadcast"])

        res_mcast = self.client.get("/api/mac-lookup", query_string={"mac": "01:00:5E:00:00:FB"})
        self.assertTrue(res_mcast.get_json()["is_multicast"])

        # Test 6: Invalid MAC inputs rejected safely
        for invalid in ["", "   ", "xyz", "12:34", "12:34:56:78:90", "ZZ:ZZ:ZZ:ZZ:ZZ:ZZ"]:
            res_bad = self.client.get("/api/mac-lookup", query_string={"mac": invalid})
            self.assertEqual(res_bad.status_code, 200)
            self.assertFalse(res_bad.get_json()["valid"])
            self.assertIn("error", res_bad.get_json())

    # -------------------------------------------------------------------------
    # UAT-12: Manual-Only Ping Startup & Non-Technical Wi-Fi Insights Section
    # -------------------------------------------------------------------------
    def test_uat_12_no_autoping_and_nontech_insights_panel(self):
        """UAT-12: Verify ping is disabled by default on startup and non-technical insights UI is present."""
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)

        # Ping must NOT auto-start
        self.assertIn("let autoPingActive = false;", html)
        self.assertNotIn('id="autoPingToggle" checked', html)

        # Non-technical insights panel & readiness elements
        for elem in [
            'id="insightsPanel"',
            'id="healthScoreValue"',
            'id="healthGradeBadge"',
            'id="healthHeadline"',
            'id="activityReadinessGrid"',
            'id="insightsSummaryList"',
            'id="insightsActionList"',
            'id="copyTeamSummaryBtn"',
            "function updateWifiInsights(",
        ]:
            self.assertIn(elem, html)

    # -------------------------------------------------------------------------
    # UAT-13: OTA Update Checker Endpoint & Button
    # -------------------------------------------------------------------------
    def test_uat_13_update_checker_api_and_ui(self):
        """UAT-13: Verify /api/check-update returns structured version JSON and UI button exists."""
        res_ui = self.client.get("/")
        self.assertIn('id="checkUpdateBtn"', res_ui.get_data(as_text=True))

        with patch("urllib.request.urlopen", side_effect=OSError("Offline test")):
            res = self.client.get("/api/check-update")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["current_version"], wd.APP_VERSION)
        self.assertFalse(data["update_available"])
        self.assertIn("message", data)

    # -------------------------------------------------------------------------
    # UAT-14: Security & Privacy Hardening Verification
    # -------------------------------------------------------------------------
    def test_uat_14_security_and_privacy_hardening(self):
        """UAT-14: Verify zero personal/sensitive data in codebase and Android security hardening."""
        base_dir = os.path.dirname(os.path.abspath(__file__))

        # 1. Check no sensitive/personal patterns in tracked source files
        sensitive_patterns = ["LutfeeJASNI", "gmail.com", "Personal Budget", "10.6.50."]
        files_to_check = [
            os.path.join(base_dir, "wifi_dashboard.py"),
            os.path.join(base_dir, "README.md"),
            os.path.join(base_dir, "android_app", "app", "src", "main", "AndroidManifest.xml"),
            os.path.join(base_dir, "android_app", "app", "src", "main", "java", "com", "wifidashboard", "app", "MainActivity.kt"),
            os.path.join(base_dir, "android_app", "app", "src", "main", "java", "com", "wifidashboard", "app", "UpdateManager.kt"),
        ]
        for fpath in files_to_check:
            with open(fpath, "r", encoding="utf-8") as f:
                content = f.read()
            for pat in sensitive_patterns:
                self.assertNotIn(pat.lower(), content.lower(), f"Sensitive pattern '{pat}' found in {fpath}")

        # 2. Verify AndroidManifest.xml security flags
        with open(os.path.join(base_dir, "android_app", "app", "src", "main", "AndroidManifest.xml"), "r", encoding="utf-8") as f:
            manifest = f.read()
        self.assertIn('android:allowBackup="false"', manifest)
        self.assertIn('android:usesCleartextTraffic="false"', manifest)

        # 3. Verify MainActivity.kt restricts WebView navigation
        with open(os.path.join(base_dir, "android_app", "app", "src", "main", "java", "com", "wifidashboard", "app", "MainActivity.kt"), "r", encoding="utf-8") as f:
            main_kt = f.read()
        self.assertIn("shouldOverrideUrlLoading", main_kt)
        self.assertIn("file:///android_asset/", main_kt)

        # 4. Verify UpdateManager.kt enforces HTTPS GitHub download URLs
        with open(os.path.join(base_dir, "android_app", "app", "src", "main", "java", "com", "wifidashboard", "app", "UpdateManager.kt"), "r", encoding="utf-8") as f:
            upd_kt = f.read()
        self.assertIn("https://github.com/", upd_kt)

    # -------------------------------------------------------------------------
    # UAT-15: Settings Page (Dark/White Theme, Accent Color, OTA) & App Icons
    # -------------------------------------------------------------------------
    def test_uat_15_settings_theme_and_icons(self):
        """UAT-15: Verify Settings modal, Dark/White theme CSS, accent picker, and Windows/Android icons."""
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)

        for elem in [
            'rel="icon"',
            'id="settingsBtn"',
            'id="settingsModal"',
            'id="themeDarkBtn"',
            'id="themeLightBtn"',
            'id="accentColorPicker"',
            '[data-theme="light"]',
            "function applyThemeMode(",
            "function applyAccentColor(",
        ]:
            self.assertIn(elem, html)

        base_dir = os.path.dirname(os.path.abspath(__file__))
        self.assertTrue(os.path.isfile(os.path.join(base_dir, "wifi_dashboard.ico")))

        with open(os.path.join(base_dir, "android_app", "app", "src", "main", "res", "values", "strings.xml"), "r", encoding="utf-8") as f:
            self.assertIn("WiFi Dashboard", f.read())
        with open(os.path.join(base_dir, "android_app", "app", "build.gradle.kts"), "r", encoding="utf-8") as f:
            self.assertIn("WiFi_Dashboard", f.read())
        with open(os.path.join(base_dir, "android_app", "app", "src", "main", "AndroidManifest.xml"), "r", encoding="utf-8") as f:
            self.assertIn('android:icon="@mipmap/ic_launcher"', f.read())

    # -------------------------------------------------------------------------
    # UAT-16: Deep Security Audit (Argument Injection, Headers, CSV Formula)
    # -------------------------------------------------------------------------
    def test_uat_16_deep_security_hardening(self):
        """UAT-16: Verify argument injection prevention, HTTP security headers, and CSV formula protection."""
        # 1. Argument injection (leading '-') must be rejected
        for arg_target in ["-t", "-n", "-i", "--help", ".hidden"]:
            res = self.client.get("/api/ping", query_string={"target": arg_target})
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertFalse(data["success"])
            self.assertEqual(data["status"], "invalid_target")

        # 2. HTTP security headers on / and /api/*
        res_ui = self.client.get("/")
        self.assertEqual(res_ui.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res_ui.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(res_ui.headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("csvSafe", res_ui.get_data(as_text=True))

        res_api = self.client.get("/api/gateway")
        self.assertEqual(res_api.headers.get("Cache-Control"), "no-store")

        # 3. Android PingEngine & UpdateManager hardening
        base_dir = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(base_dir, "android_app", "app", "src", "main", "java", "com", "wifidashboard", "app", "PingEngine.kt"), "r", encoding="utf-8") as f:
            self.assertIn("^[a-zA-Z0-9][a-zA-Z0-9.", f.read())
        with open(os.path.join(base_dir, "android_app", "app", "src", "main", "java", "com", "wifidashboard", "app", "UpdateManager.kt"), "r", encoding="utf-8") as f:
            self.assertIn("Blocked non-HTTPS update redirect", f.read())

    # -------------------------------------------------------------------------
    # UAT-17: On-Demand Internet & Wi-Fi Speed Test Panel & Endpoint
    # -------------------------------------------------------------------------
    def test_uat_17_speedtest_panel_and_api(self):
        """UAT-17: Verify Speed Test UI panel is present/idle and /api/speedtest returns throughput metrics."""
        res_ui = self.client.get("/")
        self.assertEqual(res_ui.status_code, 200)
        html = res_ui.get_data(as_text=True)

        for elem in [
            'id="speedTestPanel"',
            'id="runSpeedTestBtn"',
            'id="stDownloadVal"',
            'id="stUploadVal"',
            'id="stLatencyVal"',
            'id="stJitterVal"',
            'id="stBottleneckText"',
            "let isRunningSpeedTest = false;",
            "async function runSpeedTest()",
        ]:
            self.assertIn(elem, html)

        res = self.client.get("/api/speedtest?simulate=1")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertGreater(data["download_mbps"], 0)
        self.assertGreater(data["upload_mbps"], 0)
        self.assertGreater(data["latency_ms"], 0)
        self.assertGreater(data["jitter_ms"], 0)

    # -------------------------------------------------------------------------
    # UAT-18: In-App Self-Updater & Dynamic Phone Resolution
    # -------------------------------------------------------------------------
    def test_uat_18_in_app_updater_and_dynamic_phone_resolution(self):
        """UAT-18: Verify in-app self-update controls, version.json, and dynamic mobile viewport/CSS."""
        res_ui = self.client.get("/")
        self.assertEqual(res_ui.status_code, 200)
        html = res_ui.get_data(as_text=True)

        for elem in [
            "viewport-fit=cover",
            "env(safe-area-inset-top",
            "clamp(",
            'id="installInAppUpdateBtn"',
            "installLatestUpdate",
        ]:
            self.assertIn(elem, html)

        base_dir = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(base_dir, "version.json"), "r", encoding="utf-8") as f:
            import json
            vdata = json.load(f)
        self.assertEqual(vdata["version"], wd.APP_VERSION)
        self.assertIn("apk_url", vdata)

        with open(os.path.join(base_dir, "android_app", "app", "src", "main", "java", "com", "wifidashboard", "app", "MainActivity.kt"), "r", encoding="utf-8") as f:
            main_kt = f.read()
        self.assertIn("useWideViewPort = true", main_kt)
        self.assertIn("textZoom = 100", main_kt)
        self.assertIn("fun installLatestUpdate()", main_kt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
