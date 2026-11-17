package com.wifidashboard.app

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.ScanResult
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.log10
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.roundToInt
import kotlin.random.Random

class WifiTelemetryEngine(private val context: Context) {

    private val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
    private val connectivityManager = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private var lastScanTriggerMs = 0L

    private fun nowTimestamp(): String {
        return SimpleDateFormat("HH:mm:ss.SSS", Locale.US).format(Date())
    }

    fun freqMhzToChannelAndBand(freqMhz: Int): Pair<Int, String> {
        return when {
            freqMhz in 2412..2472 -> ((freqMhz - 2407) / 5) to "2.4 GHz"
            freqMhz == 2484 -> 14 to "2.4 GHz"
            freqMhz in 5170..5885 -> ((freqMhz - 5000) / 5) to "5 GHz"
            freqMhz in 5955..7115 -> ((freqMhz - 5950) / 5) to "6 GHz"
            else -> 0 to "Unknown"
        }
    }

    @Suppress("DEPRECATION")
    fun getDefaultGateway(): String? {
        try {
            val activeNetwork = connectivityManager.activeNetwork
            val linkProps = connectivityManager.getLinkProperties(activeNetwork)
            if (linkProps != null) {
                for (route in linkProps.routes) {
                    val gw = route.gateway
                    if (route.isDefaultRoute && gw is Inet4Address && !gw.isAnyLocalAddress) {
                        return gw.hostAddress
                    }
                }
            }
            val dhcp = wifiManager.dhcpInfo
            if (dhcp != null && dhcp.gateway != 0) {
                val gwInt = dhcp.gateway
                return String.format(
                    Locale.US,
                    "%d.%d.%d.%d",
                    gwInt and 0xff,
                    gwInt shr 8 and 0xff,
                    gwInt shr 16 and 0xff,
                    gwInt shr 24 and 0xff
                )
            }
        } catch (_: Exception) {
        }
        return null
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    fun getTelemetry(simulate: Boolean = false, manualNoiseFloor: Double? = null): JSONObject {
        if (simulate) {
            return generateSimulated(manualNoiseFloor)
        }

        return try {
            if (!wifiManager.isWifiEnabled) {
                return JSONObject().apply {
                    put("connected", false)
                    put("source", "Android WifiManager")
                    put("message", "Wi-Fi is disabled on this device. Enable Wi-Fi or toggle Demo Mode.")
                }
            }

            val caps = connectivityManager.getNetworkCapabilities(connectivityManager.activeNetwork)
            val isWifiConnected = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
            val info: WifiInfo? = wifiManager.connectionInfo

            if (!isWifiConnected || info == null || info.networkId == -1) {
                return JSONObject().apply {
                    put("connected", false)
                    put("source", "Android WifiManager")
                    put("message", "Not connected to a Wi-Fi network.")
                }
            }

            val rawSsid = info.ssid ?: "<Hidden SSID>"
            val ssid = rawSsid.removeSurrounding("\"").ifBlank { "<Hidden SSID>" }
            val bssid = (info.bssid ?: "00:00:00:00:00:00").uppercase(Locale.US)
            val rssiDbm = info.rssi.coerceIn(-120, 0)
            val freqMhz = info.frequency
            val (channel, band) = freqMhzToChannelAndBand(freqMhz)
            val signalQuality = WifiManager.calculateSignalLevel(rssiDbm, 101).coerceIn(0, 100)

            val rxRate = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) info.rxLinkSpeedMbps.toDouble() else info.linkSpeed.toDouble()
            val txRate = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) info.txLinkSpeedMbps.toDouble() else info.linkSpeed.toDouble()

            val phyType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                when (info.wifiStandard) {
                    ScanResult.WIFI_STANDARD_LEGACY -> "802.11a/b/g"
                    ScanResult.WIFI_STANDARD_11N -> "802.11n (Wi-Fi 4)"
                    ScanResult.WIFI_STANDARD_11AC -> "802.11ac (Wi-Fi 5)"
                    ScanResult.WIFI_STANDARD_11AX -> "802.11ax (Wi-Fi 6/6E)"
                    ScanResult.WIFI_STANDARD_11BE -> "802.11be (Wi-Fi 7)"
                    else -> "802.11"
                }
            } else {
                "802.11"
            }

            // Trigger scan occasionally (Android throttles scans to ~4 per 2 min in foreground)
            val nowMs = System.currentTimeMillis()
            if (nowMs - lastScanTriggerMs > 30_000L) {
                lastScanTriggerMs = nowMs
                try {
                    wifiManager.startScan()
                } catch (_: Exception) {
                }
            }

            val scanResults = try {
                wifiManager.scanResults ?: emptyList()
            } catch (_: Exception) {
                emptyList()
            }

            var coChannelCount = 0
            val baseNoise = if (band == "2.4 GHz") -92.0 else -95.0
            var noiseMw = 10.0.pow(baseNoise / 10.0)

            val nearbyList = mutableListOf<JSONObject>()
            for (sr in scanResults) {
                val apBssid = (sr.BSSID ?: "00:00:00:00:00:00").uppercase(Locale.US)
                val (apCh, apBand) = freqMhzToChannelAndBand(sr.frequency)
                val isConn = apBssid.equals(bssid, ignoreCase = true)
                val isCoCh = (apCh == channel && channel != 0 && !isConn)
                if (isCoCh && sr.level > -92) {
                    coChannelCount++
                    noiseMw += (10.0.pow(sr.level / 10.0)) * 0.03
                }
                val apQual = WifiManager.calculateSignalLevel(sr.level, 101).coerceIn(0, 100)
                nearbyList.add(JSONObject().apply {
                    put("ssid", sr.SSID?.ifBlank { "<Hidden SSID>" } ?: "<Hidden SSID>")
                    put("bssid", apBssid)
                    put("vendor", MacAnalyzer.getVendor(apBssid))
                    put("rssi_dbm", sr.level)
                    put("link_quality", apQual)
                    put("channel", apCh)
                    put("band", apBand)
                    put("freq_mhz", sr.frequency)
                    put("phy", phyType)
                    put("is_connected", isConn)
                    put("co_channel", isCoCh)
                })
            }

            val noiseFloorDbm = if (manualNoiseFloor != null && manualNoiseFloor.isFinite()) {
                ((manualNoiseFloor.coerceIn(-120.0, -50.0) * 10.0).roundToInt() / 10.0)
            } else {
                val computed = 10.0 * log10(noiseMw)
                ((max(-98.0, min(-75.0, computed)) * 10.0).roundToInt() / 10.0)
            }
            val snrDb = (((rssiDbm - noiseFloorDbm) * 10.0).roundToInt() / 10.0)

            nearbyList.sortByDescending { it.optInt("rssi_dbm", -100) }
            val nearbyArray = JSONArray()
            for (ap in nearbyList.take(25)) {
                ap.put("snr_db", (((ap.optInt("rssi_dbm") - noiseFloorDbm) * 10.0).roundToInt() / 10.0))
                nearbyArray.put(ap)
            }

            val clientMac = (info.macAddress ?: "02:00:00:00:00:00").uppercase(Locale.US)

            JSONObject().apply {
                put("connected", true)
                put("source", "Android Native WifiManager")
                put("timestamp", nowTimestamp())
                put("epoch_ms", nowMs)
                put("interface", "Android WLAN Adapter (${Build.MODEL})")
                put("client_mac", clientMac)
                put("client_mac_vendor", MacAnalyzer.getVendor(clientMac))
                put("ssid", ssid)
                put("profile", ssid)
                put("bssid", bssid)
                put("bssid_vendor", MacAnalyzer.getVendor(bssid))
                put("phy_type", phyType)
                put("channel", channel)
                put("band", band)
                put("freq_mhz", freqMhz)
                put("rssi_dbm", rssiDbm)
                put("noise_floor_dbm", noiseFloorDbm)
                put("noise_mode", if (manualNoiseFloor != null) "manual" else "auto")
                put("snr_db", snrDb)
                put("signal_quality", signalQuality)
                put("rx_rate_mbps", rxRate)
                put("tx_rate_mbps", txRate)
                put("co_channel_count", coChannelCount)
                put("nearby_aps", nearbyArray)
            }
        } catch (_: Exception) {
            generateSimulated(manualNoiseFloor).apply {
                put("source", "Simulated RF Stream (Fallback / Permission Needed)")
            }
        }
    }

    private fun generateSimulated(manualNoiseFloor: Double?): JSONObject {
        val t = System.currentTimeMillis() / 1000.0
        val rssiDbm = (-54 + (3.5 * kotlin.math.sin(t * 0.7)) + Random.nextInt(-2, 3)).roundToInt().coerceIn(-88, -32)
        val noiseFloorDbm = if (manualNoiseFloor != null && manualNoiseFloor.isFinite()) {
            ((manualNoiseFloor.coerceIn(-120.0, -50.0) * 10.0).roundToInt() / 10.0)
        } else {
            -94.2
        }
        val snrDb = (((rssiDbm - noiseFloorDbm) * 10.0).roundToInt() / 10.0)
        val quality = ((rssiDbm + 100) * 2).coerceIn(0, 100)

        val nearby = JSONArray().apply {
            put(JSONObject().apply {
                put("ssid", "Office-WiFi-6E")
                put("bssid", "20:58:69:2B:58:8C")
                put("vendor", MacAnalyzer.getVendor("20:58:69:2B:58:8C"))
                put("rssi_dbm", rssiDbm)
                put("snr_db", snrDb)
                put("link_quality", quality)
                put("channel", 36)
                put("band", "5 GHz")
                put("freq_mhz", 5180)
                put("phy", "802.11ax (Wi-Fi 6/6E)")
                put("is_connected", true)
                put("co_channel", false)
            })
            put(JSONObject().apply {
                put("ssid", "Guest-Network-5G")
                put("bssid", "24:5A:4C:AA:BB:CC")
                put("vendor", MacAnalyzer.getVendor("24:5A:4C:AA:BB:CC"))
                put("rssi_dbm", rssiDbm - 6)
                put("snr_db", (((rssiDbm - 6 - noiseFloorDbm) * 10.0).roundToInt() / 10.0))
                put("link_quality", max(0, quality - 10))
                put("channel", 36)
                put("band", "5 GHz")
                put("freq_mhz", 5180)
                put("phy", "802.11ax (Wi-Fi 6/6E)")
                put("is_connected", false)
                put("co_channel", true)
            })
        }

        val clientMac = "DA:A1:19:34:56:78"
        return JSONObject().apply {
            put("connected", true)
            put("simulated", true)
            put("source", "Simulated RF Stream (Demo Mode)")
            put("timestamp", nowTimestamp())
            put("epoch_ms", System.currentTimeMillis())
            put("interface", "Android Demo WLAN (${Build.MODEL})")
            put("client_mac", clientMac)
            put("client_mac_vendor", MacAnalyzer.getVendor(clientMac))
            put("ssid", "Office-WiFi-6E")
            put("profile", "Office-WiFi-6E")
            put("bssid", "20:58:69:2B:58:8C")
            put("bssid_vendor", MacAnalyzer.getVendor("20:58:69:2B:58:8C"))
            put("phy_type", "802.11ax (Wi-Fi 6/6E)")
            put("channel", 36)
            put("band", "5 GHz")
            put("freq_mhz", 5180)
            put("rssi_dbm", rssiDbm)
            put("noise_floor_dbm", noiseFloorDbm)
            put("noise_mode", if (manualNoiseFloor != null) "manual" else "auto")
            put("snr_db", snrDb)
            put("signal_quality", quality)
            put("rx_rate_mbps", 1201.0)
            put("tx_rate_mbps", 866.7)
            put("co_channel_count", 1)
            put("nearby_aps", nearby)
        }
    }
}
