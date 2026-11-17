package com.wifidashboard.app

import org.json.JSONObject
import java.util.Locale

object MacAnalyzer {

    private val OUI_DATABASE: Map<String, String> = mapOf(
        // Intel Corporation
        "00:02:B3" to "Intel Corporation",
        "00:03:47" to "Intel Corporation",
        "00:0C:F1" to "Intel Corporation",
        "00:0E:35" to "Intel Corporation",
        "00:13:02" to "Intel Corporation",
        "00:15:00" to "Intel Corporation",
        "00:1B:77" to "Intel Corporation",
        "00:1E:64" to "Intel Corporation",
        "00:21:6A" to "Intel Corporation",
        "00:24:D7" to "Intel Corporation",
        "04:EA:56" to "Intel Corporation",
        "28:70:4E" to "Intel Corporation",
        "34:13:E8" to "Intel Corporation",
        "48:51:B7" to "Intel Corporation",
        "60:57:18" to "Intel Corporation",
        "64:4A:7D" to "Intel Corporation",
        "80:86:F2" to "Intel Corporation",
        "84:1B:77" to "Intel Corporation",
        "94:65:9C" to "Intel Corporation",
        "A4:4C:C8" to "Intel Corporation",
        "A4:B1:C2" to "Intel Corporation",
        "B4:96:91" to "Intel Corporation",
        "D8:3B:BF" to "Intel Corporation",
        "F8:59:71" to "Intel Corporation",

        // Cisco Systems / Meraki
        "00:00:0C" to "Cisco Systems, Inc.",
        "00:01:42" to "Cisco Systems, Inc.",
        "00:04:4D" to "Cisco Systems, Inc.",
        "00:0A:41" to "Cisco Systems, Inc.",
        "00:0B:85" to "Cisco Systems, Inc.",
        "00:11:20" to "Cisco Systems, Inc.",
        "00:14:69" to "Cisco Systems, Inc.",
        "00:18:BA" to "Cisco Systems, Inc.",
        "00:1D:70" to "Cisco Systems, Inc.",
        "00:22:55" to "Cisco Systems, Inc.",
        "00:24:14" to "Cisco Systems, Inc.",
        "20:58:69" to "Cisco Systems, Inc.",
        "70:69:79" to "Cisco Systems, Inc.",
        "E4:AA:5D" to "Cisco Systems, Inc.",
        "00:18:0A" to "Cisco Meraki",
        "0C:8D:DB" to "Cisco Meraki",
        "88:15:44" to "Cisco Meraki",
        "AC:17:C8" to "Cisco Meraki",
        "E0:55:3D" to "Cisco Meraki",

        // Apple
        "00:03:93" to "Apple, Inc.",
        "00:16:CB" to "Apple, Inc.",
        "00:1B:63" to "Apple, Inc.",
        "00:23:12" to "Apple, Inc.",
        "00:25:BC" to "Apple, Inc.",
        "28:CF:E9" to "Apple, Inc.",
        "3C:D0:F8" to "Apple, Inc.",
        "60:03:08" to "Apple, Inc.",
        "70:56:81" to "Apple, Inc.",
        "88:66:5A" to "Apple, Inc.",
        "AC:BC:32" to "Apple, Inc.",
        "BC:52:B7" to "Apple, Inc.",
        "C8:69:CD" to "Apple, Inc.",
        "F0:18:98" to "Apple, Inc.",

        // Ubiquiti
        "00:15:6D" to "Ubiquiti Inc.",
        "00:27:22" to "Ubiquiti Inc.",
        "24:5A:4C" to "Ubiquiti Inc.",
        "44:D9:E7" to "Ubiquiti Inc.",
        "74:83:C2" to "Ubiquiti Inc.",
        "78:8A:20" to "Ubiquiti Inc.",
        "80:2A:A8" to "Ubiquiti Inc.",
        "B4:FB:E4" to "Ubiquiti Inc.",
        "DC:9F:DB" to "Ubiquiti Inc.",
        "E0:63:DA" to "Ubiquiti Inc.",
        "F0:9F:C2" to "Ubiquiti Inc.",

        // TP-Link
        "00:25:86" to "TP-Link Technologies",
        "14:CC:20" to "TP-Link Technologies",
        "1C:3B:F3" to "TP-Link Technologies",
        "30:B5:C2" to "TP-Link Technologies",
        "50:C7:BF" to "TP-Link Technologies",
        "60:32:B1" to "TP-Link Technologies",
        "74:DA:38" to "TP-Link Technologies",
        "90:F6:52" to "TP-Link Technologies",
        "AC:84:C6" to "TP-Link Technologies",
        "C0:25:E9" to "TP-Link Technologies",
        "E8:48:B8" to "TP-Link Technologies",

        // Netgear
        "00:09:5B" to "Netgear",
        "00:14:6C" to "Netgear",
        "00:18:4D" to "Netgear",
        "00:24:B2" to "Netgear",
        "20:4E:7F" to "Netgear",
        "44:94:FC" to "Netgear",
        "A0:04:60" to "Netgear",
        "C0:FF:D4" to "Netgear",

        // Aruba / HPE
        "00:0B:86" to "Aruba Networks / HPE",
        "00:1A:1E" to "Aruba Networks / HPE",
        "24:DE:C6" to "Aruba Networks / HPE",
        "6C:F3:7F" to "Aruba Networks / HPE",
        "84:D4:7E" to "Aruba Networks / HPE",
        "94:B4:0F" to "Aruba Networks / HPE",
        "AC:A3:1E" to "Aruba Networks / HPE",
        "D8:C7:C8" to "Aruba Networks / HPE",

        // Google / Microsoft / Samsung / IoT
        "00:1A:11" to "Google LLC",
        "3C:5A:37" to "Google LLC",
        "54:60:09" to "Google LLC",
        "F4:F5:DB" to "Google LLC",
        "F8:8F:C2" to "Google LLC",
        "00:03:FF" to "Microsoft Corporation",
        "00:15:5D" to "Microsoft Corporation (Hyper-V)",
        "28:18:78" to "Microsoft Corporation",
        "00:00:F0" to "Samsung Electronics",
        "00:16:32" to "Samsung Electronics",
        "34:23:BA" to "Samsung Electronics",
        "50:85:69" to "Samsung Electronics",
        "94:01:C2" to "Samsung Electronics",
        "00:10:18" to "Broadcom Corporation",
        "00:E0:4C" to "Realtek Semiconductor",
        "00:03:7F" to "Atheros Communications",
        "00:0C:E7" to "MediaTek Inc.",
        "B8:27:EB" to "Raspberry Pi Foundation",
        "DC:A6:32" to "Raspberry Pi Trading",
        "E4:5F:01" to "Raspberry Pi Trading",
        "24:0A:C4" to "Espressif Systems",
        "30:AE:A4" to "Espressif Systems",
        "A4:CF:12" to "Espressif Systems",

        // Multicast & Broadcast
        "FF:FF:FF" to "Broadcast (All Devices)",
        "01:00:5E" to "IPv4 Multicast (IANA)",
        "01:80:C2" to "IEEE Spanning Tree (STP)",
        "33:33:00" to "IPv6 Multicast (Neighbor Discovery)"
    )

    fun getVendor(macInput: String): String {
        val result = analyzeMac(macInput)
        return if (result.optBoolean("valid", false)) {
            result.optString("vendor", "Unknown Vendor")
        } else {
            "Unknown Vendor"
        }
    }

    fun analyzeMac(macInput: String): JSONObject {
        val raw = macInput.trim()
        val clean = raw.replace(Regex("[^0-9a-fA-F]"), "").uppercase(Locale.US)
        if (clean.length != 12) {
            return JSONObject().apply {
                put("valid", false)
                put("raw", raw)
                put("error", "Invalid MAC address length (${clean.length} hex digits, expected 12 for standard EUI-48).")
            }
        }

        val bytes = clean.chunked(2)
        val macColon = bytes.joinToString(":")
        val macHyphen = bytes.joinToString("-")
        val macCisco = clean.chunked(4).joinToString(".")
        val oui = bytes.take(3).joinToString(":")
        val nicPart = bytes.drop(3).joinToString(":")

        val b0 = clean.substring(0, 2).toInt(16)
        val isMulticast = (b0 and 0x01) != 0
        val isLocal = (b0 and 0x02) != 0
        val isBroadcast = clean == "FFFFFFFFFFFF"

        val vendor: String
        val adminType: String
        val transmissionType: String
        val privacyStatus: String
        val notes: String

        when {
            isBroadcast -> {
                vendor = "Ethernet Broadcast"
                adminType = "Broadcast Destination"
                transmissionType = "Broadcast (All Devices)"
                privacyStatus = "Broadcast"
                notes = "Standard Ethernet broadcast address (FF:FF:FF:FF:FF:FF). Packets are flooded to every host on the local subnet."
            }
            isMulticast -> {
                vendor = OUI_DATABASE[oui] ?: "Multicast Group Destination"
                adminType = if (isLocal) "Locally Administered" else "Universally Administered"
                transmissionType = "Multicast (Group Communication)"
                privacyStatus = "Multicast"
                notes = "Multicast group address (first octet LSB=1). Used for mDNS, SSDP, routing protocols, or IPv6 multicast."
            }
            isLocal -> {
                vendor = OUI_DATABASE[oui] ?: "Private / Randomized MAC (LAA)"
                adminType = "Locally Administered (LAA)"
                transmissionType = "Unicast (Individual Device)"
                privacyStatus = "Randomized Private MAC"
                notes = "Locally Administered Address (Bit 1 of byte 0 is set). Typical of Android MAC Randomization, iOS Private Wi-Fi Addresses, or Windows Random Hardware Addresses."
            }
            else -> {
                vendor = OUI_DATABASE[oui] ?: "Unknown Vendor (Unregistered or Private OUI)"
                adminType = "Universally Administered (UAA)"
                transmissionType = "Unicast (Individual Device)"
                privacyStatus = "Factory Burned-In (OEM)"
                notes = "Globally unique OEM hardware MAC assigned under IEEE OUI registry for prefix $oui."
            }
        }

        return JSONObject().apply {
            put("valid", true)
            put("raw", raw)
            put("mac_colon", macColon)
            put("mac_hyphen", macHyphen)
            put("mac_cisco", macCisco)
            put("mac_bare", clean)
            put("oui", oui)
            put("nic_part", nicPart)
            put("vendor", vendor)
            put("is_multicast", isMulticast)
            put("is_local", isLocal)
            put("is_broadcast", isBroadcast)
            put("admin_type", adminType)
            put("transmission_type", transmissionType)
            put("privacy_status", privacyStatus)
            put("notes", notes)
        }
    }
}
