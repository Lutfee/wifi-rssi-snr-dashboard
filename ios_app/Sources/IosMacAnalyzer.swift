import Foundation

enum IosMacAnalyzer {
    static let ouiDatabase: [String: String] = [
        // Intel Corporation
        "00:02:B3": "Intel Corporation",
        "00:03:47": "Intel Corporation",
        "00:0C:F1": "Intel Corporation",
        "00:13:02": "Intel Corporation",
        "00:15:00": "Intel Corporation",
        "00:1B:77": "Intel Corporation",
        "00:21:6A": "Intel Corporation",
        "00:24:D7": "Intel Corporation",
        "34:13:E8": "Intel Corporation",
        "48:51:B7": "Intel Corporation",
        "60:57:18": "Intel Corporation",
        "64:4A:7D": "Intel Corporation",
        "80:86:F2": "Intel Corporation",
        "84:1B:77": "Intel Corporation",
        "94:65:9C": "Intel Corporation",
        "A4:4C:C8": "Intel Corporation",
        "A4:B1:C2": "Intel Corporation",
        "B4:96:91": "Intel Corporation",
        "D8:3B:BF": "Intel Corporation",
        "F8:59:71": "Intel Corporation",

        // Cisco Systems / Meraki
        "00:00:0C": "Cisco Systems, Inc.",
        "00:01:42": "Cisco Systems, Inc.",
        "00:04:4D": "Cisco Systems, Inc.",
        "00:0A:41": "Cisco Systems, Inc.",
        "00:0B:85": "Cisco Systems, Inc.",
        "00:11:20": "Cisco Systems, Inc.",
        "00:14:69": "Cisco Systems, Inc.",
        "00:18:BA": "Cisco Systems, Inc.",
        "00:1D:70": "Cisco Systems, Inc.",
        "00:22:55": "Cisco Systems, Inc.",
        "00:24:14": "Cisco Systems, Inc.",
        "20:58:69": "Cisco Systems, Inc.",
        "70:69:79": "Cisco Systems, Inc.",
        "E4:AA:5D": "Cisco Systems, Inc.",
        "00:18:0A": "Cisco Meraki",
        "0C:8D:DB": "Cisco Meraki",
        "88:15:44": "Cisco Meraki",
        "AC:17:C8": "Cisco Meraki",
        "E0:55:3D": "Cisco Meraki",

        // Apple
        "00:03:93": "Apple, Inc.",
        "00:16:CB": "Apple, Inc.",
        "00:1B:63": "Apple, Inc.",
        "00:23:12": "Apple, Inc.",
        "00:25:BC": "Apple, Inc.",
        "28:CF:E9": "Apple, Inc.",
        "3C:D0:F8": "Apple, Inc.",
        "60:03:08": "Apple, Inc.",
        "70:56:81": "Apple, Inc.",
        "88:66:5A": "Apple, Inc.",
        "AC:BC:32": "Apple, Inc.",
        "BC:52:B7": "Apple, Inc.",
        "C8:69:CD": "Apple, Inc.",
        "F0:18:98": "Apple, Inc.",

        // Ubiquiti / TP-Link / Netgear / Aruba / Others
        "00:15:6D": "Ubiquiti Inc.",
        "00:27:22": "Ubiquiti Inc.",
        "24:5A:4C": "Ubiquiti Inc.",
        "44:D9:E7": "Ubiquiti Inc.",
        "74:83:C2": "Ubiquiti Inc.",
        "78:8A:20": "Ubiquiti Inc.",
        "80:2A:A8": "Ubiquiti Inc.",
        "B4:FB:E4": "Ubiquiti Inc.",
        "DC:9F:DB": "Ubiquiti Inc.",
        "E0:63:DA": "Ubiquiti Inc.",
        "F0:9F:C2": "Ubiquiti Inc.",
        "00:25:86": "TP-Link Technologies",
        "14:CC:20": "TP-Link Technologies",
        "1C:3B:F3": "TP-Link Technologies",
        "50:C7:BF": "TP-Link Technologies",
        "AC:84:C6": "TP-Link Technologies",
        "C0:25:E9": "TP-Link Technologies",
        "00:09:5B": "Netgear",
        "00:14:6C": "Netgear",
        "00:18:4D": "Netgear",
        "20:4E:7F": "Netgear",
        "A0:04:60": "Netgear",
        "C0:FF:D4": "Netgear",
        "00:0B:86": "Aruba Networks / HPE",
        "00:1A:1E": "Aruba Networks / HPE",
        "24:DE:C6": "Aruba Networks / HPE",
        "6C:F3:7F": "Aruba Networks / HPE",
        "84:D4:7E": "Aruba Networks / HPE",
        "94:B4:0F": "Aruba Networks / HPE",
        "AC:A3:1E": "Aruba Networks / HPE",
        "D8:C7:C8": "Aruba Networks / HPE",
        "00:1A:11": "Google LLC",
        "3C:5A:37": "Google LLC",
        "F4:F5:DB": "Google LLC",
        "00:03:FF": "Microsoft Corporation",
        "00:15:5D": "Microsoft Corporation (Hyper-V)",
        "00:00:F0": "Samsung Electronics",
        "00:16:32": "Samsung Electronics",
        "B8:27:EB": "Raspberry Pi Foundation",
        "DC:A6:32": "Raspberry Pi Trading",
        "24:0A:C4": "Espressif Systems",
        "30:AE:A4": "Espressif Systems",
        "FF:FF:FF": "Broadcast (All Devices)",
        "01:00:5E": "IPv4 Multicast (IANA)",
        "01:80:C2": "IEEE Spanning Tree (STP)"
    ]

    static func getVendor(_ macInput: String) -> String {
        let dict = analyzeMacDict(macInput)
        if (dict["valid"] as? Bool) == true {
            return (dict["vendor"] as? String) ?? "Unknown Vendor"
        }
        return "Unknown Vendor"
    }

    static func analyzeMac(_ macInput: String) -> String {
        let dict = analyzeMacDict(macInput)
        guard let data = try? JSONSerialization.data(withJSONObject: dict, options: []),
              let str = String(data: data, encoding: .utf8) else {
            return "{\"valid\":false,\"error\":\"Serialization error\"}"
        }
        return str
    }

    static func analyzeMacDict(_ macInput: String) -> [String: Any] {
        let raw = macInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let hexChars = raw.uppercased().filter { "0123456789ABCDEF".contains($0) }
        if hexChars.count != 12 {
            return [
                "valid": false,
                "raw": raw,
                "error": "Invalid MAC address length (\(hexChars.count) hex digits, expected 12 for standard EUI-48)."
            ]
        }

        var pairs: [String] = []
        var idx = hexChars.startIndex
        while idx < hexChars.endIndex {
            let nextIdx = hexChars.index(idx, offsetBy: 2)
            pairs.append(String(hexChars[idx..<nextIdx]))
            idx = nextIdx
        }

        var quads: [String] = []
        var qIdx = hexChars.startIndex
        while qIdx < hexChars.endIndex {
            let nextIdx = hexChars.index(qIdx, offsetBy: 4)
            quads.append(String(hexChars[qIdx..<nextIdx]))
            qIdx = nextIdx
        }

        let macColon = pairs.joined(separator: ":")
        let macHyphen = pairs.joined(separator: "-")
        let macCisco = quads.joined(separator: ".")
        let oui = pairs.prefix(3).joined(separator: ":")
        let nicPart = pairs.suffix(3).joined(separator: ":")

        let b0 = Int(pairs[0], radix: 16) ?? 0
        let isMulticast = (b0 & 0x01) != 0
        let isLocal = (b0 & 0x02) != 0
        let isBroadcast = (hexChars == "FFFFFFFFFFFF")

        let vendor: String
        let adminType: String
        let transmissionType: String
        let privacyStatus: String
        let notes: String

        if isBroadcast {
            vendor = "Ethernet Broadcast"
            adminType = "Broadcast Destination"
            transmissionType = "Broadcast (All Devices)"
            privacyStatus = "Broadcast"
            notes = "Standard Ethernet broadcast address (FF:FF:FF:FF:FF:FF). Packets are delivered to every host on the local subnet."
        } else if isMulticast {
            vendor = ouiDatabase[oui] ?? "Multicast Group Destination"
            adminType = isLocal ? "Locally Administered" : "Universally Administered"
            transmissionType = "Multicast (Group Communication)"
            privacyStatus = "Multicast"
            notes = "Multicast group address (first octet LSB=1). Used for mDNS, SSDP, routing protocols, or IPv6 multicast."
        } else if isLocal {
            vendor = ouiDatabase[oui] ?? "Private / Randomized MAC (LAA)"
            adminType = "Locally Administered (LAA)"
            transmissionType = "Unicast (Individual Device)"
            privacyStatus = "Randomized Private MAC"
            notes = "Locally Administered Address (Bit 1 of byte 0 is set). Typical of iOS Private Wi-Fi Addresses, Android MAC Randomization, and Windows Random Hardware Addresses."
        } else {
            vendor = ouiDatabase[oui] ?? "Unknown Vendor (Unregistered or Private OUI)"
            adminType = "Universally Administered (UAA)"
            transmissionType = "Unicast (Individual Device)"
            privacyStatus = "Factory Burned-In (OEM)"
            notes = "Globally unique OEM hardware MAC assigned under IEEE OUI registry for prefix \(oui)."
        }

        return [
            "valid": true,
            "raw": raw,
            "mac_colon": macColon,
            "mac_hyphen": macHyphen,
            "mac_cisco": macCisco,
            "mac_bare": hexChars,
            "oui": oui,
            "nic_part": nicPart,
            "vendor": vendor,
            "is_multicast": isMulticast,
            "is_local": isLocal,
            "is_broadcast": isBroadcast,
            "admin_type": adminType,
            "transmission_type": transmissionType,
            "privacy_status": privacyStatus,
            "notes": notes
        ]
    }
}
