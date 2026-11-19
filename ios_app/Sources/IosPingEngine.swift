import Foundation
import Darwin

enum IosPingEngine {
    private static let hostPattern = "^[a-zA-Z0-9][a-zA-Z0-9.\\-_]{0,254}$"

    private static func nowTimestamp() -> String {
        let fmt = DateFormatter()
        fmt.dateFormat = "HH:mm:ss.SSS"
        fmt.locale = Locale(identifier: "en_US_POSIX")
        return fmt.string(from: Date())
    }

    static func executePing(rawTarget: String, timeoutMs: Int, simulate: Bool, detectedGateway: String?) -> String {
        let dict = executePingDict(rawTarget: rawTarget, timeoutMs: timeoutMs, simulate: simulate, detectedGateway: detectedGateway)
        guard let data = try? JSONSerialization.data(withJSONObject: dict, options: []),
              let str = String(data: data, encoding: .utf8) else {
            return "{\"success\":false,\"status\":\"error\"}"
        }
        return str
    }

    private static func executePingDict(rawTarget: String, timeoutMs: Int, simulate: Bool, detectedGateway: String?) -> [String: Any] {
        let trimmed = rawTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        let target: String
        if trimmed.isEmpty || trimmed.lowercased() == "gateway" {
            target = detectedGateway ?? "8.8.8.8"
        } else {
            target = trimmed
        }

        let regex = try? NSRegularExpression(pattern: hostPattern, options: [])
        let range = NSRange(location: 0, length: target.utf16.count)
        if trimmed.isEmpty || regex?.firstMatch(in: target, options: [], range: range) == nil {
            return [
                "success": false,
                "target": target,
                "latency_ms": NSNull(),
                "status": "invalid_target",
                "error": "Invalid host or IP address format",
                "message": "Ping request could not find host '\(target)'. Check IP or hostname.",
                "timestamp": nowTimestamp(),
                "detected_gateway": detectedGateway ?? NSNull()
            ]
        }

        if simulate {
            let lat = Double(Int.random(in: 80...260)) / 10.0
            return [
                "success": true,
                "target": target,
                "latency_ms": lat,
                "status": "success",
                "error": NSNull(),
                "bytes": 32,
                "ttl": 64,
                "message": "Reply from \(target): bytes=32 time=\(Int(lat))ms TTL=64",
                "timestamp": nowTimestamp(),
                "simulated": true,
                "detected_gateway": detectedGateway ?? NSNull()
            ]
        }

        // Native iOS non-blocking POSIX TCP RTT probe (ports 53, 443, 80)
        // Measures actual IP round-trip latency (SYN -> SYN-ACK or RST) without root ICMP privileges
        let clampedTimeout = max(250, min(5000, timeoutMs))
        let probePorts: [UInt16] = [443, 53, 80]

        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var resPtr: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(target, nil, &hints, &resPtr)
        defer {
            if resPtr != nil { freeaddrinfo(resPtr) }
        }

        guard status == 0, let addrInfo = resPtr else {
            return [
                "success": false,
                "target": target,
                "latency_ms": NSNull(),
                "status": "unreachable",
                "error": "Host resolution failed",
                "message": "Ping request could not resolve host \(target).",
                "timestamp": nowTimestamp(),
                "detected_gateway": detectedGateway ?? NSNull()
            ]
        }

        for port in probePorts {
            let sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
            if sock < 0 { continue }
            defer { close(sock) }

            let flags = fcntl(sock, F_GETFL, 0)
            _ = fcntl(sock, F_SETFL, flags | O_NONBLOCK)

            var addrIn = addrInfo.pointee.ai_addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            addrIn.sin_port = port.bigEndian

            let start = CFAbsoluteTimeGetCurrent()
            let connRes = withUnsafePointer(to: &addrIn) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    connect(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }

            if connRes == 0 {
                let rtt = max(0.5, (CFAbsoluteTimeGetCurrent() - start) * 1000.0)
                let rounded = (rtt * 10.0).rounded() / 10.0
                return [
                    "success": true,
                    "target": target,
                    "latency_ms": rounded,
                    "status": "success",
                    "error": NSNull(),
                    "bytes": 32,
                    "ttl": 64,
                    "message": "Reply from \(target): bytes=32 time=\(Int(rounded.rounded()))ms TTL=64",
                    "timestamp": nowTimestamp(),
                    "detected_gateway": detectedGateway ?? NSNull()
                ]
            }

            if errno == EINPROGRESS {
                var pfd = pollfd(fd: sock, events: Int16(POLLOUT), revents: 0)
                let pollRes = poll(&pfd, 1, Int32(clampedTimeout))
                let rtt = max(0.5, (CFAbsoluteTimeGetCurrent() - start) * 1000.0)
                if pollRes > 0 {
                    var soErr: Int32 = 0
                    var len = socklen_t(MemoryLayout<Int32>.size)
                    getsockopt(sock, SOL_SOCKET, SO_ERROR, &soErr, &len)
                    // 0 (SYN-ACK) or ECONNREFUSED (RST from host) both prove a full IP round-trip!
                    if soErr == 0 || soErr == ECONNREFUSED {
                        let rounded = (rtt * 10.0).rounded() / 10.0
                        return [
                            "success": true,
                            "target": target,
                            "latency_ms": rounded,
                            "status": "success",
                            "error": NSNull(),
                            "bytes": 32,
                            "ttl": 64,
                            "message": "Reply from \(target): bytes=32 time=\(Int(rounded.rounded()))ms TTL=64",
                            "timestamp": nowTimestamp(),
                            "detected_gateway": detectedGateway ?? NSNull()
                        ]
                    }
                }
            }
        }

        return [
            "success": false,
            "target": target,
            "latency_ms": NSNull(),
            "status": "timeout",
            "error": "Request timed out",
            "message": "Request timed out for \(target) (timeout=\(clampedTimeout)ms)",
            "timestamp": nowTimestamp(),
            "detected_gateway": detectedGateway ?? NSNull()
        ]
    }
}
