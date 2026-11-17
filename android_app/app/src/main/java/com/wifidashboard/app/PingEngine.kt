package com.wifidashboard.app

import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit
import kotlin.random.Random

object PingEngine {

    private val HOST_REGEX = Regex("^[a-zA-Z0-9][a-zA-Z0-9.\\-_]{0,254}$")
    private val TIME_REGEX = Regex("time[=<]([0-9.]+)\\s*ms", RegexOption.IGNORE_CASE)
    private val BYTES_REGEX = Regex("([0-9]+)\\s+bytes\\s+from", RegexOption.IGNORE_CASE)
    private val TTL_REGEX = Regex("ttl=([0-9]+)", RegexOption.IGNORE_CASE)

    private fun nowTimestamp(): String {
        return SimpleDateFormat("HH:mm:ss.SSS", Locale.US).format(Date())
    }

    fun executePing(
        rawTarget: String,
        timeoutMs: Int = 1000,
        simulate: Boolean = false,
        detectedGateway: String? = null
    ): JSONObject {
        val target = if (rawTarget.trim().equals("gateway", ignoreCase = true) || rawTarget.isBlank()) {
            detectedGateway ?: "8.8.8.8"
        } else {
            rawTarget.trim()
        }

        if (!HOST_REGEX.matches(target)) {
            return JSONObject().apply {
                put("success", false)
                put("target", target)
                put("latency_ms", JSONObject.NULL)
                put("status", "invalid_target")
                put("error", "Invalid host or IP address format")
                put("message", "Ping request could not find host '$target'. Check IP or hostname.")
                put("timestamp", nowTimestamp())
                put("detected_gateway", detectedGateway ?: JSONObject.NULL)
            }
        }

        if (simulate) {
            val lat = ((Random.nextDouble(8.0, 26.0) * 10).toInt() / 10.0)
            return JSONObject().apply {
                put("success", true)
                put("target", target)
                put("latency_ms", lat)
                put("status", "success")
                put("error", JSONObject.NULL)
                put("bytes", 32)
                put("ttl", 64)
                put("message", "Reply from $target: bytes=32 time=${lat.toInt()}ms TTL=64")
                put("timestamp", nowTimestamp())
                put("simulated", true)
                put("detected_gateway", detectedGateway ?: JSONObject.NULL)
            }
        }

        return try {
            val timeoutSec = ((timeoutMs.coerceIn(500, 5000) + 999) / 1000).toString()
            val process = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", timeoutSec, target)
                .redirectErrorStream(true)
                .start()

            val finished = process.waitFor((timeoutMs + 1500).toLong(), TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
                return JSONObject().apply {
                    put("success", false)
                    put("target", target)
                    put("latency_ms", JSONObject.NULL)
                    put("status", "timeout")
                    put("error", "Ping execution timed out")
                    put("message", "Request timed out for $target (timeout=${timeoutMs}ms)")
                    put("timestamp", nowTimestamp())
                    put("detected_gateway", detectedGateway ?: JSONObject.NULL)
                }
            }

            val output = BufferedReader(InputStreamReader(process.inputStream)).use { it.readText() }
            val timeMatch = TIME_REGEX.find(output)
            if (timeMatch != null) {
                val latency = timeMatch.groupValues[1].toDoubleOrNull() ?: 1.0
                val bytesCount = BYTES_REGEX.find(output)?.groupValues?.get(1)?.toIntOrNull() ?: 32
                val ttlVal = TTL_REGEX.find(output)?.groupValues?.get(1)?.toIntOrNull()
                val ttlStr = if (ttlVal != null) " TTL=$ttlVal" else ""

                JSONObject().apply {
                    put("success", true)
                    put("target", target)
                    put("latency_ms", latency)
                    put("status", "success")
                    put("error", JSONObject.NULL)
                    put("bytes", bytesCount)
                    put("ttl", ttlVal ?: JSONObject.NULL)
                    put("message", "Reply from $target: bytes=$bytesCount time=${latency.toInt()}ms$ttlStr")
                    put("timestamp", nowTimestamp())
                    put("detected_gateway", detectedGateway ?: JSONObject.NULL)
                }
            } else {
                val isUnreachable = output.contains("unreachable", ignoreCase = true)
                JSONObject().apply {
                    put("success", false)
                    put("target", target)
                    put("latency_ms", JSONObject.NULL)
                    put("status", if (isUnreachable) "unreachable" else "timeout")
                    put("error", if (isUnreachable) "Destination host unreachable" else "Request timed out")
                    put("message", if (isUnreachable) "Reply from $target: Destination host unreachable" else "Request timed out for $target")
                    put("timestamp", nowTimestamp())
                    put("detected_gateway", detectedGateway ?: JSONObject.NULL)
                }
            }
        } catch (e: Exception) {
            JSONObject().apply {
                put("success", false)
                put("target", target)
                put("latency_ms", JSONObject.NULL)
                put("status", "error")
                put("error", e.message ?: "Ping error")
                put("message", "Error pinging $target: ${e.message}")
                put("timestamp", nowTimestamp())
                put("detected_gateway", detectedGateway ?: JSONObject.NULL)
            }
        }
    }
}
