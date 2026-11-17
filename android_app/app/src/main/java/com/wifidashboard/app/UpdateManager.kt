package com.wifidashboard.app

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.core.content.FileProvider
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL

object UpdateManager {

    private const val GITHUB_REPO = "Lutfee/wifi-rssi-snr-dashboard"
    private const val RELEASES_API_URL = "https://api.github.com/repos/$GITHUB_REPO/releases/latest"

    fun isNewerVersion(remoteTag: String, currentVersion: String): Boolean {
        val remoteParts = remoteTag.trim().removePrefix("v").removePrefix("V")
            .split(".").map { it.takeWhile { ch -> ch.isDigit() }.toIntOrNull() ?: 0 }
        val localParts = currentVersion.trim().removePrefix("v").removePrefix("V")
            .split(".").map { it.takeWhile { ch -> ch.isDigit() }.toIntOrNull() ?: 0 }
        val maxLen = maxOf(remoteParts.size, localParts.size)
        for (i in 0 until maxLen) {
            val r = remoteParts.getOrElse(i) { 0 }
            val l = localParts.getOrElse(i) { 0 }
            if (r > l) return true
            if (r < l) return false
        }
        return false
    }

    fun checkForUpdates(activity: Activity, silentIfUpToDate: Boolean = true) {
        Thread {
            try {
                val conn = (URL(RELEASES_API_URL).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 6000
                    readTimeout = 6000
                    setRequestProperty("Accept", "application/vnd.github+json")
                    setRequestProperty("User-Agent", "WiFiDashboard-Android/${BuildConfig.VERSION_NAME}")
                }

                val code = conn.responseCode
                if (code == 404) {
                    if (!silentIfUpToDate) {
                        activity.runOnUiThread {
                            AlertDialog.Builder(activity)
                                .setTitle("Update Check")
                                .setMessage("No public GitHub Release found yet (current v${BuildConfig.VERSION_NAME}).\n\nTo enable OTA updates, publish a Release tag (e.g. v1.2.0) on GitHub with app-debug.apk attached and ensure the repository is public.")
                                .setPositiveButton("OK", null)
                                .show()
                        }
                    }
                    return@Thread
                }

                if (code !in 200..299) {
                    if (!silentIfUpToDate) {
                        activity.runOnUiThread {
                            Toast.makeText(activity, "Update check failed (HTTP $code)", Toast.LENGTH_SHORT).show()
                        }
                    }
                    return@Thread
                }

                val body = conn.inputStream.bufferedReader().use { it.readText() }
                val json = JSONObject(body)
                val tagName = json.optString("tag_name", "").trim()
                val releaseNotes = json.optString("body", "New version available.")
                val assets = json.optJSONArray("assets")

                var apkUrl: String? = null
                if (assets != null) {
                    for (i in 0 until assets.length()) {
                        val asset = assets.getJSONObject(i)
                        val name = asset.optString("name", "")
                        if (name.endsWith(".apk", ignoreCase = true)) {
                            apkUrl = asset.optString("browser_download_url", "")
                            break
                        }
                    }
                }

                if (tagName.isNotEmpty() && isNewerVersion(tagName, BuildConfig.VERSION_NAME) && !apkUrl.isNullOrBlank()) {
                    val downloadUrl = apkUrl
                    activity.runOnUiThread {
                        if (activity.isFinishing || activity.isDestroyed) return@runOnUiThread
                        AlertDialog.Builder(activity)
                            .setTitle("Update Available: $tagName")
                            .setMessage("Current version: v${BuildConfig.VERSION_NAME}\nLatest version: $tagName\n\n$releaseNotes")
                            .setPositiveButton("Download & Install") { _, _ ->
                                downloadAndInstallApk(activity, downloadUrl, tagName)
                            }
                            .setNegativeButton("Later", null)
                            .show()
                    }
                } else if (!silentIfUpToDate) {
                    activity.runOnUiThread {
                        Toast.makeText(activity, "You are on the latest version (v${BuildConfig.VERSION_NAME}).", Toast.LENGTH_SHORT).show()
                    }
                }
            } catch (e: Exception) {
                if (!silentIfUpToDate) {
                    activity.runOnUiThread {
                        Toast.makeText(activity, "Unable to check updates: ${e.message}", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }.start()
    }

    private fun downloadAndInstallApk(activity: Activity, apkUrl: String, versionTag: String) {
        if (!apkUrl.startsWith("https://github.com/") &&
            !apkUrl.startsWith("https://objects.githubusercontent.com/") &&
            !apkUrl.startsWith("https://release-assets.githubusercontent.com/")
        ) {
            Toast.makeText(activity, "Blocked untrusted update URL.", Toast.LENGTH_LONG).show()
            return
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !activity.packageManager.canRequestPackageInstalls()) {
            AlertDialog.Builder(activity)
                .setTitle("Allow App Installs")
                .setMessage("Please allow \"Install unknown apps\" for Wi-Fi Dashboard to install update $versionTag, then tap Download & Install again.")
                .setPositiveButton("Open Settings") { _, _ ->
                    val intent = Intent(
                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:${activity.packageName}")
                    )
                    activity.startActivity(intent)
                }
                .setNegativeButton("Cancel", null)
                .show()
            return
        }

        Toast.makeText(activity, "Downloading $versionTag...", Toast.LENGTH_SHORT).show()

        Thread {
            try {
                val updatesDir = File(activity.cacheDir, "updates").apply { mkdirs() }
                val apkFile = File(updatesDir, "WiFi_Dashboard_update.apk")
                if (apkFile.exists()) apkFile.delete()

                val conn = (URL(apkUrl).openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = true
                    connectTimeout = 15000
                    readTimeout = 30000
                    setRequestProperty("User-Agent", "WiFiDashboard-Android/${BuildConfig.VERSION_NAME}")
                }
                conn.connect()
                if (!conn.url.protocol.equals("https", ignoreCase = true)) {
                    throw SecurityException("Blocked non-HTTPS update redirect.")
                }

                BufferedInputStream(conn.inputStream).use { input ->
                    FileOutputStream(apkFile).use { output ->
                        val buffer = ByteArray(8192)
                        var bytesRead: Int
                        while (input.read(buffer).also { bytesRead = it } != -1) {
                            output.write(buffer, 0, bytesRead)
                        }
                    }
                }

                if (apkFile.length() < 100_000L) {
                    throw IllegalStateException("Downloaded APK appears incomplete (${apkFile.length()} bytes).")
                }

                val apkUri = FileProvider.getUriForFile(
                    activity,
                    "${activity.packageName}.fileprovider",
                    apkFile
                )

                val installIntent = Intent(Intent.ACTION_VIEW).apply {
                    setDataAndType(apkUri, "application/vnd.android.package-archive")
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }

                activity.runOnUiThread {
                    activity.startActivity(installIntent)
                }
            } catch (e: Exception) {
                activity.runOnUiThread {
                    Toast.makeText(activity, "Update download failed: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }.start()
    }
}
