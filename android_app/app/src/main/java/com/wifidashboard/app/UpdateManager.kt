package com.wifidashboard.app

import android.app.Activity
import android.app.DownloadManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Environment
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

object UpdateManager {

    private const val GITHUB_REPO = "Lutfee/wifi-rssi-snr-dashboard"
    private const val VERSION_JSON_URL = "https://raw.githubusercontent.com/$GITHUB_REPO/main/version.json"
    private const val DIRECT_APK_URL = "https://raw.githubusercontent.com/$GITHUB_REPO/main/dist/android/WiFi_Dashboard.apk"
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
                // 1. Primary check: version.json on main branch
                val vConn = (URL("$VERSION_JSON_URL?t=${System.currentTimeMillis()}").openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 6000
                    readTimeout = 6000
                    useCaches = false
                    setRequestProperty("User-Agent", "WiFiDashboard-Android/${BuildConfig.VERSION_NAME}")
                }

                if (vConn.responseCode in 200..299) {
                    val body = vConn.inputStream.bufferedReader().use { it.readText() }
                    val json = JSONObject(body)
                    val remoteVer = json.optString("version", "").trim()
                    val remoteCode = json.optInt("version_code", 0)
                    val notes = json.optString("notes", "New update available.")
                    val apkUrl = json.optString("apk_url", DIRECT_APK_URL).ifBlank { DIRECT_APK_URL }

                    val hasUpdate = (remoteCode > BuildConfig.VERSION_CODE) ||
                        (remoteVer.isNotEmpty() && isNewerVersion(remoteVer, BuildConfig.VERSION_NAME))

                    if (hasUpdate) {
                        promptUpdateDialog(activity, "v$remoteVer", notes, apkUrl, isUpToDate = false)
                        return@Thread
                    } else if (!silentIfUpToDate) {
                        promptUpdateDialog(
                            activity,
                            "v${BuildConfig.VERSION_NAME}",
                            "You are on the latest version (v${BuildConfig.VERSION_NAME}).\n\nYou can also tap \"Download Latest APK\" below to pull the newest build via Android Download Manager.",
                            apkUrl,
                            isUpToDate = true
                        )
                        return@Thread
                    }
                    return@Thread
                }

                // 2. Fallback: GitHub Releases API
                val conn = (URL(RELEASES_API_URL).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 6000
                    readTimeout = 6000
                    setRequestProperty("Accept", "application/vnd.github+json")
                    setRequestProperty("User-Agent", "WiFiDashboard-Android/${BuildConfig.VERSION_NAME}")
                }

                if (conn.responseCode in 200..299) {
                    val body = conn.inputStream.bufferedReader().use { it.readText() }
                    val json = JSONObject(body)
                    val tagName = json.optString("tag_name", "").trim()
                    val releaseNotes = json.optString("body", "New version available.")
                    val assets = json.optJSONArray("assets")
                    var apkUrl: String = DIRECT_APK_URL
                    if (assets != null) {
                        for (i in 0 until assets.length()) {
                            val asset = assets.getJSONObject(i)
                            if (asset.optString("name", "").endsWith(".apk", ignoreCase = true)) {
                                apkUrl = asset.optString("browser_download_url", DIRECT_APK_URL)
                                break
                            }
                        }
                    }
                    if (tagName.isNotEmpty() && isNewerVersion(tagName, BuildConfig.VERSION_NAME)) {
                        promptUpdateDialog(activity, tagName, releaseNotes, apkUrl, isUpToDate = false)
                        return@Thread
                    }
                }

                if (!silentIfUpToDate) {
                    promptUpdateDialog(
                        activity,
                        "v${BuildConfig.VERSION_NAME}",
                        "Current version: v${BuildConfig.VERSION_NAME}.\nTap \"Download Latest APK\" to download the latest APK via Android Download Manager.",
                        DIRECT_APK_URL,
                        isUpToDate = true
                    )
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

    private fun promptUpdateDialog(
        activity: Activity,
        versionTag: String,
        notes: String,
        apkUrl: String,
        isUpToDate: Boolean
    ) {
        activity.runOnUiThread {
            if (activity.isFinishing || activity.isDestroyed) return@runOnUiThread
            val title = if (isUpToDate) "In-App Updater ($versionTag)" else "Update Available: $versionTag"
            val btnLabel = if (isUpToDate) "Download Latest APK" else "Download Update Now"
            AlertDialog.Builder(activity)
                .setTitle(title)
                .setMessage(notes)
                .setPositiveButton(btnLabel) { _, _ ->
                    downloadAndInstallApk(activity, apkUrl, versionTag)
                }
                .setNegativeButton("Close", null)
                .show()
        }
    }

    fun triggerDirectUpdate(activity: Activity) {
        downloadAndInstallApk(activity, DIRECT_APK_URL, "Latest")
    }

    private fun downloadAndInstallApk(activity: Activity, apkUrl: String, versionTag: String) {
        if (!apkUrl.startsWith("https://raw.githubusercontent.com/") &&
            !apkUrl.startsWith("https://github.com/") &&
            !apkUrl.startsWith("https://objects.githubusercontent.com/") &&
            !apkUrl.startsWith("https://release-assets.githubusercontent.com/")
        ) {
            Toast.makeText(activity, "Blocked non-HTTPS update redirect or untrusted URL.", Toast.LENGTH_LONG).show()
            return
        }

        try {
            // Use official Android system DownloadManager so we do not require REQUEST_INSTALL_PACKAGES
            // (which triggers Google Play Protect heuristic warnings on self-signed APKs).
            val dm = activity.getSystemService(Context.DOWNLOAD_SERVICE) as DownloadManager
            val cleanVer = versionTag.replace(Regex("[^a-zA-Z0-9._-]"), "")
            val fileName = "WiFi_Dashboard_${cleanVer.ifBlank { "latest" }}.apk"
            val request = DownloadManager.Request(Uri.parse("$apkUrl?t=${System.currentTimeMillis()}"))
                .setTitle("Wi-Fi Dashboard Update ($versionTag)")
                .setDescription("Tap notification when complete to install update")
                .setMimeType("application/vnd.android.package-archive")
                .setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED)
                .setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, fileName)
                .setAllowedOverMetered(true)
                .setAllowedOverRoaming(true)

            dm.enqueue(request)
            activity.runOnUiThread {
                Toast.makeText(
                    activity,
                    "Downloading $fileName... Tap the download notification when finished to install.",
                    Toast.LENGTH_LONG
                ).show()
            }
        } catch (e: Exception) {
            // Fallback to opening direct HTTPS download via system handler
            try {
                activity.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(apkUrl)))
            } catch (_: Exception) {
                activity.runOnUiThread {
                    Toast.makeText(activity, "Update download failed: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }
}
