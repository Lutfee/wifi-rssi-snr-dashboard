package com.wifidashboard.app

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.core.content.FileProvider
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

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
                            "You are on the latest version (v${BuildConfig.VERSION_NAME}).\n\nYou can also tap \"Reinstall Latest APK\" below to pull and install the newest build directly from GitHub inside the app.",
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
                        "Current version: v${BuildConfig.VERSION_NAME}.\nTap \"Download & Install Latest\" to pull and install the latest APK directly inside the app.",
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
            val btnLabel = if (isUpToDate) "Reinstall Latest APK" else "Download & Install Now"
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
            Toast.makeText(activity, "Blocked untrusted update URL.", Toast.LENGTH_LONG).show()
            return
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !activity.packageManager.canRequestPackageInstalls()) {
            activity.runOnUiThread {
                AlertDialog.Builder(activity)
                    .setTitle("Allow In-App Updates")
                    .setMessage("Please enable \"Allow from this source\" for WiFi Dashboard once so it can install updates inside the app, then tap Update again.")
                    .setPositiveButton("Open Settings") { _, _ ->
                        val intent = Intent(
                            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:${activity.packageName}")
                        )
                        activity.startActivity(intent)
                    }
                    .setNegativeButton("Cancel", null)
                    .show()
            }
            return
        }

        var progressBar: ProgressBar? = null
        var progressLabel: TextView? = null
        var progressDialog: AlertDialog? = null

        activity.runOnUiThread {
            if (activity.isFinishing || activity.isDestroyed) return@runOnUiThread
            val container = LinearLayout(activity).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(56, 40, 56, 24)
            }
            val bar = ProgressBar(activity, null, android.R.attr.progressBarStyleHorizontal).apply {
                isIndeterminate = false
                max = 100
                progress = 0
            }
            val lbl = TextView(activity).apply {
                text = "Connecting to GitHub..."
                setPadding(0, 20, 0, 0)
            }
            container.addView(bar)
            container.addView(lbl)
            progressBar = bar
            progressLabel = lbl
            progressDialog = AlertDialog.Builder(activity)
                .setTitle("Downloading Update ($versionTag)")
                .setView(container)
                .setCancelable(false)
                .show()
        }

        Thread {
            try {
                val updatesDir = File(activity.cacheDir, "updates").apply { mkdirs() }
                val apkFile = File(updatesDir, "WiFi_Dashboard_update.apk")
                if (apkFile.exists()) apkFile.delete()

                val conn = (URL("$apkUrl?t=${System.currentTimeMillis()}").openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = true
                    connectTimeout = 15000
                    readTimeout = 30000
                    useCaches = false
                    setRequestProperty("User-Agent", "WiFiDashboard-Android/${BuildConfig.VERSION_NAME}")
                }
                conn.connect()
                if (!conn.url.protocol.equals("https", ignoreCase = true)) {
                    throw SecurityException("Blocked non-HTTPS update redirect.")
                }
                if (conn.responseCode !in 200..299) {
                    throw IllegalStateException("Download returned HTTP ${conn.responseCode}.")
                }

                val totalBytes = conn.contentLengthLong
                var downloadedBytes = 0L

                BufferedInputStream(conn.inputStream).use { input ->
                    FileOutputStream(apkFile).use { output ->
                        val buffer = ByteArray(16384)
                        var bytesRead: Int
                        while (input.read(buffer).also { bytesRead = it } != -1) {
                            output.write(buffer, 0, bytesRead)
                            downloadedBytes += bytesRead
                            val dlMb = String.format(Locale.US, "%.2f", downloadedBytes / 1048576.0)
                            if (totalBytes > 0) {
                                val pct = ((downloadedBytes * 100L) / totalBytes).toInt().coerceIn(0, 100)
                                val totMb = String.format(Locale.US, "%.2f", totalBytes / 1048576.0)
                                activity.runOnUiThread {
                                    progressBar?.progress = pct
                                    progressLabel?.text = "Downloaded $dlMb MB / $totMb MB ($pct%)"
                                }
                            } else {
                                activity.runOnUiThread {
                                    progressBar?.isIndeterminate = true
                                    progressLabel?.text = "Downloaded $dlMb MB..."
                                }
                            }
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
                    try { progressDialog?.dismiss() } catch (_: Exception) {}
                    activity.startActivity(installIntent)
                }
            } catch (e: Exception) {
                activity.runOnUiThread {
                    try { progressDialog?.dismiss() } catch (_: Exception) {}
                    Toast.makeText(activity, "Update download failed: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }.start()
    }
}
