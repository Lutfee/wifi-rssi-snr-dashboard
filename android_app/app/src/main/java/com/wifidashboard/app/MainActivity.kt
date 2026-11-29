package com.wifidashboard.app

import android.Manifest
import android.annotation.SuppressLint
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat

class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private lateinit var telemetryEngine: WifiTelemetryEngine

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { _ ->
        // Reload telemetry once permissions are granted/denied
        if (::webView.isInitialized) {
            webView.evaluateJavascript("if (typeof fetchTelemetry === 'function') fetchTelemetry();", null)
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        telemetryEngine = WifiTelemetryEngine(this)

        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = true
            settings.allowFileAccessFromFileURLs = false
            settings.allowUniversalAccessFromFileURLs = false
            settings.useWideViewPort = true
            settings.loadWithOverviewMode = true
            settings.textZoom = 100
            settings.setSupportZoom(false)
            settings.cacheMode = WebSettings.LOAD_DEFAULT
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(
                    view: WebView?,
                    request: WebResourceRequest?
                ): Boolean {
                    val url = request?.url?.toString() ?: return true
                    // Only allow local bundled dashboard asset inside privileged WebView
                    return !url.startsWith("file:///android_asset/")
                }
            }
            webChromeClient = WebChromeClient()
            addJavascriptInterface(AndroidBridge(), "AndroidBridge")
        }

        setContentView(webView)
        requestWifiPermissionsIfNeeded()
        webView.loadUrl("file:///android_asset/dashboard.html")
        UpdateManager.checkForUpdates(this, silentIfUpToDate = true)
    }

    private fun requestWifiPermissionsIfNeeded() {
        val needed = mutableListOf<String>()
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION)
            != PackageManager.PERMISSION_GRANTED
        ) {
            needed.add(Manifest.permission.ACCESS_FINE_LOCATION)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.NEARBY_WIFI_DEVICES)
            != PackageManager.PERMISSION_GRANTED
        ) {
            needed.add(Manifest.permission.NEARBY_WIFI_DEVICES)
        }
        if (needed.isNotEmpty()) {
            permissionLauncher.launch(needed.toTypedArray())
        }
    }

    inner class AndroidBridge {
        @JavascriptInterface
        fun getWifiTelemetry(simulate: Boolean, manualNoiseStr: String): String {
            val manualNoise = manualNoiseStr.toDoubleOrNull()
            return telemetryEngine.getTelemetry(simulate, manualNoise).toString()
        }

        @JavascriptInterface
        fun executePing(target: String, timeoutMs: Int, simulate: Boolean): String {
            val gw = telemetryEngine.getDefaultGateway()
            return PingEngine.executePing(target, timeoutMs, simulate, gw).toString()
        }

        @JavascriptInterface
        fun lookupMac(mac: String): String {
            return MacAnalyzer.analyzeMac(mac).toString()
        }

        @JavascriptInterface
        fun getGateway(): String {
            return telemetryEngine.getDefaultGateway() ?: ""
        }

        @JavascriptInterface
        fun getAppVersion(): String {
            return BuildConfig.VERSION_NAME
        }

        @JavascriptInterface
        fun checkForUpdates() {
            UpdateManager.checkForUpdates(this@MainActivity, silentIfUpToDate = false)
        }

        @JavascriptInterface
        fun installLatestUpdate() {
            UpdateManager.triggerDirectUpdate(this@MainActivity)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (::webView.isInitialized && webView.canGoBack()) {
            webView.goBack()
        } else {
            super.onBackPressed()
        }
    }
}
