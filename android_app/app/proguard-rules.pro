# Keep JavascriptInterface methods
-keepattributes *Annotation*
-keepclassmembers class com.wifidashboard.app.MainActivity$AndroidBridge {
    @android.webkit.JavascriptInterface <methods>;
}
