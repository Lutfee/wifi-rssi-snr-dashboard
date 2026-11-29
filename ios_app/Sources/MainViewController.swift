import UIKit
import WebKit
import CoreLocation

final class MainViewController: UIViewController, WKUIDelegate, WKNavigationDelegate, CLLocationManagerDelegate {

    private var webView: WKWebView!
    private let telemetryEngine = IosTelemetryEngine()
    private let locationManager = CLLocationManager()
    private let appVersion = "1.2.0"
    private let githubRepo = "Lutfee/wifi-rssi-snr-dashboard"

    override var preferredStatusBarStyle: UIStatusBarStyle {
        return .lightContent
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(red: 11.0/255.0, green: 15.0/255.0, blue: 25.0/255.0, alpha: 1.0)

        locationManager.delegate = self
        locationManager.requestWhenInUseAuthorization()

        let config = WKWebViewConfiguration()
        let bridgeJs = """
        window.AndroidBridge = {
          getWifiTelemetry: function(sim, nf) {
            return window.prompt(JSON.stringify({m: "getWifiTelemetry", sim: !!sim, nf: String(nf || "")}), "__IOS_BRIDGE__");
          },
          executePing: function(target, timeoutMs, sim) {
            return window.prompt(JSON.stringify({m: "executePing", target: String(target || ""), timeout: Number(timeoutMs || 1000), sim: !!sim}), "__IOS_BRIDGE__");
          },
          lookupMac: function(mac) {
            return window.prompt(JSON.stringify({m: "lookupMac", mac: String(mac || "")}), "__IOS_BRIDGE__");
          },
          getGateway: function() {
            return window.prompt(JSON.stringify({m: "getGateway"}), "__IOS_BRIDGE__");
          },
          getAppVersion: function() {
            return window.prompt(JSON.stringify({m: "getAppVersion"}), "__IOS_BRIDGE__");
          },
          checkForUpdates: function() {
            window.prompt(JSON.stringify({m: "checkForUpdates"}), "__IOS_BRIDGE__");
          },
          installLatestUpdate: function() {
            window.prompt(JSON.stringify({m: "checkForUpdates"}), "__IOS_BRIDGE__");
          }
        };
        """
        let userScript = WKUserScript(source: bridgeJs, injectionTime: .atDocumentStart, forMainFrameOnly: true)
        config.userContentController.addUserScript(userScript)

        webView = WKWebView(frame: .zero, configuration: config)
        webView.translatesAutoresizingMaskIntoConstraints = false
        webView.uiDelegate = self
        webView.navigationDelegate = self
        webView.isOpaque = false
        webView.backgroundColor = view.backgroundColor
        webView.scrollView.backgroundColor = view.backgroundColor

        view.addSubview(webView)
        NSLayoutConstraint.activate([
            webView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            webView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            webView.bottomAnchor.constraint(equalTo: view.bottomAnchor)
        ])

        if let htmlUrl = Bundle.main.url(forResource: "dashboard", withExtension: "html") {
            webView.loadFileURL(htmlUrl, allowingReadAccessTo: htmlUrl.deletingLastPathComponent())
        }
    }

    // Security: restrict navigation inside privileged WKWebView to local bundled asset
    func webView(_ webView: WKWebView,
                 decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = navigationAction.request.url else {
            decisionHandler(.cancel)
            return
        }
        if url.isFileURL {
            decisionHandler(.allow)
        } else {
            if UIApplication.shared.canOpenURL(url) {
                UIApplication.shared.open(url, options: [:], completionHandler: nil)
            }
            decisionHandler(.cancel)
        }
    }

    // Bridge handler via synchronous JS prompt interception
    func webView(_ webView: WKWebView,
                 runJavaScriptTextInputPanelWithPrompt prompt: String,
                 defaultText: String?,
                 initiatedByFrame frame: WKFrameInfo,
                 completionHandler: @escaping (String?) -> Void) {
        if defaultText == "__IOS_BRIDGE__" {
            guard let data = prompt.data(using: .utf8),
                  let req = try? JSONSerialization.jsonObject(with: data, options: []) as? [String: Any],
                  let method = req["m"] as? String else {
                completionHandler("{}")
                return
            }

            switch method {
            case "getWifiTelemetry":
                let sim = (req["sim"] as? Bool) ?? false
                let nfStr = (req["nf"] as? String) ?? ""
                let manualNoise = Double(nfStr)
                completionHandler(telemetryEngine.getTelemetry(simulate: sim, manualNoiseFloor: manualNoise))

            case "executePing":
                let target = (req["target"] as? String) ?? "gateway"
                let timeout = (req["timeout"] as? Int) ?? 1000
                let sim = (req["sim"] as? Bool) ?? false
                let gw = telemetryEngine.getDefaultGateway()
                DispatchQueue.global(qos: .userInitiated).async {
                    let res = IosPingEngine.executePing(rawTarget: target, timeoutMs: timeout, simulate: sim, detectedGateway: gw)
                    DispatchQueue.main.async {
                        completionHandler(res)
                    }
                }

            case "lookupMac":
                let mac = (req["mac"] as? String) ?? ""
                completionHandler(IosMacAnalyzer.analyzeMac(mac))

            case "getGateway":
                completionHandler(telemetryEngine.getDefaultGateway() ?? "")

            case "getAppVersion":
                completionHandler(appVersion)

            case "checkForUpdates":
                completionHandler("ok")
                checkForOtaUpdates()

            default:
                completionHandler("{}")
            }
            return
        }

        // Standard JavaScript prompt() dialog
        let alert = UIAlertController(title: nil, message: prompt, preferredStyle: .alert)
        alert.addTextField { tf in tf.text = defaultText }
        alert.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in completionHandler(nil) })
        alert.addAction(UIAlertAction(title: "OK", style: .default) { _ in
            completionHandler(alert.textFields?.first?.text)
        })
        present(alert, animated: true)
    }

    func webView(_ webView: WKWebView,
                 runJavaScriptAlertPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo,
                 completionHandler: @escaping () -> Void) {
        let alert = UIAlertController(title: "WiFi Dashboard", message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "OK", style: .default) { _ in completionHandler() })
        present(alert, animated: true)
    }

    private func checkForOtaUpdates() {
        guard let url = URL(string: "https://raw.githubusercontent.com/\(githubRepo)/main/version.json?t=\(Int(Date().timeIntervalSince1970))") else { return }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 6.0)
        req.setValue("WiFiDashboard-iOS/\(appVersion)", forHTTPHeaderField: "User-Agent")

        URLSession.shared.dataTask(with: req) { [weak self] data, response, error in
            guard let self = self else { return }
            let httpCode = (response as? HTTPURLResponse)?.statusCode ?? 0
            DispatchQueue.main.async {
                if error != nil || httpCode != 200 {
                    self.showAlert(
                        title: "Update Check",
                        message: "Current version: v\(self.appVersion) (iOS)."
                    )
                    return
                }
                guard let data = data,
                      let json = try? JSONSerialization.jsonObject(with: data, options: []) as? [String: Any],
                      let remoteVer = json["version"] as? String else {
                    self.showAlert(title: "Update Check", message: "You are on the latest version (v\(self.appVersion)).")
                    return
                }
                let notes = (json["notes"] as? String) ?? "New update available."
                let ipaUrl = (json["ipa_url"] as? String) ?? "https://github.com/\(self.githubRepo)"
                let cleanTag = remoteVer.trimmingCharacters(in: CharacterSet(charactersIn: "vV "))
                if cleanTag != self.appVersion {
                    let alert = UIAlertController(
                        title: "Update Available: v\(cleanTag)",
                        message: "Current: v\(self.appVersion)\nLatest: v\(cleanTag)\n\n\(notes)",
                        preferredStyle: .alert
                    )
                    alert.addAction(UIAlertAction(title: "Download IPA", style: .default) { _ in
                        if let dlUrl = URL(string: ipaUrl), dlUrl.scheme == "https" {
                            UIApplication.shared.open(dlUrl)
                        }
                    })
                    alert.addAction(UIAlertAction(title: "Later", style: .cancel))
                    self.present(alert, animated: true)
                } else {
                    self.showAlert(title: "Up to Date", message: "You are running the latest version (v\(self.appVersion)).\n\n\(notes)")
                }
            }
        }.resume()
    }

    private func showAlert(title: String, message: String) {
        let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "OK", style: .default))
        present(alert, animated: true)
    }
}
