import UIKit
import WebKit
import Security
import NetworkExtension

final class MainViewController: UIViewController, WKScriptMessageHandler, WKNavigationDelegate {
    private static let appGroupID = "group.net.aethermesh.mobile"
    private static let tunnelBundleID = "net.aethermesh.mobile.PacketTunnel"

    private var webView: WKWebView!
    private var sessionToken: String = ""
    private var engineBaseURL: String = "http://127.0.0.1:18089"
    private var dataDirPath: String = ""
    private var pageLoaded: Bool = false
    private var pendingAutoSetupVpn: Bool = false
    private var isDarkAppearance: Bool = false

    override var preferredStatusBarStyle: UIStatusBarStyle {
        return isDarkAppearance ? .lightContent : .darkContent
    }

    private func applyNativeThemeChrome(dark: Bool) {
        isDarkAppearance = dark
        let bg = dark
            ? UIColor(red: 16/255.0, green: 17/255.0, blue: 21/255.0, alpha: 1.0)
            : UIColor(red: 244/255.0, green: 247/255.0, blue: 251/255.0, alpha: 1.0)
        view.backgroundColor = bg
        webView?.backgroundColor = bg
        webView?.scrollView.backgroundColor = bg
        setNeedsStatusBarAppearanceUpdate()
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        isDarkAppearance = traitCollection.userInterfaceStyle == .dark
        let initialBg = isDarkAppearance
            ? UIColor(red: 16/255.0, green: 17/255.0, blue: 21/255.0, alpha: 1.0)
            : UIColor(red: 244/255.0, green: 247/255.0, blue: 251/255.0, alpha: 1.0)
        view.backgroundColor = initialBg

        sessionToken = generateTokenHex(byteCount: 24)
        dataDirPath = resolvePersistentDataDir()

        let contentController = WKUserContentController()
        contentController.add(self, name: "aetherBridge")

        let cfg = WKWebViewConfiguration()
        cfg.userContentController = contentController
        cfg.allowsInlineMediaPlayback = true

        webView = WKWebView(frame: .zero, configuration: cfg)
        webView.navigationDelegate = self
        webView.isOpaque = false
        webView.backgroundColor = initialBg
        webView.scrollView.backgroundColor = initialBg
        webView.scrollView.contentInsetAdjustmentBehavior = .never
        webView.translatesAutoresizingMaskIntoConstraints = false

        view.addSubview(webView)
        NSLayoutConstraint.activate([
            webView.topAnchor.constraint(equalTo: view.topAnchor),
            webView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            webView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: view.trailingAnchor)
        ])

        let bootBg = isDarkAppearance ? "#101115" : "#F4F7FB"
        let bootAccent = isDarkAppearance ? "#00f782" : "#059669"
        let bootMuted = isDarkAppearance ? "#8b93a7" : "#64748b"
        let bootHTML = """
        <html><body style='margin:0;background:\(bootBg);color:\(bootAccent);font-family:-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;'>
        <div style='text-align:center;'><div style='font-size:22px;font-weight:800;'>AetherMesh</div>
        <div style='color:\(bootMuted);font-size:13px;margin-top:8px;'>正在启动 iOS 加密传输与系统 VPN 引擎...</div></div></body></html>
        """
        webView.loadHTMLString(bootHTML, baseURL: nil)

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.bootGoEngine()
        }
    }

    func triggerAutoSetupVpn() {
        pendingAutoSetupVpn = true
        if pageLoaded {
            runPendingAutoSetupVpn()
        }
    }

    private func runPendingAutoSetupVpn() {
        guard pendingAutoSetupVpn, pageLoaded else { return }
        pendingAutoSetupVpn = false
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { [weak self] in
            self?.webView?.evaluateJavaScript(
                "window.aetherRunAutoSetupVpn && window.aetherRunAutoSetupVpn('AetherPhone-iOS');",
                completionHandler: nil
            )
        }
    }

    private func bootGoEngine() {
        let listen = "127.0.0.1:18089"
        let resPtr = listen.withCString { listenCStr in
            dataDirPath.withCString { dirCStr in
                sessionToken.withCString { tokCStr in
                    "".withCString { dnsCStr in
                        AetherStartMobileEngine(
                            UnsafeMutablePointer(mutating: listenCStr),
                            UnsafeMutablePointer(mutating: dirCStr),
                            UnsafeMutablePointer(mutating: tokCStr),
                            UnsafeMutablePointer(mutating: dnsCStr)
                        )
                    }
                }
            }
        }
        var jsonStr = "{}"
        if let ptr = resPtr {
            jsonStr = String(cString: ptr)
            AetherFreeString(ptr)
        }
        guard let data = jsonStr.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              (obj["ok"] as? Bool) == true,
              let urlStr = obj["url"] as? String else {
            let errMsg = jsonStr
            DispatchQueue.main.async { [weak self] in
                self?.webView.loadHTMLString(
                    "<html><body style='margin:0;padding:28px;background:#101115;color:#ff4d67;font-family:-apple-system,sans-serif;'><h3>引擎启动失败</h3><pre style='color:#f3f6fb;white-space:pre-wrap;'>\(errMsg)</pre></body></html>",
                    baseURL: nil
                )
            }
            return
        }

        engineBaseURL = urlStr
        DispatchQueue.main.async { [weak self] in
            guard let self = self, let targetURL = URL(string: urlStr + "/") else { return }
            let cookieProps: [HTTPCookiePropertyKey: Any] = [
                .domain: targetURL.host ?? "127.0.0.1",
                .path: "/",
                .name: "aether_mobile_token",
                .value: self.sessionToken,
                .secure: false
            ]
            if let cookie = HTTPCookie(properties: cookieProps) {
                self.webView.configuration.websiteDataStore.httpCookieStore.setCookie(cookie) {
                    self.webView.load(URLRequest(url: targetURL))
                }
            } else {
                self.webView.load(URLRequest(url: targetURL))
            }
        }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        if let url = webView.url?.absoluteString, url.hasPrefix(engineBaseURL) {
            pageLoaded = true
            runPendingAutoSetupVpn()
        }
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "aetherBridge",
              let body = message.body as? [String: Any],
              let action = body["action"] as? String else {
            return
        }
        switch action {
        case "setTheme":
            let t = (body["theme"] as? String) ?? "light"
            DispatchQueue.main.async { [weak self] in
                self?.applyNativeThemeChrome(dark: t.lowercased() == "dark")
            }
        case "copy":
            if let text = body["text"] as? String {
                UIPasteboard.general.string = text
            }
        case "share":
            if let text = body["text"] as? String {
                let sheet = UIActivityViewController(activityItems: [text], applicationActivities: nil)
                present(sheet, animated: true)
            }
        case "startVpn":
            let cfg = (body["config"] as? [String: Any]) ?? [:]
            let mode = (cfg["mode"] as? String) ?? "global"
            let exitPeer = (cfg["exit_peer"] as? String) ?? "auto"
            startSystemVpn(mode: mode, exitPeer: exitPeer)
        case "stopVpn":
            stopSystemVpn()
        default:
            break
        }
    }

    private func startSystemVpn(mode: String, exitPeer: String) {
        #if targetEnvironment(simulator)
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.setGoNativeVpnState(active: true, mode: mode, exitPeer: exitPeer)
            self?.dispatchVpnEvent(ok: true, message: "iOS 系统 VPN 隧道已激活 (Userspace L3)")
        }
        #else
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, err in
            guard let self = self else { return }
            if let err = err {
                self.dispatchVpnEvent(ok: false, message: "读取 VPN 配置失败：\(err.localizedDescription)")
                return
            }
            let manager = managers?.first ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = Self.tunnelBundleID
            proto.serverAddress = "AetherMesh Decentralized Mesh"
            proto.providerConfiguration = [
                "mode": mode,
                "exit_peer": exitPeer,
                "data_dir": self.dataDirPath
            ]
            manager.protocolConfiguration = proto
            manager.localizedDescription = "AetherMesh VPN"
            manager.isEnabled = true

            manager.saveToPreferences { saveErr in
                if let saveErr = saveErr {
                    self.dispatchVpnEvent(ok: false, message: "保存系统 VPN 配置失败：\(saveErr.localizedDescription)")
                    return
                }
                manager.loadFromPreferences { loadErr in
                    if let loadErr = loadErr {
                        self.dispatchVpnEvent(ok: false, message: "重载 VPN 配置失败：\(loadErr.localizedDescription)")
                        return
                    }
                    do {
                        try manager.connection.startVPNTunnel()
                        self.setGoNativeVpnState(active: true, mode: mode, exitPeer: exitPeer)
                        self.dispatchVpnEvent(ok: true, message: "iOS 系统级 NEPacketTunnel VPN 已开启")
                    } catch {
                        self.dispatchVpnEvent(ok: false, message: "拉起系统 VPN 失败：\(error.localizedDescription)")
                    }
                }
            }
        }
        #endif
    }

    private func stopSystemVpn() {
        #if !targetEnvironment(simulator)
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            managers?.forEach { $0.connection.stopVPNTunnel() }
        }
        #endif
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.setGoNativeVpnState(active: false, mode: "", exitPeer: "")
            self?.dispatchVpnEvent(ok: true, message: "iOS 系统 VPN 隧道已关闭")
        }
    }

    private func setGoNativeVpnState(active: Bool, mode: String, exitPeer: String) {
        let ptr = mode.withCString { modeCStr in
            exitPeer.withCString { peerCStr in
                AetherSetSystemVpnActive(
                    active ? 1 : 0,
                    UnsafeMutablePointer(mutating: modeCStr),
                    UnsafeMutablePointer(mutating: peerCStr)
                )
            }
        }
        if let ptr = ptr {
            AetherFreeString(ptr)
        }
    }

    private func dispatchVpnEvent(ok: Bool, message: String) {
        let escaped = message
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "'", with: "\\'")
        DispatchQueue.main.async { [weak self] in
            self?.webView?.evaluateJavaScript(
                "window.onNativeVpnEvent && window.onNativeVpnEvent({ok:\(ok ? "true" : "false"),message:'\(escaped)'});",
                completionHandler: nil
            )
        }
    }

    private func resolvePersistentDataDir() -> String {
        let fm = FileManager.default
        if let groupURL = fm.containerURL(forSecurityApplicationGroupIdentifier: Self.appGroupID) {
            let dir = groupURL.appendingPathComponent("aethermesh", isDirectory: true)
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
            return dir.path
        }
        let appSup = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let dir = appSup.appendingPathComponent("aethermesh", isDirectory: true)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.path
    }

    private func generateTokenHex(byteCount: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        _ = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }
}
