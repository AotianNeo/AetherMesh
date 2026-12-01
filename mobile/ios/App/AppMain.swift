import UIKit

@main
class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        return true
    }

    func application(
        _ application: UIApplication,
        configurationForConnecting connectingSceneSession: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let cfg = UISceneConfiguration(name: "Default Configuration", sessionRole: connectingSceneSession.role)
        cfg.delegateClass = SceneDelegate.self
        return cfg
    }
}

class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    private var mainViewController: MainViewController?

    func scene(
        _ scene: UIScene,
        willConnectTo session: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let win = UIWindow(windowScene: windowScene)
        win.backgroundColor = UIColor(red: 16/255.0, green: 17/255.0, blue: 21/255.0, alpha: 1.0)
        let vc = MainViewController()
        mainViewController = vc
        win.rootViewController = vc
        win.makeKeyAndVisible()
        window = win

        if ProcessInfo.processInfo.arguments.contains("--setup-and-vpn") {
            vc.triggerAutoSetupVpn()
        }
        for ctx in connectionOptions.urlContexts {
            handleCustomURL(ctx.url)
        }
    }

    func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
        for ctx in URLContexts {
            handleCustomURL(ctx.url)
        }
    }

    private func handleCustomURL(_ url: URL) {
        guard url.scheme?.lowercased() == "aethermesh" else { return }
        if url.host?.lowercased() == "setup-and-vpn" {
            mainViewController?.triggerAutoSetupVpn()
        }
    }
}
