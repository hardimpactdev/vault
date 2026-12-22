import UIKit
import WebKit
class Delegate: UIResponder, UIApplicationDelegate {
 func application(_ application: UIApplication, configurationForConnecting session: UISceneSession, options: UIScene.ConnectionOptions) -> UISceneConfiguration { let c = UISceneConfiguration(name: nil, sessionRole: session.role); c.delegateClass = Scene.self; return c }
}
class Scene: UIResponder, UIWindowSceneDelegate, WKScriptMessageHandler {
 var window: UIWindow?
 func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options: UIScene.ConnectionOptions) {
  let config = WKWebViewConfiguration()
  config.userContentController.add(self, name: "probe")
  let bootstrap = try! String(contentsOfFile: Bundle.main.path(forResource: "bootstrap", ofType: "js")!, encoding: .utf8)
  let inline = try! String(contentsOfFile: Bundle.main.path(forResource: "inline", ofType: "js")!, encoding: .utf8)
  config.userContentController.addUserScript(WKUserScript(source: bootstrap + "\n" + inline, injectionTime: .atDocumentEnd, forMainFrameOnly: true))
  let web = WKWebView(frame: .zero, configuration: config)
  let controller = UIViewController(); controller.view = web
  let window = UIWindow(windowScene: scene as! UIWindowScene); window.rootViewController = controller; window.makeKeyAndVisible(); self.window = window
  web.loadHTMLString("<html><head><meta name='viewport' content='width=device-width,initial-scale=1'></head><body style='margin:24px;padding-top:360px;height:1500px'><label>Password<input type='password' autocomplete='current-password' style='display:block;font-size:16px;width:300px;height:40px'></label><button onclick='document.activeElement.blur()'>Outside</button></body></html>", baseURL: URL(string: "https://example.com"))
 }
 func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
  let data = try! JSONSerialization.data(withJSONObject: message.body, options: [.sortedKeys]); print(String(data: data, encoding: .utf8)!); fflush(stdout)
 }
}
UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, NSStringFromClass(Delegate.self))
