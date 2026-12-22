import UIKit
import WebKit
class Delegate: UIResponder, UIApplicationDelegate {
 func application(_ application: UIApplication, configurationForConnecting session: UISceneSession, options: UIScene.ConnectionOptions) -> UISceneConfiguration { let c = UISceneConfiguration(name: nil, sessionRole: session.role); c.delegateClass = Scene.self; return c }
}
class Tab: NSObject, WKWebExtensionTab {
 var view: WKWebView!
 weak var owner: Scene?
 func webView(for context: WKWebExtensionContext) -> WKWebView? { view }
 func window(for context: WKWebExtensionContext) -> (any WKWebExtensionWindow)? { owner }
 func isSelected(for context: WKWebExtensionContext) -> Bool { true }
}
class Scene: UIResponder, UIWindowSceneDelegate, WKWebExtensionWindow, WKWebExtensionControllerDelegate, WKNavigationDelegate {
 var window: UIWindow?
 let extensions = WKWebExtensionController(configuration: .nonPersistent())
 let tab = Tab()
 var fixtureUnlocked = false
 var savedUsername = ""
 var stagedPassword = ""
 var saved = Bundle.main.object(forInfoDictionaryKey: "ProbeUpdate") as? Bool == true
 func tabs(for context: WKWebExtensionContext) -> [any WKWebExtensionTab] { [tab] }
 func activeTab(for context: WKWebExtensionContext) -> (any WKWebExtensionTab)? { tab }
 func webExtensionController(_ controller: WKWebExtensionController, openWindowsFor context: WKWebExtensionContext) -> [any WKWebExtensionWindow] { [self] }
 func webExtensionController(_ controller: WKWebExtensionController, focusedWindowFor context: WKWebExtensionContext) -> (any WKWebExtensionWindow)? { self }
 func webExtensionController(_ controller: WKWebExtensionController, sendMessage message: Any, toApplicationWithIdentifier: String?, for context: WKWebExtensionContext, replyHandler: @escaping (Any?, (any Error)?) -> Void) {
  let r = message as! [String: Any]
  if let data = try? JSONSerialization.data(withJSONObject: r, options: [.sortedKeys]) { print(String(data: data, encoding: .utf8)!); fflush(stdout) }
  if Bundle.main.object(forInfoDictionaryKey: "ProbePasswords") as? Bool == true {
   let action = r["action"] as? String ?? ""
   var result: [String: Any] = ["id": r["id"]!, "status": "none"]
   if action == "list" {
    if r["allowUnlock"] as? Bool == true { fixtureUnlocked = true }
    result["status"] = fixtureUnlocked ? "suggestions" : "locked"
    result["token"] = UUID().uuidString; result["suggestions"] = []
   }
   if action == "status" { result["status"] = fixtureUnlocked ? "unlocked" : "locked" }
   if action == "generate" { result["status"] = "generated"; result["credential"] = ["mode":"new-password", "password":"Public-fixture-generated1!"] }
   if action == "stage-save" {
    savedUsername = r["username"] as? String ?? ""; stagedPassword = r["password"] as? String ?? ""
    result["status"] = "staged"; result["token"] = UUID().uuidString
   }
   if action == "review-save" {
    if r["allowUnlock"] as? Bool == true { fixtureUnlocked = true }
    result["status"] = fixtureUnlocked ? "save-review" : "locked"
    result["website"] = "https://example.com"; result["username"] = savedUsername
    result["canCreate"] = !saved; result["suggestions"] = saved ? [["id":"00000000-0000-0000-0000-000000000001", "name":"Public fixture", "username":savedUsername]] : []
   }
   if action == "save" { saved = true; result["status"] = "saved"; print("PUBLIC FIXTURE SAVED"); fflush(stdout) }
   replyHandler(result, nil); return
  }
  if Bundle.main.object(forInfoDictionaryKey: "ProbeSuggestions") as? Bool == true {
   if r["action"] as? String == "list", r["allowUnlock"] as? Bool == true { fixtureUnlocked = true }
   if r["action"] as? String == "list", fixtureUnlocked {
    let items = (1...6).map { i in ["id": String(format: "00000000-0000-0000-0000-%012d", i), "name": "Public account \(i)", "username": "user\(i)@example.com", "related": false, "recent": false] as [String: Any] }
    replyHandler(["id": r["id"]!, "status": "suggestions", "token": UUID().uuidString, "suggestions": items], nil); return
   }
   if r["action"] as? String == "status" { replyHandler(["id":r["id"]!, "status":fixtureUnlocked ? "unlocked" : "locked"], nil); return }
  }
  replyHandler(["id": r["id"] ?? "probe", "status": r["action"] as? String == "continue" ? "none" : "locked"], nil)
 }
 func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
  if Bundle.main.object(forInfoDictionaryKey: "ProbePasswords") as? Bool == true {
   let navigate = Bundle.main.object(forInfoDictionaryKey: "ProbeNavigation") as? Bool == true
   let next = navigate ? "location.href='https://example.com/?saved=1'" : "document.querySelector('#result').textContent='Public form submitted'"
   let html = webView.url?.query == nil ? """
     <meta name='viewport' content='width=device-width,initial-scale=1'><style>body{font:16px system-ui;padding:20px}input,button{display:block;font:inherit;margin:8px 0 18px;padding:10px;width:290px}label{display:block}</style>
     <form method='post'><label>Email<input type='email' autocomplete='username' value='public@example.com'></label><label>New password<input type='password' autocomplete='new-password'></label><label>Confirm password<input type='password' autocomplete='new-password'></label><button type='submit'>Create public account</button></form><p id='result'></p>
     """ : "<p>Public account created</p>"
   let json = String(data: try! JSONSerialization.data(withJSONObject: html, options: [.fragmentsAllowed]), encoding: .utf8)!
   webView.evaluateJavaScript("document.body.innerHTML=\(json);document.querySelector('form')?.addEventListener('submit', e=>{e.preventDefault();\(next)});") { _, error in print("PASSWORD PAGE READY \(String(describing: error))"); fflush(stdout) }
   return
  }
  webView.evaluateJavaScript("document.body.innerHTML = `<label style='display:block;margin:24px;padding-top:240px'>Password<input type='password' autocomplete='current-password' style='display:block;font-size:16px;width:300px;height:40px'></label>`") { _, error in print("PAGE READY \(String(describing: error))"); fflush(stdout) }
 }
 func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options: UIScene.ConnectionOptions) {
  extensions.delegate = self; tab.owner = self
  let config = WKWebViewConfiguration(); config.webExtensionController = extensions; config.websiteDataStore = .nonPersistent()
  tab.view = WKWebView(frame: .zero, configuration: config); tab.view.navigationDelegate = self
  let controller = UIViewController(); controller.view = tab.view
  let window = UIWindow(windowScene: scene as! UIWindowScene); window.rootViewController = controller; window.makeKeyAndVisible(); self.window = window
  Task { @MainActor in
   do {
    let ext = try await WKWebExtension(resourceBaseURL: Bundle.main.bundleURL.appendingPathComponent("Extension", isDirectory: true))
    let context = WKWebExtensionContext(for: ext); context.hasAccessToPrivateData = true
    context.setPermissionStatus(.grantedExplicitly, for: URL(string: "https://example.com")!)
    for name in ["nativeMessaging", "scripting", "activeTab"] { context.setPermissionStatus(.grantedExplicitly, for: WKWebExtension.Permission(rawValue: name)) }
    try extensions.load(context); extensions.didOpenTab(tab); extensions.didActivateTab(tab)
    tab.view.load(URLRequest(url: URL(string: "https://example.com")!))
    print("EXTENSION LOADED"); fflush(stdout)
   } catch { print("ERROR: \(error)"); fflush(stdout) }
  }
 }
}
UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, NSStringFromClass(Delegate.self))
