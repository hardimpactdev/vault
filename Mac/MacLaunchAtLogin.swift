import AppKit
import Observation
import ServiceManagement
import Carbon

@MainActor @Observable final class MacLaunchAtLogin {
    static let shared = MacLaunchAtLogin()
    private(set) var status = SMAppService.mainApp.status
    private(set) var error: String?
    #if VAULT_STUDIO
    private var studioEnabled = false
    var enabled: Bool { studioEnabled }
    #else
    var enabled: Bool { status == .enabled || status == .requiresApproval }
    #endif

    func refresh() { status = SMAppService.mainApp.status }
    func setEnabled(_ enabled: Bool) {
        #if VAULT_STUDIO
        studioEnabled = enabled; return
        #endif
        error = nil
        do {
            if enabled { try SMAppService.mainApp.register() }
            else { try SMAppService.mainApp.unregister() }
        } catch { self.error = "Could not change launch at login. Check System Settings → General → Login Items." }
        refresh()
    }
    func openSettings() { SMAppService.openSystemSettingsLoginItems() }

    // Apple defines this open-application event property for login-item launches.
    static func isLoginLaunch(_ event: NSAppleEventDescriptor? = NSAppleEventManager.shared().currentAppleEvent) -> Bool {
        guard let event, event.eventID == AEEventID(kAEOpenApplication) else { return false }
        return event.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue == OSType(keyAELaunchedAsLogInItem)
            || event.paramDescriptor(forKeyword: AEKeyword(keyAELaunchedAsLogInItem))?.booleanValue == true
    }
}
