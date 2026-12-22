import SwiftUI
import DesignKit

#if !VAULT_STUDIO
@main
#endif
struct VaultApp: App {
    var body: some Scene {
        WindowGroup {
            #if DEBUG
            if VaultDemo.enabled {
                ContentView(vault: VaultDemo.session(unlocked: !["locked", "signin"].contains(VaultDemo.screen))).kitAppearance()
            } else {
                ContentView().kitAppearance()
            }
            #else
            ContentView().kitAppearance()
            #endif
        }
    }
}
