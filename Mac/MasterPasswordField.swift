import SwiftUI
import DesignKit

/// The master password capsule with its round submit button, as the lock screen and the browser
/// request window show it. Empty, the button is a quiet tile; the arrow stays visible in both appearances.
struct MasterPasswordField: View {
    @Binding var password: String
    var focus: FocusState<Bool>.Binding
    let onSubmit: () -> Void

    var body: some View {
        HStack(spacing: 6) {
            SecureField("Master password", text: $password)
                .textFieldStyle(.plain)
                .font(.kitLabel)
                .focused(focus)
                .accessibilityLabel("Master password")
                .onSubmit(onSubmit)
            Button(action: onSubmit) {
                KitIconImage(.arrowRight, size: 11, weight: .bold)
                    .foregroundStyle(password.isEmpty ? AnyShapeStyle(.secondary) : AnyShapeStyle(Color.kitOnInk))
                    .frame(width: 24, height: 24)
                    .background(password.isEmpty ? Color.kitTile : Color.kitInk, in: Circle())
            }
            .buttonStyle(.plain)
            .disabled(password.isEmpty)
            .accessibilityLabel("Unlock")
        }
        .padding(.leading, 12)
        .padding(.trailing, 3)
        .frame(width: 260, height: 30)
        .background(Color.kitField, in: Capsule())
        .overlay(Capsule().strokeBorder(Color.kitSeparator, lineWidth: 0.5))
    }
}
