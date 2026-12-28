# Vault Studio screen inventory

The catalog is `Studio/Common/catalog.json`. Both Studio apps read it directly.

The current catalog contains 48 surfaces and 136 selectable states. Each entry records its trigger, actions, platforms, source files and component uses. Component uses are registered by hand.

| Surface | Platforms | States | Source |
| --- | --- | --- | --- |
| Sign in | Mac, iPhone, iPad | First run, Change account, Error, Two factor | [Mac/MacLockScreen.swift](../Mac/MacLockScreen.swift)<br>[Vault/ContentView.swift](../Vault/ContentView.swift) |
| Unlock Vault | Mac, iPhone, iPad | Biometric, Password, Error | [Mac/MacLockScreen.swift](../Mac/MacLockScreen.swift)<br>[Mac/DesktopUnlock.swift](../Mac/DesktopUnlock.swift)<br>[Vault/ContentView.swift](../Vault/ContentView.swift) |
| Items | Mac, iPhone, iPad | Populated, Empty, No results, Favorites | [Vault/VaultWindow.swift](../Vault/VaultWindow.swift)<br>[Vault/ItemListColumn.swift](../Vault/ItemListColumn.swift)<br>[Vault/ContentView.swift](../Vault/ContentView.swift) |
| Entry details | Mac, iPhone, iPad | Login, Code, Ssh, Database, Note, Card, Identity, Reprompt | [Vault/ItemDetailView.swift](../Vault/ItemDetailView.swift) |
| Settings | Mac, iPhone, iPad | Default, Error | [Mac/MacSettingsPage.swift](../Mac/MacSettingsPage.swift)<br>[Vault/SettingsView.swift](../Vault/SettingsView.swift) |
| Password health | Mac, iPhone, iPad | Report, Empty | [Vault/VaultPages.swift](../Vault/VaultPages.swift) |
| Trash | Mac, iPhone, iPad | Empty, Deleted entries | [Vault/VaultPages.swift](../Vault/VaultPages.swift) |
| Pending changes | Mac, iPhone, iPad | Empty, Waiting to sync, Changed on server, Save not confirmed | [Vault/VaultSyncStatus.swift](../Vault/VaultSyncStatus.swift) |
| Login editor | Mac, iPhone, iPad | New, Edit, Error | [Vault/LoginEditor.swift](../Vault/LoginEditor.swift)<br>[Vault/EditorForm.swift](../Vault/EditorForm.swift) |
| Secure note editor | Mac, iPhone, iPad | New, Edit | [Vault/RecordEditor.swift](../Vault/RecordEditor.swift)<br>[Vault/EditorForm.swift](../Vault/EditorForm.swift) |
| Card editor | Mac, iPhone, iPad | New, Edit | [Vault/RecordEditor.swift](../Vault/RecordEditor.swift)<br>[Vault/EditorForm.swift](../Vault/EditorForm.swift) |
| Identity editor | Mac, iPhone, iPad | New, Edit | [Vault/RecordEditor.swift](../Vault/RecordEditor.swift)<br>[Vault/EditorForm.swift](../Vault/EditorForm.swift) |
| Database editor | Mac, iPhone, iPad | New, Edit | [Vault/DatabaseEditor.swift](../Vault/DatabaseEditor.swift)<br>[Vault/EditorForm.swift](../Vault/EditorForm.swift) |
| SSH key editor | Mac, iPhone, iPad | New, Edit, Import | [Vault/SSHKeyEditor.swift](../Vault/SSHKeyEditor.swift)<br>[Vault/EditorForm.swift](../Vault/EditorForm.swift) |
| Fields and folders | Mac, iPhone, iPad | Default | [Vault/EntryPropertiesEditor.swift](../Vault/EntryPropertiesEditor.swift) |
| Duplicate entry | Mac, iPhone, iPad | Default | [Vault/DuplicateEntryEditor.swift](../Vault/DuplicateEntryEditor.swift) |
| Manage folders | Mac, iPhone, iPad | List, Empty | [Vault/VaultChassis.swift](../Vault/VaultChassis.swift) |
| Delete folder | Mac, iPhone, iPad | Keep entries, Trash entries | [Vault/FolderDeletionView.swift](../Vault/FolderDeletionView.swift) |
| Filter by tags | Mac, iPhone, iPad | Selected, Empty | [Vault/TagFilterView.swift](../Vault/TagFilterView.swift) |
| Manage tags | Mac, iPhone, iPad | List | [Vault/TagManagementView.swift](../Vault/TagManagementView.swift) |
| Edit tag | Mac, iPhone, iPad | Rename, Merge, Delete | [Vault/TagManagementView.swift](../Vault/TagManagementView.swift) |
| Assign tags | Mac, iPhone, iPad | Default | [Vault/TagManagementView.swift](../Vault/TagManagementView.swift) |
| Review tag change | Mac, iPhone, iPad | Rename | [Vault/TagManagementView.swift](../Vault/TagManagementView.swift) |
| Add verification code | iPhone, iPad | Choose login | [Vault/OTPSetupView.swift](../Vault/OTPSetupView.swift) |
| Attachment preview | Mac, iPhone, iPad | Text attachment, Unavailable | [Vault/AttachmentPreview.swift](../Vault/AttachmentPreview.swift) |
| Import from TablePlus | Mac | Choose file | [Mac/TablePlusImportView.swift](../Mac/TablePlusImportView.swift) |
| SSH approval | Mac | Unlock, Sign, Password, Password error, Long request | [Mac/AccessRequestWindow.swift](../Mac/AccessRequestWindow.swift)<br>[Mac/SSHApproval.swift](../Mac/SSHApproval.swift) |
| Browser or Conn unlock | Mac | Biometric, Password, Password error, Conn | [Mac/AccessRequestWindow.swift](../Mac/AccessRequestWindow.swift)<br>[Mac/ChromeNativeHost.swift](../Mac/ChromeNativeHost.swift) |
| Chrome passkey sign-in | Mac | Locked, Choice, Loading, Using, None, Error | [Mac/ChromePasskeyPanel.swift](../Mac/ChromePasskeyPanel.swift) |
| Browser login picker | Mac | Matches, None, Error | [Mac/ChromeFillView.swift](../Mac/ChromeFillView.swift) |
| Save or update password | Mac | New, Update | [Mac/ChromeFillView.swift](../Mac/ChromeFillView.swift)<br>[Packages/VaultCore/Sources/VaultCore/PasswordSave.swift](../Packages/VaultCore/Sources/VaultCore/PasswordSave.swift) |
| Create a browser passkey | Mac | Default | [Mac/ChromeFillView.swift](../Mac/ChromeFillView.swift)<br>[Shared/PasskeySaveView.swift](../Shared/PasskeySaveView.swift) |
| Mac AutoFill | Mac | Locked, Passwords, Codes, Passkeys, Create, Configuring, Error | [Mac/MacProviderView.swift](../Mac/MacProviderView.swift) |
| iOS AutoFill | iPhone, iPad | Locked, Passwords, Codes, Error | [AutoFill/CredentialProviderViewController.swift](../AutoFill/CredentialProviderViewController.swift) |
| iOS passkey sign-in | iPhone, iPad | Locked, Choice, None | [AutoFill/PasskeyAutoFillView.swift](../AutoFill/PasskeyAutoFillView.swift) |
| iOS passkey registration | iPhone, iPad | Locked, Default | [AutoFill/PasskeyRegistrationView.swift](../AutoFill/PasskeyRegistrationView.swift) |
| iOS password save | iPhone, iPad | Review | [AutoFill/PasswordSaveView.swift](../AutoFill/PasswordSaveView.swift) |
| Inline account suggestions | Extension | Matches, Locked, Empty, Error, Save new, Save update, Saved, Disconnected | [ChromeExtension/picker.html](../ChromeExtension/picker.html)<br>[ChromeExtension/picker.js](../ChromeExtension/picker.js) |
| Inline card suggestions | Extension | Matches, Locked, Empty, Filled | [ChromeExtension/picker.html](../ChromeExtension/picker.html)<br>[ChromeExtension/picker.js](../ChromeExtension/picker.js)<br>[ChromeExtension/detector.js](../ChromeExtension/detector.js)<br>[ChromeExtension/fields.js](../ChromeExtension/fields.js)<br>[Studio/Web/checkout.html](Web/checkout.html) |
| Extension toolbar popup | Extension | Disabled, Enabled | [ChromeExtension/inline-setup.html](../ChromeExtension/inline-setup.html)<br>[ChromeExtension/inline-setup.js](../ChromeExtension/inline-setup.js) |
| Extension setup | Extension | Connected, Disconnected | [ChromeExtension/setup.html](../ChromeExtension/setup.html)<br>[ChromeExtension/setup.js](../ChromeExtension/setup.js) |
| Extension status | Extension | Default | [ChromeExtension/status.html](../ChromeExtension/status.html)<br>[ChromeExtension/status.js](../ChromeExtension/status.js) |
| Safari extension popup | Extension | Default | [SafariExtension/setup.html](../SafariExtension/setup.html)<br>[SafariExtension/setup.js](../SafariExtension/setup.js)<br>[Studio/Web/safari/setup.html](Web/safari/setup.html) |
| Sync status | Mac, iPhone, iPad | Offline, Sign in required, Sync paused | [Vault/VaultSyncStatus.swift](../Vault/VaultSyncStatus.swift) |
| Sign in to sync | Mac, iPhone, iPad | Master password, Verification code, Sign-in error | [Vault/VaultSyncStatus.swift](../Vault/VaultSyncStatus.swift) |
| Compare changes | Mac, iPhone, iPad | Local and server differences, Comparison unavailable | [Vault/VaultSyncStatus.swift](../Vault/VaultSyncStatus.swift) |
| Choose passkey destination | Mac, iPhone, iPad | Existing logins | [Shared/PasskeySaveView.swift](../Shared/PasskeySaveView.swift) |
| Scan verification code | iPhone, iPad | Camera unavailable | [Vault/OTPScanner.swift](../Vault/OTPScanner.swift) |

## Native dialogs

Permission prompts, authentication controls, file pickers and confirmation dialogs belong to the OS. Studio does not request permissions, evaluate biometrics or open files. These presentation call sites are part of the inventory. Inspect their parent surface and source when changing the flow.

| Source | Presentation |
| --- | --- |
| [Mac/MacSettingsPage.swift:43](../Mac/MacSettingsPage.swift) | .confirmationDialog("Sign out and remove this Mac's copy of your vault?", isPresented: $confirmSignOut, titleVisibility: .visible) { |
| [Vault/ContentView.swift:148](../Vault/ContentView.swift) | .alert("Code setup", isPresented: Binding(get: { setupError != nil }, set: { if !$0 { setupError = nil } })) { |
| [Vault/FolderDeletionView.swift:84](../Vault/FolderDeletionView.swift) | .confirmationDialog("Stop the remaining folder changes? Confirmed changes stay. Sync, then open a new folder preview to continue.", isPresented: $stopping) { |
| [Vault/ItemDetailView.swift:221](../Vault/ItemDetailView.swift) | .confirmationDialog("Move “\(item.name)” to Trash?", isPresented: $confirmTrash, titleVisibility: .visible) { |
| [Vault/ItemDetailView.swift:232](../Vault/ItemDetailView.swift) | .alert("Could not move item", isPresented: Binding(get: { trashFailure != nil }, set: { if !$0 { trashFailure = nil } })) { |
| [Vault/ItemDetailView.swift:235](../Vault/ItemDetailView.swift) | .alert("No database client", isPresented: $noDatabaseClient) { |
| [Vault/ItemDetailView.swift:597](../Vault/ItemDetailView.swift) | .confirmationDialog("Remove attachment?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), |
| [Vault/LoginEditor.swift:195](../Vault/LoginEditor.swift) | .confirmationDialog("Replace the password in this draft?", isPresented: $generatingReplacement, titleVisibility: .visible) { |
| [Vault/LoginEditor.swift:207](../Vault/LoginEditor.swift) | .confirmationDialog("Replace the verification code in this draft?", |
| [Vault/OTPSetupView.swift:54](../Vault/OTPSetupView.swift) | .confirmationDialog("Save this code to \(selected?.name ?? "the selected login")?", isPresented: $confirm, titleVisibility: .visible) { |
| [Vault/SSHKeyEditor.swift:206](../Vault/SSHKeyEditor.swift) | .confirmationDialog("Replace this SSH key?", isPresented: $confirmReplacement, titleVisibility: .visible) { |
| [Vault/SettingsView.swift:45](../Vault/SettingsView.swift) | .confirmationDialog("Sign out and remove this device's copy of your vault?", isPresented: $confirmSignOut, |
| [Vault/VaultSyncStatus.swift:94](../Vault/VaultSyncStatus.swift) | .confirmationDialog("Discard this draft and load the latest version?", isPresented: $confirming) { |
| [Vault/VaultSyncStatus.swift:134](../Vault/VaultSyncStatus.swift) | .confirmationDialog("Discard this draft from this device? The server entry will stay unchanged.", isPresented: Binding(get: { discarding != nil }, set: { if !$0 { discarding = nil } })) { |
| [Vault/VaultSyncStatus.swift:137](../Vault/VaultSyncStatus.swift) | .confirmationDialog("Keep both versions as separate entries?", isPresented: Binding(get: { copying != nil }, set: { if !$0 { copying = nil } })) { |
| [AutoFill/PasswordSaveView.swift:107](../AutoFill/PasswordSaveView.swift) | .confirmationDialog("Update \(selected?.name ?? "this login")?", isPresented: Binding( |

## Coverage boundaries

Mac and extension surfaces render in the Mac Studio. iOS surfaces render in VaultStudioMobile on iPhone or iPad. Native dialogs are listed above; they are not replayed against an account.

Extension previews load actual bundled HTML/CSS/JavaScript in ephemeral WebKit storage with an in-memory Chrome API adapter. Transport, DOM injection, permissions and focus still need browser acceptance.

Attachment previews cover public text and unavailable content. The scanner fixture covers the unavailable-camera fallback. Conflict review covers differences and an unavailable comparison. These are layout fixtures, not proof of file decryption, camera operation, authentication or write recovery.
