"""Signed target policy shared by the release and provisioning checks."""

GROUPS = "com.apple.security.application-groups"
SANDBOX = "com.apple.security.app-sandbox"
KEYCHAIN = "keychain-access-groups"
AUTOFILL = "com.apple.developer.authentication-services.autofill-credential-provider"
APP_GROUP = "group.com.nckrtl.vault"
CONNECTED_SERVICE = APP_GROUP + ".connected-apps"
TEMPORARY_EXCEPTION = "com.apple.security.temporary-exception."
SHARED_KEYCHAIN = "9SVJ4SYB9B.com.nckrtl.vault.shared"
MAC_KEYCHAIN = "9SVJ4SYB9B.com.nckrtl.vault.mac"
BRIDGE = "com.nckrtl.vault.chrome-bridge"
BRIDGE_PATH = "Contents/Helpers/VaultChromeBridge"

# Bind the signing identifier to its role. A renamed extension cannot claim
# the standalone bridge's exception to sandboxing and App Groups.
BUNDLES = {
    "mac": {
        "Vault": "com.nckrtl.vault.mac",
        "VaultMacAutoFill": "com.nckrtl.vault.mac.autofill",
        "VaultSafariMac": "com.nckrtl.vault.mac.safari",
    },
    "ios": {
        "Vault": "com.nckrtl.vault",
        "VaultAutoFill": "com.nckrtl.vault.autofill",
        "VaultSafari": "com.nckrtl.vault.safari",
    },
}

REQUIRED = {
    "com.nckrtl.vault.mac": {SANDBOX: True, KEYCHAIN: [MAC_KEYCHAIN, SHARED_KEYCHAIN], AUTOFILL: True},
    "com.nckrtl.vault.mac.autofill": {SANDBOX: True, KEYCHAIN: [SHARED_KEYCHAIN], AUTOFILL: True},
    "com.nckrtl.vault.mac.safari": {SANDBOX: True},
    "com.nckrtl.vault": {KEYCHAIN: [SHARED_KEYCHAIN], AUTOFILL: True},
    "com.nckrtl.vault.autofill": {KEYCHAIN: [SHARED_KEYCHAIN], AUTOFILL: True},
    "com.nckrtl.vault.safari": {KEYCHAIN: [SHARED_KEYCHAIN]},
}


TEAM = "9SVJ4SYB9B"
NETWORK = "com.apple.security.network.client"
READ_FILE = "com.apple.security.files.user-selected.read-only"
RUNTIME_EXCEPTIONS = {
    "com.apple.security.cs." + flag for flag in (
        "allow-jit", "allow-unsigned-executable-memory", "allow-dyld-environment-variables",
        "disable-library-validation", "disable-executable-page-protection", "debugger",
    )
}

# Xcode can add entitlements during signing. Pin their values even
# when the source plist omits them. No other optional privileges are allowed.
ALLOWED = {
    "com.nckrtl.vault.mac": {NETWORK: True, READ_FILE: True},
    "com.nckrtl.vault.mac.autofill": {NETWORK: True},
    "com.nckrtl.vault.mac.safari": {NETWORK: True},
    "com.nckrtl.vault": {},
    "com.nckrtl.vault.autofill": {},
    "com.nckrtl.vault.safari": {},
    BRIDGE: {"com.apple.application-identifier": TEAM + "." + BRIDGE},
}
for bundle, required in REQUIRED.items():
    mac = bundle in BUNDLES["mac"].values()
    app_id = "com.apple.application-identifier" if mac else "application-identifier"
    ALLOWED[bundle]["com.apple.security.get-task-allow" if mac else "get-task-allow"] = False
    ALLOWED[bundle].update({**required, GROUPS: [APP_GROUP], app_id: TEAM + "." + bundle,
                            "com.apple.developer.team-identifier": TEAM})


def launch_agent_errors(plist):
    # No extra service names, environment, arguments, or substitute executable.
    if plist != {
        "Label": CONNECTED_SERVICE,
        "BundleProgram": "Contents/MacOS/Vault",
        "ProgramArguments": ["Vault", "--connected-apps-agent"],
        "MachServices": {CONNECTED_SERVICE: True},
    } or plist["MachServices"][CONNECTED_SERVICE] is not True:
        return ["unexpected Connected Apps LaunchAgent configuration"]
    return []


def executable_ids(platform):
    contents = "Contents/" if platform == "mac" else ""
    binaries = "Contents/MacOS/" if platform == "mac" else ""
    targets = {BRIDGE_PATH: BRIDGE} if platform == "mac" else {}
    for name, identifier in BUNDLES[platform].items():
        bundle = "" if name == "Vault" else f"{contents}PlugIns/{name}.appex/"
        targets[bundle + binaries + name] = identifier
    return targets


def signed_group_errors(entitlements):
    if entitlements.get(GROUPS) != [APP_GROUP]:
        return [f"signed App Groups must be exactly [{APP_GROUP}]"]
    return []


def entitlement_errors(identifier, entitlements):
    if identifier == BRIDGE:
        # codesign may add the helper's own identifier. No vault access.
        allowed = ALLOWED[BRIDGE]
        return [f"forbidden Chrome bridge entitlement {key}" for key, value in entitlements.items()
                if key not in allowed or allowed[key] != value]
    if identifier not in REQUIRED:
        return ["unknown Vault bundle identifier"]
    errors = signed_group_errors(entitlements)
    for key, value in entitlements.items():
        if key == "beta-reports-active" and identifier in BUNDLES["ios"].values() and type(value) is bool:
            continue
        if key in RUNTIME_EXCEPTIONS or key not in ALLOWED[identifier]:
            errors.append(f"forbidden entitlement {key}")
        elif key not in REQUIRED[identifier] and key != GROUPS:
            expected = ALLOWED[identifier][key]
            if type(value) is not type(expected) or value != expected:
                errors.append(f"unexpected value for {key}")
    for key, expected in REQUIRED[identifier].items():
        actual = entitlements.get(key)
        if key == KEYCHAIN:
            if (not isinstance(actual, list) or not all(isinstance(g, str) for g in actual)
                    or sorted(actual) != sorted(expected)):
                errors.append(f"expected {key} {expected}")
        elif actual is not True:
            errors.append(f"required entitlement {key} must be true")
    return errors
