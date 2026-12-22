import importlib.util
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("check_app_groups", Path(__file__).with_name("check-app-groups.py"))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

GROUP = "group.com.nckrtl.vault"
SIGNED = {check.GROUPS: [GROUP]}
PROFILE = {"Entitlements": SIGNED}
SANDBOX = "com.apple.security.app-sandbox"
KEYCHAIN = "keychain-access-groups"
AUTOFILL = "com.apple.developer.authentication-services.autofill-credential-provider"
SHARED = "9SVJ4SYB9B.com.nckrtl.vault.shared"
MAC = "9SVJ4SYB9B.com.nckrtl.vault.mac"


class AppGroupProvisioningTests(unittest.TestCase):
    def test_incident_profile_omits_requested_group(self):
        # Public structural fixture. The app ID alone cannot authorize an App Group.
        profile = {"Entitlements": {"com.apple.application-identifier": MAC}}
        self.assertEqual(check.group_errors(SIGNED, profile),
                         [f"provisioning profile does not authorize App Group {GROUP}"])

    def test_matching_profile_keeps_the_existing_group(self):
        self.assertEqual(check.group_errors(SIGNED, PROFILE), [])

    def test_other_group_or_wildcard_does_not_authorize_existing_data(self):
        for allowed in ["group.com.example.other", "*"]:
            self.assertTrue(check.group_errors(SIGNED, {"Entitlements": {check.GROUPS: [allowed]}}))

    def test_missing_profile_fails_closed(self):
        self.assertTrue(check.group_errors(SIGNED, None))

    def test_missing_empty_or_unexpected_groups_fail_even_if_provisioned(self):
        for signed in [{}, {check.GROUPS: []}, {check.GROUPS: GROUP}, {check.GROUPS: ["*"]},
                       {check.GROUPS: [GROUP, GROUP]}, {check.GROUPS: [GROUP, "group.extra"]}]:
            with self.subTest(signed=signed):
                self.assertTrue(check.group_errors(signed, {"Entitlements": signed}))

    def test_required_entitlements_for_each_bundle(self):
        for identifier, required in {
            "com.nckrtl.vault.mac": {SANDBOX: True, KEYCHAIN: [MAC, SHARED], AUTOFILL: True},
            "com.nckrtl.vault.mac.autofill": {SANDBOX: True, KEYCHAIN: [SHARED], AUTOFILL: True},
            "com.nckrtl.vault.mac.safari": {SANDBOX: True},
            "com.nckrtl.vault": {KEYCHAIN: [SHARED], AUTOFILL: True},
            "com.nckrtl.vault.autofill": {KEYCHAIN: [SHARED], AUTOFILL: True},
            "com.nckrtl.vault.safari": {KEYCHAIN: [SHARED]},
        }.items():
            valid = {**required, **SIGNED}
            self.assertEqual(check.group_errors(valid, PROFILE, identifier), [])
            for key in valid:
                with self.subTest(identifier=identifier, key=key):
                    missing = valid.copy()
                    del missing[key]
                    self.assertTrue(check.group_errors(missing, PROFILE, identifier))
                    invalid = {**valid, key: False if valid[key] is True else []}
                    self.assertTrue(check.group_errors(invalid, PROFILE, identifier))
        self.assertTrue(check.group_errors(SIGNED, PROFILE, "unknown"))

    def test_only_the_bridge_can_omit_groups(self):
        bridge = "com.nckrtl.vault.chrome-bridge"
        self.assertEqual(check.group_errors({}, None, bridge), [])
        self.assertTrue(check.group_errors(SIGNED, PROFILE, bridge))
        self.assertTrue(check.group_errors({}, None))

    def test_nested_extension_is_checked_and_never_changed(self):
        with tempfile.TemporaryDirectory() as directory:
            app = Path(directory) / "Vault.app"
            extension = app / "Contents/PlugIns/VaultMacAutoFill.appex"
            for bundle, identifier in [(app, "com.nckrtl.vault.mac"), (extension, "com.nckrtl.vault.mac.autofill")]:
                profile = bundle / "Contents/embedded.provisionprofile"
                profile.parent.mkdir(parents=True, exist_ok=True)
                profile.write_bytes(b"public placeholder")
                (profile.parent / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": identifier}))

            def read(command):
                nested = "VaultMacAutoFill.appex" in command[-1]
                if command[0].endswith("codesign"):
                    return {**SIGNED, SANDBOX: True, KEYCHAIN: [SHARED] if nested else [MAC, SHARED], AUTOFILL: True}
                return {"Entitlements": {} if nested else SIGNED}

            with patch.object(check, "read_plist", side_effect=read):
                failures = check.verify(app)
            self.assertEqual(len(failures), 1)
            self.assertIn("VaultMacAutoFill.appex", failures[0])
            self.assertIn("does not authorize", failures[0])
            for profile in app.rglob("embedded.provisionprofile"):
                self.assertEqual(profile.read_bytes(), b"public placeholder")

    def test_unreadable_signature_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            app = Path(directory) / "Vault.app"
            app.mkdir()
            (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.nckrtl.vault"}))
            with patch.object(check, "read_plist", side_effect=ValueError):
                self.assertTrue(check.verify(app))


if __name__ == "__main__":
    unittest.main()
