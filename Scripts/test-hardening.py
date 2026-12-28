"""Public fixtures for the release, SDK, signing and privacy guards."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("check_release", ROOT / "Scripts/check-release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


# Independently model the products from project.yml with the checked-in
# Release entitlements, including Xcode's expansion of the team prefix.
PRODUCTS = {
    "mac": {
        "Vault": ("com.nckrtl.vault.mac", "VaultMac"),
        "VaultMacAutoFill": ("com.nckrtl.vault.mac.autofill", "MacAutoFill"),
        "VaultSafariMac": ("com.nckrtl.vault.mac.safari", "VaultSafariMac"),
        "VaultChromeBridge": ("com.nckrtl.vault.chrome-bridge", None),
    },
    "ios": {
        "Vault": ("com.nckrtl.vault", "Vault"),
        "VaultAutoFill": ("com.nckrtl.vault.autofill", "AutoFill"),
        "VaultSafari": ("com.nckrtl.vault.safari", "VaultSafari"),
    },
}


def signed_values(platform, name):
    identifier, source = PRODUCTS[platform][name]
    if source is None:
        return {"com.apple.application-identifier": "9SVJ4SYB9B." + identifier}
    data = (ROOT / f"Configuration/{source}.entitlements").read_bytes()
    return plistlib.loads(data.replace(b"$(AppIdentifierPrefix)", b"9SVJ4SYB9B."))


class HardeningTests(unittest.TestCase):
    def check_fixture(self, signer, *args, platform="mac", target="Vault", entitlements=None,
                      runtime=True, marker=b"", identifier=None, mutate=None):
        """Exercise the CLI and binary scan. Supply only the Apple tools' output."""
        def sign(command, **kwargs):
            if "--verify" in command:
                return subprocess.CompletedProcess(command, 0)
            name = command[-1].name
            flags = "0x10000(runtime)" if runtime or name != target else "0x0(none)"
            bundle_id = identifier if name == target and identifier else PRODUCTS[platform][name][0]
            values = entitlements if name == target and entitlements is not None else signed_values(platform, name)
            details = (f"Identifier={bundle_id}\nCodeDirectory v=20500 flags={flags}\n"
                       f"Authority={signer}: Example\nAuthority=Apple Root CA")
            return subprocess.CompletedProcess(command, 0, plistlib.dumps(values), details.encode())

        output = io.StringIO()
        with tempfile.TemporaryDirectory() as work:
            app = Path(work) / "Vault.app"
            if platform == "mac":
                agents = app / "Contents/Library/LaunchAgents"
                agents.mkdir(parents=True)
                shutil.copy(ROOT / "Configuration/group.com.nckrtl.vault.connected-apps.plist", agents)
            for name in PRODUCTS[platform]:
                directory = app / "Contents" if platform == "mac" else app
                if name == "VaultChromeBridge":
                    directory /= "Helpers"
                else:
                    if name != "Vault":
                        directory = directory / "PlugIns" / (name + ".appex")
                        if platform == "mac":
                            directory /= "Contents"
                    resources = directory / "Resources" if platform == "mac" else directory
                    resources.mkdir(parents=True, exist_ok=True)
                    for document in ("LICENSE", "THIRD_PARTY_NOTICES.md", "GPL-SOURCE-OFFER.md"):
                        shutil.copy(ROOT / document, resources)
                    manifest = resources / "PrivacyInfo.xcprivacy"
                    shutil.copy(ROOT / "Configuration/PrivacyInfo.xcprivacy", manifest)
                    info = directory / "Info.plist"
                    info.write_bytes(plistlib.dumps({"CFBundleShortVersionString": "0.36.6", "CFBundleVersion": "139"}))
                    if mutate and name == target:
                        mutate(manifest, info)
                    if platform == "mac":
                        directory /= "MacOS"
                directory.mkdir(parents=True, exist_ok=True)
                (directory / name).write_bytes(bytes.fromhex("cffaedfe") + (marker if target == name else b""))
            with patch.object(subprocess, "run", side_effect=sign), \
                 patch.object(subprocess, "check_output",
                              side_effect=["Mach-O 64-bit executable", "arm64"] * len(PRODUCTS[platform])), \
                 contextlib.redirect_stdout(output):
                release.main([*args, platform, str(app)])
        return output.getvalue()

    def test_bundled_license_documents_must_match_source(self):
        for platform, targets in PRODUCTS.items():
            for target in targets.keys() - {"VaultChromeBridge"}:
                for name in ("LICENSE", "THIRD_PARTY_NOTICES.md", "GPL-SOURCE-OFFER.md"):
                    with self.subTest(platform=platform, target=target, file=name), \
                            self.assertRaisesRegex(SystemExit, name):
                        self.check_fixture("Apple Development", "--internal-dev", platform=platform, target=target,
                                           mutate=lambda privacy, info: (privacy.parent / name).unlink())
        for corrupt in (lambda path: path.write_text("stale"),
                        lambda path: (path.unlink(), path.symlink_to(ROOT / path.name))):
            with self.assertRaisesRegex(SystemExit, "LICENSE"):
                self.check_fixture("Developer ID Application", mutate=lambda p, i: corrupt(p.parent / "LICENSE"))

    def test_chrome_store_package(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            scripts = root / "Scripts"
            scripts.mkdir()
            for script in ("build-release.sh", "package-chrome.py"):
                shutil.copy(ROOT / "Scripts" / script, scripts)
            docs = {"LICENSE", "THIRD_PARTY_NOTICES.md", "GPL-SOURCE-OFFER.md"}
            for name in docs:
                shutil.copy(ROOT / name, root)
            source = root / "ChromeExtension"
            shutil.copytree(ROOT / source.name, source)
            (source / "scratch.js").write_text("unused")
            (source / ".DS_Store").touch()
            (root / "Tests").symlink_to(ROOT / "Tests")
            command = [scripts / "build-release.sh", "chrome"]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout[-800:])
            manifest = json.loads((source / "manifest.json").read_text())
            archive = root / "dist" / f"vault-chrome-extension-{manifest['version']}.zip"
            self.assertEqual(Path(str(archive) + ".sha256").read_text(),
                             f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
            with zipfile.ZipFile(archive) as bundle:
                expected = {p.name for p in (ROOT / source.name).iterdir()
                            if p.suffix in {".js", ".html", ".png"}} | {"manifest.json"}
                self.assertEqual(set(bundle.namelist()), expected | docs)
                for name in expected | docs:
                    self.assertEqual(bundle.read(name), ((root if name in docs else source) / name).read_bytes())
            for name in ("icon-16.png", "picker.html", "frame.js", "diagnostics.js"):
                path = source / name
                path.rename(root / name)
                failed = subprocess.run([sys.executable, scripts / "package-chrome.py"], capture_output=True)
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn(name.encode(), failed.stderr)
                (root / name).rename(path)
            manifest["version"] = "../invalid"
            (source / "manifest.json").write_text(json.dumps(manifest))
            self.assertNotEqual(subprocess.run([sys.executable, scripts / "package-chrome.py"],
                                               capture_output=True).returncode, 0)

    def test_notary_arguments_fail_before_build_or_upload(self):
        with tempfile.TemporaryDirectory() as work:
            scripts = Path(work) / "Scripts"
            scripts.mkdir()
            runner = scripts / "build-release.sh"
            shutil.copy(ROOT / "Scripts" / runner.name, runner)
            fetch = scripts / "fetch-bitwarden-sdk.sh"
            fetch.write_text("#!/bin/sh\nexit 42\n")
            fetch.chmod(0o755)
            profile = ["--notary-profile", "fixture profile"]
            key = ["--asc-key-path", str(runner), "--asc-key-id", "AB12CD34EF",
                   "--asc-issuer", "01234567-89ab-cdef-0123-456789abcdef"]
            env = {"PATH": os.environ["PATH"]}

            def run(args):
                return subprocess.run([runner, *args], env=env, capture_output=True).returncode

            for args in (["mac", "--notarize"], ["ios", "--notarize", *profile],
                         ["chrome", "--notarize", *profile], ["mac", *profile], ["mac", *key],
                         ["--internal-dev", "mac", "--notarize", *profile],
                         ["mac", "--notarize", *profile, *key], ["mac", "--notarize", *profile[:1]],
                         ["mac", "--notarize", *key[:-2]], ["mac", "--notarize", *key[:-1], "invalid"],
                         ["mac", "--notarize", *key[:1], "/no/such/file", *key[2:]]):
                with self.subTest(args=args):
                    self.assertEqual(run(args), 2)
            for args in (profile, key):
                self.assertEqual(run(["mac", "--notarize", *args]), 42)
            env.update(ASC_KEY_PATH=key[1], ASC_KEY_ID=key[3], ASC_ISSUER=key[5])
            self.assertEqual(run(["mac", "--notarize"]), 42)

    def test_notary_flow_delivers_only_a_rechecked_stapled_zip(self):
        # Use real ditto and checksums, with stand-ins for Xcode, Apple and signing.
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            scripts = root / "Scripts"
            scripts.mkdir()
            runner = scripts / "build-release.sh"
            shutil.copy(ROOT / "Scripts" / runner.name, runner)

            def stub(name, body):
                command = scripts / name
                command.write_text("#!/bin/bash\nset -eu\n" + body + "\n")
                command.chmod(0o755)

            for name in ("fetch-bitwarden-sdk.sh", "build-bitwarden-sdk.sh", "unlock-signing.sh",
                         "test-vm.sh", "xcodegen", "vm-build-cleanup.sh"):
                stub(name, "vm_build_cleanup() { :; }")
            stub("git", 'if [[ "$*" == *rev-parse* ]]; then echo fixture; fi')
            stub("xcodebuild", """
if [[ $1 == -exportArchive ]]; then
    mkdir -p "$5/Vault.app"
    touch "$5/Vault.app/original"
fi""")
            stub("xcrun", """
case "$1 $2" in
    "notarytool submit")
        [[ "$*" == *"--keychain-profile fixture --wait --output-format json" ]]
        printf '{"id":"12345678-1234-1234-1234-123456789abc","status":"%s"}' "$STATUS"
        [[ "$STATUS" == Accepted ]] ;;
    "notarytool log") echo '{}' ;;
    "stapler staple") touch "$3/ticket" ;;
    "stapler validate") test -f "$3/ticket" ;;
    *) exit 1 ;;
esac""")
            stub("spctl", 'test -f "$5/ticket"')
            (scripts / "check-release.py").write_text("""
from pathlib import Path
import sys
app = Path(sys.argv[-1])
assert (app / 'original').is_file()
print('stapled' if (app / 'ticket').is_file() else 'original')
""")
            (scripts / "check-app-groups.py").write_text("print('checked')\n")
            command = [runner, "mac", "--notarize", "--notary-profile", "fixture"]
            env = dict(PATH=str(scripts) + os.pathsep + os.environ["PATH"], STATUS="Invalid")
            rejection = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertIn("Apple rejected", rejection.stderr)
            self.assertFalse(list(root.rglob("Vault.zip")))
            self.assertEqual(len(list(root.rglob("notarization.json"))), 1)
            env["STATUS"] = "Accepted"
            success = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertEqual(success.returncode, 0, success.stderr)
            archive, = root.rglob("Vault.zip")
            out = archive.parent
            self.assertEqual((out / "pre-signing.log").read_text(), "original\n")
            self.assertEqual((out / "signing.log").read_text(), "stapled\n")
            self.assertEqual(json.loads((out / "notarization.json").read_text()), {})
            self.assertEqual((out / "Vault.zip.sha256").read_text(),
                             f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  Vault.zip\n")

    def test_privacy_manifest_required_in_each_app_and_extension(self):
        for platform, targets in PRODUCTS.items():
            for target in targets.keys() - {"VaultChromeBridge"}:
                with self.subTest(target=target), self.assertRaisesRegex(SystemExit, "PrivacyInfo.xcprivacy"):
                    self.check_fixture("Apple Development", "--internal-dev", platform=platform, target=target,
                                       mutate=lambda manifest, info: manifest.unlink())

    def test_privacy_manifest_enforces_reasons_and_no_tracking(self):
        for key, value in [("NSPrivacyTracking", True), ("NSPrivacyTrackingDomains", ["example.org"]),
                           ("NSPrivacyCollectedDataTypes", [{}]), ("NSPrivacyAccessedAPITypes", ["malformed"])]:
            def change(manifest, info):
                data = plistlib.loads(manifest.read_bytes())
                data[key] = value
                manifest.write_bytes(plistlib.dumps(data))
            with self.assertRaisesRegex(SystemExit, "PrivacyInfo.xcprivacy"):
                self.check_fixture("Apple Distribution", platform="ios", target="VaultSafari", mutate=change)
        for reason in ("CA92.1", "1C8F.1", "C617.1"):
            def omit_reason(manifest, info):
                data = plistlib.loads(manifest.read_bytes())
                for entry in data["NSPrivacyAccessedAPITypes"]:
                    reasons = entry["NSPrivacyAccessedAPITypeReasons"]
                    if reason in reasons:
                        reasons.remove(reason)
                manifest.write_bytes(plistlib.dumps(data))
            with self.assertRaisesRegex(SystemExit, "PrivacyInfo.xcprivacy"):
                self.check_fixture("Apple Development", "--internal-dev", target="VaultMacAutoFill", mutate=omit_reason)

    def test_extension_versions_must_match_parent(self):
        for platform, targets in PRODUCTS.items():
            for target in targets.keys() - {"Vault", "VaultChromeBridge"}:
                for key in ("CFBundleShortVersionString", "CFBundleVersion"):
                    def mismatch(manifest, info):
                        data = plistlib.loads(info.read_bytes())
                        data[key] = "0.29.0" if key == "CFBundleShortVersionString" else "138"
                        info.write_bytes(plistlib.dumps(data))
                    with self.subTest(target=target, key=key), self.assertRaisesRegex(SystemExit, key):
                        self.check_fixture("Apple Development", "--internal-dev", platform=platform,
                                           target=target, mutate=mismatch)

    def test_vm_requires_owned_simulators_and_separates_runs(self):
        with tempfile.TemporaryDirectory() as work:
            scripts = Path(work) / "Scripts"
            scripts.mkdir()
            runner = scripts / "test-vm.sh"
            shutil.copy(ROOT / "Scripts/test-vm.sh", runner)
            # End the fixture after setup, before signing or running nested tests.
            (scripts / "vm-build-cleanup.sh").write_text("exit 0\n")
            env = {"PATH": os.environ["PATH"]}
            for name in ("VAULT_PHONE_SIMULATOR", "VAULT_IPAD_SIMULATOR"):
                result = subprocess.run([runner], env=env, text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)
                env[name] = "ABC"
            xcrun = scripts / "xcrun"
            # Names deliberately suggest the wrong family. Only the type is authoritative.
            devices = {"devices": {"runtime-ios-27": [
                {"udid": udid, "isAvailable": available, "name": label,
                 "deviceTypeIdentifier": "com.apple.CoreSimulator.SimDeviceType." + family}
                for udid, family, label, available in [("ABC", "iPhone-18-Pro", "pad", True),
                                                       ("DEF", "iPad-Pro", "phone", True),
                                                       ("GHI", "iPad-Pro", "offline", False)]]}}
            xcrun.write_text('#!/bin/sh\n[ "$*" = "simctl list devices -j" ] || exit 1\n'
                             "cat <<'EOF'\n" + json.dumps(devices) + "\nEOF\n")
            xcrun.chmod(0o755)
            env["PATH"] = str(scripts) + os.pathsep + env["PATH"]
            for phone, tablet, reason in [("ABC", "abc", "distinct"), ("DEF", "ABC", "iPhone"),
                                          ("ABC", "GHI", "available iPad"), ("ABC", "missing", "available iPad")]:
                env.update(VAULT_PHONE_SIMULATOR=phone, VAULT_IPAD_SIMULATOR=tablet)
                result = subprocess.run([runner], env=env, text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)
            env.update(VAULT_PHONE_SIMULATOR="ABC", VAULT_IPAD_SIMULATOR="DEF")
            for _ in range(2):
                subprocess.run([runner], env=env, check=True, capture_output=True)
            runs = list(Path(work).glob(".build-vm-evidence/run.*"))
            self.assertEqual(len(runs), 2)
            for run in runs:
                evidence = (run / "simulators.txt").read_text()
                self.assertIn("iPhone: pad (ABC) — runtime-ios-27", evidence)
                self.assertIn("iPad: phone (DEF) — runtime-ios-27", evidence)

    def test_public_mac_preflight_checks_the_pinned_sdk_against_the_project(self):
        # Exercise the actual pinned archive. Change only the fixture's declared
        # minimum. Stop at the first git query, before signing or nested tests.
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            scripts = root / "Scripts"
            scripts.mkdir()
            for name in ("build-release.sh", "build-bitwarden-sdk.sh", "sdk-build-paths.sh",
                         "fetch-bitwarden-sdk.sh"):
                (scripts / name).symlink_to(ROOT / "Scripts" / name)
            (root / "Vendor").symlink_to(ROOT / "Vendor")
            (scripts / "vm-build-cleanup.sh").write_text("")
            git = scripts / "git"
            git.write_text("#!/bin/sh\nexit 42\n")
            git.chmod(0o755)
            env = dict(os.environ, PATH=str(scripts) + os.pathsep + os.environ["PATH"])

            def preflight(version, *args):
                (root / "project.yml").write_text(
                    f'name: Fixture\noptions:\n  deploymentTarget:\n    macOS: "{version}"\ntargets: {{}}\n')
                return subprocess.run([scripts / "build-release.sh", *args, "mac"], env=env,
                                      capture_output=True, text=True)

            shutil.copy(ROOT / "project.yml", root / "project.yml")
            compatible = subprocess.run([scripts / "build-release.sh", "mac"], env=env,
                                        capture_output=True, text=True)
            self.assertEqual(compatible.returncode, 42, compatible.stderr)
            self.assertIn("Verified 757 SDK objects for macOS 27.0", compatible.stdout)
            internal = preflight("26.0", "--internal-dev")
            self.assertEqual(internal.returncode, 42, internal.stderr)
            self.assertIn("Skipping the public macOS SDK", internal.stdout)

            # A single incompatible object in an otherwise compatible archive must fail.
            xcrun = scripts / "xcrun"
            xcrun.write_text("""#!/bin/sh
case "$1" in
ar) printf 'first.o\\nsecond.o\\n' ;;
otool) for version in 27.0 28.0; do
    name=first; [ "$version" = 27.0 ] || name=second
    printf '%s(%s.o):\\nLoad command 0\\n cmd LC_BUILD_VERSION\\n platform MACOS\\n minos %s\\n' "$3" "$name" "$version"
done ;;
*) exec /usr/bin/xcrun "$@" ;;
esac
""")
            xcrun.chmod(0o755)
            rejected = preflight("27.0")
            self.assertEqual(rejected.returncode, 1, rejected.stderr)
            self.assertIn("1 SDK objects exceed macOS 27.0", rejected.stderr)
            self.assertIn("second.o requires macOS 28.0", rejected.stderr)

    def test_release_refuses_test_host_detection(self):
        for marker in ["XCTestConfigurationFilePath", "XCTestBundlePath", "XCTestSessionIdentifier", "XCTestCase"]:
            with self.assertRaisesRegex(SystemExit, "DEBUG-only marker"):
                self.check_fixture("Apple Development", "--internal-dev", marker=marker.encode("utf-16le"))

    def test_public_signing_is_the_default(self):
        for signer in ["Developer ID Application", "Apple Distribution"]:
            self.assertIn("public distribution signing", self.check_fixture(signer))
        self.assertIn("public distribution signing",
                      self.check_fixture("Apple Distribution", platform="ios", runtime=False))
        for platform in ["mac", "ios"]:
            with self.assertRaisesRegex(SystemExit, "public release requires distribution signing"):
                self.check_fixture("Apple Development", platform=platform)
        with patch.dict(os.environ, {"VAULT_PUBLIC_RELEASE": "0"}):
            with self.assertRaisesRegex(SystemExit, "REJECTED for public distribution"):
                self.check_fixture("Apple Development")
        for args in [(), ("--internal-dev",)]:
            with self.assertRaisesRegex(SystemExit, "REJECTED"):
                self.check_fixture("Unknown\nAuthority=Apple Distribution", *args)
            for details in ["", "Signature=adhoc"]:
                self.assertTrue(release.violations({}, details, "mac", False, internal_dev=bool(args)))

    def test_ios_distribution_entitlements(self):
        for target in PRODUCTS["ios"]:
            exported = {**signed_values("ios", target), "beta-reports-active": True, "get-task-allow": False}
            self.check_fixture("Apple Distribution", platform="ios", target=target, entitlements=exported)
            for key, value in [("get-task-allow", True), ("get-task-allow", 0), ("get-task-allow", "false"),
                               ("beta-reports-active", 1), ("beta-reports-active", "true")]:
                with self.subTest(target=target, key=key, value=value), self.assertRaisesRegex(SystemExit, key):
                    self.check_fixture("Apple Distribution", platform="ios", target=target,
                                       entitlements={**exported, key: value})

    def test_mac_distribution_entitlements(self):
        key = "com.apple.security.get-task-allow"
        exported = {**signed_values("mac", "Vault"), key: False}
        self.check_fixture("Developer ID Application", entitlements=exported)
        for value in [True, 0, "false"]:
            with self.assertRaisesRegex(SystemExit, key):
                self.check_fixture("Developer ID Application", entitlements={**exported, key: value})
        with self.assertRaisesRegex(SystemExit, "beta-reports-active"):
            self.check_fixture("Developer ID Application", entitlements={**exported, "beta-reports-active": True})

    def test_internal_dev_is_explicit_and_labelled(self):
        status = self.check_fixture("Apple Development", "--internal-dev")
        self.assertIn("internal-dev only", status)
        self.assertIn("NOT approved for public distribution", status)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as failure:
            self.check_fixture("Apple Development", "--internal")
        self.assertEqual(failure.exception.code, 2)

    def test_both_modes_enforce_release_policy(self):
        for signer, args in [("Developer ID Application", ()), ("Apple Development", ("--internal-dev",))]:
            with self.assertRaisesRegex(SystemExit, "com.apple.security.get-task-allow"):
                self.check_fixture(signer, *args, entitlements={
                    **signed_values("mac", "Vault"), "com.apple.security.get-task-allow": True})
            for key in ["get-task-allow",
                        "com.apple.security.temporary-exception.files.home-relative-path.read-only",
                        "com.apple.security.temporary-exception.mach-lookup.global-name",
                        "com.apple.security.temporary-exception.mach-register.global-name"]:
                for value in [True, False]:
                    with self.subTest(signer=signer, key=key, value=value):
                        with self.assertRaisesRegex(SystemExit, "forbidden entitlement"):
                            self.check_fixture(signer, *args, entitlements={key: value})
            with self.assertRaisesRegex(SystemExit, "missing Hardened Runtime"):
                self.check_fixture(signer, *args, runtime=False)
            for marker in release.DEBUG_MARKERS:
                with self.assertRaisesRegex(SystemExit, "DEBUG-only marker"):
                    self.check_fixture(signer, *args, marker=marker.encode())

    def test_every_role_rejects_extra_privileges_and_runtime_exceptions(self):
        for platform, targets in PRODUCTS.items():
            for target in targets:
                keys = ["com.apple.security.network.server"]
                if target == "VaultSafariMac":
                    keys.append("keychain-access-groups")
                keys.extend("com.apple.security.cs." + flag for flag in (
                    "allow-jit", "allow-unsigned-executable-memory", "allow-dyld-environment-variables",
                    "disable-library-validation", "disable-executable-page-protection", "debugger"))
                for key in keys:
                    bad = {**signed_values(platform, target), key: True}
                    for args in [(), ("--internal-dev",)]:
                        with self.subTest(target=target, key=key, args=args):
                            with self.assertRaisesRegex(SystemExit, "forbidden .*entitlement " + key):
                                self.check_fixture("Apple Distribution", *args, platform=platform,
                                                   target=target, entitlements=bad)

    def test_required_entitlements_on_apps_and_extensions(self):
        for platform, targets in PRODUCTS.items():
            for target in targets:
                if target == "VaultChromeBridge":
                    continue
                values = signed_values(platform, target)
                required = ["com.apple.security.application-groups"]
                if platform == "mac":
                    required.append("com.apple.security.app-sandbox")
                if target != "VaultSafariMac":
                    required.append("keychain-access-groups")
                if "Safari" not in target:
                    required.append("com.apple.developer.authentication-services.autofill-credential-provider")
                for key in required:
                    bad_values = [None, False, 1] if values[key] is True else [None, [], ["*"], values[key] + ["extra"]]
                    for bad in bad_values:
                        invalid = values.copy()
                        if bad is None:
                            del invalid[key]
                        else:
                            invalid[key] = bad
                        for args in [(), ("--internal-dev",)]:
                            with self.subTest(target=target, platform=platform, key=key, bad=bad, args=args):
                                with self.assertRaisesRegex(SystemExit, "App Groups|keychain-access-groups|must be true"):
                                    self.check_fixture("Apple Distribution", *args, platform=platform,
                                                       target=target, entitlements=invalid)
        with self.assertRaisesRegex(SystemExit, "keychain-access-groups"):
            self.check_fixture("Developer ID Application", entitlements={
                **signed_values("mac", "Vault"), "keychain-access-groups": ["9SVJ4SYB9B.com.nckrtl.vault.shared"]})

    def test_unsandboxed_bridge_exception_is_bound_to_the_helper(self):
        self.check_fixture("Apple Distribution", target="VaultChromeBridge", entitlements={})
        for forbidden in ["com.apple.security.application-groups", "keychain-access-groups", "get-task-allow"]:
            with self.assertRaisesRegex(SystemExit, "forbidden Chrome bridge entitlement"):
                self.check_fixture("Apple Distribution", target="VaultChromeBridge", entitlements={forbidden: ["unexpected"]})
        with self.assertRaisesRegex(SystemExit, "missing Hardened Runtime"):
            self.check_fixture("Apple Distribution", target="VaultChromeBridge", runtime=False)
        for identifier in ["com.nckrtl.vault.chrome-bridge", "unknown", "com.nckrtl.vault.mac.safari"]:
            with self.assertRaisesRegex(SystemExit, "unexpected executable signing identifier"):
                self.check_fixture("Apple Distribution", target="VaultMacAutoFill", identifier=identifier, entitlements={})

    def test_release_checks_every_slice_and_requires_an_executable(self):
        with tempfile.TemporaryDirectory() as work:
            app = Path(work) / "Vault.app"
            (app / "Contents").mkdir(parents=True)
            binary = app / "Contents/Vault"
            binary.write_bytes(bytes.fromhex("cafebabe"))
            valid = b"CodeDirectory v=20500 flags=0x0(none)\nAuthority=Developer ID Application: Example"
            dev = valid.replace(b"Developer ID Application", b"Apple Development")
            slices = [subprocess.CompletedProcess([], 0, b"", details) for details in (valid, dev)]
            with patch.object(subprocess, "run", side_effect=[None, *slices]), \
                 patch.object(subprocess, "check_output", side_effect=["Mach-O library", "arm64 x86_64"]):
                problems = release.verify(app, "mac")
            self.assertIn("Contents/Vault (x86_64): public release requires distribution signing", problems)
            self.assertIn("Contents/MacOS/Vault: missing signed executable", problems)
            for encoding in ("ascii", "utf-16le", "utf-16be"):
                binary.write_bytes(b"fixture" + "dev.hardimpact.conn.dev".encode(encoding))
                self.assertEqual(release.debug_marker(binary), "dev.hardimpact.conn.dev")

    def test_launch_agent_uses_only_the_vault_group_and_sandboxed_executable(self):
        service = "group.com.nckrtl.vault.connected-apps"
        plist = plistlib.loads((ROOT / "Configuration" / (service + ".plist")).read_bytes())
        self.assertEqual(release.launch_agent_errors(plist), [])
        for change in [{"Label": "other"}, {"BundleProgram": "Contents/Helpers/VaultChromeBridge"},
                       {"ProgramArguments": ["Vault"]}, {"EnvironmentVariables": {}},
                       {"MachServices": {service: 1}}, {"MachServices": {service: True, "other": True}}]:
            self.assertTrue(release.launch_agent_errors({**plist, **change}))
        with tempfile.TemporaryDirectory() as work:
            app = Path(work) / "Vault.app"
            (app / "Contents").mkdir(parents=True)
            with patch.object(subprocess, "run"):
                self.assertIn("missing or unexpected Connected Apps LaunchAgent", release.verify(app, "mac"))

    def test_configuration_separation_and_verification_order(self):
        key = "com.apple.security.temporary-exception."
        for suffix in ["", ".Debug"]:
            path = ROOT / f"Configuration/VaultMac{suffix}.entitlements"
            values = plistlib.loads(path.read_bytes())
            self.assertFalse(any(k.startswith(key) for k in values))
            self.assertNotIn(b".electron-runtime/", path.read_bytes())
            self.assertIs(values["com.apple.security.app-sandbox"], True)
            self.assertEqual(values["com.apple.security.application-groups"], ["group.com.nckrtl.vault"])
        for name in ["test-vm", "build-release"]:
            script = (ROOT / f"Scripts/{name}.sh").read_text()
            self.assertLess(script.index("Scripts/fetch-bitwarden-sdk.sh --verify"), script.index("xcodegen generate"))
        self.assertLess(script.index("-exportArchive"), script.index("ditto -x"))
        self.assertLess(script.index("ditto -x"), script.index("checker[@]"))
        self.assertLess(script.index("checker[@]"), script.index("shasum -a 256"))

    def test_modified_missing_extra_and_linked_sdk_files(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            script = directory / "Scripts/fetch-bitwarden-sdk.sh"
            script.parent.mkdir()
            shutil.copy(ROOT / "Scripts" / script.name, script)
            vendor = directory / "Vendor/BitwardenSdk"
            framework = vendor / "BitwardenFFI.xcframework"
            framework.mkdir(parents=True)
            file = framework / "public sample"
            file.write_bytes(b"fixture")
            (vendor / "SHA256SUMS").write_text(hashlib.sha256(file.read_bytes()).hexdigest() +
                                               "  BitwardenFFI.xcframework/public sample\n")
            def verify(success):
                for args in [[], ["--verify"]]:
                    result = subprocess.run([script, *args], capture_output=True)
                    self.assertEqual(result.returncode == 0, success, result.stderr)
            verify(True)
            file.write_bytes(b"changed")
            verify(False)
            file.unlink()
            verify(False)
            file.write_bytes(b"fixture")
            other = framework / "extra"
            other.write_bytes(b"unexpected")
            verify(False)
            other.unlink()
            other.symlink_to(file)
            verify(False)

    def test_signing_helper_receives_password_only_on_stdin(self):
        with tempfile.TemporaryDirectory() as work:
            home = Path(work)
            keychain = home / "Library/Keychains/signing.keychain-db"
            keychain.parent.mkdir(parents=True)
            keychain.touch()
            password = home / ".config/signing/keychain-password"
            password.parent.mkdir(parents=True)
            password.write_text("public-fixture\n")
            for name, body in {
                "hostname": "echo build-vm",
                "security": "exit 1",
                "xcrun": 'printf "%s\\n" "$@" > "$HOME/args"; cat > "$HOME/input"',
            }.items():
                command = home / name
                command.write_text("#!/bin/sh\n" + body + "\n")
                command.chmod(0o755)
            env = dict(os.environ, HOME=work, PATH=work + os.pathsep + os.environ["PATH"])
            result = subprocess.run([ROOT / "Scripts/unlock-signing.sh"], env=env, capture_output=True, check=True)
            self.assertEqual((home / "input").read_bytes(), password.read_bytes())
            self.assertEqual((home / "args").read_text().splitlines(),
                             ["swift", str(ROOT / "Scripts/unlock-signing.swift"), str(keychain)])
            self.assertNotIn(b"public-fixture", result.stdout + result.stderr)

    def test_release_excludes_private_server_and_demo_instrumentation(self):
        for platform, marker in [("ios", "https://vault.example.test"), ("mac", "VAULT_DEMO_SENSOR")]:
            with self.assertRaisesRegex(SystemExit, "DEBUG-only marker"):
                self.check_fixture("Apple Development", "--internal-dev", platform=platform, marker=marker.encode())


if __name__ == "__main__":
    unittest.main()
