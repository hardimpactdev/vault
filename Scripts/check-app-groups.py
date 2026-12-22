#!/usr/bin/env python3
"""Read-only check of App Group authorization in an app and its extensions."""
import argparse
import plistlib
import subprocess
import sys
from pathlib import Path

from release_policy import BRIDGE, BUNDLES, GROUPS, entitlement_errors, signed_group_errors


def group_errors(entitlements, profile, identifier=None):
    errors = (entitlement_errors(identifier, entitlements) if identifier is not None
              else signed_group_errors(entitlements))
    if errors or identifier == BRIDGE:
        return errors
    if profile is None:
        return ["missing embedded provisioning profile for App Groups"]
    allowed = profile.get("Entitlements", {}).get(GROUPS, [])
    if not isinstance(allowed, list):
        return ["invalid provisioned App Group list"]
    return [f"provisioning profile does not authorize App Group {group}"
            for group in entitlements[GROUPS] if group not in allowed]


def read_plist(command):
    result = subprocess.run(command, capture_output=True, check=True)
    return plistlib.loads(result.stdout)


def verify(app):
    failures = []
    platform = "mac" if (app / "Contents").is_dir() else "ios"
    bundles = [app] + sorted(app.rglob("*.appex"))
    for bundle in bundles:
        label = bundle.name if bundle == app else str(bundle.relative_to(app))
        try:
            root = bundle / "Contents" if platform == "mac" else bundle
            identifier = plistlib.loads((root / "Info.plist").read_bytes())["CFBundleIdentifier"]
            role = "Vault" if bundle == app else bundle.stem
            if identifier != BUNDLES[platform].get(role) or (bundle != app and role == "Vault"):
                failures.append(f"{label}: unexpected bundle identifier or target")
                continue
            entitlements = read_plist(["/usr/bin/codesign", "-d", "--entitlements", ":-", str(bundle)])
            profile_path = root / ("embedded.provisionprofile" if platform == "mac" else "embedded.mobileprovision")
            profile = (read_plist(["/usr/bin/security", "cms", "-D", "-i", str(profile_path)])
                       if profile_path.is_file() else None)
            failures.extend(f"{label}: {error}" for error in group_errors(entitlements, profile, identifier))
        except (subprocess.CalledProcessError, OSError, ValueError, TypeError, AttributeError,
                KeyError, plistlib.InvalidFileException):
            failures.append(f"{label}: could not inspect signed entitlements or provisioning profile")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    args = parser.parse_args()
    if not args.app.is_dir() or args.app.suffix != ".app":
        parser.error("provide an existing .app bundle")
    failures = verify(args.app)
    if failures:
        for failure in failures:
            print(failure, file=sys.stderr)
        print("Keep the existing installation and vault data. Correct App Group provisioning and rebuild in the VM.", file=sys.stderr)
        return 1
    print("Embedded profiles authorize the signed App Groups in the app and extensions.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
