#!/usr/bin/env python3
"""Compare a candidate's public signing metadata with the working installation."""
import argparse
import difflib
import json
import plistlib
import subprocess
from pathlib import Path


# Build number and toolchain stamps. A build on a Mac with a newer Xcode changes the Xcode and SDK
# names and versions too. They carry no signing, entitlement, keychain or profile meaning: those
# stay compared exactly below.
ALLOWED_INFO_CHANGES = {
    "CFBundleShortVersionString", "CFBundleVersion", "BuildMachineOSBuild",
    "DTSDKBuild", "DTPlatformBuild", "DTXcodeBuild",
    "DTSDKName", "DTPlatformVersion", "DTXcode",
}
TEAM_PREFIX = "9SVJ4SYB9B."


def output(*command):
    return subprocess.run(command, capture_output=True, check=True)


def entitlements(bundle):
    return plistlib.loads(output("codesign", "-d", "--entitlements", ":-", str(bundle)).stdout)


def requirement(bundle):
    result = output("codesign", "-d", "-r-", str(bundle))
    return next(line for line in (result.stdout + result.stderr).decode().splitlines()
                if line.startswith("designated =>"))


def profile_uuid(bundle):
    profile = bundle / "Contents/embedded.provisionprofile"
    return plistlib.loads(output("security", "cms", "-D", "-i", str(profile)).stdout)["UUID"]


def keychain_errors(value, path=""):
    errors = []
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}/{key}"
            if "keychain" in key.lower() and "group" in key.lower():
                groups = child if isinstance(child, list) else [child]
                if not groups or any(not isinstance(group, str) or not group.startswith(TEAM_PREFIX) for group in groups):
                    errors.append(f"{child_path}: missing {TEAM_PREFIX} prefix")
            errors.extend(keychain_errors(child, child_path))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            errors.extend(keychain_errors(child, f"{path}/{index}"))
    return errors


def compare(candidate, installed):
    failures = []
    candidate_extensions = {p.relative_to(candidate) for p in candidate.rglob("*.appex")}
    installed_extensions = {p.relative_to(installed) for p in installed.rglob("*.appex")}
    if candidate_extensions != installed_extensions:
        failures.append("Embedded extension paths differ")
    for relative in [Path("."), *sorted(candidate_extensions | installed_extensions)]:
        new, old = candidate / relative, installed / relative
        print(f"Checking {relative}")
        try:
            new_info = plistlib.loads((new / "Contents/Info.plist").read_bytes())
            old_info = plistlib.loads((old / "Contents/Info.plist").read_bytes())
            lines = lambda data: json.dumps(data, sort_keys=True, indent=2).splitlines()
            diff = list(difflib.unified_diff(lines(old_info), lines(new_info), fromfile="installed/Info.plist", tofile="candidate/Info.plist"))
            print("\n".join(diff) if diff else "Info.plist: identical")
            for key in set(new_info) | set(old_info):
                if key not in ALLOWED_INFO_CHANGES and (key not in new_info or key not in old_info or new_info[key] != old_info[key]):
                    failures.append(f"{relative}: unexpected Info.plist difference: {key}")
            failures.extend(f"{relative}: {error}" for error in keychain_errors(new_info))
            new_entitlements = entitlements(new)
            failures.extend(f"{relative}: {error}" for error in keychain_errors(new_entitlements))
            if new_entitlements != entitlements(old):
                failures.append(f"{relative}: entitlements differ")
            if requirement(new) != requirement(old):
                failures.append(f"{relative}: designated requirement differs")
            if profile_uuid(new) != profile_uuid(old):
                failures.append(f"{relative}: profile UUID differs")
            print(f"Profile UUID: {profile_uuid(new)}")
            output("codesign", "--verify", "--deep", "--strict", str(new))
        except (OSError, ValueError, KeyError, StopIteration, subprocess.CalledProcessError) as error:
            failures.append(f"{relative}: could not verify metadata: {error}")
    helper = candidate / "Contents/Helpers/VaultChromeBridge"
    if helper.exists():
        try:
            output("codesign", "--verify", "--strict", "-R",
                   '=anchor apple generic and identifier "com.nckrtl.vault.chrome-bridge" and certificate leaf[subject.OU] = "9SVJ4SYB9B"', str(helper))
            result = output("codesign", "-d", "--entitlements", ":-", str(helper)).stdout
            helper_entitlements = plistlib.loads(result) if result else {}
            allowed = {"com.apple.application-identifier": "9SVJ4SYB9B.com.nckrtl.vault.chrome-bridge"}
            if any(key not in allowed or allowed[key] != value for key, value in helper_entitlements.items()):
                failures.append("Chrome bridge must not have vault or Keychain entitlements")
            previous = installed / "Contents/Helpers/VaultChromeBridge"
            if previous.exists() and requirement(helper) != requirement(previous):
                failures.append("Chrome bridge designated requirement differs")
            print("Chrome bridge: signed transport, no vault/Keychain entitlements")
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            failures.append(f"Chrome bridge: {error}")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("installed", type=Path)
    args = parser.parse_args()
    failures = compare(args.candidate, args.installed)
    for failure in failures:
        print(f"FAIL: {failure}")
    if failures:
        print("Keep the current working installation.")
        return 1
    print("PASS: Info.plist, Keychain prefixes, entitlements, requirements and profile UUIDs are compatible.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
