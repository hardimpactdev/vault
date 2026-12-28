#!/usr/bin/env python3
"""Verify distribution signing and Release policy for every Mach-O in Vault."""
import argparse
import mmap
import plistlib
import re
import subprocess
import sys
from pathlib import Path

from release_policy import (CONNECTED_SERVICE, RUNTIME_EXCEPTIONS, TEMPORARY_EXCEPTION, entitlement_errors, executable_ids,
                            launch_agent_errors)


DEBUG_MARKERS = ("https://vault.example.test", "dev.hardimpact.conn.dev", ".electron-runtime/", "VAULT_UI_DEMO", "VAULT_BRIDGE_DEMO",
                 "VAULT_DEMO_SENSOR", "VAULT_UI_SNAPSHOTS", ".debug.dylib", "__preview.dylib",
                 "XCTestConfigurationFilePath", "XCTestBundlePath", "XCTestSessionIdentifier", "XCTestCase")


def violations(entitlements, details, platform, executable, *, expected_id=None, internal_dev=False):
    errors = []
    if executable:
        identifier = re.search(r"^Identifier=(.+)$", details, re.M)
        if not identifier or identifier[1] != expected_id:
            errors.append("missing or unexpected executable signing identifier")
        else:
            errors.extend(entitlement_errors(expected_id, entitlements))
    for key in entitlements:
        if not executable or key in RUNTIME_EXCEPTIONS or key.startswith(TEMPORARY_EXCEPTION):
            issue = f"forbidden entitlement {key}"
            if issue not in errors:
                errors.append(issue)
    flags = re.search(r"^CodeDirectory .*?flags=0x[0-9a-fA-F]+\(([^)]*)\)", details, re.M)
    if platform == "mac" and executable and (not flags or "runtime" not in flags[1].split(",")):
        errors.append("missing Hardened Runtime")
    # The first Authority is the leaf. An absent, ad hoc or unknown signer fails
    # in both modes, even if another entry in the chain looks acceptable.
    leaf = re.search(r"^Authority=(.*)$", details, re.M)
    allowed = {"Apple Distribution"}
    if platform == "mac":
        allowed.add("Developer ID Application")
    if internal_dev:
        allowed.add("Apple Development")
    if not leaf or not any(leaf[1].startswith(name + ": ") for name in allowed):
        errors.append("unrecognized internal-dev signer" if internal_dev else
                      "public release requires distribution signing")
    return errors


def debug_marker(path):
    # Check every slice, including embedded helpers, without copying large dylibs.
    with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        for marker in DEBUG_MARKERS:
            if any(data.find(marker.encode(encoding)) >= 0 for encoding in ("ascii", "utf-16le", "utf-16be")):
                return marker
    return None


REQUIRED_REASONS = {
    "NSPrivacyAccessedAPICategoryUserDefaults": {"CA92.1", "1C8F.1"},
    "NSPrivacyAccessedAPICategoryFileTimestamp": {"C617.1"},
}


def valid_privacy_manifest(manifest):
    if (not isinstance(manifest, dict) or manifest.get("NSPrivacyTracking") is not False
            or manifest.get("NSPrivacyTrackingDomains") != [] or manifest.get("NSPrivacyCollectedDataTypes") != []):
        return False
    entries = manifest.get("NSPrivacyAccessedAPITypes")
    if not isinstance(entries, list):
        return False
    declared = {}
    for entry in entries:
        if not isinstance(entry, dict):
            return False
        category = entry.get("NSPrivacyAccessedAPIType")
        reasons = entry.get("NSPrivacyAccessedAPITypeReasons")
        if (not isinstance(category, str) or category in declared or not isinstance(reasons, list)
                or not all(isinstance(reason, str) for reason in reasons)):
            return False
        declared[category] = set(reasons)
    return declared == REQUIRED_REASONS


def bundle_errors(app, platform):
    errors = []
    versions = {}
    for bundle in [app, *sorted(app.rglob("*.appex"))]:
        root = bundle / "Contents" if platform == "mac" else bundle
        resources = root / "Resources" if platform == "mac" else root
        privacy = resources / "PrivacyInfo.xcprivacy"
        info = root / "Info.plist"
        if bundle.is_symlink() or root.is_symlink() or resources.is_symlink():
            errors.append(f"{bundle.name}: linked bundle or resources")
            continue
        for name in ("LICENSE", "THIRD_PARTY_NOTICES.md", "GPL-SOURCE-OFFER.md"):
            document = resources / name
            original = Path(__file__).resolve().parents[1] / name
            if document.is_symlink() or not document.is_file() or document.read_bytes() != original.read_bytes():
                errors.append(f"{bundle.name}: missing, linked or altered {name}")
        if privacy.is_symlink() or not privacy.is_file() or not valid_privacy_manifest(plistlib.loads(privacy.read_bytes())):
            errors.append(f"{bundle.name}: missing or invalid PrivacyInfo.xcprivacy or required API reasons")
        if info.is_symlink() or not info.is_file():
            errors.append(f"{bundle.name}: missing or linked Info.plist")
            continue
        metadata = plistlib.loads(info.read_bytes())
        for key in ("CFBundleShortVersionString", "CFBundleVersion"):
            value = metadata.get(key) if isinstance(metadata, dict) else None
            if not isinstance(value, str) or not value.strip():
                errors.append(f"{bundle.name}: missing or invalid {key}")
            elif bundle == app:
                versions[key] = value
            elif value != versions.get(key):
                errors.append(f"{bundle.name}: {key} does not match {app.name}")
    return errors


def verify(app, platform, *, internal_dev=False):
    if not app.is_dir() or app.suffix != ".app" or (app / "Contents").is_dir() != (platform == "mac"):
        raise ValueError(f"expected a {platform} .app bundle")
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", "-R",
                    '=anchor apple generic and certificate leaf[subject.OU] = "9SVJ4SYB9B"', app], check=True)
    targets = executable_ids(platform)
    checked = set()
    errors = bundle_errors(app, platform)
    if platform == "mac":
        agents = app / "Contents/Library/LaunchAgents"
        agent = agents / (CONNECTED_SERVICE + ".plist")
        if (agents.is_symlink() or agent.is_symlink() or not agent.is_file()
                or list(agents.iterdir()) != [agent]):
            errors.append("missing or unexpected Connected Apps LaunchAgent")
        else:
            errors.extend(launch_agent_errors(plistlib.loads(agent.read_bytes())))
    # Include standalone helpers, embedded apps, extensions and libraries even
    # when the binary has no file extension or executable permission bit.
    for path in sorted(app.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        with path.open("rb") as stream:
            magic = stream.read(4).hex()
        if magic not in {"cffaedfe", "cefaedfe", "feedface", "feedfacf",
                         "cafebabe", "cafebabf", "bebafeca", "bfbafeca"}:
            continue
        kind = subprocess.check_output(["/usr/bin/file", "-b", path], text=True)
        if "Mach-O" not in kind:
            raise ValueError(f"unrecognized binary {path.name}")
        # The runtime flag applies to process entry points. Library code runs
        # under the host's runtime and is still checked for entitlements/signing.
        marker = debug_marker(path)
        if marker:
            errors.append(f"{path.relative_to(app)}: DEBUG-only marker {marker} in Release")
        executable = "executable" in kind
        relative = str(path.relative_to(app))
        if executable:
            checked.add(relative)
        elif relative in targets:
            errors.append(f"{relative}: expected an executable")
        architectures = subprocess.check_output(["/usr/bin/lipo", "-archs", path], text=True).split()
        if not architectures:
            raise ValueError(f"missing architecture for {path.name}")
        for arch in architectures:
            result = subprocess.run(["/usr/bin/codesign", "-d", "--arch", arch, "--verbose=4",
                                     "--xml", "--entitlements", "-", path], capture_output=True, check=True)
            entitlements = plistlib.loads(result.stdout) if result.stdout else {}
            details = result.stderr.decode()
            if not isinstance(entitlements, dict) or "CodeDirectory " not in details or "warning:" in details.lower():
                raise ValueError(f"invalid signature metadata for {path.name}")
            for error in violations(entitlements, details, platform, executable,
                                    expected_id=targets.get(relative), internal_dev=internal_dev):
                errors.append(f"{path.relative_to(app)} ({arch}): {error}")
    for missing in sorted(targets.keys() - checked):
        errors.append(f"{missing}: missing signed executable")
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--internal-dev", action="store_true",
                        help="also allow Apple Development signing for internal use only")
    parser.add_argument("platform", choices=["mac", "ios"])
    parser.add_argument("app", type=Path)
    args = parser.parse_args(argv)
    mode = "internal-dev" if args.internal_dev else "public distribution"
    try:
        problems = verify(args.app, args.platform, internal_dev=args.internal_dev)
    except (OSError, ValueError, subprocess.CalledProcessError, plistlib.InvalidFileException) as exc:
        problems = [f"Could not verify release signing: {exc}"]
    if problems:
        sys.exit("\n".join([*problems, f"Distribution status: REJECTED for {mode}."]))
    if args.internal_dev:
        print("Distribution status: internal-dev only. NOT approved for public distribution.")
    else:
        print("Distribution status: public distribution signing and Release checks passed.")


if __name__ == "__main__":
    main()
