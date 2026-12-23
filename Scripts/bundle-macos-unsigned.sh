#!/usr/bin/env bash
# Build and package a clean, unsigned macOS arm64 Vault.app bundle
# for Orbit's secretless Apple signing pipeline.
#
# Usage:
#   Scripts/bundle-macos-unsigned.sh --version <semver> --commit <40-hex-sha> [--out <dir>] [--zip <archive.zip>]
#
# Behavior:
#   - Captures CALLER_PWD before changing directory so relative --out / --zip paths resolve
#     identically from any working directory.
#   - Verifies BitwardenFFI.xcframework/macos-arm64 and Info.plist against Vendor/BitwardenSdk/SHA256SUMS.
#   - Verifies Safari extension resources are synced (`Scripts/build-safari-resources.py --check`).
#   - Generates Vault.xcodeproj with XcodeGen and builds Release macOS (`generic/platform=macOS`, arm64)
#     without code signing, passing `AppIdentifierPrefix=9SVJ4SYB9B.` so `VaultKeychainGroup`
#     expands to `9SVJ4SYB9B.com.nckrtl.vault.shared` in all three Info.plists and
#     `VaultLegacyKeychainGroup` expands to `9SVJ4SYB9B.com.nckrtl.vault.mac`.
#   - Stages Vault.app in a clean temporary directory, strips any `_CodeSignature` /
#     `*.provisionprofile` / `*.mobileprovision` / Finder metadata / extended attributes,
#     stamps `VaultCommit` in `Vault.app/Contents/Info.plist`, converts all three Info.plists to
#     UTF-8 XML1, normalizes permissions (0755 dirs & 5 approved Mach-O binaries, 0644 files),
#     and self-validates the staged bundle and resulting ZIP.
#   - Packages `<zip>` via `ditto -ck --norsrc --noextattr --noacl --keepParent` and writes
#     `<zip>.sha256` (`<64-hex>  <basename>\n`).
set -euo pipefail

CALLER_PWD="$PWD"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

die() {
  echo "bundle-macos-unsigned: $*" >&2
  exit 1
}

usage() {
  cat >&2 <<'USAGE'
usage:
  Scripts/bundle-macos-unsigned.sh --version <semver> --commit <40-hex-sha> [--out <dir>] [--zip <archive.zip>]
USAGE
}

resolve_caller_path() {
  local p="$1"
  if [[ "$p" == /* ]]; then
    printf '%s\n' "$p"
  else
    printf '%s/%s\n' "${CALLER_PWD%/}" "$p"
  fi
}

VERSION=""
COMMIT=""
OUT_DIR=""
ZIP_OUT=""

while (($#)); do
  case "$1" in
    --version)
      [[ $# -ge 2 && -n "${2:-}" ]] || die "--version requires a semantic version"
      VERSION="$2"
      shift 2
      ;;
    --commit)
      [[ $# -ge 2 && -n "${2:-}" ]] || die "--commit requires a 40-character lowercase hex commit SHA"
      COMMIT="$2"
      shift 2
      ;;
    --out)
      [[ $# -ge 2 && -n "${2:-}" ]] || die "--out requires a directory path"
      OUT_DIR="$2"
      shift 2
      ;;
    --zip)
      [[ $# -ge 2 && -n "${2:-}" ]] || die "--zip requires a .zip file path"
      ZIP_OUT="$2"
      shift 2
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      usage
      die "unknown argument '$1'"
      ;;
  esac
done

SEMVER_PATTERN='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
COMMIT_PATTERN='^[0-9a-f]{40}$'

[[ -n "$VERSION" ]] || die "missing required --version <semver>"
if (( ${#VERSION} > 64 )) || [[ ! "$VERSION" =~ $SEMVER_PATTERN ]]; then
  die "--version '$VERSION' must be a valid semantic version (1..64 chars)"
fi

[[ -n "$COMMIT" ]] || die "missing required --commit <40-hex-sha>"
if [[ ! "$COMMIT" =~ $COMMIT_PATTERN ]]; then
  die "--commit '$COMMIT' must be a 40-character lowercase hex commit SHA"
fi

if [[ -z "$OUT_DIR" && -z "$ZIP_OUT" ]]; then
  die "at least one of --zip <archive.zip> or --out <dir> is required"
fi

if [[ -n "$OUT_DIR" ]]; then
  OUT_DIR="$(resolve_caller_path "$OUT_DIR")"
  OUT_DIR="${OUT_DIR%/}"
  [[ -n "$OUT_DIR" ]] || die "--out cannot be '/'"
  [[ ! -f "$OUT_DIR" && ! -L "$OUT_DIR" ]] || die "--out '$OUT_DIR' must be a directory path"
fi

if [[ -n "$ZIP_OUT" ]]; then
  ZIP_OUT="$(resolve_caller_path "$ZIP_OUT")"
  [[ "$ZIP_OUT" == *.zip ]] || die "--zip '$ZIP_OUT' must end with .zip"
  [[ ! -d "$ZIP_OUT" && ! -L "$ZIP_OUT" ]] || die "--zip '$ZIP_OUT' must be a regular file path"
fi

cd "$ROOT"

[[ -d "Vendor/BitwardenSdk/BitwardenFFI.xcframework" && ! -L "Vendor/BitwardenSdk/BitwardenFFI.xcframework" ]] \
  || die "missing or linked Vendor/BitwardenSdk/BitwardenFFI.xcframework (run Scripts/fetch-bitwarden-sdk.sh or Scripts/build-bitwarden-sdk.sh)"
[[ -f "Vendor/BitwardenSdk/SHA256SUMS" && ! -L "Vendor/BitwardenSdk/SHA256SUMS" ]] \
  || die "missing Vendor/BitwardenSdk/SHA256SUMS"
[[ -d "../design-kit/DesignKit" ]] \
  || die "missing sibling ../design-kit/DesignKit checkout"

# Verify the macOS arm64 Bitwarden SDK slice and XCFramework Info.plist against git-committed
# Vendor/BitwardenSdk/SHA256SUMS before linking it into the unsigned release bundle.
python3 -I - "Vendor/BitwardenSdk" <<'PY'
import hashlib
import os
import plistlib
import re
import stat
import sys
from pathlib import Path

sdk_root = Path(sys.argv[1])
manifest_path = sdk_root / "SHA256SUMS"
xcframework = sdk_root / "BitwardenFFI.xcframework"
slice_dir = xcframework / "macos-arm64"
prefix = "BitwardenFFI.xcframework/macos-arm64/"
info_rel = "BitwardenFFI.xcframework/Info.plist"

def fail(msg: str) -> None:
    raise SystemExit(f"bundle-macos-unsigned: Bitwarden SDK verification failed: {msg}")

if xcframework.is_symlink() or not xcframework.is_dir():
    fail("missing or symlinked BitwardenFFI.xcframework")
if slice_dir.is_symlink() or not slice_dir.is_dir():
    fail("missing or symlinked BitwardenFFI.xcframework/macos-arm64")

expected: dict[str, str] = {}
expected_info_digest: str | None = None
for lineno, raw_line in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
    if not raw_line:
        continue
    m = re.fullmatch(r"([0-9a-f]{64})  (.+)", raw_line)
    if not m:
        fail(f"malformed SHA256SUMS line {lineno}")
    digest, rel = m.group(1), m.group(2)
    if rel == info_rel:
        if expected_info_digest is not None:
            fail(f"duplicate SHA256SUMS entry: {rel}")
        expected_info_digest = digest
    elif rel.startswith(prefix):
        if rel in expected:
            fail(f"duplicate SHA256SUMS entry: {rel}")
        expected[rel] = digest

if not expected:
    fail(f"no {prefix} entries found in {manifest_path}")
if expected_info_digest is None:
    fail(f"missing {info_rel} entry in {manifest_path}")

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

xc_info = xcframework / "Info.plist"
if xc_info.is_symlink() or not xc_info.is_file():
    fail("missing or symlinked BitwardenFFI.xcframework/Info.plist")
if sha256_file(xc_info) != expected_info_digest:
    fail("BitwardenFFI.xcframework/Info.plist SHA-256 mismatch")

actual: dict[str, str] = {}
for dirpath, dirnames, filenames in os.walk(slice_dir, followlinks=False):
    dirnames.sort()
    filenames.sort()
    for name in dirnames:
        p = Path(dirpath) / name
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            fail(f"unexpected non-directory or symlink in SDK slice: {p}")
    for name in filenames:
        p = Path(dirpath) / name
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            fail(f"symlink or non-regular file in SDK slice: {p}")
        rel = p.relative_to(sdk_root).as_posix()
        actual[rel] = sha256_file(p)

missing = sorted(set(expected) - set(actual))
extra = sorted(set(actual) - set(expected))
if missing or extra:
    fail(f"macos-arm64 file set mismatch (missing={missing}, extra={extra})")

mismatched = [rel for rel in sorted(expected) if actual[rel] != expected[rel]]
if mismatched:
    fail(f"macos-arm64 SHA-256 mismatch for: {mismatched}")

# Verify Info.plist routes the macOS arm64 slice exclusively to the verified macos-arm64 directory.
info = plistlib.loads(xc_info.read_bytes())
libs = info.get("AvailableLibraries") if isinstance(info, dict) else None
if not isinstance(libs, list):
    fail("BitwardenFFI.xcframework/Info.plist missing AvailableLibraries")
macos_libs = [
    lib for lib in libs
    if isinstance(lib, dict)
    and lib.get("SupportedPlatform") == "macos"
    and not lib.get("SupportedPlatformVariant")
]
if len(macos_libs) != 1:
    fail(f"expected exactly 1 macOS library in XCFramework Info.plist, found {len(macos_libs)}")
macos_lib = macos_libs[0]
if (
    macos_lib.get("LibraryIdentifier") != "macos-arm64"
    or macos_lib.get("LibraryPath") != "libbitwarden_uniffi.a"
    or macos_lib.get("HeadersPath") != "Headers"
    or macos_lib.get("SupportedArchitectures") != ["arm64"]
):
    fail(f"unexpected macOS library metadata in XCFramework Info.plist: {macos_lib}")

print(f"bundle-macos-unsigned: verified BitwardenFFI.xcframework/macos-arm64 ({len(actual)} files against SHA256SUMS)")
PY

python3 Scripts/build-safari-resources.py --check

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vault-macos-unsigned.XXXXXX")"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

DERIVED_DATA="$WORK_DIR/DerivedData"
STAGE_ROOT="$WORK_DIR/stage"
STAGE_APP="$STAGE_ROOT/Vault.app"

xcodegen generate

xcodebuild \
  -project Vault.xcodeproj \
  -scheme VaultMac \
  -configuration Release \
  -sdk macosx \
  -destination 'generic/platform=macOS' \
  -derivedDataPath "$DERIVED_DATA" \
  ARCHS=arm64 \
  ONLY_ACTIVE_ARCH=NO \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  DEVELOPMENT_TEAM="" \
  AppIdentifierPrefix=9SVJ4SYB9B. \
  MARKETING_VERSION="$VERSION" \
  build

BUILT_APP="$DERIVED_DATA/Build/Products/Release/Vault.app"
[[ -d "$BUILT_APP" && ! -L "$BUILT_APP" ]] || die "expected built app at $BUILT_APP"

mkdir -p "$STAGE_ROOT"
ditto --norsrc --noextattr --noacl "$BUILT_APP" "$STAGE_APP"

# Strip any signing/provisioning/Finder metadata and extended attributes at any depth.
find "$STAGE_APP" -name '_CodeSignature' -exec rm -rf {} +
find "$STAGE_APP" \( -name '*.provisionprofile' -o -name '*.mobileprovision' \) -exec rm -f {} +
find "$STAGE_APP" \( -name '.DS_Store' -o -name '._*' -o -name '__MACOSX' \) -exec rm -rf {} +
/usr/bin/xattr -cr "$STAGE_APP"

# Stamp the exact 40-char commit SHA into Vault.app/Contents/Info.plist and emit UTF-8 XML1
# property lists for all three Info.plists so downstream XML verifiers parse them without error.
/usr/bin/plutil -replace VaultCommit -string "$COMMIT" "$STAGE_APP/Contents/Info.plist"
/usr/bin/plutil -convert xml1 "$STAGE_APP/Contents/Info.plist"
/usr/bin/plutil -convert xml1 "$STAGE_APP/Contents/PlugIns/VaultMacAutoFill.appex/Contents/Info.plist"
/usr/bin/plutil -convert xml1 "$STAGE_APP/Contents/PlugIns/VaultSafariMac.appex/Contents/Info.plist"

# Reject symlinks or special files before normalizing Unix permissions.
python3 -I - "$STAGE_APP" <<'PY'
import os, stat, sys

app_root = sys.argv[1]
st_root = os.lstat(app_root)
if not stat.S_ISDIR(st_root.st_mode):
    raise SystemExit("bundle-macos-unsigned: staged Vault.app is not a directory")

# All 5 approved Mach-O binaries (4 executables + libvault_ssh_bridge.dylib) must carry 0o755.
approved_macho_0755 = {
    "Contents/MacOS/Vault",
    "Contents/Helpers/VaultChromeBridge",
    "Contents/Frameworks/libvault_ssh_bridge.dylib",
    "Contents/PlugIns/VaultMacAutoFill.appex/Contents/MacOS/VaultMacAutoFill",
    "Contents/PlugIns/VaultSafariMac.appex/Contents/MacOS/VaultSafariMac",
}

def walk(dir_path, rel_prefix=""):
    os.chmod(dir_path, 0o755)
    for name in sorted(os.listdir(dir_path)):
        full = os.path.join(dir_path, name)
        rel = f"{rel_prefix}/{name}" if rel_prefix else name
        st = os.lstat(full)
        if stat.S_ISLNK(st.st_mode):
            raise SystemExit(f"bundle-macos-unsigned: symlink not permitted in unsigned bundle: Vault.app/{rel}")
        if stat.S_ISDIR(st.st_mode):
            walk(full, rel)
        elif stat.S_ISREG(st.st_mode):
            os.chmod(full, 0o755 if rel in approved_macho_0755 else 0o644)
        else:
            raise SystemExit(f"bundle-macos-unsigned: special file type not permitted: Vault.app/{rel}")

walk(app_root)
PY

# Package into a temporary ZIP so we validate the exact final archive bytes before publishing.
TMP_ZIP="$WORK_DIR/vault-macos-arm64-unsigned.zip"
ditto -ck --norsrc --noextattr --noacl --keepParent "$STAGE_APP" "$TMP_ZIP"

# Strict self-validation matching verify-vault-macos in .github/workflows/apple-signing-inputs.yml
# and Orbit's Hub/mini unsigned bundle policy.
python3 -I - "$TMP_ZIP" "$VERSION" "$COMMIT" <<'PY'
import plistlib
import re
import stat
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

zip_path = Path(sys.argv[1])
want_version = sys.argv[2]
want_commit = sys.argv[3]

EXPECTED_APP_GROUP = "group.com.nckrtl.vault"
EXPECTED_KEYCHAIN_GROUP = "9SVJ4SYB9B.com.nckrtl.vault.shared"
EXPECTED_LEGACY_KEYCHAIN_GROUP = "9SVJ4SYB9B.com.nckrtl.vault.mac"
EXPECTED_CONNECTED_SERVICE = "group.com.nckrtl.vault.connected-apps"
LAUNCH_AGENT_PATH = f"Vault.app/Contents/Library/LaunchAgents/{EXPECTED_CONNECTED_SERVICE}.plist"
ICON_PATH = "Vault.app/Contents/Resources/Vault.icns"

APPROVED_EXECUTABLES = {
    "Vault.app/Contents/MacOS/Vault",
    "Vault.app/Contents/Helpers/VaultChromeBridge",
    "Vault.app/Contents/PlugIns/VaultMacAutoFill.appex/Contents/MacOS/VaultMacAutoFill",
    "Vault.app/Contents/PlugIns/VaultSafariMac.appex/Contents/MacOS/VaultSafariMac",
}
APPROVED_DYLIBS = {
    "Vault.app/Contents/Frameworks/libvault_ssh_bridge.dylib",
}
APPROVED_MACHO = APPROVED_EXECUTABLES | APPROVED_DYLIBS
ALLOWED_APPEX_DIRS = {
    "Vault.app/Contents/PlugIns/VaultMacAutoFill.appex",
    "Vault.app/Contents/PlugIns/VaultSafariMac.appex",
}
ALLOWED_BUNDLE_DIRS = {
    "Vault.app/Contents/Resources/DesignKit_DesignKit.bundle",
    "Vault.app/Contents/PlugIns/VaultMacAutoFill.appex/Contents/Resources/DesignKit_DesignKit.bundle",
    "Vault.app/Contents/PlugIns/VaultSafariMac.appex/Contents/Resources/DesignKit_DesignKit.bundle",
}
FORBIDDEN_BUNDLE_SUFFIXES = (
    ".app",
    ".xpc",
    ".framework",
    ".plugin",
    ".kext",
    ".qlgenerator",
    ".mdimporter",
    ".xcframework",
    ".dsym",
)
FORBIDDEN_NATIVE_SUFFIXES = (".dylib", ".so", ".a", ".o", ".node", ".exe", ".dll")
ALLOWED_SAFARI_JS = {
    "Vault.app/Contents/PlugIns/VaultSafariMac.appex/Contents/Resources/background.js",
    "Vault.app/Contents/PlugIns/VaultSafariMac.appex/Contents/Resources/content.js",
    "Vault.app/Contents/PlugIns/VaultSafariMac.appex/Contents/Resources/inline.js",
    "Vault.app/Contents/PlugIns/VaultSafariMac.appex/Contents/Resources/picker.js",
    "Vault.app/Contents/PlugIns/VaultSafariMac.appex/Contents/Resources/setup.js",
}
FORBIDDEN_SCRIPT_SUFFIXES = (
    ".js",
    ".mjs",
    ".cjs",
    ".sh",
    ".bash",
    ".zsh",
    ".csh",
    ".ksh",
    ".command",
    ".tool",
    ".py",
    ".rb",
    ".pl",
    ".bat",
    ".cmd",
    ".ps1",
    ".applescript",
    ".scpt",
)
ALLOWED_VAULT_INFO_KEYS = {
    "VaultCommit",
    "VaultAppGroup",
    "VaultKeychainGroup",
    "VaultLegacyKeychainGroup",
    "VaultSharedStorage",
    "VaultLegacyCacheMigration",
}

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64_ALL = 0
MH_EXECUTE = 2
MH_DYLIB = 6
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_VERSION_MIN_TVOS = 0x2F
LC_VERSION_MIN_WATCHOS = 0x30
LC_BUILD_VERSION = 0x32
PLATFORM_MACOS = 1

def fail(msg: str) -> None:
    raise SystemExit(f"bundle-macos-unsigned: validation failed: {msg}")

def is_macho_header(hdr: bytes) -> bool:
    if len(hdr) < 4:
        return False
    magic = struct.unpack_from(">I", hdr, 0)[0]
    if magic in (0xFEEDFACE, 0xCEFAEDFE, 0xFEEDFACF, 0xCFFAEDFE, 0xCAFEBABF, 0xBFBAFECA):
        return True
    if magic == 0xCAFEBABE and len(hdr) >= 8:
        return 1 <= struct.unpack_from(">I", hdr, 4)[0] <= 32
    if magic == 0xBEBAFECA and len(hdr) >= 8:
        return 1 <= struct.unpack_from("<I", hdr, 4)[0] <= 32
    return False

def is_pe_header(data: bytes) -> bool:
    if len(data) < 64 or data[:2] != b"MZ":
        return False
    pe_offset = struct.unpack_from("<I", data, 60)[0]
    return pe_offset + 4 <= len(data) and data[pe_offset : pe_offset + 4] == b"PE\x00\x00"

def verify_macos_arm64_macho(name: str, data: bytes, expected_filetype: int) -> None:
    if len(data) < 32:
        fail(f"{name}: truncated Mach-O binary ({len(data)} bytes)")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, _flags, _reserved = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != MH_MAGIC_64:
        fail(f"{name}: must be a thin 64-bit little-endian Mach-O (magic=0x{magic:08x})")
    if cputype != CPU_TYPE_ARM64:
        fail(f"{name}: must target arm64 (cputype=0x{cputype:08x})")
    if (cpusubtype & 0x00FFFFFF) != CPU_SUBTYPE_ARM64_ALL:
        fail(f"{name}: unexpected arm64 subtype 0x{cpusubtype:08x}")
    if filetype != expected_filetype:
        fail(f"{name}: unexpected Mach-O filetype {filetype} (expected {expected_filetype})")
    if ncmds == 0 or sizeofcmds > len(data) - 32:
        fail(f"{name}: Mach-O load commands exceed file bounds")
    pos = 32
    end_cmds = 32 + sizeofcmds
    has_macos_platform = False
    for _ in range(ncmds):
        if pos + 8 > end_cmds:
            fail(f"{name}: truncated Mach-O load command")
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > end_cmds:
            fail(f"{name}: invalid Mach-O load command size {cmdsize}")
        if cmd == LC_BUILD_VERSION:
            if cmdsize < 24:
                fail(f"{name}: truncated LC_BUILD_VERSION command")
            platform = struct.unpack_from("<I", data, pos + 8)[0]
            if platform != PLATFORM_MACOS:
                fail(f"{name}: LC_BUILD_VERSION platform={platform} (expected PLATFORM_MACOS={PLATFORM_MACOS})")
            has_macos_platform = True
        elif cmd == LC_VERSION_MIN_MACOSX:
            if cmdsize < 16:
                fail(f"{name}: truncated LC_VERSION_MIN_MACOSX command")
            has_macos_platform = True
        elif cmd in (LC_VERSION_MIN_IPHONEOS, LC_VERSION_MIN_TVOS, LC_VERSION_MIN_WATCHOS):
            fail(f"{name}: disallowed non-macOS LC_VERSION_MIN command 0x{cmd:x}")
        pos += cmdsize
    if pos != end_cmds:
        fail(f"{name}: Mach-O sizeofcmds mismatch")
    if not has_macos_platform:
        fail(f"{name}: missing macOS platform load command (LC_BUILD_VERSION PLATFORM_MACOS or LC_VERSION_MIN_MACOSX)")

with zip_path.open("rb") as fh:
    if fh.read(4) != b"PK\x03\x04":
        fail("archive missing ZIP local header magic")

seen_exact = set()
seen_lower = set()
seen_dirs: dict[str, str] = {}
regular_files = set()
regular_files_lower: dict[str, str] = {}
bundle_dirs = set()

with zipfile.ZipFile(zip_path, "r") as zf:
    for info in zf.infolist():
        raw_name = info.filename
        if not raw_name or raw_name.startswith("/") or "\\" in raw_name:
            fail(f"unsafe ZIP entry path: {raw_name!r}")
        if any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in raw_name):
            fail(f"control character in ZIP entry path: {raw_name!r}")
        is_dir = raw_name.endswith("/")
        norm = raw_name.rstrip("/")
        if not norm:
            fail(f"empty normalized ZIP entry path: {raw_name!r}")
        if norm in seen_exact:
            fail(f"duplicate ZIP entry: {norm}")
        seen_exact.add(norm)
        lower = norm.lower()
        if lower in seen_lower:
            fail(f"case-colliding ZIP entry: {norm}")
        seen_lower.add(lower)

        parts = norm.split("/")
        if parts[0] != "Vault.app" or any(p in ("", ".", "..") for p in parts):
            fail(f"entry outside Vault.app or invalid path component: {raw_name!r}")
        if len(parts) == 1 and not is_dir:
            fail(f"top-level Vault.app entry must be a directory: {raw_name!r}")

        # Enforce canonical casing for every implicit ancestor directory (prevents APFS
        # case-colliding directory trees when ZIP omits explicit directory entries).
        for depth in range(1, len(parts)):
            anc = "/".join(parts[:depth])
            anc_lower = anc.lower()
            if anc_lower in regular_files_lower:
                fail(f"path collides with regular file {regular_files_lower[anc_lower]!r}: {raw_name!r}")
            prev_anc = seen_dirs.get(anc_lower)
            if prev_anc is not None and prev_anc != anc:
                fail(f"case-colliding ancestor directory: {anc!r} vs {prev_anc!r}")
            seen_dirs[anc_lower] = anc
        if is_dir:
            if lower in regular_files_lower:
                fail(f"directory collides with regular file {regular_files_lower[lower]!r}: {raw_name!r}")
            prev_dir = seen_dirs.get(lower)
            if prev_dir is not None and prev_dir != norm:
                fail(f"case-colliding directory: {norm!r} vs {prev_dir!r}")
            seen_dirs[lower] = norm
        else:
            if lower in seen_dirs:
                fail(f"file collides with directory {seen_dirs[lower]!r}: {raw_name!r}")
            regular_files_lower[lower] = norm

        # Enforce strict containment for Contents/{MacOS,Frameworks,Helpers,PlugIns,Library/LaunchAgents}.
        rel_after_app = "/".join(parts[1:])
        rel_lower = rel_after_app.lower()
        if rel_lower == "contents/plugins" or rel_lower.startswith("contents/plugins/"):
            if parts[1:3] != ["Contents", "PlugIns"]:
                fail(f"disallowed Contents/PlugIns casing: {raw_name!r}")
            if len(parts) == 3:
                if not is_dir:
                    fail(f"Vault.app/Contents/PlugIns must be a directory: {raw_name!r}")
            elif "/".join(parts[:4]) not in ALLOWED_APPEX_DIRS:
                fail(f"disallowed entry under Vault.app/Contents/PlugIns: {raw_name!r}")
        if rel_lower == "contents/frameworks" or rel_lower.startswith("contents/frameworks/"):
            if norm != "Vault.app/Contents/Frameworks" and norm != "Vault.app/Contents/Frameworks/libvault_ssh_bridge.dylib":
                fail(f"disallowed entry under Vault.app/Contents/Frameworks: {raw_name!r}")
        if rel_lower == "contents/helpers" or rel_lower.startswith("contents/helpers/"):
            if norm != "Vault.app/Contents/Helpers" and norm != "Vault.app/Contents/Helpers/VaultChromeBridge":
                fail(f"disallowed entry under Vault.app/Contents/Helpers: {raw_name!r}")
        if rel_lower == "contents/macos" or rel_lower.startswith("contents/macos/"):
            if norm != "Vault.app/Contents/MacOS" and norm != "Vault.app/Contents/MacOS/Vault":
                fail(f"disallowed entry under Vault.app/Contents/MacOS: {raw_name!r}")
        if rel_lower == "contents/library/launchagents" or rel_lower.startswith("contents/library/launchagents/"):
            if norm != "Vault.app/Contents/Library/LaunchAgents" and norm != LAUNCH_AGENT_PATH:
                fail(f"disallowed entry under Vault.app/Contents/Library/LaunchAgents: {raw_name!r}")

        for idx, part in enumerate(parts):
            part_lower = part.lower()
            if part in ("__MACOSX", ".DS_Store") or part.startswith("._"):
                fail(f"disallowed metadata entry: {raw_name}")
            if part_lower == "_codesignature":
                fail(f"unsigned bundle must not contain _CodeSignature: {raw_name}")
            if part_lower.endswith(".mobileprovision") or part_lower.endswith(".provisionprofile"):
                fail(f"unsigned bundle must not contain provisioning profile: {raw_name}")
            if idx == 0:
                continue
            prefix = "/".join(parts[: idx + 1])
            is_leaf_file = (idx == len(parts) - 1) and not is_dir
            if part_lower.endswith(".appex"):
                if prefix not in ALLOWED_APPEX_DIRS or is_leaf_file:
                    fail(f"disallowed .appex bundle entry: {raw_name}")
            elif part_lower.endswith(".bundle"):
                if prefix not in ALLOWED_BUNDLE_DIRS or is_leaf_file:
                    fail(f"disallowed .bundle entry: {raw_name}")
                bundle_dirs.add(prefix)
            elif any(part_lower.endswith(sfx) for sfx in FORBIDDEN_BUNDLE_SUFFIXES):
                fail(f"disallowed nested bundle entry: {raw_name}")

        unix_mode = (info.external_attr >> 16) & 0xFFFF
        ifmt = stat.S_IFMT(unix_mode)
        perm = stat.S_IMODE(unix_mode)
        if stat.S_ISLNK(unix_mode):
            fail(f"symlink not permitted in unsigned bundle: {raw_name}")
        if is_dir:
            if ifmt != stat.S_IFDIR:
                fail(f"directory entry has non-S_IFDIR mode 0o{unix_mode:o}: {raw_name}")
            if (perm & 0o7022) != 0:
                fail(f"unsafe directory permissions 0o{perm:o}: {raw_name}")
            continue

        if ifmt != stat.S_IFREG:
            fail(f"file entry has non-S_IFREG mode 0o{unix_mode:o}: {raw_name}")
        regular_files.add(norm)

        if norm in APPROVED_MACHO:
            if perm != 0o755:
                fail(f"approved Mach-O {norm} must have mode 0o755, got 0o{perm:o}")
            expected_type = MH_DYLIB if norm in APPROVED_DYLIBS else MH_EXECUTE
            verify_macos_arm64_macho(norm, zf.read(info), expected_type)
        else:
            if (perm & 0o7133) != 0:
                fail(f"non-executable {norm} has unsafe permissions 0o{perm:o}")
            leaf_lower = parts[-1].lower()
            if leaf_lower.endswith(".js"):
                if norm not in ALLOWED_SAFARI_JS:
                    fail(f"disallowed .js file: {norm}")
            elif any(leaf_lower.endswith(sfx) for sfx in FORBIDDEN_SCRIPT_SUFFIXES):
                fail(f"disallowed script file: {norm}")
            if any(leaf_lower.endswith(sfx) for sfx in FORBIDDEN_NATIVE_SUFFIXES):
                fail(f"disallowed native binary suffix: {norm}")
            data = zf.read(info)
            if (
                is_macho_header(data)
                or data.startswith(b"\x7fELF")
                or data.startswith(b"!<arch>\n")
                or data.startswith(b"#!")
                or is_pe_header(data)
            ):
                fail(f"disallowed binary or script content in non-executable file: {norm}")

    missing_macho = sorted(APPROVED_MACHO - regular_files)
    if missing_macho:
        fail(f"missing required Mach-O binaries: {missing_macho}")

    if bundle_dirs != ALLOWED_BUNDLE_DIRS:
        fail(f"DesignKit bundle directory mismatch: got {sorted(bundle_dirs)}, expected {sorted(ALLOWED_BUNDLE_DIRS)}")

    missing_js = sorted(ALLOWED_SAFARI_JS - regular_files)
    if missing_js:
        fail(f"missing required Safari JS files: {missing_js}")

    if ICON_PATH not in regular_files or len(zf.read(ICON_PATH)) == 0:
        fail(f"missing or empty required app icon: {ICON_PATH}")

    def verify_xml_plist_structure(path: str, text: str) -> None:
        if re.search(r"<!\s*ENTITY\b", text, re.IGNORECASE):
            fail(f"{path}: XML ENTITY declarations are not permitted")
        if re.search(r"\bxmlns(?::[A-Za-z_][\w.-]*)?\s*=", text):
            fail(f"{path}: XML namespaces are not permitted")
        try:
            root = ET.fromstring(text)
        except ET.ParseError as err:
            fail(f"{path}: invalid XML property list: {err}")
        if root.tag != "plist":
            fail(f"{path}: XML plist root tag must be 'plist', got {root.tag!r}")

        def walk_xml(elem: ET.Element) -> None:
            if "{" in elem.tag or ":" in elem.tag:
                fail(f"{path}: XML namespaces are not permitted in tag {elem.tag!r}")
            for attr_name in elem.attrib:
                if "{" in attr_name or ":" in attr_name:
                    fail(f"{path}: XML namespaces are not permitted in attribute {attr_name!r}")
            children = list(elem)
            if elem.tag == "dict":
                if len(children) % 2 != 0:
                    fail(f"{path}: malformed <dict> with odd number of child elements")
                seen_keys: set[str] = set()
                for idx in range(0, len(children), 2):
                    key_elem = children[idx]
                    val_elem = children[idx + 1]
                    if key_elem.tag != "key":
                        fail(f"{path}: expected <key> inside <dict>, got <{key_elem.tag}>")
                    if len(key_elem) != 0:
                        fail(f"{path}: <key> element must not contain child elements")
                    if val_elem.tag == "key":
                        fail(f"{path}: consecutive <key> elements inside <dict>")
                    key_name = key_elem.text or ""
                    if key_name in seen_keys:
                        fail(f"{path}: duplicate <key> {key_name!r} inside <dict>")
                    seen_keys.add(key_name)
                    walk_xml(key_elem)
                    walk_xml(val_elem)
            else:
                for child in children:
                    if child.tag == "key":
                        fail(f"{path}: <key> element is not permitted outside <dict>")
                    walk_xml(child)

        walk_xml(root)

    def load_xml_plist(path: str) -> tuple[str, dict]:
        if path not in regular_files:
            fail(f"missing required plist: {path}")
        raw = zf.read(path)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as err:
            fail(f"{path}: must be UTF-8 XML1 plist: {err}")
        if "<plist" not in text or "</plist>" not in text:
            fail(f"{path}: must be an XML property list")
        verify_xml_plist_structure(path, text)
        obj = plistlib.loads(raw)
        if not isinstance(obj, dict):
            fail(f"{path}: expected plist dict")
        return text, obj

    _, host = load_xml_plist("Vault.app/Contents/Info.plist")
    host_bundle_version = host.get("CFBundleVersion")
    if not isinstance(host_bundle_version, str) or not re.fullmatch(r"[0-9]+", host_bundle_version):
        fail(f"Vault.app/Contents/Info.plist: CFBundleVersion must be numeric string, got {host_bundle_version!r}")
    if (
        host.get("CFBundleIdentifier") != "com.nckrtl.vault.mac"
        or host.get("CFBundleExecutable") != "Vault"
        or host.get("CFBundlePackageType") != "APPL"
        or "NSExtension" in host
        or host.get("CFBundleDisplayName") != "Vault"
        or host.get("CFBundleName") != "Vault"
        or host.get("CFBundleIconFile") not in ("Vault", "Vault.icns")
        or host.get("CFBundleShortVersionString") != want_version
        or host.get("VaultCommit") != want_commit
        or host.get("VaultAppGroup") != EXPECTED_APP_GROUP
        or host.get("VaultKeychainGroup") != EXPECTED_KEYCHAIN_GROUP
        or host.get("VaultLegacyKeychainGroup") != EXPECTED_LEGACY_KEYCHAIN_GROUP
    ):
        fail(
            "Vault.app/Contents/Info.plist metadata mismatch: "
            f"id={host.get('CFBundleIdentifier')!r} exec={host.get('CFBundleExecutable')!r} "
            f"icon={host.get('CFBundleIconFile')!r} ver={host.get('CFBundleShortVersionString')!r} "
            f"build={host_bundle_version!r} commit={host.get('VaultCommit')!r} "
            f"app_group={host.get('VaultAppGroup')!r} keychain={host.get('VaultKeychainGroup')!r} "
            f"legacy_keychain={host.get('VaultLegacyKeychainGroup')!r}"
        )
    for key in host:
        if key in ALLOWED_VAULT_INFO_KEYS:
            continue
        kl = key.lower()
        if (
            kl.startswith(("orbit", "annotator", "operator", "vault"))
            or any(tok in kl for tok in ("cef", "chromium", "bootstrap"))
        ):
            fail(f"Vault.app/Contents/Info.plist contains disallowed key {key!r}")

    _, autofill = load_xml_plist("Vault.app/Contents/PlugIns/VaultMacAutoFill.appex/Contents/Info.plist")
    autofill_ext = autofill.get("NSExtension") if isinstance(autofill.get("NSExtension"), dict) else {}
    if (
        autofill.get("CFBundleIdentifier") != "com.nckrtl.vault.mac.autofill"
        or autofill.get("CFBundleExecutable") != "VaultMacAutoFill"
        or autofill.get("CFBundlePackageType") != "XPC!"
        or autofill_ext.get("NSExtensionPointIdentifier") != "com.apple.authentication-services-credential-provider-ui"
        or autofill.get("CFBundleShortVersionString") != want_version
        or autofill.get("CFBundleVersion") != host_bundle_version
        or autofill.get("VaultKeychainGroup") != EXPECTED_KEYCHAIN_GROUP
    ):
        fail(
            "VaultMacAutoFill.appex/Contents/Info.plist metadata mismatch: "
            f"id={autofill.get('CFBundleIdentifier')!r} exec={autofill.get('CFBundleExecutable')!r} "
            f"pkg={autofill.get('CFBundlePackageType')!r} ext={autofill_ext.get('NSExtensionPointIdentifier')!r} "
            f"ver={autofill.get('CFBundleShortVersionString')!r} build={autofill.get('CFBundleVersion')!r} "
            f"keychain={autofill.get('VaultKeychainGroup')!r}"
        )

    _, safari = load_xml_plist("Vault.app/Contents/PlugIns/VaultSafariMac.appex/Contents/Info.plist")
    safari_ext = safari.get("NSExtension") if isinstance(safari.get("NSExtension"), dict) else {}
    if (
        safari.get("CFBundleIdentifier") != "com.nckrtl.vault.mac.safari"
        or safari.get("CFBundleExecutable") != "VaultSafariMac"
        or safari.get("CFBundlePackageType") != "XPC!"
        or safari_ext.get("NSExtensionPointIdentifier") != "com.apple.Safari.web-extension"
        or safari.get("CFBundleShortVersionString") != want_version
        or safari.get("CFBundleVersion") != host_bundle_version
        or safari.get("VaultKeychainGroup") != EXPECTED_KEYCHAIN_GROUP
    ):
        fail(
            "VaultSafariMac.appex/Contents/Info.plist metadata mismatch: "
            f"id={safari.get('CFBundleIdentifier')!r} exec={safari.get('CFBundleExecutable')!r} "
            f"pkg={safari.get('CFBundlePackageType')!r} ext={safari_ext.get('NSExtensionPointIdentifier')!r} "
            f"ver={safari.get('CFBundleShortVersionString')!r} build={safari.get('CFBundleVersion')!r} "
            f"keychain={safari.get('VaultKeychainGroup')!r}"
        )

    launch_agent_text, launch_agent = load_xml_plist(LAUNCH_AGENT_PATH)
    if "<!--" in launch_agent_text:
        fail(f"{LAUNCH_AGENT_PATH}: XML comments are not permitted")
    if len(re.findall(r"<key>", launch_agent_text)) != 5 or re.search(r"<key[\s/]", launch_agent_text):
        fail(f"{LAUNCH_AGENT_PATH}: must declare strictly 5 <key> elements")
    expected_launch_agent = {
        "Label": EXPECTED_CONNECTED_SERVICE,
        "BundleProgram": "Contents/MacOS/Vault",
        "ProgramArguments": ["Vault", "--connected-apps-agent"],
        "MachServices": {EXPECTED_CONNECTED_SERVICE: True},
    }
    if launch_agent != expected_launch_agent or launch_agent["MachServices"][EXPECTED_CONNECTED_SERVICE] is not True:
        fail(f"{LAUNCH_AGENT_PATH}: unexpected Connected Apps LaunchAgent plist: {launch_agent!r}")

print(
    f"bundle-macos-unsigned: verified Vault.app {want_version} ({host_bundle_version}) "
    f"commit {want_commit} ({len(regular_files)} files, 4 arm64 macOS executables + 1 arm64 dylib)"
)
PY

if [[ -n "$OUT_DIR" ]]; then
  mkdir -p "$OUT_DIR"
  rm -rf "$OUT_DIR/Vault.app"
  ditto --norsrc --noextattr --noacl "$STAGE_APP" "$OUT_DIR/Vault.app"
fi

if [[ -n "$ZIP_OUT" ]]; then
  mkdir -p "$(dirname "$ZIP_OUT")"
  ZIP_BASENAME="$(basename "$ZIP_OUT")"
  SHA256="$(shasum -a 256 "$TMP_ZIP" | awk '{print $1}')"
  mv -f "$TMP_ZIP" "$ZIP_OUT"
  printf '%s  %s\n' "$SHA256" "$ZIP_BASENAME" > "${ZIP_OUT}.sha256"
  echo "bundle-macos-unsigned: wrote $ZIP_OUT (sha256=$SHA256) and ${ZIP_OUT}.sha256"
fi
