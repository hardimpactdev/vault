#!/usr/bin/env bash
# Build and package a clean, unsigned iOS device (iphoneos / arm64) Vault.app bundle
# for Orbit's secretless Apple signing pipeline.
#
# Usage:
#   Scripts/bundle-ios-unsigned.sh --version <semver> --commit <40-hex-sha> [--out <dir>] [--zip <archive.zip>]
#
# Behavior:
#   - Captures CALLER_PWD before changing directory so relative --out / --zip paths resolve
#     identically from any working directory.
#   - Verifies Safari extension resources are synced (`Scripts/build-safari-resources.py --check`).
#   - Generates Vault.xcodeproj with XcodeGen and builds Release iphoneos (`generic/platform=iOS`)
#     without code signing, passing `AppIdentifierPrefix=9SVJ4SYB9B.` so `VaultKeychainGroup`
#     expands to `9SVJ4SYB9B.com.nckrtl.vault.shared` in all three Info.plists.
#   - Stages Vault.app in a clean temporary directory, strips any `_CodeSignature` /
#     `embedded.mobileprovision` / Finder metadata if present, stamps `VaultCommit` in
#     `Vault.app/Info.plist`, normalizes permissions (0755 dirs & 3 executables, 0644 files),
#     and self-validates the staged bundle and resulting ZIP (including full 64-bit Mach-O
#     `PLATFORM_IOS` inspection and Info.plist contract checks).
#   - Packages `<zip>` via `ditto -ck --norsrc --keepParent` and writes `<zip>.sha256`
#     (`<64-hex>  <basename>\n`).
set -euo pipefail

CALLER_PWD="$PWD"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

die() {
  echo "bundle-ios-unsigned: $*" >&2
  exit 1
}

usage() {
  cat >&2 <<'USAGE'
usage:
  Scripts/bundle-ios-unsigned.sh --version <semver> --commit <40-hex-sha> [--out <dir>] [--zip <archive.zip>]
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

# Verify the iOS arm64 Bitwarden SDK slice against git-committed Vendor/BitwardenSdk/SHA256SUMS
# before linking it into the unsigned release bundle (guards against mutable CI cache poisoning).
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
slice_dir = xcframework / "ios-arm64"
prefix = "BitwardenFFI.xcframework/ios-arm64/"

def fail(msg: str) -> None:
    raise SystemExit(f"bundle-ios-unsigned: Bitwarden SDK verification failed: {msg}")

if xcframework.is_symlink() or not xcframework.is_dir():
    fail("missing or symlinked BitwardenFFI.xcframework")
if slice_dir.is_symlink() or not slice_dir.is_dir():
    fail("missing or symlinked BitwardenFFI.xcframework/ios-arm64")

expected: dict[str, str] = {}
for lineno, raw_line in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
    if not raw_line:
        continue
    m = re.fullmatch(r"([0-9a-f]{64})  (.+)", raw_line)
    if not m:
        fail(f"malformed SHA256SUMS line {lineno}")
    digest, rel = m.group(1), m.group(2)
    if rel.startswith(prefix):
        if rel in expected:
            fail(f"duplicate SHA256SUMS entry: {rel}")
        expected[rel] = digest

if not expected:
    fail(f"no {prefix} entries found in {manifest_path}")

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
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        actual[rel] = h.hexdigest()

missing = sorted(set(expected) - set(actual))
extra = sorted(set(actual) - set(expected))
if missing or extra:
    fail(f"ios-arm64 file set mismatch (missing={missing}, extra={extra})")

mismatched = [rel for rel in sorted(expected) if actual[rel] != expected[rel]]
if mismatched:
    fail(f"ios-arm64 SHA-256 mismatch for: {mismatched}")

# Verify Info.plist routes the iphoneos arm64 slice exclusively to the verified ios-arm64 directory.
xc_info = xcframework / "Info.plist"
if xc_info.is_symlink() or not xc_info.is_file():
    fail("missing or symlinked BitwardenFFI.xcframework/Info.plist")
info = plistlib.loads(xc_info.read_bytes())
libs = info.get("AvailableLibraries") if isinstance(info, dict) else None
if not isinstance(libs, list):
    fail("BitwardenFFI.xcframework/Info.plist missing AvailableLibraries")
ios_device_libs = [
    lib for lib in libs
    if isinstance(lib, dict)
    and lib.get("SupportedPlatform") == "ios"
    and not lib.get("SupportedPlatformVariant")
]
if len(ios_device_libs) != 1:
    fail(f"expected exactly 1 iOS device library in XCFramework Info.plist, found {len(ios_device_libs)}")
ios_lib = ios_device_libs[0]
if (
    ios_lib.get("LibraryIdentifier") != "ios-arm64"
    or ios_lib.get("LibraryPath") != "libbitwarden_uniffi.a"
    or ios_lib.get("HeadersPath") != "Headers"
    or ios_lib.get("SupportedArchitectures") != ["arm64"]
):
    fail(f"unexpected iOS device library metadata in XCFramework Info.plist: {ios_lib}")

print(f"bundle-ios-unsigned: verified BitwardenFFI.xcframework/ios-arm64 ({len(actual)} files against SHA256SUMS)")
PY

python3 Scripts/build-safari-resources.py --check

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vault-ios-unsigned.XXXXXX")"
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
  -scheme Vault \
  -configuration Release \
  -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  -derivedDataPath "$DERIVED_DATA" \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  DEVELOPMENT_TEAM="" \
  AppIdentifierPrefix=9SVJ4SYB9B. \
  MARKETING_VERSION="$VERSION" \
  build

BUILT_APP="$DERIVED_DATA/Build/Products/Release-iphoneos/Vault.app"
[[ -d "$BUILT_APP" && ! -L "$BUILT_APP" ]] || die "expected built app at $BUILT_APP"

mkdir -p "$STAGE_ROOT"
ditto --norsrc --noextattr --noacl "$BUILT_APP" "$STAGE_APP"

# Strip any signing/provisioning/Finder metadata at any depth if present.
find "$STAGE_APP" -name '_CodeSignature' -exec rm -rf {} +
find "$STAGE_APP" -name 'embedded.mobileprovision' -exec rm -f {} +
find "$STAGE_APP" \( -name '.DS_Store' -o -name '._*' -o -name '__MACOSX' \) -exec rm -rf {} +

# Stamp the exact 40-char commit SHA into Vault.app/Info.plist.
/usr/bin/plutil -replace VaultCommit -string "$COMMIT" "$STAGE_APP/Info.plist"

# Reject symlinks or special files before normalizing Unix permissions.
python3 -I - "$STAGE_APP" <<'PY'
import os, stat, sys

app_root = sys.argv[1]
st_root = os.lstat(app_root)
if not stat.S_ISDIR(st_root.st_mode):
    raise SystemExit("bundle-ios-unsigned: staged Vault.app is not a directory")

executables = {
    "Vault",
    "PlugIns/VaultAutoFill.appex/VaultAutoFill",
    "PlugIns/VaultSafari.appex/VaultSafari",
}

def walk(dir_path, rel_prefix=""):
    os.chmod(dir_path, 0o755)
    for name in sorted(os.listdir(dir_path)):
        full = os.path.join(dir_path, name)
        rel = f"{rel_prefix}/{name}" if rel_prefix else name
        st = os.lstat(full)
        if stat.S_ISLNK(st.st_mode):
            raise SystemExit(f"bundle-ios-unsigned: symlink not permitted in unsigned bundle: Vault.app/{rel}")
        if stat.S_ISDIR(st.st_mode):
            walk(full, rel)
        elif stat.S_ISREG(st.st_mode):
            os.chmod(full, 0o755 if rel in executables else 0o644)
        else:
            raise SystemExit(f"bundle-ios-unsigned: special file type not permitted: Vault.app/{rel}")

walk(app_root)
PY

# Package into a temporary ZIP so we validate the exact final archive bytes before publishing.
TMP_ZIP="$WORK_DIR/vault-ios-arm64-unsigned.zip"
ditto -ck --norsrc --noextattr --noacl --keepParent "$STAGE_APP" "$TMP_ZIP"

# Strict self-validation matching verify-vault-ios in .github/workflows/apple-signing-inputs.yml.
python3 -I - "$TMP_ZIP" "$VERSION" "$COMMIT" <<'PY'
import plistlib
import re
import stat
import struct
import sys
import zipfile
from pathlib import Path

zip_path = Path(sys.argv[1])
want_version = sys.argv[2]
want_commit = sys.argv[3]

EXPECTED_KEYCHAIN_GROUP = "9SVJ4SYB9B.com.nckrtl.vault.shared"
APPROVED_EXECUTABLES = {
    "Vault.app/Vault",
    "Vault.app/PlugIns/VaultAutoFill.appex/VaultAutoFill",
    "Vault.app/PlugIns/VaultSafari.appex/VaultSafari",
}
ALLOWED_APPEX_DIRS = {
    "Vault.app/PlugIns/VaultAutoFill.appex",
    "Vault.app/PlugIns/VaultSafari.appex",
}
ALLOWED_BUNDLE_DIRS = {
    "Vault.app/DesignKit_DesignKit.bundle",
    "Vault.app/PlugIns/VaultAutoFill.appex/DesignKit_DesignKit.bundle",
    "Vault.app/PlugIns/VaultSafari.appex/DesignKit_DesignKit.bundle",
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
    "Vault.app/PlugIns/VaultSafari.appex/background.js",
    "Vault.app/PlugIns/VaultSafari.appex/content.js",
    "Vault.app/PlugIns/VaultSafari.appex/inline.js",
    "Vault.app/PlugIns/VaultSafari.appex/picker.js",
    "Vault.app/PlugIns/VaultSafari.appex/setup.js",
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

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64_ALL = 0
MH_EXECUTE = 2
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_VERSION_MIN_WATCHOS = 0x30
LC_VERSION_MIN_TVOS = 0x2F
LC_BUILD_VERSION = 0x32
PLATFORM_IOS = 2

def fail(msg: str) -> None:
    raise SystemExit(f"bundle-ios-unsigned: validation failed: {msg}")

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

def verify_ios_arm64_macho(name: str, data: bytes) -> None:
    if len(data) < 32:
        fail(f"{name}: truncated Mach-O binary ({len(data)} bytes)")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, _flags, _reserved = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != MH_MAGIC_64:
        fail(f"{name}: must be a thin 64-bit little-endian Mach-O (magic=0x{magic:08x})")
    if cputype != CPU_TYPE_ARM64:
        fail(f"{name}: must target arm64 (cputype=0x{cputype:08x})")
    if (cpusubtype & 0x00FFFFFF) != CPU_SUBTYPE_ARM64_ALL:
        fail(f"{name}: unexpected arm64 subtype 0x{cpusubtype:08x}")
    if filetype != MH_EXECUTE:
        fail(f"{name}: must be MH_EXECUTE (filetype={filetype})")
    if ncmds == 0 or sizeofcmds > len(data) - 32:
        fail(f"{name}: Mach-O load commands exceed file bounds")
    pos = 32
    end_cmds = 32 + sizeofcmds
    has_ios_platform = False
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
            if platform != PLATFORM_IOS:
                fail(f"{name}: LC_BUILD_VERSION platform={platform} (expected PLATFORM_IOS={PLATFORM_IOS})")
            has_ios_platform = True
        elif cmd == LC_VERSION_MIN_IPHONEOS:
            if cmdsize < 16:
                fail(f"{name}: truncated LC_VERSION_MIN_IPHONEOS command")
            has_ios_platform = True
        elif cmd in (LC_VERSION_MIN_MACOSX, LC_VERSION_MIN_TVOS, LC_VERSION_MIN_WATCHOS):
            fail(f"{name}: disallowed non-iOS LC_VERSION_MIN command 0x{cmd:x}")
        pos += cmdsize
    if pos != end_cmds:
        fail(f"{name}: Mach-O sizeofcmds mismatch")
    if not has_ios_platform:
        fail(f"{name}: missing iOS device platform load command (LC_BUILD_VERSION PLATFORM_IOS or LC_VERSION_MIN_IPHONEOS)")

with zip_path.open("rb") as fh:
    if fh.read(4) != b"PK\x03\x04":
        fail("archive missing ZIP local header magic")

seen_exact = set()
seen_lower = set()
regular_files = set()
explicit_dirs = set()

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
        if len(parts) >= 2 and parts[1].lower() == "plugins":
            if parts[1] != "PlugIns":
                fail(f"disallowed PlugIns directory casing: {raw_name!r}")
            if len(parts) == 2:
                if not is_dir:
                    fail(f"Vault.app/PlugIns must be a directory: {raw_name!r}")
            elif "/".join(parts[:3]) not in ALLOWED_APPEX_DIRS:
                fail(f"disallowed entry under Vault.app/PlugIns: {raw_name!r}")

        for idx, part in enumerate(parts):
            part_lower = part.lower()
            if part in ("__MACOSX", ".DS_Store") or part.startswith("._"):
                fail(f"disallowed metadata entry: {raw_name}")
            if part_lower == "_codesignature":
                fail(f"unsigned bundle must not contain _CodeSignature: {raw_name}")
            if part_lower in ("embedded.mobileprovision", "embedded.provisionprofile"):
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
            explicit_dirs.add(norm)
            continue

        if ifmt != stat.S_IFREG:
            fail(f"file entry has non-S_IFREG mode 0o{unix_mode:o}: {raw_name}")
        regular_files.add(norm)

        if norm in APPROVED_EXECUTABLES:
            if perm != 0o755:
                fail(f"executable {norm} must have mode 0o755, got 0o{perm:o}")
            verify_ios_arm64_macho(norm, zf.read(info))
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

    missing_execs = sorted(APPROVED_EXECUTABLES - regular_files)
    if missing_execs:
        fail(f"missing required executables: {missing_execs}")

    missing_js = sorted(ALLOWED_SAFARI_JS - regular_files)
    if missing_js:
        fail(f"missing required Safari JS files: {missing_js}")

    def load_plist(path: str) -> dict:
        if path not in regular_files:
            fail(f"missing required plist: {path}")
        obj = plistlib.loads(zf.read(path))
        if not isinstance(obj, dict):
            fail(f"{path}: expected plist dict")
        return obj

    host = load_plist("Vault.app/Info.plist")
    host_bundle_version = host.get("CFBundleVersion")
    if not isinstance(host_bundle_version, str) or not re.fullmatch(r"[0-9]+", host_bundle_version):
        fail(f"Vault.app/Info.plist: CFBundleVersion must be numeric string, got {host_bundle_version!r}")
    if (
        host.get("CFBundleIdentifier") != "com.nckrtl.vault"
        or host.get("CFBundleExecutable") != "Vault"
        or host.get("CFBundlePackageType") != "APPL"
        or "NSExtension" in host
        or host.get("CFBundleDisplayName") != "Vault"
        or host.get("CFBundleName") != "Vault"
        or host.get("CFBundleShortVersionString") != want_version
        or host.get("DTPlatformName") != "iphoneos"
        or host.get("CFBundleSupportedPlatforms") != ["iPhoneOS"]
        or host.get("VaultCommit") != want_commit
        or host.get("VaultKeychainGroup") != EXPECTED_KEYCHAIN_GROUP
    ):
        fail(
            "Vault.app/Info.plist metadata mismatch: "
            f"id={host.get('CFBundleIdentifier')!r} exec={host.get('CFBundleExecutable')!r} "
            f"display={host.get('CFBundleDisplayName')!r} name={host.get('CFBundleName')!r} "
            f"ver={host.get('CFBundleShortVersionString')!r} build={host_bundle_version!r} "
            f"platform={host.get('DTPlatformName')!r} supported={host.get('CFBundleSupportedPlatforms')!r} "
            f"commit={host.get('VaultCommit')!r} keychain={host.get('VaultKeychainGroup')!r}"
        )

    autofill = load_plist("Vault.app/PlugIns/VaultAutoFill.appex/Info.plist")
    autofill_ext = autofill.get("NSExtension") if isinstance(autofill.get("NSExtension"), dict) else {}
    if (
        autofill.get("CFBundleIdentifier") != "com.nckrtl.vault.autofill"
        or autofill.get("CFBundleExecutable") != "VaultAutoFill"
        or autofill.get("CFBundlePackageType") != "XPC!"
        or autofill_ext.get("NSExtensionPointIdentifier") != "com.apple.authentication-services-credential-provider-ui"
        or autofill.get("CFBundleShortVersionString") != want_version
        or autofill.get("CFBundleVersion") != host_bundle_version
        or autofill.get("VaultKeychainGroup") != EXPECTED_KEYCHAIN_GROUP
    ):
        fail(
            "VaultAutoFill.appex/Info.plist metadata mismatch: "
            f"id={autofill.get('CFBundleIdentifier')!r} exec={autofill.get('CFBundleExecutable')!r} "
            f"pkg={autofill.get('CFBundlePackageType')!r} ext={autofill_ext.get('NSExtensionPointIdentifier')!r} "
            f"ver={autofill.get('CFBundleShortVersionString')!r} build={autofill.get('CFBundleVersion')!r} "
            f"keychain={autofill.get('VaultKeychainGroup')!r}"
        )

    safari = load_plist("Vault.app/PlugIns/VaultSafari.appex/Info.plist")
    safari_ext = safari.get("NSExtension") if isinstance(safari.get("NSExtension"), dict) else {}
    if (
        safari.get("CFBundleIdentifier") != "com.nckrtl.vault.safari"
        or safari.get("CFBundleExecutable") != "VaultSafari"
        or safari.get("CFBundlePackageType") != "XPC!"
        or safari_ext.get("NSExtensionPointIdentifier") != "com.apple.Safari.web-extension"
        or safari.get("CFBundleShortVersionString") != want_version
        or safari.get("CFBundleVersion") != host_bundle_version
        or safari.get("VaultKeychainGroup") != EXPECTED_KEYCHAIN_GROUP
    ):
        fail(
            "VaultSafari.appex/Info.plist metadata mismatch: "
            f"id={safari.get('CFBundleIdentifier')!r} exec={safari.get('CFBundleExecutable')!r} "
            f"pkg={safari.get('CFBundlePackageType')!r} ext={safari_ext.get('NSExtensionPointIdentifier')!r} "
            f"ver={safari.get('CFBundleShortVersionString')!r} build={safari.get('CFBundleVersion')!r} "
            f"keychain={safari.get('VaultKeychainGroup')!r}"
        )

print(
    f"bundle-ios-unsigned: verified Vault.app {want_version} ({host_bundle_version}) "
    f"commit {want_commit} ({len(regular_files)} files, 3 arm64 iOS executables)"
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
  echo "bundle-ios-unsigned: wrote $ZIP_OUT (sha256=$SHA256) and ${ZIP_OUT}.sha256"
fi
