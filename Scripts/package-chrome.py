"""Build the Chrome Web Store ZIP from the manifest and its local dependencies."""
import hashlib
import json
from pathlib import Path
import re
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
EXTENSION = ROOT / "ChromeExtension"
DOCUMENTS = ("LICENSE", "THIRD_PARTY_NOTICES.md", "GPL-SOURCE-OFFER.md")


def assets(manifest):
    if manifest["manifest_version"] != 3 or manifest["name"] != "Vault":
        raise ValueError("Expected the Vault Manifest V3 extension")
    version = manifest["version"]
    if (not re.fullmatch(r"(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){0,3}", version)
            or not 1 <= max(map(int, version.split("."))) <= 65535):
        raise ValueError("Invalid Chrome version")
    action = manifest["action"]
    pending = [manifest["background"]["service_worker"], manifest["options_page"],
               action["default_popup"], *action["default_icon"].values(), *manifest["icons"].values()]
    pending.extend(manifest.get("chrome_url_overrides", {}).values())
    if "devtools_page" in manifest:
        pending.append(manifest["devtools_page"])
    if "options_ui" in manifest:
        pending.append(manifest["options_ui"]["page"])
    if "side_panel" in manifest:
        pending.append(manifest["side_panel"]["default_path"])
    for group in manifest["web_accessible_resources"]:
        pending.extend(group["resources"])
    for script in manifest.get("content_scripts", []):
        pending.extend(script.get("js", []))
        pending.extend(script.get("css", []))

    # Vault uses flat filenames, including literal injection lists in background.js.
    # Follow those references instead of shipping every file in the source directory.
    files = {}
    while pending:
        name = pending.pop()
        if not re.fullmatch(r"[a-zA-Z0-9_-]+\.(?:js|html|css|png)", name):
            raise ValueError(f"Unexpected extension path: {name}")
        if name in files:
            continue
        path = EXTENSION / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Missing, empty or linked extension file: {name}")
        files[name] = path.read_bytes()
        if path.suffix != ".png":
            pending.extend(re.findall(r"""["'](?:\./)?([\w./-]+\.(?:js|html|css|png))["']""",
                                      files[name].decode("utf-8")))
    return files


def package():
    path = EXTENSION / "manifest.json"
    if path.is_symlink():
        raise ValueError("Linked manifest")
    data = path.read_bytes()
    manifest = json.loads(data)
    files = assets(manifest)
    files["manifest.json"] = data
    for name in DOCUMENTS:
        path = ROOT / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Missing, empty or linked document: {name}")
        files[name] = path.read_bytes()

    out = ROOT / "dist"
    out.mkdir(exist_ok=True)
    name = f"vault-chrome-extension-{manifest['version']}.zip"
    with tempfile.TemporaryDirectory(dir=out) as work:
        archive = Path(work) / name
        with zipfile.ZipFile(archive, "w") as bundle:
            for filename, contents in sorted(files.items()):
                entry = zipfile.ZipInfo(filename)  # fixed timestamp and permissions
                entry.external_attr = 0o100644 << 16
                bundle.writestr(entry, contents, compress_type=zipfile.ZIP_DEFLATED)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        checksum = Path(work) / (name + ".sha256")
        checksum.write_text(f"{digest}  {name}\n")
        archive.replace(out / name)
        checksum.replace(out / checksum.name)
    print(f"{out / name} ({len(files)} files)\nSHA-256 {digest}")


if __name__ == "__main__":
    try:
        package()
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as error:
        raise SystemExit(f"Cannot package Chrome extension: {error}")
