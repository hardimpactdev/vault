#!/usr/bin/env python3
"""Capture public demo screens on a named iOS simulator, failing on missing captures."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time
import uuid


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, capture_output=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device", help="Simulator UDID (never a physical device)")
    parser.add_argument("app", type=Path, help="Debug simulator Vault.app")
    parser.add_argument("out", type=Path, help="New or empty output directory")
    parser.add_argument("screens", nargs="*")
    args = parser.parse_args()
    screens = args.screens or ["locked", "list", "detail:login-GitHub", "detail:db-Production",
        "detail:ssh-Deploy key", "detail:card-Amex Business", "health", "trash", "settings",
        "sheet:login", "sheet:database", "sheet:properties", "sheet:folders", "sheet:pending"]
    devices = json.loads(run("xcrun", "simctl", "list", "devices", "available", "--json").stdout)
    device = next((d for group in devices["devices"].values() for d in group if d["udid"] == args.device), None)
    if device is None:
        parser.error("Choose an available simulator UDID from xcrun simctl list devices.")
    if not args.app.is_dir():
        parser.error("The simulator app does not exist. Build Debug first.")
    if args.out.exists() and any(args.out.iterdir()):
        parser.error("Use an empty output directory so stale captures cannot pass validation.")
    args.out.mkdir(parents=True, exist_ok=True)
    if device["state"] != "Booted":
        run("xcrun", "simctl", "boot", args.device)
    run("xcrun", "simctl", "bootstatus", args.device, "-b")
    run("xcrun", "simctl", "install", args.device, str(args.app.resolve()))
    container = Path(run("xcrun", "simctl", "get_app_container", args.device, "com.nckrtl.vault", "data").stdout.strip())
    marker = container / "tmp" / "vault-demo-ready"
    original = run("xcrun", "simctl", "ui", args.device, "appearance").stdout.strip()
    captures = []
    try:
        for appearance in ["dark", "light"]:
            run("xcrun", "simctl", "ui", args.device, "appearance", appearance)
            for index, screen in enumerate(screens, 1):
                nonce = str(uuid.uuid4())
                env = dict(os.environ, SIMCTL_CHILD_VAULT_UI_DEMO="1", SIMCTL_CHILD_VAULT_UI_SCREEN=screen,
                           SIMCTL_CHILD_VAULT_UI_CAPTURE_NONCE=nonce)
                run("xcrun", "simctl", "launch", "--terminate-running-process", args.device, "com.nckrtl.vault", env=env)
                deadline = time.monotonic() + 60
                while not (marker.exists() and marker.read_text() == nonce):
                    if time.monotonic() >= deadline:
                        raise RuntimeError(f"Demo did not become ready: {screen}. Use a current Debug build.")
                    time.sleep(0.25)
                name = screen.replace(":", "-").replace(" ", "_").replace("/", "_")
                path = args.out / f"{appearance}-{index:02d}-{name}.png"
                run("xcrun", "simctl", "io", args.device, "screenshot", str(path))
                if not path.is_file() or path.stat().st_size < 1024:
                    raise RuntimeError(f"Missing or empty capture: {path}")
                captures.append(path.name)
    finally:
        subprocess.run(["xcrun", "simctl", "terminate", args.device, "com.nckrtl.vault"], capture_output=True)
        if original in ("light", "dark"):
            run("xcrun", "simctl", "ui", args.device, "appearance", original)
    (args.out / "captures.json").write_text(json.dumps({"device": device["name"], "captures": captures}, indent=2) + "\n")
    print(f"Captured {len(captures)} screens in {args.out}. Inspect each image before accepting the build.")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"Command failed: {error.cmd}\n{error.stderr}") from error
