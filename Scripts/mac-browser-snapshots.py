#!/usr/bin/env python3
"""Capture public Chrome request panels, including their actual native window bounds."""
import argparse
import base64
import os
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("app", type=Path)
parser.add_argument("out", type=Path)
parser.add_argument("--surface", choices=["chrome", "provider", "access", "conn-passkey"], default="chrome")
parser.add_argument("states", nargs="*")
args = parser.parse_args()
if not args.states:
    args.states = (["choose", "one", "verify", "verify-password", "locked", "none", "error", "create", "create-verify",
                    "create-verify-password"] if args.surface == "conn-passkey"
                   else ["passkey-none", "passkey-error", "passkey-loading", "passkey-unlock", "passkey", "create"])
args.out.mkdir(parents=True, exist_ok=False)
for state in args.states:
    env = dict(os.environ, VAULT_UI_DEMO="1", VAULT_UI_SCREEN=args.surface + "-" + state, VAULT_PASSKEY_SNAPSHOTS="1")
    result = subprocess.run([str(args.app.resolve() / "Contents/MacOS/Vault"), "-ApplePersistenceIgnoreState", "YES"],
                            env=env, capture_output=True, text=True, timeout=60)
    diagnostic = "\n".join(line for line in result.stdout.splitlines() if not line.startswith("VAULT_SNAPSHOT|"))
    (args.out / (state + ".log")).write_text(result.stderr + diagnostic)
    if result.returncode:
        raise SystemExit("Browser fixture failed: " + state + ": " + diagnostic)
    found = 0
    for line in result.stdout.splitlines():
        if line.startswith("VAULT_SNAPSHOT|"):
            _, name, encoded = line.split("|", 2)
            appearance = name.rsplit("-", 1)[-1]
            (args.out / (state + "-" + appearance + ".png")).write_bytes(base64.b64decode(encoded, validate=True))
            found += 1
    if found != 2:
        raise SystemExit("Expected light and dark captures: " + state)
print("Captured browser panels in", args.out)
