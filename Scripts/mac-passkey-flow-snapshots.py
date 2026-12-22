#!/usr/bin/env python3
"""Capture public browser-passkey attempt/error fixtures; no real vault access."""
import argparse
import base64
import os
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("app", type=Path)
parser.add_argument("out", type=Path)
args = parser.parse_args()
args.out.mkdir(parents=True, exist_ok=False)
for state in ("passkey-unlock", "passkey-loading", "passkey-using", "passkey", "passkey-error"):
    env = dict(os.environ, VAULT_UI_DEMO="1", VAULT_UI_SCREEN="chrome-" + state, VAULT_PASSKEY_SNAPSHOTS="1")
    result = subprocess.run([str(args.app.resolve() / "Contents/MacOS/Vault"), "-ApplePersistenceIgnoreState", "YES"],
                            env=env, capture_output=True, text=True, timeout=60)
    diagnostic = "\n".join(line for line in result.stdout.splitlines() if not line.startswith("VAULT_SNAPSHOT|"))
    (args.out / (state + ".log")).write_text(result.stderr + diagnostic)
    if result.returncode:
        raise SystemExit("Passkey fixture failed: " + state + " (" + str(result.returncode) + "): " + diagnostic)
    found = 0
    for line in result.stdout.splitlines():
        if line.startswith("VAULT_SNAPSHOT|"):
            _, name, encoded = line.split("|", 2)
            mode = name.rsplit("-", 1)[1]
            (args.out / (state + "-" + mode + ".png")).write_bytes(base64.b64decode(encoded, validate=True))
            found += 1
    if found != 2:
        raise SystemExit("Expected light/dark captures: " + state)
print("Captured 10 public browser-passkey PNGs in", args.out)
