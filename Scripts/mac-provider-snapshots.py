#!/usr/bin/env python3
"""Capture public native-provider view fixtures. No installed app or vault access."""
import argparse
import base64
import json
import os
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("app", type=Path)
parser.add_argument("out", type=Path)
args = parser.parse_args()
args.out.mkdir(parents=True, exist_ok=False)
captures = []
for state in ("opening", "busy", "unlock", "create", "passkey", "error", "quillpad", "chooser",
              "many", "many-bottom", "long-error", "long-error-bottom"):
    env = dict(os.environ, VAULT_UI_DEMO="1", VAULT_UI_SCREEN="provider-" + state)
    if state.startswith(("many", "long-error")):
        env["VAULT_PROVIDER_MAX_HEIGHT"] = "390"
    result = subprocess.run([str(args.app.resolve() / "Contents/MacOS/Vault"), "-ApplePersistenceIgnoreState", "YES"],
                            env=env, capture_output=True, text=True, timeout=60)
    diagnostic = "\n".join(line for line in result.stdout.splitlines() if not line.startswith("VAULT_SNAPSHOT|"))
    (args.out / (state + ".log")).write_text(result.stderr + diagnostic)
    if result.returncode:
        raise SystemExit("Provider fixture failed: " + state + " (" + str(result.returncode) + "): " + diagnostic)
    found = []
    for line in result.stdout.splitlines():
        if line.startswith("VAULT_SNAPSHOT|"):
            _, name, encoded = line.split("|", 2)
            path = args.out / (name + ".png")
            path.write_bytes(base64.b64decode(encoded, validate=True))
            found.append(path.name)
    if len(found) != 2:
        raise SystemExit("Expected two provider captures: " + state)
    captures.extend(found)
(args.out / "captures.json").write_text(json.dumps(captures, indent=2) + "\n")
print("Captured", len(captures), "public provider PNGs in", args.out)
