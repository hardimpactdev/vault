#!/usr/bin/env python3
"""Register the local Vault build for its exact unpacked Chrome extension ID."""
import json
import pathlib
import subprocess

app = pathlib.Path('/Applications/Vault.app')
subprocess.run(['codesign', '--verify', '--deep', '--strict', str(app)], check=True)
helper = app / 'Contents/Helpers/VaultChromeBridge'
subprocess.run(['codesign', '--verify', '--strict', '-R', '=anchor apple generic and identifier "com.nckrtl.vault.chrome-bridge" and certificate leaf[subject.OU] = "9SVJ4SYB9B"', str(helper)], check=True)
directory = pathlib.Path.home() / 'Library/Application Support/Google/Chrome/NativeMessagingHosts'
directory.mkdir(parents=True, exist_ok=True)
manifest = {
    'name': 'com.nckrtl.vault',
    'description': 'Vault password and verification-code filling',
    'path': str(app / 'Contents/Helpers/VaultChromeBridge'),
    'type': 'stdio',
    'allowed_origins': ['chrome-extension://bkpcobbgfbhdaphcoahmbbnkjcpaomgj/'],
}
target = directory / 'com.nckrtl.vault.json'
target.write_text(json.dumps(manifest, indent=2) + '\n')
target.chmod(0o600)
print(f'Registered {target}')
print(f'Load {pathlib.Path(__file__).resolve().parents[1] / "ChromeExtension"} in chrome://extensions (Load unpacked).')
print('Expected extension ID: bkpcobbgfbhdaphcoahmbbnkjcpaomgj')
