#!/usr/bin/env python3
"""Capture Mac public demo screens without installing or reading a real account."""
import argparse
import base64
import json
import os
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--unlock', action='store_true', help='Returning-user Touch ID, password and account form, and first-launch sign-in captures')
parser.add_argument('--headers', action='store_true', help='Native scrolled header captures using public fixtures only')
parser.add_argument('--search', action='store_true', help='Native search captures: before, focused, typed and dismissed')
parser.add_argument('--ssh', action='store_true', help='Saved and generated SSH private key controls, hidden and revealed')
parser.add_argument('--menubar', action='store_true', help='Menu bar flyout with recent, no and locked SSH activity, and the icon at each fill')
parser.add_argument('--ssh-grace', action='store_true', help='SSH approval with the 1 minute note, every follow-up popover, and the flyout with a waiting request')
parser.add_argument('app', type=Path)
parser.add_argument('out', type=Path)
args = parser.parse_args()
if args.out.exists() and any(args.out.iterdir()):
    parser.error('Use a new or empty output directory.')
args.out.mkdir(parents=True, exist_ok=True)
capture_env = dict(os.environ, VAULT_UI_DEMO='1', VAULT_UI_SNAPSHOTS='-')
if args.unlock:
    capture_env['VAULT_UI_SCREEN'] = 'unlock'
if args.headers:
    capture_env['VAULT_UI_HEADER_SNAPSHOTS'] = '1'
if args.search:
    capture_env['VAULT_UI_SEARCH_SNAPSHOTS'] = '1'
if args.ssh:
    capture_env['VAULT_UI_SSH_SNAPSHOTS'] = '1'
if args.menubar:
    capture_env['VAULT_UI_MENUBAR_SNAPSHOTS'] = '1'
if args.ssh_grace:
    capture_env['VAULT_UI_SSH_GRACE_SNAPSHOTS'] = '1'
result = subprocess.run([str(args.app.resolve() / 'Contents/MacOS/Vault'), '-ApplePersistenceIgnoreState', 'YES'],
    env=capture_env, capture_output=True, text=True, timeout=180)
(args.out / 'capture.log').write_text(result.stderr + '\n'.join(line for line in result.stdout.splitlines() if not line.startswith('VAULT_SNAPSHOT|')))
result.check_returncode()
names = []
for line in result.stdout.splitlines():
    if not line.startswith('VAULT_SNAPSHOT|'):
        continue
    _, name, encoded = line.split('|', 2)
    if Path(name).name != name:
        raise RuntimeError('Invalid capture name')
    data = base64.b64decode(encoded, validate=True)
    if not data.startswith(b'\x89PNG\r\n\x1a\n') or len(data) < 1024:
        raise RuntimeError(f'Invalid PNG: {name}')
    (args.out / f'{name}.png').write_bytes(data)
    names.append(name)
expected_headers = {f'{screen}-{mode}' for screen in ['vault-list', 'vault-editor',
    'vault-editor-database', 'vault-editor-card', 'vault-editor-ssh',
    'vault-editor-rest', 'vault-editor-bottom', 'vault-health', 'vault-trash', 'vault-settings', 'vault-detail'] for mode in ['light', 'dark']}
expected_search = {f'search-{state}-{mode}' for state in ['before', 'focused', 'typed', 'dismissed', 'tags']
                   for mode in ['light', 'dark']}
expected_search |= {f'trash-search-{state}-{mode}' for state in ['typed', 'cleared']
                    for mode in ['light', 'dark']}
expected_unlock = {f'unlock-{state}-{mode}' for state in ['pending', 'password', 'password-filled', 'password-error', 'account', 'first'] for mode in ['light', 'dark']}
expected_ssh = {f'ssh-{screen}-{mode}' for screen in ['saved-hidden', 'saved-shown', 'new-hidden', 'new-shown', 'new-shown-scrolled'] for mode in ['light', 'dark']}
expected_menubar = {f'menubar-{state}-{mode}' for state in ['recent', 'empty', 'locked', 'icons'] for mode in ['light', 'dark']}
expected_grace = {f'grace-{state}-{mode}' for state in ['touch-id', 'touch-id-forwarded', 'signed', 'signed-after-wait', 'ended',
                  'waiting-local', 'waiting-forwarded', 'burst', 'cancelled', 'flyout'] for mode in ['light', 'dark']}
complete = set(names) == expected_grace if args.ssh_grace else set(names) == expected_menubar if args.menubar else set(names) == expected_ssh if args.ssh else set(names) == expected_unlock if args.unlock else set(names) == expected_search if args.search else set(names) == expected_headers if args.headers else (
    len(names) >= 46 and all(any(n.startswith(a) for n in names) for a in ['light-', 'dark-']))
if not complete or len(set(names)) != len(names):
    raise RuntimeError(f'Incomplete capture: {len(names)} screens')
(args.out / 'captures.json').write_text(json.dumps(names, indent=2) + '\n')
print(f'Captured {len(names)} screens in {args.out}. Inspect each PNG before acceptance.')
