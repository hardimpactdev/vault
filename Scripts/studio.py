#!/usr/bin/env python3
"""Build and open Vault Studio in the build VM. Only catalog checks run on the host."""
import argparse
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / '.build-studio'
CATALOG = ROOT / 'Studio/Common/catalog.json'
# Studio bundles Studio/Web, not the Safari extension, so it previews a checked copy of the popup.
SAFARI_FIXTURES = {name: (ROOT / 'SafariExtension/Resources' / name, ROOT / 'Studio/Web/safari' / name)
                   for name in ['setup.html', 'setup.js', 'icon-32.png']}


def sync_fixtures():
    for source, copy in SAFARI_FIXTURES.values():
        copy.parent.mkdir(parents=True, exist_ok=True)
        if not copy.exists() or copy.read_bytes() != source.read_bytes():
            copy.write_bytes(source.read_bytes())
            print(f'Updated {copy.relative_to(ROOT)}', flush=True)


def check_catalog():
    entries = json.loads(CATALOG.read_text())
    ids = [entry['id'] for entry in entries]
    assert len(ids) == len(set(ids)), 'Duplicate surface ids'
    for entry in entries:
        assert entry['states'] and entry['trigger'] and entry['actions'], entry['id']
        states = [state['id'] for state in entry['states']]
        assert len(states) == len(set(states)), entry['id'] + ': duplicate states'
        assert set(entry['platforms']) <= {'Mac', 'iPhone', 'iPad', 'Extension'}, entry['id']
        assert all((ROOT / source).is_file() for source in entry['sources']), entry['id'] + ': missing source'
        assert all(node in ids for node in entry['flow']), entry['id'] + ': missing flow destination'
        assert entry['components'] and entry['width'] > 0 and entry['height'] > 0, entry['id']
    for name, (source, copy) in SAFARI_FIXTURES.items():
        assert copy.is_file() and copy.read_bytes() == source.read_bytes(), \
            f'Studio/Web/safari/{name} differs from the Safari resource; run Scripts/studio.py --sync-fixtures'
    print(f'Catalog valid: {len(entries)} surfaces, {sum(len(e["states"]) for e in entries)} states.', flush=True)
    return entries


@contextmanager
def gui_lock():
    lock = Path('/tmp/vm-gui.lock')
    while True:
        try:
            lock.mkdir()
            break
        except FileExistsError:
            print('Waiting for the VM GUI lock…', flush=True)
            time.sleep(20)
    try:
        yield
    finally:
        lock.rmdir()


def disk_guard(name):
    guard = Path.home() / 'bin/vm-disk-guard'
    if guard.exists():
        with (BUILD / f'disk-{name}.log').open('w') as log:
            result = subprocess.run([str(guard), '--dry-run', '--no-simulators'], stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            print(f'Disk guard reported a warning; see {BUILD / ("disk-" + name + ".log")}.', flush=True)


def build(mobile=False):
    env = dict(os.environ)
    env['PATH'] = '/opt/homebrew/bin:' + str(Path.home() / '.cargo/bin') + ':' + env.get('PATH', '')
    # The outer runner checks disk pressure. The nested agent script must not
    # sweep other tasks or fail because the shared Agent folder is at its quota.
    env['VM_BUILD_GUARD_ACTIVE'] = '1'
    env['VM_DISK_GUARD'] = '/usr/bin/true'
    subprocess.run(['xcodegen', 'generate'], cwd=ROOT, env=env, check=True, stdout=subprocess.DEVNULL)
    scheme = 'VaultStudioMobile' if mobile else 'VaultStudio'
    destination = 'generic/platform=iOS Simulator' if mobile else 'platform=macOS'
    log_path = BUILD / ('mobile-build.log' if mobile else 'build.log')
    with log_path.open('w') as log:
        result = subprocess.run(['xcodebuild', '-scheme', scheme, '-configuration', 'Debug', '-destination', destination,
            '-derivedDataPath', str(BUILD / 'DerivedData'), '-jobs', '4', 'build'], cwd=ROOT, env=env,
            stdout=log, stderr=subprocess.STDOUT)
    if result.returncode:
        print(f'Build failed. See {log_path}.', file=sys.stderr, flush=True)
        return None
    suffix = 'Debug-iphonesimulator/VaultStudioMobile.app' if mobile else 'Debug/VaultStudio.app'
    app = BUILD / 'DerivedData/Build/Products' / suffix
    print(f'Built {app}', flush=True)
    return app


def sources():
    roots = [ROOT / folder for folder in ['Studio', 'Mac', 'Shared', 'Packages/VaultCore/Sources', 'Vault', 'AutoFill', 'ChromeExtension']]
    roots.append(ROOT.parent / 'design-kit/DesignKit/Sources')
    return {str(p): p.stat().st_mtime_ns for root in roots for p in root.rglob('*')
            if p.is_file() and p.suffix in {'.swift', '.json', '.js', '.html', '.css'}} | {
                str(ROOT / 'project.yml'): (ROOT / 'project.yml').stat().st_mtime_ns}


def capture(app, args):
    directory = Path(args.capture).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, VAULT_UI_DEMO='1', VAULT_STUDIO_CAPTURE='1')
    if args.surface:
        env['VAULT_STUDIO_SURFACE'] = args.surface
    if args.state:
        env['VAULT_STUDIO_STATE'] = args.state
    rendered = []
    layouts = []
    if getattr(args, "audit_layout", False):
        env["VAULT_STUDIO_LAYOUT_AUDIT"] = "1"
    with gui_lock(), (directory / 'capture.log').open('w') as log:
        process = subprocess.Popen([str(app / 'Contents/MacOS/VaultStudio')], env=env,
            stdout=subprocess.PIPE, stderr=log, text=True)
        try:
            for line in process.stdout:
                if line.startswith('VAULT_SNAPSHOT|'):
                    _, name, data = line.strip().split('|', 2)
                    (directory / (name + '.png')).write_bytes(base64.b64decode(data, validate=True))
                    print(f'Captured {name}', flush=True)
                elif line.startswith('STUDIO_RENDERED|'):
                    _, surface, state, appearance = line.strip().split('|')
                    rendered.append(dict(surface=surface, state=state, appearance=appearance))
                elif line.startswith('STUDIO_LAYOUT|'):
                    layouts.append(json.loads(line.split('|', 1)[1]))
                else:
                    log.write(line)
            result = process.wait()
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)
    entries = check_catalog()
    expected = {(e['id'], s['id'], appearance) for e in entries
                if ('Mac' in e['platforms'] or 'Extension' in e['platforms']) and (not args.surface or e['id'] == args.surface)
                for s in e['states'] if not args.state or s['id'] == args.state for appearance in ['light', 'dark']}
    actual = {(r['surface'], r['state'], r['appearance']) for r in rendered}
    (directory / 'coverage.json').write_text(json.dumps(dict(rendered=rendered, missing=sorted(expected-actual)), indent=2) + '\n')
    (directory / 'layout-audit.json').write_text(json.dumps(layouts, indent=2) + '\n')
    expected_layouts = {(*key, viewport) for key in expected for viewport in ['compact', 'large']}
    actual_layouts = {(r['surface'], r['state'], r['appearance'], r['viewport']) for r in layouts}
    layout_complete = not getattr(args, 'audit_layout', False) or (
        actual_layouts == expected_layouts and len(layouts) == len(expected_layouts) and all(row['contained'] for row in layouts))
    if result or actual != expected or not actual or not layout_complete:
        raise SystemExit(f'Capture incomplete: {len(actual)}/{len(expected)} states. See {directory}.')
    print(f'Captured {len(actual)} appearance/state combinations in {directory}.', flush=True)
    if layouts:
        print(f'Layout audit passed: {len(layouts)} compact/large canvas checks.', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check-catalog', action='store_true')
    parser.add_argument('--sync-fixtures', action='store_true', help='Copy the Safari popup into Studio/Web/safari')
    parser.add_argument('--build-only', action='store_true')
    parser.add_argument('--mobile', action='store_true', help='Build the iPhone/iPad simulator app')
    parser.add_argument('--watch', action='store_true', help='Rebuild after source changes; keep the last good app on errors')
    parser.add_argument('--capture', metavar='DIRECTORY')
    parser.add_argument('--audit-layout', action='store_true', help='Also capture and check every preview at compact and large canvas sizes')
    parser.add_argument('--surface')
    parser.add_argument('--state')
    args = parser.parse_args()
    if args.sync_fixtures:
        sync_fixtures()
    entries = check_catalog()
    if args.surface and args.surface not in {e['id'] for e in entries}:
        parser.error('Unknown surface')
    if args.state and (not args.surface or args.state not in {s['id'] for e in entries if e['id'] == args.surface for s in e['states']}):
        parser.error('--state needs a valid --surface and state')
    if args.check_catalog:
        return
    if not platform.node().split('.')[0].startswith(os.environ.get('VAULT_BUILD_VM', 'build-vm')):
        raise SystemExit('Build, run and capture Vault Studio in the build VM (VAULT_BUILD_VM, default build-vm). Catalog checks may run anywhere.')
    if args.mobile and not args.build_only:
        parser.error('Use --mobile --build-only, then install and open through the Device panel.')
    BUILD.mkdir(exist_ok=True)
    disk_guard('before')
    process = None
    try:
        app = build(args.mobile)
        if app is None:
            raise SystemExit(1)
        if args.capture:
            capture(app, args)
            return
        if args.build_only:
            return
        previous = sources()
        while True:
            with gui_lock():
                log = (BUILD / 'app.log').open('a')
                process = subprocess.Popen([str(app / 'Contents/MacOS/VaultStudio'), '-ApplePersistenceIgnoreState', 'YES'],
                    stdout=log, stderr=subprocess.STDOUT)
                log.close()
            print('Vault Studio is open. Close it to stop.' + (' Save a source file to rebuild.' if args.watch else ''), flush=True)
            while process.poll() is None:
                time.sleep(1)
                current = sources() if args.watch else previous
                if current != previous:
                    previous = current
                    time.sleep(0.5)
                    candidate = build()
                    if candidate is not None:
                        process.terminate()
                        process.wait(timeout=10)
                        app = candidate
                        break
            else:
                break
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        disk_guard('after')


if __name__ == '__main__':
    main()
