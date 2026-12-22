#!/usr/bin/env python3
"""Package shared field detection and UI or check generated resources without writing."""
import argparse
import os
from pathlib import Path
import re
import tempfile

root = Path(__file__).resolve().parent.parent
chrome = root / 'ChromeExtension'
source = root / 'SafariExtension'
output = source / 'Resources'
alias = 'globalThis.chrome ??= globalThis.browser;\n'


def content_script(path, function, binding):
    """Inline the same classic scripts that Chrome installs before calling pageFields."""
    text = path.read_text()
    text = re.sub(r'^import "\./([a-z-]+\.js)";$', lambda m: (chrome / m[1]).read_text(), text, flags=re.M)
    export = f'export function {function}('
    if text.count(export) != 1 or re.search(r'^import\b', text, re.M):
        raise ValueError(f'Unexpected module syntax in {path}')
    return text.replace(export, f'globalThis.{binding} = function {function}(') + ';\n'


def resources():
    for name in ['background.js', 'manifest.json', 'setup.html', 'setup.js']:
        yield name, (source / name).read_bytes()
    for name in ['inline.js', 'picker.js', 'picker.html', 'icon-16.png', 'icon-32.png', 'icon-128.png']:
        prefix = alias.encode() if name.endswith('.js') else b''
        yield name, prefix + (chrome / name).read_bytes()
    content = (alias + 'globalThis.__vaultSafariDocument ??= crypto.randomUUID();\n'
               + content_script(chrome / 'fields.js', 'pageFields', '__vaultPageFields')
               + content_script(source / 'password-fields.js', 'passwordFields', '__vaultPasswordFields')
               + (source / 'password-capture.js').read_text())
    yield 'content.js', content.encode()


def write(target, data):
    # Concurrent Xcode targets must never see a partially written resource.
    fd, temporary = tempfile.mkstemp(dir=output, prefix='.' + target.name)
    try:
        with os.fdopen(fd, 'wb') as file:
            file.write(data)
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='fail on missing, stale or unexpected resources')
    check = parser.parse_args().check
    expected = dict(resources())
    if not check:
        output.mkdir(exist_ok=True)
    drift = []
    for name, data in expected.items():
        target = output / name
        if target.is_file() and target.read_bytes() == data:
            continue
        if check:
            drift.append(name)
        else:
            write(target, data)
    if check:
        drift.extend(p.name for p in output.glob('*') if not p.name.startswith('.') and p.name not in expected)
        if drift:
            raise SystemExit('Safari resource drift: ' + ', '.join(sorted(drift)))
        print(f'{len(expected)} Safari resources verified byte for byte, 0 drift')


if __name__ == '__main__':
    main()
