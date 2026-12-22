#!/usr/bin/env python3
"""Install the regenerated web enum only on macOS; preserve upstream iOS ABI."""
import pathlib, sys
source, target = map(pathlib.Path, sys.argv[1:])
for generated in source.glob('*.swift'):
    if generated.name != 'BitwardenFido.swift':
        if generated.read_bytes() != (target / generated.name).read_bytes():
            raise SystemExit('Unexpected SDK binding change: ' + generated.name)
text = (source / 'BitwardenFido.swift').read_text()
for expected in ['    case webDefault', '        case 3: return .webDefault', '        case .webDefault:\n            writeInt(&buf, Int32(3))']:
    if text.count(expected) != 1:
        raise SystemExit('Unexpected web client data binding shape')
text = text.replace('    case webDefault', '    #if os(macOS)\n    case webDefault\n    #endif')
text = text.replace('        case 3: return .webDefault', '        #if os(macOS)\n        case 3: return .webDefault\n        #endif')
text = text.replace('        case .webDefault:\n            writeInt(&buf, Int32(3))', '        #if os(macOS)\n        case .webDefault:\n            writeInt(&buf, Int32(3))\n        #endif')
destination = target / 'BitwardenFido.swift'
destination.chmod(destination.stat().st_mode | 0o200)
destination.write_text(text)
