"""Remap Rust's prebuilt compiler_builtins debug paths in the Mac SDK archive."""

from pathlib import Path
import re
import shutil
import subprocess
import sys

# Rust's build root is already embedded in the distributed arm64 objects.
# Keep the byte length fixed so DWARF references and archive offsets stay valid.
source = b"/Users/runner/work/rust/rust/"
replacement = b"/rustup/toolchains/rustc/src/"
if len(source) != len(replacement):
    sys.exit("The DWARF path prefixes must have the same byte length")


def members(archive):
    # BSD ar stores the extended filename at the start of each member. Work by
    # offset so duplicate member names cannot overwrite one another on extraction.
    with archive.open("rb") as stream:
        if stream.read(8) != b"!<arch>\n":
            sys.exit(f"Invalid archive: {archive}")
        while header := stream.read(60):
            if len(header) != 60 or header[58:] != b"`\n":
                sys.exit(f"Invalid archive member in {archive}")
            size = int(header[48:58])
            start = stream.tell()
            name_size = int(header[3:16]) if header.startswith(b"#1/") else 0
            if not 0 <= name_size <= size:
                sys.exit(f"Invalid archive member size in {archive}")
            name = stream.read(name_size).rstrip(b"\0") if name_size else header[:16].rstrip(b" /")
            data = stream.read(size - name_size)
            if len(data) != size - name_size:
                sys.exit(f"Truncated archive member in {archive}")
            yield name, start + name_size, data
            stream.seek(start + size + size % 2)


def remap(archive, stage):
    libdir = subprocess.check_output(
        ["rustc", "--print", "target-libdir", "--target", "aarch64-apple-darwin"], text=True
    ).strip()
    (builtins,) = Path(libdir).glob("libcompiler_builtins-*.rlib")
    originals = {name: data for name, _, data in members(builtins) if source in data}
    if not originals:
        return
    loads = subprocess.check_output(["xcrun", "otool", "-l", builtins])
    objects = re.split(rb"^" + re.escape(bytes(builtins)) + rb"\((.+)\):$", loads, flags=re.M)
    commands = dict(zip(objects[1::2], objects[2::2]))
    sections = re.compile(
        rb"sectname __debug_(?:info|line|str)\s+segname __DWARF\s+"
        rb"addr \S+\s+size (\S+)\s+offset (\d+)"
    )

    # Never edit the sysroot, Cargo's cached objects or runtime strings. Only
    # patch a byte-identical copy of a toolchain object in the output archive.
    output = stage / archive.name
    shutil.copyfile(archive, output)
    count = 0
    with output.open("r+b") as result:
        for name, start, data in members(archive):
            if data != originals.get(name):
                continue
            for size, offset in sections.findall(commands[name]):
                offset = int(offset)
                debug = data[offset:offset + int(size, 0)]
                if source in debug:
                    result.seek(start + offset)
                    result.write(debug.replace(source, replacement))
                    count += debug.count(source)
    if count:
        output.replace(archive)
    print(f"Remapped {count} compiler_builtins DWARF paths")


if __name__ == "__main__":
    remap(Path(sys.argv[1]), Path(sys.argv[2]))
