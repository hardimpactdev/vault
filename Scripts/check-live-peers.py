#!/usr/bin/env python3
"""Read-only pre-install check of the peers expected by Release Vault."""
from pathlib import Path
import re
import subprocess
import sys


def audit(path, identifier, team=None):
    if not Path(path).exists():
        print(f"FAIL {path} is missing")
        return False
    requirement = f'identifier "{identifier}" and anchor apple'
    if team:
        requirement += f' generic and certificate leaf[subject.OU] = "{team}"'
    verify = subprocess.run(["/usr/bin/codesign", "--verify", "-R=" + requirement, path],
                            capture_output=True, text=True)
    metadata = subprocess.run(["/usr/bin/codesign", "-dvvv", path], capture_output=True, text=True)
    fields = dict(re.findall(r"^([\w ]+)=(.+)$", metadata.stderr, re.MULTILINE))
    flags = re.search(r"flags=0x([0-9a-fA-F]+)", metadata.stderr)
    problems = []
    if verify.returncode or metadata.returncode:
        problems.append(verify.stderr.strip() or "missing signature information")
    if fields.get("Identifier") != identifier:
        problems.append(f"expected {identifier}")
    if team:
        if fields.get("TeamIdentifier") != team:
            problems.append(f"expected team {team}")
        if not re.search(r"^Authority=(Developer ID Application:|Apple Mac OS Application Signing)", metadata.stderr, re.M):
            problems.append("requires Developer ID or Mac App Store signing")
    elif not fields.get("Platform identifier", "").isdigit() or int(fields["Platform identifier"]) <= 0:
        problems.append("expected Apple platform binary")
    if not flags or not int(flags[1], 16) & 0x10000:
        problems.append("Hardened Runtime missing")
    print("FAIL" if problems else "PASS", path, fields.get("Identifier"), fields.get("TeamIdentifier"),
          flags[0] if flags else "flags unknown", ", ".join(problems))
    return not problems


if __name__ == "__main__":
    results = [audit("/usr/bin/ssh", "com.apple.ssh"),
               audit("/Applications/Google Chrome.app", "com.google.Chrome", "EQHXZ8M8AV"),
               audit("/Applications/Conn.app", "dev.hardimpact.conn", "9SVJ4SYB9B")]
    sys.exit(0 if all(results) else 1)
