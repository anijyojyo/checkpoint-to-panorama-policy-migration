"""Check the public Git index or a clean release tree for accidental private data.

An allowlist plus a few recognizable patterns; this does not certify ownership or
catch every form of confidential information. Review the diff before publishing.
"""

import ipaddress
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TOP = {
    "README.md",
    "CONTRIBUTING.md",
    "LICENSE",
    ".gitignore",
    ".github/pull_request_template.md",
    ".github/workflows/test.yml",
}
FIX = {
    "examples/" + n
    for n in (
        "config.json",
        "layer.json",
        "layer-t1.json",
        "objects.json",
        "empty-panorama.xml",
        "README.md",
    )
}
PATH = re.compile(
    r"(?:(?:cp2pan|tests|tools)/[a-zA-Z0-9_]+\.py|docs/[A-Za-z0-9_-]+\.md)$"
)
PRIVATE = [
    ipaddress.ip_network(x)
    for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
]
IP = re.compile(r"(?<![\d.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\d.])")
KEY = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}|(?i:<phash>[^<]+</phash>)"
)


def git(*a):
    return subprocess.run(["git", *a], cwd=ROOT, capture_output=True, check=True).stdout


def main():
    try:
        in_git = (
            Path(git("rev-parse", "--show-toplevel").decode().strip()).resolve() == ROOT
        )
    except (OSError, subprocess.SubprocessError):
        in_git = False
    if in_git:
        names = [n.decode() for n in git("ls-files", "-z").split(b"\x00") if n]
        if not names:
            return (
                print("Empty index: git add intended public files before checking.")
                or 1
            )
    else:
        names = [
            p.relative_to(ROOT).as_posix()
            for p in ROOT.rglob("*")
            if p.is_file()
            and not set(p.relative_to(ROOT).parts)
            & {"__pycache__", ".git", "work", ".venv"}
        ]
    problems = []
    for n in sorted(names):
        p = ROOT / n
        if not (n in TOP | FIX or PATH.fullmatch(n)) or p.is_symlink():
            problems.append((n, "unexpected file; review destination and content"))
            continue
        try:
            # In a repo, scan the index, not the potentially different working copy.
            b = git("show", ":" + n) if in_git else p.read_bytes()
            if len(b) > 512 * 1024:
                raise ValueError()
            txt = b.decode("utf-8")
        except (OSError, ValueError, subprocess.SubprocessError):
            problems.append((n, "not reviewable as small UTF-8 text"))
            continue
        if KEY.search(txt):
            problems.append((n, "possible secret"))
        if n != Path(__file__).relative_to(ROOT).as_posix():
            for raw in IP.findall(txt):
                try:
                    addr = ipaddress.IPv4Address(raw)
                except ValueError:
                    continue
                if any(addr in net for net in PRIVATE):
                    problems.append((n, "private/shared network address"))
                    break
    for n, msg in problems:
        print(n + ": " + msg)
    if not problems:
        print(
            f"Checked {len(names)} public paths. Manual confidentiality and rights review is still required."
        )
    return int(bool(problems))


if __name__ == "__main__":
    sys.exit(main())
