#!/usr/bin/env python3
"""Print the Markdown notes of a client release. They start with a download table.

    python3 scripts/packaging/release-notes.py <tag> <owner/repo> --dist <dir>

The table links the six installers under the names they have in <dir>, the folder
that holds the release files. Nothing here derives a file name from the version, so
a rename in the packaging tools cannot leave a dead link. The script exits 1 and
names each installer that is missing or ambiguous.

client-release.yml passes the output to gh release create with --notes-file. When
docs/release-notes/<tag>.md exists, its text follows the download table.
"""

from __future__ import annotations

import argparse
import fnmatch
import re
import sys
from pathlib import Path

TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?")
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
# The checksum step of client-release.yml refuses any other name, because GitHub rewrites it.
ASSET_NAME = re.compile(r"[A-Za-z0-9._-]+")
RC_LINE = "This is a release candidate for testing."

# key -> (pattern, pattern the file must not match)
INSTALLERS = {
    "deb": ("open-pact-client*.deb", None),
    "rpm": ("open-pact-client*.rpm", None),
    "msi": ("open-pact-client-x86_64-pc-windows-msvc.msi", None),
    "zip": ("open-pact-desktop-*-windows-x64.zip", None),
    "pkg": ("open-pact-desktop-*-macos.pkg", "open-pact-desktop-admin-*"),
    "pkg_admin": ("open-pact-desktop-admin-*-macos.pkg", None),
}


class DistError(Exception):
    pass


def pick_installers(dist: Path) -> dict[str, str]:
    """The name of each installer in dist, or a DistError that names every missing or ambiguous one."""
    present = sorted(p.name for p in dist.iterdir() if p.is_file())
    picked: dict[str, str] = {}
    problems: list[str] = []
    for key, (pattern, exclude) in INSTALLERS.items():
        found = [
            name
            for name in present
            if fnmatch.fnmatchcase(name, pattern) and not (exclude and fnmatch.fnmatchcase(name, exclude))
        ]
        if not found:
            problems.append(f"missing: no file matches {pattern} in {dist}")
        elif len(found) > 1:
            problems.append(f"ambiguous: {len(found)} files match {pattern} in {dist}: {', '.join(found)}")
        elif not ASSET_NAME.fullmatch(found[0]):
            problems.append(f"bad name: {found[0]!r} has characters GitHub rewrites in an asset name")
        else:
            picked[key] = found[0]
    if problems:
        raise DistError("\n".join(problems))
    return picked


def notes(tag: str, repo: str, files: dict[str, str]) -> str:
    base = f"https://github.com/{repo}/releases/download/{tag}/"

    def link(name: str) -> str:
        return f"[{name}]({base}{name})"

    lines = [
        "## Download",
        "",
        "| System | Employee app (`open-pact`) | Admin app (`open-pact-admin`) |",
        "| --- | --- | --- |",
        f"| **macOS** (Apple Silicon and Intel) | {link(files['pkg'])} | {link(files['pkg_admin'])} |",
        f"| **Windows** x64 | {link(files['msi'])} | {link(files['zip'])} (both apps) |",
        f"| **Linux** x64, command line only | Debian, Ubuntu: {link(files['deb'])} · Fedora: {link(files['rpm'])} | none |",
        "",
        "- **macOS:** open the `.pkg` and follow the installer. The employee package also installs the command `open-pact-client`.",
        "- **Windows:** open the `.msi` and approve one administrator prompt. It installs the employee app and the client for the whole computer. Without administrator rights, extract the zip instead.",
        f"- **Linux:** `sudo apt install ./{files['deb']}` or `sudo dnf install ./{files['rpm']}`.",
        "",
    ]
    if "-" in tag:
        lines += [RC_LINE, ""]
    lines.append(
        "The other files are the bare command-line binaries, the zips, a Sigstore bundle "
        "(`.sigstore.json`) for each file, and `SHA256SUMS`. Verify them as in "
        f"[Verify a release](https://github.com/{repo}/blob/{tag}/docs/client.md#verify-a-release)."
    )
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="release-notes.py", description=__doc__.splitlines()[0])
    parser.add_argument("tag")
    parser.add_argument("repo", metavar="owner/repo")
    parser.add_argument("--dist", required=True, type=Path, help="folder that holds the release files")
    args = parser.parse_args(argv[1:])
    if not TAG.fullmatch(args.tag):
        print(f"not a release tag: {args.tag!r} (want vX.Y.Z or vX.Y.Z-suffix)", file=sys.stderr)
        return 2
    if not REPO.fullmatch(args.repo):
        print(f"not a repository: {args.repo!r} (want owner/repo)", file=sys.stderr)
        return 2
    if not args.dist.is_dir():
        print(f"not a folder: {args.dist}", file=sys.stderr)
        return 2
    try:
        files = pick_installers(args.dist)
    except DistError as error:
        print(error, file=sys.stderr)
        return 1
    sys.stdout.write(notes(args.tag, args.repo, files))
    changes = Path(__file__).resolve().parents[2] / "docs" / "release-notes" / f"{args.tag}.md"
    if changes.is_file():
        sys.stdout.write("\n")
        sys.stdout.write(changes.read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
