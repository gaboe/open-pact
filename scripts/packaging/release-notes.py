#!/usr/bin/env python3
"""Print the Markdown notes of a client release. They start with a download table.

    python3 scripts/packaging/release-notes.py <tag> <owner/repo>

client-release.yml passes the output to gh release create with --notes-file.
"""

from __future__ import annotations

import re
import sys

TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?")
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
RC_LINE = "This is a release candidate for testing."


def notes(tag: str, repo: str) -> str:
    version = tag[1:]
    base = f"https://github.com/{repo}/releases/download/{tag}/"

    def link(name: str) -> str:
        return f"[{name}]({base}{name})"

    macos = f"open-pact-desktop-{version}-macos.pkg"
    macos_admin = f"open-pact-desktop-admin-{version}-macos.pkg"
    msi = "open-pact-client-x86_64-pc-windows-msvc.msi"
    zip_name = f"open-pact-desktop-{version}-windows-x64.zip"
    deb = f"open-pact-client_{version}_amd64.deb"
    rpm = f"open-pact-client-{version}-1.x86_64.rpm"

    lines = [
        "## Download",
        "",
        "| System | Employee app (`open-pact`) | Admin app (`open-pact-admin`) |",
        "| --- | --- | --- |",
        f"| **macOS** (Apple Silicon and Intel) | {link(macos)} | {link(macos_admin)} |",
        f"| **Windows** x64 | {link(msi)} | {link(zip_name)} (both apps) |",
        f"| **Linux** x64, command line only | Debian, Ubuntu: {link(deb)} · Fedora: {link(rpm)} | none |",
        "",
        "- **macOS:** open the `.pkg` and follow the installer. The employee package also installs the command `open-pact-client`.",
        "- **Windows:** open the `.msi` and approve one administrator prompt. It installs the employee app and the client for the whole computer. Without administrator rights, extract the zip instead.",
        f"- **Linux:** `sudo apt install ./{deb}` or `sudo dnf install ./{rpm}`.",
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
    if len(argv) != 3:
        print("usage: release-notes.py <tag> <owner/repo>", file=sys.stderr)
        return 2
    _, tag, repo = argv
    if not TAG.fullmatch(tag):
        print(f"not a release tag: {tag!r} (want vX.Y.Z or vX.Y.Z-suffix)", file=sys.stderr)
        return 2
    if not REPO.fullmatch(repo):
        print(f"not a repository: {repo!r} (want owner/repo)", file=sys.stderr)
        return 2
    sys.stdout.write(notes(tag, repo))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
