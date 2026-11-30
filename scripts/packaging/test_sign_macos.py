"""Tests for desktop/scripts/sign-macos.sh with stub Apple tools. Run with:

    uv run python -m unittest discover -s scripts/packaging -p 'test_*.py'

The stubs record each call and answer as the real tools do on success, so these tests check the
order and the arguments of the signing flow and that it stops at the first failure. They cannot
check that Apple accepts the files: only a release tag in a repository with the Apple values does.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "desktop" / "scripts" / "sign-macos.sh"
TEAM = "ABCDE12345"

IDENTITIES = f"""  1) 0123456789ABCDEF0123456789ABCDEF01234567 "Developer ID Application: Fictional Org ({TEAM})"
  2) 1123456789ABCDEF0123456789ABCDEF01234567 "Developer ID Application: Other Org (ZZZZZ99999)"
  3) 2123456789ABCDEF0123456789ABCDEF01234567 "Developer ID Installer: Fictional Org ({TEAM})"
     3 valid identities found
"""
APP_IDENTITY = "0123456789ABCDEF0123456789ABCDEF01234567"
INSTALLER_IDENTITY = "2123456789ABCDEF0123456789ABCDEF01234567"


def stub(name: str, body: str) -> str:
    return f"""#!{sys.executable}
import json, os, sys
args = sys.argv[1:]
with open(os.environ["STUB_LOG"], "a") as log:
    log.write(" ".join(["{name}", *args]) + "\\n")
{body}
"""


STUBS = {
    "security": """
if args[0] == "find-identity":
    sys.stdout.write(os.environ["STUB_IDENTITIES"])
elif args[0] == "list-keychains" and "-s" not in args:
    print('    "/Users/fictional/Library/Keychains/login.keychain-db"')
""",
    "uuidgen": 'print("fictional-password")',
    "base64": "sys.stdout.write(sys.stdin.read())",
    "codesign": """
if args[0] == "-dv":
    sys.stderr.write("TeamIdentifier=" + os.environ["STUB_TEAM"] + "\\nflags=0x10000(runtime)\\n")
""",
    "pkgutil": """
if args[0] == "--check-signature":
    print("Status: signed by a developer certificate issued by Apple for distribution")
    print("   1. Developer ID Installer: Fictional Org")
    print("   Signed with a trusted timestamp on: 2026-11-30 12:00:00 +0000")
""",
    "spctl": 'print(args[-1] + ": accepted\\nsource=Notarized Developer ID")',
    "xcrun": """
if args[:2] == ["notarytool", "submit"]:
    print(json.dumps({"id": "fictional-id", "status": os.environ.get("STUB_NOTARY", "Accepted")}))
""",
    "plutil": """
if args[0] == "-extract":
    print(json.load(sys.stdin)[args[1]])
""",
    "ditto": """
if "-c" in args:
    open(args[-1], "w").write("zip")
else:
    os.makedirs(os.path.dirname(args[-1]), exist_ok=True)
    os.system("cp -R '%s' '%s'" % (args[-2], args[-1]))
""",
    "pkgbuild": 'open(args[-1], "w").write("")',
    "productbuild": 'open(args[-1], "w").write("")',
}


class SignMacosTest(unittest.TestCase):
    def run_script(self, notary="Accepted", identities=IDENTITIES, env_extra=None):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            for name, body in STUBS.items():
                path = bin_dir / name
                path.write_text(stub(name, body))
                path.chmod(0o755)
            apps = tmp_path / "apps"
            for app in ("open-pact", "open-pact-admin"):
                helper = apps / f"{app}.app" / "Contents" / "Helpers" / "open-pact-client"
                helper.parent.mkdir(parents=True)
                helper.write_text("#!/bin/sh\n")
                helper.chmod(0o755)
            log = tmp_path / "calls.log"
            log.write_text("")
            env = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ['PATH']}",
                "TMPDIR": str(tmp_path),
                "STUB_LOG": str(log),
                "STUB_IDENTITIES": identities,
                "STUB_TEAM": TEAM,
                "STUB_NOTARY": notary,
                "APPLE_TEAM_ID": TEAM,
                "APPLE_NOTARY_KEY_ID": "FICTIONALKEY",
                "APPLE_NOTARY_ISSUER": "00000000-0000-0000-0000-000000000000",
                "APPLE_DEVELOPER_ID_P12": "ZmljdGlvbmFs",
                "APPLE_DEVELOPER_ID_P12_PASSWORD": "fictional",
                "APPLE_NOTARY_KEY": "fictional key",
                **(env_extra or {}),
            }
            out = tmp_path / "out"
            result = subprocess.run(
                ["sh", str(SCRIPT), str(apps), "0.9.0", str(out)], env=env, capture_output=True, text=True
            )
            calls = log.read_text().splitlines()
            outputs = sorted(p.name for p in out.iterdir()) if out.exists() else []
            return result, calls, outputs

    def index(self, calls, prefix):
        for position, call in enumerate(calls):
            if call.startswith(prefix):
                return position
        self.fail(f"no call starts with {prefix!r} in {calls}")

    def test_a_good_run_signs_inside_out_then_notarizes_then_staples_then_zips(self):
        result, calls, outputs = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            outputs,
            [
                "open-pact-desktop-0.9.0-macos.pkg",
                "open-pact-desktop-0.9.0-macos.zip",
                "open-pact-desktop-admin-0.9.0-macos.pkg",
            ],
        )
        signing = [call for call in calls if call.startswith("codesign --force")]
        self.assertEqual(len(signing), 4)
        for call in signing:
            self.assertIn(f"--sign {APP_IDENTITY}", call)
            self.assertIn("--options runtime", call)
            self.assertIn("--timestamp", call)
            self.assertNotIn("--deep", call)
        # The tool inside a bundle is signed before the bundle.
        self.assertTrue(signing[0].endswith("open-pact.app/Contents/Helpers/open-pact-client"))
        self.assertTrue(signing[1].endswith("open-pact.app"))
        # The packages are signed with the Installer identity of this team.
        product = [call for call in calls if call.startswith("productbuild")]
        self.assertEqual(len(product), 2)
        for call in product:
            self.assertIn(f"--sign {INSTALLER_IDENTITY}", call)
            self.assertIn("--timestamp", call)
        submits = [call for call in calls if call.startswith("xcrun notarytool submit")]
        self.assertEqual(len(submits), 2)
        self.assertTrue(submits[0].split()[3].endswith("open-pact-desktop-0.9.0-macos.pkg"))
        self.assertIn("--wait", submits[0])
        first_staple = self.index(calls, "xcrun stapler staple")
        self.assertLess(self.index(calls, "xcrun notarytool submit"), first_staple)
        self.assertLess(self.index(calls, "productbuild"), self.index(calls, "xcrun notarytool submit"))
        self.assertLess(max(i for i, c in enumerate(calls) if c.startswith("xcrun stapler staple")), self.index(calls, "ditto -c -k"))
        self.assertEqual(len([c for c in calls if c.startswith("xcrun stapler staple")]), 4)
        self.assertGreater(self.index(calls, "security delete-keychain"), self.index(calls, "ditto -c -k"))

    def test_a_package_that_the_notary_rejects_stops_the_release_before_any_ticket_or_zip(self):
        result, calls, outputs = self.run_script(notary="Invalid")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not accept", result.stderr)
        self.assertTrue([c for c in calls if c.startswith("xcrun notarytool log")])
        self.assertFalse([c for c in calls if c.startswith("xcrun stapler")])
        self.assertNotIn("open-pact-desktop-0.9.0-macos.zip", outputs)

    def test_a_p12_without_the_installer_identity_of_the_team_stops_before_any_signature(self):
        only_app = "\n".join(line for line in IDENTITIES.splitlines() if "Installer" not in line) + "\n"
        result, calls, _ = self.run_script(identities=only_app)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Developer ID Installer", result.stderr)
        self.assertFalse([c for c in calls if c.startswith("codesign")])

    def test_an_identity_of_another_team_is_never_used(self):
        other = IDENTITIES.replace(TEAM, "ZZZZZ99999")
        result, calls, _ = self.run_script(identities=other, env_extra={"APPLE_TEAM_ID": TEAM})
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse([c for c in calls if c.startswith("codesign --force")])

    def test_each_missing_value_stops_a_half_configured_run_before_any_tool_runs(self):
        for name in (
            "APPLE_NOTARY_KEY_ID",
            "APPLE_NOTARY_ISSUER",
            "APPLE_DEVELOPER_ID_P12",
            "APPLE_DEVELOPER_ID_P12_PASSWORD",
            "APPLE_NOTARY_KEY",
        ):
            result, calls, outputs = self.run_script(env_extra={name: ""})
            self.assertNotEqual(result.returncode, 0, name)
            self.assertIn(name, result.stderr)
            self.assertEqual(calls, [], name)
            self.assertEqual(outputs, [], name)

    def test_the_keychain_is_deleted_when_the_run_fails(self):
        _, calls, _ = self.run_script(notary="Invalid")
        self.assertTrue([c for c in calls if c.startswith("security delete-keychain")])


if __name__ == "__main__":
    unittest.main()
