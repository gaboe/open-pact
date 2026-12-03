"""Tests for the release packaging scripts. Run with:

    uv run python -m unittest discover -s scripts/packaging -p 'test_*.py'
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_generator(repository: str | None):
    """The generator as it reads GITHUB_REPOSITORY at import: unset gives this repository."""
    saved = os.environ.pop("GITHUB_REPOSITORY", None)
    if repository is not None:
        os.environ["GITHUB_REPOSITORY"] = repository
    try:
        return load("generate_release_metadata", "generate-release-metadata.py")
    finally:
        os.environ.pop("GITHUB_REPOSITORY", None)
        if saved is not None:
            os.environ["GITHUB_REPOSITORY"] = saved


generator = load_generator(None)
gate = load("check_release_version", "check-release-version.py")

VERSION = "1.2.3"
SUMS = {
    "open-pact-client-aarch64-apple-darwin": "a" * 64,
    "open-pact-client-x86_64-apple-darwin": "b" * 64,
    "open-pact-client-x86_64-unknown-linux-musl": "c" * 64,
    "open-pact-client-x86_64-pc-windows-msvc.exe": "d" * 64,
    "open-pact-client-job-x86_64-pc-windows-msvc.exe": "1" * 64,
    "open-pact-desktop-1.2.3-macos.zip": "e" * 64,
    "open-pact-desktop-1.2.3-windows-x64.zip": "f" * 64,
    "NOTICE": "0" * 64,
}


def write_sums(directory: Path, sums: dict[str, str]) -> Path:
    path = directory / "SHA256SUMS"
    path.write_text("".join(f"{digest}  {name}\n" for name, digest in sums.items()))
    return path


def run_generator(*args: str) -> str:
    out = io.StringIO()
    argv = sys.argv
    sys.argv = ["generate-release-metadata.py", *args]
    try:
        with contextlib.redirect_stdout(out):
            generator.main()
    finally:
        sys.argv = argv
    return out.getvalue()


class GeneratorTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def generate(self, sums: dict[str, str], *extra: str) -> Path:
        checksums = write_sums(self.dir, sums)
        run_generator(
            VERSION,
            str(checksums),
            "--homebrew-dir",
            str(self.dir / "Formula"),
            "--scoop-dir",
            str(self.dir / "bucket"),
            *extra,
        )
        return self.dir / "bucket"

    def test_desktop_manifest_has_no_bin_and_the_zip_hash(self):
        bucket = self.generate(SUMS, "--desktop")
        manifest = json.loads((bucket / "open-pact-desktop.json").read_text())
        self.assertNotIn("bin", manifest)
        self.assertEqual(manifest["version"], VERSION)
        self.assertEqual(
            manifest["architecture"]["64bit"],
            {
                "url": "https://github.com/gaboe/open-pact/releases/download/v1.2.3/open-pact-desktop-1.2.3-windows-x64.zip",
                "hash": "f" * 64,
            },
        )
        self.assertEqual(
            [name for _, name in manifest["shortcuts"]], ["open-pact", "open-pact admin"]
        )
        autoupdate = manifest["autoupdate"]
        self.assertIn(
            "v$version/open-pact-desktop-$version-windows-x64.zip",
            autoupdate["architecture"]["64bit"]["url"],
        )
        self.assertTrue(autoupdate["hash"]["url"].endswith("/v$version/SHA256SUMS"))

    def test_the_cli_manifest_keeps_its_shim_and_no_desktop_file_without_the_flag(self):
        bucket = self.generate(SUMS)
        cli = json.loads((bucket / "open-pact.json").read_text())
        self.assertEqual(
            cli["bin"], [["open-pact-client-x86_64-pc-windows-msvc.exe", "open-pact-client"]]
        )
        self.assertFalse((bucket / "open-pact-desktop.json").exists())

    def test_the_zip_installer_fixes_the_task_actions_hidden_and_to_the_end_under_one_lock(self):
        script = (HERE.parent.parent / "desktop" / "scripts" / "install-desktop.ps1").read_text()
        lock = script.index("Local\\open-pact-install")
        copy = script.index("Copy-Item -LiteralPath $_.FullName")
        fix = script.index("'schedule', 'fix-actions', '--dir'")
        release = script.index("$lock.ReleaseMutex()")
        shortcuts = script.index("CreateShortcut")
        # The lock covers the swap and the fix; the shortcuts come after it.
        self.assertLess(lock, copy)
        self.assertLess(copy, fix)
        self.assertLess(fix, release)
        self.assertLess(release, shortcuts)
        line = script[script.rindex("\n", 0, fix) : script.index("\n", fix)]
        self.assertIn("-WindowStyle Hidden", line)
        self.assertIn("open-pact-client.exe", line)
        self.assertIn("-PassThru", line)
        # It waits for the exit and never kills; a non-zero code is logged and the install goes on.
        step = script[fix:release]
        self.assertIn("WaitForExit()", step)
        self.assertNotIn("Kill", step)
        self.assertNotIn("WaitForExit(1", step)
        self.assertIn("ExitCode -ne 0", step)
        self.assertIn("Write-Warning", step)
        # The step never runs a check: only the one subcommand.
        self.assertNotIn("'schedule', 'run'", script)
        # The lock is the one the desktop app takes, and the cleanup deletes only its own old copies.
        client = (HERE.parent.parent / "desktop" / "crates" / "runner" / "src" / "client.rs").read_text()
        self.assertIn('"Local\\\\open-pact-install"', client)
        self.assertIn("$asides.Add($aside)", script)
        self.assertNotIn('-Filter "$name.*.old"', script)
        self.assertIn("$locked = $true", script)

    def test_the_cli_manifest_installs_the_job_program_beside_the_client(self):
        bucket = self.generate(SUMS)
        cli = json.loads((bucket / "open-pact.json").read_text())
        base = "https://github.com/gaboe/open-pact/releases/download/v1.2.3/"
        self.assertEqual(
            cli["architecture"]["64bit"],
            {
                "url": [
                    base + "open-pact-client-x86_64-pc-windows-msvc.exe",
                    base + "open-pact-client-job-x86_64-pc-windows-msvc.exe#/open-pact-client-job.exe",
                ],
                "hash": ["d" * 64, "1" * 64],
            },
        )
        update = cli["autoupdate"]
        self.assertEqual(len(update["architecture"]["64bit"]["url"]), 2)
        self.assertTrue(update["architecture"]["64bit"]["url"][1].endswith("#/open-pact-client-job.exe"))
        self.assertEqual(len(update["hash"]), 2)
        self.assertIn("open-pact-client-job-x86_64-pc-windows-msvc[.]exe", update["hash"][1]["regex"])

    def test_a_release_without_the_job_program_checksum_is_refused(self):
        sums = {k: v for k, v in SUMS.items() if "client-job" not in k}
        checksums = write_sums(self.dir, sums)
        with self.assertRaisesRegex(ValueError, "open-pact-client-job-x86_64-pc-windows-msvc.exe"):
            run_generator(
                VERSION,
                str(checksums),
                "--homebrew-dir",
                str(self.dir / "Formula"),
                "--scoop-dir",
                str(self.dir / "bucket"),
            )

    def test_a_local_scoop_url_names_the_job_program_in_the_same_folder(self):
        checksums = write_sums(self.dir, SUMS)
        run_generator(
            VERSION,
            str(checksums),
            "--scoop-only",
            "--scoop-dir",
            str(self.dir / "bucket"),
            "--scoop-url",
            "http://127.0.0.1:8765/open-pact-client-x86_64-pc-windows-msvc.exe",
        )
        cli = json.loads((self.dir / "bucket" / "open-pact.json").read_text())
        self.assertEqual(
            cli["architecture"]["64bit"]["url"][1],
            "http://127.0.0.1:8765/open-pact-client-job-x86_64-pc-windows-msvc.exe#/open-pact-client-job.exe",
        )

    def test_the_desktop_flag_needs_the_windows_zip_checksum(self):
        sums = {k: v for k, v in SUMS.items() if "windows-x64" not in k}
        checksums = write_sums(self.dir, sums)
        with self.assertRaisesRegex(ValueError, "open-pact-desktop-1.2.3-windows-x64.zip"):
            run_generator(
                VERSION,
                str(checksums),
                "--homebrew-dir",
                str(self.dir / "Formula"),
                "--scoop-dir",
                str(self.dir / "bucket"),
                "--desktop",
            )

    def test_extra_checksum_lines_do_not_break_the_cli_files(self):
        bucket = self.generate(SUMS)
        self.assertTrue((bucket / "open-pact.json").exists())
        self.assertTrue((self.dir / "Formula" / "open-pact.rb").exists())


class ForkRepositoryTest(unittest.TestCase):
    """A fork's release workflow sets GITHUB_REPOSITORY, so every URL names the fork."""

    def generate(self, module, directory: Path) -> str:
        sums = write_sums(directory, SUMS)
        out = directory / "out"
        argv = sys.argv
        sys.argv = [
            "generate-release-metadata.py",
            VERSION,
            str(sums),
            "--homebrew-dir",
            str(out / "Formula"),
            "--scoop-dir",
            str(out / "bucket"),
            "--desktop",
        ]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                module.main()
        finally:
            sys.argv = argv
        return "".join(path.read_text() for path in sorted(out.rglob("*")) if path.is_file())

    def test_a_fork_value_replaces_the_repository_in_every_url(self):
        fork = load_generator("contoso/open-pact")
        with tempfile.TemporaryDirectory() as tmp:
            text = self.generate(fork, Path(tmp))
        self.assertIn("https://github.com/contoso/open-pact/releases/download/v1.2.3/", text)
        self.assertNotIn("gaboe/open-pact", text)

    def test_without_the_variable_the_repository_is_this_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = self.generate(load_generator(None), Path(tmp))
        self.assertIn("https://github.com/gaboe/open-pact/releases/download/v1.2.3/", text)
        self.assertNotIn("contoso", text)


class WingetTest(unittest.TestCase):
    MSI_HASH = "9" * 64

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.sums = write_sums(self.dir, {"open-pact-client-x86_64-pc-windows-msvc.msi": self.MSI_HASH})

    def upgrade_code(self) -> str:
        wxs = (HERE.parent.parent / "packaging" / "windows" / "open-pact-client.wxs").read_text()
        return re.search(r'UpgradeCode="(\{[0-9A-F-]{36}\})"', wxs).group(1)

    def test_stable_manifests_name_the_msi_hash_product_code_and_display_version(self):
        winget = self.dir / "winget"
        run_generator(VERSION, str(self.sums), "--winget-only", "--winget-dir", str(winget))
        names = sorted(path.name for path in winget.iterdir())
        self.assertEqual(
            names,
            [
                "gaboe.open-pact.installer.yaml",
                "gaboe.open-pact.locale.en-US.yaml",
                "gaboe.open-pact.yaml",
            ],
        )
        installer = (winget / "gaboe.open-pact.installer.yaml").read_text()
        product_code = gate.msi_product_code(self.upgrade_code(), VERSION)
        self.assertIn(
            f'InstallerUrl: "https://github.com/gaboe/open-pact/releases/download/v{VERSION}/open-pact-client-x86_64-pc-windows-msvc.msi"',
            installer,
        )
        self.assertIn(f'InstallerSha256: "{self.MSI_HASH}"', installer)
        self.assertIn(f'ProductCode: "{product_code}"', installer)
        self.assertIn(f'UpgradeCode: "{self.upgrade_code()}"', installer)
        self.assertIn('DisplayVersion: "1.2.399"', installer)
        self.assertIn("InstallerType: wix", installer)
        self.assertIn("Scope: machine", installer)
        self.assertIn("Architecture: x64", installer)
        version = (winget / "gaboe.open-pact.yaml").read_text()
        self.assertIn('PackageIdentifier: gaboe.open-pact\n', version)
        self.assertIn(f'PackageVersion: "{VERSION}"', version)
        self.assertIn("winget-manifest.version.1.28.0.schema.json", version)
        self.assertIn("ManifestVersion: 1.28.0", version)
        self.assertIn("winget-manifest.installer.1.28.0.schema.json", installer)
        self.assertIn("ManifestVersion: 1.28.0", installer)
        locale = (winget / "gaboe.open-pact.locale.en-US.yaml").read_text()
        self.assertIn("winget-manifest.defaultLocale.1.28.0.schema.json", locale)
        self.assertIn("ManifestVersion: 1.28.0", locale)

    def test_stable_winget_needs_the_msi_checksum(self):
        sums = write_sums(self.dir, {"open-pact-client-x86_64-pc-windows-msvc.exe": "d" * 64})
        with self.assertRaisesRegex(ValueError, "open-pact-client-x86_64-pc-windows-msvc.msi"):
            run_generator(VERSION, str(sums), "--winget-only", "--winget-dir", str(self.dir / "w"))

    def test_winget_is_refused_for_a_prerelease_without_the_test_flag(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            run_generator("1.2.3-rc.1", str(self.sums), "--winget-only", "--winget-dir", str(self.dir / "w"))
        self.assertFalse((self.dir / "w").exists())

    def test_the_test_flag_writes_the_test_identifier_for_a_prerelease(self):
        winget = self.dir / "winget"
        run_generator("1.2.3-rc.1", str(self.sums), "--winget-only", "--winget-test", "--winget-dir", str(winget))
        self.assertTrue((winget / "gaboe.open-pact.test.installer.yaml").exists())
        installer = (winget / "gaboe.open-pact.test.installer.yaml").read_text()
        self.assertIn('PackageIdentifier: gaboe.open-pact.test\n', installer)
        self.assertIn(
            'InstallerUrl: "https://github.com/gaboe/open-pact/releases/download/v1.2.3-rc.1/open-pact-client-x86_64-pc-windows-msvc.msi"',
            installer,
        )
        self.assertIn('DisplayVersion: "1.2.301"', installer)

    def test_the_test_flag_needs_a_winget_directory(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            run_generator("1.2.3-rc.1", str(self.sums), "--winget-test")

    def test_winget_only_writes_no_scoop_or_formula_files(self):
        run_generator(VERSION, str(self.sums), "--winget-only", "--winget-dir", str(self.dir / "w"))
        self.assertFalse((self.dir / "bucket").exists())
        self.assertFalse((self.dir / "Formula").exists())

    def test_the_full_run_adds_the_winget_files_beside_the_other_metadata(self):
        sums = write_sums(
            self.dir,
            {**SUMS, "open-pact-client-x86_64-pc-windows-msvc.msi": self.MSI_HASH},
        )
        run_generator(
            VERSION,
            str(sums),
            "--homebrew-dir",
            str(self.dir / "Formula"),
            "--scoop-dir",
            str(self.dir / "bucket"),
            "--desktop",
            "--winget-dir",
            str(self.dir / "winget"),
        )
        self.assertTrue((self.dir / "Formula" / "open-pact.rb").exists())
        self.assertTrue((self.dir / "bucket" / "open-pact-desktop.json").exists())
        self.assertTrue((self.dir / "winget" / "gaboe.open-pact.yaml").exists())


class VersionGateTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "desktop").mkdir()

    def manifests(self, root_version: str, desktop_version: str):
        for path, version in (
            (self.root / "Cargo.toml", root_version),
            (self.root / "desktop" / "Cargo.toml", desktop_version),
        ):
            path.write_text(f'[workspace]\nmembers = []\n\n[workspace.package]\nversion = "{version}"\n')

    def test_matching_versions_pass(self):
        self.manifests("1.2.3", "1.2.3")
        self.assertEqual(gate.check("v1.2.3", self.root), "1.2.3")

    def test_a_prerelease_tag_needs_the_prerelease_version(self):
        self.manifests("1.2.3-rc.1", "1.2.3-rc.1")
        self.assertEqual(gate.check("v1.2.3-rc.1", self.root), "1.2.3-rc.1")
        with self.assertRaises(SystemExit):
            gate.check("v1.2.3", self.root)

    def test_a_stale_desktop_version_fails_and_names_the_file(self):
        self.manifests("1.2.3", "0.1.0")
        with self.assertRaisesRegex(SystemExit, "desktop/Cargo.toml"):
            gate.check("v1.2.3", self.root)

    def test_a_stale_root_version_fails(self):
        self.manifests("1.2.2", "1.2.3")
        with self.assertRaisesRegex(SystemExit, "Cargo.toml"):
            gate.check("v1.2.3", self.root)

    def test_a_tag_without_v_fails(self):
        self.manifests("1.2.3", "1.2.3")
        with self.assertRaises(SystemExit):
            gate.check("1.2.3", self.root)

    def test_the_repository_versions_agree_with_each_other(self):
        root = HERE.parents[1]
        version = gate.workspace_version(root / "Cargo.toml")
        self.assertEqual(gate.check(f"v{version}", root), version)


class MsiVersionTest(unittest.TestCase):
    def test_each_row_of_the_scheme(self):
        cases = {
            "0.9.0-rc.1": "0.9.1",
            "0.9.0-rc.2": "0.9.2",
            "0.9.0": "0.9.99",
            "0.9.1-rc.1": "0.9.101",
            "0.9.1": "0.9.199",
            "0.0.1": "0.0.199",
            "0.0.2-rc.1": "0.0.201",
            "0.0.2": "0.0.299",
            "0.0.3": "0.0.399",
        }
        for version, product in cases.items():
            with self.subTest(version=version):
                self.assertEqual(gate.msi_version(version), product)

    def test_the_releases_sort_in_release_order(self):
        releases = []
        for patch in range(4):
            releases += [f"1.2.{patch}-rc.{number}" for number in range(1, 99)]
            releases.append(f"1.2.{patch}")
        keys = [tuple(int(part) for part in gate.msi_version(version).split(".")) for version in releases]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(set(keys)), len(keys))

    def test_the_largest_values_fit_the_build_field(self):
        self.assertEqual(gate.msi_version("255.255.654"), "255.255.65499")
        self.assertEqual(gate.msi_version("255.255.654-rc.98"), "255.255.65498")

    def test_values_outside_the_scheme_are_refused(self):
        for version in (
            "256.0.0", "0.256.0", "0.0.655", "0.0.654-rc.99", "0.0.0-rc.0",
            "0.0.1-beta.1", "1.2", "01.2.3", "1.2.3-rc.01",
        ):
            with self.subTest(version=version), self.assertRaises(SystemExit):
                gate.msi_version(version)


class MsiProductCodeTest(unittest.TestCase):
    UPGRADE = "{E1B7C572-13D3-4628-AFF3-453C870603F6}"

    def test_the_product_code_follows_the_version(self):
        code = gate.msi_product_code(self.UPGRADE, "0.9.0")
        self.assertEqual(code, gate.msi_product_code(self.UPGRADE, "0.9.0"))
        self.assertNotEqual(code, gate.msi_product_code(self.UPGRADE, "0.9.0-rc.1"))
        self.assertRegex(code, r"^\{[0-9A-F]{8}-[0-9A-F]{4}-5[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}\}$")

    def test_the_command_prints_the_product_version_and_code(self):
        out = subprocess.run(
            [sys.executable, str(HERE / "check-release-version.py"), "--msi", "0.9.0-rc.1", self.UPGRADE],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        version, code = out.split()
        self.assertEqual(version, "0.9.1")
        self.assertEqual(code, gate.msi_product_code(self.UPGRADE, "0.9.0-rc.1"))


class TagSchemeTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        for path, version in ((self.root / "Cargo.toml", "1.2.3-beta.1"), (self.root / "desktop" / "Cargo.toml", "1.2.3-beta.1")):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f'[workspace]\nmembers = []\n\n[workspace.package]\nversion = "{version}"\n')

    def test_a_tag_the_msi_scheme_cannot_order_fails_before_any_build(self):
        with self.assertRaises(SystemExit):
            gate.check("v1.2.3-beta.1", self.root)


class WixSourceTest(unittest.TestCase):
    WIX = HERE.parents[1] / "packaging" / "windows"
    NS = "{http://wixtoolset.org/schemas/v4/wxs}"

    def test_both_sources_are_well_formed_and_share_one_upgrade_code(self):
        codes = set()
        for path in (self.WIX / "open-pact-client.wxs", self.WIX / "tests" / "fail-late.wxs"):
            package = ET.parse(path).getroot().find(self.NS + "Package")
            codes.add(package.get("UpgradeCode"))
        self.assertEqual(len(codes), 1)
        self.assertRegex(codes.pop(), r"^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$")

    def test_the_release_source_has_the_client_the_job_program_and_the_app_and_no_custom_action(self):
        text = (self.WIX / "open-pact-client.wxs").read_text()
        self.assertEqual(text.count("<File "), 3)
        self.assertIn('Name="open-pact-client-job.exe"', text)
        self.assertEqual(text.count("<Shortcut "), 1)
        self.assertIn('Advertise="no"', text)
        self.assertIn('Name="open-pact-client.exe"', text)
        self.assertIn('Name="open-pact.exe"', text)
        self.assertIn("ARPPRODUCTICON", text)
        for forbidden in ("CustomAction", "Binary", "InstallExecuteSequence"):
            self.assertNotIn(forbidden, text)
        self.assertIn('Name="PATH"', text)

    def test_the_release_source_registers_the_link_in_hklm_from_the_app_component(self):
        package = ET.parse(self.WIX / "open-pact-client.wxs").getroot()
        component = next(c for c in package.iter(self.NS + "Component") if c.get("Id") == "App")
        key = component.find(self.NS + "RegistryKey")
        self.assertEqual((key.get("Root"), key.get("Key")), ("HKLM", r"Software\Classes\open-pact"))
        values = {v.get("Name"): v.get("Value") for v in key.findall(self.NS + "RegistryValue")}
        self.assertEqual(values, {None: "URL:open-pact", "URL Protocol": ""})
        command = key.find(self.NS + "RegistryKey")
        self.assertEqual(command.get("Key"), r"shell\open\command")
        self.assertEqual([v.get("Value") for v in command.findall(self.NS + "RegistryValue")], ['"[#AppExe]" "%1"'])

    def test_the_fail_late_fixture_is_the_release_source_plus_its_failing_action(self):
        release = (self.WIX / "open-pact-client.wxs").read_text().splitlines()
        fixture = (self.WIX / "tests" / "fail-late.wxs").read_text().splitlines()
        self.assertEqual([line for line in release if line not in fixture], [])
        added = [line for line in fixture if line not in release]
        self.assertTrue(any('Id="FailLate"' in line for line in added))
        self.assertTrue(all(line.strip().startswith(("<", "Execute", "Impersonate")) or line.strip() == "" for line in added))


if __name__ == "__main__":
    unittest.main()
