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

    def test_the_zip_installer_swaps_the_files_under_one_lock_and_leaves_the_task_to_the_app(self):
        script = (HERE.parent.parent / "desktop" / "scripts" / "install-desktop.ps1").read_text()
        lock = script.index("Local\\open-pact-install")
        copy = script.index("Copy-Item -LiteralPath $_.FullName")
        release = script.index("$lock.ReleaseMutex()")
        shortcuts = script.index("CreateShortcut")
        # The lock covers the swap; the shortcuts come after it.
        self.assertLess(lock, copy)
        self.assertLess(copy, release)
        self.assertLess(release, shortcuts)
        # The app moves the task to the job program at its start, so the installer runs no client.
        self.assertNotIn("fix-actions", script)
        self.assertNotIn("'schedule'", script)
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
        self.assertIn(f'DisplayVersion: "{VERSION}"', installer)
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
        self.assertIn('DisplayVersion: "1.2.3"', installer)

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
    def test_the_product_version_is_the_release_version(self):
        cases = {
            "0.11.0": "0.11.0",
            "0.11.0-rc.2": "0.11.0",
            "0.0.2-rc.1": "0.0.2",
            "0.0.3": "0.0.3",
        }
        for version, product in cases.items():
            with self.subTest(version=version):
                self.assertEqual(gate.msi_version(version), product)

    def test_an_rc_and_its_stable_release_get_distinct_product_codes(self):
        upgrade = "{E1B7C572-13D3-4628-AFF3-453C870603F6}"
        codes = {gate.msi_product_code(upgrade, version) for version in ("0.11.0-rc.1", "0.11.0-rc.2", "0.11.0")}
        self.assertEqual(len(codes), 3)

    def test_the_largest_values_are_accepted(self):
        self.assertEqual(gate.msi_version("255.255.65535"), "255.255.65535")

    def test_values_outside_the_scheme_are_refused(self):
        for version in (
            "256.0.0", "0.256.0", "0.0.65536", "0.0.0-rc.0",
            "0.0.1-beta.1", "1.2", "01.2.3", "1.2.3-rc.01",
        ):
            with self.subTest(version=version), self.assertRaises(SystemExit):
                gate.msi_version(version)



class ReleaseOrderTest(unittest.TestCase):
    def test_a_stable_release_ranks_above_every_rc_of_its_version(self):
        self.assertEqual(gate.release_order("0.11.0"), 99)
        self.assertEqual(gate.release_order("0.11.0-rc.1"), 1)
        self.assertEqual(gate.release_order("0.11.0-rc.2"), 2)
        self.assertEqual(gate.release_order("0.11.0-rc.98"), 98)
        orders = [gate.release_order(f"0.11.0-rc.{n}") for n in (1, 2, 10, 98)] + [gate.release_order("0.11.0")]
        self.assertEqual(orders, sorted(orders))

    def test_an_rc_number_above_the_limit_is_refused(self):
        for version in ("0.11.0-rc.99", "0.11.0-rc.100"):
            with self.subTest(version=version), self.assertRaises(SystemExit):
                gate.release_order(version)

    def test_a_version_outside_the_scheme_has_no_order(self):
        with self.assertRaises(SystemExit):
            gate.release_order("0.11.0-beta.1")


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
        version, code, order = out.split()
        self.assertEqual(version, "0.9.0")
        self.assertEqual(code, gate.msi_product_code(self.UPGRADE, "0.9.0-rc.1"))
        self.assertEqual(order, "1")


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

    def test_the_release_source_has_the_client_the_job_program_and_the_app(self):
        text = (self.WIX / "open-pact-client.wxs").read_text()
        self.assertEqual(text.count("<File "), 3)
        self.assertIn('Name="open-pact-client-job.exe"', text)
        self.assertEqual(text.count("<Shortcut "), 1)
        self.assertIn('Advertise="no"', text)
        self.assertIn('Name="open-pact-client.exe"', text)
        self.assertIn('Name="open-pact.exe"', text)
        self.assertIn("ARPPRODUCTICON", text)
        self.assertIn('Name="PATH"', text)

    def test_the_release_source_launches_the_app_unelevated_after_a_full_ui_install_only(self):
        package = ET.parse(self.WIX / "open-pact-client.wxs").getroot()
        action = next(a for a in package.iter(self.NS + "CustomAction") if a.get("Id") == "LaunchApp")
        self.assertEqual(action.get("DllEntry"), "WixUnelevatedShellExec")
        self.assertEqual(action.get("BinaryRef"), "Wix4UtilCA_X64")
        self.assertEqual(action.get("Execute"), "immediate")
        self.assertEqual(action.get("Return"), "ignore")
        target = next(p for p in package.iter(self.NS + "Property") if p.get("Id") == "WixUnelevatedShellExecTarget")
        self.assertEqual(target.get("Value"), "[#AppExe]")
        scheduled = [c for c in package.iter(self.NS + "Custom") if c.get("Action") == "LaunchApp"]
        self.assertEqual(len(scheduled), 1)
        custom = scheduled[0]
        parents = {child: parent for parent in package.iter() for child in parent}
        self.assertEqual(parents[custom].tag, self.NS + "InstallExecuteSequence")
        self.assertEqual(set(custom.attrib), {"Action", "After", "Condition"})
        self.assertEqual(custom.get("After"), "InstallFinalize")
        self.assertEqual(custom.get("Condition"), "UILevel = 5 AND NOT Installed AND NOT REMOVE")
        self.assertFalse((custom.text or "").strip())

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

    def test_the_release_source_refuses_a_lower_release_of_the_installed_version(self):
        text = (self.WIX / "open-pact-client.wxs").read_text()
        self.assertIn('Name="ReleaseOrder" Type="raw" Bitness="always64"', text)
        self.assertIn('Name="ProductVersion" Type="raw" Bitness="always64"', text)
        condition = re.search(r"<Launch Condition='([^']*)'\s+Message=\"([^\"]*)\"", text)
        self.assertTrue(condition, "the release source has a launch condition")
        self.assertEqual(
            condition.group(1),
            'Installed OR REMOVE OR NOT INSTALLEDRELEASEORDER'
            ' OR INSTALLEDPRODUCTVERSION &lt;&gt; "$(var.ProductVersion)"'
            ' OR INSTALLEDRELEASEORDER &lt;= $(var.ReleaseOrder)',
        )
        self.assertEqual(condition.group(2), "A newer build of this open-pact version is already installed.")
        package = ET.fromstring(text)
        component = next(c for c in package.iter(self.NS + "Component") if c.get("Id") == "InstallRecord")
        values = {v.get("Name"): (v.get("Root"), v.get("Type"), v.get("Value")) for v in component.findall(self.NS + "RegistryValue")}
        self.assertEqual(values["ReleaseOrder"], ("HKLM", "string", "$(var.ReleaseOrder)"))
        self.assertEqual(values["ProductVersion"], ("HKLM", "string", "$(var.ProductVersion)"))

    def test_the_fail_late_fixture_is_the_release_source_plus_its_failing_action(self):
        release = (self.WIX / "open-pact-client.wxs").read_text().splitlines()
        fixture = (self.WIX / "tests" / "fail-late.wxs").read_text().splitlines()
        self.assertEqual([line for line in release if line not in fixture], [])
        added = [line for line in fixture if line not in release]
        self.assertTrue(any('Id="FailLate"' in line for line in added))
        self.assertTrue(all(line.strip().startswith(("<", "Execute", "Impersonate")) or line.strip() == "" for line in added))


class InstallDesktopScriptTest(unittest.TestCase):
    """The update script of the desktop apps. No PowerShell runs here: the checks read its text."""

    SCRIPT = (HERE.parent.parent / "desktop" / "scripts" / "install-desktop.ps1").read_text()

    def msi_branch(self) -> str:
        start = self.SCRIPT.index("if ($viaMsi) {\n    #")
        return self.SCRIPT[start : self.SCRIPT.index("    return\n  }", start)]

    def test_the_release_msi_update_checks_its_download_and_runs_elevated(self):
        branch = self.msi_branch()
        # The install kind comes only from the app, which reads the registry of Windows Installer: a
        # folder under Program Files decides nothing (verify8 B-P3-1).
        self.assertNotIn("$env:ProgramFiles", self.SCRIPT)
        self.assertNotIn("Test-UnderFolder", self.SCRIPT)
        # The default folder of the MSI is read only inside the registry check, which needs the
        # registration of the product first (verify9 C-P2-1).
        self.assertEqual(self.SCRIPT.count("$env:ProgramW6432"), 2)
        self.assertIn("$env:ProgramW6432", self.registered_msi_check(self.SCRIPT))
        msi = load("generate_release_metadata", "generate-release-metadata.py").MSI_FILE
        self.assertIn(f"$msiName = '{msi}'", self.SCRIPT)
        self.assertIn("$startInfo.Verb = 'runas'", branch)
        self.assertIn("/qn /norestart", branch)
        self.assertIn("msiexec.exe", branch)

    def test_the_app_names_its_install_kind_and_the_folder_decides_only_without_it(self):
        self.assertIn("$env:OPEN_PACT_INSTALL_KIND", self.SCRIPT)
        self.assertIn("@('msi', 'msi-machine', 'zip') -notcontains $kind", self.SCRIPT)
        # A kind that the app gave wins: a zip under Program Files stays a zip, and an app in Scoop
        # can ask for the MSI of the whole computer.
        decision = self.SCRIPT[self.SCRIPT.index("$kind = $env:OPEN_PACT_INSTALL_KIND") : self.SCRIPT.index("$viaMsi = ")]
        self.assertIn("} else {", decision)
        self.assertIn("{ 'msi' } else { 'zip' }", decision[decision.index("} else {") :])
        self.assertIn("$viaMsi = $kind -ne 'zip'", self.SCRIPT)
        self.assertIn("$forComputer = $kind -eq 'msi-machine'", self.SCRIPT)
        # The MSI of the whole computer says so, and does not talk about closing the running app.
        branch = self.msi_branch()
        self.assertIn("if ($forComputer) {", branch)
        self.assertIn("Installed for the whole computer.", branch)

    @staticmethod
    def registered_msi_check(script: str) -> str:
        """The function that says whether a folder is the registered MSI folder."""
        start = script.index("function Test-RegisteredMsiFolder")
        return script[start : script.index("# What the app is:", start)]

    @classmethod
    def check_old_msi_app_is_detected(cls, script: str) -> None:
        """An app of v0.10.2 sets OPEN_PACT_INSTALL_DIR and no kind: the MSI folder in the registry decides."""
        function = cls.registered_msi_check(script)
        # The same registry facts as the app reads: the install record, and the registration of the
        # product by its UpgradeCode with the default folder of an MSI that recorded none.
        assert "SOFTWARE\\open-pact\\open-pact-client" in function
        assert "'InstallLocation'" in function
        assert "SOFTWARE\\Classes\\Installer\\UpgradeCodes\\' + $msiPackedUpgradeCode" in function
        assert "'275C7B1E3D318264FA3F54C37860306F'" in script
        assert "Join-Path $env:ProgramW6432 'open-pact-client'" in function
        # The default folder is a candidate whenever the product is registered (verify10 C-P3-6).
        assert "if ($installed -and $env:ProgramW6432) { $candidates.Add(" in function
        # Case and a trailing backslash do not matter: -eq and -ieq both compare without case, and
        # -ceq would not.
        assert "$folder.TrimEnd('\\')" in function
        assert re.search(r"\$candidate\.TrimEnd\('\\'\) -i?eq \$want", function), function
        # A failed read of the registry says no, never an error.
        assert "} catch { }\n  return $false" in function
        # The detection decides the kind only when the app named none, and only to msi.
        decision = script[script.index("$kind = $env:OPEN_PACT_INSTALL_KIND") : script.index("$viaMsi = ")]
        assert "$kind = if (Test-RegisteredMsiFolder $env:OPEN_PACT_INSTALL_DIR) { 'msi' } else { 'zip' }" in decision
        assert decision.index("} else {") < decision.index("Test-RegisteredMsiFolder")

    def test_an_old_msi_app_that_names_only_its_folder_takes_the_msi_path(self):
        self.check_old_msi_app_is_detected(self.SCRIPT)
        # The check fails when the detection is removed or weakened.
        removed = self.SCRIPT.replace(
            "$kind = if (Test-RegisteredMsiFolder $env:OPEN_PACT_INSTALL_DIR) { 'msi' } else { 'zip' }", "$kind = 'zip'"
        )
        self.assertNotEqual(removed, self.SCRIPT)
        with self.assertRaises(AssertionError):
            self.check_old_msi_app_is_detected(removed)
        no_registry = self.SCRIPT.replace("'275C7B1E3D318264FA3F54C37860306F'", "'0'")
        with self.assertRaises(AssertionError):
            self.check_old_msi_app_is_detected(no_registry)
        # -eq on strings ignores case like -ieq: it is no defect. -ceq is one.
        self.check_old_msi_app_is_detected(self.SCRIPT.replace("-ieq $want", "-eq $want"))
        case_sensitive = self.SCRIPT.replace("-ieq $want", "-ceq $want")
        self.assertNotEqual(case_sensitive, self.SCRIPT)
        with self.assertRaises(AssertionError):
            self.check_old_msi_app_is_detected(case_sensitive)
        # The default folder of an older MSI is never switched off.
        no_default = self.SCRIPT.replace("if ($installed -and $env:ProgramW6432)", "if ($false -and $env:ProgramW6432)")
        self.assertNotEqual(no_default, self.SCRIPT)
        with self.assertRaises(AssertionError):
            self.check_old_msi_app_is_detected(no_default)

    def test_the_msi_branch_never_copies_into_program_files_or_stops_the_app(self):
        branch = self.msi_branch()
        for forbidden in ("Stop-Process", "Copy-Item -LiteralPath $_.FullName", "Start-Process -FilePath (Join-Path $dir"):
            self.assertNotIn(forbidden, branch)
        # Windows Installer closes the app through Restart Manager and opens it again.
        self.assertNotIn("open-pact.exe", branch)

    def test_only_the_zip_branch_reads_the_default_folder_from_localappdata(self):
        # The computer-wide MSI call runs without LOCALAPPDATA and without OPEN_PACT_INSTALL_DIR: a
        # Join-Path on the empty variable stops the script (ErrorActionPreference Stop) before the MSI.
        default = "Join-Path $env:LOCALAPPDATA 'open-pact-desktop'"
        self.assertEqual(self.SCRIPT.count(default), 1)
        self.assertEqual(self.SCRIPT.count("$dir = "), 1)
        at = self.SCRIPT.index(default)
        self.assertGreater(at, self.SCRIPT.index("Expand-Archive"))
        self.assertGreater(at, self.SCRIPT.index("if ($viaMsi) {"))
        self.assertNotIn(default, self.msi_branch())
        # Before the install kind is chosen, nothing reads the variable without a guard.
        before = self.SCRIPT[: self.SCRIPT.index("$kind = $env:OPEN_PACT_INSTALL_KIND")]
        code = "\n".join(line for line in before.splitlines() if not line.lstrip().startswith("#"))
        self.assertNotIn("LOCALAPPDATA", code)

    def test_the_msi_and_the_zip_pass_the_same_checksum_check(self):
        self.assertEqual(self.SCRIPT.count("function Get-VerifiedAsset"), 1)
        self.assertEqual(self.SCRIPT.count("Get-VerifiedAsset $asset"), 1)
        self.assertEqual(self.SCRIPT.count("Get-FileHash -Algorithm SHA256 -Path"), 1)
        # The checked copy sits where the user can write: the elevated step copies it into an
        # administrator-only folder and checks it again before msiexec runs.
        branch = self.msi_branch()
        self.assertIn("SetAccessRuleProtection", branch)
        self.assertLess(branch.index("Get-FileHash -LiteralPath $msi"), branch.index("msiexec.exe"))
        self.assertIn("$code = 4000", branch)

    def test_a_cancelled_prompt_and_a_cancelled_install_stop_the_update(self):
        branch = self.msi_branch()
        # Start-Process loses the Win32 error of a cancelled prompt in Windows PowerShell 5.1:
        # Process.Start keeps it, and error 1223 is the cancelled prompt (verify9 C-P3-1).
        self.assertNotIn("Start-Process -FilePath $powershell", branch)
        self.assertIn("[Diagnostics.Process]::Start($startInfo)", branch)
        self.assertIn("$startInfo.Verb = 'runas'", branch)
        self.assertIn("$startInfo.UseShellExecute = $true", branch)
        self.assertIn("$reason -isnot [ComponentModel.Win32Exception]", branch)
        self.assertIn("$reason.NativeErrorCode -eq 1223) { $cause = 'uac-cancelled'; Fail 'the update was cancelled", branch)
        # Any other start failure is a failure with its own words, never a cancelled prompt.
        self.assertIn('Fail "the administrator process did not start:', branch)
        self.assertIn("1602 { Fail 'the update was cancelled.' }", branch)
        self.assertIn("3010 {", branch)
        # The app words the cancelled prompt itself: the outcome carries a code next to the text.
        self.assertIn("cause = $cause", self.SCRIPT)

    def test_the_elevated_script_checks_the_work_folder_before_it_writes_or_runs_anything(self):
        branch = self.msi_branch()
        made = branch.index("$made = [IO.Directory]::CreateDirectory($folder, $security)")
        check = branch.index("Test-ProtectedFolder $made.FullName", made)
        copy = branch.index("Copy-Item -LiteralPath $source", made)
        msiexec = branch.index("Start-Process -FilePath $msiexec", made)
        self.assertLess(made, check)
        self.assertLess(check, copy)
        self.assertLess(check, msiexec)
        # A folder that fails the check stops the install with its own code and message.
        self.assertIn("{ $code = 4001 }", branch)
        self.assertIn("4001 { Fail 'the work folder of the installer is not protected", branch)
        # The check: a real folder (no link), an administrator as owner, and no other account that
        # can write, delete or change the rights.
        start = branch.index("function Test-ProtectedFolder")
        body = branch[start : branch.index("$code = 1", start)]
        self.assertIn("Test-AdminItem $path", body)
        self.assertIn("PSIsContainer", body)
        for right in ("WriteData", "AppendData", "Delete", "DeleteSubdirectoriesAndFiles", "ChangePermissions", "TakeOwnership"):
            self.assertIn(right, body)
        self.assertIn("(Get-Acl -LiteralPath $path).Access", body)
        self.assertIn("$admin -notcontains $who", body)
        # A folder that failed the check is not deleted: only a trusted one is cleaned up.
        cleanup = branch[branch.index("if ($trusted) {") :]
        self.assertLess(cleanup.index("if ($trusted) {"), cleanup.index("Remove-Item -LiteralPath $folder -Recurse -Force"))

    QUOTES = "'\u2018\u2019\u201a\u201b"

    @classmethod
    def literal(cls, text: str) -> str:
        """ConvertTo-PsLiteral as the script writes it: the pattern and the replacement are read from the script."""
        found = re.search(r'\[regex\]::Replace\(\$text, "(\[[^"]+\])", \'\$0\$0\'\)', cls.SCRIPT)
        assert found, "the quoting function is missing"
        pattern = found.group(1)
        return "'" + re.sub(pattern, lambda m: m.group(0) * 2, text) + "'"

    @classmethod
    def read_literal(cls, text: str) -> tuple[str, str]:
        """Reads one PowerShell single-quoted string: two quotes in a row are one, one alone ends it."""
        assert text[0] in cls.QUOTES, text
        out, at = "", 1
        while at < len(text):
            letter = text[at]
            if letter in cls.QUOTES:
                if at + 1 < len(text) and text[at + 1] in cls.QUOTES:
                    out += letter
                    at += 2
                    continue
                return out, text[at + 1 :]
            out += letter
            at += 1
        raise AssertionError("the literal does not end: " + text)

    def test_every_text_in_the_administrator_script_goes_through_one_quoting_function(self):
        self.assertEqual(self.SCRIPT.count("function ConvertTo-PsLiteral"), 1)
        branch = self.msi_branch()
        for name in ("SOURCE", "HASH", "NAME", "ATTEMPT"):
            self.assertIn(f"@{name}@", branch)
            self.assertIn(f"{name} = (ConvertTo-PsLiteral ", branch)
        self.assertNotIn(".Replace('@", branch)
        # No other quoting of a path, and the script goes to PowerShell with -EncodedCommand.
        self.assertNotIn('.Replace("\'", "\'\'")', self.SCRIPT)
        self.assertIn("'-NoProfile -EncodedCommand ' + $encoded", branch)
        self.assertNotIn("'-Command'", branch)
        # The function holds each quote character as an escape (a script without a byte order mark
        # is read in the code page of the computer), and the pattern covers all five.
        self.assertTrue(self.SCRIPT.isascii())
        for escape in ("\\u2018", "\\u2019", "\\u201A", "\\u201B"):
            self.assertIn(escape, self.SCRIPT)
        nasty = "C:\\Users\\O'a\u2018b\u2019c\u201ad\u201be;f$g (x)\\open-pact.msi"
        value, rest = self.read_literal(self.literal(nasty))
        self.assertEqual((value, rest), (nasty, ""))
        # Followed by more script text, a quote at the end of the path stays data.
        value, rest = self.read_literal(self.literal("end'") + "\n$want = 1")
        self.assertEqual((value, rest), ("end'", "\n$want = 1"))

    def test_the_markers_are_replaced_in_one_pass_so_a_path_with_a_marker_stays_a_path(self):
        branch = self.msi_branch()
        found = re.search(r"\[regex\]::Replace\(\$inner, '(@\([A-Z|]+\)@)', \[Text\.RegularExpressions\.MatchEvaluator\]", branch)
        self.assertTrue(found, "the template is filled by one regex pass")
        # Run the same pass on the template text with a temp path that holds a marker.
        template = branch[branch.index("$inner = @'") + len("$inner = @'") : branch.index("\n'@")]
        path = "C:\\Temp\\@HASH@\\open-pact-client-x86_64-pc-windows-msvc.msi"
        values = {
            "SOURCE": self.literal(path),
            "HASH": self.literal("abc123"),
            "NAME": self.literal("open-pact-client-x86_64-pc-windows-msvc.msi"),
            "ATTEMPT": self.literal("0" * 32),
        }
        filled = re.sub(found.group(1), lambda m: values[m.group(1)], template)
        self.assertIn("$source = " + self.literal(path), filled)
        self.assertIn("$want = 'abc123'", filled)
        # The path kept its own marker: it was not replaced by the hash.
        self.assertNotIn("C:\\Temp\\'abc123'", filled)

    def test_the_state_file_write_is_guarded_like_the_read_and_runs_under_a_named_mutex(self):
        branch = self.msi_branch()
        # No plain write over a path that nobody checked.
        self.assertNotIn("WriteAllText($stateFile", branch)
        self.assertIn("[IO.FileMode]::CreateNew", branch)
        # The read, the delete and the write of the state file take turns under one named mutex.
        self.assertIn("New-Object Threading.Mutex($false, 'Global\\open-pact-msi-state')", branch)
        self.assertIn("$mutex.WaitOne()", branch)
        self.assertIn("$mutex.ReleaseMutex()", branch)
        wait = branch.index("$mutex.WaitOne()")
        read = branch.index("Get-Content -LiteralPath $stateFile")
        write = branch.index("[IO.FileMode]::CreateNew")
        release = branch.index("$mutex.ReleaseMutex()")
        self.assertLess(wait, read)
        self.assertLess(read, write)
        self.assertLess(write, release)
        # A path that no administrator owns is cleared first (a link goes by its entry), or the write
        # is skipped and the note says why.
        guard = branch[branch.index("$existing = Get-Item -LiteralPath $stateFile") : write]
        self.assertIn("-not (Test-AdminItem $stateFile)", guard)
        self.assertIn("Remove-Item -LiteralPath $stateFile -Force", guard)
        self.assertNotIn("-Recurse", guard)
        self.assertIn("The state file was skipped", guard)
        self.assertIn("state-note.log", branch)

    def test_the_outcome_names_the_kind_of_install(self):
        self.assertIn("kind = $kind", self.SCRIPT)
        runner = (HERE.parent.parent / "desktop" / "crates" / "runner" / "src" / "update.rs").read_text()
        self.assertIn('"msi-machine"', runner)

    def test_only_msiexec_is_waited_for_and_only_listed_finished_folders_go(self):
        branch = self.msi_branch()
        self.assertNotIn(" -Wait", branch)
        self.assertEqual(branch.count(".WaitForExit()"), 2)
        # Each attempt has its own folder and its own log, named by a random id that the script of
        # the user passes in and the administrator script checks.
        self.assertIn("$attempt = @ATTEMPT@", branch)
        self.assertIn("-notmatch '^[0-9a-f]{32}$') { exit 1 }", branch)
        self.assertIn("Join-Path $data ($prefix + $attempt)", branch)
        self.assertIn("'open-pact-install-failed-' + $attempt + '.log'", branch)
        self.assertNotIn("open-pact-install-failed.log", self.SCRIPT)
        # A good install deletes only the folders that the state file of an administrator lists as
        # finished, never a folder that only has a name of the same shape.
        self.assertNotIn("-Filter 'open-pact-install-*'", branch)
        self.assertIn("open-pact-install-state.json", branch)
        self.assertIn("if (Test-AdminItem $stateFile)", branch)
        self.assertIn("-notmatch '^open-pact-install-[0-9a-f]{32}$'", branch)
        self.assertIn("if (Test-AdminItem $path) { Remove-Item -LiteralPath $path", branch)
        self.assertIn("finished = @($newest)", branch)
        # A failed attempt deletes only its own folder.
        self.assertIn("Remove-Item -LiteralPath $folder -Recurse -Force", branch)
        # Only an item that administrators own, and no link, counts.
        self.assertIn("ReparsePoint", branch)
        self.assertIn("$admin -contains $owner", branch)

    def test_the_message_names_the_log_only_when_the_attempt_left_one(self):
        branch = self.msi_branch()
        self.assertIn("if (Test-Path -LiteralPath $failedLog)", branch)
        self.assertIn("Its log is $failedLog.", branch)
        self.assertLess(branch.index("if (Test-Path -LiteralPath $failedLog)"), branch.index("Its log is $failedLog."))

    @classmethod
    def check_the_restart_branch_ends_with_its_code(cls, script: str) -> None:
        """The 3010 branch writes the marker, then sets the exit code 3010, and nothing resets it."""
        start = script.index("      3010 {")
        branch = script[start : script.index("      1602 {", start)]
        assert branch.count("$exitCode") == 1, branch
        assert "$exitCode = 3010" in branch, branch
        assert branch.index("[void](Write-RestartPending)") < branch.index("$exitCode = 3010"), branch
        assert branch.rstrip().endswith("$exitCode = 3010\n      }"), branch
        # Nothing after the switch resets the code either: between the end of the switch and the
        # return of the branch the code is set twice at most (the unrecorded result, the restart)
        # and never to 0 (verify10 C-P3-6).
        switch = script.index("    switch ($install.ExitCode) {")
        after = script[switch : script.index("    return\n  }", switch)]
        assert after.count("$exitCode") == 2, after
        assert "$exitCode = 0" not in after, after

    def test_a_reset_of_the_restart_code_after_the_marker_is_caught(self):
        self.check_the_restart_branch_ends_with_its_code(self.SCRIPT)
        for defect in ("$exitCode = 3010\n        $exitCode = 0", "$exitCode = 3010\n        $exitCode = 4002"):
            mutant = self.SCRIPT.replace("$exitCode = 3010", defect, 1)
            self.assertNotEqual(mutant, self.SCRIPT)
            with self.assertRaises(AssertionError):
                self.check_the_restart_branch_ends_with_its_code(mutant)
        after_the_switch = self.SCRIPT.replace("    }\n    return\n  }", "    }\n    $exitCode = 0\n    return\n  }", 1)
        self.assertNotEqual(after_the_switch, self.SCRIPT)
        with self.assertRaises(AssertionError):
            self.check_the_restart_branch_ends_with_its_code(after_the_switch)
        without = self.SCRIPT.replace("        $exitCode = 3010\n", "", 1)
        with self.assertRaises((AssertionError, ValueError)):
            self.check_the_restart_branch_ends_with_its_code(without)

    def test_the_script_writes_how_it_ended_to_the_file_the_app_names(self):
        branch = self.msi_branch()
        # The app reads the same file, with the same three outcomes, as its own code.
        runner = (HERE.parent.parent / "desktop" / "crates" / "runner" / "src" / "update.rs").read_text()
        self.assertIn('"OPEN_PACT_UPDATE_OUTCOME"', runner)
        self.assertIn("$env:OPEN_PACT_UPDATE_OUTCOME", self.SCRIPT)
        for outcome in ("updated", "failed"):
            self.assertIn(f'"{outcome}" =>', runner)
            self.assertIn(f"Write-Outcome '{outcome}'", self.SCRIPT)
        # A restart is no outcome: it is the state in its own file, and the exit code says it too.
        self.assertNotIn('"restart-windows" =>', runner)
        self.assertNotIn("Write-Outcome 'restart-windows'", self.SCRIPT)
        self.assertIn('const RESTART_ENV: &str = "OPEN_PACT_RESTART_PENDING";', runner)
        # The app names itself on every call, so the exit code reaches it without an outcome file.
        self.assertIn('const FROM_APP_ENV: &str = "OPEN_PACT_FROM_APP";', runner)
        self.assertIn("$env:OPEN_PACT_FROM_APP", self.SCRIPT)
        self.assertIn("3010 {", branch)
        self.assertIn("[void](Write-RestartPending)", branch)
        self.check_the_restart_branch_ends_with_its_code(self.SCRIPT)
        self.assertIn("EXIT_RESTART: i32 = 3010", runner)
        self.assertIn("EXIT_NOT_RECORDED: i32 = 4002", runner)
        self.assertEqual(self.SCRIPT.count("$exitCode = 4002"), 3)
        self.assertIn("if (-not (Write-Outcome 'failed' $_.Exception.Message)) { $exitCode = 4002 }\n  throw", self.SCRIPT)
        self.assertIn("if ($exitCode -and ($env:OPEN_PACT_FROM_APP -or $env:OPEN_PACT_UPDATE_OUTCOME)) { exit $exitCode }", self.SCRIPT)

    def atomic_writer(self) -> str:
        start = self.SCRIPT.index("function Write-Atomic")
        return self.SCRIPT[start : self.SCRIPT.index("# The result of this run", start)]

    def test_the_restart_is_a_state_that_the_script_writes_to_its_own_file(self):
        start = self.SCRIPT.index("function Write-RestartPending")
        body = self.SCRIPT[start : self.SCRIPT.index("$exitCode = 0", start)]
        self.assertIn("$env:OPEN_PACT_RESTART_PENDING", body)
        self.assertIn("version = $outcomeVersion", body)
        self.assertIn("time = ", body)
        # No script reads, keeps or deletes a restart: the outcome writer holds no restart rule.
        outcome = self.SCRIPT[self.SCRIPT.index("function Write-Outcome") : start]
        self.assertNotIn("restart-windows", outcome)
        self.assertNotIn("LastBootUpTime", self.SCRIPT)

    @classmethod
    def check_the_atomic_writer(cls, script: str) -> None:
        start = script.index("function Write-Atomic")
        body = script[start : script.index("# The result of this run", start)]
        # The writer never writes into the target itself: whole temp file first, in the same folder.
        assert "WriteAllText($path" not in body
        temp = body.index("$temp = ")
        write = body.index("WriteAllText($temp")
        # The backup argument is [NullString]::Value: a plain $null is an empty string in Windows
        # PowerShell 5.1, and .NET rejects it as a path (verify9 A-P3-1).
        replace = body.index("[IO.File]::Replace($temp, $path, [NullString]::Value)")
        move = body.index("[IO.File]::Move($temp, $path)")
        assert "$path, $null)" not in body
        assert temp < write < replace and write < move
        assert ".tmp" in body[temp:write]
        # Replace onto a file that is there, Move onto none: the target is never deleted first, by
        # any call, and a busy file is retried 5 times, 200 ms apart.
        assert "if (Test-Path -LiteralPath $path)" in body
        for delete in ("Move-Item", "Delete(", "Remove-Item -LiteralPath $path", "Remove-Item $path", "Remove-Item -Path $path", "Clear-Content"):
            assert delete not in body, delete
        # Every removal in the writer removes the temp file and nothing else.
        removals = [part for part in body.split("Remove-Item")[1:]]
        assert removals and all(part.startswith(" -LiteralPath $temp") for part in removals)
        # The aliases of Remove-Item and of the other deleting commands count too: `ri`, `rm`, `del`,
        # `erase`, `rd`, `rmdir` (verify10 C-P3-6).
        for found in re.finditer(r"(?<![\w$.-])(ri|rm|rd|del|erase|rmdir|rni|clc)(?![\w.-])", body):
            assert body[found.end() :].startswith(" -LiteralPath $temp"), found.group(0)
        assert "$attempt -le 5" in body
        assert "Start-Sleep -Milliseconds 200" in body
        # A final failure is logged, and the caller gets $false.
        assert "could not write" in body
        assert "return $false" in body
        assert "return (Write-Atomic $env:OPEN_PACT_UPDATE_OUTCOME $json)" in script

    def test_the_outcome_is_written_whole_to_a_temp_file_and_put_in_place_without_a_delete(self):
        self.check_the_atomic_writer(self.SCRIPT)

    def test_a_writer_that_deletes_the_target_or_passes_a_plain_null_is_caught(self):
        for defect in (
            ("      for ($attempt = 1;", "      [IO.File]::Delete($path)\n      for ($attempt = 1;"),
            ("[IO.File]::Replace($temp, $path, [NullString]::Value)", "[IO.File]::Replace($temp, $path, $null)"),
            ("          if (Test-Path -LiteralPath $path) {", "          Remove-Item -LiteralPath $path -Force\n          if (Test-Path -LiteralPath $path) {"),
            ("      for ($attempt = 1;", "      Clear-Content -LiteralPath $path\n      for ($attempt = 1;"),
            ("          if (Test-Path -LiteralPath $path) {", "          ri -LiteralPath $path -Force\n          if (Test-Path -LiteralPath $path) {"),
            ("          if (Test-Path -LiteralPath $path) {", "          del $path\n          if (Test-Path -LiteralPath $path) {"),
        ):
            mutant = self.SCRIPT.replace(*defect, 1)
            self.assertNotEqual(mutant, self.SCRIPT, defect)
            with self.assertRaises((AssertionError, ValueError), msg=defect):
                self.check_the_atomic_writer(mutant)

    @classmethod
    def check_the_release_lookup_writes_the_failed_outcome(cls, script: str) -> None:
        # The lookup and the download sit in the same try as the install, so their failure is
        # recorded too (verify8 C-P3-5).
        try_start = script.index("New-Item -ItemType Directory -Path $work | Out-Null\ntry {")
        catch = script.index("} catch {\n  if (-not (Write-Outcome 'failed'")
        for needle in ("Invoke-RestMethod -Uri $api", "Get-VerifiedAsset $asset $zip", "the release has no desktop apps"):
            position = script.index(needle)
            assert try_start < position < catch, needle
        # The lookup's own handler throws at once: any statement before the throw (a return, an
        # exit) would end the script without the failed outcome.
        handler = script[script.index("catch { Fail \"no such release") if "catch { Fail \"no such release" in script else script.index("catch {", script.index("Invoke-RestMethod -Uri $api")) :]
        assert handler.startswith('catch { Fail "no such release on GitHub:'), handler[:80]
        # Every Fail of the script is the first statement of its block: nothing returns before it.
        for return_before_fail in ("return; Fail", "return\n  Fail", "exit; Fail", "return Fail"):
            assert return_before_fail not in script, return_before_fail
        # The outer handler records the failure before it throws again.
        outer = script[catch:]
        assert outer.index("Write-Outcome 'failed'") < outer.index("throw")

    @classmethod
    def check_the_legacy_app_gets_exit_zero(cls, script: str) -> None:
        """Only an app that names itself (OPEN_PACT_FROM_APP) or an outcome file gets the exit code, so a
        new app that has no place for an outcome file still gets 3010; the marker is written either way."""
        exits = [line.strip() for line in script.splitlines() if "{ exit $exitCode }" in line]
        assert exits == ["if ($exitCode -and ($env:OPEN_PACT_FROM_APP -or $env:OPEN_PACT_UPDATE_OUTCOME)) { exit $exitCode }"], exits
        assert "[void](Write-RestartPending)" in script

    def test_an_old_msi_app_gets_its_restart_by_marker_and_exit_code(self):
        # An app of v0.10.2 passes no outcome file and no restart file: the restart that its MSI
        # asks for must still reach it and the next start (verify10 B-P3-2, C-P3-4).
        self.assertIn("$legacyMsiApp = $viaMsi -and -not $env:OPEN_PACT_INSTALL_KIND", self.SCRIPT)
        start = self.SCRIPT.index("function Write-RestartPending")
        body = self.SCRIPT[start : self.SCRIPT.index("$exitCode = 0", start)]
        self.assertIn("elseif ($legacyMsiApp -and $env:LOCALAPPDATA)", body)
        self.assertIn("'restart-pending-client.json'", body)
        self.assertIn("'restart-pending-admin.json'", body)
        self.assertIn("Join-Path $env:LOCALAPPDATA 'open-pact'", body)
        # The file that the app names wins, and the default is read from the same place as the app.
        self.assertLess(body.index("if ($env:OPEN_PACT_RESTART_PENDING)"), body.index("elseif ($legacyMsiApp"))
        runner = (HERE.parent.parent / "desktop" / "crates" / "runner" / "src" / "update.rs").read_text()
        self.assertIn('"restart-pending-{}.json"', runner)
        # The exit code reaches only an app that named itself or an outcome file: an old app reads 3010
        # as an error, so it gets the marker and the exit code 0 (verify11 P3-7). The one-line command
        # of a user never closes the window of its user either.
        self.check_the_legacy_app_gets_exit_zero(self.SCRIPT)
        for mutant in (
            "if ($exitCode -and ($env:OPEN_PACT_FROM_APP -or $env:OPEN_PACT_UPDATE_OUTCOME -or $legacyMsiApp)) { exit $exitCode }",
            "if ($exitCode -and $env:OPEN_PACT_UPDATE_OUTCOME) { exit $exitCode }",
            "if ($exitCode) { exit $exitCode }",
        ):
            defect = self.SCRIPT.replace("if ($exitCode -and ($env:OPEN_PACT_FROM_APP -or $env:OPEN_PACT_UPDATE_OUTCOME)) { exit $exitCode }", mutant, 1)
            self.assertNotEqual(defect, self.SCRIPT)
            with self.assertRaises(AssertionError):
                self.check_the_legacy_app_gets_exit_zero(defect)
        self.assertLess(self.SCRIPT.index("$legacyMsiApp = "), self.SCRIPT.index("function Write-RestartPending"))

    def test_the_restart_file_records_the_boot_counter_that_the_app_reads(self):
        # The app compares the boot counter for equality, so the script writes it in the restart file
        # from the registry value that the app reads (BootId of the prefetcher), and only when it is
        # there: a file without it is read by the time of its write.
        start = self.SCRIPT.index("function Write-RestartPending")
        body = self.SCRIPT[start : self.SCRIPT.index("$exitCode = 0", start)]
        self.assertIn("$boot = Get-BootId", body)
        self.assertIn("if ($null -ne $boot) { $record['boot'] = $boot }", body)
        getter = self.SCRIPT[self.SCRIPT.index("function Get-BootId") : start]
        path = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters"
        self.assertIn(path, getter)
        self.assertIn("-Name BootId", getter)
        self.assertIn("catch {}", getter)
        runner = (HERE.parent.parent / "desktop" / "crates" / "runner" / "src" / "update.rs").read_text()
        self.assertIn(path, runner)

    def test_a_late_older_install_never_deletes_the_source_of_a_newer_one(self):
        branch = self.msi_branch()
        # The time of an install is the last write of its log, else the creation of the folder.
        self.assertIn("function Get-InstallTime", branch)
        self.assertIn("Join-Path $path 'install.log'", branch)
        # The folder that ended last stays, whatever the order of the writes of the state file: a
        # listed folder with a later time takes its place and this one goes.
        self.assertIn("$newestTime = Get-InstallTime $folder", branch)
        self.assertIn("if ($time -gt $newestTime) { $older.Add($newest); $newest = $listed; $newestTime = $time } else { $older.Add($listed) }", branch)
        self.assertIn("finished = @($newest)", branch)
        # Nothing is deleted inside the loop that reads the list: the folders that go are listed first.
        loop = branch[branch.index("foreach ($listed in $old)") : branch.index("foreach ($goes in $older)")]
        self.assertNotIn("Remove-Item", loop)
        goes = branch[branch.index("foreach ($goes in $older)") :]
        self.assertLess(
            goes.index("if (Test-AdminItem $path) { Remove-Item -LiteralPath $path -Recurse -Force"),
            goes.index("$existing = Get-Item -LiteralPath $stateFile"),
        )

    def test_the_release_lookup_and_the_download_write_the_failed_outcome(self):
        self.check_the_release_lookup_writes_the_failed_outcome(self.SCRIPT)

    def test_a_lookup_handler_that_returns_before_it_fails_is_caught(self):
        mutant = self.SCRIPT.replace('catch { Fail "no such release', 'catch { return; Fail "no such release', 1)
        self.assertNotEqual(mutant, self.SCRIPT)
        with self.assertRaises(AssertionError):
            self.check_the_release_lookup_writes_the_failed_outcome(mutant)
        mutant = self.SCRIPT.replace("} catch {\n  if (-not (Write-Outcome 'failed' $_.Exception.Message)) { $exitCode = 4002 }\n  throw", "} catch {\n  throw", 1)
        self.assertNotEqual(mutant, self.SCRIPT)
        with self.assertRaises(Exception):
            self.check_the_release_lookup_writes_the_failed_outcome(mutant)

    def test_a_restart_of_windows_and_an_elevated_app_get_their_own_words(self):
        branch = self.msi_branch()
        # An app that runs as administrator is not opened again by Restart Manager.
        self.assertIn("IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)", branch)
        self.assertIn("Open open-pact again.", branch)
        self.assertIn("Windows opens open-pact again.", branch)

    def test_the_msi_records_its_install_folder_for_the_app_to_find(self):
        wxs = (HERE.parent.parent / "packaging" / "windows" / "open-pact-client.wxs").read_text()
        self.assertNotIn("ARPINSTALLLOCATION", wxs)
        self.assertIn('Key="SOFTWARE\\open-pact\\open-pact-client" Name="InstallLocation"', wxs)
        self.assertIn('Type="string" Value="[InstallFolder]" KeyPath="yes" />', wxs)
        self.assertIn('<ComponentRef Id="InstallRecord" />', wxs)
        # The app reads HKLM, so the value must sit under the HKLM root, in the package and in the
        # package that fails late for the tests.
        for name in ("open-pact-client.wxs", "tests/fail-late.wxs"):
            text = (HERE.parent.parent / "packaging" / "windows" / name).read_text()
            record = re.search(r'<RegistryValue\s+Root="(\w+)"\s+Key="SOFTWARE\\open-pact\\open-pact-client"\s+Name="InstallLocation"', text)
            self.assertTrue(record, f"{name} records InstallLocation")
            self.assertEqual(record.group(1), "HKLM", name)

    def test_the_zip_path_keeps_stopping_the_app_and_renaming_files_aside(self):
        rest = self.SCRIPT[self.SCRIPT.index("    return\n  }") :]
        self.assertIn("Stop-Process -Force", rest)
        self.assertIn("Move-Item -LiteralPath $destination -Destination $aside", rest)


if __name__ == "__main__":
    unittest.main()
