"""Tests for the release workflows. Run with:

    uv run python -m unittest discover -s scripts/packaging -p 'test_*.py'

client-release.yml is the only workflow that creates, uploads to, checks and
publishes the release. image.yml only adds its notes to that release.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
NOTES_SCRIPT = HERE / "add-image-notes.sh"


def jobs(workflow: str) -> dict[str, str]:
    text = (WORKFLOWS / workflow).read_text()
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([a-z][a-z0-9-]*):\n", body, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


class OneCreatorTest(unittest.TestCase):
    def test_only_the_client_workflow_creates_or_publishes_a_release(self):
        image = (WORKFLOWS / "image.yml").read_text()
        for forbidden in ("gh release create", "--draft", "--prerelease", "gh release upload"):
            self.assertNotIn(forbidden, image)
        client = (WORKFLOWS / "client-release.yml").read_text()
        self.assertEqual(client.count("gh release create"), 1)
        self.assertEqual(client.count("--draft=false"), 1)

    def test_every_other_workflow_leaves_releases_alone(self):
        for path in WORKFLOWS.glob("*.yml"):
            if path.name == "client-release.yml":
                continue
            self.assertNotIn("gh release create", path.read_text(), path.name)

    def test_the_release_note_job_uses_the_waiting_script(self):
        note = jobs("image.yml")["release-note"]
        self.assertIn("scripts/packaging/add-image-notes.sh", note)
        self.assertIn("actions/checkout", note)


class ReleaseVerifyGateTest(unittest.TestCase):
    def test_the_release_job_verifies_the_signed_sums_before_it_generates_or_uploads(self):
        release = jobs("client-release.yml")["release"]
        self.assertIn("dtolnay/rust-toolchain@1.100.0", release)
        self.assertIn("--example verify_release", release)
        self.assertIn("dist/SHA256SUMS.sigstore.json", release)
        verify = release.index("--example verify_release")
        self.assertLess(verify, release.index("generate-release-metadata.py"))
        self.assertLess(verify, release.index("gh release create"))
        self.assertLess(verify, release.index("gh release upload"))

    def test_the_verify_step_checks_the_exact_files_and_cannot_be_skipped(self):
        release = jobs("client-release.yml")["release"]
        step = re.search(
            r"^      - name: Verify that the release workflow signed SHA256SUMS\n(.*?)(?=^      - |\Z)",
            release,
            flags=re.M | re.S,
        )
        self.assertIsNotNone(step)
        step = step.group(1)
        self.assertRegex(
            step,
            r'(?m)^        run: cargo run --locked --release -p open-pact-client --example verify_release'
            r' -- "\$TAG" "\$GITHUB_REPOSITORY" dist/SHA256SUMS dist/SHA256SUMS\.sigstore\.json$',
        )
        self.assertNotIn("continue-on-error", step)
        self.assertNotIn("always()", step)
        self.assertNotIn("if:", step)

    def test_the_release_job_does_not_keep_the_checkout_token(self):
        release = jobs("client-release.yml")["release"]
        self.assertEqual(release.count("actions/checkout@v6"), 1)
        self.assertIn(
            "      - uses: actions/checkout@v6\n        with:\n          persist-credentials: false\n",
            release,
        )


class ImageVersionGateTest(unittest.TestCase):
    def test_each_image_push_job_checks_the_tag_version_before_it_pushes(self):
        all_jobs = jobs("image.yml")
        for name in ("gateway", "witness"):
            job = all_jobs[name]
            self.assertIn("check-release-version.py", job, name)
            self.assertLess(job.index("check-release-version.py"), job.index("docker/login-action"), name)
            self.assertLess(job.index("check-release-version.py"), job.index("build-push-action"), name)
            gate = job[: job.index("check-release-version.py")]
            self.assertIn("github.ref_type == 'tag'", gate.rsplit("- ", 1)[-1], name)
            self.assertIn('"$GITHUB_REF_NAME"', job, name)


def needs(job: str) -> list[str]:
    match = re.search(r"^    needs: (.+)$", job, flags=re.M)
    if not match:
        return []
    return re.findall(r"[a-z][a-z0-9-]*", match.group(1))


class AssetNameTest(unittest.TestCase):
    def test_the_package_job_keeps_every_asset_name_as_github_stores_it(self):
        package = jobs("client-release.yml")["package"]
        self.assertIn('mv "$path" "${path//\\~/-}"', package)
        rename = package.index('mv "$path"')
        self.assertLess(rename, package.index("sha256sum open-pact-client*"))
        self.assertLess(package.index("^[A-Za-z0-9._-]+$"), package.index("sha256sum open-pact-client*"))


    def test_the_checksums_and_the_name_check_cover_the_macos_packages(self):
        package = jobs("client-release.yml")["package"]
        self.assertIn("for name in open-pact-client* open-pact-desktop-*.zip open-pact-desktop-*.pkg NOTICE", package)
        self.assertIn("sha256sum open-pact-client* open-pact-desktop-*.zip open-pact-desktop-*.pkg NOTICE", package)


class MacosPackageTest(unittest.TestCase):
    """The Apple signing values reach one job, which builds nothing and cannot mint a release signature."""

    def setUp(self):
        self.text = (WORKFLOWS / "client-release.yml").read_text()
        self.jobs = jobs("client-release.yml")
        self.job = self.jobs["macos-package"]

    def steps(self, job: str) -> str:
        """The job without its comment lines, so a comment may name cargo."""
        return "\n".join(line for line in job.splitlines() if not line.lstrip().startswith("#"))

    def test_it_holds_no_identity_token_and_only_reads_the_repository(self):
        self.assertNotIn("id-token", self.job)
        self.assertRegex(self.job, r"permissions:\n      contents: read\n")
        self.assertEqual(needs(self.job), ["desktop-macos"])

    def test_it_builds_nothing_and_runs_no_release_tool(self):
        steps = self.steps(self.job)
        for forbidden in ("cargo", "rust-toolchain", "cosign", "gh release", "setup-"):
            self.assertNotIn(forbidden, steps)

    def test_every_action_in_it_is_pinned_by_commit_sha(self):
        uses = re.findall(r"^\s+(?:- )?uses: (\S+)", self.job, flags=re.M)
        self.assertEqual(
            sorted(a.split("@")[0] for a in uses),
            ["actions/checkout", "actions/download-artifact", "actions/upload-artifact"],
        )
        for action in uses:
            self.assertRegex(action, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")

    def test_it_is_the_only_job_that_names_an_apple_secret(self):
        for name, job in self.jobs.items():
            self.assertEqual("secrets.APPLE_" in job, name == "macos-package", name)
        # The switch is a variable: a job-level if cannot read a secret.
        self.assertIn("vars.APPLE_TEAM_ID", self.job)
        self.assertNotIn("secrets.APPLE_TEAM_ID", self.job)

    def test_the_build_job_hands_the_unsigned_apps_over_under_a_name_the_release_never_globs(self):
        build = self.jobs["desktop-macos"]
        self.assertIn("name: macos-apps", build)
        self.assertNotIn("name: desktop-", build)
        self.assertNotIn("secrets.", build)
        self.assertNotIn("name: macos-apps", self.jobs["package"])
        self.assertIn("name: desktop-macos", self.job)

    def test_the_package_job_waits_for_the_signed_packages_not_the_unsigned_build(self):
        package_needs = needs(self.jobs["package"])
        self.assertIn("macos-package", package_needs)
        self.assertNotIn("desktop-macos", package_needs)

    def test_the_release_checks_both_package_names_and_uploads_them(self):
        release = self.jobs["release"]
        for name in ("open-pact-desktop-$version-macos.pkg", "open-pact-desktop-admin-$version-macos.pkg"):
            self.assertIn(name, release)
            self.assertIn(name + ".sigstore.json", release)
        self.assertLess(release.index("open-pact-desktop-$version-macos.pkg"), release.index("gh release upload"))
        self.assertIn("dist/open-pact-desktop-*.pkg dist/open-pact-desktop-*.pkg.sigstore.json", release)

    def test_cosign_still_signs_the_packages_only_in_the_sign_job(self):
        self.assertEqual(self.text.count("cosign sign-blob"), 2)
        self.assertNotIn("cosign", self.job)


class SigningJobTest(unittest.TestCase):
    """Only a minimal job may mint the Cosign signature that the updater trusts."""

    def setUp(self):
        self.text = (WORKFLOWS / "client-release.yml").read_text()
        self.jobs = jobs("client-release.yml")

    def test_only_the_sign_job_can_request_an_identity_token(self):
        top = self.text.split("\njobs:\n", 1)[0]
        self.assertNotIn("id-token", top)
        self.assertNotIn("write-all", top)
        for name, job in self.jobs.items():
            self.assertNotIn("write-all", job, name)
            if name == "sign" or "uses: ./.github/workflows/authenticode.yml" in job:
                # The authenticode jobs mint a token that names authenticode.yml, not this workflow.
                self.assertEqual(re.findall(r"id-token: (\w+)", job), ["write"], name)
            else:
                self.assertNotIn("id-token", job, name)

    def test_only_the_sign_job_runs_cosign(self):
        for name, job in self.jobs.items():
            self.assertEqual("cosign sign-blob" in job, name == "sign", name)
        self.assertEqual(self.text.count("cosign sign-blob"), 2)

    def test_every_action_of_the_sign_job_is_pinned_by_commit_sha(self):
        uses = re.findall(r"^\s+(?:- )?uses: (\S+)", self.jobs["sign"], flags=re.M)
        self.assertTrue(uses)
        for action in uses:
            self.assertRegex(action, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")
        self.assertEqual(
            sorted(a.split("@")[0] for a in uses),
            [
                "actions/download-artifact",
                "actions/upload-artifact",
                "sigstore/cosign-installer",
            ],
        )

    def test_the_sign_job_pins_the_cosign_release_and_keeps_no_other_step_type(self):
        sign = self.jobs["sign"]
        self.assertRegex(sign, r"cosign-release: v\d+\.\d+\.\d+\n")
        self.assertNotIn("actions/checkout", sign)
        self.assertEqual(needs(sign), ["package"])

    def test_the_sign_job_checks_every_sum_strictly_before_it_signs(self):
        sign = self.jobs["sign"]
        self.assertIn("sha256sum --check --strict SHA256SUMS", sign)
        self.assertLess(sign.index("sha256sum --check --strict"), sign.index("cosign sign-blob"))

    def test_the_release_job_waits_for_the_signatures_and_holds_no_signing_right(self):
        release = self.jobs["release"]
        self.assertIn("sign", needs(release))
        self.assertIn("name: release-signatures", release)
        self.assertIn("contents: write", release)


DRAFT_TAG = "untagged-1391b6e7ae9f972f6de0"
MOCK_GH = '''#!__PYTHON__
import json
import os
import subprocess
import sys

mock = os.environ["MOCK_DIR"]
state_path = os.path.join(mock, "release.json")
args = sys.argv[1:]
with open(os.path.join(mock, "calls"), "a") as log:
    log.write(json.dumps(args) + chr(10))
state = json.load(open(state_path))


def save():
    with open(state_path, "w") as f:
        json.dump(state, f)


def flag(name):
    return args[args.index(name) + 1] if name in args else None


def emit(data):
    text = json.dumps(data)
    jq = flag("--jq")
    if jq:
        text = subprocess.run(["jq", "-r", jq], input=text, capture_output=True, text=True, check=True).stdout
    sys.stdout.write(text)
    sys.exit(0)


if args[:2] == ["release", "view"]:
    state["views"] += 1
    if state["publish_after"] is not None and state["views"] > state["publish_after"]:
        state["draft"] = False
        state["tag_name"] = os.environ["TAG"]
    save()
    if not state["exists"]:
        sys.exit(1)
    if "--json" in args:
        emit({"isDraft": state["draft"], "tagName": state["tag_name"], "body": state["body"]})
    sys.exit(0)
if args[:2] == ["release", "edit"]:
    state["body"] = flag("--notes")
    save()
    sys.exit(0)
if args[:1] == ["api"]:
    path = next(a for a in args[1:] if a.startswith("repos/"))
    parts = path.split("/")
    if parts[3:4] == ["releases"] and parts[4:5] == ["tags"]:
        if not state["exists"] or state["draft"]:
            sys.exit(1)
        emit({"id": state["id"]})
    if parts[3:4] == ["releases"] and len(parts) == 5:
        if not state["exists"] or parts[4] != str(state["id"]):
            sys.exit(1)
        if flag("-X") == "PATCH":
            fields = [args[i + 1] for i, a in enumerate(args) if a == "-f"]
            if [f.split("=", 1)[0] for f in fields] != ["body"]:
                sys.exit(92)
            state["body"] = fields[0].split("=", 1)[1]
            if state["after_edit_tag"]:
                state["tag_name"] = state["after_edit_tag"]
            save()
            sys.exit(0)
        if state["tag_on_read"]:
            state["tag_name"] = state["tag_on_read"]
            save()
        emit({"id": state["id"], "tag_name": state["tag_name"], "draft": state["draft"], "body": state["body"]})
sys.exit(99)
'''.replace("__PYTHON__", sys.executable)


def release_state(**changes):
    state = {
        "exists": True,
        "draft": False,
        "tag_name": "v1.2.3",
        "body": "",
        "id": 42,
        "views": 0,
        "publish_after": None,
        "after_edit_tag": None,
        "tag_on_read": None,
    }
    state.update(changes)
    return state


class NotesScriptTest(unittest.TestCase):
    def run_script(self, release, attempts: str = "3"):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gh = tmp_path / "gh"
            gh.write_text(MOCK_GH)
            gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
            (tmp_path / "release.json").write_text(json.dumps(release))
            env = {
                "PATH": f"{tmp}:{os.environ['PATH']}",
                "MOCK_DIR": tmp,
                "GH_REPO": "example/open-pact",
                "TAG": "v1.2.3",
                "GATEWAY_IMAGE": "example/gateway",
                "WITNESS_IMAGE": "example/witness",
                "GATEWAY_DIGEST": "sha256:" + "a" * 64,
                "WITNESS_DIGEST": "sha256:" + "b" * 64,
                "WAIT_ATTEMPTS": attempts,
                "WAIT_SECONDS": "0",
            }
            result = subprocess.run(["bash", str(NOTES_SCRIPT)], env=env, capture_output=True, text=True)
            calls_file = tmp_path / "calls"
            calls = [json.loads(line) for line in calls_file.read_text().splitlines()] if calls_file.exists() else []
            state = json.loads((tmp_path / "release.json").read_text())
            return result, calls, state

    @staticmethod
    def views(calls):
        return [c for c in calls if c[:2] == ["release", "view"]]

    @staticmethod
    def patches(calls):
        return [c for c in calls if c[:1] == ["api"] and "PATCH" in c]

    @staticmethod
    def edits(calls):
        return [c for c in calls if c[:2] == ["release", "edit"]]

    def test_a_draft_is_not_edited_and_the_wait_keeps_waiting(self):
        result, calls, state = self.run_script(release_state(draft=True, tag_name=DRAFT_TAG))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("client-release.yml", result.stderr)
        self.assertEqual(len(self.views(calls)), 3)
        self.assertEqual(self.patches(calls), [])
        self.assertEqual(self.edits(calls), [])
        self.assertEqual(state["body"], "")

    def test_it_waits_for_the_publish_then_changes_only_the_body(self):
        result, calls, state = self.run_script(
            release_state(draft=True, tag_name=DRAFT_TAG, publish_after=2), attempts="5"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("example/gateway@sha256:" + "a" * 64, state["body"])
        self.assertIn("scripts/verify-release.sh --target witness v1.2.3", state["body"])
        self.assertEqual(state["tag_name"], "v1.2.3")
        self.assertFalse(state["draft"])
        self.assertEqual(self.edits(calls), [])
        patches = self.patches(calls)
        self.assertEqual(len(patches), 1)
        self.assertEqual(len(patches[0]), 6)
        self.assertEqual(patches[0][4], "-f")
        self.assertTrue(patches[0][5].startswith("body="), patches[0][5])

    def test_a_published_release_gets_only_the_body_changed(self):
        result, calls, state = self.run_script(release_state(body="Existing note."))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(state["body"].startswith("Existing note.\n\nImage digests"), state["body"])
        self.assertEqual(state["tag_name"], "v1.2.3")
        self.assertFalse(state["draft"])
        self.assertEqual(self.edits(calls), [])
        patches = self.patches(calls)
        self.assertEqual(len(patches), 1)
        self.assertEqual(patches[0][4], "-f")
        self.assertTrue(patches[0][5].startswith("body="), patches[0][5])

    def test_a_second_run_does_not_repeat_the_digests(self):
        _, _, first = self.run_script(release_state())
        result, calls, state = self.run_script(release_state(body=first["body"]))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(state["body"], first["body"])
        self.assertEqual(self.patches(calls), [])

    def test_it_fails_when_the_tag_moves_after_the_edit(self):
        result, _, _ = self.run_script(release_state(after_edit_tag=DRAFT_TAG))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("::error::", result.stderr)

    def test_it_fails_clearly_and_changes_nothing_when_no_release_appears(self):
        result, calls, state = self.run_script(release_state(exists=False), attempts="4")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("client-release.yml", result.stderr)
        self.assertEqual(len(self.views(calls)), 4)
        self.assertEqual(self.patches(calls), [])
        self.assertEqual(self.edits(calls), [])

    def test_a_draft_that_carries_the_planned_tag_is_not_edited(self):
        result, calls, state = self.run_script(release_state(draft=True, tag_name="v1.2.3"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("client-release.yml", result.stderr)
        self.assertEqual(len(self.views(calls)), 3)
        self.assertEqual(self.patches(calls), [])
        self.assertEqual(state["body"], "")

    def test_a_tag_that_moves_after_the_lookup_changes_nothing(self):
        both = (
            "Image digests\n- gateway: `example/gateway@sha256:" + "a" * 64 + "`\n"
            "- witness: `example/witness@sha256:" + "b" * 64 + "`"
        )
        result, calls, state = self.run_script(release_state(body=both, tag_on_read="v1.2.4"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("::error::", result.stderr)
        self.assertEqual(self.patches(calls), [])
        self.assertEqual(state["body"], both)

    def test_a_long_release_body_gets_the_digests_on_every_run(self):
        # The pipe bug showed only on some runs, so each run repeats the same long body.
        for _ in range(5):
            result, calls, state = self.run_script(release_state(body="a" * 120000))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("example/gateway@sha256:" + "a" * 64, state["body"])
            self.assertEqual(len(self.patches(calls)), 1)

VERIFY_SCRIPT = ROOT / "scripts" / "verify-client-release.sh"
MSI = "open-pact-client-x86_64-pc-windows-msvc.msi"
MAC_PACKAGES = ["open-pact-desktop-0.9.0-macos.pkg", "open-pact-desktop-admin-0.9.0-macos.pkg"]
CORE_ASSETS = [
    "open-pact-client-aarch64-apple-darwin",
    "open-pact-client-x86_64-apple-darwin",
    "open-pact-client-x86_64-unknown-linux-musl",
    "open-pact-client-x86_64-pc-windows-msvc.exe",
    "open-pact-client-job-x86_64-pc-windows-msvc.exe",
    "NOTICE",
]
STUB_GH = f"""#!{sys.executable}
import os
import shutil
import sys

args = sys.argv[1:]
if args[:2] == ["release", "view"] and "--jq" in args:
    print(os.environ["MOCK_RELEASE_ASSETS"])
elif args[:2] == ["release", "download"]:
    target = args[args.index("--dir") + 1]
    for index, arg in enumerate(args):
        if arg == "--pattern":
            name = args[index + 1]
            source = os.path.join(os.environ["MOCK_FIXTURES"], name)
            if not os.path.exists(source):
                sys.exit(1)
            shutil.copy(source, os.path.join(target, name))
else:
    sys.exit(99)
"""
STUB_COSIGN = f"""#!{sys.executable}
import os
import sys

with open(os.environ["MOCK_COSIGN_LOG"], "a") as log:
    log.write(sys.argv[-1] + "\\n")
"""


class ClientReleaseMsiTest(unittest.TestCase):
    def setUp(self):
        self.client = jobs("client-release.yml")
        self.text = (WORKFLOWS / "client-release.yml").read_text()

    def test_the_msi_job_builds_from_the_release_client_and_holds_no_identity_token(self):
        msi = self.client["msi"]
        self.assertIn("client-x86_64-pc-windows-msvc", msi)
        self.assertIn("./scripts/packaging/install-wix.ps1", msi)
        self.assertIn("./scripts/packaging/build-msi.ps1", msi)
        self.assertIn("name: client-msi", msi)
        self.assertEqual(needs(msi), ["desktop-windows", "authenticode-exes"])
        self.assertNotIn("id-token", msi)
        self.assertNotIn("cosign", msi)

    def test_the_msi_job_packs_the_app_of_the_same_run(self):
        msi = self.client["msi"]
        self.assertIn("-App $app", msi)
        self.assertIn("VersionInfo.ProductVersion", msi)
        self.assertIn("check-windows-imports.py $app", msi)
        self.assertEqual(needs(msi), ["desktop-windows", "authenticode-exes"])

    def test_the_package_job_waits_for_the_msi(self):
        self.assertIn("msi", needs(self.client["package"]))

    def test_the_package_job_takes_the_signed_msi_and_never_globs_the_unsigned_one(self):
        package = self.client["package"]
        self.assertNotIn("pattern: client-*\n", package)
        self.assertIn("name: client-msi-signed", package)
        self.assertIn("name: client-msi\n", package)
        self.assertIn("vars.ARTIFACT_SIGNING_ACCOUNT != ''", package)
        # Each MSI download step pairs the signed name with signing on and the plain name with it off.
        steps = package.split("- uses: ")
        signed = [s for s in steps if "name: client-msi-signed" in s]
        plain = [s for s in steps if "name: client-msi\n" in s]
        self.assertEqual(len(signed), 1)
        self.assertEqual(len(plain), 1)
        self.assertIn("vars.ARTIFACT_SIGNING_ACCOUNT != ''", signed[0])
        self.assertIn("vars.ARTIFACT_SIGNING_ACCOUNT == ''", plain[0])

    def test_the_release_checks_the_exact_msi_names_before_it_uploads(self):
        release = self.client["release"]
        self.assertIn(MSI + ".sigstore.json", release)
        self.assertLess(release.index(MSI), release.index("gh release upload"))

    def test_the_job_program_is_checked_as_a_gui_program_and_ships_with_the_client(self):
        job = "open-pact-client-job"
        self.assertIn("open-pact-client-job.exe\" --subsystem gui", self.client["build"])
        self.assertIn("open-pact-client.exe\" --subsystem console", self.client["build"])
        self.assertIn("stage/open-pact-client-job.exe", self.client["desktop-windows"])
        self.assertIn(job + ".exe", self.client["authenticode-exes"])
        self.assertIn("$job --subsystem gui", self.client["msi"])
        self.assertIn("-Job $job", self.client["msi"])
        self.assertIn(job + "-x86_64-pc-windows-msvc.exe", self.client["msi"])
        release = self.client["release"]
        self.assertIn(job + "-x86_64-pc-windows-msvc.exe.sigstore.json", release)
        self.assertLess(release.index(job), release.index("gh release upload"))

    def test_only_the_sign_job_still_runs_cosign(self):
        self.assertEqual(self.text.count("cosign sign-blob"), 2)
        self.assertNotIn("cosign", self.client["msi"])


class MachinePackageWorkflowTest(unittest.TestCase):
    def test_the_pr_job_runs_the_install_sequence_and_keeps_its_fixtures(self):
        job = jobs("windows-packaging.yml")["machine-package"]
        self.assertIn("runs-on: windows-latest", job)
        self.assertIn("./scripts/packaging/install-wix.ps1", job)
        self.assertIn("./packaging/windows/tests/machine-package.ps1", job)
        self.assertIn("name: machine-package-fixtures", job)


class ScoopJobProgramCheckTest(unittest.TestCase):
    def test_the_check_reads_the_version_of_the_gui_program_through_a_waited_process(self):
        job = jobs("windows-packaging.yml")["scoop-local-manifest"]
        # A GUI program that is the one command of a PowerShell line runs in the background and
        # prints nothing to the caller. Start-Process waits for it and writes its output to a file.
        self.assertNotIn("(& $installed --version)", job)
        self.assertIn("Start-Process -FilePath $installed", job)
        self.assertIn("-Wait", job)
        self.assertIn("-RedirectStandardOutput", job)


class WixInstallerPinTest(unittest.TestCase):
    def test_the_wix_package_is_pinned_by_hash_and_read_from_an_isolated_feed(self):
        text = (HERE / "install-wix.ps1").read_text()
        self.assertRegex(text, r"\$sha256 = '[0-9a-f]{64}'")
        self.assertIn("$version = '5.0.2'", text)
        self.assertIn("<clear />", text)


class VerifyClientReleaseTest(unittest.TestCase):
    def run_verify(self, shipped, listed):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fixtures = tmp_path / "fixtures"
            bin_dir = tmp_path / "bin"
            fixtures.mkdir()
            bin_dir.mkdir()
            for name in shipped:
                (fixtures / name).write_bytes(name.encode())
            sums = "".join(f"{hashlib.sha256((fixtures / name).read_bytes()).hexdigest()}  {name}\n" for name in shipped)
            (fixtures / "SHA256SUMS").write_text(sums)
            for name in [*shipped, "SHA256SUMS"]:
                (fixtures / f"{name}.sigstore.json").write_text("{}")
            for tool, body in (("gh", STUB_GH), ("cosign", STUB_COSIGN)):
                path = bin_dir / tool
                path.write_text(body)
                path.chmod(0o755)
            log = tmp_path / "cosign.log"
            env = {
                "PATH": f"{bin_dir}:{os.environ['PATH']}",
                "TMPDIR": str(tmp_path),
                "MOCK_RELEASE_ASSETS": "\n".join([*listed, "SHA256SUMS"]),
                "MOCK_FIXTURES": str(fixtures),
                "MOCK_COSIGN_LOG": str(log),
            }
            result = subprocess.run(["bash", str(VERIFY_SCRIPT), "v0.9.0"], env=env, capture_output=True, text=True)
            verified = log.read_text().splitlines() if log.exists() else []
            return result, verified

    def test_a_release_with_the_machine_package_verifies_the_msi_too(self):
        shipped = [*CORE_ASSETS, MSI]
        result, verified = self.run_verify(shipped, shipped)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(MSI, verified)

    def test_an_older_release_without_the_msi_still_verifies(self):
        result, verified = self.run_verify(CORE_ASSETS, CORE_ASSETS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(MSI, verified)

    def test_an_older_release_without_the_job_program_still_verifies(self):
        older = [name for name in CORE_ASSETS if "-job-" not in name]
        result, verified = self.run_verify(older, older)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse([name for name in verified if "-job-" in name])

    def test_a_listed_job_program_that_was_not_downloaded_fails(self):
        older = [name for name in CORE_ASSETS if "-job-" not in name]
        result, _ = self.run_verify(older, CORE_ASSETS)
        self.assertNotEqual(result.returncode, 0)

    def test_a_listed_msi_that_was_not_downloaded_fails(self):
        result, _ = self.run_verify(CORE_ASSETS, [*CORE_ASSETS, MSI])
        self.assertNotEqual(result.returncode, 0)

    def test_a_release_with_the_macos_packages_verifies_them(self):
        shipped = [*CORE_ASSETS, *MAC_PACKAGES]
        result, verified = self.run_verify(shipped, shipped)
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in MAC_PACKAGES:
            self.assertIn(name, verified)

    def test_an_older_release_without_the_macos_packages_still_verifies(self):
        result, verified = self.run_verify(CORE_ASSETS, CORE_ASSETS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse([name for name in verified if name.endswith(".pkg")])

    def test_a_listed_macos_package_that_was_not_downloaded_fails(self):
        for missing in MAC_PACKAGES:
            shipped = [name for name in MAC_PACKAGES if name != missing]
            result, _ = self.run_verify([*CORE_ASSETS, *shipped], [*CORE_ASSETS, *MAC_PACKAGES])
            self.assertNotEqual(result.returncode, 0, missing)


RELEASE_NOTES = HERE / "release-notes.py"


def installers(tag: str) -> list[str]:
    """Sample release file names. The test picks them freely: release-notes.py must link whatever dist holds."""
    version = tag[1:]
    return [
        f"open-pact-desktop-{version}-macos.pkg",
        f"open-pact-desktop-admin-{version}-macos.pkg",
        "open-pact-client-x86_64-pc-windows-msvc.msi",
        f"open-pact-desktop-{version}-windows-x64.zip",
        f"open-pact-client_{version}_amd64.deb",
        f"open-pact-client-{version}-1.x86_64.rpm",
    ]


# Files of a real dist folder that no installer rule may pick.
OTHER_FILES = [
    "NOTICE",
    "SHA256SUMS",
    "SHA256SUMS.sigstore.json",
    "open-pact-client-x86_64-unknown-linux-musl",
    "open-pact-client-x86_64-pc-windows-msvc.msi.sigstore.json",
    "open-pact-client-job-x86_64-pc-windows-msvc.exe",
    "open-pact-desktop-1.2.3-macos.pkg.sigstore.json",
    "open-pact-desktop-admin-1.2.3-macos.pkg.sigstore.json",
    "open-pact-client_1.2.3_amd64.deb.sigstore.json",
]


def release_notes(tag: str, dist: Path | None, repo: str = "owner/repo") -> subprocess.CompletedProcess[str]:
    args = [sys.executable, str(RELEASE_NOTES), tag, repo]
    if dist is not None:
        args += ["--dist", str(dist)]
    return subprocess.run(args, capture_output=True, text=True)


class ReleaseNotesTest(unittest.TestCase):
    def dist(self, names: list[str]) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for name in names:
            (Path(tmp.name) / name).touch()
        return Path(tmp.name)

    def test_the_notes_file_of_the_tag_follows_the_table_when_it_exists(self):
        repo_notes = HERE.parents[1] / "docs" / "release-notes"
        tag = "v9.9.9"
        path = repo_notes / f"{tag}.md"
        self.assertFalse(path.exists())
        dist = self.dist(installers(tag))
        without = release_notes(tag, dist)
        self.assertEqual(without.returncode, 0, without.stderr)
        self.addCleanup(lambda: path.unlink(missing_ok=True))
        path.write_text("# open-pact 9.9.9\n\nUpgrade first.\n", encoding="utf-8")
        with_notes = release_notes(tag, dist)
        self.assertEqual(with_notes.returncode, 0, with_notes.stderr)
        self.assertTrue(with_notes.stdout.startswith(without.stdout))
        self.assertTrue(with_notes.stdout.endswith("\n# open-pact 9.9.9\n\nUpgrade first.\n"))
        self.assertNotIn("Upgrade first.", without.stdout)

    def test_the_table_links_the_six_installers_under_the_names_dist_holds(self):
        for tag in ("v1.2.3", "v1.2.3-rc.1"):
            names = installers(tag)
            result = release_notes(tag, self.dist([*names, *OTHER_FILES]))
            self.assertEqual(result.returncode, 0, result.stderr)
            base = f"https://github.com/owner/repo/releases/download/{tag}/"
            for name in names:
                self.assertIn(f"[{name}]({base}{name})", result.stdout)

    def test_a_name_that_does_not_carry_the_tag_version_is_linked_as_it_is(self):
        names = [
            "open-pact-desktop-7.0.0-macos.pkg",
            "open-pact-desktop-admin-7.0.0-macos.pkg",
            "open-pact-client-x86_64-pc-windows-msvc.msi",
            "open-pact-desktop-7.0.0-windows-x64.zip",
            "open-pact-client_7.0.0-rc1_amd64.deb",
            "open-pact-client-7.0.0-2.x86_64.rpm",
        ]
        result = release_notes("v1.2.3", self.dist(names))
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in names:
            self.assertIn(f"/releases/download/v1.2.3/{name})", result.stdout)
        self.assertIn(f"sudo apt install ./{names[4]}", result.stdout)
        self.assertIn(f"sudo dnf install ./{names[5]}", result.stdout)

    def test_each_missing_installer_exits_non_zero_and_is_named(self):
        names = installers("v1.2.3")
        expected = {
            names[0]: "open-pact-desktop-*-macos.pkg",
            names[1]: "open-pact-desktop-admin-*-macos.pkg",
            names[2]: "open-pact-client-x86_64-pc-windows-msvc.msi",
            names[3]: "open-pact-desktop-*-windows-x64.zip",
            names[4]: "open-pact-client*.deb",
            names[5]: "open-pact-client*.rpm",
        }
        for missing, pattern in expected.items():
            with self.subTest(missing=missing):
                result = release_notes("v1.2.3", self.dist([n for n in names if n != missing]))
                self.assertEqual(result.returncode, 1)
                self.assertIn("missing", result.stderr)
                self.assertIn(pattern, result.stderr)
                self.assertEqual(result.stdout, "")

    def test_a_deb_or_rpm_with_another_name_is_missing(self):
        names = installers("v1.2.3")
        cases = {
            "open-pact-agent_1.2.3_amd64.deb": (names[:4] + [names[5]], "open-pact-client*.deb"),
            "open-pact-agent-1.2.3-1.x86_64.rpm": (names[:5], "open-pact-client*.rpm"),
        }
        for other, (kept, pattern) in cases.items():
            with self.subTest(other=other):
                result = release_notes("v1.2.3", self.dist([*kept, other]))
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"missing: no file matches {pattern}", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_every_missing_installer_is_named_at_once(self):
        result = release_notes("v1.2.3", self.dist(OTHER_FILES))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.count("missing"), 6, result.stderr)

    def test_the_admin_package_is_not_taken_for_the_employee_package(self):
        names = installers("v1.2.3")
        result = release_notes("v1.2.3", self.dist([n for n in names if "admin" not in n]))
        self.assertEqual(result.returncode, 1)
        self.assertIn("open-pact-desktop-admin-*-macos.pkg", result.stderr)

    def test_two_files_for_one_installer_exit_non_zero_and_name_both(self):
        names = installers("v1.2.3")
        extra = {
            "deb": "open-pact-client_1.2.4_amd64.deb",
            "rpm": "open-pact-client-1.2.4-1.x86_64.rpm",
            "msi": None,
            "zip": "open-pact-desktop-1.2.4-windows-x64.zip",
            "pkg": "open-pact-desktop-1.2.4-macos.pkg",
            "pkg_admin": "open-pact-desktop-admin-1.2.4-macos.pkg",
        }
        for key, other in extra.items():
            if other is None:
                continue
            with self.subTest(installer=key):
                result = release_notes("v1.2.3", self.dist([*names, other]))
                self.assertEqual(result.returncode, 1)
                self.assertIn("ambiguous", result.stderr)
                self.assertIn(other, result.stderr)

    def test_a_name_github_would_rewrite_exits_non_zero(self):
        names = [n for n in installers("v1.2.3") if not n.endswith(".deb")]
        result = release_notes("v1.2.3", self.dist([*names, "open-pact-client_1.2.3~rc1_amd64.deb"]))
        self.assertEqual(result.returncode, 1)
        self.assertIn("1.2.3~rc1", result.stderr)

    def test_a_release_candidate_says_so_and_a_release_does_not(self):
        for tag, says in (("v1.2.3-rc.1", True), ("v1.2.3", False)):
            result = release_notes(tag, self.dist(installers(tag)))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual("This is a release candidate for testing." in result.stdout, says, tag)
            self.assertEqual("release candidate" in result.stdout, says, tag)

    def test_a_bad_tag_repository_or_folder_exits_2_with_a_message(self):
        dist = self.dist(installers("v1.2.3"))
        for tag in ("1.2.3", "v1.2", "v1.2.3-", "v1.2.3;echo", "v1.2.3\n"):
            result = release_notes(tag, dist)
            self.assertEqual(result.returncode, 2, tag)
            self.assertTrue(result.stderr, tag)
        for repo in ("owner", "owner/repo/extra", "own er/repo", "owner/repo;x"):
            result = release_notes("v1.2.3", dist, repo)
            self.assertEqual(result.returncode, 2, repo)
            self.assertTrue(result.stderr, repo)
        for bad in (None, dist / "absent"):
            result = release_notes("v1.2.3", bad)
            self.assertEqual(result.returncode, 2, bad)
            self.assertTrue(result.stderr, bad)


class ReleaseNotesWiringTest(unittest.TestCase):
    def test_the_release_is_created_with_the_notes_built_from_dist(self):
        text = (WORKFLOWS / "client-release.yml").read_text()
        create_lines = [line for line in text.splitlines() if "gh release create" in line]
        self.assertEqual(len(create_lines), 1)
        self.assertNotIn('--notes ""', create_lines[0])
        self.assertIn('--notes-file "$notes"', create_lines[0])
        generate = 'notes=$(mktemp)\n          python3 scripts/packaging/release-notes.py "$TAG" "$GH_REPO" --dist dist > "$notes"'
        self.assertEqual(text.count(generate), 1)
        self.assertLess(text.index(generate), text.index("gh release create"))
        self.assertLess(text.index(generate), text.index('if ! gh release view "$TAG"'))
        self.assertEqual(text.count('gh release edit "$TAG" --notes-file "$notes"'), 1)
        guard = 'is_draft=$(gh release view "$TAG" --json isDraft --jq .isDraft)\n            if [[ "$is_draft" == "true" ]]; then\n              gh release edit "$TAG" --notes-file "$notes"'
        self.assertEqual(text.count(guard), 1)

    def test_the_notes_are_built_after_the_release_files_are_complete_in_dist(self):
        release = jobs("client-release.yml")["release"]
        calls = release.index("release-notes.py")
        for step in (
            "name: release-dist",
            "name: release-signatures",
            "Check the machine package, the job program and the macOS packages are in the release set",
        ):
            self.assertLess(release.index(step), calls, step)


if __name__ == "__main__":
    unittest.main()
