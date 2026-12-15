# Agent instructions

## Check the code

Before a commit, run what `linux-checks.yml` runs: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `cargo dylint --all`. The last one loads the lint library of `[workspace.metadata.dylint]` (install: `cargo install --locked cargo-dylint dylint-link`) and denies a production `.rs` file over 800 lines. Split such a file into modules by what belongs together. A file that is still too long carries `#![cfg_attr(dylint_lib = "gmac_lints", allow(large_file, reason = "..."))]` at its top, with the reason. `cargo dylint` covers the root workspace; `desktop/` and `crates/open-pact-tear` are separate workspaces.

## Release the client and the desktop apps

One annotated tag publishes the CLI, the gateway image, and both desktop apps from this repository.

The first release after the MSI ProductVersion change is 0.11.0, because testers have 0.10.399 and 0.10.401 installed, and an MSI with a lower version refuses to install over them.

1. Set the same version in the root `Cargo.toml` and in `desktop/Cargo.toml` (`[workspace.package]`), refresh `desktop/Cargo.lock` (`cd desktop && cargo metadata --format-version 1 > /dev/null`), merge to `main`, and wait for green CI. The release stops at its first job when the tag and both versions differ.
2. Push an annotated tag `vX.Y.Z` on that `main` commit. `client-release.yml` builds the CLI, packages it, builds both desktop apps from the same run, signs every asset in a separate `sign` job, uploads them to a draft release, checks every asset, and then publishes it. Only that workflow creates and publishes the release. It creates the release with a download table that `cargo xtask release-notes` builds from the files in `dist`, and `image.yml` adds the image digests below it. `image.yml` checks the same version gate before it pushes a tag image, then waits for the release and adds the image digests to its notes. `SHA256SUMS` and its Cosign bundle cover the desktop zips and both macOS packages. The `sign` job is the only job whose Cosign certificate names `client-release.yml`. The Authenticode jobs also hold `id-token: write`, but they run in the called workflow `authenticode.yml`: their token's `job_workflow_ref` names that file, and Fulcio puts `job_workflow_ref` in the certificate identity. The `macos-package` job builds `open-pact-desktop-<version>-macos.pkg` and `open-pact-desktop-admin-<version>-macos.pkg` from the apps of the build job; when the repository variable `APPLE_TEAM_ID` is set, it also signs, notarizes and staples them with the Apple values of [docs/client.md](docs/client.md#sign-and-notarize-the-macos-packages), and it holds no identity token. The `sign` job runs only the download, upload, and Cosign installer actions, each pinned by commit SHA, so no build or release tool can mint the signature. The other jobs run the repository tools as `cargo xtask <command>` (the crate `crates/xtask`); the `version` job first runs `cargo test -p xtask`, which holds the workflow policy tests (identity tokens, pins, path filters), and no job that holds an identity token runs cargo. When the repository variables of [Azure Artifact Signing](docs/client.md#sign-releases-with-azure-artifact-signing) are set, the Windows files are also Authenticode-signed by `authenticode.yml`, a separate called workflow, so a certificate from its token names that file and the release verification and the Cosign identity checks reject it. Update a pin only with the commit SHA of the new release tag.
3. The repository has no `PACKAGING_TOKEN` secret on purpose: Actions holds no write token for other repositories. The release job prints a warning and attaches `open-pact.rb`, `open-pact.json`, and `open-pact-desktop.json` to the release. Do not add the secret unless the owner asks for it.
4. Publish the package metadata by hand after the release job succeeds:
   1. Download `open-pact.rb`, `open-pact.json`, `open-pact-desktop.json`, `SHA256SUMS`, and `SHA256SUMS.sigstore.json` from the release.
   2. Verify `SHA256SUMS` with Cosign, as in [docs/client.md](docs/client.md#verify-a-release).
   3. Check that every hash in the formula and the manifests matches `SHA256SUMS`.
   4. Commit `open-pact.rb` as `Formula/open-pact.rb` in [gaboe/homebrew-tap](https://github.com/gaboe/homebrew-tap) and push.
   5. Commit `open-pact.json` as `bucket/open-pact.json` and `open-pact-desktop.json` as `bucket/open-pact-desktop.json` in [gaboe/scoop-bucket](https://github.com/gaboe/scoop-bucket) and push.
   6. For a stable tag only, after the rc tests pass, run `cargo xtask publish-winget vX.Y.Z` with the gh account of the package owner. It verifies the release with `scripts/verify-client-release.sh`, checks that the three winget manifests attached to the release (`gaboe.open-pact.yaml`, `gaboe.open-pact.installer.yaml`, `gaboe.open-pact.locale.en-US.yaml`) list one installer with the release MSI URL and the `InstallerSha256` of its `SHA256SUMS` line, and opens the pull request with them in `manifests/g/gaboe/open-pact/<version>/` of [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs) from that account's fork. Microsoft validates and moderates it. Add `--dry-run` to run the checks without a push.
5. A prerelease tag, such as `v0.3.2-rc.1`, publishes assets only. Skip step 4 for it. Set the prerelease version in both `Cargo.toml` files before you tag.

When a hosted runner never acquires a macOS job, GitHub cancels it, and `rerun-no-runner.yml` reruns the failed jobs of a `desktop`, `control-contracts` or `client-release` run, up to attempt 3. It reruns only when that is the only failure. The rule is in `crates/xtask/src/rerun_no_runner.rs`.

## Update a dependency younger than 7 days

`.cargo/config.toml` sets `global-min-publish-age = "7 days"`, so cargo does not select a crate version that is younger than 7 days. Keep this rule. Cargo has no per-crate exception, so when a necessary update needs a younger version, update only that crate once:

1. Use this procedure only when the crate version in the lock file is yanked or has a security advisory, and the fix is younger than 7 days. A routine update waits for the 7 days.
2. Run the update in each workspace whose lock file has the crate: `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p <crate> --precise <version>`, in the repository root and in `desktop/`. Set the variable for this one command only; never put it in a config file, a script, or CI.
3. Check that the lock file diff changes only that crate, and that `cargo metadata --format-version 1 --locked` and `cargo deny check` pass in each workspace without the variable. Cargo applies the rule only when it selects new versions, so the locked version builds without it.
4. In the commit message, give the reason (the yank or the advisory) and the publish date of the new version.

Do not add a `cargo deny` ignore for a yanked crate instead.

## Prove a UI change

UI changes are proven with the rust-gui-testing skill: in desktop/, run OPEN_PACT_GUI_CHECK_SCRIPT=<script.json> OPEN_PACT_GUI_CHECK_OUT=<dir> cargo test -p open-pact-app gui_check -- --nocapture (macOS, client app only); the scripts live in desktop/crates/client/tests/gui_check/. OPEN_PACT_GUI_CHECK_THEME=light|dark, OPEN_PACT_GUI_CHECK_LANG=cs|en and OPEN_PACT_GUI_CHECK_WIDTH=<px> pick the mode, and `cargo xtask gui-check-modes --out <out-dir>` runs every screen in every mode (light and dark, 520 and 420 px, both languages where a script allows). A colour change needs the dark pictures looked at, and the contrast tests of `runner/src/theme.rs` to pass.
