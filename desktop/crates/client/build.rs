#![allow(
    clippy::expect_used,
    reason = "build script: failing the build is the error path"
)]

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=../../assets/open-pact.ico");
    println!("cargo::rustc-check-cfg=cfg(has_release_notes)");
    release_notes();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut resource = winresource::WindowsResource::new();
        resource.set_icon("../../assets/open-pact.ico");
        resource.compile().expect("embed the Windows icon");
    }
}

/// Copies the release notes of this version into the build, when the repository has them, so the
/// app shows them after an update without a network call.
fn release_notes() {
    let version = std::env::var("CARGO_PKG_VERSION").expect("cargo sets the package version");
    let manifest =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets the manifest dir"));
    let folder = manifest.join("../../../docs/release-notes");
    let source = folder.join(format!("v{version}.md"));
    // The folder, not the file: Cargo counts a watched path that does not exist as changed, so a
    // version without a notes file would run this script at every build. A new file in the folder
    // still reruns it.
    if folder.is_dir() {
        println!("cargo:rerun-if-changed={}", folder.display());
    }
    if source.is_file() {
        let out = PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets OUT_DIR"))
            .join("release-notes.md");
        std::fs::copy(&source, &out).expect("copy the release notes into the build");
        println!("cargo:rustc-cfg=has_release_notes");
    }
}
