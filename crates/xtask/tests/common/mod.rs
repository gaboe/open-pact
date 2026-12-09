#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// Executable stubs in a temporary folder that goes first on PATH. Each stub appends its argv as
/// one JSON line to a log, then runs the shell script the test gave it.
pub struct StubBin {
    dir: TempDir,
}

impl StubBin {
    pub fn new() -> Self {
        Self {
            dir: TempDir::new().unwrap(),
        }
    }

    /// Adds a stub `name` that answers with the shell `script`.
    pub fn add(&self, name: &str, script: &str) -> &Self {
        let log = self.log(name);
        let body = format!(
            "#!/bin/sh\nline='['; sep=''\nfor a in \"$@\"; do\n  e=$(printf '%s' \"$a\" | sed -e 's/\\\\/\\\\\\\\/g' -e 's/\"/\\\\\"/g')\n  line=\"$line$sep\\\"$e\\\"\"; sep=,\ndone\nprintf '%s]\\n' \"$line\" >> '{}'\n{script}\n",
            log.display()
        );
        let path = self.dir.path().join(name);
        fs::write(&path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        self
    }

    fn log(&self, name: &str) -> PathBuf {
        self.dir.path().join(format!("{name}.log"))
    }

    /// The value for a PATH variable: the stubs first, then the real PATH.
    pub fn path_env(&self) -> std::ffi::OsString {
        let mut paths = vec![self.dir.path().to_path_buf()];
        paths.extend(std::env::split_paths(
            &std::env::var_os("PATH").unwrap_or_default(),
        ));
        std::env::join_paths(paths).unwrap()
    }

    /// The argv of every call of `name`, oldest first.
    pub fn calls(&self, name: &str) -> Vec<Vec<String>> {
        match fs::read_to_string(self.log(name)) {
            Ok(text) => text
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect(),
            Err(_) => Vec::new(),
        }
    }
}

/// A temporary folder shaped like the repository root: a workspace manifest and `crates/xtask`.
pub fn temp_repo() -> TempDir {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.package]\nversion = \"0.0.1\"\n",
    );
    write(
        dir.path(),
        "crates/xtask/Cargo.toml",
        "[package]\nname = \"xtask\"\n",
    );
    dir
}

pub fn write(root: &Path, relative: &str, text: &str) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}
