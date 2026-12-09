#![allow(dead_code)]
//! Executable stubs for tests whose arguments hold newlines or very long text. Each stub appends
//! its argv to a log as one line of hex words, so any byte survives, then runs the shell script
//! the test gave it.

use std::fs;
use std::path::Path;
use tempfile::TempDir;

pub struct Stubs {
    dir: TempDir,
}

impl Stubs {
    pub fn new() -> Self {
        Self {
            dir: TempDir::new().unwrap(),
        }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Adds the stub `name`: it logs its argv, then runs the shell `script`.
    pub fn add(&self, name: &str, script: &str) -> &Self {
        let log = self.dir.path().join(format!("{name}.log"));
        let body = format!(
            "#!/bin/sh\nprintf A >> '{log}'\nfor a in \"$@\"; do\n  printf ' ' >> '{log}'\n  printf '%s' \"$a\" | od -An -v -tx1 | tr -d ' \\n' >> '{log}'\ndone\nprintf '\\n' >> '{log}'\n{script}\n",
            log = log.display()
        );
        self.put(name, &body)
    }

    /// Adds an executable with exactly this text, shebang included.
    pub fn put(&self, name: &str, text: &str) -> &Self {
        let path = self.dir.path().join(name);
        fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        self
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
        let Ok(text) = fs::read_to_string(self.dir.path().join(format!("{name}.log"))) else {
            return Vec::new();
        };
        text.lines()
            .map(|line| {
                line.strip_prefix('A')
                    .unwrap()
                    .split(' ')
                    .skip(1)
                    .map(|word| {
                        let bytes: Vec<u8> = (0..word.len() / 2)
                            .map(|i| u8::from_str_radix(&word[2 * i..2 * i + 2], 16).unwrap())
                            .collect();
                        String::from_utf8_lossy(&bytes).into_owned()
                    })
                    .collect()
            })
            .collect()
    }
}
