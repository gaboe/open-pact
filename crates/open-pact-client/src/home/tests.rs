use super::*;
use std::fs;

#[test]
fn default_home_is_the_config_folder_of_the_profile() {
    let profile = PathBuf::from(r"C:\Users\example");
    assert_eq!(
        default_home_dir(Some(profile.clone())).unwrap(),
        profile.join(".config").join("open-pact")
    );
    assert!(default_home_dir(None).is_err());
}

#[test]
fn a_missing_home_file_names_its_path_in_the_error() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    let error = home.read_file("manifest.toml").unwrap_err();
    let shown = format!("{error:#}");
    assert!(
        shown.contains(&home.file("manifest.toml").display().to_string()),
        "{shown}"
    );
}

#[test]
fn home_reader_returns_file_bytes_and_missing_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data");
    std::fs::write(&path, b"fixture").unwrap();
    assert_eq!(home_fs::read(&path).unwrap(), b"fixture");
    assert_eq!(
        home_fs::read(&dir.path().join("missing"))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotFound
    );
}

#[cfg(windows)]
#[test]
fn an_unprotected_home_reader_follows_a_symbolic_link_like_std_fs() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    let link = dir.path().join("link");
    std::fs::write(&file, b"fixture").unwrap();
    std::os::windows::fs::symlink_file(&file, &link).unwrap();
    assert_eq!(home_fs::read(&link).unwrap(), b"fixture");
}

#[test]
fn home_write_replaces_a_file_and_leaves_no_temporary_file() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    home.write("enrolment.json", b"first").unwrap();
    home.write("enrolment.json", b"second").unwrap();
    assert_eq!(
        std::fs::read(home.file("enrolment.json")).unwrap(),
        b"second"
    );
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["enrolment.json"]);
}

#[test]
fn the_reading_copy_is_in_the_home_until_the_question_is_answered() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home(dir.path().to_path_buf());
    let copy = ReadingCopy::write(&home, "manifest_version = 1\n").unwrap();
    assert!(copy.0.is_absolute());
    assert_eq!(
        fs::read_to_string(&copy.0).unwrap(),
        "manifest_version = 1\n"
    );
    let path = copy.0.clone();
    drop(copy);
    assert!(!path.exists());
}
