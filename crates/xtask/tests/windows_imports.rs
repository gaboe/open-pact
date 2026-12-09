//! Tests for the Windows import check (port of scripts/packaging/test_windows_imports.py).

use std::path::Path;
use tempfile::TempDir;
use xtask::windows_imports::{Args, Subsystem, check, imported_dlls};

const SECTION_RVA: u32 = 0x1000;
const SECTION_AT: usize = 0x200;

fn put16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// A PE32+ image whose one section holds the import and delay-load tables.
fn pe_image(dlls: &[&str], delayed: &[&str], subsystem: u16) -> Vec<u8> {
    let import_size = 20 * (dlls.len() as u32 + 1);
    let delay_size = 32 * (delayed.len() as u32 + 1);
    let mut names: Vec<u8> = Vec::new();
    let mut name_rva = |dll: &str| -> u32 {
        let rva = SECTION_RVA + import_size + delay_size + names.len() as u32;
        names.extend(dll.as_bytes());
        names.push(0);
        rva
    };
    let mut table: Vec<u8> = Vec::new();
    for dll in dlls {
        for word in [0, 0, 0, name_rva(dll), 0] {
            table.extend(word.to_le_bytes());
        }
    }
    table.extend([0; 20]);
    let delay_at = table.len() as u32;
    for dll in delayed {
        for word in [1, name_rva(dll), 0, 0, 0, 0, 0, 0] {
            table.extend(word.to_le_bytes());
        }
    }
    table.extend([0; 32]);
    let mut content = table;
    content.extend(&names);
    assert!(content.len() <= 0x200);

    let mut header = vec![0u8; SECTION_AT];
    header[0..2].copy_from_slice(b"MZ");
    put32(&mut header, 0x3C, 0x40);
    header[0x40..0x44].copy_from_slice(b"PE\0\0");
    put16(&mut header, 0x44, 0x8664);
    put16(&mut header, 0x46, 1);
    put16(&mut header, 0x54, 240);
    put16(&mut header, 0x56, 0x22);
    let optional = 0x58;
    put16(&mut header, optional, 0x20B);
    put16(&mut header, optional + 68, subsystem);
    put32(&mut header, optional + 108, 16);
    let directories = optional + 112;
    put32(&mut header, directories + 8, SECTION_RVA);
    put32(&mut header, directories + 8 + 4, import_size);
    put32(&mut header, directories + 8 * 13, SECTION_RVA + delay_at);
    put32(&mut header, directories + 8 * 13 + 4, delay_size);
    let section = optional + 240;
    header[section..section + 8].copy_from_slice(b".idata\0\0");
    put32(&mut header, section + 8, content.len() as u32);
    put32(&mut header, section + 12, SECTION_RVA);
    put32(&mut header, section + 16, 0x200);
    put32(&mut header, section + 20, SECTION_AT as u32);
    content.resize(0x200, 0);
    header.extend(content);
    header
}

/// The exit code, stdout and stderr of the check of one image.
fn run_check(image: &[u8], subsystem: Option<Subsystem>) -> (i32, String, String) {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("open-pact-client.exe");
    std::fs::write(&path, image).unwrap();
    let outcome = check(&Args {
        image: path,
        subsystem,
    })
    .unwrap();
    (outcome.code, outcome.stdout, outcome.stderr)
}

fn xtask_code(args: &[&str]) -> i32 {
    std::process::Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("windows-imports")
        .args(args)
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")))
        .output()
        .unwrap()
        .status
        .code()
        .unwrap()
}

// ImportedDllsTest

#[test]
fn test_reads_the_import_table() {
    let image = pe_image(
        &["KERNEL32.dll", "api-ms-win-crt-runtime-l1-1-0.dll"],
        &[],
        3,
    );
    assert_eq!(
        imported_dlls(&image).unwrap(),
        ["KERNEL32.dll", "api-ms-win-crt-runtime-l1-1-0.dll"]
    );
}

#[test]
fn test_reads_the_delay_load_table() {
    let image = pe_image(&["KERNEL32.dll"], &["MSVCP140.dll"], 3);
    assert_eq!(
        imported_dlls(&image).unwrap(),
        ["KERNEL32.dll", "MSVCP140.dll"]
    );
}

#[test]
fn test_an_image_without_imports_has_none() {
    assert!(imported_dlls(&pe_image(&[], &[], 3)).unwrap().is_empty());
}

#[test]
fn test_a_file_that_is_not_a_pe_image_is_refused() {
    let mut image = b"MZ".to_vec();
    image.extend([0; 200]);
    assert!(imported_dlls(&image).is_err());
}

// MainTest

#[test]
fn test_a_static_crt_image_passes() {
    let (code, out, _) = run_check(
        &pe_image(
            &["KERNEL32.dll", "api-ms-win-crt-runtime-l1-1-0.dll"],
            &[],
            3,
        ),
        None,
    );
    assert_eq!(code, 0);
    assert!(out.contains("none from the Visual C++ runtime"));
}

#[test]
fn test_a_vcruntime_import_fails_and_names_the_dll() {
    let (code, _, err) = run_check(
        &pe_image(&["KERNEL32.dll", "VCRUNTIME140.dll"], &[], 3),
        None,
    );
    assert_eq!(code, 1);
    assert!(err.contains("VCRUNTIME140.dll"));
}

#[test]
fn test_every_forbidden_family_fails_in_any_case() {
    for dll in ["msvcp140.dll", "VCOMP140.DLL", "vcruntime140_1.dll"] {
        assert_eq!(run_check(&pe_image(&[dll], &[], 3), None).0, 1, "{dll}");
    }
}

#[test]
fn test_a_delayed_visual_cpp_import_fails() {
    assert_eq!(
        run_check(&pe_image(&["KERNEL32.dll"], &["MSVCP140.dll"], 3), None).0,
        1
    );
}

#[test]
fn test_the_job_program_must_be_a_gui_program() {
    for (subsystem, wanted, code) in [
        (2, Subsystem::Gui, 0),
        (3, Subsystem::Gui, 1),
        (3, Subsystem::Console, 0),
        (2, Subsystem::Console, 1),
    ] {
        let image = pe_image(&["KERNEL32.dll"], &[], subsystem);
        assert_eq!(
            run_check(&image, Some(wanted)).0,
            code,
            "subsystem {subsystem}"
        );
    }
}

#[test]
fn test_a_wrong_subsystem_names_the_value_it_found() {
    let (_, _, err) = run_check(&pe_image(&[], &[], 3), Some(Subsystem::Gui));
    assert!(err.contains("Subsystem 3"));
}

#[test]
fn test_an_unknown_subsystem_name_is_a_usage_error() {
    assert_eq!(xtask_code(&["x.exe", "--subsystem", "windows"]), 2);
}

#[test]
fn test_a_missing_path_is_a_usage_error() {
    assert_eq!(xtask_code(&[]), 2);
}
