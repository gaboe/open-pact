//! Fail when a Windows image imports a Visual C++ runtime DLL.
//!
//! The client links the C runtime into the executable, so it runs on a Windows machine without
//! the Visual C++ redistributable. A VCRUNTIME, MSVCP or VCOMP import means the static link flag
//! is missing. With --subsystem, it also fails when the PE Subsystem field is not the wanted one:
//! the job program must be a GUI program (2) and the console client a console program (3).

use anyhow::{Result, anyhow, bail};
use std::path::PathBuf;

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Subsystem {
    Console,
    Gui,
}

impl Subsystem {
    fn name(self) -> &'static str {
        match self {
            Subsystem::Console => "console",
            Subsystem::Gui => "gui",
        }
    }

    fn value(self) -> u16 {
        match self {
            Subsystem::Console => 3,
            Subsystem::Gui => 2,
        }
    }
}

#[derive(clap::Args)]
pub struct Args {
    /// The .exe to check
    pub image: PathBuf,
    /// Also require this PE subsystem
    #[arg(long, value_enum)]
    pub subsystem: Option<Subsystem>,
}

/// What a check prints and the exit code it asks for.
pub struct Outcome {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

const IMPORT_DIRECTORY: usize = 1;
const DELAY_IMPORT_DIRECTORY: usize = 13;

fn u16_at(image: &[u8], at: usize) -> Result<u16> {
    let bytes = image
        .get(at..at + 2)
        .ok_or_else(|| anyhow!("offset {at:#x} is outside the image"))?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(image: &[u8], at: usize) -> Result<u32> {
    let bytes = image
        .get(at..at + 4)
        .ok_or_else(|| anyhow!("offset {at:#x} is outside the image"))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// The offset of the optional header of a PE32+ image.
fn optional_header(image: &[u8]) -> Result<(usize, usize)> {
    let pe = u32_at(image, 0x3C)? as usize;
    if image.get(pe..pe + 4) != Some(b"PE\0\0".as_slice()) {
        bail!("not a PE image");
    }
    let optional = pe + 24;
    if u16_at(image, optional)? != 0x20B {
        bail!("only PE32+ images are checked");
    }
    Ok((pe, optional))
}

/// The DLL names in the import table and the delay-load table of a PE32+ image.
pub fn imported_dlls(image: &[u8]) -> Result<Vec<String>> {
    let (pe, optional) = optional_header(image)?;
    let section_count = u16_at(image, pe + 6)? as usize;
    let optional_size = u16_at(image, pe + 20)? as usize;
    let table = optional + optional_size;
    let mut sections = Vec::new();
    for index in 0..section_count {
        let at = table + 40 * index;
        let virtual_size = u32_at(image, at + 8)?;
        let address = u32_at(image, at + 12)?;
        let raw_size = u32_at(image, at + 16)?;
        let raw_at = u32_at(image, at + 20)?;
        sections.push((address, virtual_size.max(raw_size), raw_at));
    }
    let offset = |rva: u32| -> Result<usize> {
        for &(address, size, raw_at) in &sections {
            if address <= rva && (rva as u64) < address as u64 + size as u64 {
                return Ok((rva - address + raw_at) as usize);
            }
        }
        bail!("RVA {rva:#x} is outside every section")
    };
    let name = |rva: u32| -> Result<String> {
        let start = offset(rva)?;
        let rest = image
            .get(start..)
            .ok_or_else(|| anyhow!("name is outside the image"))?;
        let end = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| anyhow!("substring not found"))?;
        Ok(rest[..end]
            .iter()
            .map(|&b| if b.is_ascii() { b as char } else { '\u{fffd}' })
            .collect())
    };
    let mut names = Vec::new();
    for (directory, size, name_field) in
        [(IMPORT_DIRECTORY, 20, 12), (DELAY_IMPORT_DIRECTORY, 32, 4)]
    {
        let rva = u32_at(image, optional + 112 + 8 * directory)?;
        if rva == 0 {
            continue;
        }
        let mut at = offset(rva)?;
        while image
            .get(at..at + size)
            .ok_or_else(|| anyhow!("table is outside the image"))?
            .iter()
            .any(|&b| b != 0)
        {
            names.push(name(u32_at(image, at + name_field)?)?);
            at += size;
        }
    }
    Ok(names)
}

/// The Subsystem field of the optional header of a PE32+ image: 2 is GUI and 3 is console.
pub fn subsystem(image: &[u8]) -> Result<u16> {
    let (_, optional) = optional_header(image)?;
    u16_at(image, optional + 68)
}

fn is_forbidden(dll: &str) -> bool {
    let upper = dll.to_ascii_uppercase();
    ["VCRUNTIME", "MSVCP", "VCOMP"]
        .iter()
        .any(|family| upper.contains(family))
}

/// Checks one image the way the script did and returns what it prints.
pub fn check(args: &Args) -> Result<Outcome> {
    let path = args.image.display();
    let image = std::fs::read(&args.image)?;
    let mut stdout = String::new();
    if let Some(wanted) = args.subsystem {
        let found = subsystem(&image)?;
        if found != wanted.value() {
            return Ok(Outcome {
                code: 1,
                stdout,
                stderr: format!(
                    "{path}: has PE Subsystem {found}, expected {} ({})\n",
                    wanted.value(),
                    wanted.name()
                ),
            });
        }
        stdout.push_str(&format!(
            "{path}: PE Subsystem {found} ({})\n",
            wanted.name()
        ));
    }
    let found = imported_dlls(&image)?;
    let forbidden: Vec<&str> = found
        .iter()
        .map(String::as_str)
        .filter(|d| is_forbidden(d))
        .collect();
    if !forbidden.is_empty() {
        return Ok(Outcome {
            code: 1,
            stdout,
            stderr: format!(
                "{path}: imports {}; link the C runtime statically\n",
                forbidden.join(", ")
            ),
        });
    }
    stdout.push_str(&format!(
        "{path}: imports {} DLLs, none from the Visual C++ runtime\n",
        found.len()
    ));
    Ok(Outcome {
        code: 0,
        stdout,
        stderr: String::new(),
    })
}

pub fn run(args: Args) -> Result<()> {
    // The script took only the two-word form: --subsystem gui.
    if std::env::args().any(|a| a.starts_with("--subsystem=")) {
        eprintln!("usage: xtask windows-imports <image.exe> [--subsystem gui|console]");
        std::process::exit(2);
    }
    let outcome = check(&args)?;
    print!("{}", outcome.stdout);
    eprint!("{}", outcome.stderr);
    if outcome.code != 0 {
        std::process::exit(outcome.code);
    }
    Ok(())
}
