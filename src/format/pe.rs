use goblin::pe::PE;

use super::{clamped, section_entropy};
use crate::analysis::contains;
use crate::report::{Binary, Finding, Perms, Section};

const EXEC: u32 = 0x2000_0000;
const READ: u32 = 0x4000_0000;
const WRITE: u32 = 0x8000_0000;
const PYINSTALLER_COOKIE: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";

pub fn parse(data: &[u8], findings: &mut Vec<Finding>) -> goblin::error::Result<Binary> {
    let pe = PE::parse(data)?;
    let coff = pe.header.coff_header;
    let optional = pe.header.optional_header;

    let arch = match coff.machine {
        0x014C => "x86",
        0x8664 => "x86-64",
        0x01C4 => "ARM",
        0xAA64 => "ARM64",
        _ => "unknown arch",
    };

    let mut details = vec![if pe.is_lib { "DLL" } else { "EXE" }];
    if let Some(optional) = optional {
        details.push(match optional.windows_fields.subsystem {
            1 => "native",
            2 => "GUI",
            3 => "console",
            10..=13 => "EFI",
            _ => "other subsystem",
        });
        let flags = optional.windows_fields.dll_characteristics;
        details.push(if flags & 0x0040 != 0 {
            "ASLR"
        } else {
            "no ASLR"
        });
        details.push(if flags & 0x0100 != 0 { "DEP" } else { "no DEP" });

        let dirs = optional.data_directories;
        if dirs.get_certificate_table().is_some_and(|d| d.size > 0) {
            findings.push(Finding::Signed);
        }
        if dirs.get_clr_runtime_header().is_some_and(|d| d.size > 0) {
            findings.push(Finding::DotNet);
        }
    }

    let entry = pe.entry as u64;
    let mut end = 0_u64;
    let mut sections = Vec::with_capacity(pe.sections.len());

    for (index, header) in pe.sections.iter().enumerate() {
        let name = String::from_utf8_lossy(&header.name)
            .trim_end_matches('\0')
            .to_owned();
        let (offset, size) = (
            u64::from(header.pointer_to_raw_data),
            u64::from(header.size_of_raw_data),
        );
        if size > 0 {
            end = end.max(offset + size);
        }

        let perms = Perms {
            read: header.characteristics & READ != 0,
            write: header.characteristics & WRITE != 0,
            exec: header.characteristics & EXEC != 0,
        };
        if perms.write && perms.exec {
            findings.push(Finding::WritableAndExecutable(name.clone()));
        }
        if name.starts_with("UPX") {
            findings.push(Finding::Packer("UPX (section names)"));
        }

        let start = u64::from(header.virtual_address);
        let length = u64::from(header.virtual_size.max(header.size_of_raw_data));
        let is_last = index + 1 == pe.sections.len() && index > 0;
        if is_last && (start..start + length).contains(&entry) {
            findings.push(Finding::EntryInLastSection);
        }

        sections.push(Section {
            entropy: section_entropy(&name, clamped(data, offset, size), findings),
            name,
            size,
            perms,
        });
    }
    findings.dedup();

    let certificate = optional
        .and_then(|o| o.data_directories.get_certificate_table().copied())
        .map_or(0, |d| u64::from(d.size));
    let overlay = clamped(data, end, u64::MAX);
    let extra = (overlay.len() as u64).saturating_sub(certificate);
    if end > 0 && extra > 8 {
        findings.push(Finding::Overlay {
            offset: end,
            size: extra,
        });
    }

    if contains(overlay, PYINSTALLER_COOKIE) {
        findings.push(Finding::Packer("PyInstaller"));
    }
    if contains(overlay, b"NullsoftInst") {
        findings.push(Finding::Packer("NSIS"));
    }
    if contains(overlay, b"Inno Setup Setup Data") {
        findings.push(Finding::Packer("Inno Setup"));
    }
    if contains(data, b"/rustc/") {
        findings.push(Finding::Toolchain("Rust"));
    }

    Ok(Binary {
        format: if pe.is_64 { "PE32+" } else { "PE32" },
        arch,
        entry,
        details,
        libraries: pe.libraries.iter().map(|&s| s.to_owned()).collect(),
        sections,
    })
}
