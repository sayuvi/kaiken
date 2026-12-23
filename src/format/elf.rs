use goblin::elf::{header, program_header, section_header, Elf};

use super::{clamped, section_entropy};
use crate::analysis::contains;
use crate::report::{Binary, Finding, Perms, Section};

pub fn parse(data: &[u8], findings: &mut Vec<Finding>) -> goblin::error::Result<Binary> {
    let elf = Elf::parse(data)?;

    let arch = match elf.header.e_machine {
        header::EM_386 => "x86",
        header::EM_X86_64 => "x86-64",
        header::EM_ARM => "ARM",
        header::EM_AARCH64 => "AArch64",
        header::EM_RISCV => "RISC-V",
        header::EM_MIPS => "MIPS",
        _ => "unknown arch",
    };

    let mut details = vec![match elf.header.e_type {
        header::ET_REL => "relocatable",
        header::ET_EXEC => "executable",
        header::ET_DYN => "shared object / PIE",
        header::ET_CORE => "core dump",
        _ => "other",
    }];
    details.push(if elf.little_endian {
        "little-endian"
    } else {
        "big-endian"
    });
    details.push(if elf.syms.is_empty() {
        "stripped"
    } else {
        "not stripped"
    });

    let nx = elf
        .program_headers
        .iter()
        .any(|p| p.p_type == program_header::PT_GNU_STACK && p.p_flags & program_header::PF_X == 0);
    details.push(if nx { "NX" } else { "no NX" });

    let mut sections = Vec::new();
    for header in &elf.section_headers {
        if header.sh_type == section_header::SHT_NULL {
            continue;
        }
        let name = elf
            .shdr_strtab
            .get_at(header.sh_name)
            .unwrap_or("")
            .to_owned();
        let body = if header.sh_type == section_header::SHT_NOBITS {
            &[]
        } else {
            clamped(data, header.sh_offset, header.sh_size)
        };
        let flag = |mask: u32| header.sh_flags & u64::from(mask) != 0;
        let perms = Perms {
            read: flag(section_header::SHF_ALLOC),
            write: flag(section_header::SHF_WRITE),
            exec: flag(section_header::SHF_EXECINSTR),
        };
        if perms.write && perms.exec {
            findings.push(Finding::WritableAndExecutable(name.clone()));
        }

        match name.as_str() {
            ".comment" if contains(body, b"GCC: (") => findings.push(Finding::Toolchain("GCC")),
            ".comment" if contains(body, b"clang version") => {
                findings.push(Finding::Toolchain("Clang"));
            }
            ".go.buildinfo" | ".note.go.buildid" => findings.push(Finding::Toolchain("Go")),
            _ => {}
        }

        sections.push(Section {
            entropy: section_entropy(&name, body, findings),
            name,
            size: header.sh_size,
            perms,
        });
    }

    if elf.section_headers.is_empty() && contains(clamped(data, 0, 4096), b"UPX!") {
        findings.push(Finding::Packer("UPX"));
    }
    if contains(data, b"/rustc/") {
        findings.push(Finding::Toolchain("Rust"));
    }
    findings.dedup();

    Ok(Binary {
        format: if elf.is_64 { "ELF64" } else { "ELF32" },
        arch,
        entry: elf.entry,
        details,
        libraries: elf.libraries.iter().map(|&s| s.to_owned()).collect(),
        sections,
    })
}
