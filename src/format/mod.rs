mod elf;
mod pe;

use crate::analysis::entropy;
use crate::report::{Binary, Finding};

const HIGH_ENTROPY: f64 = 7.2;

const MAGIC: &[(&[u8], &str)] = &[
    (b"MZ", "PE / DOS executable"),
    (b"\x7fELF", "ELF"),
    (b"PK\x03\x04", "ZIP (docx, jar, apk)"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x1f\x8b", "GZIP archive"),
    (b"\xfd7zXZ\0", "XZ archive"),
    (b"\x28\xb5\x2f\xfd", "Zstandard archive"),
    (b"%PDF", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF8", "GIF image"),
    (b"SQLite format 3\0", "SQLite database"),
    (b"\xd0\xcf\x11\xe0", "OLE2 (old Office, MSI)"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit"),
    (b"\xca\xfe\xba\xbe", "Java class or Mach-O fat binary"),
    (b"\0asm", "WebAssembly"),
    (b"#!", "Script with shebang"),
];

pub fn identify(data: &[u8]) -> &'static str {
    MAGIC
        .iter()
        .find(|(magic, _)| data.starts_with(magic))
        .map_or_else(
            || match std::str::from_utf8(data) {
                Ok(text) if !text.is_empty() && !text.contains('\0') => "Text (UTF-8)",
                _ => "Unknown data",
            },
            |&(_, name)| name,
        )
}

pub fn parse(data: &[u8], findings: &mut Vec<Finding>) -> Option<Binary> {
    let parsed = match data {
        [b'M', b'Z', ..] => pe::parse(data, findings),
        [0x7f, b'E', b'L', b'F', ..] => elf::parse(data, findings),
        _ => return None,
    };
    parsed
        .map_err(|error| findings.push(Finding::Malformed(error.to_string())))
        .ok()
}

fn clamped(data: &[u8], offset: u64, size: u64) -> &[u8] {
    let len = data.len() as u64;
    let start = offset.min(len) as usize;
    let end = offset.saturating_add(size).min(len) as usize;
    &data[start..end]
}

fn section_entropy(name: &str, body: &[u8], findings: &mut Vec<Finding>) -> f64 {
    let value = entropy(body);
    if value > HIGH_ENTROPY && body.len() >= 1024 {
        findings.push(Finding::HighEntropy(name.to_owned()));
    }
    value
}
