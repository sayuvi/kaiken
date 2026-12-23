mod analysis;
mod error;
mod format;
mod report;

use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

pub use error::Error;
pub use report::{Binary, Finding, FoundString, Perms, Report, Section};

#[derive(Debug, Clone)]
pub struct Options {
    pub strings_limit: usize,
    pub min_string_len: usize,
    pub max_size: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            strings_limit: 0,
            min_string_len: 6,
            max_size: 512 * 1024 * 1024,
        }
    }
}

pub fn analyze_file(path: &Path, options: &Options) -> Result<Report, Error> {
    let io = |source| Error::Io {
        path: path.to_owned(),
        source,
    };

    if !std::fs::metadata(path).map_err(io)?.is_file() {
        return Err(Error::NotAFile(path.to_owned()));
    }

    let mut data = Vec::new();
    File::open(path)
        .map_err(io)?
        .take(options.max_size.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(io)?;

    if data.len() as u64 > options.max_size {
        return Err(Error::TooLarge {
            path: path.to_owned(),
            limit: options.max_size,
        });
    }
    Ok(analyze(path, &data, options))
}

#[must_use]
pub fn analyze(path: &Path, data: &[u8], options: &Options) -> Report {
    let mut findings = Vec::new();
    let binary = format::parse(data, &mut findings);

    Report {
        path: path.to_owned(),
        size: data.len(),
        kind: format::identify(data),
        entropy: analysis::entropy(data),
        sha256: Sha256::digest(data)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        binary,
        findings,
        strings: analysis::strings(data, options.min_string_len)
            .into_iter()
            .take(options.strings_limit)
            .collect(),
    }
}
