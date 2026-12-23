use std::fmt;
use std::path::PathBuf;

use serde::{Serialize, Serializer};

#[derive(Debug, Serialize)]
pub struct Report {
    pub path: PathBuf,
    pub size: usize,
    pub kind: &'static str,
    pub entropy: f64,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<Binary>,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub strings: Vec<FoundString>,
}

#[derive(Debug, Serialize)]
pub struct Binary {
    pub format: &'static str,
    pub arch: &'static str,
    pub entry: u64,
    pub details: Vec<&'static str>,
    pub libraries: Vec<String>,
    pub sections: Vec<Section>,
}

#[derive(Debug, Serialize)]
pub struct Section {
    pub name: String,
    pub size: u64,
    pub perms: Perms,
    pub entropy: f64,
}

#[derive(Debug, Clone, Copy)]
pub struct Perms {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl fmt::Display for Perms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let flag = |on, c| if on { c } else { '-' };
        write!(
            f,
            "{}{}{}",
            flag(self.read, 'R'),
            flag(self.write, 'W'),
            flag(self.exec, 'X')
        )
    }
}

impl Serialize for Perms {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum Finding {
    Malformed(String),
    Packer(&'static str),
    Toolchain(&'static str),
    HighEntropy(String),
    WritableAndExecutable(String),
    EntryInLastSection,
    Overlay { offset: u64, size: u64 },
    Signed,
    DotNet,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed file: {why}"),
            Self::Packer(name) => write!(f, "packer or installer: {name}"),
            Self::Toolchain(name) => write!(f, "built with: {name}"),
            Self::HighEntropy(name) => write!(f, "section {name} has high entropy"),
            Self::WritableAndExecutable(name) => {
                write!(f, "section {name} is writable and executable")
            }
            Self::EntryInLastSection => f.write_str("entry point is in the last section"),
            Self::Overlay { offset, size } => {
                write!(f, "overlay: {size} bytes at 0x{offset:X}")
            }
            Self::Signed => f.write_str("has a digital signature (not verified)"),
            Self::DotNet => f.write_str(".NET assembly"),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct FoundString {
    pub offset: usize,
    pub value: String,
}
