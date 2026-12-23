use std::path::PathBuf;

use clap::Parser;
use kaiken::Options;
use walkdir::WalkDir;

#[derive(Debug, Parser)]
#[command(version, about)]
pub struct Cli {
    #[arg(required = true)]
    pub paths: Vec<PathBuf>,

    #[arg(short, long)]
    pub recursive: bool,

    #[arg(short, long)]
    pub json: bool,

    #[arg(short, long, value_name = "N", num_args = 0..=1, default_missing_value = "100")]
    pub strings: Option<usize>,

    #[arg(long, default_value_t = 6, value_parser = clap::value_parser!(u16).range(2..))]
    pub min_len: u16,

    #[arg(long, default_value_t = 512)]
    pub max_size: u64,
}

impl Cli {
    pub fn options(&self) -> Options {
        Options {
            strings_limit: self.strings.unwrap_or(0),
            min_string_len: self.min_len.into(),
            max_size: self.max_size.saturating_mul(1024 * 1024),
        }
    }
}

pub fn collect_files(paths: &[PathBuf], recursive: bool) -> (Vec<PathBuf>, bool) {
    let mut files = Vec::new();
    let mut failed = false;

    for path in paths {
        if !path.is_dir() {
            files.push(path.clone());
            continue;
        }
        let depth = if recursive { usize::MAX } else { 1 };
        for entry in WalkDir::new(path).max_depth(depth).sort_by_file_name() {
            match entry {
                Ok(entry) if entry.file_type().is_file() => files.push(entry.into_path()),
                Ok(_) => {}
                Err(error) => {
                    eprintln!("kaiken: {error}");
                    failed = true;
                }
            }
        }
    }
    (files, failed)
}
