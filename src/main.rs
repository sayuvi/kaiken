mod cli;
mod render;

use std::process::ExitCode;

use clap::Parser;
use rayon::prelude::*;

fn main() -> ExitCode {
    match run(&cli::Cli::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("kaiken: {error:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: &cli::Cli) -> anyhow::Result<bool> {
    let options = cli.options();
    let (files, mut failed) = cli::collect_files(&cli.paths, cli.recursive);

    let results: Vec<_> = files
        .par_iter()
        .map(|path| kaiken::analyze_file(path, &options))
        .collect();

    let mut reports = Vec::new();
    for result in results {
        match result {
            Ok(report) => reports.push(report),
            Err(error) => {
                eprintln!("kaiken: {error}");
                failed = true;
            }
        }
    }

    render::print(&reports, cli.json)?;
    Ok(!failed)
}
