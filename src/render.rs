use std::io::{self, Write};

use kaiken::{Binary, Report};
use owo_colors::{OwoColorize, Stream::Stdout};

pub fn print(reports: &[Report], json: bool) -> anyhow::Result<()> {
    let mut out = io::stdout().lock();
    let result = if json {
        serde_json::to_writer_pretty(&mut out, reports)
            .map_err(io::Error::from)
            .and_then(|()| writeln!(out))
    } else {
        reports.iter().try_for_each(|r| text(&mut out, r))
    };

    match result {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => Ok(other?),
    }
}

fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn text(out: &mut impl Write, r: &Report) -> io::Result<()> {
    let path = clean(&r.path.display().to_string());
    writeln!(out, "\n{}", path.if_supports_color(Stdout, |t| t.bold()))?;
    writeln!(out, "  Type     {}", r.kind)?;
    writeln!(out, "  Size     {} bytes", r.size)?;
    writeln!(out, "  Entropy  {:.2} / 8.00", r.entropy)?;
    writeln!(out, "  SHA-256  {}", r.sha256)?;

    if let Some(binary) = &r.binary {
        sections(out, binary)?;
    }

    if !r.findings.is_empty() {
        writeln!(out, "\n  Findings")?;
        for finding in &r.findings {
            let line = clean(&finding.to_string());
            writeln!(
                out,
                "    {}",
                line.if_supports_color(Stdout, |t| t.yellow())
            )?;
        }
    }

    if !r.strings.is_empty() {
        writeln!(out, "\n  Strings")?;
        for s in &r.strings {
            writeln!(out, "    0x{:08X}  {}", s.offset, clean(&s.value))?;
        }
    }
    Ok(())
}

fn sections(out: &mut impl Write, b: &Binary) -> io::Result<()> {
    writeln!(out, "\n  {} {}, entry 0x{:X}", b.format, b.arch, b.entry)?;
    writeln!(out, "  {}", b.details.join(", "))?;

    if !b.libraries.is_empty() {
        writeln!(out, "  Imports  {}", clean(&b.libraries.join(", ")))?;
    }

    writeln!(out, "\n  {:<22} {:>10}  perm  entropy", "section", "size")?;
    for s in &b.sections {
        writeln!(
            out,
            "  {:<22} {:>10}  {}    {:.2}",
            clean(&s.name),
            s.size,
            s.perms,
            s.entropy
        )?;
    }
    Ok(())
}
