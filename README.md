# kaiken (懐剣)

A small file identification tool written in Rust. It shows what a file really is
and whether it looks packed. The file is only read, never executed.

```
cargo install --path .

kaiken app.exe                 # report
kaiken -r ./samples            # whole directory, in parallel
kaiken --json app.exe          # for scripts
kaiken --strings 50 app.exe    # ASCII and UTF-16 strings
```

Findings are heuristics, not verdicts. There is no large signature database
and Mach-O files are identified but not parsed.

Exit codes: `0` ok, `1` some files failed, `2` usage or output error.
