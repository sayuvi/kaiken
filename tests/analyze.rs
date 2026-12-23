use std::path::Path;

use kaiken::{Finding, Options, analyze};

fn run(data: &[u8]) -> kaiken::Report {
    analyze(Path::new("sample"), data, &Options::default())
}

#[test]
fn identifies_by_content() {
    assert_eq!(run(b"%PDF-1.7").kind, "PDF document");
    assert_eq!(run(b"hello").kind, "Text (UTF-8)");
    assert_eq!(run(b"\x00\x01").kind, "Unknown data");
}

#[test]
fn broken_executables_are_reported_not_fatal() {
    for data in [&b"MZ"[..], b"\x7fELF", b"\x7fELF\x02\x01\x01"] {
        let report = run(data);
        assert!(report.binary.is_none());
        assert!(matches!(report.findings[..], [Finding::Malformed(_)]));
    }
}

#[test]
fn parses_own_test_binary() {
    let path = std::env::current_exe().unwrap();
    let report = kaiken::analyze_file(&path, &Options::default()).unwrap();
    assert!(!report.binary.expect("executable").sections.is_empty());
}

#[test]
fn rejects_large_files_and_directories() {
    let options = Options {
        max_size: 4,
        ..Options::default()
    };
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(kaiken::analyze_file(&manifest.join("Cargo.toml"), &options).is_err());
    assert!(kaiken::analyze_file(manifest, &options).is_err());
}
