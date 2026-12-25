//! Any rule file is loaded or refused, and what is loaded gives the same
//! results with and without the prefilter.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::path::Path;
use tripfuse::seclang::Parser;
#[path = "../common.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    // Nothing that opens files.
    let lower = text.to_ascii_lowercase();
    if lower.contains("include") || lower.contains("file") {
        return;
    }
    let (rules, request) = text.split_once("\n\n").unwrap_or((text, ""));
    let load = |prefilter| {
        let mut p = Parser::new(prefilter);
        p.text(rules, Path::new("/nonexistent"), "fuzz")?;
        p.finish()
    };
    let (fast, slow) = (load(true), load(false));
    assert_eq!(fast.is_ok(), slow.is_ok());
    if let (Ok(fast), Ok(slow)) = (fast, slow) {
        common::same(&fast.into(), &slow.into(), request.as_bytes());
    }
});
