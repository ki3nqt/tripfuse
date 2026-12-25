//! No transformation panics, and one that `may_change` rules out changes nothing.
#![no_main]
use libfuzzer_sys::fuzz_target;
use tripfuse::transform::{apply, bit, may_change, parse};

const NAMES: [&str; 32] = ["lowercase", "uppercase", "urlDecode", "urlDecodeUni", "urlEncode", "htmlEntityDecode", "jsDecode",
    "cssDecode", "utf8toUnicode", "removeNulls", "replaceNulls", "removeWhitespace", "compressWhitespace", "replaceComments",
    "removeComments", "removeCommentsChar", "cmdLine", "normalizePath", "normalizePathWin", "escapeSeqDecode", "hexEncode",
    "hexDecode", "sqlHexDecode", "base64Decode", "base64DecodeExt", "base64Encode", "length", "sha1", "md5", "trim", "trimLeft", "trimRight"];

fuzz_target!(|data: &[u8]| {
    // Up to four steps, one after the other, as in a rule.
    let Some((steps, text)) = data.split_at_checked(4) else { return };
    let mut text = text.to_vec();
    for s in steps {
        let t = parse(NAMES[*s as usize % NAMES.len()]).unwrap();
        let possible = may_change(&text) & bit(t) != 0;
        if let Some(new) = apply(t, &text) {
            assert!(possible || new == text, "{} changed {text:?}", NAMES[*s as usize % NAMES.len()]);
            text = new;
        }
        if text.len() > 1 << 16 {
            return;
        }
    }
});
