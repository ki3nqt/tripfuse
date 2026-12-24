//! The patched copy in vendor/ against the original from crates.io.

use std::time::{Duration, Instant};

/// Result, fingerprint, and the fingerprint in every mode, also of harmless text.
macro_rules! seen {
    ($lib:ident, $v:expr) => {{
        let r = $lib::detect_sqli($v);
        let modes = [9, 17, 10, 18, 20].map(|m| $lib::SqliState::new($v, $lib::SqliFlags::new(m)).get_fingerprint().to_string());
        (r.is_injection(), r.fingerprint.map(|f| f.to_string()), modes, $lib::detect_xss($v).is_injection())
    }};
}

fn same(v: &[u8]) -> bool {
    let (new, old) = (seen!(libinjectionrs, v), seen!(original, v));
    assert_eq!(new, old, "{:?}", String::from_utf8_lossy(v));
    // The condition the engine puts in front of the detector.
    assert!(!new.3 || v.iter().any(|b| b"<=".contains(b)), "{:?}", String::from_utf8_lossy(v));
    new.0 || new.3
}

struct Random(u64);
impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

#[test]
fn keywords_are_found_as_before() {
    for word in libinjectionrs::sqli::sqli_data::SQL_KEYWORDS.iter().map(|k| k.word) {
        for word in [word.to_string(), word.to_lowercase()] {
            for end in ["", ".x", "`x", "x", " 1", "(1)", "\u{a0}", "é"] {
                same(format!("{word}{end}").as_bytes());
                same(format!("1' {word}{end}").as_bytes());
            }
            same(&word.as_bytes()[..word.len() - 1]);
        }
    }
}

/// Words that make a keyword together, and pairs that nearly do.
#[test]
fn phrases_are_joined_as_before() {
    let words: Vec<&str> = libinjectionrs::sqli::sqli_data::SQL_KEYWORDS.iter().map(|k| k.word).collect();
    let phrases: Vec<Vec<&str>> = words.iter().filter(|w| w.contains(' ')).map(|w| w.split(' ').collect()).collect();
    assert!(phrases.len() > 100);
    for p in &phrases {
        for text in [p.join(" "), p.join("\t").to_lowercase(), p.join("/**/"), p[..p.len() - 1].join(" "), format!("{} {}", p[0], phrases[p[0].len()][1])] {
            for (before, after) in [("", ""), ("1 ", " 1"), ("1' ", " (1)"), ("x union ", " select 1"), ("\\ ", " \\\\"), ("\u{e9} ", "\u{e9}")] {
                same(format!("{before}{text}{after}").as_bytes());
            }
        }
    }
}

/// `SECONDS=60` for a longer run, `SEED=…` for another one.
#[test]
fn random_text_is_judged_as_before() {
    let env = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
    let mut r = Random(env("SEED", 1).max(1));
    let keywords = libinjectionrs::sqli::sqli_data::SQL_KEYWORDS;
    let other = ["'", "\"", "`", ".", "--", "#", "/*", "*/", "/*!", "(", ")", ",", ";", "=", "1", "0x1f", "1e5", "@@a", "@", "$", "$a$", "\\", "{", "}", "[", "]",
        "\0", "\u{a0}", "é", " ", "\n", "\t", "||", "&&", "<=>", ":=", "sp_password", "n'", "q'(", "u&'", "x'", "b'0", "a.b", "or.", "union", "select", "<", ">", "</",
        "<a ", "<script", "<svg", "<!--", "-->", "<!doctype", "<?import", "onload=", "onerror", " style=", "href=", "javascript:", "&#x6a;", "xmlns", "<![CDATA[", "]]>", "/>", "x", "on"];
    let (start, limit) = (Instant::now(), Duration::from_secs(env("SECONDS", 3)));
    let (mut n, mut hits) = (0u64, 0u64);
    while start.elapsed() < limit {
        for _ in 0..500 {
            let mut v = Vec::new();
            for _ in 0..1 + r.below(9) {
                let w = if r.below(4) == 0 { keywords[r.below(keywords.len())].word } else { other[r.below(other.len())] };
                v.extend(if r.below(2) == 0 { w.to_lowercase() } else { w.to_string() }.bytes());
                if r.below(2) == 0 {
                    v.push(b" .\t`+=,\0"[r.below(8)]);
                }
            }
            for _ in 0..r.below(3) {
                let i = r.below(v.len());
                v[i] = r.below(256) as u8;
            }
            hits += same(&v) as u64;
            n += 1;
        }
    }
    println!("{n} texts, {hits} injections");
    assert!(hits > n / 100, "too few injections to mean anything");
}

/// The original needs seconds for some of these.
#[test]
fn time_grows_with_length_only() {
    for unit in ["or.", "and.", "not.", "like.", "or`", "a.", "a`", "a.or.", "or.a,", "in.", "a=", "<a ", ":", "'#or.", "\0", "<", "/*", "\\", "&#x"] {
        for start in ["", "'", "\"'#", "<a on", "'\"`<a on", "<a x="] {
            let text = [start, &unit.repeat(100_000 / unit.len())].concat();
            let t = Instant::now();
            libinjectionrs::detect_sqli(text.as_bytes());
            libinjectionrs::detect_xss(text.as_bytes());
            assert!(t.elapsed() < Duration::from_secs(1), "{start:?} and {unit:?} repeated: {:?}", t.elapsed());
        }
    }
}
