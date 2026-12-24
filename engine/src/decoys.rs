//! Decoy files with planted credentials.
//!
//! The operator writes the files; `{{NAME:LENGTH}}` or `{{NAME:LENGTH:KIND}}`
//! in them becomes a value derived from the secret of this installation. Every
//! client gets the same value, as with a file that really leaked: values made
//! for each client would give the decoy away to anyone who compares two
//! downloads. Whoever sends such a value back has read the file.

use crate::transform;
use aho_corasick::AhoCorasick;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};
use base64::{alphabet, Engine};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::UNIX_EPOCH;

/// Shorter values could turn up in clean traffic by chance.
const MIN_LENGTH: usize = 16;
const MAX_LENGTH: usize = 128;
const MIN_SECRET: usize = 32;
/// Reported for one request, so that a hostile one cannot cost more.
const MAX_REPORTED: usize = 8;

pub struct File {
    pub path: String,
    pub body: Vec<u8>,
    pub modified: i64,
    /// Same path and same secret: same number, also after a reload.
    pub id: u64,
}

struct Value {
    name: String,
    text: String,
    files: Vec<u64>,
}

#[derive(Default)]
pub struct Decoys {
    /// The first one is planted, the others are still recognised.
    secrets: Vec<Vec<u8>>,
    pub files: Vec<File>,
    values: Vec<Value>,
    /// Path of each id, also those of earlier secrets.
    paths: Vec<(u64, String)>,
    search: Option<AhoCorasick>,
}

/// Where in a request a planted value was. One bit each.
pub mod place {
    /// Also a header that repeats a URL.
    pub const URL: u8 = 1;
    pub const COOKIE: u8 = 2;
    /// Basic credentials, which a link can carry: https://user:password@host/
    pub const BASIC: u8 = 4;
    pub const BODY: u8 = 8;
    pub const HEADER: u8 = 16;
    pub const NAMES: [&str; 5] = ["url", "cookie", "basic", "body", "header"];

    pub fn of_header(name: &[u8], value: &[u8]) -> u8 {
        let is = |n: &str| name.eq_ignore_ascii_case(n.as_bytes());
        let starts = |n: &str| name.len() >= n.len() && name[..n.len()].eq_ignore_ascii_case(n.as_bytes());
        if is("cookie") {
            COOKIE
        } else if is("authorization") {
            let end = value.iter().position(|b| b.is_ascii_whitespace()).unwrap_or(value.len());
            if value[..end].eq_ignore_ascii_case(b"basic") { BASIC } else { HEADER }
        } else if is("host") || is("referer") || is("forwarded") || starts("x-original") || starts("x-forwarded") || starts("x-rewrite")
            || value.starts_with(b"/") || value.windows(3).any(|w| w == b"://")
        {
            URL
        } else {
            HEADER
        }
    }
}

/// What a request revealed about its sender.
#[derive(Default)]
pub struct Used {
    pub names: Vec<String>,
    pub files: Vec<u64>,
    pub places: u8,
    /// Sent where a link or form on somebody else's page cannot put it.
    pub deliberate: bool,
    /// Name of the first value sent in such a place.
    pub chosen: String,
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new_with_prefix(block.map(|b| b ^ 0x36));
    parts.iter().for_each(|p| inner.update(p));
    Sha256::new_with_prefix(block.map(|b| b ^ 0x5c)).chain_update(inner.finalize()).finalize().into()
}

fn letters(kind: &str) -> Option<&'static [u8]> {
    Some(match kind {
        "alnum" => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "hex" => b"0123456789abcdef",
        // As in access key ids of cloud providers.
        "base32" => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
        _ => return None,
    })
}

fn value(secret: &[u8], placeholder: &str, letters: &[u8], len: usize) -> String {
    // Bytes that would make some letters more likely are left out.
    let fair = 256 - 256 % letters.len();
    let mut out = String::with_capacity(len);
    for n in 0u32.. {
        for b in hmac(secret, &[b"value\0", placeholder.as_bytes(), &n.to_be_bytes()]) {
            if out.len() == len {
                return out;
            }
            if (b as usize) < fair {
                out.push(letters[b as usize % letters.len()] as char);
            }
        }
    }
    out
}

/// Replaces each placeholder by what `f` returns for its name, letters and length.
fn fill(text: &str, mut f: impl FnMut(&str, &str, &[u8], usize) -> String) -> Result<String, String> {
    let (mut out, mut rest) = (String::with_capacity(text.len()), text);
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let end = rest[start..].find("}}").ok_or("{{ without }}")? + start;
        let inner = &rest[start + 2..end];
        let bad = || format!("{{{{{inner}}}}}: expected {{{{NAME:LENGTH}}}} or {{{{NAME:LENGTH:KIND}}}}, length {MIN_LENGTH} to {MAX_LENGTH}, kind alnum, hex or base32");
        let mut parts = inner.split(':');
        let name = parts.next().filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')).ok_or_else(bad)?;
        let len = parts.next().and_then(|n| n.parse().ok()).filter(|n| (MIN_LENGTH..=MAX_LENGTH).contains(n)).ok_or_else(bad)?;
        let kind = parts.next().unwrap_or("alnum");
        let letters = letters(kind).filter(|_| parts.next().is_none()).ok_or_else(bad)?;
        out.push_str(&f(name, &format!("{name}:{len}:{kind}"), letters, len));
        rest = &rest[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

impl Decoys {
    /// One secret per line, the current one first.
    pub fn new(secrets: &str) -> Result<Decoys, String> {
        let secrets: Vec<Vec<u8>> = secrets.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.as_bytes().to_vec()).collect();
        if secrets.is_empty() || secrets.iter().any(|s| s.len() < MIN_SECRET) {
            return Err(format!("needs lines of at least {MIN_SECRET} characters"));
        }
        Ok(Decoys { secrets, ..Decoys::default() })
    }

    pub fn load(&mut self, path: &str, file: &Path) -> Result<(), String> {
        let text = std::fs::read_to_string(file).map_err(|e| e.to_string())?;
        let modified = std::fs::metadata(file).and_then(|m| m.modified()).ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64);
        self.add(path, &text, modified)
    }

    pub fn add(&mut self, path: &str, text: &str, modified: i64) -> Result<(), String> {
        if self.find(path.as_bytes()).is_some() {
            return Err(format!("{path} is there twice"));
        }
        let mut body = None;
        for secret in &self.secrets {
            let hash = hmac(secret, &[b"file\0", path.as_bytes()]);
            let id = u64::from_be_bytes([hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7]]);
            self.paths.push((id, path.into()));
            let mut planted = vec![];
            let filled = fill(text, |name, placeholder, letters, len| {
                let v = value(secret, placeholder, letters, len);
                planted.push((name.to_string(), v.clone()));
                v
            })?;
            if planted.is_empty() {
                return Err("has no {{NAME:LENGTH}}, so nobody would notice that it was read".into());
            }
            for (name, text) in planted {
                match self.values.iter_mut().find(|v| v.text == text) {
                    Some(v) if v.files.contains(&id) => (),
                    Some(v) => v.files.push(id),
                    None => self.values.push(Value { name, text, files: vec![id] }),
                }
            }
            body.get_or_insert((filled, id));
        }
        let (filled, id) = body.ok_or("no secret")?;
        self.files.push(File { path: path.into(), body: filled.into_bytes(), modified, id });
        Ok(())
    }

    pub fn finish(&mut self) -> Result<(), String> {
        self.search = Some(AhoCorasick::new(self.values.iter().map(|v| &v.text)).map_err(|e| e.to_string())?);
        Ok(())
    }

    pub fn find(&self, path: &[u8]) -> Option<usize> {
        self.files.iter().position(|f| f.path.as_bytes() == path)
    }

    pub fn path(&self, id: u64) -> &str {
        self.paths.iter().find(|p| p.0 == id).map_or("", |p| &p.1)
    }

    /// Notes planted values in `text`; says whether there were any.
    pub fn look(&self, text: &[u8], place: u8, used: &mut Used) -> bool {
        let Some(search) = self.search.as_ref().filter(|_| text.len() >= MIN_LENGTH) else { return false };
        let mut any = false;
        for m in search.find_iter(text).take(MAX_REPORTED) {
            any = true;
            used.places |= place;
            let v = &self.values[m.pattern().as_usize()];
            if used.names.len() < MAX_REPORTED && !used.names.contains(&v.name) {
                used.names.push(v.name.clone());
            }
            for f in &v.files {
                if used.files.len() < MAX_REPORTED && !used.files.contains(f) {
                    used.files.push(*f);
                }
            }
        }
        any
    }

    /// Looks into a header beyond its plain text, which is searched anyway.
    pub fn look_header(&self, name: &[u8], value: &[u8], used: &mut Used) {
        let mut deliberate = [&b"x-api-key"[..], b"x-auth-token"].iter().any(|n| name.eq_ignore_ascii_case(n));
        if name.eq_ignore_ascii_case(b"authorization") {
            let end = value.iter().position(|b| b.is_ascii_whitespace()).unwrap_or(value.len());
            // https://user:password@host/ in a link makes a browser send Basic.
            deliberate = !value[..end].eq_ignore_ascii_case(b"basic");
            if !deliberate {
                // Servers differ in how much padding they insist on.
                const LENIENT: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, NO_PAD.with_decode_allow_trailing_bits(true));
                let mut coded = value[end..].trim_ascii();
                while let Some(shorter) = coded.strip_suffix(b"=") {
                    coded = shorter;
                }
                if let Ok(plain) = LENIENT.decode(coded) {
                    self.look(&plain, place::BASIC, used);
                }
            }
        }
        if name.eq_ignore_ascii_case(b"cookie") && value.contains(&b'%') {
            // Some applications decode cookies, rules see them as they came.
            self.look(&transform::path_decode(value), place::COOKIE, used);
        }
        if deliberate && self.look(value, place::HEADER, used) {
            used.deliberate = true;
            if let Some(m) = self.search.as_ref().and_then(|s| s.find(value)).filter(|_| used.chosen.is_empty()) {
                used.chosen = self.values[m.pattern().as_usize()].name.clone();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn decoys(secrets: &str, files: &[(&str, &str)]) -> Decoys {
        let mut d = Decoys::new(secrets).unwrap();
        files.iter().for_each(|(p, t)| d.add(p, t, 0).unwrap());
        d.finish().unwrap();
        d
    }
    fn text(d: &Decoys, i: usize) -> String {
        String::from_utf8(d.files[i].body.clone()).unwrap()
    }

    #[test]
    fn hmac_as_in_rfc_4231() {
        let hex = |b: [u8; 32]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(hmac(b"Jefe", &[b"what do ya want ", b"for nothing?"])), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assert_eq!(hex(hmac(&[0xaa; 131], &[b"Test Using Larger Than Block-Size Key - Hash Key First"])),
                   "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }

    #[test]
    fn values_have_the_shape_asked_for() {
        let d = decoys(SECRET, &[("/a", "id=AKIA{{ID:16:base32}} key={{K:100}} h={{H:64:hex}} {{K:20}}")]);
        let t = text(&d, 0);
        let v: Vec<&str> = t.split(' ').map(|p| p.rsplit('=').next().unwrap()).collect();
        assert!(v[0].len() == 20 && v[0].bytes().all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)), "{t}");
        assert!(v[1].len() == 100 && v[2].len() == 64 && v[2].bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(!v[1].starts_with(v[3]), "one value must not contain another");
        assert_ne!(text(&decoys(&SECRET.replace('0', "x"), &[("/a", "{{K:20}}")]), 0), v[3]);
    }

    #[test]
    fn mistakes_are_errors() {
        assert!(Decoys::new("short").is_err() && Decoys::new("# nothing").is_err());
        assert!(Decoys::new(&format!("{SECRET}\nshort")).is_err());
        for bad in ["plain", "{{K:20}", "{{K:15}}", "{{K:129}}", "{{K}}", "{{:20}}", "{{K:20:roman}}", "{{K:20:hex:x}}", "{{ K:20}}"] {
            assert!(Decoys::new(SECRET).unwrap().add("/a", bad, 0).is_err(), "{bad}");
        }
        let mut d = decoys(SECRET, &[("/a", "{{K:20}}")]);
        assert!(d.add("/a", "{{K:20}}", 0).is_err());
    }

    #[test]
    fn a_value_names_its_files_and_outlives_its_secret() {
        let old = decoys(SECRET, &[("/a", "{{K:20}}")]);
        let d = decoys(&format!("{}\n{SECRET}", SECRET.replace('0', "x")), &[("/a", "{{K:20}} {{ONLY_A:20}}"), ("/b", "{{K:20}}")]);
        let mut used = Used::default();
        assert!(d.look(text(&d, 1).as_bytes(), place::BODY, &mut used));
        assert_eq!((used.names, used.files), (vec!["K".to_string()], vec![d.files[0].id, d.files[1].id]));
        let mut used = Used::default();
        assert!(d.look(text(&old, 0).as_bytes(), place::BODY, &mut used));
        assert!(used.files.contains(&old.files[0].id) && !used.files.contains(&d.files[0].id));
        assert!(!d.look(b"nothing of the kind in here", place::BODY, &mut used));
    }

    #[test]
    fn only_places_a_link_cannot_reach_are_deliberate() {
        let d = decoys(SECRET, &[("/a", "{{K:20}}")]);
        let k = text(&d, 0);
        let basic = |s: &str| GeneralPurpose::new(&alphabet::STANDARD, NO_PAD).encode(s);
        for (name, value, found, deliberate) in [
            ("Authorization", format!("Bearer {k}"), true, true),
            ("x-api-key", k.clone(), true, true),
            ("authorization", format!("bAsic {}", basic(&format!("admin:{k}"))), true, false),
            ("Authorization", format!("Basic  {}==", basic(&format!("ab:{k}"))), true, false),
            ("Authorization", format!("Basic\t{}", basic(&format!("ab:{k}"))), true, false),
            ("Cookie", format!("a=1; s=%{:02x}{}", k.as_bytes()[0], &k[1..]), true, false),
            ("Accept-Language", k.clone(), false, false),
            ("Authorization", "Bearer something-else-altogether".into(), false, false),
        ] {
            let mut used = Used::default();
            d.look_header(name.as_bytes(), value.as_bytes(), &mut used);
            assert_eq!((!used.names.is_empty(), used.deliberate), (found, deliberate), "{name}: {value}");
        }
    }

    #[test]
    fn headers_that_repeat_a_url_say_as_little_as_a_url() {
        for (name, value, want) in [
            ("X-Shop-Token", "abc", place::HEADER), ("User-Agent", "abc", place::HEADER), ("Authorization", "Token abc", place::HEADER),
            ("AUTHORIZATION", "basic abc", place::BASIC), ("Cookie", "a=/b", place::COOKIE), ("Referer", "abc", place::URL),
            ("X-Original-Args", "k=abc", place::URL), ("x-forwarded-query", "abc", place::URL), ("X-Page", "/a?k=abc", place::URL),
            ("HOST", "abc.example", place::URL), ("Forwarded", "host=abc", place::URL), ("X-Shop-Token", "v1/abc", place::HEADER), ("X-Api-Key", "v1/abc", place::HEADER),
        ] {
            assert_eq!(place::of_header(name.as_bytes(), value.as_bytes()), want, "{name}: {value}");
        }
    }
}
