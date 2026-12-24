//! SecLang transformations. Behaviour follows ModSecurity, including its
//! tolerance of malformed input: bytes that do not decode are kept.

use sha1::{Digest, Sha1};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum T {
    Lowercase, Uppercase, UrlDecode, UrlDecodeUni, HtmlEntityDecode, JsDecode, CssDecode,
    Utf8ToUnicode, RemoveNulls, ReplaceNulls, RemoveWhitespace, CompressWhitespace,
    ReplaceComments, RemoveComments, RemoveCommentsChar, CmdLine, NormalizePath,
    NormalizePathWin, EscapeSeqDecode, HexEncode, HexDecode, SqlHexDecode, Base64Decode,
    Base64DecodeExt, Base64Encode, Length, Sha1, Md5, Trim, TrimLeft, TrimRight, UrlEncode,
}

/// Number of transformations.
pub const COUNT: usize = T::UrlEncode as usize + 1;

pub fn parse(name: &str) -> Option<T> {
    Some(match name.to_ascii_lowercase().as_str() {
        "lowercase" => T::Lowercase,
        "uppercase" => T::Uppercase,
        "urldecode" => T::UrlDecode,
        "urldecodeuni" => T::UrlDecodeUni,
        "urlencode" => T::UrlEncode,
        "htmlentitydecode" => T::HtmlEntityDecode,
        "jsdecode" => T::JsDecode,
        "cssdecode" => T::CssDecode,
        "utf8tounicode" => T::Utf8ToUnicode,
        "removenulls" => T::RemoveNulls,
        "replacenulls" => T::ReplaceNulls,
        "removewhitespace" => T::RemoveWhitespace,
        "compresswhitespace" => T::CompressWhitespace,
        "replacecomments" => T::ReplaceComments,
        "removecomments" => T::RemoveComments,
        "removecommentschar" => T::RemoveCommentsChar,
        "cmdline" => T::CmdLine,
        "normalizepath" | "normalisepath" => T::NormalizePath,
        "normalizepathwin" | "normalisepathwin" => T::NormalizePathWin,
        "escapeseqdecode" => T::EscapeSeqDecode,
        "hexencode" => T::HexEncode,
        "hexdecode" => T::HexDecode,
        "sqlhexdecode" => T::SqlHexDecode,
        "base64decode" => T::Base64Decode,
        "base64decodeext" => T::Base64DecodeExt,
        "base64encode" => T::Base64Encode,
        "length" => T::Length,
        "sha1" => T::Sha1,
        "md5" => T::Md5,
        "trim" => T::Trim,
        "trimleft" => T::TrimLeft,
        "trimright" => T::TrimRight,
        _ => return None,
    })
}

/// Can a text that contains `b` come out of `t` changed? False only if this
/// byte alone never makes a difference. Transformations that change (nearly)
/// everything are in ALWAYS instead.
const fn matters(t: T, b: u8) -> bool {
    let space = matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    match t {
        T::Lowercase => b.is_ascii_uppercase(),
        T::Uppercase => b.is_ascii_lowercase(),
        T::UrlDecode | T::UrlDecodeUni => matches!(b, b'%' | b'+'),
        T::HtmlEntityDecode => b == b'&',
        T::JsDecode | T::CssDecode | T::EscapeSeqDecode => b == b'\\',
        T::Utf8ToUnicode => !b.is_ascii(),
        T::RemoveNulls | T::ReplaceNulls => b == 0,
        T::RemoveWhitespace => space || b == 0xa0,
        T::CompressWhitespace | T::Trim | T::TrimLeft | T::TrimRight => space,
        T::ReplaceComments => b == b'*',
        T::RemoveComments | T::RemoveCommentsChar => matches!(b, b'*' | b'-' | b'#'),
        T::CmdLine => space || b.is_ascii_uppercase() || matches!(b, b'"' | b'\'' | b'\\' | b'^' | b',' | b';'),
        T::NormalizePath => matches!(b, b'/' | b'.'),
        T::NormalizePathWin => matches!(b, b'/' | b'.' | b'\\'),
        T::SqlHexDecode => matches!(b, b'x' | b'X'),
        T::HexEncode | T::HexDecode | T::Base64Decode | T::Base64DecodeExt | T::Base64Encode | T::Length | T::Sha1 | T::Md5 | T::UrlEncode => true,
    }
}

const ALL: [T; COUNT] = [
    T::Lowercase, T::Uppercase, T::UrlDecode, T::UrlDecodeUni, T::HtmlEntityDecode, T::JsDecode, T::CssDecode,
    T::Utf8ToUnicode, T::RemoveNulls, T::ReplaceNulls, T::RemoveWhitespace, T::CompressWhitespace,
    T::ReplaceComments, T::RemoveComments, T::RemoveCommentsChar, T::CmdLine, T::NormalizePath,
    T::NormalizePathWin, T::EscapeSeqDecode, T::HexEncode, T::HexDecode, T::SqlHexDecode, T::Base64Decode,
    T::Base64DecodeExt, T::Base64Encode, T::Length, T::Sha1, T::Md5, T::Trim, T::TrimLeft, T::TrimRight, T::UrlEncode,
];

/// Set of transformations, one bit each.
pub type Steps = u32;

pub fn bit(t: T) -> Steps {
    1 << t as u32
}

const ALWAYS: Steps = 1 << T::HexEncode as u32 | 1 << T::HexDecode as u32 | 1 << T::Base64Decode as u32 | 1 << T::Base64DecodeExt as u32
    | 1 << T::Base64Encode as u32 | 1 << T::Length as u32 | 1 << T::Sha1 as u32 | 1 << T::Md5 as u32 | 1 << T::UrlEncode as u32;

static MATTERS: [Steps; 256] = {
    let mut table = [0; 256];
    let mut b = 0;
    while b < 256 {
        let mut n = 0;
        while n < COUNT {
            if matters(ALL[n], b as u8) {
                table[b] |= 1 << ALL[n] as u32;
            }
            n += 1;
        }
        b += 1;
    }
    table
};

/// The transformations that may change this text. All others leave it alone.
pub fn may_change(s: &[u8]) -> Steps {
    s.iter().fold(ALWAYS, |m, b| m | MATTERS[*b as usize])
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}
fn hex2(s: &[u8], i: usize) -> Option<u8> {
    Some(hex(*s.get(i)?)? << 4 | hex(*s.get(i + 1)?)?)
}
fn hex4(s: &[u8], i: usize) -> Option<u16> {
    Some((hex2(s, i)? as u16) << 8 | hex2(s, i + 2)? as u16)
}
/// Code point to byte: full-width ASCII folds to ASCII, others keep the low byte.
fn narrow(code: u32) -> u8 {
    if (0xff01..=0xff5e).contains(&code) { (code as u8).wrapping_add(0x20) } else { code as u8 }
}
fn best_fit(code: u16) -> u8 {
    match crate::bestfit::BEST_FIT.binary_search_by_key(&code, |p| p.0) {
        Ok(i) => crate::bestfit::BEST_FIT[i].1,
        Err(_) => narrow(code as u32),
    }
}
/// Percent-decoding for a path, where `+` is an ordinary character.
pub fn path_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match hex2(s, i + 1).filter(|_| s[i] == b'%') {
            Some(b) => {
                out.push(b);
                i += 3;
            }
            None => {
                out.push(s[i]);
                i += 1;
            }
        }
    }
    out
}
pub fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

pub fn url_decode(s: &[u8], unicode: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'%' => {
                if unicode && matches!(s.get(i + 1), Some(b'u' | b'U')) {
                    if let Some(code) = hex4(s, i + 2) {
                        out.push(best_fit(code));
                        i += 6;
                        continue;
                    }
                }
                if let Some(b) = hex2(s, i + 1) {
                    out.push(b);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    out
}

fn html_entity_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'&' && i + 1 < s.len() {
            if s[i + 1] == b'#' {
                let is_hex = matches!(s.get(i + 2), Some(b'x' | b'X'));
                let start = i + if is_hex { 3 } else { 2 };
                let radix = if is_hex { 16 } else { 10 };
                let (mut j, mut code) = (start, 0u32);
                while let Some(d) = s.get(j).and_then(|b| (*b as char).to_digit(radix)) {
                    code = code.saturating_mul(radix).saturating_add(d);
                    j += 1;
                }
                if j > start {
                    out.push(narrow(code));
                    i = j + usize::from(s.get(j) == Some(&b';'));
                    continue;
                }
            } else {
                let start = i + 1;
                let len = s[start..].iter().take(8).take_while(|b| b.is_ascii_alphanumeric()).count();
                let byte = match s[start..start + len].to_ascii_lowercase().as_slice() {
                    b"quot" => Some(b'"'),
                    b"amp" => Some(b'&'),
                    b"lt" => Some(b'<'),
                    b"gt" => Some(b'>'),
                    b"nbsp" => Some(0xa0),
                    b"apos" => Some(b'\''),
                    b"colon" => Some(b':'),
                    b"tab" => Some(b'\t'),
                    b"newline" => Some(b'\n'),
                    b"lpar" => Some(b'('),
                    b"rpar" => Some(b')'),
                    _ => None,
                };
                if let Some(b) = byte {
                    out.push(b);
                    i = start + len + usize::from(s.get(start + len) == Some(&b';'));
                    continue;
                }
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

fn js_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\\' || i + 1 >= s.len() {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let c = s[i + 1];
        if c == b'u' {
            if let Some(code) = hex4(s, i + 2) {
                out.push(narrow(code as u32));
                i += 6;
                continue;
            }
            if s.get(i + 2) == Some(&b'{') {
                let (mut j, mut code) = (i + 3, 0u32);
                while let Some(d) = s.get(j).copied().and_then(hex) {
                    code = code.saturating_mul(16).saturating_add(d as u32);
                    j += 1;
                }
                if j > i + 3 && s.get(j) == Some(&b'}') {
                    out.push(narrow(code));
                    i = j + 1;
                    continue;
                }
            }
        }
        if c == b'x' {
            if let Some(b) = hex2(s, i + 2) {
                out.push(b);
                i += 4;
                continue;
            }
        }
        if (b'0'..=b'7').contains(&c) {
            let mut len = s[i + 1..].iter().take(3).take_while(|b| (b'0'..=b'7').contains(b)).count();
            if len == 3 && c > b'3' {
                len = 2;
            }
            out.push(s[i + 1..i + 1 + len].iter().fold(0u32, |a, b| a * 8 + (b - b'0') as u32) as u8);
            i += 1 + len;
            continue;
        }
        out.push(match c {
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'n' => 10,
            b'r' => 13,
            b't' => 9,
            b'v' => 11,
            other => other,
        });
        i += 2;
    }
    out
}

fn css_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\\' {
            out.push(s[i]);
            i += 1;
            continue;
        }
        i += 1;
        let n = s[i..].iter().take(6).take_while(|b| b.is_ascii_hexdigit()).count();
        if n > 0 {
            let code = s[i..i + n].iter().fold(0u32, |a, b| a * 16 + hex(*b).unwrap_or(0) as u32);
            out.push(narrow(code));
            i += n;
            // One blank ends the escape; CRLF counts as one.
            if s[i..].starts_with(b"\r\n") {
                i += 2;
            } else if s.get(i).is_some_and(|b| is_space(*b)) {
                i += 1;
            }
        } else if s[i..].starts_with(b"\r\n") {
            i += 2;
        } else if matches!(s.get(i), Some(b'\n' | b'\r' | 0x0c)) {
            i += 1;
        } else if i < s.len() {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

fn utf8_to_unicode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for chunk in s.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c.is_ascii() {
                out.push(c as u8);
            } else {
                out.extend_from_slice(format!("%u{:04x}", c as u32).as_bytes());
            }
        }
        out.extend_from_slice(chunk.invalid());
    }
    out
}

fn escape_seq_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\\' || i + 1 >= s.len() {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let c = s[i + 1];
        let plain = match c {
            b'a' => Some(7),
            b'b' => Some(8),
            b'f' => Some(12),
            b'n' => Some(10),
            b'r' => Some(13),
            b't' => Some(9),
            b'v' => Some(11),
            b'\\' | b'?' | b'\'' | b'"' => Some(c),
            _ => None,
        };
        if let Some(b) = plain {
            out.push(b);
            i += 2;
        } else if let (b'x' | b'X', Some(b)) = (c, hex2(s, i + 2)) {
            out.push(b);
            i += 4;
        } else if (b'0'..=b'7').contains(&c) {
            let len = s[i + 1..].iter().take(3).take_while(|b| (b'0'..=b'7').contains(b)).count();
            out.push(s[i + 1..i + 1 + len].iter().fold(0u32, |a, b| a * 8 + (b - b'0') as u32) as u8);
            i += 1 + len;
        } else {
            out.push(c);
            i += 2;
        }
    }
    out
}

fn replace_comments(s: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i..].starts_with(b"/*") {
            match find(&s[i + 2..], b"*/") {
                Some(n) => i += n + 4,
                None => i = s.len(),
            }
            out.extend_from_slice(with);
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

fn remove_comments(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i..].starts_with(b"/*") {
            i = find(&s[i + 2..], b"*/").map_or(s.len(), |n| i + n + 4);
        } else if s[i..].starts_with(b"<!--") {
            i = find(&s[i + 4..], b"-->").map_or(s.len(), |n| i + n + 7);
        } else if s[i..].starts_with(b"--") || s[i] == b'#' {
            i = find(&s[i..], b"\n").map_or(s.len(), |n| i + n);
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

fn remove_comments_char(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    'outer: while i < s.len() {
        for mark in [&b"<!--"[..], b"-->", b"/*", b"*/", b"--", b"#"] {
            if s[i..].starts_with(mark) {
                i += mark.len();
                continue 'outer;
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

fn cmd_line(s: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let mut space = false;
    for &b in s {
        match b {
            b'"' | b'\'' | b'\\' | b'^' => {}
            b' ' | b',' | b';' | b'\t' | b'\r' | b'\n' => {
                if !space {
                    out.push(b' ');
                    space = true;
                }
            }
            b'/' | b'(' => {
                if space {
                    out.pop();
                }
                space = false;
                out.push(b);
            }
            _ => {
                out.push(b.to_ascii_lowercase());
                space = false;
            }
        }
    }
    out
}

/// Does this path have nothing that normalize_path would change?
fn is_normal(s: &[u8]) -> bool {
    let mut rest = s;
    while let Some(n) = memchr::memchr(b'/', rest) {
        let seg = &rest[..n];
        if seg == b"." || seg == b".." || (n == 0 && rest.len() != s.len()) {
            return false;
        }
        rest = &rest[n + 1..];
    }
    rest != b"." && rest != b".."
}

fn normalize_path(s: &[u8], win: bool) -> Vec<u8> {
    if s.is_empty() {
        return Vec::new();
    }
    let owned: Vec<u8>;
    let s = if win {
        owned = s.iter().map(|b| if *b == b'\\' { b'/' } else { *b }).collect();
        &owned[..]
    } else {
        s
    };
    let absolute = s[0] == b'/';
    let mut parts: Vec<&[u8]> = Vec::new();
    let segments: Vec<&[u8]> = s.split(|b| *b == b'/').collect();
    let mut trailing = false;
    for (i, seg) in segments.iter().enumerate() {
        let last = i + 1 == segments.len();
        match *seg {
            b"" | b"." => trailing = last,
            b".." => {
                match parts.last() {
                    Some(p) if *p != b".." => {
                        parts.pop();
                    }
                    _ if !absolute => parts.push(b".."),
                    _ => {}
                }
                trailing = last && !parts.is_empty();
            }
            _ => {
                parts.push(seg);
                trailing = false;
            }
        }
    }
    let mut out = Vec::with_capacity(s.len());
    if absolute {
        out.push(b'/');
    }
    out.extend_from_slice(&parts.join(&b'/'));
    if trailing && !parts.is_empty() {
        out.push(b'/');
    }
    out
}

/// Bytes outside the alphabet are skipped wherever they are, as in ModSecurity 3
/// and most applications. `url`: the URL-safe alphabet counts as well.
fn base64_decode(s: &[u8], url: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for &b in s {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'-' if url => 62,
            b'_' if url => 63,
            _ => continue,
        };
        acc = (acc << 6 | v as u32) & 0xff_ffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn sql_hex_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let digits = match &s[i..] {
            [b'0', b'x' | b'X', rest @ ..] => rest.iter().take_while(|b| b.is_ascii_hexdigit()).count(),
            _ => 0,
        };
        if digits > 0 {
            i += 2;
            // MySQL reads 0x9 as 0x09, so an odd first digit is its own byte.
            if digits % 2 == 1 {
                out.push(hex(s[i]).unwrap_or(0));
                i += 1;
            }
            while let Some(b) = hex2(s, i) {
                out.push(b);
                i += 2;
            }
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

pub fn find(s: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(s, needle)
}

pub fn to_hex(s: &[u8]) -> Vec<u8> {
    s.iter().flat_map(|b| [b"0123456789abcdef"[(b >> 4) as usize], b"0123456789abcdef"[(b & 15) as usize]]).collect()
}

/// None means "unchanged", which lets the caller avoid a copy.
pub fn apply(t: T, s: &[u8]) -> Option<Vec<u8>> {
    let has = |set: &[u8]| s.iter().any(|b| set.contains(b));
    let out = match t {
        T::Lowercase => {
            if !s.iter().any(u8::is_ascii_uppercase) {
                return None;
            }
            s.to_ascii_lowercase()
        }
        T::Uppercase => s.to_ascii_uppercase(),
        T::UrlDecode | T::UrlDecodeUni => {
            if !has(b"%+") {
                return None;
            }
            url_decode(s, t == T::UrlDecodeUni)
        }
        T::UrlEncode => s.iter().flat_map(|b| match b {
            b' ' => vec![b'+'],
            b if b.is_ascii_alphanumeric() || *b == b'*' => vec![*b],
            b => [b"%".to_vec(), to_hex(&[*b])].concat(),
        }).collect(),
        T::HtmlEntityDecode => {
            if !has(b"&") {
                return None;
            }
            html_entity_decode(s)
        }
        T::JsDecode | T::CssDecode | T::EscapeSeqDecode => {
            if !has(b"\\") {
                return None;
            }
            match t {
                T::JsDecode => js_decode(s),
                T::CssDecode => css_decode(s),
                _ => escape_seq_decode(s),
            }
        }
        T::Utf8ToUnicode => {
            if s.is_ascii() {
                return None;
            }
            utf8_to_unicode(s)
        }
        T::RemoveNulls | T::ReplaceNulls => {
            if !has(b"\0") {
                return None;
            }
            if t == T::RemoveNulls {
                s.iter().copied().filter(|b| *b != 0).collect()
            } else {
                s.iter().map(|b| if *b == 0 { b' ' } else { *b }).collect()
            }
        }
        T::RemoveWhitespace => {
            let mut out = Vec::with_capacity(s.len());
            for &b in s.iter().filter(|b| !is_space(**b)) {
                // UTF-8 no-break space, also one that only forms by removal
                if b == 0xa0 && out.last() == Some(&0xc2) {
                    out.pop();
                } else {
                    out.push(b);
                }
            }
            out
        }
        T::CompressWhitespace => {
            let mut out: Vec<u8> = Vec::with_capacity(s.len());
            let mut space = false;
            for &b in s {
                let sp = is_space(b);
                if !(sp && space) {
                    out.push(if sp { b' ' } else { b });
                }
                space = sp;
            }
            out
        }
        T::ReplaceComments => {
            find(s, b"/*")?;
            replace_comments(s, b" ")
        }
        T::RemoveComments => remove_comments(s),
        T::RemoveCommentsChar => remove_comments_char(s),
        T::CmdLine => cmd_line(s),
        T::NormalizePath if is_normal(s) => return None,
        T::NormalizePath => normalize_path(s, false),
        T::NormalizePathWin => normalize_path(s, true),
        T::HexEncode => to_hex(s),
        T::HexDecode => (0..s.len() / 2).filter_map(|i| hex2(s, i * 2)).collect(),
        T::SqlHexDecode => sql_hex_decode(s),
        T::Base64Decode => base64_decode(s, false),
        T::Base64DecodeExt => base64_decode(s, true),
        T::Base64Encode => {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(s).into_bytes()
        }
        T::Length => s.len().to_string().into_bytes(),
        T::Sha1 => Sha1::digest(s).to_vec(),
        T::Md5 => md5::Md5::digest(s).to_vec(),
        T::Trim => trim(s, true, true).to_vec(),
        T::TrimLeft => trim(s, true, false).to_vec(),
        T::TrimRight => trim(s, false, true).to_vec(),
    };
    Some(out)
}

pub fn trim(mut s: &[u8], left: bool, right: bool) -> &[u8] {
    while left && s.first().is_some_and(|b| is_space(*b)) {
        s = &s[1..];
    }
    while right && s.last().is_some_and(|b| is_space(*b)) {
        s = &s[..s.len() - 1];
    }
    s
}

/// Without blanks at both ends, as HTTP defines them: space and tab only.
/// Applications keep other control characters as part of a name.
pub fn trim_blank(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_cannot_change_a_text_does_not() {
        let mut x = 7u32;
        let mut random = |n: usize| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 12) as usize % n
        };
        let pieces: [&[u8]; 34] = [b"a", b"Z", b"0", b"0x41", b"0X", b"%41", b"+", b"&lt;", b"&", b"\\x41", b"\\", b"\xc3\xa9", b"\xc2\xa0", b"\0", b" ", b"  ",
            b"\t", b"\x0b", b"\n", b"/*", b"*/", b"--", b"<!--", b"-->", b"#", b"\"", b"'", b"^", b",", b";", b"(", b"/", b"..", b"."];
        let mut skipped = [0; COUNT];
        for _ in 0..200_000 {
            let few = [random(34), random(34), random(34)];
            let s = (0..random(7)).map(|_| pieces[few[random(3)]]).collect::<Vec<_>>().concat();
            let may = may_change(&s);
            for t in ALL.into_iter().filter(|t| may & bit(*t) == 0) {
                skipped[t as usize] += 1;
                assert!(apply(t, &s).is_none_or(|out| out == s), "{t:?} changes {s:?}");
            }
        }
        for t in ALL {
            assert_eq!(skipped[t as usize] == 0, ALWAYS & bit(t) != 0, "{t:?}");
        }
    }

    #[test]
    fn normal_paths_stay_as_they_are() {
        let pieces = [&b"/"[..], b".", b"..", b"a", b"b.c", b"/", b"\\"];
        let mut normal = 0;
        for n in 0..7u32.pow(6) {
            let s: Vec<u8> = (0..6).flat_map(|i| pieces[(n / 7u32.pow(i) % 7) as usize][..].iter().copied()).collect();
            for s in [&s[..], &s[..s.len() / 2]] {
                if is_normal(s) {
                    normal += 1;
                    assert_eq!(normalize_path(s, false), s, "{:?}", String::from_utf8_lossy(s));
                }
            }
        }
        assert!(normal > 1000);
        assert!(is_normal(b"") && is_normal(b"/") && is_normal(b"/a/") && is_normal(b"12.50"));
    }

    /// The table speaks about single bytes, so try all of them, all pairs, and
    /// longer texts made of nothing but bytes that should not matter.
    #[test]
    fn bytes_that_do_not_matter_do_not() {
        let mut x = 11u32;
        for t in ALL.into_iter().filter(|t| ALWAYS & bit(*t) == 0) {
            let idle: Vec<u8> = (0..=255).filter(|b| MATTERS[*b as usize] & bit(t) == 0).collect();
            assert!(!idle.is_empty() && idle.len() < 256, "{t:?}");
            let same = |s: &[u8]| assert!(apply(t, s).is_none_or(|out| out == s), "{t:?} changes {s:?}");
            same(b"");
            for a in &idle {
                same(&[*a]);
                idle.iter().for_each(|b| same(&[*a, *b]));
            }
            for n in 0..20_000 {
                let s: Vec<u8> = (0..3 + n % 40).map(|_| {
                    x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    idle[(x >> 12) as usize % idle.len()]
                }).collect();
                same(&s);
            }
        }
    }

    #[test]
    fn known_answers() {
        for (t, input, want) in [
            (T::UrlDecodeUni, &b"%3Cscript%u003e+%zz%4"[..], &b"<script> %zz%4"[..]),
            (T::UrlDecodeUni, b"%uff1cb%uff1e", b"<b>"),
            (T::UrlDecodeUni, b"%u2039b%u00bb%u2019", b"<b>'"),
            (T::HtmlEntityDecode, b"&lt;a&#x3e;&#62&colon;&bogus;", b"<a>>:&bogus;"),
            (T::JsDecode, b"\\x3c\\u003e\\74\\u{3c}\\n\\q", b"<><<\nq"),
            (T::CssDecode, b"a\\6c er\\74", b"alert"),
            (T::Utf8ToUnicode, "é<".as_bytes(), b"%u00e9<"),
            (T::ReplaceComments, b"a/*x*/b/*y", b"a b "),
            (T::RemoveCommentsChar, b"a/*b*/--c#d", b"abcd"),
            (T::CmdLine, b"C^AT  /etc,;\"x\"", b"cat/etc x"),
            (T::NormalizePath, b"/a/./b/../../c//d/", b"/c/d/"),
            (T::NormalizePath, b"/../../etc/passwd", b"/etc/passwd"),
            (T::NormalizePath, b"../../a", b"../../a"),
            (T::NormalizePathWin, b"a\\..\\..\\b", b"../b"),
            (T::EscapeSeqDecode, b"\\x41\\101\\\\", b"AA\\"),
            (T::Base64Decode, b"PHNjcmlwdD4=", b"<script>"),
            (T::Base64Decode, b" PHNj cmlw=dD4=", b"<script>"),
            (T::Base64Decode, b"Pz8-", b"??"),
            (T::Base64DecodeExt, b"Pz8-", b"??>"),
            (T::SqlHexDecode, b"0x173656c656374 0x9 0xg", b"\x01select \x09 0xg"),
            (T::CssDecode, b"ja\\\r\nva\\\rsc\\\x0cript\\3a\r\nx", b"javascript:x"),
            (T::Length, b"four", b"4"),
            (T::RemoveWhitespace, b" a\tb\xc2\xa0c", b"abc"),
        ] {
            let got = apply(t, input).unwrap_or_else(|| input.to_vec());
            assert_eq!(got, want, "{t:?} {:?} got {:?}", String::from_utf8_lossy(input), String::from_utf8_lossy(&got));
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let mut x = 1u64;
        let all = [
            T::Lowercase, T::Uppercase, T::UrlDecode, T::UrlDecodeUni, T::HtmlEntityDecode, T::JsDecode,
            T::CssDecode, T::Utf8ToUnicode, T::RemoveNulls, T::ReplaceNulls, T::RemoveWhitespace,
            T::CompressWhitespace, T::ReplaceComments, T::RemoveComments, T::RemoveCommentsChar, T::CmdLine,
            T::NormalizePath, T::NormalizePathWin, T::EscapeSeqDecode, T::HexEncode, T::HexDecode,
            T::SqlHexDecode, T::Base64Decode, T::Base64DecodeExt, T::Base64Encode, T::Length, T::Sha1, T::Md5,
            T::Trim, T::TrimLeft, T::TrimRight, T::UrlEncode,
        ];
        let alphabet = b"\\%&#;ux07fF{}/*.-<!> \n\0+\xff\xc2\xa0a";
        for _ in 0..20_000 {
            let mut s = Vec::new();
            for _ in 0..12 {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                s.push(alphabet[(x >> 40) as usize % alphabet.len()]);
            }
            s.truncate((x >> 33) as usize % 13);
            for t in all {
                apply(t, &s);
            }
        }
    }

    /// One request must not keep a worker busy: every transformation has to be
    /// linear, whatever it is fed. A quadratic one takes minutes here.
    #[test]
    fn every_transformation_is_linear() {
        const N: usize = 256 * 1024;
        let all = [
            T::Lowercase, T::Uppercase, T::UrlDecode, T::UrlDecodeUni, T::HtmlEntityDecode, T::JsDecode, T::CssDecode,
            T::Utf8ToUnicode, T::RemoveNulls, T::ReplaceNulls, T::RemoveWhitespace, T::CompressWhitespace,
            T::ReplaceComments, T::RemoveComments, T::RemoveCommentsChar, T::CmdLine, T::NormalizePath,
            T::NormalizePathWin, T::EscapeSeqDecode, T::HexEncode, T::HexDecode, T::SqlHexDecode, T::Base64Decode,
            T::Base64DecodeExt, T::Base64Encode, T::Length, T::Sha1, T::Md5, T::Trim, T::TrimLeft, T::TrimRight, T::UrlEncode,
        ];
        let units: [&[u8]; 28] = [
            b"a", b" ", b"\0", b"\xc2\xa0", b"\xc2", b"&", b"&#", b"&amp;", b"%", b"%u", b"%25", b"\\", b"\\x", b"\\\n", b"/*", b"*/",
            b"/*/", b"--", b"<!--", b"#", b"/", b"../", b"./", b"a/../", b"\"", b"'", b"0x", b"0x1",
        ];
        for t in all {
            for u in units {
                for lead in [&b""[..], &b"a".repeat(N / 2)] {
                    let s = [lead, &u.repeat((N - lead.len()) / u.len())].concat();
                    let start = std::time::Instant::now();
                    apply(t, &s);
                    let took = start.elapsed();
                    assert!(took.as_millis() < 1500, "{t:?} on {:?}: {took:?}", String::from_utf8_lossy(u));
                }
            }
        }
    }

    #[test]
    fn no_break_spaces_go_even_when_removal_joins_new_ones() {
        for (i, want) in [(&b"\xc2\xc2\xa0\xa0x"[..], &b"x"[..]), (b"\xc2 \xa0x", b"x"), (b"a\xa0\xc2b", b"a\xa0\xc2b")] {
            assert_eq!(apply(T::RemoveWhitespace, i).unwrap_or_else(|| i.to_vec()), want);
        }
    }
}
