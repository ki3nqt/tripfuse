//! Request body parsers. They flatten a body into name/value pairs and report
//! malformed input, because a body the engine and the application read
//! differently is a way around the rules.

use crate::transform::{find, trim, trim_blank, url_decode};

pub type Pair = (Vec<u8>, Vec<u8>);

pub fn urlencoded(s: &[u8], separator: u8) -> impl Iterator<Item = Pair> + '_ {
    s.split(move |b| *b == separator).filter(|p| !p.is_empty()).map(|p| {
        let i = p.iter().position(|b| *b == b'=').unwrap_or(p.len());
        (url_decode(&p[..i], false), url_decode(p.get(i + 1..).unwrap_or(b""), false))
    })
}

#[derive(Default, Debug)]
pub struct Multipart {
    pub fields: Vec<Pair>,
    /// (field name, file name, size)
    pub files: Vec<(Vec<u8>, Vec<u8>, usize)>,
    pub part_headers: Vec<Pair>,
    pub strict_error: bool,
    pub unmatched_boundary: bool,
}

/// The `name=value` list of a Content-Type or Content-Disposition header. Strict
/// on purpose: applications disagree about anything unusual here, and then they
/// see another field or file than the rules did.
struct Params {
    list: Vec<Pair>,
    /// Some parsers read this list differently.
    doubtful: bool,
    /// The same, without the last parameter.
    doubtful_before_last: bool,
    /// An unquoted value has characters that belong in quotes.
    loose: bool,
}

fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// `=?charset?B?text?=`, which mail parsers decode and others do not.
fn has_encoded_word(v: &[u8]) -> bool {
    let Some(i) = find(v, b"=?") else { return false };
    let v = v[i + 2..].to_ascii_lowercase();
    [&b"?b?"[..], b"?q?"].iter().any(|m| find(&v, m).is_some_and(|n| find(&v[n + 3..], b"?=").is_some()))
}

fn params(s: &[u8]) -> Option<Params> {
    let mut out = Params { list: vec![], doubtful: false, doubtful_before_last: false, loose: false };
    let blank = |i: &mut usize| while matches!(s.get(*i), Some(b' ' | b'\t')) { *i += 1 };
    let mut i = s.iter().position(|b| *b == b';').unwrap_or(s.len());
    while i < s.len() {
        i += 1; // the semicolon
        blank(&mut i);
        if i >= s.len() {
            break; // one semicolon at the end is common and harmless
        }
        let start = i;
        while s.get(i).is_some_and(|b| is_token(*b)) {
            i += 1;
        }
        let name = s[start..i].to_ascii_lowercase();
        blank(&mut i);
        if name.is_empty() || s.get(i) != Some(&b'=') {
            return None; // `; ;` or a parameter without a value
        }
        i += 1;
        // Not allowed by the grammar, but PHP and others skip it.
        blank(&mut i);
        let extended = name.ends_with(b"*");
        out.doubtful_before_last = out.doubtful;
        let value = if s.get(i) == Some(&b'"') {
            // Whether a backslash escapes, and what, differs between parsers.
            let end = i + 1 + s[i + 1..].iter().position(|b| *b == b'"' || *b == b'\\')?;
            if s[end] == b'\\' {
                out.doubtful = true;
                let mut v = s[i + 1..end].to_vec();
                i = end;
                loop {
                    match *s.get(i)? {
                        b'"' => break,
                        b'\\' if matches!(s.get(i + 1), Some(b'"' | b'\\')) => {
                            v.push(s[i + 1]);
                            i += 2;
                        }
                        b => {
                            v.push(b);
                            i += 1;
                        }
                    }
                }
                i += 1;
                v
            } else {
                let v = s[i + 1..end].to_vec();
                i = end + 1;
                v
            }
        } else {
            let start = i;
            while s.get(i).is_some_and(|b| *b != b';') {
                i += 1;
            }
            let v = trim_blank(&s[start..i]);
            if v.iter().any(|b| b"\"\\".contains(b) || *b < b' ' || *b == 0x7f) {
                return None;
            }
            // PHP takes ' for a quote as well, and it then hides semicolons.
            out.doubtful |= v.is_empty() || (v.contains(&b'\'') && !extended);
            out.loose |= !v.iter().all(|b| is_token(*b));
            v.to_vec()
        };
        out.doubtful |= name.contains(&b'*') || has_encoded_word(&value);
        out.list.push((name, value));
        blank(&mut i);
        if s.get(i).is_some_and(|b| *b != b';') {
            return None;
        }
    }
    Some(out)
}

/// Parameters of a Content-Disposition. .NET sends the file name twice, which
/// is clear as long as both say the same. Any other doubt stays.
fn disposition(s: &[u8]) -> Option<Params> {
    let mut p = params(s)?;
    if let [.., (n, plain), (x, ext)] = &p.list[..] {
        if n == b"filename" && x == b"filename*" && plain.iter().all(|b| matches!(b, b' '..=b'~') && *b != b'%')
            && ext.get(..7).is_some_and(|e| e.eq_ignore_ascii_case(b"utf-8''")) && percent_decode(&ext[7..]) == *plain
        {
            p.list.pop();
            p.doubtful = p.doubtful_before_last;
        }
    }
    Some(p)
}

fn percent_decode(s: &[u8]) -> Vec<u8> {
    let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
    let (mut out, mut i) = (Vec::with_capacity(s.len()), 0);
    while i < s.len() {
        match (s[i], hex(s.get(i + 1)), hex(s.get(i + 2))) {
            (b'%', Some(a), Some(b)) => {
                out.push((a * 16 + b) as u8);
                i += 3;
            }
            (b, ..) => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

pub fn boundary(content_type: &[u8]) -> Result<Vec<u8>, &'static str> {
    let p = params(content_type).ok_or("multipart: bad Content-Type")?;
    if p.doubtful || !media_type(content_type).eq_ignore_ascii_case(b"multipart/form-data") {
        return Err("multipart: ambiguous Content-Type");
    }
    let mut all = p.list.iter().filter(|p| p.0 == b"boundary").map(|p| &p.1);
    let b = all.next().ok_or("multipart: no boundary")?;
    if all.next().is_some() {
        return Err("multipart: more than one boundary");
    }
    if b.is_empty() || b.len() > 70 {
        return Err("multipart: bad boundary length");
    }
    if !b.iter().all(|c| c.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(c)) || b.ends_with(b" ") {
        return Err("multipart: bad character in boundary");
    }
    // PHP takes the first `boundary` anywhere in the header. Blanks around `=`,
    // and commas or blanks outside quotes, end the value for some parsers.
    let at = find(&content_type.to_ascii_lowercase(), b"boundary").unwrap_or(0);
    let in_quotes = content_type[..at].iter().filter(|b| **b == b'"').count() % 2 == 1;
    if in_quotes || !trim_blank(&content_type[..at]).ends_with(b";") {
        return Err("multipart: ambiguous boundary");
    }
    let rest = &content_type[at + 8..];
    let plain = rest.strip_prefix(b"=").and_then(|r| r.strip_prefix(&b[..])).is_some_and(|r| matches!(r.first(), None | Some(b';' | b' ' | b'\t')))
        && !b.contains(&b',') && !b.contains(&b' ');
    if !plain && !rest.strip_prefix(b"=\"").and_then(|r| r.strip_prefix(&b[..])).is_some_and(|r| r.starts_with(b"\"")) {
        return Err("multipart: ambiguous boundary");
    }
    Ok(b.clone())
}

/// Character sets in which ASCII bytes stay ASCII. In others, such as UTF-7,
/// UTF-16 or EBCDIC, the application reads text the rules never see.
pub fn ascii_based(charset: &[u8]) -> bool {
    let c = charset.to_ascii_lowercase();
    [&b"utf-8"[..], b"utf8", b"us-ascii", b"ascii", b"shift_jis", b"big5", b"gbk", b"gb2312", b"gb18030"].contains(&&c[..])
        || [&b"iso-8859-"[..], b"windows-125", b"euc-", b"koi8-"].iter().any(|p| c.starts_with(p))
}

/// What stands before the parameters of a Content-Type.
pub fn media_type(content_type: &[u8]) -> &[u8] {
    trim_blank(content_type.split(|b| *b == b';').next().unwrap_or(b""))
}

/// The charset parameter of a Content-Type, if there is one.
pub fn charset(content_type: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
    // PHP ends the media type at a blank or comma, others do not. Some strip
    // control characters.
    let media = media_type(content_type);
    if media.is_empty() || !media.iter().all(|b| is_token(*b) || *b == b'/') {
        return Err("ambiguous Content-Type");
    }
    let p = params(content_type).filter(|p| !p.doubtful).ok_or("bad Content-Type")?;
    let mut all = p.list.into_iter().filter(|p| p.0 == b"charset").map(|p| p.1);
    let first = all.next();
    if all.next().is_some() { Err("more than one charset") } else { Ok(first) }
}

pub fn multipart(body: &[u8], content_type: &[u8], max_parts: usize) -> Result<Multipart, &'static str> {
    let b = boundary(content_type)?;
    let delim = [b"--", &b[..]].concat();
    let mut m = Multipart::default();
    let mut lines = Lines { s: body, i: 0 };
    let mut part: Option<Part> = None;
    let mut closed = false;
    let mut started = false;
    let mut delimiters = 0;
    while let Some((line, nl)) = lines.next() {
        if let Some(last) = line.strip_prefix(&delim[..]).and_then(delimiter_end) {
            delimiters += 1;
            // Some applications accept a bare LF here, others read on.
            m.strict_error |= nl == 1;
            if let Some(Part { name, file, mut data, size, newline }) = part.take() {
                // The last newline belongs to the delimiter.
                let size = size - newline;
                data.truncate(size);
                match file {
                    Some(f) => {
                        // Django and others take a part with an empty file name
                        // for a field. Browsers send one, without content, for a
                        // file input that was left empty.
                        if f.is_empty() && !data.is_empty() {
                            m.fields.push((name.clone(), data));
                        }
                        m.files.push((name, f, size));
                    }
                    None => m.fields.push((name, data)),
                }
            }
            if closed {
                m.strict_error = true;
            }
            started = true;
            if m.fields.len() + m.files.len() > max_parts {
                return Err("multipart: too many parts");
            }
            if last {
                closed = true;
                continue;
            }
            // Part headers
            let mut raw: Vec<Vec<u8>> = Vec::new();
            loop {
                let Some((h, n)) = lines.next() else { return Err("multipart: part headers not finished") };
                if n == 1 {
                    m.strict_error = true; // bare LF
                }
                if h.is_empty() {
                    break;
                }
                // To some parsers a bare CR ends the line.
                m.strict_error |= h.contains(&b'\r') || h.contains(&0);
                if h[0] == b' ' || h[0] == b'\t' {
                    m.strict_error = true; // folded header
                    match raw.last_mut() {
                        Some(last) => last.extend_from_slice(h),
                        None => return Err("multipart: bad header folding"),
                    }
                } else {
                    raw.push(h.to_vec());
                }
                if raw.len() > 32 {
                    return Err("multipart: too many part headers");
                }
            }
            let mut name = Vec::new();
            let mut file = None;
            let mut seen = false;
            for h in &raw {
                let Some(c) = h.iter().position(|b| *b == b':') else { return Err("multipart: bad part header") };
                // Applications ignore, trim or refuse a name with a blank in it.
                m.strict_error |= c == 0 || !h[..c].iter().all(|b| is_token(*b));
                let header = trim(&h[..c], true, true).to_ascii_lowercase();
                if header == b"content-transfer-encoding" {
                    let v = trim_blank(&h[c + 1..]).to_ascii_lowercase();
                    m.strict_error |= !matches!(&v[..], b"7bit" | b"8bit" | b"binary");
                } else if header == b"content-type" {
                    let v = trim_blank(&h[c + 1..]);
                    m.strict_error |= v.get(..10).is_some_and(|v| v.eq_ignore_ascii_case(b"multipart/"))
                        || !charset(v).is_ok_and(|c| c.is_none_or(|c| ascii_based(&c)));
                } else if header == b"content-disposition" {
                    if seen {
                        return Err("multipart: repeated Content-Disposition");
                    }
                    seen = true;
                    let value = trim_blank(&h[c + 1..]);
                    let kind = value.split(|b| *b == b';').next().unwrap_or(b"");
                    m.strict_error |= !trim_blank(kind).eq_ignore_ascii_case(b"form-data");
                    let mut names = 0;
                    let p = disposition(value).ok_or("multipart: bad Content-Disposition")?;
                    m.strict_error |= p.doubtful || p.loose;
                    for (k, v) in p.list {
                        match k.as_slice() {
                            b"name" => {
                                names += 1;
                                name = v;
                            }
                            b"filename" if file.is_none() => file = Some(v),
                            b"filename*" => {
                                m.strict_error = true;
                                file.get_or_insert(v);
                            }
                            b"filename" => return Err("multipart: repeated filename"),
                            _ => {}
                        }
                    }
                    if names > 1 {
                        return Err("multipart: repeated name");
                    }
                }
            }
            if !seen {
                m.strict_error = true;
            }
            m.part_headers.extend(raw.into_iter().map(|h| (name.clone(), h)));
            part = Some(Part { name, file, data: Vec::new(), size: 0, newline: 0 });
        } else {
            match &mut part {
                Some(p) => {
                    p.size += line.len() + nl;
                    p.newline = nl;
                    // Of an uploaded file only the size is reported.
                    if p.file.as_ref().is_none_or(Vec::is_empty) {
                        p.data.extend_from_slice(line);
                        p.data.extend_from_slice([&b""[..], b"\n", b"\r\n"][nl]);
                    }
                }
                None if !trim(line, true, true).is_empty() => m.strict_error = true, // data outside parts
                None => {}
            }
        }
    }
    // Django splits wherever the delimiter appears, others after a bare CR or
    // with text behind it. So it may appear only where this parser used it.
    if occurrences(body, &delim) != delimiters {
        m.unmatched_boundary = true;
        m.strict_error = true;
    }
    if !started {
        return Err("multipart: boundary never used");
    }
    if !closed {
        return Err("multipart: final boundary missing");
    }
    Ok(m)
}

/// What follows the boundary on a delimiter line: Some(true) after the last
/// part, None if this is not a delimiter line. Only blanks may pad it.
fn delimiter_end(rest: &[u8]) -> Option<bool> {
    let end = rest.iter().rposition(|b| *b != b' ' && *b != b'\t').map_or(0, |n| n + 1);
    match &rest[..end] {
        b"" => Some(false),
        b"--" => Some(true),
        _ => None,
    }
}

fn occurrences(mut s: &[u8], what: &[u8]) -> usize {
    let mut n = 0;
    while let Some(i) = find(s, what) {
        n += 1;
        s = &s[i + what.len()..];
    }
    n
}

/// A part of a multipart body that is being read.
struct Part {
    name: Vec<u8>,
    file: Option<Vec<u8>>,
    data: Vec<u8>,
    size: usize,
    /// Length of the last newline.
    newline: usize,
}

/// Each line, and the length of the newline after it.
struct Lines<'a> { s: &'a [u8], i: usize }
impl<'a> Lines<'a> {
    fn next(&mut self) -> Option<(&'a [u8], usize)> {
        if self.i >= self.s.len() {
            return None;
        }
        let rest = &self.s[self.i..];
        match memchr::memchr(b'\n', rest) {
            None => {
                self.i = self.s.len();
                Some((rest, 0))
            }
            Some(n) => {
                self.i += n + 1;
                if n > 0 && rest[n - 1] == b'\r' { Some((&rest[..n - 1], 2)) } else { Some((&rest[..n], 1)) }
            }
        }
    }
}

/// Average length a flattened JSON name may have when a body uses every value
/// it is allowed.
const NAME_BYTES_PER_ITEM: usize = 256;
/// Total length of names that is fine for any body, however short.
const FREE_NAME_BYTES: usize = 65_536;

/// Flattens JSON. Written by hand because ordinary parsers drop duplicate keys,
/// and the application might use the value that was dropped.
pub fn json(s: &[u8], max_depth: usize, max_items: usize) -> Result<Vec<Pair>, &'static str> {
    let mut p = Json { s, i: 0, out: Vec::new(), names: 0, max_depth, max_items };
    p.ws();
    if p.i == s.len() {
        return Ok(vec![]);
    }
    p.value(&mut b"json".to_vec(), 0)?;
    p.ws();
    if p.i != s.len() {
        return Err("json: data after the document");
    }
    Ok(p.out)
}

struct Json<'a> { s: &'a [u8], i: usize, out: Vec<Pair>, names: usize, max_depth: usize, max_items: usize }
impl Json<'_> {
    fn ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }
    fn push(&mut self, path: &[u8], v: Vec<u8>) -> Result<(), &'static str> {
        if self.out.len() >= self.max_items {
            return Err("json: too many values");
        }
        // Each value repeats the names of everything around it, so a short body
        // could otherwise turn into gigabytes of names to inspect.
        self.names += path.len();
        let by_count = self.max_items.saturating_mul(NAME_BYTES_PER_ITEM).max(FREE_NAME_BYTES);
        if self.names > by_count.min(FREE_NAME_BYTES + 4 * self.s.len()) {
            return Err("json: names are too long");
        }
        self.out.push((path.to_vec(), v));
        Ok(())
    }
    fn value(&mut self, path: &mut Vec<u8>, depth: usize) -> Result<(), &'static str> {
        if depth > self.max_depth {
            return Err("json: nested too deeply");
        }
        self.ws();
        match self.s.get(self.i) {
            Some(b'{') => {
                self.i += 1;
                self.ws();
                if self.s.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(());
                }
                loop {
                    self.ws();
                    let key = self.string()?;
                    self.ws();
                    if self.s.get(self.i) != Some(&b':') {
                        return Err("json: expected ':'");
                    }
                    self.i += 1;
                    let n = path.len();
                    path.push(b'.');
                    path.extend_from_slice(&key);
                    self.value(path, depth + 1)?;
                    path.truncate(n);
                    self.ws();
                    self.i += 1;
                    match self.s.get(self.i - 1) {
                        Some(b',') => {}
                        Some(b'}') => return Ok(()),
                        _ => return Err("json: expected ',' or '}'"),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                self.ws();
                if self.s.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(());
                }
                // The array's own name, so rules anchored at the end of a name see it.
                self.push(path, vec![])?;
                let n = path.len();
                for k in 0usize.. {
                    path.extend_from_slice(format!(".array_{k}").as_bytes());
                    self.value(path, depth + 1)?;
                    path.truncate(n);
                    self.ws();
                    self.i += 1;
                    match self.s.get(self.i - 1) {
                        Some(b',') => {}
                        Some(b']') => return Ok(()),
                        _ => return Err("json: expected ',' or ']'"),
                    }
                }
                Ok(())
            }
            Some(b'"') => {
                let v = self.string()?;
                self.push(path, v)
            }
            Some(_) => {
                let start = self.i;
                while self.s.get(self.i).is_some_and(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b)) {
                    self.i += 1;
                }
                let v = &self.s[start..self.i];
                if !(is_number(v) || v == b"true" || v == b"false" || v == b"null") {
                    return Err("json: bad value");
                }
                self.push(path, v.to_vec())
            }
            None => Err("json: ends too early"),
        }
    }
    fn hex4(&mut self) -> Result<u32, &'static str> {
        let h = self.s.get(self.i..self.i + 4).and_then(|h| std::str::from_utf8(h).ok())
            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit())).ok_or("json: bad \\u")?;
        self.i += 4;
        Ok(u32::from_str_radix(h, 16).unwrap_or(0))
    }
    fn string(&mut self) -> Result<Vec<u8>, &'static str> {
        if self.s.get(self.i) != Some(&b'"') {
            return Err("json: expected a string");
        }
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let b = *self.s.get(self.i).ok_or("json: unterminated string")?;
            self.i += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.s.get(self.i).ok_or("json: unterminated string")?;
                    self.i += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(10),
                        b'r' => out.push(13),
                        b't' => out.push(9),
                        b'u' => {
                            let mut c = self.hex4()?;
                            if (0xd800..0xdc00).contains(&c) && self.s.get(self.i..self.i + 2) == Some(b"\\u") {
                                let after_first = self.i;
                                self.i += 2;
                                let low = self.hex4()?;
                                if (0xdc00..0xe000).contains(&low) {
                                    c = 0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00);
                                } else {
                                    // Not a pair: the second escape stands for itself.
                                    self.i = after_first;
                                }
                            }
                            let ch = char::from_u32(c).unwrap_or('\u{fffd}');
                            out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                        }
                        _ => return Err("json: bad escape"),
                    }
                }
                0..=0x1f => return Err("json: control character in string"),
                _ => out.push(b),
            }
        }
    }
}

/// The number grammar of RFC 8259, without `01`, `1.`, `.5`, `-inf` and `nan`.
fn is_number(v: &[u8]) -> bool {
    let digits = |s: &[u8]| s.iter().take_while(|b| b.is_ascii_digit()).count();
    let mut s = v.strip_prefix(b"-").unwrap_or(v);
    let n = digits(s);
    if n == 0 || (n > 1 && s[0] == b'0') {
        return false;
    }
    s = &s[n..];
    if let Some(r) = s.strip_prefix(b".") {
        let n = digits(r);
        if n == 0 {
            return false;
        }
        s = &r[n..];
    }
    if let [b'e' | b'E', r @ ..] = s {
        let r = r.strip_prefix(b"+").or_else(|| r.strip_prefix(b"-")).unwrap_or(r);
        return !r.is_empty() && digits(r) == r.len();
    }
    s.is_empty()
}

/// Text and attribute values of an XML document. Entities other than the five
/// predefined ones and character references are refused, so nothing expands.
pub fn xml(s: &[u8], max_depth: usize, max_items: usize) -> Result<(Vec<u8>, Vec<Vec<u8>>), &'static str> {
    let (mut text, mut attrs) = (Vec::new(), Vec::new());
    let mut stack: Vec<&[u8]> = Vec::new();
    let (mut i, mut root) = (0, false);
    while i < s.len() {
        if s[i] != b'<' {
            let end = s[i..].iter().position(|b| *b == b'<').map_or(s.len(), |n| i + n);
            if !stack.is_empty() {
                unescape(&s[i..end], &mut text)?;
            } else if s[i..end].iter().any(|b| !b.is_ascii_whitespace() && !b"\xef\xbb\xbf".contains(b)) {
                return Err("xml: text outside the root element");
            }
            i = end;
        } else if s[i..].starts_with(b"<!--") {
            i += 4 + find(&s[i + 4..], b"-->").ok_or("xml: unterminated comment")? + 3;
        } else if s[i..].starts_with(b"<![CDATA[") {
            let n = find(&s[i + 9..], b"]]>").ok_or("xml: unterminated CDATA")?;
            text.extend_from_slice(&s[i + 9..i + 9 + n]);
            i += 9 + n + 3;
        } else if s[i..].starts_with(b"<?") {
            let n = find(&s[i + 2..], b"?>").ok_or("xml: unterminated instruction")?;
            xml_encoding(&s[i + 2..i + 2 + n])?;
            i += 2 + n + 2;
        } else if s[i..].starts_with(b"<!") {
            return Err("xml: document type declarations are not accepted");
        } else if s[i..].starts_with(b"</") {
            let n = s[i..].iter().position(|b| *b == b'>').ok_or("xml: unterminated tag")?;
            if stack.pop() != Some(trim(&s[i + 2..i + n], false, true)) {
                return Err("xml: tags do not match");
            }
            i += n + 1;
        } else {
            let start = i + 1;
            i = start;
            while s.get(i).is_some_and(|b| !b.is_ascii_whitespace() && !b"/>".contains(b)) {
                i += 1;
            }
            let name = &s[start..i];
            if name.is_empty() || (stack.is_empty() && root) {
                return Err("xml: bad element");
            }
            root = true;
            loop {
                while s.get(i).is_some_and(u8::is_ascii_whitespace) {
                    i += 1;
                }
                match s.get(i) {
                    Some(b'>') => {
                        stack.push(name);
                        if stack.len() > max_depth {
                            return Err("xml: nested too deeply");
                        }
                        i += 1;
                        break;
                    }
                    Some(b'/') if s.get(i + 1) == Some(&b'>') => {
                        i += 2;
                        break;
                    }
                    Some(_) => {
                        let eq = i + s[i..].iter().position(|b| *b == b'=' || *b == b'>').ok_or("xml: bad attribute")?;
                        if s[eq] != b'=' {
                            return Err("xml: bad attribute");
                        }
                        i = eq + 1;
                        while s.get(i).is_some_and(u8::is_ascii_whitespace) {
                            i += 1;
                        }
                        let q = *s.get(i).filter(|b| **b == b'"' || **b == b'\'').ok_or("xml: unquoted attribute")?;
                        let n = s[i + 1..].iter().position(|b| *b == q).ok_or("xml: unterminated attribute")?;
                        let mut v = Vec::new();
                        unescape(&s[i + 1..i + 1 + n], &mut v)?;
                        if attrs.len() >= max_items {
                            return Err("xml: too many attributes");
                        }
                        attrs.push(v);
                        i += n + 2;
                    }
                    None => return Err("xml: unterminated tag"),
                }
            }
        }
    }
    if !stack.is_empty() || !root {
        return Err("xml: document is not complete");
    }
    Ok((text, attrs))
}

/// Refuses `<?xml encoding="utf-7"?>` and the like.
fn xml_encoding(s: &[u8]) -> Result<(), &'static str> {
    let lower = s.to_ascii_lowercase();
    if !lower.starts_with(b"xml") || !lower.get(3).is_some_and(u8::is_ascii_whitespace) {
        return Ok(()); // another processing instruction
    }
    let Some(i) = find(&lower, b"encoding") else { return Ok(()) };
    let v = trim(&lower[i + 8..], true, true).strip_prefix(b"=").map(|v| trim(v, true, true));
    let name = v.and_then(|v| {
        let q = *v.first().filter(|q| b"\"'".contains(q))?;
        v[1..].split(|b| *b == q).next()
    });
    if name.is_some_and(ascii_based) { Ok(()) } else { Err("xml: encoding is not supported") }
}

fn unescape(s: &[u8], out: &mut Vec<u8>) -> Result<(), &'static str> {
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'&' {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let n = s[i..].iter().take(12).position(|b| *b == b';').ok_or("xml: bad entity")?;
        let name = &s[i + 1..i + n];
        match name {
            b"lt" => out.push(b'<'),
            b"gt" => out.push(b'>'),
            b"amp" => out.push(b'&'),
            b"quot" => out.push(b'"'),
            b"apos" => out.push(b'\''),
            _ => {
                let t = std::str::from_utf8(name).ok().and_then(|t| t.strip_prefix('#')).ok_or("xml: undefined entity")?;
                let code = match t.strip_prefix('x') {
                    Some(h) => u32::from_str_radix(h, 16),
                    None => t.parse(),
                };
                let c = code.ok().and_then(char::from_u32).ok_or("xml: bad character reference")?;
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
        }
        i += n + 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_keeps_duplicate_keys_and_rejects_nonsense() {
        let got = json(br#"{"a":1,"a":"\u003cb>","c":[true,{"d":null}]}"#, 9, 99).unwrap();
        let got: Vec<_> = got.iter().map(|(k, v)| format!("{}={}", String::from_utf8_lossy(k), String::from_utf8_lossy(v))).collect();
        assert_eq!(got, ["json.a=1", "json.a=<b>", "json.c=", "json.c.array_0=true", "json.c.array_1.d=null"]);
        for bad in [&b"{"[..], b"{\"a\":1}x", b"[1,]", b"{'a':1}", b"[nan]", b"[\"a\nb\"]", &b"[".repeat(5000)] {
            assert!(json(bad, 64, 99).is_err(), "{}", String::from_utf8_lossy(&bad[..bad.len().min(20)]));
        }
    }

    #[test]
    fn json_lone_surrogate_does_not_swallow_the_next_escape() {
        for (raw, want) in [
            (r#"{"q":"\ud800\u003cscript\u003e"}"#, "\u{fffd}<script>"),
            (r#"{"q":"\ud800\ud83d\ude00"}"#, "\u{fffd}\u{1f600}"),
            (r#"{"q":"\udc00\ud800x"}"#, "\u{fffd}\u{fffd}x"),
        ] {
            assert_eq!(String::from_utf8_lossy(&json(raw.as_bytes(), 9, 9).unwrap()[0].1), want, "{raw}");
        }
    }

    #[test]
    fn multipart_spaces_around_parameters() {
        for d in ["filename= \"a.php\"", "filename =\"a.php\"", "filename=\t\"a.php\" ", "filename= a.php"] {
            let b = format!("--x\r\nContent-Disposition: form-data; name= \"f\"; {d}\r\n\r\n1\r\n--x--\r\n");
            let m = multipart(b.as_bytes(), b"multipart/form-data; boundary=x", 99).unwrap();
            assert_eq!(m.files, [(b"f".to_vec(), b"a.php".to_vec(), 1)], "{d}");
        }
    }

    #[test]
    fn multipart_basics_and_evasions() {
        let ct = b"multipart/form-data; boundary=x";
        let ok = b"--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n2\r\n--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"s.php\"\r\n\r\n<?\r\n--x--\r\n";
        let m = multipart(ok, ct, 99).unwrap();
        assert_eq!(m.fields, [(b"a".to_vec(), b"1\r\n2".to_vec())]);
        assert_eq!(m.files, [(b"f".to_vec(), b"s.php".to_vec(), 2)]);
        assert!(!m.strict_error);
        assert!(multipart(b"--x\r\nContent-Disposition: form-data; name=a\r\n\r\n1", ct, 99).is_err());
        assert!(multipart(ok, b"multipart/form-data; boundary=x; boundary=y", 99).is_err());
        assert!(multipart(b"--x\r\nContent-Disposition: form-data; name=\"a\"; name=\"b\"\r\n\r\n1\r\n--x--\r\n", ct, 99).is_err());
    }

    #[test]
    fn xml_values_and_refused_entities() {
        let (t, a) = xml(b"<?xml version='1.0'?><r k=\"&lt;x\"><b>1</b><![CDATA[<i>]]>&#65;</r>", 9, 9).unwrap();
        assert_eq!((t.as_slice(), a), (&b"1<i>A"[..], vec![b"<x".to_vec()]));
        for bad in [&b"<!DOCTYPE r [<!ENTITY e 'x'>]><r>&e;</r>"[..], b"<r>&e;</r>", b"<a><b></a></b>", b"<r", b"x"] {
            assert!(xml(bad, 9, 9).is_err());
        }
    }

    /// Every value repeats the names of all objects around it.
    #[test]
    fn json_names_cannot_outgrow_the_body() {
        let doc = |name: usize, n: usize| format!("{{\"{}\":[{}1]}}", "a".repeat(name), "1,".repeat(n - 1)).into_bytes();
        assert!(json(&doc(120_000, 900), 64, 1000).is_err());
        assert!(json(&doc(1_000, 900), 64, 1000).is_err());
        assert!(json(&doc(230, 900), 64, 1000).is_err(), "2 kB must not become 200 kB");
        assert!(json(&doc(60, 900), 64, 1000).is_ok());
        assert!(json(&doc(20_000, 2), 64, 1000).is_ok());
        assert!(json(&doc(60, 900), 64, usize::MAX).is_ok());
    }

    const CT: &[u8] = b"multipart/form-data; boundary=x";
    fn part(disposition: &str, content: &str) -> String {
        format!("--x\r\nContent-Disposition: {disposition}\r\n\r\n{content}\r\n")
    }
    /// The rules see the text as a field, or the body counts as malformed.
    fn noticed(body: &str, ct: &[u8]) -> bool {
        multipart(body.as_bytes(), ct, 99).map_or(true, |m| m.strict_error || m.fields.iter().any(|f| f.1 == b"PAYLOAD"))
    }

    /// Applications find a field where this parser saw a file, or another name.
    /// Seen with Werkzeug, Django, PHP or Busboy.
    #[test]
    fn multipart_that_applications_read_differently_is_noticed() {
        let file = "form-data; name=\"f\"; filename=\"a.txt\"";
        let field = "\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nPAYLOAD";
        for d in [
            "form-data; name=\"q\"; filename=\"\"",
            "form-data; name=\"q\"; a=\"\r\"; filename=\"b\"",
            "form-data; name=\"q\"; ; filename=\"b\"",
            "form-data; name=\"q\"; a; filename=\"b\"",
            "form-data; name=\"q\"; a=1\"; filename=\"b\"; c=\"; d=\"",
            "form-data; name=\"q\"; a='; filename=\"b\"; c='",
            "form-data; name=\"q\"; a=\"\\\"\"; filename=\"b\"; c=\"\\\"\"",
            "form-data; name=\"q\"; filename=\"b.\\p\\h\\p\"",
            "form-data; name=\"q\"; filename=\"b\"; filename*0=\"c.\"; filename*1=\"php\"",
            "form-data; name=\"q\"; filename=\"b\"; name*=utf-8''r",
            "form-data; name=\"q\"; filename=b; filename*=utf-8''b.php",
            "form-data; name=\"q\"; filename=\"=?utf-8?B?Yi5waHA=?=\"",
            "form-dataX; name=\"q\"; filename=\"b\"",
            // What looks like the pair of .NET must not hide an earlier doubt.
            "form-data; name=\"q\"; a='; filename=b; filename*=utf-8''b",
            "form-data; name=\"q\"; a=\"\\\"\"; filename=\"b\"; filename*=utf-8''b",
            "form-data; name=\"q\"; filename=\"b%41\"; filename*=utf-8''bA",
            "form-data; name=\"q\"; filename=b\x0b",
        ] {
            assert!(noticed(&(part(d, "PAYLOAD") + "--x--\r\n"), CT), "{d}");
        }
        for content in [format!("z\r--x{field}"), format!("z\r\n--xzz{field}"), format!("z--x{field}"), format!("z\r\n--x\x0b{field}"), format!("z\n--x\n{}", &field[2..])] {
            assert!(noticed(&(part(file, &content) + "--x--\r\n"), CT), "{content:?}");
        }
        for h in ["Content-Transfer-Encoding: base64", "Content-Type: multipart/mixed; boundary=y", "Content-Type: text/plain; charset=utf-7", "Content-Type: \x0bmultipart/mixed; boundary=y", "A: --x", "Content-Type : a/b"] {
            assert!(noticed(&(part(&format!("{file}\r\n{h}"), "PAYLOAD!") + "--x--\r\n"), CT), "{h}");
        }
    }

    #[test]
    fn content_types_with_two_readings_of_the_boundary_are_refused() {
        for (p, b) in [
            ("boundary=abc", "abc"), ("boundary=abc;", "abc"), ("Boundary=\"abc\"", "abc"), ("boundary=\"a b,c\"", "a b,c"),
            ("charset=utf-8; boundary=----WebKitFormBoundaryAbC1", "----WebKitFormBoundaryAbC1"),
            ("boundary=----=_Part_1_2.3", "----=_Part_1_2.3"), ("boundary=abc; charset=utf-8", "abc"),
        ] {
            assert_eq!(boundary(format!("multipart/form-data; {p}").as_bytes()).as_deref(), Ok(b.as_bytes()), "{p}");
        }
        for p in [
            "boundary= \"abc\"", "boundary =abc", "boundary=a,b", "boundary=a b", "boundary=\"a\\\\b\"", "boundary=\"abc\"d", "boundary=\"abc ",
            "boundary=\"abc \"", "boundary=", "boundary=a; boundary=b", "boundary=a; boundary*=utf-8''b", "xboundary=a; boundary=b",
            "a=\"boundary=b\"; boundary=c", "a=\"boundary=xZ\"; boundary=x", "a=\"; boundary=xZ\"; boundary=x", "a=\"; boundary=x y\"; boundary=x",
            "boundary=x'y; filename=a; filename*=utf-8''a", "; boundary=a", "a; boundary=b",
        ] {
            assert!(boundary(format!("multipart/form-data; {p}").as_bytes()).is_err(), "{p}");
        }
        assert!(boundary(b"multipart/form-data, text/plain; boundary=a").is_err());
    }

    /// What browsers, curl, Python requests, .NET and Java send.
    #[test]
    fn ordinary_uploads_are_well_formed() {
        for (body, files, fields) in [
            (part("form-data; name=\"f\"; filename=\"\"\r\nContent-Type: application/octet-stream", ""), 1, 0),
            (part("form-data; name=\"f\"; filename=\"b\u{e1}o c\u{e1}o; m\u{1edb}i.pdf\"\r\nContent-Type: application/pdf", "--y\n\r-- x"), 1, 0),
            (part("form-data; name=f; filename=a.txt; filename*=utf-8''a.txt", "1"), 1, 0),
            (part("form-data; name=f; filename=\"my file (1).txt\"; filename*=utf-8''my%20file%20%281%29.txt", "1"), 1, 0),
            (part("form-data; name=\"a[]\"", "it's; \\ \"x\"") + &part("form-data; name=\"b\"\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit", "\u{1edb}"), 0, 2),
        ] {
            let m = multipart((body.clone() + "--x--").as_bytes(), CT, 99).unwrap();
            assert!(!m.strict_error && !m.unmatched_boundary, "{body}");
            assert_eq!((m.files.len(), m.fields.len()), (files, fields), "{body}");
        }
    }

    #[test]
    fn json_numbers_follow_the_standard() {
        for ok in ["0", "-0", "10", "1.5", "-1e5", "1E+05", "0.1e-1"] {
            assert!(json(ok.as_bytes(), 9, 9).is_ok(), "{ok}");
        }
        for bad in ["01", "1.", ".5", "-.5", "-inf", "-nan", "1e", "1e+", "+1", "-", "1.e1", "0x1", "-infinity"] {
            assert!(json(bad.as_bytes(), 9, 9).is_err(), "{bad}");
        }
    }

    #[test]
    fn xml_in_an_encoding_the_rules_cannot_read_is_refused() {
        for ok in ["", " encoding='UTF-8'", " encoding = \"iso-8859-1\" standalone='yes'"] {
            assert!(xml(format!("<?xml version='1.0'{ok}?><a/>").as_bytes(), 9, 9).is_ok(), "{ok}");
        }
        for bad in [" encoding='UTF-7'", " encoding='ibm037'", " encoding=utf-8", " ENCODING=\"utf-16\""] {
            assert!(xml(format!("<?xml version='1.0'{bad}?><a/>").as_bytes(), 9, 9).is_err(), "{bad}");
        }
    }
}
