//! Request body parsers. They flatten a body into name/value pairs and report
//! malformed input, because a body the engine and the application read
//! differently is a way around the rules.

use crate::transform::{find, trim, url_decode};

pub type Pair = (Vec<u8>, Vec<u8>);

pub fn urlencoded(s: &[u8]) -> impl Iterator<Item = Pair> + '_ {
    s.split(|b| *b == b'&').filter(|p| !p.is_empty()).map(|p| {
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

pub fn boundary(content_type: &[u8]) -> Result<Vec<u8>, &'static str> {
    let lower = content_type.to_ascii_lowercase();
    let at = find(&lower, b"boundary=").ok_or("multipart: no boundary")?;
    if find(&lower[at + 9..], b"boundary=").is_some() {
        return Err("multipart: more than one boundary");
    }
    let v = &content_type[at + 9..];
    let b = if v.first() == Some(&b'"') {
        let end = v[1..].iter().position(|b| *b == b'"').ok_or("multipart: unterminated boundary quote")?;
        &v[1..1 + end]
    } else {
        trim(&v[..v.iter().position(|b| *b == b';' || *b == b',').unwrap_or(v.len())], true, true)
    };
    if b.is_empty() || b.len() > 70 {
        return Err("multipart: bad boundary length");
    }
    Ok(b.to_vec())
}

/// Parameters of a Content-Disposition value: `; name="x"; filename=y`.
fn params(s: &[u8]) -> Option<Vec<Pair>> {
    let (mut out, mut i) = (Vec::new(), s.iter().position(|b| *b == b';').unwrap_or(s.len()));
    while i < s.len() {
        i += 1; // the semicolon
        while s.get(i).is_some_and(|b| *b == b' ' || *b == b'\t') {
            i += 1;
        }
        if i >= s.len() {
            break;
        }
        let eq = i + s[i..].iter().position(|b| *b == b'=')?;
        let name = trim(&s[i..eq], true, true).to_ascii_lowercase();
        i = eq + 1;
        // Not allowed by the grammar, but PHP and others skip it.
        while s.get(i).is_some_and(|b| *b == b' ' || *b == b'\t') {
            i += 1;
        }
        let mut value = Vec::new();
        if s.get(i) == Some(&b'"') {
            i += 1;
            loop {
                match *s.get(i)? {
                    b'"' => break,
                    b'\\' if matches!(s.get(i + 1), Some(b'"' | b'\\')) => {
                        value.push(s[i + 1]);
                        i += 2;
                    }
                    b => {
                        value.push(b);
                        i += 1;
                    }
                }
            }
            i += 1;
        } else {
            while s.get(i).is_some_and(|b| *b != b';') {
                value.push(s[i]);
                i += 1;
            }
            value = trim(&value, true, true).to_vec();
        }
        out.push((name, value));
        while s.get(i).is_some_and(|b| *b == b' ' || *b == b'\t') {
            i += 1;
        }
        if s.get(i).is_some_and(|b| *b != b';') {
            return None;
        }
    }
    Some(out)
}

pub fn multipart(body: &[u8], content_type: &[u8]) -> Result<Multipart, &'static str> {
    let b = boundary(content_type)?;
    let delim = [b"--", &b[..]].concat();
    let mut m = Multipart::default();
    let mut lines = Lines { s: body, i: 0 };
    // Name, file name if any, content
    #[allow(clippy::type_complexity)]
    let mut part: Option<(Vec<u8>, Option<Vec<u8>>, Vec<u8>)> = None;
    let mut closed = false;
    let mut started = false;
    while let Some((line, nl)) = lines.next() {
        if line.starts_with(&delim) && matches!(trim(&line[delim.len()..], false, true), b"" | b"--") {
            if let Some((name, file, mut data)) = part.take() {
                strip_newline(&mut data);
                match file {
                    Some(f) => m.files.push((name, f, data.len())),
                    None => m.fields.push((name, data)),
                }
            }
            if closed {
                m.strict_error = true;
            }
            started = true;
            if trim(&line[delim.len()..], false, true) == b"--" {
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
                if trim(&h[..c], true, true).eq_ignore_ascii_case(b"content-disposition") {
                    if seen {
                        return Err("multipart: repeated Content-Disposition");
                    }
                    seen = true;
                    let value = trim(&h[c + 1..], true, true);
                    if !value.get(..9).is_some_and(|v| v.eq_ignore_ascii_case(b"form-data")) {
                        m.strict_error = true;
                    }
                    let mut names = 0;
                    for (k, v) in params(value).ok_or("multipart: bad Content-Disposition")? {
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
            part = Some((name, file, Vec::new()));
        } else {
            if line.starts_with(b"--") && started && part.is_some() && line.len() > 2 && line.starts_with(&delim) {
                m.unmatched_boundary = true;
            }
            match &mut part {
                Some((_, _, data)) => {
                    data.extend_from_slice(line);
                    data.extend_from_slice(if nl == 2 { b"\r\n" } else if nl == 1 { b"\n" } else { b"" });
                }
                None if !trim(line, true, true).is_empty() => m.strict_error = true, // data outside parts
                None => {}
            }
        }
    }
    if !started {
        return Err("multipart: boundary never used");
    }
    if !closed {
        return Err("multipart: final boundary missing");
    }
    Ok(m)
}

fn strip_newline(d: &mut Vec<u8>) {
    if d.ends_with(b"\r\n") {
        d.truncate(d.len() - 2);
    } else if d.ends_with(b"\n") {
        d.pop();
    }
}

struct Lines<'a> { s: &'a [u8], i: usize }
impl<'a> Lines<'a> {
    fn next(&mut self) -> Option<(&'a [u8], usize)> {
        if self.i >= self.s.len() {
            return None;
        }
        let rest = &self.s[self.i..];
        match rest.iter().position(|b| *b == b'\n') {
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
        let by_count = (self.max_items * NAME_BYTES_PER_ITEM).max(FREE_NAME_BYTES);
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
                let number = std::str::from_utf8(v).ok()
                    .is_some_and(|t| t.starts_with(|c: char| c == '-' || c.is_ascii_digit()) && t.parse::<f64>().is_ok());
                if !(number || v == b"true" || v == b"false" || v == b"null") {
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
            i += 2 + find(&s[i + 2..], b"?>").ok_or("xml: unterminated instruction")? + 2;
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
            let m = multipart(b.as_bytes(), b"multipart/form-data; boundary=x").unwrap();
            assert_eq!(m.files, [(b"f".to_vec(), b"a.php".to_vec(), 1)], "{d}");
        }
    }

    #[test]
    fn multipart_basics_and_evasions() {
        let ct = b"multipart/form-data; boundary=x";
        let ok = b"--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n2\r\n--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"s.php\"\r\n\r\n<?\r\n--x--\r\n";
        let m = multipart(ok, ct).unwrap();
        assert_eq!(m.fields, [(b"a".to_vec(), b"1\r\n2".to_vec())]);
        assert_eq!(m.files, [(b"f".to_vec(), b"s.php".to_vec(), 2)]);
        assert!(!m.strict_error);
        assert!(multipart(b"--x\r\nContent-Disposition: form-data; name=a\r\n\r\n1", ct).is_err());
        assert!(multipart(ok, b"multipart/form-data; boundary=x; boundary=y").is_err());
        assert!(multipart(b"--x\r\nContent-Disposition: form-data; name=\"a\"; name=\"b\"\r\n\r\n1\r\n--x--\r\n", ct).is_err());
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
    }
}
