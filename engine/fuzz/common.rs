use std::rc::Rc;
use tripfuse::seclang::{Mode, RuleSet};
use tripfuse::tx::Tx;

type Hits = Vec<(u32, Vec<u8>, Vec<u8>, Vec<u8>)>;

/// Request line, headers, an empty line, body. Broken ones are cut up all the same.
fn hits(rules: &Rc<RuleSet>, text: &[u8]) -> Hits {
    let mut rest = text;
    let mut line = || {
        let i = rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
        let l = &rest[..i];
        rest = rest.get(i + 1..).unwrap_or(b"");
        l.strip_suffix(b"\r").unwrap_or(l)
    };
    let first = line();
    let words: Vec<&[u8]> = first.splitn(3, |b| *b == b' ').collect();
    let mut t = Tx::new(rules.clone(), Some(Mode::Detect));
    t.connection(b"192.0.2.1", 1024, 80, b"x");
    t.request_line(words[0], words.get(1).unwrap_or(&&b"/"[..]), words.get(2).unwrap_or(&&b"HTTP/1.1"[..]), first);
    loop {
        let l = line();
        if l.is_empty() {
            break;
        }
        let i = l.iter().position(|b| *b == b':').unwrap_or(l.len());
        t.request_header(&l[..i], l.get(i + 1..).unwrap_or(b"").trim_ascii());
    }
    t.run(1);
    t.request_body(rest, false);
    t.run(2);
    t.response_status(200, b"HTTP/1.1");
    t.response_header(b"Content-Type", b"text/html");
    t.run(3);
    t.response_body(rest, false);
    t.run(4);
    t.run(5);
    t.hits.iter().map(|h| (h.rule, h.data.clone(), h.var.clone(), h.msg.clone())).collect()
}

/// The prefilter may save work, but not change what is found.
pub fn same(fast: &Rc<RuleSet>, slow: &Rc<RuleSet>, request: &[u8]) {
    assert_eq!(hits(fast, request), hits(slow, request));
}
