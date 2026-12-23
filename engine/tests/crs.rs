//! Tests that need the OWASP CRS: set CRS_DIR to a checkout. Skipped without it.

use std::path::Path;
use std::rc::Rc;
use tripfuse::seclang::{Mode, Parser, RuleSet};
use tripfuse::tx::Tx;

fn load(dir: &str, prefilter: bool) -> Rc<RuleSet> {
    let mut p = Parser::new(prefilter);
    let text = format!(
        "SecRuleEngine DetectionOnly\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n\
         Include {dir}/crs-setup.conf.example\n\
         SecAction \"id:1,phase:1,nolog,pass,setvar:tx.blocking_paranoia_level=4,setvar:tx.detection_paranoia_level=4\"\n\
         Include {dir}/rules/*.conf\n");
    p.text(&text, Path::new("."), "test").unwrap();
    Rc::new(p.finish().unwrap())
}

fn hits(rules: &Rc<RuleSet>, uri: &[u8], cookie: &[u8], ctype: &[u8], body: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let mut t = Tx::new(rules.clone(), Some(Mode::Detect));
    t.connection(b"192.0.2.1", 1024, 80, b"x");
    t.request_line(b"POST", uri, b"HTTP/1.1", &[b"POST ", uri, b" HTTP/1.1"].concat());
    for (k, v) in [(&b"Host"[..], &b"localhost"[..]), (b"User-Agent", b"test"), (b"Accept", b"*/*"), (b"Cookie", cookie), (b"Content-Type", ctype)] {
        t.request_header(k, v);
    }
    t.run(1);
    t.request_body(body, false);
    t.run(2);
    t.response_status(200, b"HTTP/1.1");
    t.response_header(b"Content-Type", b"text/html");
    t.run(3);
    t.response_body(body, false);
    t.run(4);
    t.run(5);
    t.hits.iter().map(|h| (h.rule, h.data.clone())).collect()
}

/// Payload lines out of the CRS regression tests.
fn corpus(dir: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut stack = vec![Path::new(dir).join("tests/regression/tests")];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            if e.path().is_dir() {
                stack.push(e.path());
            } else {
                for l in std::fs::read_to_string(e.path()).unwrap().lines() {
                    let l = l.trim();
                    if let Some(v) = l.strip_prefix("uri: ").or(l.strip_prefix("data: ")) {
                        out.push(v.trim_matches(['"', '\'']).as_bytes().to_vec());
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The prefilter is only an optimisation. If it ever changes a result, a rule
/// was skipped that should have run.
#[test]
fn prefilter_changes_nothing() {
    let Ok(dir) = std::env::var("CRS_DIR") else { return eprintln!("CRS_DIR not set, skipped") };
    let rounds: usize = std::env::var("ROUNDS").ok().and_then(|r| r.parse().ok()).unwrap_or(1);
    let threads = rounds.min(4);
    let seen: std::collections::HashSet<u32> = std::thread::scope(|s| {
        let dir = &dir;
        let all: Vec<_> = (0..threads).map(|t| s.spawn(move || compare(dir, (t..rounds).step_by(threads)))).collect();
        all.into_iter().flat_map(|t| t.join().unwrap()).collect()
    });
    eprintln!("{rounds} rounds, {} different rules matched", seen.len());
    assert!(seen.len() > 200);
}

/// The rules that matched in these rounds.
fn compare(dir: &str, rounds: impl Iterator<Item = usize>) -> std::collections::HashSet<u32> {
    let (fast, slow) = (load(dir, true), load(dir, false));
    let corpus = corpus(dir);
    assert!(corpus.len() > 2000);
    let mut seen = std::collections::HashSet::new();
    for round in rounds {
        let mut x = 0x9e3779b97f4a7c15u64.wrapping_mul(round as u64 + 1);
        let mut rng = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 20) as usize % n.max(1)
        };
        for (i, base) in corpus.iter().enumerate() {
            let mut p = base.clone();
            if round > 0 {
                // Splice in part of another payload, flip case, damage bytes.
                let other = &corpus[rng(corpus.len())];
                let (a, b) = (rng(p.len() + 1), rng(other.len() + 1));
                p.truncate(a);
                p.extend_from_slice(&other[b..]);
                for _ in 0..rng(4) {
                    if !p.is_empty() {
                        let n = rng(p.len());
                        p[n] = if rng(2) == 0 { p[n] ^ 0x20 } else { rng(256) as u8 };
                    }
                }
            }
            let uri = if p.starts_with(b"/") { p.clone() } else { [b"/?x=", &p[..]].concat() };
            let ctype: &[u8] = [&b"application/x-www-form-urlencoded"[..], b"application/json", b"text/xml"][i % 3];
            let (f, s) = (hits(&fast, &uri, &p, ctype, &p), hits(&slow, &uri, &p, ctype, &p));
            assert_eq!(f, s, "payload {:?}", String::from_utf8_lossy(&p));
            seen.extend(s.iter().map(|h| h.0));
        }
    }
    seen
}
