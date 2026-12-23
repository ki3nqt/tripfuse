//! Finds literals that any match of a regex must contain, so that one
//! Aho-Corasick pass can rule out most regexes for a value.
//!
//! The analysis must never claim a literal that a match could lack: that would
//! be a silent bypass. When in doubt it returns None and the regex always runs.

use regex_syntax::hir::{Class, Hir, HirKind};

type Set = Vec<Vec<u8>>;

struct Info {
    /// The complete language (ASCII case folded), when small and finite.
    exact: Option<Set>,
    /// Any match contains at least one of these.
    any: Option<Set>,
}

const MAX_EXACT: usize = 64;
const MAX_ANY: usize = 600;

/// Single bytes worth looking for: rare in benign values.
fn rare(b: u8) -> bool {
    b"<>$`{}()[]|\\\"'^~\0".contains(&b)
}

fn usable(set: &Set) -> bool {
    !set.is_empty()
        && set.len() <= MAX_ANY
        && set.iter().all(|l| l.len() >= 2 || (l.len() == 1 && rare(l[0])))
}

fn rank(set: &Set) -> (usize, std::cmp::Reverse<usize>) {
    (set.iter().map(Vec::len).min().unwrap_or(0).min(5), std::cmp::Reverse(set.len()))
}

fn better(a: Option<Set>, b: Option<Set>) -> Option<Set> {
    match (a.filter(usable), b.filter(usable)) {
        (Some(a), Some(b)) => Some(if rank(&b) > rank(&a) { b } else { a }),
        (a, b) => a.or(b),
    }
}

fn dedup(mut set: Set) -> Set {
    set.sort();
    set.dedup();
    set
}

fn analyze(hir: &Hir) -> Info {
    let none = Info { exact: None, any: None };
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => Info { exact: Some(vec![vec![]]), any: None },
        HirKind::Literal(l) => {
            let set = vec![l.0.to_ascii_lowercase()];
            Info { exact: Some(set.clone()), any: Some(set) }
        }
        HirKind::Class(class) => {
            let ranges: Vec<(u32, u32)> = match class {
                Class::Unicode(c) => c.iter().map(|r| (r.start() as u32, r.end() as u32)).collect(),
                Class::Bytes(c) => c.iter().map(|r| (r.start() as u32, r.end() as u32)).collect(),
            };
            let size: u32 = ranges.iter().map(|(a, b)| b - a + 1).sum();
            if size == 0 || size > 16 || ranges.iter().any(|r| r.1 > 0xff) {
                return none;
            }
            if matches!(class, Class::Unicode(_)) && ranges.iter().any(|r| r.1 > 0x7f) {
                return none;
            }
            let set = dedup(ranges.iter().flat_map(|(a, b)| *a..=*b)
                .map(|b| vec![(b as u8).to_ascii_lowercase()]).collect());
            Info { exact: Some(set.clone()), any: Some(set) }
        }
        HirKind::Repetition(rep) => {
            if rep.min == 0 {
                if rep.max == Some(1) {
                    if let Some(mut set) = analyze(&rep.sub).exact.filter(|s| s.len() < 8) {
                        set.push(vec![]);
                        return Info { exact: Some(dedup(set)), any: None };
                    }
                }
                return none;
            }
            let sub = analyze(&rep.sub);
            if rep.min == 1 && rep.max == Some(1) {
                return sub;
            }
            Info { exact: None, any: better(sub.any, sub.exact) }
        }
        HirKind::Capture(c) => analyze(&c.sub),
        HirKind::Alternation(branches) => {
            let infos: Vec<Info> = branches.iter().map(analyze).collect();
            let exact = infos.iter().map(|i| i.exact.clone()).collect::<Option<Vec<_>>>()
                .map(|sets| dedup(sets.concat())).filter(|s| s.len() <= MAX_ANY);
            let any = infos.into_iter().map(|i| better(i.any, i.exact)).collect::<Option<Vec<_>>>()
                .map(|sets| dedup(sets.concat()));
            Info { exact, any }
        }
        HirKind::Concat(parts) => {
            let mut run: Set = vec![vec![]];
            let mut all_exact = true;
            let mut best: Option<Set> = None;
            for part in parts {
                let info = analyze(part);
                match info.exact {
                    Some(set) if run.len() * set.len() <= MAX_EXACT => {
                        run = dedup(run.iter().flat_map(|a| set.iter().map(move |b| [&a[..], b].concat())).collect());
                    }
                    exact => {
                        all_exact = false;
                        best = better(best, Some(std::mem::replace(&mut run, vec![vec![]])));
                        best = better(best, better(info.any, exact.clone()));
                        // An exact set too big to multiply can still start the next run.
                        if let Some(set) = exact.filter(|s| s.len() <= MAX_EXACT) {
                            run = set;
                        }
                    }
                }
            }
            let any = better(best, Some(run.clone()));
            Info { exact: all_exact.then_some(run), any }
        }
    }
}

/// Lower-cased literals of which every match must contain at least one
/// (compared without ASCII case), or None if there is no useful such set.
pub fn required_literals(pattern: &str) -> Option<Vec<Vec<u8>>> {
    let hir = regex_syntax::ParserBuilder::new()
        .unicode(false).utf8(false).dot_matches_new_line(true).multi_line(true)
        .build().parse(pattern).ok()?;
    let info = analyze(&hir);
    let set = better(info.any, info.exact)?;
    // Drop literals implied by a shorter one in the set.
    let keep = set.iter().filter(|l| !set.iter().any(|o| o.len() < l.len() && crate::transform::find(l, o).is_some()))
        .cloned().collect();
    Some(keep)
}

#[cfg(test)]
mod tests {
    use super::required_literals;

    fn req(p: &str) -> Option<Vec<String>> {
        required_literals(p).map(|v| v.into_iter().map(|l| String::from_utf8(l).unwrap()).collect())
    }

    #[test]
    fn finds_what_must_be_there() {
        assert_eq!(req(r"(?i)union\s+select"), Some(vec!["union".into()]));
        assert_eq!(req(r"\bfoo|bar\b"), Some(vec!["bar".into(), "foo".into()]));
        assert_eq!(req(r"[a-z]+=\d{3,}"), None);
        assert_eq!(req(r"foo|.*"), None);
        assert_eq!(req(r"(?:foo)?"), None);
        assert_eq!(req(r"(?:foo)*x"), None);
        assert_eq!(req(r"a(?:bc)?d"), Some(vec!["abcd".into(), "ad".into()]));
        assert_eq!(req(r"<[^>]*script"), Some(vec!["script".into()]));
    }
}
