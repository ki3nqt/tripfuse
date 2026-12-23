//! Finds literals that any match of a regex must contain, so that one
//! Aho-Corasick pass can rule out most regexes for a value. For regexes without
//! such literals, and to rule out more, it also finds sets of bytes of which any
//! match must contain at least one each.
//!
//! The analysis must never claim something that a match could lack: that would
//! be a silent bypass. When in doubt it claims nothing and the regex always runs.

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

/// 256 bits, one per byte value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ByteSet(pub [u64; 4]);

impl ByteSet {
    pub fn new(has: impl Fn(u8) -> bool) -> ByteSet {
        let mut s = [0; 4];
        (0..=255u8).filter(|b| has(*b)).for_each(|b| s[b as usize / 64] |= 1 << (b % 64));
        ByteSet(s)
    }
    pub fn has(&self, b: u8) -> bool {
        self.0[b as usize / 64] >> (b % 64) & 1 == 1
    }
    fn or(&self, o: &ByteSet) -> ByteSet {
        ByteSet(std::array::from_fn(|i| self.0[i] | o.0[i]))
    }
    /// Roughly how often harmless values have one of these, in thousandths.
    fn common(&self) -> u32 {
        (0..=255u8).filter(|b| self.has(*b)).map(|b| match b.to_ascii_lowercase() {
            b'e' | b't' | b'a' | b'o' | b'i' | b'n' | b's' | b'r' => 70,
            b'j' | b'q' | b'x' | b'z' => 4,
            b'a'..=b'z' | b'0'..=b'9' | b' ' => 25,
            b'-' | b'_' | b'.' | b'/' | b',' => 15,
            b'=' | b':' | b'&' | b'%' | b'?' => 6,
            _ => 1,
        }).sum()
    }
}

/// More sets per rule cost more than they rule out.
const MAX_SETS: usize = 8;

fn rarest(mut sets: Vec<ByteSet>) -> Vec<ByteSet> {
    sets.sort_by_key(|s| (s.common(), s.0));
    sets.dedup();
    sets.truncate(MAX_SETS);
    sets
}

fn byte_sets(hir: &Hir) -> Vec<ByteSet> {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => vec![],
        HirKind::Literal(l) => rarest(l.0.iter().map(|b| ByteSet::new(|x| x == *b)).collect()),
        HirKind::Class(Class::Bytes(c)) => vec![ByteSet::new(|b| c.iter().any(|r| (r.start()..=r.end()).contains(&b)))],
        // Beyond ASCII a character is several bytes.
        HirKind::Class(Class::Unicode(c)) if c.iter().all(|r| r.end().is_ascii()) =>
            vec![ByteSet::new(|b| c.iter().any(|r| (r.start()..=r.end()).contains(&(b as char))))],
        HirKind::Class(_) => vec![],
        HirKind::Repetition(r) if r.min == 0 => vec![],
        HirKind::Repetition(r) => byte_sets(&r.sub),
        HirKind::Capture(c) => byte_sets(&c.sub),
        HirKind::Concat(parts) => rarest(parts.iter().flat_map(byte_sets).collect()),
        HirKind::Alternation(branches) => {
            let all: Vec<_> = branches.iter().map(byte_sets).collect();
            if all.iter().any(Vec::is_empty) {
                return vec![];
            }
            // One set from each branch, joined: whichever branch matched, its
            // byte is in there. True for any choice, so the rarest go together.
            let most = all.iter().map(Vec::len).max().unwrap_or(0);
            rarest((0..most).map(|n| all.iter().map(|sets| sets[n.min(sets.len() - 1)])
                .fold(ByteSet([0; 4]), |a, b| a.or(&b))).collect())
        }
    }
}

/// Every match of the pattern contains at least one byte of each of these sets.
/// Sets that nearly every value satisfies are left out.
pub fn required_bytes(pattern: &str) -> Vec<ByteSet> {
    let hir = regex_syntax::ParserBuilder::new()
        .unicode(false).utf8(false).dot_matches_new_line(true).multi_line(true)
        .build().parse(pattern);
    let mut sets = hir.map_or(vec![], |h| byte_sets(&h));
    sets.retain(|s| s.common() < 400);
    sets
}

#[cfg(test)]
mod tests {
    use super::{required_bytes, required_literals};

    #[test]
    fn finds_bytes_that_must_be_there() {
        let sets = |p: &str| -> Vec<String> {
            let mut v: Vec<String> = required_bytes(p).iter().map(|s| (0..=255u8).filter(|b| s.has(*b)).map(|b| b as char).collect()).collect();
            v.sort();
            v
        };
        assert_eq!(sets(r"(?i)j\s*(?:a|&x)"), ["&Aa", "AXax", "Jj"]);
        assert_eq!(sets(r"[;|]\s*x?[0-9a-z]+"), [";|"]);
        assert_eq!(sets(r"<|x*"), [""; 0]);
        assert_eq!(sets(r"(?:<a)?"), [""; 0]);
        assert_eq!(sets(r"(?:<a){2,}"), ["<", "a"]);
        assert_eq!(sets(r"\xbc|\xbe"), ["\u{bc}\u{be}"]);
        assert_eq!(sets(r"^$"), [""; 0]);
    }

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
