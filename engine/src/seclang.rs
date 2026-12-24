//! SecLang parser and rule compiler.
//!
//! Anything the engine does not implement is a load error. A rule that is
//! silently ignored is a hole nobody knows about.

use crate::prefilter::{required_bytes, required_literals, ByteSet};
use crate::transform::{self, T};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use regex::bytes::{Regex, RegexBuilder};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub type Error = String;

pub const SEVERITIES: [&str; 8] = ["EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"];

macro_rules! vars {
    ($($id:ident = $name:literal),* $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[repr(usize)]
        pub enum Var { $($id),* }
        pub const VAR_COUNT: usize = [$($name),*].len();
        fn var_by_name(n: &str) -> Option<Var> { match n { $($name => Some(Var::$id),)* _ => None } }
        impl Var { pub fn name(self) -> &'static str { match self { $(Var::$id => $name),* } } }
    };
}
vars! {
    Args = "ARGS", ArgsNames = "ARGS_NAMES", ArgsGet = "ARGS_GET", ArgsGetNames = "ARGS_GET_NAMES",
    ArgsPost = "ARGS_POST", ArgsPostNames = "ARGS_POST_NAMES", ArgsCombinedSize = "ARGS_COMBINED_SIZE",
    Cookies = "REQUEST_COOKIES", CookiesNames = "REQUEST_COOKIES_NAMES",
    ReqHeaders = "REQUEST_HEADERS", ReqHeadersNames = "REQUEST_HEADERS_NAMES",
    ReqLine = "REQUEST_LINE", Method = "REQUEST_METHOD", Protocol = "REQUEST_PROTOCOL",
    Uri = "REQUEST_URI", UriRaw = "REQUEST_URI_RAW", Filename = "REQUEST_FILENAME",
    Basename = "REQUEST_BASENAME", Query = "QUERY_STRING", PathInfo = "PATH_INFO",
    Body = "REQUEST_BODY", BodyLength = "REQUEST_BODY_LENGTH",
    Files = "FILES", FilesNames = "FILES_NAMES", FilesSizes = "FILES_SIZES",
    FilesCombinedSize = "FILES_COMBINED_SIZE", PartHeaders = "MULTIPART_PART_HEADERS",
    MultipartFilename = "MULTIPART_FILENAME", MultipartName = "MULTIPART_NAME",
    MultipartStrictError = "MULTIPART_STRICT_ERROR", MultipartUnmatched = "MULTIPART_UNMATCHED_BOUNDARY",
    Xml = "XML", ReqbodyProcessor = "REQBODY_PROCESSOR", ReqbodyError = "REQBODY_ERROR",
    ReqbodyErrorMsg = "REQBODY_ERROR_MSG", ReqbodyProcError = "REQBODY_PROCESSOR_ERROR",
    ReqbodyProcErrorMsg = "REQBODY_PROCESSOR_ERROR_MSG", InboundOverflow = "INBOUND_DATA_ERROR",
    OutboundOverflow = "OUTBOUND_DATA_ERROR",
    RespBody = "RESPONSE_BODY", RespStatus = "RESPONSE_STATUS", RespHeaders = "RESPONSE_HEADERS",
    RespHeadersNames = "RESPONSE_HEADERS_NAMES", RespContentType = "RESPONSE_CONTENT_TYPE",
    RespContentLength = "RESPONSE_CONTENT_LENGTH", RespProtocol = "RESPONSE_PROTOCOL",
    RemoteAddr = "REMOTE_ADDR", RemotePort = "REMOTE_PORT", ServerName = "SERVER_NAME",
    ServerPort = "SERVER_PORT", UniqueId = "UNIQUE_ID",
    // Evaluated on the fly, never cached:
    Tx = "TX", MatchedVar = "MATCHED_VAR", MatchedVarName = "MATCHED_VAR_NAME",
    MatchedVars = "MATCHED_VARS", MatchedVarsNames = "MATCHED_VARS_NAMES",
}
impl Var {
    pub fn dynamic(self) -> bool {
        self as usize >= Var::Tx as usize
    }
}

#[derive(Clone, Debug)]
pub enum Sel {
    All,
    Key(Vec<u8>),
    Re(Regex),
}
impl Sel {
    pub fn matches(&self, key: &[u8]) -> bool {
        match self {
            Sel::All => true,
            Sel::Key(k) => k.eq_ignore_ascii_case(key),
            Sel::Re(r) => r.is_match(key),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Target {
    pub var: Var,
    pub sel: Sel,
    pub count: bool,
    pub exclude: bool,
}

/// Text with %{macros}, split once at load time.
#[derive(Clone, Debug, Default)]
pub struct Macro(pub Vec<Piece>);
#[derive(Clone, Debug)]
pub enum Piece {
    Text(std::rc::Rc<[u8]>),
    Var(Var, Option<Vec<u8>>),
    /// A single TX variable.
    Tx(Name),
}

/// Name of a TX variable, lower case. The rule set numbers the names it knows,
/// so that most requests need no look-up by name.
#[derive(Clone, Debug)]
pub struct Name {
    pub text: Vec<u8>,
    /// Place in RuleSet::names, or UNKNOWN; then the text has to be looked up.
    pub slot: u32,
}
pub const UNKNOWN: u32 = u32::MAX;

/// The names of all TX variables that the rules mention. The first ten are the
/// captures 0 to 9.
#[derive(Default)]
pub struct Names {
    pub list: Vec<Vec<u8>>,
    index: HashMap<Vec<u8>, u32>,
}
impl Names {
    pub fn find(&self, name: &[u8]) -> Option<u32> {
        self.index.get(name).copied()
    }
    fn number(&mut self, name: &[u8]) -> u32 {
        if let Some(n) = self.find(name) {
            return n;
        }
        let n = self.list.len() as u32;
        self.list.push(name.to_vec());
        self.index.insert(name.to_vec(), n);
        n
    }
    fn resolve(&mut self, m: &mut Macro) {
        for p in &mut m.0 {
            if let Piece::Tx(name) = p {
                name.slot = self.number(&name.text);
            }
        }
    }
}
impl Macro {
    pub fn literal(&self) -> Option<&[u8]> {
        match &self.0[..] {
            [] => Some(b""),
            [Piece::Text(t)] => Some(t),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum Op {
    Rx(Regex),
    /// Lower-case text, compared without case.
    Str(Vec<u8>),
    Pm(AhoCorasick, Vec<Vec<u8>>),
    StrEq(Macro),
    Contains(Macro),
    ContainsWord(Macro),
    BeginsWith(Macro),
    EndsWith(Macro),
    Within(Macro),
    Num(Cmp, Macro),
    ByteRange(Box<[bool; 256]>),
    UrlEncoding,
    Utf8,
    IpMatch(Vec<(IpAddr, u8)>),
    SqlI,
    Xss,
    Always,
    Never,
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Cmp { Eq, Ge, Gt, Le, Lt }

#[derive(Debug, Clone)]
pub enum SetVar {
    Set(Key, Macro),
    Add(Key, Macro, i64),
    Unset(Key),
}

/// Which variable is set: nearly always a fixed name.
#[derive(Debug, Clone)]
pub enum Key {
    Fixed(Name),
    Made(Macro),
}
impl From<Macro> for Key {
    fn from(m: Macro) -> Key {
        match m.literal() {
            Some(l) => Key::Fixed(Name { text: l.to_ascii_lowercase(), slot: UNKNOWN }),
            None => Key::Made(m),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Ctl {
    Engine(Mode),
    /// The rule ids are resolved once all rules are known.
    Remove(Pick, std::rc::Rc<[u32]>),
    RemoveTarget(Pick, std::rc::Rc<[u32]>, Target),
    BodyProcessor(Processor),
    ForceBody(bool),
    BodyAccess(bool),
    RespBodyAccess(bool),
    Nothing,
}
#[derive(Debug, Clone)]
pub enum Pick {
    Ids(Vec<(u32, u32)>),
    Tag(Regex),
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Processor { Urlencoded, Multipart, Json, Xml }
#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub enum Mode { On, Detect, #[default] Off }

#[derive(Clone, Debug, PartialEq)]
pub enum Disruptive {
    None,
    Block,
    Deny,
    Drop,
    Allow(AllowScope),
    Redirect(Vec<u8>),
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AllowScope { All, Phase, Request }

/// What a value must contain for an operator to match. Nothing: always run it.
#[derive(Debug, Default)]
pub(crate) struct Needs {
    /// At least one of these.
    pub literals: Option<Vec<Vec<u8>>>,
    /// At least one byte of each of these.
    pub bytes: Vec<ByteSet>,
}

#[derive(Debug)]
pub struct Link {
    pub targets: Vec<Target>,
    pub op: Op,
    pub negate: bool,
    pub transforms: Vec<T>,
    pub chain_id: usize,
    pub multi: bool,
    pub capture: bool,
    pub setvars: Vec<SetVar>,
    pub ctls: Vec<Ctl>,
    /// Bit in the prefilter, if one applies.
    pub bit: Option<usize>,
    pub group: usize,
    /// Of the TX variable, if that is all the link looks at.
    pub tx: u32,
    pub(crate) needs: Needs,
    /// setvar additions apply once per occurrence, not once per value (NAXSI).
    pub(crate) count: bool,
}

#[derive(Debug)]
pub struct Rule {
    pub id: u32,
    pub phase: usize,
    pub links: Vec<Link>,
    pub msg: Macro,
    pub logdata: Macro,
    pub tags: Vec<String>,
    pub severity: Option<u8>,
    pub disruptive: Disruptive,
    pub status: u16,
    pub log: bool,
    pub skip: usize,
    pub skip_after: Option<String>,
    /// Index to continue at, resolved from skip_after.
    pub jump: usize,
}

#[derive(Debug)]
pub enum Item {
    Rule(Box<Rule>),
    Marker(String),
}

/// One automaton for every rule, whatever its transformations: a value that
/// several transform chains leave unchanged is then scanned only once.
pub struct Prefilter {
    pub ac: AhoCorasick,
    /// Pattern -> rule bits it makes possible.
    pub bits: Vec<Vec<u32>>,
    /// Bits of rules that need bytes but no literal.
    pub start: Vec<u64>,
    /// Byte -> which of the byte sets it is in.
    pub sets_of: Box<[u128; 256]>,
    /// Rule bit and the byte sets a value must have a byte of.
    pub needs: Vec<(u32, u128)>,
}

impl Prefilter {
    /// Sets the bits of the rules that this text could match.
    pub fn scan(&self, text: &[u8], bits: &mut [u64]) {
        bits.copy_from_slice(&self.start);
        for m in self.ac.find_overlapping_iter(text) {
            for b in &self.bits[m.pattern().as_usize()] {
                bits[*b as usize / 64] |= 1 << (b % 64);
            }
        }
        let seen = text.iter().fold(0, |m, b| m | self.sets_of[*b as usize]);
        for (bit, need) in &self.needs {
            if seen & need != *need {
                bits[*bit as usize / 64] &= !(1 << (bit % 64));
            }
        }
    }
}

impl RuleSet {
    /// Length of a set with one bit for each rule in the prefilter.
    pub fn words(&self) -> usize {
        self.prefilter.as_ref().map_or(0, |p| p.start.len())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Chain {
    pub steps: Vec<T>,
    /// The same as a set.
    pub all: transform::Steps,
    /// multiMatch: every intermediate value counts, not only the last.
    pub multi: bool,
}

/// What run_rules needs to pass over a rule, in the order of the rules. They are
/// next to each other in memory, the rules are not.
#[derive(Clone, Copy)]
pub struct Gate {
    /// NO_GROUP: nothing rules this one out beforehand.
    pub group: u32,
    pub word: u32,
    pub mask: u64,
}
pub const NO_GROUP: u32 = u32::MAX;

pub struct Group {
    pub targets: Vec<Target>,
    pub chain_id: usize,
}

pub struct RuleSet {
    pub phases: [Vec<Item>; 5],
    pub gates: [Vec<Gate>; 5],
    pub names: Names,
    pub chains: Vec<Chain>,
    pub prefilter: Option<Prefilter>,
    pub groups: Vec<Group>,
    pub cfg: Settings,
    pub warnings: Vec<String>,
    pub rules: usize,
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub mode: Mode,
    pub body_access: bool,
    pub body_limit: usize,
    /// Inspect the first part of a larger body instead of rejecting it.
    pub body_partial: bool,
    pub resp_access: bool,
    pub resp_limit: usize,
    pub resp_reject: bool,
    pub resp_mime: Vec<String>,
    pub max_args: usize,
    pub json_depth: usize,
    /// Largest body, not counting the content of uploaded files.
    pub no_files_limit: Option<usize>,
    /// Between arguments, normally `&`.
    pub separator: u8,
    /// There are NAXSI rules.
    pub naxsi: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Settings {
            mode: Mode::Off, body_access: false, body_limit: 13_107_200, body_partial: false,
            resp_access: false, resp_limit: 524_288, resp_reject: false,
            resp_mime: vec!["text/plain".into(), "text/html".into()], max_args: 1000, json_depth: 64,
            no_files_limit: None, separator: b'&', naxsi: false,
        }
    }
}

// ---------------------------------------------------------------- parsing

#[derive(Clone)]
struct Defaults { disruptive: Disruptive, status: u16, log: bool, transforms: Vec<T> }

pub struct Parser {
    items: [Vec<Item>; 5],
    defaults: HashMap<usize, Defaults>,
    cfg: Settings,
    warnings: Vec<String>,
    pending: Option<Rule>,
    ids: std::collections::HashSet<u32>,
    depth: usize,
    use_prefilter: bool,
    naxsi: crate::naxsi::Naxsi,
}

/// Split into arguments, honouring quotes. `\"` inside double quotes is a quote.
fn words(line: &str) -> Result<Vec<String>, Error> {
    let b = line.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let mut w = Vec::new();
        if b[i] == b'"' || b[i] == b'\'' {
            let q = b[i];
            i += 1;
            loop {
                match b.get(i) {
                    None => return Err("unterminated quote".into()),
                    Some(c) if *c == q => break,
                    Some(b'\\') if b.get(i + 1) == Some(&q) => {
                        w.push(q);
                        i += 2;
                    }
                    // Keep an escaped backslash together so `\\"` ends the string.
                    Some(b'\\') if b.get(i + 1) == Some(&b'\\') => {
                        w.extend_from_slice(b"\\\\");
                        i += 2;
                    }
                    Some(c) => {
                        w.push(*c);
                        i += 1;
                    }
                }
            }
            i += 1;
        } else {
            while i < b.len() && !b[i].is_ascii_whitespace() {
                w.push(b[i]);
                i += 1;
            }
        }
        out.push(String::from_utf8(w).map_err(|_| "not UTF-8")?);
    }
    Ok(out)
}

/// Split `a:b,c:'d,e',f` at top-level commas; unquote values.
fn split_actions(s: &str) -> Result<Vec<(String, Option<String>)>, Error> {
    let (mut out, mut quoted, mut i) = (Vec::new(), false, 0);
    // Each byte with a mark for blanks that do not count, those outside quotes.
    let mut cur: Vec<(u8, bool)> = Vec::new();
    let b = s.as_bytes();
    let flush = |cur: &mut Vec<(u8, bool)>, out: &mut Vec<(String, Option<String>)>| -> Result<(), Error> {
        let cur = std::mem::take(cur);
        let text = |mut c: &[(u8, bool)]| {
            while let [(_, true), rest @ ..] = c { c = rest }
            while let [rest @ .., (_, true)] = c { c = rest }
            String::from_utf8(c.iter().map(|c| c.0).collect()).map_err(|_| "not UTF-8")
        };
        let (name, value) = match cur.iter().position(|c| c.0 == b':') {
            Some(i) => (text(&cur[..i])?, Some(text(&cur[i + 1..])?)),
            None => (text(&cur)?, None),
        };
        if !name.is_empty() || value.is_some() {
            out.push((name.to_ascii_lowercase(), value));
        }
        Ok(())
    };
    while i < b.len() {
        match b[i] {
            // Backslashes mean something only in front of a quote: each pair is
            // one backslash, and one left over makes the quote ordinary text.
            b'\\' if quoted => {
                let run = b[i..].iter().take_while(|c| **c == b'\\').count();
                let before_quote = b.get(i + run) == Some(&b'\'');
                cur.extend(std::iter::repeat_n((b'\\', false), if before_quote { run / 2 } else { run }));
                i += run - 1;
                if before_quote && run % 2 == 1 {
                    cur.push((b'\'', false));
                    i += 1;
                }
            }
            b'\'' => quoted = !quoted,
            b',' if !quoted => flush(&mut cur, &mut out)?,
            c => cur.push((c, !quoted && c.is_ascii_whitespace())),
        }
        i += 1;
    }
    if quoted {
        return Err("unterminated ' in actions".into());
    }
    flush(&mut cur, &mut out)?;
    Ok(out)
}

fn compile_macro(s: &str) -> Result<Macro, Error> {
    let (mut out, mut rest) = (Vec::new(), s);
    while let Some(i) = rest.find("%{") {
        let Some(end) = rest[i..].find('}') else { break };
        if i > 0 {
            out.push(Piece::Text(rest.as_bytes()[..i].into()));
        }
        let name = &rest[i + 2..i + end];
        let (coll, key) = name.split_once(['.', ':']).map_or((name, None), |(a, b)| (a, Some(b)));
        match var_by_name(&coll.to_ascii_uppercase()) {
            Some(Var::Tx) if key.is_some() => out.push(Piece::Tx(Name { text: key.unwrap_or("").to_ascii_lowercase().into_bytes(), slot: UNKNOWN })),
            Some(v) => out.push(Piece::Var(v, key.map(|k| k.to_ascii_lowercase().into_bytes()))),
            None => return Err(format!("unknown variable %{{{name}}}")),
        }
        rest = &rest[i + end + 1..];
    }
    if !rest.is_empty() {
        out.push(Piece::Text(rest.as_bytes().into()));
    }
    Ok(Macro(out))
}

/// PCRE writes a byte as `\x{ff}`; the byte-mode regex syntax wants `\xff`.
pub(crate) fn normalize_pattern(p: &str) -> String {
    let (mut out, mut rest) = (String::with_capacity(p.len()), p);
    while let Some(i) = rest.find('\\') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if let Some(hex) = tail.strip_prefix("\\x{").and_then(|t| t.split_once('}')).map(|t| t.0) {
            if let Ok(b) = u8::from_str_radix(hex, 16) {
                out.push_str(&format!("\\x{b:02x}"));
                rest = &tail[hex.len() + 4..];
                continue;
            }
        }
        let len = 1 + tail[1..].chars().next().map_or(0, char::len_utf8);
        out.push_str(&tail[..len]);
        rest = &tail[len..];
    }
    out.push_str(rest);
    out
}

pub fn regex(pattern: &str) -> Result<Regex, Error> {
    RegexBuilder::new(&normalize_pattern(pattern)).unicode(false).dot_matches_new_line(true).multi_line(true)
        .size_limit(64 << 20).dfa_size_limit(1 << 20)
        .build().map_err(|e| format!("regex not supported: {e}"))
}

fn parse_target(s: &str) -> Result<Target, Error> {
    let (mut s, mut exclude, mut count) = (s.trim(), false, false);
    loop {
        if let Some(r) = s.strip_prefix('!') {
            exclude = true;
            s = r;
        } else if let Some(r) = s.strip_prefix('&') {
            count = true;
            s = r;
        } else {
            break;
        }
    }
    let (name, key) = s.split_once(':').map_or((s, None), |(a, b)| (a, Some(b)));
    let var = var_by_name(&name.to_ascii_uppercase()).ok_or_else(|| format!("unsupported variable {name}"))?;
    let sel = match key.map(|k| k.trim_matches('\'')) {
        None => Sel::All,
        Some(k) if var == Var::Xml => match k {
            "/*" => Sel::Key(b"text".to_vec()),
            "//@*" => Sel::Key(b"attr".to_vec()),
            _ => return Err(format!("unsupported XPath {k}; only /* and //@* are available")),
        },
        Some(k) if k.len() > 2 && k.starts_with('/') && k.ends_with('/') => {
            Sel::Re(regex(&format!("(?i){}", &k[1..k.len() - 1]))?)
        }
        // Most likely a regex that is not closed. As a plain name it would
        // match nothing and hide the targets after it.
        Some(k) if k.starts_with('/') => return Err(format!("selector {k} is not a complete /regex/")),
        // Looked up directly, and stored in lower case.
        Some(k) if var == Var::Tx => Sel::Key(k.as_bytes().to_ascii_lowercase()),
        Some(k) => Sel::Key(k.as_bytes().to_vec()),
    };
    Ok(Target { var, sel, count, exclude })
}

fn parse_targets(s: &str) -> Result<Vec<Target>, Error> {
    // A regex selector may itself contain | or ,
    let (mut out, mut cur, mut in_re, mut prev, mut escaped) = (Vec::new(), String::new(), false, ' ', false);
    let mut closed = false;
    for c in s.chars() {
        // After the closing slash: one quote, blanks, then the next target.
        closed &= !matches!(c, '|' | ',');
        if closed && !c.is_ascii_whitespace() && !(c == '\'' && prev == '/') {
            return Err(format!("text after the /regex/ in {s}"));
        }
        let literal = std::mem::replace(&mut escaped, false);
        escaped = c == '\\' && in_re && !literal;
        match c {
            '/' if in_re && !literal => {
                in_re = false;
                closed = true;
                cur.push(c);
            }
            '/' if !in_re && (prev == ':' || prev == '\'') && !cur.to_ascii_uppercase().contains("XML") => {
                in_re = true;
                cur.push(c);
            }
            '|' | ',' if !in_re => {
                out.push(parse_target(&std::mem::take(&mut cur))?);
            }
            _ => cur.push(c),
        }
        prev = c;
    }
    if in_re {
        return Err(format!("selector {cur} is not a complete /regex/"));
    }
    out.push(parse_target(&cur)?);
    Ok(out)
}

fn parse_ranges(s: &str) -> Result<Vec<(u32, u32)>, Error> {
    s.split([',', ' ']).filter(|p| !p.is_empty()).map(|p| {
        let (a, b) = p.split_once('-').unwrap_or((p, p));
        match (a.trim().parse(), b.trim().parse()) {
            (Ok(a), Ok(b)) if a <= b => Ok((a, b)),
            _ => Err(format!("bad id range {p}")),
        }
    }).collect()
}
pub fn in_ranges(id: u32, ranges: &[(u32, u32)]) -> bool {
    ranges.iter().any(|(a, b)| (*a..=*b).contains(&id))
}

/// ModSecurity phrases may contain |hex| sections.
fn phrases(list: &str) -> Vec<Vec<u8>> {
    list.split_ascii_whitespace().map(|p| p.as_bytes().to_ascii_lowercase()).collect()
}

/// Of longer literals the prefilter looks for a part only. With CRS 4 this
/// makes the automaton eleven times smaller (8 MB), and rules out nearly as much.
const MAX_LITERAL: usize = 8;

/// What harmless requests are full of. A part of a literal that occurs here
/// would make its rule run nearly every time.
const ORDINARY: &str = "https://www. http://www. mozilla/5.0 (windows nt 10.0; win64; x64) (macintosh; intel mac os x \
    (x11; linux x86_64) (iphone; cpu iphone os like mac os x) applewebkit/537.36 (khtml, like gecko) chrome/ version/ \
    mobile/ safari/537.36 firefox/ gecko/20100101 application/json application/xml application/xhtml+xml \
    application/x-www-form-urlencoded application/javascript application/octet-stream multipart/form-data; boundary=---- \
    content-disposition: form-data; name= filename= content-type: text/html text/plain charset=utf-8 image/webp \
    accept-encoding: gzip, deflate accept-language: keep-alive no-cache max-age= xmlhttprequest document password username session";

/// The first part of a literal that is not ordinary, or else its beginning.
/// What contains the whole contains every part.
fn part(literal: &[u8]) -> Vec<u8> {
    let first = &literal[..literal.len().min(MAX_LITERAL)];
    literal.windows(MAX_LITERAL).find(|w| transform::find(ORDINARY.as_bytes(), w).is_none()).unwrap_or(first).to_vec()
}

/// Memory for the automaton of one set of rules, in bytes.
const MAX_DFA: usize = 16 << 20;

/// One look-up for each byte, for more memory. All worker processes share it.
/// Where that takes too much, for example with a long @pmFromFile list, the
/// slower and smaller kind has to do.
fn build_prefilter(patterns: &[Vec<u8>]) -> Result<AhoCorasick, Error> {
    // One state for each beginning, with an entry for each kind of byte.
    let states = patterns.iter().flat_map(|p| (1..=p.len()).map(|n| &p[..n])).collect::<HashSet<_>>().len();
    let kinds = patterns.iter().flatten().collect::<HashSet<_>>().len() + 1;
    let kind = if states * kinds.next_power_of_two() * 4 > MAX_DFA { AhoCorasickKind::ContiguousNFA } else { AhoCorasickKind::DFA };
    AhoCorasickBuilder::new().ascii_case_insensitive(true).match_kind(MatchKind::Standard).prefilter(false)
        .start_kind(aho_corasick::StartKind::Unanchored)
        .kind(Some(kind)).build(patterns).map_err(|e| e.to_string())
}

fn build_ac(patterns: &[Vec<u8>]) -> Result<AhoCorasick, Error> {
    AhoCorasickBuilder::new().ascii_case_insensitive(true).match_kind(MatchKind::Standard)
        .kind(Some(AhoCorasickKind::ContiguousNFA)).build(patterns).map_err(|e| e.to_string())
}

/// Returns negation, operator, and what every match must contain.
fn parse_op(s: &str, dir: &Path) -> Result<(bool, Op, Needs), Error> {
    let (negate, s) = match s.strip_prefix('!') {
        Some(r) => (true, r.trim_start()),
        None => (false, s),
    };
    let (name, arg) = match s.strip_prefix('@') {
        Some(r) => r.split_once(char::is_whitespace).map_or((r, ""), |(a, b)| (a, b)),
        None => ("rx", s),
    };
    let trimmed = arg.trim();
    let num = |c| Ok::<_, Error>(Op::Num(c, compile_macro(trimmed)?));
    let (mut literals, mut bytes) = (None, vec![]);
    let op = match name.to_ascii_lowercase().as_str() {
        "rx" => {
            let pattern = normalize_pattern(arg);
            (literals, bytes) = (required_literals(&pattern), required_bytes(&pattern));
            Op::Rx(regex(arg)?)
        }
        "pm" => {
            let p = phrases(arg);
            literals = Some(p.clone());
            Op::Pm(build_ac(&p)?, p)
        }
        "pmf" | "pmfromfile" => {
            let mut p = Vec::new();
            for file in arg.split_ascii_whitespace() {
                let path = dir.join(file);
                let text = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                p.extend(text.split(|b| *b == b'\n').map(|l| transform::trim(l, true, true))
                    .filter(|l| !l.is_empty() && l[0] != b'#').map(<[u8]>::to_ascii_lowercase));
            }
            literals = Some(p.clone());
            Op::Pm(build_ac(&p)?, p)
        }
        "streq" => Op::StrEq(compile_macro(arg)?),
        "contains" | "strmatch" => Op::Contains(compile_macro(arg)?),
        "containsword" => Op::ContainsWord(compile_macro(arg)?),
        "beginswith" => Op::BeginsWith(compile_macro(arg)?),
        "endswith" => Op::EndsWith(compile_macro(arg)?),
        "within" => Op::Within(compile_macro(arg)?),
        "eq" => num(Cmp::Eq)?,
        "ge" => num(Cmp::Ge)?,
        "gt" => num(Cmp::Gt)?,
        "le" => num(Cmp::Le)?,
        "lt" => num(Cmp::Lt)?,
        "validatebyterange" => {
            let mut table = Box::new([false; 256]);
            for part in trimmed.split(',') {
                let (a, b) = part.trim().split_once('-').unwrap_or((part.trim(), part.trim()));
                let (a, b) = (a.trim().parse::<u8>(), b.trim().parse::<u8>());
                let (Ok(a), Ok(b)) = (a, b) else { return Err(format!("bad byte range {part}")) };
                (a..=b).for_each(|i| table[i as usize] = true);
            }
            bytes = vec![ByteSet::new(|b| !table[b as usize])];
            Op::ByteRange(table)
        }
        "validateurlencoding" => {
            bytes = vec![ByteSet::new(|b| b == b'%')];
            Op::UrlEncoding
        }
        "validateutf8encoding" => {
            bytes = vec![ByteSet::new(|b| !b.is_ascii())];
            Op::Utf8
        }
        "ipmatch" => Op::IpMatch(trimmed.split(',').map(|n| parse_net(n.trim())).collect::<Result<_, _>>()?),
        "ipmatchfromfile" | "ipmatchf" => {
            let text = std::fs::read_to_string(dir.join(trimmed)).map_err(|e| format!("{trimmed}: {e}"))?;
            Op::IpMatch(text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(parse_net).collect::<Result<_, _>>()?)
        }
        "detectsqli" => Op::SqlI,
        "detectxss" => {
            bytes = xss_bytes();
            Op::Xss
        }
        "unconditionalmatch" => Op::Always,
        "nomatch" => Op::Never,
        other => return Err(format!("unsupported operator @{other}")),
    };
    // One-byte phrases or an empty phrase would make the prefilter useless or wrong.
    let literals = literals.filter(|l| !l.is_empty() && l.iter().all(|x| !x.is_empty()));
    Ok((negate, op, if negate { Needs::default() } else { Needs { literals, bytes } }))
}

/// libinjection reports a tag, comment or doctype, all behind `<`, or the value
/// of an attribute, behind `=`.
pub(crate) fn xss_bytes() -> Vec<ByteSet> {
    vec![ByteSet::new(|b| b == b'<' || b == b'=')]
}

pub(crate) fn parse_net(s: &str) -> Result<(IpAddr, u8), Error> {
    let bad = || format!("bad network {s}");
    let (ip, bits) = s.split_once('/').map_or((s, None), |(a, b)| (a, Some(b)));
    let ip: IpAddr = ip.parse().map_err(|_| bad())?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = bits.map_or(Ok(max), |b| b.parse::<u8>().map_err(|_| bad()))?;
    if bits > max { Err(bad()) } else { Ok((ip, bits)) }
}

fn severity(s: &str) -> Result<u8, Error> {
    SEVERITIES.iter().position(|n| n.eq_ignore_ascii_case(s)).map(|i| i as u8)
        .or_else(|| s.parse().ok().filter(|n| *n < 8)).ok_or_else(|| format!("bad severity {s}"))
}

fn on_off(s: &str) -> Result<bool, Error> {
    match s.to_ascii_lowercase().as_str() {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("expected On or Off, got {s}")),
    }
}
fn limit_rejects(s: &str) -> Result<bool, Error> {
    match s.to_ascii_lowercase().as_str() {
        "reject" => Ok(true),
        "processpartial" => Ok(false),
        _ => Err(format!("expected Reject or ProcessPartial, got {s}")),
    }
}
fn mode(s: &str) -> Result<Mode, Error> {
    match s.to_ascii_lowercase().as_str() {
        "on" => Ok(Mode::On),
        "off" => Ok(Mode::Off),
        "detectiononly" => Ok(Mode::Detect),
        _ => Err(format!("bad SecRuleEngine value {s}")),
    }
}

fn parse_ctl(s: &str) -> Result<Ctl, Error> {
    let (name, value) = s.split_once('=').ok_or_else(|| format!("bad ctl {s}"))?;
    let split = || value.split_once(';').ok_or_else(|| format!("bad ctl {s}"));
    let target = |t: &str| parse_target(t.trim_start_matches('!'));
    Ok(match name.trim().to_ascii_lowercase().as_str() {
        "ruleengine" => Ctl::Engine(mode(value)?),
        "ruleremovebyid" => Ctl::Remove(Pick::Ids(parse_ranges(value)?), [].into()),
        "ruleremovebytag" => Ctl::Remove(Pick::Tag(regex(value)?), [].into()),
        "ruleremovetargetbyid" => Ctl::RemoveTarget(Pick::Ids(parse_ranges(split()?.0)?), [].into(), target(split()?.1)?),
        "ruleremovetargetbytag" => Ctl::RemoveTarget(Pick::Tag(regex(split()?.0)?), [].into(), target(split()?.1)?),
        "requestbodyprocessor" => Ctl::BodyProcessor(match value.to_ascii_uppercase().as_str() {
            "URLENCODED" => Processor::Urlencoded,
            "MULTIPART" => Processor::Multipart,
            "JSON" => Processor::Json,
            "XML" => Processor::Xml,
            _ => return Err(format!("unsupported body processor {value}")),
        }),
        "forcerequestbodyvariable" => Ctl::ForceBody(on_off(value)?),
        "requestbodyaccess" => Ctl::BodyAccess(on_off(value)?),
        "responsebodyaccess" => Ctl::RespBodyAccess(on_off(value)?),
        "auditengine" | "auditlogparts" | "debugloglevel" => Ctl::Nothing,
        other => return Err(format!("unsupported ctl {other}")),
    })
}

fn parse_setvar(s: &str) -> Result<Option<SetVar>, Error> {
    let (unset, s) = s.strip_prefix('!').map_or((false, s), |r| (true, r));
    let (name, value) = s.split_once('=').map_or((s, "1"), |(a, b)| (a, b));
    let (coll, key) = name.split_once(['.', ':']).ok_or_else(|| format!("bad setvar {s}"))?;
    if !coll.trim().eq_ignore_ascii_case("tx") {
        return Ok(None);
    }
    let key = compile_macro(&key.trim().to_ascii_lowercase())?;
    if unset {
        return Ok(Some(SetVar::Unset(key.into())));
    }
    Ok(Some(match value.as_bytes().first() {
        Some(b'+') => SetVar::Add(key.into(), compile_macro(&value[1..])?, 1),
        Some(b'-') => SetVar::Add(key.into(), compile_macro(&value[1..])?, -1),
        _ => SetVar::Set(key.into(), compile_macro(value)?),
    }))
}

impl Default for Parser {
    fn default() -> Self {
        Parser::new(true)
    }
}

impl Parser {
    /// `use_prefilter = false` exists to test that the prefilter changes nothing.
    pub fn new(use_prefilter: bool) -> Self {
        Parser {
            items: Default::default(), defaults: HashMap::new(), cfg: Settings::default(),
            warnings: Vec::new(), pending: None, ids: Default::default(), depth: 0, use_prefilter, naxsi: Default::default(),
        }
    }

    pub fn file(&mut self, path: &Path) -> Result<(), Error> {
        if self.depth > 16 {
            return Err(format!("{}: Include nested too deeply", path.display()));
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        self.depth += 1;
        let dir = path.parent().unwrap_or(Path::new("."));
        let r = self.text(&text, dir, &path.display().to_string());
        self.depth -= 1;
        r
    }

    pub fn text(&mut self, text: &str, dir: &Path, name: &str) -> Result<(), Error> {
        let (mut joined, mut start) = (String::new(), 0);
        for (n, line) in text.lines().enumerate() {
            if joined.is_empty() {
                start = n + 1;
                if line.trim_start().starts_with('#') {
                    continue;
                }
            }
            let line = line.trim_end_matches('\r');
            let line = if joined.is_empty() { line } else { line.trim_start() };
            if let Some(l) = line.strip_suffix('\\') {
                joined.push_str(l);
                continue;
            }
            joined.push_str(line);
            let full = std::mem::take(&mut joined);
            if !full.trim().is_empty() {
                self.directive(full.trim(), dir).map_err(|e| {
                    if e.contains(": line ") { e } else { format!("{name}: line {start}: {e}") }
                })?;
            }
        }
        if !joined.trim().is_empty() {
            return Err(format!("{name}: line {start}: file ends in a continued line"));
        }
        if self.pending.is_some() {
            return Err(format!("{name}: a chain is not finished"));
        }
        Ok(())
    }

    fn directive(&mut self, line: &str, dir: &Path) -> Result<(), Error> {
        let w = words(line)?;
        let arg = |i: usize| w.get(i).map(String::as_str).ok_or_else(|| format!("{} needs a value", w[0]));
        let name = w[0].to_ascii_lowercase();
        if self.pending.is_some() && name != "secrule" {
            return Err("the previous rule ends in `chain`, so a SecRule must follow".into());
        }
        let size = |s: &str| s.parse::<usize>().map_err(|_| format!("bad size {s}"));
        match name.as_str() {
            "mainrule" | "basicrule" | "checkrule" => {
                let line = line.trim_end().strip_suffix(';').ok_or("a NAXSI rule must end in ;")?;
                if let Some(rule) = self.naxsi.directive(&words(line)?)? {
                    if !self.ids.insert(rule.id) {
                        return Err(format!("duplicate rule id {}", rule.id));
                    }
                    self.items[1].push(Item::Rule(Box::new(rule)));
                }
            }
            "secrule" => {
                let targets = parse_targets(arg(1)?)?;
                let (negate, op, needs) = parse_op(arg(2)?, dir)?;
                self.rule(targets, negate, op, needs, w.get(3).map_or("", String::as_str))?;
            }
            "secaction" => self.rule(Vec::new(), false, Op::Always, Needs::default(), arg(1)?)?,
            "secmarker" => self.items.iter_mut().for_each(|p| p.push(Item::Marker(w[1..].join(" ")))),
            "secdefaultaction" => {
                let mut phase = 2;
                let mut d = Defaults { disruptive: Disruptive::None, status: 403, log: true, transforms: vec![] };
                for (k, v) in split_actions(arg(1)?)? {
                    match (k.as_str(), v.as_deref()) {
                        ("phase", Some(v)) => phase = parse_phase(v)?,
                        ("deny", _) => d.disruptive = Disruptive::Deny,
                        ("drop", _) => d.disruptive = Disruptive::Drop,
                        ("pass", _) => d.disruptive = Disruptive::None,
                        ("status", Some(v)) => d.status = v.parse().map_err(|_| "bad status")?,
                        ("log", _) => d.log = true,
                        ("nolog", _) => d.log = false,
                        ("auditlog" | "noauditlog", _) => {}
                        ("t", Some("none")) => d.transforms.clear(),
                        ("t", Some(v)) => d.transforms.push(transform::parse(v).ok_or(format!("unknown t:{v}"))?),
                        _ => return Err(format!("unsupported default action {k}")),
                    }
                }
                self.defaults.insert(phase, d);
            }
            "secruleengine" => self.cfg.mode = mode(arg(1)?)?,
            "secrequestbodyaccess" => self.cfg.body_access = on_off(arg(1)?)?,
            "secrequestbodylimit" => self.cfg.body_limit = size(arg(1)?)?,
            "secrequestbodylimitaction" => self.cfg.body_partial = !limit_rejects(arg(1)?)?,
            "secrequestbodynofileslimit" => self.cfg.no_files_limit = Some(size(arg(1)?)?),
            "secresponsebodyaccess" => self.cfg.resp_access = on_off(arg(1)?)?,
            "secresponsebodylimit" => self.cfg.resp_limit = size(arg(1)?)?,
            "secresponsebodylimitaction" => self.cfg.resp_reject = limit_rejects(arg(1)?)?,
            "secargumentseparator" => match arg(1)?.as_bytes() {
                [b] => self.cfg.separator = *b,
                _ => return Err("SecArgumentSeparator must be one character".into()),
            },
            "seccookieformat" if arg(1)? != "0" => return Err("only SecCookieFormat 0 is supported".into()),
            "secresponsebodymimetype" => self.cfg.resp_mime = w[1..].iter().map(|m| m.to_ascii_lowercase()).collect(),
            "secargumentslimit" => self.cfg.max_args = size(arg(1)?)?,
            "secrequestbodyjsondepthlimit" => self.cfg.json_depth = size(arg(1)?)?.min(512),
            "secruleremovebyid" => {
                let r = parse_ranges(&w[1..].join(" "))?;
                self.retain(|rule| !in_ranges(rule.id, &r));
            }
            "secruleremovebytag" => {
                let r = regex(arg(1)?)?;
                self.retain(|rule| !rule.tags.iter().any(|t| r.is_match(t.as_bytes())));
            }
            "secruleupdatetargetbyid" => {
                let (r, t) = (parse_ranges(arg(1)?)?, parse_targets(arg(2)?)?);
                self.update(&t, |rule| in_ranges(rule.id, &r));
            }
            "secruleupdatetargetbytag" => {
                let (r, t) = (regex(arg(1)?)?, parse_targets(arg(2)?)?);
                self.update(&t, |rule| rule.tags.iter().any(|x| r.is_match(x.as_bytes())));
            }
            "include" => {
                for path in expand(&dir.join(arg(1)?))? {
                    self.file(&path)?;
                }
            }
            // Logging, temp files and limits that nginx itself controls.
            "seccomponentsignature" | "secauditengine" | "secauditlog" | "secauditlogparts" | "secauditlogtype"
            | "secauditlogformat" | "secauditlogrelevantstatus" | "secauditlogstoragedir" | "secauditlogdirmode"
            | "secauditlogfilemode" | "secdebuglog" | "secdebugloglevel" | "sectmpdir" | "secdatadir"
            | "seccookieformat" | "secunicodemapfile" | "secstatusengine"
            | "secrequestbodyinmemorylimit" | "secpcrematchlimit"
            | "secpcrematchlimitrecursion" | "seccollectiontimeout" | "secuploaddir" | "secuploadkeepfiles"
            | "secuploadfilemode" | "secserversignature" | "sectmpsaveuploadedfiles" => {}
            _ => return Err(format!("unsupported directive {}", w[0])),
        }
        Ok(())
    }

    fn retain(&mut self, keep: impl Fn(&Rule) -> bool) {
        for p in &mut self.items {
            p.retain(|i| !matches!(i, Item::Rule(r) if !keep(r)));
        }
    }
    fn update(&mut self, extra: &[Target], hit: impl Fn(&Rule) -> bool) {
        for item in self.items.iter_mut().flatten() {
            if let Item::Rule(r) = item {
                if hit(r) {
                    r.links[0].targets.extend_from_slice(extra);
                }
            }
        }
    }

    fn rule(&mut self, targets: Vec<Target>, negate: bool, op: Op, needs: Needs, actions: &str) -> Result<(), Error> {
        let acts = split_actions(actions)?;
        let phase = match &self.pending {
            Some(r) => r.phase,
            None => acts.iter().rev().find(|a| a.0 == "phase").and_then(|a| a.1.as_deref()).map_or(Ok(2), parse_phase)?,
        };
        let d = self.defaults.get(&phase).cloned()
            .unwrap_or(Defaults { disruptive: Disruptive::None, status: 403, log: true, transforms: vec![] });
        let mut link = Link {
            targets, op, negate, transforms: d.transforms.clone(), chain_id: 0, tx: UNKNOWN, multi: false, capture: false,
            setvars: vec![], ctls: vec![], bit: None, group: 0, needs, count: false,
        };
        let first = self.pending.is_none();
        let mut rule = self.pending.take().unwrap_or(Rule {
            id: 0, phase, links: vec![], msg: Macro::default(), logdata: Macro::default(), tags: vec![],
            severity: None, disruptive: Disruptive::Block, status: d.status, log: d.log, skip: 0,
            skip_after: None, jump: 0,
        });
        let mut chain = false;
        for (k, v) in acts {
            let val = || v.clone().ok_or_else(|| format!("action {k} needs a value"));
            if !first && matches!(k.as_str(), "id" | "phase" | "deny" | "block" | "drop" | "pass" | "allow" | "redirect" | "skip" | "skipafter") {
                return Err(format!("{k} is only allowed on the first rule of a chain"));
            }
            match k.as_str() {
                "id" => rule.id = val()?.parse().map_err(|_| "bad id")?,
                "phase" => {}
                "msg" => rule.msg = compile_macro(&val()?)?,
                "logdata" => rule.logdata = compile_macro(&val()?)?,
                "tag" => rule.tags.push(val()?),
                "severity" => rule.severity = Some(severity(&val()?)?),
                "ver" | "rev" | "maturity" | "accuracy" | "auditlog" | "noauditlog" | "sanitisematched"
                | "sanitisematchedbytes" | "sanitisearg" | "sanitiserequestheader" => {}
                "deny" => rule.disruptive = Disruptive::Deny,
                "block" => rule.disruptive = Disruptive::Block,
                "drop" => rule.disruptive = Disruptive::Drop,
                "pass" => rule.disruptive = Disruptive::None,
                "allow" => rule.disruptive = Disruptive::Allow(match v.as_deref() {
                    None => AllowScope::All,
                    Some("phase") => AllowScope::Phase,
                    Some("request") => AllowScope::Request,
                    Some(o) => return Err(format!("bad allow:{o}")),
                }),
                "redirect" => {
                    rule.disruptive = Disruptive::Redirect(val()?.into_bytes());
                    if !(300..400).contains(&rule.status) {
                        rule.status = 302;
                    }
                }
                "status" => rule.status = val()?.parse().ok().filter(|s| (300..600).contains(s)).ok_or("bad status")?,
                "log" => rule.log = true,
                "nolog" => rule.log = false,
                "t" => match val()?.as_str() {
                    "none" => link.transforms.clear(),
                    t => link.transforms.push(transform::parse(t).ok_or(format!("unknown transformation t:{t}"))?),
                },
                "multimatch" => link.multi = true,
                "capture" => link.capture = true,
                "chain" => chain = true,
                "skip" => rule.skip = val()?.parse().map_err(|_| "bad skip")?,
                "skipafter" => rule.skip_after = Some(val()?),
                "ctl" => link.ctls.push(parse_ctl(&val()?)?),
                "setvar" => match parse_setvar(&val()?)? {
                    Some(s) => link.setvars.push(s),
                    None => self.warnings.push(format!("rule {}: setvar on a persistent collection is ignored", rule.id)),
                },
                "initcol" | "setuid" | "setsid" | "expirevar" | "deprecatevar" => {
                    self.warnings.push(format!("rule {}: {k} is ignored; persistent collections are not available", rule.id));
                }
                _ => return Err(format!("unsupported action {k}")),
            }
        }
        rule.links.push(link);
        if chain {
            self.pending = Some(rule);
            return Ok(());
        }
        if rule.id == 0 {
            return Err("a rule needs an id".into());
        }
        if !self.ids.insert(rule.id) {
            return Err(format!("duplicate rule id {}", rule.id));
        }
        if rule.disruptive == Disruptive::Block {
            rule.disruptive = d.disruptive;
        }
        self.items[phase - 1].push(Item::Rule(Box::new(rule)));
        Ok(())
    }

    pub fn finish(mut self) -> Result<RuleSet, Error> {
        self.cfg.naxsi = self.naxsi.has_rules();
        std::mem::take(&mut self.naxsi).finish(&mut self.items[1])?;
        let mut chains: Vec<Chain> = vec![];
        let mut chain_index: HashMap<Chain, usize> = HashMap::new();
        let mut groups: Vec<Group> = vec![];
        let mut group_index: HashMap<String, usize> = HashMap::new();
        let mut literals: HashMap<Vec<u8>, Vec<u32>> = HashMap::new();
        let mut byte_sets: Vec<ByteSet> = vec![];
        let (mut without_literal, mut needs): (Vec<usize>, Vec<(u32, u128)>) = (vec![], vec![]);
        let mut next_bit = 0;
        let mut count = 0;
        for (phase, items) in self.items.iter_mut().enumerate() {
            let markers: Vec<(usize, String)> = items.iter().enumerate()
                .filter_map(|(i, it)| if let Item::Marker(m) = it { Some((i, m.clone())) } else { None }).collect();
            for (i, item) in items.iter_mut().enumerate() {
                let Item::Rule(rule) = item else { continue };
                count += 1;
                if let Some(m) = &rule.skip_after {
                    rule.jump = markers.iter().find(|(j, name)| *j > i && name == m).map(|(j, _)| *j)
                        .ok_or_else(|| format!("rule {}: skipAfter:{m} has no marker after it", rule.id))?;
                }
                for link in &mut rule.links {
                    link.chain_id = *chain_index.entry(Chain { steps: link.transforms.clone(), all: link.transforms.iter().fold(0, |a, t| a | transform::bit(*t)), multi: link.multi }).or_insert_with_key(|c| {
                        chains.push(c.clone());
                        chains.len() - 1
                    });
                    let Needs { literals: lits, bytes } = std::mem::take(&mut link.needs);
                    if !self.use_prefilter || link.targets.iter().any(|t| t.count || (t.var.dynamic() && !t.exclude)) {
                        continue;
                    }
                    let mut mask = 0u128;
                    // Checked for every value, so only where literals do not help.
                    for set in bytes.into_iter().filter(|_| lits.is_none()) {
                        // One past the end if new; dropping a set beyond 128 is safe.
                        let n = byte_sets.iter().position(|s| *s == set).unwrap_or(byte_sets.len());
                        if n == byte_sets.len() && n < 128 {
                            byte_sets.push(set);
                        }
                        mask |= if n < 128 { 1 << n } else { 0 };
                    }
                    if lits.is_none() && mask == 0 {
                        continue;
                    }
                    let bit = next_bit;
                    next_bit += 1;
                    if lits.is_none() {
                        without_literal.push(bit);
                    }
                    let mut lits: Vec<_> = lits.into_iter().flatten().map(|l| part(&l)).collect();
                    lits.sort();
                    lits.dedup();
                    for l in lits {
                        literals.entry(l).or_default().push(bit as u32);
                    }
                    if mask != 0 {
                        needs.push((bit as u32, mask));
                    }
                    link.bit = Some(bit);
                    let key = format!("{phase}/{}/{:?}", link.chain_id, link.targets);
                    link.group = *group_index.entry(key).or_insert_with(|| {
                        groups.push(Group { targets: link.targets.clone(), chain_id: link.chain_id });
                        groups.len() - 1
                    });
                }
            }
        }
        let prefilter = if next_bit == 0 {
            None
        } else {
            let (pats, bits): (Vec<_>, Vec<_>) = literals.into_iter().unzip();
            let mut start = vec![0u64; next_bit.div_ceil(64)];
            without_literal.iter().for_each(|b| start[b / 64] |= 1 << (b % 64));
            let sets_of = Box::new(std::array::from_fn(|b| byte_sets.iter().enumerate()
                .filter(|(_, s)| s.has(b as u8)).fold(0, |m, (n, _)| m | 1 << n)));
            Some(Prefilter { ac: build_prefilter(&pats)?, bits, start, sets_of, needs })
        };
        let known: Vec<(u32, Vec<String>)> = self.items.iter().flatten()
            .filter_map(|i| if let Item::Rule(r) = i { Some((r.id, r.tags.clone())) } else { None }).collect();
        for item in self.items.iter_mut().flatten() {
            let Item::Rule(rule) = item else { continue };
            for ctl in rule.links.iter_mut().flat_map(|l| &mut l.ctls) {
                let (Ctl::Remove(pick, ids) | Ctl::RemoveTarget(pick, ids, _)) = ctl else { continue };
                let mut hit: Vec<u32> = known.iter().filter(|(id, tags)| match pick {
                    Pick::Ids(r) => in_ranges(*id, r),
                    Pick::Tag(re) => tags.iter().any(|t| re.is_match(t.as_bytes())),
                }).map(|k| k.0).collect();
                hit.sort_unstable();
                *ids = hit.into();
            }
        }
        let mut names = Names::default();
        (0..10).for_each(|n| { names.number(n.to_string().as_bytes()); });
        for item in self.items.iter_mut().flatten() {
            let Item::Rule(rule) = item else { continue };
            names.resolve(&mut rule.msg);
            names.resolve(&mut rule.logdata);
            for link in &mut rule.links {
                if let Op::StrEq(m) | Op::Contains(m) | Op::ContainsWord(m) | Op::BeginsWith(m) | Op::EndsWith(m) | Op::Within(m) | Op::Num(_, m) = &mut link.op {
                    names.resolve(m);
                }
                for s in &mut link.setvars {
                    let (SetVar::Set(key, _) | SetVar::Add(key, _, _) | SetVar::Unset(key)) = &mut *s;
                    match key {
                        Key::Fixed(name) => name.slot = names.number(&name.text),
                        Key::Made(m) => names.resolve(m),
                    }
                    if let SetVar::Set(_, m) | SetVar::Add(_, m, _) = s {
                        names.resolve(m);
                    }
                }
                if let ([Target { var: Var::Tx, sel: Sel::Key(k), count: false, exclude: false }], true) = (&link.targets[..], link.transforms.is_empty()) {
                    link.tx = names.number(k);
                }
            }
        }
        let gates = std::array::from_fn(|phase| self.items[phase].iter().map(|item| match item {
            Item::Rule(rule) => match &rule.links[0] {
                Link { bit: Some(bit), group, .. } => Gate { group: *group as u32, word: *bit as u32 / 64, mask: 1 << (bit % 64) },
                _ => Gate { group: NO_GROUP, word: 0, mask: 0 },
            },
            Item::Marker(_) => Gate { group: NO_GROUP, word: 0, mask: 0 },
        }).collect());
        self.warnings.sort();
        self.warnings.dedup();
        Ok(RuleSet { gates, names, phases: self.items, chains, prefilter, groups, cfg: self.cfg, warnings: self.warnings, rules: count })
    }
}

fn parse_phase(s: &str) -> Result<usize, Error> {
    match s.to_ascii_lowercase().as_str() {
        "1" => Ok(1),
        "2" | "request" => Ok(2),
        "3" => Ok(3),
        "4" | "response" => Ok(4),
        "5" | "logging" => Ok(5),
        _ => Err(format!("bad phase {s}")),
    }
}

/// Include accepts `*` in the last path component, sorted by name.
fn expand(path: &Path) -> Result<Vec<PathBuf>, Error> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let Some((pre, post)) = name.split_once('*') else { return Ok(vec![path.to_path_buf()]) };
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok).map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str())
            .is_some_and(|n| n.len() >= pre.len() + post.len() && n.starts_with(pre) && n.ends_with(post)))
        .collect();
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::Tx;
    use std::rc::Rc;

    fn load(rules: &str) -> Result<RuleSet, Error> {
        load_with(true, rules)
    }
    fn load_with(prefilter: bool, rules: &str) -> Result<RuleSet, Error> {
        let mut p = Parser::new(prefilter);
        p.text(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n{rules}"), ".".as_ref(), "t")?;
        p.finish()
    }
    /// Which rule stops the request, with and without prefilter; 0 for none.
    fn stopped_by(rules: &str, uri: &str, content_type: &str, body: &str) -> u32 {
        let [with, without] = [true, false].map(|prefilter| {
            stopped_in(load_with(prefilter, rules).unwrap(), uri, content_type, body)
        });
        assert_eq!(with, without, "the prefilter changes the result of {rules}");
        with
    }

    fn stopped_in(rules: RuleSet, uri: &str, content_type: &str, body: &str) -> u32 {
        let mut t = Tx::new(Rc::new(rules), None);
        t.connection(b"192.0.2.1", 1024, 8443, b"x");
        t.request_line(b"POST", uri.as_bytes(), b"HTTP/1.1", b"");
        t.request_header(b"Host", b"Shop.Example.:8443");
        if !content_type.is_empty() {
            t.request_header(b"Content-Type", content_type.as_bytes());
        }
        if !t.run(1) {
            t.request_body(body.as_bytes(), false);
            t.run(2);
        }
        t.verdict.as_ref().map_or(0, |v| v.rule)
    }

    #[test]
    fn the_prefilter_looks_for_what_is_not_ordinary() {
        let part = |l: &str| String::from_utf8(super::part(l.as_bytes())).unwrap();
        assert_eq!(part("eval("), "eval(");
        assert_eq!(part("xp_cmdshell"), "xp_cmdsh");
        assert_eq!(part("https://evil.example/"), "ttps://e");
        assert_eq!(part("document.cookie"), "ocument.");
        assert_eq!(part("application/json"), "applicat");
    }

    #[test]
    fn a_long_list_does_not_take_much_memory() {
        // Numbers in an order that shares few beginnings.
        let long: Vec<_> = (0..50_000u32).map(|n| format!("{:08x}", n.wrapping_mul(2_654_435_761)).into_bytes()).collect();
        let few = super::build_prefilter(&long[..100]).unwrap();
        let many = super::build_prefilter(&long).unwrap();
        assert_eq!((few.kind(), many.kind()), (super::AhoCorasickKind::DFA, super::AhoCorasickKind::ContiguousNFA));
        assert!(many.memory_usage() < super::MAX_DFA);
        assert!(many.is_match(&long[49_999]));
    }

    #[test]
    fn what_cannot_work_as_written_is_a_load_error() {
        for bad in [
            "SecRequestBodyLimitAction Rejcet",
            r#"SecRule ARGS:/a\/|ARGS:/b/ "@streq 1" "id:1,phase:2,deny""#,
            r#"SecRule ARGS:/a/junk/ "@streq 1" "id:1,phase:2,deny""#,
            r#"SecRule "ARGS:/a/ ARGS:/b/" "@streq 1" "id:1,phase:2,deny""#,
            r#"SecRule ARGS:'/a/'junk/ "@streq 1" "id:1,phase:2,deny""#,
            "SecResponseBodyLimitAction Partial",
            "SecArgumentSeparator ab",
            "SecCookieFormat 1",
            "SecNoSuchThing On",
            r#"SecRule ARGS:/a|ARGS:b "@rx x" "id:1,phase:2,deny""#,
            r#"SecRule ARGS:/a\/|ARGS:b "@rx x" "id:1,phase:2,deny""#,
            r#"SecRule ARGS:// "@rx x" "id:1,phase:2,deny""#,
            r#"SecRule ARGS "@nosuch x" "id:1,phase:2,deny""#,
            r#"SecRule ARGS "@rx (?=x)" "id:1,phase:2,deny""#,
            r#"SecRule ARGS "@rx x" "id:1,phase:2,nosuch""#,
            r#"SecRule ARGS "@rx x" "phase:2,deny""#,
            "SecRule ARGS \"@rx x\" \"id:1,phase:2,deny\"\nSecRule ARGS \"@rx y\" \"id:1,phase:2,deny\"",
            "SecRule ARGS:a \"@streq 1\" \"id:1,phase:2,deny,chain\"\nSecRule ARGS:b \"@streq 2\" \"pass\"",
            "SecRule ARGS:a \"@streq 1\" \"id:1,phase:2,deny,chain\"",
            r#"SecRule ARGS "@rx x" "id:1,phase:2,pass,skipAfter:NOWHERE""#,
        ] {
            assert!(load(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn selectors_may_hold_separators_and_escaped_slashes() {
        let rule = r#"SecRule ARGS:/^(?:a|b,c)$/|ARGS:/x\/y\\/|ARGS:d "@streq 1" "id:1,phase:2,deny""#;
        for (uri, want) in [("/?a=1", 1), ("/?b,c=1", 1), ("/?x/y%5C=1", 1), ("/?d=1", 1), ("/?e=1", 0)] {
            assert_eq!(stopped_by(rule, uri, "", ""), want, "{uri}");
        }
    }

    #[test]
    fn variables_about_the_connection_and_host_are_filled() {
        for rule in [
            r#"SecRule PATH_INFO "@streq /a b" "id:1,phase:1,deny""#,
            r#"SecRule SERVER_NAME "@streq shop.example" "id:1,phase:1,deny""#,
            r#"SecRule SERVER_PORT "@eq 8443" "id:1,phase:1,deny""#,
            r#"SecRule REMOTE_PORT "@eq 1024" "id:1,phase:1,deny""#,
        ] {
            assert_eq!(stopped_by(rule, "/a%20b?c", "", ""), 1, "{rule}");
        }
    }

    #[test]
    fn skip_after_stops_at_the_nearest_marker() {
        let rules = "SecAction \"id:1,phase:2,pass,nolog,skipAfter:END\"\nSecAction \"id:2,phase:2,deny\"\nSecMarker END\n\
                     SecAction \"id:3,phase:2,deny\"\nSecMarker END";
        assert_eq!(stopped_by(rules, "/", "", ""), 3);
    }

    #[test]
    fn body_without_files_has_its_own_limit() {
        let rules = "SecRequestBodyNoFilesLimit 200\nSecRule REQBODY_ERROR \"!@eq 0\" \"id:1,phase:2,deny\"";
        let long = "x".repeat(300);
        let part = |d: &str| format!("--b\r\nContent-Disposition: form-data; name=\"a\"{d}\r\n\r\n{long}\r\n--b--\r\n");
        let multi = "multipart/form-data; boundary=b";
        assert_eq!(stopped_by(rules, "/", "application/x-www-form-urlencoded", "a=1"), 0);
        assert_eq!(stopped_by(rules, "/", "application/x-www-form-urlencoded", &long), 1);
        assert_eq!(stopped_by(rules, "/", "text/plain", &long), 1);
        let start = "SecRequestBodyNoFilesLimit 200\nSecRule ARGS:a \"@streq 1\" \"id:2,phase:2,deny\"";
        assert_eq!(stopped_by(start, "/", "application/x-www-form-urlencoded", &format!("a=1&{long}")), 2);
        assert_eq!(stopped_by(rules, "/", multi, &part("; filename=\"f\"")), 0);
        assert_eq!(stopped_by(rules, "/", multi, &part("")), 1);
        assert_eq!(stopped_by(rules, "/", multi, &part("; filename=\"\"")), 1);
    }

    #[test]
    fn argument_separator_applies_to_query_and_body() {
        let rules = "SecArgumentSeparator ;\nSecRule ARGS:b \"@streq x&y\" \"id:1,phase:2,deny\"";
        assert_eq!(stopped_by(rules, "/?a=1;b=x&y", "", ""), 1);
        assert_eq!(stopped_by(rules, "/", "application/x-www-form-urlencoded", "a=1;b=x&y"), 1);
    }

    #[test]
    fn quotes_in_actions_keep_blanks_and_end_after_an_escaped_backslash() {
        let a = split_actions(r"id:1, msg:' a, b ' ,setvar:'tx.s= ',logdata:'c\\',t:none,tag:'it\'s'").unwrap();
        let v: Vec<_> = a.iter().map(|(k, v)| format!("{k}={}", v.as_deref().unwrap_or("-"))).collect();
        assert_eq!(v, ["id=1", "msg= a, b ", "setvar=tx.s= ", r"logdata=c\", "t=none", "tag=it's"]);
        assert!(split_actions("msg:'open").is_err());
        for (text, want) in [(r"msg:'a\\\''", r"a\'"), (r"msg:'a\\\\'", r"a\\"), (r"msg:'a\\b'", r"a\\b")] {
            assert_eq!(split_actions(text).unwrap()[0].1.as_deref(), Some(want), "{text}");
        }
    }

    #[test]
    fn prefilter_does_not_change_the_result() {
        let rules = "SecRule ARGS \"@pm evil bad\" \"id:1,phase:2,pass,nolog,setvar:tx.a=1\"\nSecRule TX:a \"@eq 1\" \"id:2,phase:2,deny\"";
        assert_eq!(stopped_by(rules, "/?q=some+EVIL+text", "", ""), 2);
        assert_eq!(stopped_by(rules, "/?q=fine", "", ""), 0);
    }
}
