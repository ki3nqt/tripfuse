//! One transaction: collects variables, runs the rules, remembers the outcome.

use crate::body;
use crate::budget::Budget;
use crate::decoys::{place, Decoys, Used};
use crate::seclang::*;
use crate::transform::{self, find, T};
use std::collections::HashMap;
use std::net::IpAddr;
use std::rc::Rc;

type Bytes = Rc<[u8]>;

struct Val {
    key: Bytes,
    /// Index into the interned texts.
    text: u32,
}

/// A distinct byte string seen in this transaction. Equal values, and values a
/// transformation leaves alone, share one entry and so are examined once.
struct Text {
    bytes: Bytes,
    /// Its rule bits in Tx::bits are known.
    scanned: bool,
    /// Searched for planted values.
    searched: u8, // places where planted values were looked for in it
    may_change: transform::Steps,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Deny(u16),
    Drop,
    Redirect(u16, Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct Verdict {
    pub rule: u32,
    pub action: Action,
}

#[derive(Debug, Clone)]
pub struct Hit {
    pub rule: u32,
    pub phase: usize,
    pub severity: Option<u8>,
    pub msg: Vec<u8>,
    pub data: Vec<u8>,
    pub var: Vec<u8>,
    pub blocked: bool,
}

/// One matched value, waiting for its rule's actions.
struct Matched {
    name: Vec<u8>,
    value: Bytes,
}

pub struct Tx {
    rules: Rc<RuleSet>,
    vars: Vec<Vec<u32>>,
    vals: Vec<Val>,
    texts: Vec<Text>,
    index: HashMap<Bytes, u32>,
    /// For each text one bit per rule: could it match? See Prefilter.
    bits: Vec<u64>,
    /// [text * chains + chain] -> transformed text + 1, or 0 if not computed.
    /// For a multiMatch chain it is the place in `stages` + 1.
    done: Vec<u32>,
    /// Same per single transformation: many chains start with the same steps.
    steps: Vec<[u32; transform::COUNT]>,
    /// For multiMatch chains, lists of all intermediate texts, one after the
    /// other, each with its length in front.
    stages: Vec<u32>,
    /// Rules that could match something in a whole collection.
    unions: Unions,
    /// The same for what a group of rules looks at.
    groups: Unions,
    /// TX variables by number, see Names, and those that no rule mentions.
    tx: Vec<Option<Bytes>>,
    more_tx: HashMap<Vec<u8>, Bytes>,
    matched: Vec<Matched>,
    pub mode: Mode,
    pub hits: Vec<Hit>,
    pub verdict: Option<Verdict>,
    /// What would have been done if detection-only were off.
    pub would: Option<Verdict>,
    allow_all: bool,
    allow_request: bool,
    removed: std::collections::HashSet<u32>,
    excluded: Vec<(Rc<[u32]>, Target)>,
    processor: Option<Processor>,
    force_body: bool,
    pub body_access: bool,
    pub resp_access: bool,
    remote: Option<IpAddr>,
    content_type: Vec<u8>,
    /// How many Content-Type headers there were.
    content_types: usize,
    body_failed: bool,
    resp_type: Vec<u8>,
    /// Looked for in every value of the request, as the rules see it.
    decoys: Option<Rc<Decoys>>,
    pub used: Used,
    budget: Budget,
    /// Nothing of the request is still to come.
    complete: bool,
    /// Time spent per rule, for examples/profile.rs.
    #[cfg(feature = "trace")]
    pub trace: std::rc::Rc<std::cell::RefCell<HashMap<u32, u128>>>,
}

/// What a chain makes of one text.
enum Seen {
    One(u32),
    /// Places in Tx::stages.
    List(std::ops::Range<usize>),
}

/// Rule bits by number, until something they were made from changes.
#[derive(Default)]
struct Unions {
    /// Which set in `bits` + 1, or 0 if not known.
    at: Vec<u32>,
    /// One set after the other.
    bits: Vec<u64>,
    words: usize,
}

impl Unions {
    fn clear(&mut self, size: usize, words: usize) {
        self.words = words;
        self.at.clear();
        self.at.resize(size, 0);
        self.bits.clear();
    }
    fn get(&self, n: usize) -> Option<&[u64]> {
        (self.at[n] as usize).checked_sub(1).map(|i| &self.bits[i * self.words..][..self.words])
    }
    /// An empty set behind the others; the place where it begins.
    fn begin(&mut self) -> usize {
        let start = self.bits.len();
        self.bits.resize(start + self.words, 0);
        start
    }
    /// The last set belongs to `n`.
    fn keep(&mut self, n: usize) {
        self.at[n] = (self.bits.len() / self.words) as u32;
    }
}

/// Overlapping occurrences of lower-case `s` in `v`, ignoring case.
fn occurrences(v: &[u8], s: &[u8]) -> usize {
    if s.is_empty() { 0 } else { v.windows(s.len()).filter(|w| w.eq_ignore_ascii_case(s)).count() }
}

fn has(bits: &[u64], bit: usize) -> bool {
    bits[bit / 64] >> (bit % 64) & 1 == 1
}

/// Letters, digits and _ only: a single token, which is never an injection.
/// Skips the tokenizer for most form values. See the test below.
fn one_word(v: &[u8]) -> bool {
    v.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn atoi(s: &[u8]) -> i64 {
    let s = transform::trim(s, true, false);
    let (neg, digits) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let n = digits.iter().take_while(|b| b.is_ascii_digit())
        .fold(0i64, |a, b| a.saturating_mul(10).saturating_add((b - b'0') as i64));
    if neg { -n } else { n }
}

/// The host without its port, lower case, without a dot at the end.
fn server_name(host: &[u8]) -> Vec<u8> {
    let end = match host.first() {
        Some(b'[') => host.iter().position(|b| *b == b']').map(|n| n + 1),
        _ => host.iter().position(|b| *b == b':'),
    };
    let mut name = host[..end.unwrap_or(host.len())].to_ascii_lowercase();
    while name.last() == Some(&b'.') {
        name.pop();
    }
    name
}

fn in_net(ip: IpAddr, (net, bits): &(IpAddr, u8)) -> bool {
    let shift = |max: u32| max - *bits as u32;
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => *bits == 0 || u32::from(a) >> shift(32) == u32::from(*b) >> shift(32),
        (IpAddr::V6(a), IpAddr::V6(b)) => *bits == 0 || u128::from(a) >> shift(128) == u128::from(*b) >> shift(128),
        (IpAddr::V6(a), IpAddr::V4(_)) => a.to_ipv4_mapped().is_some_and(|a| in_net(a.into(), &(*net, *bits))),
        _ => false,
    }
}

/// For planted values, see `decoys::place`.
fn place_of(var: Var, key: &[u8], val: &[u8]) -> u8 {
    match var {
        Var::ReqHeaders => place::of_header(key, val),
        Var::ReqHeadersNames => place::HEADER,
        Var::Cookies | Var::CookiesNames => place::COOKIE,
        Var::ArgsPost | Var::ArgsPostNames | Var::Body | Var::Files | Var::FilesNames | Var::PartHeaders
        | Var::MultipartFilename | Var::MultipartName | Var::Xml => place::BODY,
        _ => place::URL,
    }
}

/// The tables of a transaction. They are the same size for most requests, so
/// the next one gets them, empty.
#[derive(Default)]
struct Tables {
    vars: Vec<Vec<u32>>,
    vals: Vec<Val>,
    texts: Vec<Text>,
    index: HashMap<Bytes, u32>,
    bits: Vec<u64>,
    done: Vec<u32>,
    steps: Vec<[u32; transform::COUNT]>,
    stages: Vec<u32>,
    unions: Unions,
    groups: Unions,
    tx: Vec<Option<Bytes>>,
}

/// So many are kept, for requests that a worker has at the same time.
const SPARE: usize = 8;
/// Of all together. An unusual request must not cost memory for good; one with
/// 1,000 parameters needs about 1 MB.
const MAX_SPARE_BYTES: usize = 4 << 20;

thread_local! {
    static TABLES: std::cell::RefCell<Vec<Tables>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl Tables {
    fn bytes(&self) -> usize {
        use std::mem::size_of;
        self.vars.iter().map(|v| v.capacity() * 4).sum::<usize>() + self.vals.capacity() * size_of::<Val>()
            + self.texts.capacity() * size_of::<Text>() + self.index.capacity() * size_of::<(Bytes, u32)>()
            + (self.bits.capacity() + self.unions.bits.capacity() + self.groups.bits.capacity()) * 8
            + (self.done.capacity() + self.stages.capacity()) * 4 + self.steps.capacity() * size_of::<[u32; transform::COUNT]>()
    }
    /// Nothing of a request may be left when the next one gets the tables.
    fn clear(&mut self) {
        let Tables { vars, vals, texts, index, bits, done, steps, stages, unions, groups, tx } = self;
        vars.iter_mut().for_each(Vec::clear);
        vals.clear();
        texts.clear();
        index.clear();
        bits.clear();
        done.clear();
        steps.clear();
        stages.clear();
        unions.clear(0, 0);
        groups.clear(0, 0);
        tx.clear();
    }
}

impl Drop for Tx {
    fn drop(&mut self) {
        use std::mem::take;
        let mut t = Tables {
            vars: take(&mut self.vars), vals: take(&mut self.vals), texts: take(&mut self.texts), index: take(&mut self.index),
            bits: take(&mut self.bits), done: take(&mut self.done), steps: take(&mut self.steps), stages: take(&mut self.stages),
            unions: take(&mut self.unions), groups: take(&mut self.groups), tx: take(&mut self.tx),
        };
        let bytes = t.bytes();
        if bytes > MAX_SPARE_BYTES {
            return;
        }
        t.clear();
        // Not there any more when the thread ends.
        let _ = TABLES.try_with(|all| {
            if let Ok(mut all) = all.try_borrow_mut() {
                if all.len() < SPARE && bytes + all.iter().map(Tables::bytes).sum::<usize>() <= MAX_SPARE_BYTES {
                    all.push(t);
                }
            }
        });
    }
}

impl Tx {
    pub fn new(rules: Rc<RuleSet>, mode: Option<Mode>) -> Tx {
        let mut t = TABLES.with(|all| all.borrow_mut().pop()).unwrap_or_default();
        t.vars.resize(VAR_COUNT, Vec::new());
        t.tx.resize(rules.names.list.len(), None);
        let c = &rules.cfg;
        Tx {
            vars: t.vars, vals: t.vals, texts: t.texts, index: t.index, bits: t.bits, done: t.done, steps: t.steps, stages: t.stages,
            unions: t.unions, groups: t.groups, tx: t.tx, more_tx: HashMap::new(), matched: vec![], mode: mode.unwrap_or(c.mode),
            hits: vec![], verdict: None, would: None, allow_all: false, allow_request: false,
            removed: Default::default(), excluded: vec![], processor: None, force_body: false,
            body_access: c.body_access, resp_access: c.resp_access, remote: None, content_type: vec![], content_types: 0, body_failed: false,
            resp_type: vec![], decoys: None, used: Used::default(), budget: Budget::default(), complete: false, #[cfg(feature = "trace")] trace: Default::default(), rules,
        }
    }

    fn put(&mut self, var: Var, key: &[u8], val: &[u8]) {
        let text = self.intern(val);
        if let Some(d) = self.decoys.as_ref().filter(|_| !self.complete) {
            // The text may be known already as what a rule decoded.
            // Once for each place: what a link can put into the URL says less
            // than the same value in the body.
            let place = place_of(var, key, val);
            let searched = &mut self.texts[text as usize].searched;
            if *searched & place == 0 {
                *searched |= place;
                d.look(val, place, &mut self.used);
            }
        }
        self.vals.push(Val { key: key.into(), text });
        self.vars[var as usize].push(self.vals.len() as u32 - 1);
    }
    fn intern(&mut self, bytes: &[u8]) -> u32 {
        if let Some(i) = self.index.get(bytes) {
            return *i;
        }
        let bytes: Bytes = bytes.into();
        let i = self.texts.len() as u32;
        self.index.insert(bytes.clone(), i);
        let may_change = transform::may_change(&bytes);
        self.texts.push(Text { bytes, scanned: false, searched: 0, may_change });
        self.bits.resize(self.texts.len() * self.rules.words(), 0);
        self.done.resize(self.texts.len() * self.rules.chains.len(), 0);
        self.steps.push([0; transform::COUNT]);
        i
    }
    /// Replace a single-valued variable.
    fn set(&mut self, var: Var, val: &[u8]) {
        self.vars[var as usize].clear();
        self.put(var, b"", val);
    }
    fn arg(&mut self, post: bool, key: &[u8], val: &[u8]) {
        let (v, n) = if post { (Var::ArgsPost, Var::ArgsPostNames) } else { (Var::ArgsGet, Var::ArgsGetNames) };
        self.put(v, key, val);
        self.put(n, key, key);
        // ARGS shares the value ids, and with them the transformation cache.
        let id = self.vals.len() as u32;
        self.vars[Var::Args as usize].push(id - 2);
        self.vars[Var::ArgsNames as usize].push(id - 1);
    }
    pub fn set_tx(&mut self, key: &str, val: &[u8]) {
        self.store(key.as_bytes(), Some(val.into()));
    }
    pub fn get_tx(&self, key: &str) -> Option<&[u8]> {
        self.look_up(key.as_bytes()).map(|v| &v[..])
    }
    fn look_up(&self, name: &[u8]) -> Option<&Bytes> {
        match self.rules.names.find(name) {
            Some(n) => self.tx[n as usize].as_ref(),
            None => self.more_tx.get(name),
        }
    }
    fn store(&mut self, name: &[u8], val: Option<Bytes>) {
        match (self.rules.names.find(name), val) {
            (Some(n), val) => self.tx[n as usize] = val,
            (None, Some(val)) => { self.more_tx.insert(name.to_vec(), val); }
            (None, None) => { self.more_tx.remove(name); }
        }
    }
    fn tx_value(&self, name: &Name) -> Option<&Bytes> {
        match self.tx.get(name.slot as usize) {
            Some(v) => v.as_ref(),
            None => self.look_up(&name.text),
        }
    }

    // -------------------------------------------------------------- input

    /// Times small requests too, which costs a few readings of the clock.
    /// `on`: work for this request begins; otherwise the worker turns to others.
    pub fn measure(&mut self, on: bool) {
        self.budget.exact = true;
        if on {
            self.budget.resume();
        } else {
            self.budget.pause();
        }
    }

    /// Processor time for all phases together. When it is used up, a request is
    /// refused: what was not examined must not pass as harmless.
    pub fn limit_time(&mut self, limit: std::time::Duration) {
        self.budget.limit(limit);
    }
    /// Nanoseconds. For a transaction that goes on where this one ends.
    pub fn time_spent(&self) -> u64 {
        self.budget.spent()
    }
    pub fn add_time(&mut self, nanoseconds: u64) {
        self.budget.add(nanoseconds);
    }
    pub fn out_of_time(&self) -> bool {
        self.budget.over
    }

    /// Call before anything of the request is passed in.
    pub fn watch(&mut self, decoys: Rc<Decoys>) {
        self.decoys = Some(decoys);
    }

    pub fn decoy_path(&self, id: u64) -> &str {
        self.decoys.as_ref().map_or("", |d| d.path(id))
    }

    /// Did a page of somebody else make a browser send this request? Browsers
    /// say so; other clients can claim it, which only spares them a hold.
    pub fn from_elsewhere(&self) -> bool {
        let header = |name: &[u8]| self.vars[Var::ReqHeaders as usize].iter().map(|v| &self.vals[*v as usize])
            .find(|v| v.key.eq_ignore_ascii_case(name)).map(|v| &self.texts[v.text as usize].bytes[..]);
        if header(b"sec-fetch-site").is_some_and(|s| s != b"same-origin" && s != b"none") {
            return true;
        }
        header(b"origin").is_some_and(|o| {
            let host = o.windows(3).position(|w| w == b"://").map(|n| &o[n + 3..]);
            host.is_none() || !host.zip(header(b"host")).is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        })
    }

    /// How sure it is that the sender knows the planted value that it sent.
    /// 0: a link can have put it there. 1: hardly by accident, but a page can
    /// have passed on what a link gave it, so this is no reason to refuse
    /// anything. 2: only somebody who set the header on purpose.
    pub fn evidence(&self) -> u8 {
        let browser = || self.vars[Var::ReqHeaders as usize].iter().map(|v| &self.vals[*v as usize]).any(|v| {
            v.key.eq_ignore_ascii_case(b"sec-fetch-site") || (v.key.eq_ignore_ascii_case(b"user-agent")
                && self.texts[v.text as usize].bytes.windows(8).any(|w| w == b"Mozilla/"))
        });
        if self.from_elsewhere() {
            0
        } else if self.used.deliberate {
            2
        } else {
            // A browser sends Basic credentials from a link, and again with
            // every request that follows.
            (self.used.places & (place::BODY | place::HEADER) != 0 || (self.used.places & place::BASIC != 0 && !browser())) as u8
        }
    }

    pub fn connection(&mut self, remote: &[u8], remote_port: u16, server_port: u16, unique_id: &[u8]) {
        self.set(Var::RemotePort, remote_port.to_string().as_bytes());
        self.set(Var::ServerPort, server_port.to_string().as_bytes());
        self.remote = std::str::from_utf8(remote).ok().and_then(|s| s.parse().ok());
        self.set(Var::RemoteAddr, remote);
        self.set(Var::UniqueId, unique_id);
    }

    pub fn request_line(&mut self, method: &[u8], uri: &[u8], protocol: &[u8], line: &[u8]) {
        self.set(Var::Method, method);
        self.set(Var::Protocol, protocol);
        self.set(Var::ReqLine, line);
        self.set(Var::UriRaw, uri);
        // REQUEST_URI leaves out scheme and host; the fragment is never decoded away.
        let scheme = uri.iter().take_while(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b)).count();
        let mut rel = uri;
        if scheme > 0 && uri[scheme..].starts_with(b"://") {
            let rest = &uri[scheme + 3..];
            rel = &rest[rest.iter().position(|b| b"/?#".contains(b)).unwrap_or(rest.len())..];
        }
        // For `GET http://host?a=1` nginx passes on `?a=1`.
        let rooted;
        if rel.is_empty() || rel[0] == b'?' {
            rooted = [b"/", rel].concat();
            rel = &rooted;
        }
        self.set(Var::Uri, rel);
        let (path, query) = match rel.iter().position(|b| *b == b'?') {
            Some(i) => (&rel[..i], &rel[i + 1..]),
            None => (rel, &b""[..]),
        };
        // Decoded once, as the server does; rules decode further where it matters.
        let path = &transform::path_decode(path)[..];
        self.set(Var::Filename, path);
        self.set(Var::PathInfo, path);
        self.set(Var::Basename, path.rsplit(|b| *b == b'/' || *b == b'\\').next().unwrap_or(b""));
        self.set(Var::Query, query);
        let max = self.rules.cfg.max_args;
        for (n, (k, v)) in body::urlencoded(query, self.rules.clone().cfg.separator).enumerate() {
            if n >= max {
                self.body_error("too many query arguments");
                break;
            }
            self.arg(false, &k, &v);
        }
    }

    pub fn request_header(&mut self, name: &[u8], value: &[u8]) {
        self.put(Var::ReqHeaders, name, value);
        self.put(Var::ReqHeadersNames, name, name);
        if let Some(d) = &self.decoys {
            d.look_header(name, value, &mut self.used);
        }
        if name.eq_ignore_ascii_case(b"cookie") {
            for c in value.split(|b| *b == b';') {
                let c = transform::trim_blank(c);
                if c.is_empty() {
                    continue;
                }
                // Without `=`, browsers and Python take the text for the value of
                // a cookie without a name, others for a name. Rules see both.
                let (name, value) = match c.iter().position(|b| *b == b'=') {
                    Some(i) => (transform::trim_blank(&c[..i]), transform::trim_blank(&c[i + 1..])),
                    None => (c, c),
                };
                self.put(Var::Cookies, name, value);
                self.put(Var::CookiesNames, name, name);
            }
        } else if name.eq_ignore_ascii_case(b"host") {
            self.set(Var::ServerName, &server_name(value));
        } else if name.eq_ignore_ascii_case(b"content-type") {
            self.content_types += 1;
            self.content_type = transform::trim_blank(value).to_vec();
        }
    }

    pub fn response_status(&mut self, status: u16, protocol: &[u8]) {
        self.complete = true;
        self.set(Var::RespStatus, status.to_string().as_bytes());
        self.set(Var::RespProtocol, protocol);
    }
    pub fn response_header(&mut self, name: &[u8], value: &[u8]) {
        self.put(Var::RespHeaders, name, value);
        self.put(Var::RespHeadersNames, name, name);
        if name.eq_ignore_ascii_case(b"content-type") {
            self.resp_type = value.to_ascii_lowercase();
            self.set(Var::RespContentType, value);
        }
    }

    fn body_error(&mut self, msg: &str) {
        self.body_failed = true;
        for v in [Var::ReqbodyError, Var::ReqbodyProcError] {
            self.set(v, b"1");
        }
        for v in [Var::ReqbodyErrorMsg, Var::ReqbodyProcErrorMsg] {
            self.set(v, msg.as_bytes());
        }
    }

    /// Chosen by a rule, or else by Content-Type.
    fn body_processor(&self) -> Option<Processor> {
        self.processor.or_else(|| {
            match &body::media_type(&self.content_type).to_ascii_lowercase()[..] {
                b"application/x-www-form-urlencoded" => Some(Processor::Urlencoded),
                b"multipart/form-data" => Some(Processor::Multipart),
                // NAXSI needs no rule for this
                b"application/json" if self.rules.cfg.naxsi => Some(Processor::Json),
                _ => None,
            }
        })
    }

    /// `overflow`: the body was longer than the limit and `data` is only its start.
    pub fn request_body(&mut self, data: &[u8], overflow: bool) {
        self.budget.resume();
        self.budget.take(data.len());
        if !self.budget.over {
            self.parse_body(data, overflow);
        }
        self.budget.take(data.len());
        self.budget.pause();
    }

    fn parse_body(&mut self, mut data: &[u8], overflow: bool) {
        let proc = self.body_processor();
        self.set(Var::BodyLength, data.len().to_string().as_bytes());
        self.set(Var::InboundOverflow, if overflow { b"1" } else { b"0" });
        if data.is_empty() {
            return;
        }
        // Uploaded files may be large; anything else over this limit is not
        // worth the time it takes to parse.
        let no_files = self.rules.cfg.no_files_limit.unwrap_or(usize::MAX);
        const NO_FILES: &str = "body without files is over SecRequestBodyNoFilesLimit";
        if proc != Some(Processor::Multipart) && data.len() > no_files {
            self.set(Var::InboundOverflow, b"1");
            self.body_error(NO_FILES);
            data = &data[..no_files]; // rules still see the start of it
        }
        // Which one the application goes by is anyone's guess.
        if self.content_types > 1 {
            self.body_error("more than one Content-Type");
        }
        if !self.content_type.is_empty() && !body::charset(&self.content_type).is_ok_and(|c| c.is_none_or(|c| body::ascii_based(&c))) {
            self.body_error("charset of the body is not supported");
        }
        let (depth, max) = (self.rules.cfg.json_depth, self.rules.cfg.max_args);
        let name: &[u8] = match proc {
            Some(Processor::Urlencoded) => {
                for (n, (k, v)) in body::urlencoded(data, self.rules.clone().cfg.separator).enumerate() {
                    if n >= max {
                        self.body_error("too many arguments");
                        break;
                    }
                    self.arg(true, &k, &v);
                }
                b"URLENCODED"
            }
            Some(Processor::Multipart) => {
                match body::multipart(data, &self.content_type, max) {
                    Ok(m) => {
                        let files: usize = m.files.iter().filter(|f| !f.1.is_empty()).map(|f| f.2).sum();
                        if data.len() - files > no_files {
                            self.set(Var::InboundOverflow, b"1");
                            self.body_error(NO_FILES);
                        }
                        for (k, v) in &m.fields {
                            self.arg(true, k, v);
                        }
                        let mut total = 0;
                        for (k, f, size) in &m.files {
                            self.put(Var::Files, k, f);
                            self.put(Var::FilesNames, k, k);
                            self.put(Var::MultipartFilename, k, f);
                            self.put(Var::MultipartName, k, k);
                            self.put(Var::FilesSizes, k, size.to_string().as_bytes());
                            total += size;
                        }
                        self.set(Var::FilesCombinedSize, total.to_string().as_bytes());
                        for (k, h) in &m.part_headers {
                            self.put(Var::PartHeaders, k, h);
                        }
                        self.set(Var::MultipartStrictError, if m.strict_error { b"1" } else { b"0" });
                        self.set(Var::MultipartUnmatched, if m.unmatched_boundary { b"1" } else { b"0" });
                    }
                    Err(e) => {
                        self.set(Var::MultipartStrictError, b"1");
                        self.body_error(e);
                    }
                }
                b"MULTIPART"
            }
            Some(Processor::Json) => {
                match body::json(data, depth, max) {
                    Ok(pairs) => pairs.iter().for_each(|(k, v)| self.arg(true, k, v)),
                    Err(e) => self.body_error(e),
                }
                b"JSON"
            }
            Some(Processor::Xml) => {
                match body::xml(data, depth, max) {
                    Ok((text, attrs)) => {
                        self.put(Var::Xml, b"text", &text);
                        attrs.iter().for_each(|a| self.put(Var::Xml, b"attr", a));
                    }
                    Err(e) => self.body_error(e),
                }
                b"XML"
            }
            None => b"",
        };
        self.set(Var::ReqbodyProcessor, name);
        // Raw text stays visible where parsing hides something: element names in
        // XML, and everything in a body no parser understood.
        if self.force_body || matches!(proc, None | Some(Processor::Urlencoded | Processor::Xml)) || self.body_failed {
            self.set(Var::Body, data);
        }
    }

    pub fn wants_response_body(&self) -> bool {
        self.resp_access && self.mode != Mode::Off && !self.allow_all && !self.budget.over
            && self.rules.cfg.resp_mime.iter().any(|m| self.resp_type.split(|b| *b == b';').next()
                .is_some_and(|t| transform::trim(t, true, true) == m.as_bytes()))
    }
    pub fn response_body(&mut self, data: &[u8], overflow: bool) {
        self.set(Var::RespBody, data);
        self.set(Var::RespContentLength, data.len().to_string().as_bytes());
        self.set(Var::OutboundOverflow, if overflow { b"1" } else { b"0" });
    }

    // --------------------------------------------------------- evaluation

    /// The text after a whole transform chain.
    fn transformed(&mut self, text: u32, chain: usize) -> u32 {
        if self.texts[text as usize].may_change & self.rules.chains[chain].all == 0 {
            return text;
        }
        let slot = text as usize * self.rules.chains.len() + chain;
        if self.done[slot] != 0 {
            return self.done[slot] - 1;
        }
        let rules = self.rules.clone();
        let out = rules.chains[chain].steps.iter().fold(text, |text, t| self.step(text, *t));
        self.done[slot] = out + 1;
        out
    }

    /// The text after one transformation.
    fn step(&mut self, text: u32, t: T) -> u32 {
        if self.texts[text as usize].may_change & transform::bit(t) == 0 {
            return text;
        }
        let known = self.steps[text as usize][t as usize];
        if known != 0 {
            return known - 1;
        }
        let old = &self.texts[text as usize].bytes;
        self.budget.take(old.len());
        let out = match transform::apply(t, old) {
            Some(new) if new[..] != old[..] => self.intern(&new),
            _ => text,
        };
        self.steps[text as usize][t as usize] = out + 1;
        out
    }

    /// The text before and after each step that changed it; the last entry is
    /// the fully transformed text. Returns places in `stages`, none if there is
    /// only the text itself.
    fn all_stages(&mut self, text: u32, chain: usize) -> std::ops::Range<usize> {
        if self.texts[text as usize].may_change & self.rules.chains[chain].all == 0 {
            return 0..0;
        }
        let slot = text as usize * self.rules.chains.len() + chain;
        if self.done[slot] == 0 {
            let rules = self.rules.clone();
            let start = self.stages.len();
            self.stages.extend([0, text]);
            let mut cur = text;
            for t in &rules.chains[chain].steps {
                let next = self.step(cur, *t);
                if next != cur {
                    self.stages.push(next);
                    cur = next;
                }
            }
            self.stages[start] = (self.stages.len() - start - 1) as u32;
            self.done[slot] = start as u32 + 1;
        }
        let start = self.done[slot] as usize;
        start..start + self.stages[start - 1] as usize
    }

    /// The texts that rules with this chain see in place of `text`.
    fn seen(&mut self, text: u32, chain: usize) -> Seen {
        if self.rules.chains[chain].multi {
            let list = self.all_stages(text, chain);
            if list.is_empty() { Seen::One(text) } else { Seen::List(list) }
        } else {
            Seen::One(self.transformed(text, chain))
        }
    }

    fn next_seen(&self, seen: &mut Seen) -> Option<u32> {
        match seen {
            Seen::One(text) => {
                let text = *text;
                *seen = Seen::List(0..0);
                Some(text)
            }
            Seen::List(list) => list.next().map(|n| self.stages[n]),
        }
    }

    /// The rules this text could match.
    fn scan(&mut self, text: u32) -> &[u64] {
        let words = self.rules.words();
        let bits = &mut self.bits[text as usize * words..][..words];
        let text = &mut self.texts[text as usize];
        if let Some(p) = self.rules.prefilter.as_ref().filter(|_| !text.scanned) {
            self.budget.take(text.bytes.len());
            p.scan(&text.bytes, bits);
            text.scanned = true;
        }
        bits
    }

    /// Adds the bits of what a chain makes of this text to the last of the sets
    /// for groups or for variables.
    fn add_bits(&mut self, group: bool, text: u32, chain: usize) {
        let words = self.rules.words();
        let mut seen = self.seen(text, chain);
        while let Some(t) = self.next_seen(&mut seen) {
            self.scan(t);
            let sets = if group { &mut self.groups.bits } else { &mut self.unions.bits };
            let start = sets.len() - words;
            for (u, b) in sets[start..].iter_mut().zip(&self.bits[t as usize * words..][..words]) {
                *u |= b;
            }
        }
    }

    /// Union, over every value of a variable, of the rules it could match. False
    /// when the time is up, and then it is not there.
    fn union_bits(&mut self, var: Var, chain: usize) -> bool {
        let key = var as usize * self.rules.chains.len() + chain;
        if self.unions.at[key] != 0 {
            return true;
        }
        let start = self.unions.begin();
        for n in 0..self.vars[var as usize].len() {
            if self.budget.over {
                self.unions.bits.truncate(start);
                return false;
            }
            let text = self.vals[self.vars[var as usize][n] as usize].text;
            self.add_bits(false, text, chain);
        }
        self.unions.keep(key);
        true
    }

    /// Union, over every value a group of rules looks at, of the rules it could
    /// match. Exclusions are ignored here, which only errs towards running a rule.
    /// When the time is up it is not there: check the budget before using it.
    #[cold]
    fn group_bits(&mut self, group: usize) {
        let rules = self.rules.clone();
        let g = &rules.groups[group];
        let start = self.groups.begin();
        for t in g.targets.iter().filter(|t| !t.exclude) {
            if matches!(t.sel, Sel::All) {
                if !self.union_bits(t.var, g.chain_id) {
                    self.groups.bits.truncate(start);
                    return;
                }
                let whole = self.unions.get(t.var as usize * rules.chains.len() + g.chain_id).unwrap_or(&[]);
                for (u, b) in self.groups.bits[start..].iter_mut().zip(whole) {
                    *u |= b;
                }
            } else {
                for n in 0..self.vars[t.var as usize].len() {
                    if self.budget.over {
                        self.groups.bits.truncate(start);
                        return;
                    }
                    let v = &self.vals[self.vars[t.var as usize][n] as usize];
                    self.budget.take(v.key.len());
                    if t.sel.matches(&v.key) {
                        let text = v.text;
                        self.add_bits(true, text, g.chain_id);
                    }
                }
            }
        }
        self.groups.keep(group);
    }

    fn is_excluded(&self, targets: &[Target], rule: Option<u32>, var: Var, key: &[u8]) -> bool {
        // Excluding ARGS:x also covers the same argument seen through ARGS_GET or ARGS_POST.
        let same = |a: Var| a == var
            || (a == Var::Args && matches!(var, Var::ArgsGet | Var::ArgsPost))
            || (a == Var::ArgsNames && matches!(var, Var::ArgsGetNames | Var::ArgsPostNames));
        targets.iter().any(|x| x.exclude && same(x.var) && x.sel.matches(key))
            || rule.is_some_and(|r| self.excluded.iter().any(|(ids, x)| same(x.var) && x.sel.matches(key) && ids.binary_search(&r).is_ok()))
    }

    fn dynamic(&self, t: &Target) -> Vec<(Vec<u8>, Vec<u8>)> {
        let last = self.matched.last();
        match t.var {
            Var::Tx => match &t.sel {
                Sel::Key(k) => self.look_up(k).map(|v| (k.clone(), v.to_vec())).into_iter().collect(),
                sel => {
                    let mut all: Vec<_> = self.rules.names.list.iter().zip(&self.tx).filter_map(|(k, v)| Some((k, v.as_ref()?))).chain(&self.more_tx)
                        .filter(|(k, _)| sel.matches(k)).map(|(k, v)| (k.clone(), v.to_vec())).collect();
                    all.sort();
                    all
                }
            },
            Var::MatchedVar => last.map(|m| (vec![], m.value.to_vec())).into_iter().collect(),
            Var::MatchedVarName => last.map(|m| (vec![], m.name.clone())).into_iter().collect(),
            Var::MatchedVars => self.matched.iter().map(|m| (m.name.clone(), m.value.to_vec())).collect(),
            Var::MatchedVarsNames => self.matched.iter().map(|m| (m.name.clone(), m.name.clone())).collect(),
            _ => vec![],
        }
    }

    pub fn expand(&self, m: &Macro) -> Vec<u8> {
        let mut out = Vec::new();
        for p in &m.0 {
            match p {
                Piece::Text(t) => out.extend_from_slice(t),
                Piece::Tx(name) => out.extend_from_slice(self.tx_value(name).map_or(b"", |v| v)),
                Piece::Var(v, key) if v.dynamic() => {
                    let sel = key.clone().map_or(Sel::All, Sel::Key);
                    if let Some((_, v)) = self.dynamic(&Target { var: *v, sel, count: false, exclude: false }).first() {
                        out.extend_from_slice(v);
                    }
                }
                Piece::Var(v, key) => {
                    let hit = self.vars[*v as usize].iter().map(|i| &self.vals[*i as usize])
                        .find(|x| key.as_ref().is_none_or(|k| k.eq_ignore_ascii_case(&x.key)));
                    if let Some(x) = hit {
                        out.extend_from_slice(&self.texts[x.text as usize].bytes);
                    }
                }
            }
        }
        out
    }

    /// The same as a value to keep. Mostly a fixed text or another variable, and
    /// then nothing is copied.
    fn expand_value(&self, m: &Macro) -> Bytes {
        match &m.0[..] {
            [Piece::Text(t)] => t.clone(),
            [Piece::Tx(name)] => self.tx_value(name).cloned().unwrap_or_default(),
            _ => self.expand(m).into(),
        }
    }

    fn set_var(&mut self, key: &Key, val: Option<Bytes>) {
        match key {
            Key::Fixed(name) if (name.slot as usize) < self.tx.len() => self.tx[name.slot as usize] = val,
            Key::Fixed(name) => self.store(&name.text, val),
            Key::Made(m) => self.store(&self.expand(m).to_ascii_lowercase(), val),
        }
    }

    fn test(&self, op: &Op, v: &[u8], caps: &mut Option<Vec<Vec<u8>>>) -> bool {
        let with = |m: &Macro, f: &dyn Fn(&[u8]) -> bool| match m.literal() {
            Some(l) => f(l),
            None => match &m.0[..] {
                [Piece::Tx(name)] => f(self.tx_value(name).map_or(b"", |v| v)),
                _ => f(&self.expand(m)),
            },
        };
        match op {
            Op::Rx(r) => match caps {
                None => r.is_match(v),
                // Finding the groups costs several times as much, and most values do not match.
                Some(_) if !r.is_match(v) => false,
                Some(out) => match r.captures(v) {
                    None => false,
                    Some(c) => {
                        *out = c.iter().take(10).map(|g| g.map_or(vec![], |g| g.as_bytes().to_vec())).collect();
                        true
                    }
                },
            },
            Op::Str(s) => occurrences(v, s) > 0,
            Op::Pm(ac, pats) => match ac.find(v) {
                None => false,
                Some(m) => {
                    if let Some(out) = caps {
                        *out = vec![pats[m.pattern().as_usize()].clone()];
                    }
                    true
                }
            },
            Op::StrEq(m) => with(m, &|a| a == v),
            Op::Contains(m) => with(m, &|a| find(v, a).is_some()),
            Op::ContainsWord(m) => with(m, &|a| {
                let word = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
                !a.is_empty() && v.windows(a.len()).enumerate().any(|(i, w)| {
                    w == a && !word(i.checked_sub(1).and_then(|j| v.get(j))) && !word(v.get(i + a.len()))
                })
            }),
            Op::BeginsWith(m) => with(m, &|a| v.starts_with(a)),
            Op::EndsWith(m) => with(m, &|a| v.ends_with(a)),
            Op::Within(m) => with(m, &|a| find(a, v).is_some()),
            Op::Num(c, m) => with(m, &|a| {
                let (x, y) = (atoi(v), atoi(a));
                match c {
                    Cmp::Eq => x == y,
                    Cmp::Ge => x >= y,
                    Cmp::Gt => x > y,
                    Cmp::Le => x <= y,
                    Cmp::Lt => x < y,
                }
            }),
            // These three match when validation fails.
            Op::ByteRange(t) => v.iter().any(|b| !t[*b as usize]),
            Op::Utf8 => std::str::from_utf8(v).is_err(),
            Op::UrlEncoding => v.iter().enumerate().any(|(i, b)| {
                *b == b'%' && !v.get(i + 1..i + 3).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
            }),
            Op::IpMatch(nets) => std::str::from_utf8(v).ok().and_then(|s| s.parse().ok())
                .is_some_and(|ip| nets.iter().any(|n| in_net(ip, n))),
            Op::SqlI if one_word(v) => false,
            Op::SqlI => {
                let r = libinjectionrs::detect_sqli(v);
                let hit = r.is_injection();
                if let (true, Some(out)) = (hit, caps.as_mut()) {
                    *out = vec![r.fingerprint.map(|f| f.to_string().into_bytes()).unwrap_or_default()];
                }
                hit
            }
            Op::Xss => !one_word(v) && libinjectionrs::detect_xss(v).is_injection(),
            Op::Always => true,
            Op::Never => false,
        }
    }

    fn run_setvars(&mut self, link: &Link, times: i64) {
        for s in &link.setvars {
            match s {
                SetVar::Unset(k) => self.set_var(k, None),
                SetVar::Set(k, v) => {
                    let v = self.expand_value(v);
                    self.set_var(k, Some(v));
                }
                SetVar::Add(k, v, sign) => {
                    let add = atoi(&self.expand_value(v)).saturating_mul(*sign).saturating_mul(times);
                    let old = match k {
                        Key::Fixed(name) => self.tx_value(name),
                        Key::Made(m) => self.look_up(&self.expand(m).to_ascii_lowercase()),
                    };
                    let sum = old.map_or(0, |o| atoi(o)).saturating_add(add);
                    self.set_var(k, Some(sum.to_string().as_bytes().into()));
                }
            }
        }
    }

    /// Apply one match: remember it, set captures, run the link's variables.
    fn on_match(&mut self, link: &Link, name: Vec<u8>, value: Bytes, caps: Option<Vec<Vec<u8>>>) {
        let times = match &link.op {
            _ if !link.count => 1,
            Op::Rx(r) => r.find_iter(&value).count() as i64,
            Op::Str(s) => occurrences(&value, s) as i64,
            _ => 1,
        };
        self.matched.push(Matched { name, value });
        if link.capture {
            let caps = caps.unwrap_or_default();
            for (i, slot) in self.tx.iter_mut().take(10).enumerate() {
                *slot = caps.get(i).map(|c| c[..].into());
            }
        }
        self.run_setvars(link, times);
    }

    fn eval_link(&mut self, rule: &Rule, link: &Link) -> bool {
        if link.targets.is_empty() {
            self.run_setvars(link, 1);
            return true;
        }
        // A single TX variable, as in the many rules that only look at settings:
        // most do not match, and then nothing has to be copied.
        if link.tx != UNKNOWN {
            let Some(v) = &self.tx[link.tx as usize] else { return false };
            self.budget.take(v.len());
            if self.test(&link.op, v, &mut None) == link.negate {
                return false;
            }
        }
        // Dynamic targets of this link refer to the previous link's matches.
        let mut dynamic: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for t in link.targets.iter().filter(|t| !t.exclude) {
            if t.count {
                let n = if t.var.dynamic() {
                    self.dynamic(t).len()
                } else {
                    self.vars[t.var as usize].iter().filter(|i| t.sel.matches(&self.vals[**i as usize].key)).count()
                };
                let mut name = b"&".to_vec();
                name.extend_from_slice(t.var.name().as_bytes());
                dynamic.push((name, n.to_string().into_bytes()));
            } else if t.var.dynamic() {
                for (k, v) in self.dynamic(t) {
                    if !self.is_excluded(&link.targets, Some(rule.id), t.var, &k) {
                        let mut name = t.var.name().as_bytes().to_vec();
                        if t.var == Var::Tx {
                            name.push(b':');
                            name.extend_from_slice(&k);
                        } else if t.var == Var::MatchedVars && !k.is_empty() {
                            name = k;
                        }
                        dynamic.push((name, v));
                    }
                }
            }
        }
        let keep = self.matched.len();
        let mut any = false;

        for t in link.targets.iter().filter(|t| !t.exclude && !t.count && !t.var.dynamic()) {
            if let Some(bit) = link.bit {
                // None of the values of this variable?
                if self.unions.get(t.var as usize * self.rules.chains.len() + link.chain_id).is_some_and(|b| !has(b, bit)) {
                    continue;
                }
            }
            for n in 0..self.vars[t.var as usize].len() {
                if self.budget.over {
                    return false;
                }
                let id = self.vars[t.var as usize][n];
                let val = &self.vals[id as usize];
                let (text, size) = (val.text, val.key.len());
                if !matches!(t.sel, Sel::All) && !t.sel.matches(&val.key) {
                    self.budget.take(size);
                    continue;
                }
                self.budget.take(size);
                // The bit rules out most values, so look at it before anything else.
                let mut seen = self.seen(text, link.chain_id);
                if let (Seen::One(text), Some(bit)) = (&seen, link.bit) {
                    if !has(self.scan(*text), bit) {
                        continue;
                    }
                }
                let key = self.vals[id as usize].key.clone();
                if self.is_excluded(&link.targets, Some(rule.id), t.var, &key) {
                    continue;
                }
                let name = || {
                    let mut name = t.var.name().as_bytes().to_vec();
                    if !key.is_empty() {
                        name.push(b':');
                        name.extend_from_slice(&key);
                    }
                    name
                };
                while let Some(text) = self.next_seen(&mut seen) {
                    if self.budget.over {
                        return false;
                    }
                    if link.multi && link.bit.is_some_and(|bit| !has(self.scan(text), bit)) {
                        continue;
                    }
                    let v = self.texts[text as usize].bytes.clone();
                    self.budget.take(v.len());
                    let mut caps = link.capture.then(Vec::new);
                    if self.test(&link.op, &v, &mut caps) != link.negate {
                        any = true;
                        self.on_match(link, name(), v, caps);
                    }
                }
            }
        }
        for (name, raw) in dynamic {
            self.budget.take(raw.len());
            if self.budget.over {
                return false;
            }
            let raw: Bytes = raw.into();
            let all = stages(&raw, &link.transforms);
            let from = if link.multi { 0 } else { all.len() - 1 };
            for v in &all[from..] {
                let mut caps = link.capture.then(Vec::new);
                self.budget.take(v.len());
                if self.test(&link.op, v, &mut caps) != link.negate {
                    any = true;
                    self.on_match(link, name.clone(), v.clone(), caps);
                }
            }
        }
        if any {
            self.matched.drain(..keep);
        }
        any
    }

    fn run_ctls(&mut self, link: &Link) {
        for c in &link.ctls {
            match c {
                Ctl::Engine(m) => self.mode = *m,
                Ctl::Remove(_, ids) => self.removed.extend(ids.iter()),
                Ctl::RemoveTarget(_, ids, t) => self.excluded.push((ids.clone(), t.clone())),
                Ctl::BodyProcessor(p) => {
                    self.processor = Some(*p);
                    let name: &[u8] = match p {
                        Processor::Urlencoded => b"URLENCODED",
                        Processor::Multipart => b"MULTIPART",
                        Processor::Json => b"JSON",
                        Processor::Xml => b"XML",
                    };
                    self.set(Var::ReqbodyProcessor, name);
                    // The variable changed within a phase, so what the
                    // prefilter found out about it no longer holds.
                    self.forget_unions();
                }
                Ctl::ForceBody(b) => self.force_body = *b,
                Ctl::BodyAccess(b) => self.body_access = *b,
                Ctl::RespBodyAccess(b) => self.resp_access = *b,
                Ctl::Nothing => {}
            }
        }
    }

    fn forget_unions(&mut self) {
        let words = self.rules.words();
        self.groups.clear(self.rules.groups.len(), words);
        self.unions.clear(VAR_COUNT * self.rules.chains.len(), words);
    }

    fn prepare(&mut self, phase: usize) {
        self.forget_unions();
        if phase == 1 {
            let p: &[u8] = match self.body_processor() {
                Some(Processor::Urlencoded) => b"URLENCODED",
                Some(Processor::Multipart) => b"MULTIPART",
                Some(Processor::Json) => b"JSON",
                Some(Processor::Xml) => b"XML",
                None => b"",
            };
            self.set(Var::ReqbodyProcessor, p);
        }
        for v in [Var::ReqbodyError, Var::ReqbodyProcError, Var::MultipartStrictError, Var::MultipartUnmatched, Var::FilesCombinedSize] {
            if self.vars[v as usize].is_empty() {
                self.set(v, b"0");
            }
        }
        let size: usize = self.vars[Var::Args as usize].iter().map(|i| {
            let v = &self.vals[*i as usize];
            v.key.len() + self.texts[v.text as usize].bytes.len()
        }).sum();
        self.set(Var::ArgsCombinedSize, size.to_string().as_bytes());
    }

    /// Runs one phase (1 to 5). Returns true if the request must be stopped.
    /// If the time runs out in the last rule of a phase, that phase refuses the
    /// request although nothing was left out: the next one could not run, and by
    /// then the application may have acted on the request.
    pub fn run(&mut self, phase: usize) -> bool {
        // The clock is not free, and most rule sets leave some phases empty.
        if self.rules.phases.get(phase - 1).is_some_and(|p| !p.is_empty()) {
            self.budget.resume();
        }
        let stop = !self.budget.over && self.run_rules(phase);
        self.budget.pause();
        if stop || !self.budget.over || phase == 5 || self.mode == Mode::Off || self.verdict.is_some() {
            return stop;
        }
        let v = Verdict { rule: 0, action: Action::Deny(403) };
        if self.mode == Mode::On {
            self.verdict = Some(v);
            return true;
        }
        self.would.get_or_insert(v);
        false
    }

    fn run_rules(&mut self, phase: usize) -> bool {
        if self.mode == Mode::Off || (self.verdict.is_some() && phase != 5) || (self.allow_all && phase != 5)
            || (self.allow_request && phase <= 2)
        {
            return false;
        }
        self.prepare(phase);
        let rules = self.rules.clone();
        let (items, gates, words) = (&rules.phases[phase - 1], &rules.gates[phase - 1], rules.words());
        let mut i = 0;
        while i < items.len() && !self.budget.over {
            #[cfg(feature = "trace")]
            let _timer = if let Item::Rule(rule) = &items[i] { Some(Timer(std::time::Instant::now(), rule.id, self.trace.clone())) } else { None };
            // Cheapest test first: can any value contain what this rule needs?
            let gate = gates[i];
            if gate.group != NO_GROUP {
                if self.groups.at[gate.group as usize] == 0 {
                    self.group_bits(gate.group as usize);
                    if self.budget.over {
                        break;
                    }
                }
                let set = self.groups.at[gate.group as usize] as usize - 1;
                if self.groups.bits[set * words + gate.word as usize] & gate.mask == 0 {
                    i += 1;
                    continue;
                }
            }
            let Item::Rule(rule) = &items[i] else {
                i += 1;
                continue;
            };
            i += 1;
            if !self.removed.is_empty() && self.removed.contains(&rule.id) {
                continue;
            }
            self.matched.clear();
            if !rule.links.iter().all(|l| self.eval_link(rule, l)) {
                continue;
            }
            let before = self.mode;
            for l in &rule.links {
                self.run_ctls(l);
            }
            if self.mode == Mode::Off && before != Mode::Off {
                return false;
            }
            let action = match &rule.disruptive {
                Disruptive::Deny => Some(Action::Deny(rule.status)),
                Disruptive::Drop => Some(Action::Drop),
                Disruptive::Redirect(u) => Some(Action::Redirect(rule.status, u.clone())),
                _ => None,
            };
            let blocks = action.is_some() && self.mode == Mode::On && phase != 5;
            if rule.log && self.hits.len() < 200 {
                let hit = Hit {
                    rule: rule.id, phase, severity: rule.severity, msg: self.expand(&rule.msg),
                    data: self.expand(&rule.logdata), var: self.matched.last().map(|m| m.name.clone()).unwrap_or_default(),
                    blocked: blocks,
                };
                self.hits.push(hit);
            }
            if let Some(action) = action {
                let v = Verdict { rule: rule.id, action };
                if blocks {
                    self.verdict = Some(v);
                    return true;
                }
                self.would.get_or_insert(v);
            }
            match rule.disruptive {
                Disruptive::Allow(AllowScope::Phase) => return false,
                Disruptive::Allow(AllowScope::Request) => {
                    self.allow_request = true;
                    return false;
                }
                Disruptive::Allow(AllowScope::All) => {
                    self.allow_all = true;
                    return false;
                }
                _ => {}
            }
            if rule.skip_after.is_some() {
                i = rule.jump;
            }
            let mut skip = rule.skip;
            while skip > 0 && i < items.len() {
                if matches!(items[i], Item::Rule(_)) {
                    skip -= 1;
                }
                i += 1;
            }
        }
        false
    }

    pub fn remote(&self) -> Option<IpAddr> {
        self.remote
    }
}

#[cfg(feature = "trace")]
struct Timer(std::time::Instant, u32, std::rc::Rc<std::cell::RefCell<HashMap<u32, u128>>>);
#[cfg(feature = "trace")]
impl Drop for Timer {
    fn drop(&mut self) {
        *self.2.borrow_mut().entry(self.1).or_default() += self.0.elapsed().as_nanos();
    }
}

/// The value before and after each transformation that changed it; the last
/// entry is the fully transformed value.
fn stages(raw: &Bytes, ts: &[T]) -> Vec<Bytes> {
    let mut out = vec![raw.clone()];
    for t in ts {
        let cur = out.last().expect("never empty");
        if let Some(v) = transform::apply(*t, cur) {
            if v[..] != cur[..] {
                out.push(v.into());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fired(rules: &str, uri: &str) -> Vec<u32> {
        let mut p = Parser::default();
        p.text(&format!("SecRuleEngine DetectionOnly\n{rules}"), ".".as_ref(), "t").unwrap();
        let mut t = Tx::new(Rc::new(p.finish().unwrap()), None);
        t.request_line(b"GET", uri.as_bytes(), b"HTTP/1.1", b"");
        t.request_header(b"Content-Type", b"application/json");
        t.run(1);
        t.run(2);
        t.hits.iter().map(|h| h.rule).collect()
    }

    #[test]
    fn body_processor_set_by_ctl_is_seen_by_later_rules() {
        let rules = r#"SecRule REQBODY_PROCESSOR "@rx XML" "id:1,phase:1,pass,log"
SecRule REQUEST_HEADERS:Content-Type "@rx application/json" "id:2,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQBODY_PROCESSOR "@rx JSON" "id:3,phase:1,pass,log""#;
        assert_eq!(fired(rules, "/"), [3]);
    }

    /// Same as ModSecurity 3.0.16: `&` counts what is there, exclusions or not.
    /// Otherwise excluding a header would make "header is missing" rules fire.
    #[test]
    fn counting_ignores_exclusions() {
        assert_eq!(fired(r#"SecRule &ARGS|!ARGS:csrf "@gt 0" "id:1,phase:2,pass,log""#, "/?csrf=1"), [1]);
        let missing = r#"SecRule &REQUEST_HEADERS:Content-Type|!REQUEST_HEADERS:Content-Type "@eq 0" "id:1,phase:2,pass,log""#;
        assert_eq!(fired(missing, "/"), []);
    }

    /// Same as ModSecurity 3.0.16: setvar belongs to its own link of a chain and
    /// runs once per match, whether or not the later links match.
    #[test]
    fn setvar_in_a_chain_runs_when_its_link_matches() {
        let rules = r#"SecRule ARGS "@rx union" "id:1,phase:2,pass,nolog,chain,setvar:tx.s=+5"
  SecRule ARGS "@rx nothing" "t:none"
SecRule TX:s "@eq 10" "id:2,phase:2,pass,log""#;
        assert_eq!(fired(rules, "/?a=union&b=union"), [2]);
    }

    #[test]
    fn single_words_are_never_injections() {
        let words = "select union insert delete update drop or and not null sleep benchmark waitfor exec sp_password like \
            between having group order by from where case when then else end true false 0x41 1e5 0b11 x n b u user version \
            onerror onload script javascript style iframe svg xmlns data src href formaction a1 1a _ __ 1_1 information_schema";
        let all: Vec<&str> = words.split_ascii_whitespace().collect();
        for a in &all {
            for b in &all {
                for w in [a.to_string(), format!("{a}{b}"), format!("{a}_{b}"), format!("1{a}{b}2"), format!("1{a}"), format!("0x1{a}"), format!("1e{a}{b}"), format!("0x{a}_{b}"), format!("0b2{a}"), format!("0b02{a}{b}"), format!("0b02e{a}"),
                    format!("{a}{b}").to_uppercase()] {
                    assert!(super::one_word(w.as_bytes()));
                    assert!(!libinjectionrs::detect_sqli(w.as_bytes()).is_injection(), "{w}");
                    assert!(!libinjectionrs::detect_xss(w.as_bytes()).is_injection(), "{w}");
                }
            }
        }
    }

    fn after_request(uri: &[u8], headers: &[(&str, &str)], body: &[u8]) -> Tx {
        let mut p = Parser::default();
        p.text("SecRuleEngine On\nSecRequestBodyAccess On", ".".as_ref(), "t").unwrap();
        let mut t = Tx::new(Rc::new(p.finish().unwrap()), None);
        t.request_line(b"POST", uri, b"HTTP/1.1", b"");
        headers.iter().for_each(|(n, v)| t.request_header(n.as_bytes(), v.as_bytes()));
        t.request_body(body, false);
        t.run(2);
        t
    }
    fn values(t: &Tx, v: Var) -> Vec<String> {
        t.vars[v as usize].iter().map(|i| {
            let v = &t.vals[*i as usize];
            format!("{}={}", String::from_utf8_lossy(&v.key), String::from_utf8_lossy(&t.texts[v.text as usize].bytes))
        }).collect()
    }

    #[test]
    fn absolute_uri_never_hides_the_query() {
        for (uri, rel, arg) in [
            ("/a?u=http://b/c", "/a?u=http://b/c", "u=http://b/c"),
            ("http://h/a?b=1", "/a?b=1", "b=1"),
            ("http://h?b=1", "/?b=1", "b=1"),
            ("http://h?b=1&n=/ok", "/?b=1&n=/ok", "b=1"),
            // What nginx hands over for the two above.
            ("?b=1", "/?b=1", "b=1"),
            ("?a=://x/", "/?a=://x/", "a=://x/"),
            ("?://&a=x", "/?://&a=x", "://="),
        ] {
            let t = after_request(uri.as_bytes(), &[], b"");
            assert_eq!(values(&t, Var::Uri), [format!("={rel}")], "{uri}");
            assert_eq!(values(&t, Var::ArgsGet)[0], arg, "{uri}");
        }
    }

    #[test]
    fn cookies_are_named_as_applications_name_them() {
        let t = after_request(b"/", &[("Cookie", "session =x; a= 1 ;alone; =nameless")], b"");
        assert_eq!(values(&t, Var::Cookies), ["session=x", "a=1", "alone=alone", "=nameless"]);
    }

    #[test]
    fn doubtful_content_types_are_body_errors() {
        let failed = |h: &[(&str, &str)]| values(&after_request(b"/", h, b"{}"), Var::ReqbodyError) == ["=1"];
        let form = "application/x-www-form-urlencoded";
        assert!(!failed(&[("Content-Type", form)]));
        assert!(!failed(&[("Content-Type", "application/x-www-form-urlencoded; charset=\"UTF-8\"")]));
        assert!(failed(&[("Content-Type", form), ("Content-Type", "text/plain")]));
        for t in ["application/json; charset*=utf-8''utf-7", "text/plain; charset=utf-7", "application/x-www-form-urlencoded, multipart/form-data; boundary=x",
            "application/x-www-form-urlencoded x", "application/x-www-form-urlencoded\x0b", "\x0cmultipart/form-data; boundary=x", "; charset=utf-8"] {
            assert!(failed(&[("Content-Type", t)]), "{t}");
        }
        for t in ["text/plain", "application/grpc+proto", "application/x-amz-json-1.1", "application/ld+json; profile=\"http://a.example/b\"",
            "multipart/related; type=\"application/xop+xml\"; start=\"<a@b>\"; boundary=\"u:1\"", "application/soap+xml; charset=utf-8; action=\"urn:x\""] {
            assert!(!failed(&[("Content-Type", t)]), "{t}");
        }
        for c in ["utf-7", "utf-16le", "ibm037", "utf-8; charset=utf-7"] {
            assert!(failed(&[("Content-Type", &format!("{form}; charset={c}"))]), "{c}");
        }
    }

    #[test]
    fn cookie_names_keep_what_is_not_a_blank() {
        let t = after_request(b"/", &[("Cookie", " a = 1 ;\x0bb=2")], b"");
        assert_eq!(values(&t, Var::Cookies), ["a=1", "\x0bb=2"]);
    }

    #[test]
    fn a_body_that_cannot_be_parsed_stays_visible_as_a_whole() {
        let t = after_request(b"/", &[("Content-Type", "multipart/form-data")], b"some text");
        assert_eq!(values(&t, Var::Body), ["=some text"]);
    }

    #[test]
    fn nothing_of_a_request_is_left_for_the_next() {
        let rules = |text: &str| {
            let mut p = crate::seclang::Parser::default();
            p.text(text, ".".as_ref(), "t").unwrap();
            Rc::new(p.finish().unwrap())
        };
        let a = rules("SecRuleEngine On\nSecRule ARGS \"@contains evil\" \"id:1,phase:2,pass,log,capture,setvar:tx.seen=%{MATCHED_VAR},setvar:tx.%{MATCHED_VAR_NAME}=1\"");
        let b = rules("SecRuleEngine On\nSecRule &TX:/./ \"!@eq 0\" \"id:1,phase:2,pass,log\"\nSecRule &ARGS \"!@eq 0\" \"id:2,phase:2,pass,log\"\n\
            SecRule TX:seen|TX:0|TX:args:x \"@rx .\" \"id:3,phase:2,pass,log\"\nSecRule ARGS|REQUEST_HEADERS \"@rx evil\" \"id:4,phase:2,pass,log,t:lowercase\"");
        let run = |rules: &Rc<RuleSet>, uri: &[u8]| {
            let mut t = Tx::new(rules.clone(), None);
            t.request_line(b"GET", uri, b"HTTP/1.1", uri);
            t.run(1);
            t.request_body(b"", false);
            t.run(2);
            (t.hits.iter().map(|h| h.rule).collect::<Vec<_>>(), t.get_tx("seen").map(<[u8]>::to_vec))
        };
        let large = [&b"/?x=evil&y="[..], &b"%41b".repeat(200_000)].concat();
        for uri in [&b"/?x=evil1"[..], &large] {
            assert_eq!(run(&a, uri), (vec![1], Some(b"evil1"[..if uri.len() > 20 { 4 } else { 5 }].to_vec())));
            assert_eq!(run(&b, b"/"), (vec![], None));
            assert_eq!(run(&a, b"/"), (vec![], None));
        }
        TABLES.with(|t| {
            assert!(!t.borrow().is_empty() && t.borrow().iter().map(Tables::bytes).sum::<usize>() <= MAX_SPARE_BYTES);
        });
    }
}
