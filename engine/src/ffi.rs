//! C interface used by the nginx module. Mirrors nginx/tripfuse.h.
//!
//! Every entry point catches panics. A transaction that panicked is marked
//! broken and reports TF_ERROR from then on; the module decides what to do.
//! Null pointers are errors too, or stand for "nothing" where that makes sense.
#![allow(clippy::missing_safety_doc)]

use crate::agent::{Agent, Registry, Request};
use crate::decoys::{place, Decoys};
use crate::lists::List;
use crate::seclang::{Mode, Parser, RuleSet, SEVERITIES};
use crate::tx::{Action, Tx, Verdict};
use std::ffi::{c_char, c_int, CStr};
use std::net::Ipv6Addr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::rc::Rc;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Str {
    data: *const u8,
    len: usize,
}
impl Str {
    unsafe fn get<'a>(self) -> &'a [u8] {
        if self.data.is_null() || self.len == 0 { &[] } else { std::slice::from_raw_parts(self.data, self.len) }
    }
}

#[repr(C)]
pub struct CVerdict {
    action: c_int, // 0 none, 1 deny, 2 drop, 3 redirect
    status: c_int,
    rule: u32,
    url: Str,
}

pub struct Rules {
    parser: Option<Parser>,
    set: Option<Rc<RuleSet>>,
    agents: Option<Rc<Registry>>,
}

pub struct CTx {
    tx: Tx,
    agents: Option<Rc<Registry>>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    method: Vec<u8>,
    uri: Vec<u8>,
    broken: bool,
}

const OK: c_int = 0;
const STOP: c_int = 1;
const ERROR: c_int = -1;

unsafe fn report(err: *mut c_char, len: usize, msg: &str) -> c_int {
    if !err.is_null() && len > 0 {
        let n = msg.len().min(len - 1);
        std::ptr::copy_nonoverlapping(msg.as_ptr(), err.cast(), n);
        *err.add(n) = 0;
    }
    ERROR
}

unsafe fn text<'a>(s: *const c_char) -> Option<&'a str> {
    if s.is_null() { None } else { CStr::from_ptr(s).to_str().ok() }
}

unsafe fn rules<'a>(r: *mut Rules) -> Result<&'a mut Rules, String> {
    r.as_mut().ok_or_else(|| "no rules object".into())
}

unsafe fn loaded<'a>(r: *const Rules) -> Option<&'a RuleSet> {
    r.as_ref()?.set.as_deref()
}

unsafe fn put<T>(out: *mut T, value: T) {
    if !out.is_null() {
        out.write(value);
    }
}

unsafe fn loading(err: *mut c_char, len: usize, f: impl FnOnce() -> Result<(), String>) -> c_int {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => OK,
        Ok(Err(e)) => report(err, len, &e),
        Err(_) => report(err, len, "internal error while loading"),
    }
}

unsafe fn with(t: *mut CTx, f: impl FnOnce(&mut CTx) -> c_int) -> c_int {
    let Some(t) = t.as_mut() else { return ERROR };
    if t.broken {
        return ERROR;
    }
    match catch_unwind(AssertUnwindSafe(|| f(t))) {
        Ok(r) => r,
        Err(_) => {
            t.broken = true;
            ERROR
        }
    }
}

#[no_mangle]
pub extern "C" fn tf_rules_new() -> *mut Rules {
    Box::into_raw(Box::new(Rules { parser: Some(Parser::default()), set: None, agents: None }))
}
#[no_mangle]
pub unsafe extern "C" fn tf_rules_free(r: *mut Rules) {
    if !r.is_null() {
        drop(Box::from_raw(r));
    }
}
#[no_mangle]
pub unsafe extern "C" fn tf_rules_add_file(r: *mut Rules, path: *const c_char, err: *mut c_char, len: usize) -> c_int {
    loading(err, len, || {
        let path = text(path).ok_or("bad path")?;
        rules(r)?.parser.as_mut().ok_or("rules are already loaded")?.file(Path::new(path))
    })
}
#[no_mangle]
pub unsafe extern "C" fn tf_rules_add_text(r: *mut Rules, text: Str, err: *mut c_char, len: usize) -> c_int {
    loading(err, len, || {
        let text = std::str::from_utf8(text.get()).map_err(|_| "rules are not UTF-8")?;
        rules(r)?.parser.as_mut().ok_or("rules are already loaded")?.text(text, Path::new("."), "tripfuse_rules")
    })
}
#[no_mangle]
pub unsafe extern "C" fn tf_rules_agents(r: *mut Rules, path: *const c_char, err: *mut c_char, len: usize) -> c_int {
    loading(err, len, || {
        let path = text(path).ok_or("bad path")?;
        let text = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        rules(r)?.agents = Some(Rc::new(Registry::from_json(&text)?));
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn tf_rules_finish(r: *mut Rules, err: *mut c_char, len: usize) -> c_int {
    loading(err, len, || {
        let set = rules(r)?.parser.take().ok_or("rules are already loaded")?.finish()?;
        rules(r)?.set = Some(Rc::new(set));
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn tf_rules_count(r: *const Rules) -> usize {
    loaded(r).map_or(0, |s| s.rules)
}
/// Copies warning number `i`; returns 0 when there is none.
#[no_mangle]
pub unsafe extern "C" fn tf_rules_warning(r: *const Rules, i: usize, buf: *mut c_char, len: usize) -> c_int {
    match loaded(r).and_then(|s| s.warnings.get(i)) {
        Some(w) => {
            report(buf, len, w);
            1
        }
        None => 0,
    }
}
#[no_mangle]
pub unsafe extern "C" fn tf_rules_body_limit(r: *const Rules, partial: *mut c_int) -> usize {
    let Some(s) = loaded(r) else { return 0 };
    put(partial, s.cfg.body_partial as c_int);
    s.cfg.body_limit
}
/// Do the rules ask for the bodies of requests to be read?
#[no_mangle]
pub unsafe extern "C" fn tf_rules_body_access(r: *const Rules) -> c_int {
    loaded(r).is_some_and(|s| s.cfg.body_access) as c_int
}
#[no_mangle]
pub unsafe extern "C" fn tf_rules_response_limit(r: *const Rules, reject: *mut c_int) -> usize {
    let Some(s) = loaded(r) else { return 0 };
    put(reject, s.cfg.resp_reject as c_int);
    s.cfg.resp_limit
}

/// mode: 0 off, 1 detect, 2 on, anything else = as the rules say.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_new(r: *const Rules, mode: c_int) -> *mut CTx {
    let made = catch_unwind(AssertUnwindSafe(|| {
        let r = r.as_ref()?;
        let set = r.set.clone()?;
        let mode = match mode {
            0 => Some(Mode::Off),
            1 => Some(Mode::Detect),
            2 => Some(Mode::On),
            _ => None,
        };
        Some(Box::new(CTx {
            tx: Tx::new(set, mode), agents: r.agents.clone(), headers: vec![], method: vec![], uri: vec![], broken: false,
        }))
    }));
    match made {
        Ok(Some(b)) => Box::into_raw(b),
        _ => std::ptr::null_mut(),
    }
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_free(t: *mut CTx) {
    if !t.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(Box::from_raw(t))));
    }
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_connection(t: *mut CTx, remote: Str, remote_port: u16, server_port: u16, unique_id: Str) -> c_int {
    with(t, |t| {
        t.tx.connection(remote.get(), remote_port, server_port, unique_id.get());
        OK
    })
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_request_line(t: *mut CTx, method: Str, uri: Str, protocol: Str, line: Str) -> c_int {
    with(t, |t| {
        t.method = method.get().to_vec();
        t.uri = uri.get().to_vec();
        t.tx.request_line(method.get(), uri.get(), protocol.get(), line.get());
        OK
    })
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_request_header(t: *mut CTx, name: Str, value: Str) -> c_int {
    with(t, |t| {
        t.tx.request_header(name.get(), value.get());
        // Only what signature checks may need; without a registry nothing is kept.
        if t.agents.is_some() {
            t.headers.push((name.get().to_vec(), value.get().to_vec()));
        }
        OK
    })
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_set(t: *mut CTx, name: *const c_char, value: Str) -> c_int {
    with(t, |t| {
        let Some(n) = text(name) else { return ERROR };
        t.tx.set_tx(n, value.get());
        OK
    })
}
/// Copies TX variable `name` into buf; returns its length, or -1 if unset.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_get(t: *mut CTx, name: *const c_char, buf: *mut u8, len: usize) -> c_int {
    with(t, |t| {
        let Some(v) = text(name).and_then(|n| t.tx.get_tx(n)) else { return ERROR };
        if buf.is_null() {
            return ERROR;
        }
        let n = v.len().min(len);
        std::ptr::copy_nonoverlapping(v.as_ptr(), buf, n);
        n as c_int
    })
}
/// Finds out who sent the request, and sets tx.agent, tx.agent_id,
/// tx.agent_kind and tx.agent_claim.
/// Returns 0 anonymous, 1 verified, 2 invalid, 3 claimed.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_agent(t: *mut CTx, scheme: Str, authority: Str, now: i64) -> c_int {
    with(t, |t| {
        let Some(reg) = t.agents.clone() else { return 0 };
        let (path, query) = match t.uri.iter().position(|b| *b == b'?') {
            Some(i) => (&t.uri[..i], Some(&t.uri[i + 1..])),
            None => (&t.uri[..], None),
        };
        let req = Request { method: &t.method, scheme: scheme.get(), authority: authority.get(), path, query, headers: &t.headers, client: t.tx.remote() };
        let who = reg.identify(&req, now);
        let (code, name, id) = match who.agent {
            Agent::Anonymous => (0, "none", String::new()),
            Agent::Verified(url) => (1, "verified", url),
            Agent::Invalid(why) => (2, "invalid", why.to_string()),
            Agent::Claimed(label) => (3, "claimed", label),
        };
        t.tx.set_tx("agent", name.as_bytes());
        t.tx.set_tx("agent_id", id.as_bytes());
        t.tx.set_tx("agent_kind", who.kind.as_bytes());
        t.tx.set_tx("agent_claim", who.claim.as_bytes());
        code
    })
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_body_access(t: *mut CTx) -> c_int {
    with(t, |t| t.tx.body_access as c_int)
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_request_body(t: *mut CTx, data: Str, overflow: c_int) -> c_int {
    with(t, |t| {
        t.tx.request_body(data.get(), overflow != 0);
        OK
    })
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_response_status(t: *mut CTx, status: c_int, protocol: Str) -> c_int {
    with(t, |t| {
        t.tx.response_status(status.clamp(0, 999) as u16, protocol.get());
        OK
    })
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_response_header(t: *mut CTx, name: Str, value: Str) -> c_int {
    with(t, |t| {
        t.tx.response_header(name.get(), value.get());
        OK
    })
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_wants_response_body(t: *mut CTx) -> c_int {
    with(t, |t| t.tx.wants_response_body() as c_int)
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_response_body(t: *mut CTx, data: Str, overflow: c_int) -> c_int {
    with(t, |t| {
        t.tx.response_body(data.get(), overflow != 0);
        OK
    })
}
/// Runs a phase. TF_STOP means: ask tf_tx_verdict what to do.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_phase(t: *mut CTx, phase: c_int) -> c_int {
    with(t, |t| {
        if !(1..=5).contains(&phase) {
            return ERROR;
        }
        if t.tx.run(phase as usize) { STOP } else { OK }
    })
}
/// The path and query to check signatures against, if rules see another one.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_signed_uri(t: *mut CTx, uri: Str) -> c_int {
    with(t, |t| {
        t.uri = uri.get().to_vec();
        OK
    })
}
/// Processor time for the whole transaction, in milliseconds. A later call
/// changes the limit; what is spent stays spent.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_limit_time(t: *mut CTx, ms: u64) -> c_int {
    with(t, |t| {
        t.tx.limit_time(std::time::Duration::from_millis(ms));
        OK
    })
}
/// Nanoseconds so far, to be passed on to a transaction for the same request.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_time_spent(t: *mut CTx) -> u64 {
    match t.as_mut() {
        Some(t) => t.tx.time_spent(),
        None => 0,
    }
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_measure(t: *mut CTx, on: c_int) -> c_int {
    with(t, |t| {
        t.tx.measure(on != 0);
        OK
    })
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_add_time(t: *mut CTx, nanoseconds: u64) -> c_int {
    with(t, |t| {
        t.tx.add_time(nanoseconds);
        OK
    })
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_out_of_time(t: *mut CTx) -> c_int {
    with(t, |t| t.tx.out_of_time() as c_int)
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_blocking(t: *mut CTx) -> c_int {
    with(t, |t| (t.tx.mode == Mode::On) as c_int)
}

/// `would` = 1 asks for the action detection-only mode held back. A broken
/// transaction has no verdict.
/// The url points into the transaction.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_verdict(t: *const CTx, would: c_int, out: *mut CVerdict) {
    let none = Str { data: std::ptr::null(), len: 0 };
    let v = t.as_ref().filter(|t| !t.broken).and_then(|t| if would != 0 { t.tx.would.as_ref() } else { t.tx.verdict.as_ref() });
    let verdict = match v {
        None => CVerdict { action: 0, status: 0, rule: 0, url: none },
        Some(Verdict { rule, action }) => match action {
            Action::Deny(s) => CVerdict { action: 1, status: *s as c_int, rule: *rule, url: none },
            Action::Drop => CVerdict { action: 2, status: 444, rule: *rule, url: none },
            Action::Redirect(s, u) => CVerdict { action: 3, status: *s as c_int, rule: *rule, url: Str { data: u.as_ptr(), len: u.len() } },
        },
    };
    put(out, verdict);
}

fn escape(out: &mut Vec<u8>, s: &[u8], max: usize) {
    for b in s.iter().take(max) {
        match b {
            b'"' | b'\\' => out.extend_from_slice(&[b'\\', *b]),
            0x20..=0x7e => out.push(*b),
            b => out.extend_from_slice(format!("\\x{b:02x}").as_bytes()),
        }
    }
    if s.len() > max {
        out.extend_from_slice(b"...");
    }
}

/// Id of the rule of hit number `i`, 0 if there is none.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_hit(t: *const CTx, i: usize) -> u32 {
    t.as_ref().filter(|t| !t.broken).and_then(|t| t.tx.hits.get(i)).map_or(0, |h| h.rule)
}

/// Formats rule hit number `i` as a log line; returns its length, 0 if none.
/// Attacker-controlled text is escaped, so it cannot forge or split lines.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_log(t: *const CTx, i: usize, buf: *mut u8, len: usize) -> usize {
    let Some(h) = t.as_ref().filter(|t| !t.broken).and_then(|t| t.tx.hits.get(i)) else { return 0 };
    let made = catch_unwind(AssertUnwindSafe(|| {
        let mut o = format!("{} [phase \"{}\"] [id \"{}\"] [msg \"", if h.blocked { "Access denied." } else { "Warning." }, h.phase, h.rule).into_bytes();
        escape(&mut o, &h.msg, 300);
        o.extend_from_slice(b"\"] [data \"");
        escape(&mut o, &h.data, 300);
        o.extend_from_slice(b"\"] [var \"");
        escape(&mut o, &h.var, 100);
        o.extend_from_slice(b"\"]");
        if let Some(s) = h.severity {
            o.extend_from_slice(format!(" [severity \"{}\"]", SEVERITIES[s as usize & 7]).as_bytes());
        }
        o
    }));
    let Ok(o) = made else { return 0 };
    if buf.is_null() {
        return 0;
    }
    let n = o.len().min(len);
    std::ptr::copy_nonoverlapping(o.as_ptr(), buf, n);
    n
}

/// A client that downloaded a decoy file.
#[repr(C)]
pub struct Fetch {
    addr: [u8; 16],
    file: u64,
    when: i64, // seconds ago in an event
}

/// What the module knows about a request, for tf_tx_event.
#[repr(C)]
pub struct Event {
    time: Str,
    client: Str,
    method: Str,
    host: Str,
    path: Str,
    action: Str,
    reason: Str,
    agent: Str,
    agent_kind: Str,
    agent_claim: Str,
    status: c_int,
    post_quantum: c_int, // 1 yes, 0 no, -1 unknown
    watched: c_int,
    deliberate: c_int, // of a planted value
    fetched_by: *const Fetch,
    fetched_n: usize,
    downloads: i64, // of the files that hold the planted values, -1 unknown
}

fn json(out: &mut String, name: &str, value: &[u8], max: usize) {
    use std::fmt::Write;
    if value.is_empty() {
        return;
    }
    let _ = write!(out, "\"{name}\":\"");
    for c in String::from_utf8_lossy(&value[..value.len().min(max)]).chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            // Also line separators and whatever else could upset a reader.
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => { let _ = write!(out, "\\u{:04x}", c as u32); }
            c => out.push(c),
        }
    }
    out.push_str(if value.len() > max { "...\"," } else { "\"," });
}

fn event(e: &Event, tx: Option<&Tx>, hits: usize) -> String {
    use std::fmt::Write;
    let mut o = String::from("{");
    // SAFETY: the module passes strings that live as long as the request.
    unsafe {
        for (name, value, max) in [("time", e.time, 40), ("client", e.client, 64), ("method", e.method, 32), ("host", e.host, 200), ("path", e.path, 300)] {
            json(&mut o, name, value.get(), max);
        }
        let _ = write!(o, "\"status\":{},", e.status);
        json(&mut o, "action", e.action.get(), 32);
        json(&mut o, "reason", e.reason.get(), 32);
        json(&mut o, "agent", e.agent.get(), 200);
        json(&mut o, "agent_kind", e.agent_kind.get(), 32);
        json(&mut o, "agent_claim", e.agent_claim.get(), 32);
    }
    if e.post_quantum >= 0 {
        let _ = write!(o, "\"post_quantum\":{},", e.post_quantum != 0);
    }
    if e.watched != 0 {
        o.push_str("\"watched\":true,");
    }
    if let Some(tx) = tx {
        if !tx.used.names.is_empty() {
            let _ = write!(o, "\"planted\":[\"{}\"],\"deliberate\":{},", tx.used.names.join("\",\""), e.deliberate != 0);
            let places: Vec<&str> = place::NAMES.iter().enumerate().filter(|(i, _)| tx.used.places & 1 << i != 0).map(|(_, n)| *n).collect();
            let _ = write!(o, "\"places\":[\"{}\"],", places.join("\",\""));
        }
        // Known from before an internal redirect, perhaps, and not seen again.
        if !tx.used.names.is_empty() || e.fetched_n > 0 {
            // SAFETY: as above.
            let from = if e.fetched_by.is_null() { &[] } else { unsafe { std::slice::from_raw_parts(e.fetched_by, e.fetched_n) } };
            o.push_str("\"fetched_by\":[");
            for f in from {
                let _ = write!(o, "{{\"client\":\"{}\",", Ipv6Addr::from(f.addr).to_canonical());
                json(&mut o, "path", tx.decoy_path(f.file).as_bytes(), 100);
                let _ = write!(o, "\"seconds_ago\":{}}},", f.when.max(0));
            }
            if o.ends_with(',') {
                o.pop();
            }
            o.push_str("],");
            if e.downloads >= 0 {
                let _ = write!(o, "\"downloads\":{},", e.downloads);
            }
        }
        let score = tx.get_tx("blocking_inbound_anomaly_score").and_then(|s| std::str::from_utf8(s).ok()?.parse::<i64>().ok());
        if let Some(score) = score {
            let _ = write!(o, "\"score\":{score},");
        }
        o.push_str("\"rules\":[");
        for h in tx.hits.iter().take(hits) {
            let _ = write!(o, "{{\"id\":{},", h.rule);
            // In ARGS_NAMES:x and the like, x is the matched value itself.
            let place = match h.var.iter().position(|b| *b == b':') {
                Some(n) if h.var[..n].ends_with(b"_NAMES") => &h.var[..n],
                _ => &h.var[..],
            };
            json(&mut o, "in", place, 100);
            o.pop();
            o.push_str("},");
        }
        if o.ends_with(',') {
            o.pop();
        }
        let _ = write!(o, "],\"rules_total\":{},", tx.hits.len());
    }
    o.pop();
    o.push('}');
    o
}

/// One JSON object about the request, on one line. It names the places where
/// rules matched, never the values, and the path without the query. `t` may be
/// null. Returns the length, 0 if it does not fit.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_event(t: *const CTx, e: *const Event, buf: *mut u8, len: usize) -> usize {
    let Some(e) = e.as_ref() else { return 0 };
    let tx = t.as_ref().filter(|t| !t.broken).map(|t| &t.tx);
    let made = catch_unwind(AssertUnwindSafe(|| [16, 0].iter().map(|n| event(e, tx, *n)).find(|o| o.len() <= len)));
    let Ok(Some(o)) = made else { return 0 };
    if buf.is_null() {
        return 0;
    }
    std::ptr::copy_nonoverlapping(o.as_ptr(), buf, o.len());
    o.len()
}

#[no_mangle]
pub extern "C" fn tf_list_new() -> *mut List {
    Box::into_raw(Box::default())
}
#[no_mangle]
pub unsafe extern "C" fn tf_list_free(l: *mut List) {
    if !l.is_null() {
        drop(Box::from_raw(l));
    }
}
/// Adds one network, or all networks in a file.
#[no_mangle]
pub unsafe extern "C" fn tf_list_add(l: *mut List, value: *const c_char, is_file: c_int, err: *mut c_char, len: usize) -> c_int {
    loading(err, len, || {
        let (l, value) = (l.as_mut().ok_or("no list")?, text(value).ok_or("not UTF-8")?);
        if is_file == 0 {
            return l.add(value);
        }
        let text = std::fs::read_to_string(value).map_err(|e| format!("{value}: {e}"))?;
        l.add(&text).map_err(|e| format!("{value}: {e}"))
    })
}
/// `addr` is 16 bytes, IPv4 as ::ffff:a.b.c.d.
#[no_mangle]
pub unsafe extern "C" fn tf_list_has(l: *const List, addr: *const [u8; 16]) -> c_int {
    match (l.as_ref(), addr.as_ref()) {
        (Some(l), Some(a)) => l.has((*a).into()) as c_int,
        _ => 0,
    }
}

#[repr(C)]
pub struct CFile {
    body: Str,
    id: u64,
    modified: i64,
}

/// Secrets are read from a file, one per line. Null on error.
#[no_mangle]
pub unsafe extern "C" fn tf_decoys_new(secrets: *const c_char, err: *mut c_char, len: usize) -> *mut Rc<Decoys> {
    let mut made = std::ptr::null_mut();
    loading(err, len, || {
        let path = text(secrets).ok_or("not UTF-8")?;
        let secrets = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        made = Box::into_raw(Box::new(Rc::new(Decoys::new(&secrets).map_err(|e| format!("{path}: {e}"))?)));
        Ok(())
    });
    made
}
#[no_mangle]
pub unsafe extern "C" fn tf_decoys_free(d: *mut Rc<Decoys>) {
    if !d.is_null() {
        drop(Box::from_raw(d));
    }
}
/// Only before the first transaction.
#[no_mangle]
pub unsafe extern "C" fn tf_decoys_add(d: *mut Rc<Decoys>, path: *const c_char, file: *const c_char, err: *mut c_char, len: usize) -> c_int {
    loading(err, len, || {
        let d = d.as_mut().and_then(Rc::get_mut).ok_or("decoys are in use")?;
        let (path, file) = (text(path).ok_or("not UTF-8")?, text(file).ok_or("not UTF-8")?);
        d.load(path, Path::new(file)).and_then(|()| d.finish()).map_err(|e| format!("{file}: {e}"))
    })
}
/// Returns 1 and fills `out` if `path` is a decoy with content.
#[no_mangle]
pub unsafe extern "C" fn tf_decoys_find(d: *const Rc<Decoys>, path: Str, out: *mut CFile) -> c_int {
    let Some(f) = d.as_ref().and_then(|d| Some(&d.files[d.find(path.get())?])) else { return 0 };
    put(out, CFile { body: Str { data: f.body.as_ptr(), len: f.body.len() }, id: f.id, modified: f.modified });
    1
}
/// Looks for planted values from now on. Call before the request line.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_watch(t: *mut CTx, d: *const Rc<Decoys>) -> c_int {
    with(t, |t| {
        let Some(d) = d.as_ref() else { return ERROR };
        t.tx.watch(d.clone());
        OK
    })
}
/// How many decoy files the planted values seen so far come from, at most
/// `max`; `files` gets their ids. `evidence` that the sender knows them: 0 if a
/// link can have put them there, 1 enough to watch, 2 enough to hold.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_planted(t: *mut CTx, files: *mut u64, max: usize, evidence: *mut c_int) -> c_int {
    with(t, |t| {
        let used = &t.tx.used;
        put(evidence, t.tx.evidence() as c_int);
        let n = used.files.len().min(max);
        if !files.is_null() {
            std::ptr::copy_nonoverlapping(used.files.as_ptr(), files, n);
        }
        n as c_int
    })
}
/// Name of the planted value that the sender chose to use; returns its length,
/// cut to `len`.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_planted_name(t: *mut CTx, buf: *mut u8, len: usize) -> usize {
    let mut n = 0;
    with(t, |t| {
        let name = &t.tx.used.chosen;
        if !buf.is_null() {
            n = name.len().min(len);
            std::ptr::copy_nonoverlapping(name.as_ptr(), buf, n);
        }
        OK
    });
    n
}
#[no_mangle]
pub unsafe extern "C" fn tf_tx_from_elsewhere(t: *mut CTx) -> c_int {
    with(t, |t| t.tx.from_elsewhere() as c_int)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::{null, null_mut};

    fn s(t: &str) -> Str {
        Str { data: t.as_ptr(), len: t.len() }
    }

    #[test]
    fn null_pointers_are_errors_not_crashes() {
        let mut err = [0 as c_char; 64];
        let (e, n) = (err.as_mut_ptr(), err.len());
        // SAFETY: the only pointers that are not null belong to this function.
        unsafe {
            assert_eq!(tf_rules_add_text(null_mut(), s("SecRuleEngine On"), e, n), ERROR);
            assert_eq!(text(e), Some("no rules object"));
            let r = tf_rules_new();
            assert_eq!(tf_rules_add_file(r, null(), e, n), ERROR);
            assert_eq!(tf_rules_agents(r, null(), null_mut(), 0), ERROR);
            assert!(tf_tx_new(r, 2).is_null());
            assert_eq!(tf_rules_add_text(r, s("SecRuleEngine On"), e, n), OK);
            assert_eq!(tf_rules_finish(r, e, n), OK);
            assert!(tf_rules_body_limit(r, null_mut()) > 0 && tf_rules_response_limit(r, null_mut()) > 0);
            assert_eq!((tf_rules_count(null()), tf_rules_warning(null(), 0, e, n), tf_rules_body_limit(null(), null_mut())), (0, 0, 0));
            assert!(tf_tx_new(null(), 2).is_null());

            let t = tf_tx_new(r, 2);
            assert_eq!(tf_tx_set(t, null(), s("x")), ERROR);
            assert_eq!(tf_tx_set(t, c"a".as_ptr(), s("x")), OK);
            assert_eq!(tf_tx_get(t, c"a".as_ptr(), null_mut(), 9), ERROR);
            tf_tx_verdict(t, 0, null_mut());
            tf_tx_verdict(null(), 0, null_mut());
            assert_eq!(tf_tx_phase(null_mut(), 1), ERROR);
            assert_eq!(tf_tx_event(t, null(), null_mut(), 9), 0);
            assert_eq!(tf_list_add(null_mut(), c"::1".as_ptr(), 0, e, n), ERROR);
            assert_eq!(tf_list_has(null(), null()), 0);
            tf_list_free(null_mut());
            tf_tx_free(t);
            tf_rules_free(r);
        }
    }

    #[test]
    fn a_broken_transaction_says_nothing() {
        // SAFETY: as above.
        unsafe {
            let r = tf_rules_new();
            let rules = "SecRuleEngine On\nSecRule REQUEST_URI \"@contains x\" \"id:1,phase:1,deny,log\"";
            assert_eq!(tf_rules_add_text(r, s(rules), null_mut(), 0), OK);
            assert_eq!(tf_rules_finish(r, null_mut(), 0), OK);
            let t = tf_tx_new(r, 2);
            tf_tx_request_line(t, s("GET"), s("/x"), s("HTTP/1.1"), s("GET /x HTTP/1.1"));
            assert_eq!(tf_tx_phase(t, 1), STOP);
            let (mut v, mut buf) = (std::mem::zeroed::<CVerdict>(), [0u8; 500]);
            tf_tx_verdict(t, 0, &mut v);
            assert_eq!((v.action, v.rule), (1, 1));
            assert!(tf_tx_log(t, 0, buf.as_mut_ptr(), buf.len()) > 0);

            assert_eq!(with(t, |_| panic!("on purpose")), ERROR);
            assert_eq!(tf_tx_phase(t, 1), ERROR);
            tf_tx_verdict(t, 0, &mut v);
            assert_eq!(v.action, 0);
            assert_eq!(tf_tx_log(t, 0, buf.as_mut_ptr(), buf.len()), 0);
            tf_tx_free(t);
            tf_rules_free(r);
        }
    }
}
