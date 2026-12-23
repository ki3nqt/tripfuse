//! C interface used by the nginx module. Mirrors nginx/tripfuse.h.
//!
//! Every entry point catches panics. A transaction that panicked is marked
//! broken and reports TF_ERROR from then on; the module decides what to do.
//! Null pointers are errors too, or stand for "nothing" where that makes sense.
#![allow(clippy::missing_safety_doc)]

use crate::agent::{Agent, Registry, Request};
use crate::seclang::{Mode, Parser, RuleSet, SEVERITIES};
use crate::tx::{Action, Tx, Verdict};
use std::ffi::{c_char, c_int, CStr};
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
/// Checks a Web Bot Auth signature and sets tx.agent and tx.agent_id.
/// Returns 0 anonymous, 1 verified, 2 invalid.
#[no_mangle]
pub unsafe extern "C" fn tf_tx_agent(t: *mut CTx, scheme: Str, authority: Str, now: i64) -> c_int {
    with(t, |t| {
        let Some(reg) = t.agents.clone() else { return 0 };
        let (path, query) = match t.uri.iter().position(|b| *b == b'?') {
            Some(i) => (&t.uri[..i], Some(&t.uri[i + 1..])),
            None => (&t.uri[..], None),
        };
        let req = Request { method: &t.method, scheme: scheme.get(), authority: authority.get(), path, query, headers: &t.headers };
        let (code, name, id) = match reg.identify(&req, now) {
            Agent::Anonymous => (0, "none", String::new()),
            Agent::Verified(url) => (1, "verified", url),
            Agent::Invalid(why) => (2, "invalid", why.to_string()),
        };
        t.tx.set_tx("agent", name.as_bytes());
        t.tx.set_tx("agent_id", id.as_bytes());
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
