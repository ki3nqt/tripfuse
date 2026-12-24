//! Who sent this request, as far as it can be proved, and what it only claims.
//!
//! Proof is a signature, or an address in one of the networks an agent is known
//! to use. A name in User-Agent is a claim: anybody can write it.
//!
//! Signatures: Web Bot Auth (draft-ietf-webbotauth-httpsig-protocol-01)
//! on top of HTTP Message Signatures (RFC 9421), Ed25519 only.
//!
//! Keys come from a file the operator controls. The engine never fetches a key
//! directory: a worker must not make network calls because a request said so.

use crate::body;
use crate::lists::List;
use aho_corasick::{AhoCorasick, MatchKind};
use base64::engine::general_purpose::{GeneralPurpose, STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

const B64: GeneralPurpose = STANDARD;

/// Real signatures use a handful of each. The limits bound the work done for a
/// client that has not proved anything yet.
const MAX_MEMBERS: usize = 128;
const MAX_COMPONENTS: usize = 32;
const MAX_PARAMS: usize = 16;

#[derive(Debug, PartialEq, Clone)]
pub enum Agent {
    /// No Web Bot Auth signature. Says nothing about whether this is a bot.
    Anonymous,
    Verified(String),
    /// Claims an identity it cannot prove.
    Invalid(&'static str),
    /// Names an agent for which there is no way to tell, or that did not sign.
    Claimed(String),
}

/// An agent, and what it is for, in the operator's own words.
#[derive(Debug, PartialEq)]
pub struct Identity<'a> {
    pub agent: Agent,
    /// Proved. Empty if not.
    pub kind: &'a str,
    /// Proved or only claimed. Good for refusing, never for granting.
    pub claim: &'a str,
}

#[derive(Default)]
struct Entry {
    url: String,
    kind: String,
    names: Vec<String>,
    networks: Option<List>,
}

impl Entry {
    fn label(&self) -> String {
        if self.url.is_empty() { self.names[0].clone() } else { self.url.clone() }
    }
}

pub struct Registry {
    entries: Vec<Entry>,
    /// (agent URL, key thumbprint) -> key and entry
    keys: BTreeMap<(String, String), (VerifyingKey, usize)>,
    /// All names, and the entry each belongs to.
    names: AhoCorasick,
    named: Vec<usize>,
    /// Longest accepted lifetime of a signature, in seconds.
    pub max_lifetime: i64,
}

pub struct Request<'a> {
    pub method: &'a [u8],
    pub scheme: &'a [u8],
    pub authority: &'a [u8],
    pub path: &'a [u8],
    pub query: Option<&'a [u8]>,
    pub headers: &'a [(Vec<u8>, Vec<u8>)],
    pub client: Option<IpAddr>,
}

impl Registry {
    /// `{"agents":[{"url":"https://…","keys":[{"kty":"OKP","crv":"Ed25519","x":"…"}],
    /// "kind":"…","names":["…"],"networks":["…"]}]}`
    pub fn from_json(text: &[u8]) -> Result<Registry, String> {
        let mut agents: BTreeMap<String, Entry> = BTreeMap::new();
        let mut parts: BTreeMap<(String, String), BTreeMap<String, String>> = BTreeMap::new();
        for (path, value) in body::json(text, 8, 100_000)? {
            let path = String::from_utf8(path).map_err(|_| "agents: bad key")?;
            let value = String::from_utf8(value).map_err(|_| "agents: bad value")?;
            let p: Vec<&str> = path.split('.').collect();
            match p[..] {
                ["json", "agents", a, "url"] => {
                    if !value.starts_with("https://") {
                        return Err(format!("agents: url must be https: {value}"));
                    }
                    agents.entry(a.into()).or_default().url = value;
                }
                ["json", "agents", a, "kind"] => {
                    if value.is_empty() || value.len() > 32 || !value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
                        return Err(format!("agents: a kind is up to 32 of a-z, 0-9 and _: {value}"));
                    }
                    agents.entry(a.into()).or_default().kind = value;
                }
                ["json", "agents", a, "names", _] => {
                    // Shorter ones would be found in ordinary browsers.
                    if value.len() < 4 || !value.bytes().all(|b| b.is_ascii_graphic()) {
                        return Err(format!("agents: a name has at least 4 letters and no blanks: {value}"));
                    }
                    agents.entry(a.into()).or_default().names.push(value);
                }
                ["json", "agents", a, "networks", _] => {
                    agents.entry(a.into()).or_default().networks.get_or_insert_default().add(&value).map_err(|_| format!("agents: bad network {value}"))?;
                }
                ["json", "agents", a, "keys", k, field] => {
                    parts.entry((a.into(), k.into())).or_default().insert(field.into(), value);
                }
                // The arrays themselves
                ["json", "agents"] | ["json", "agents", _, "keys" | "names" | "networks"] => {}
                _ => return Err(format!("agents: unexpected {path}")),
            }
        }
        let (places, entries): (Vec<String>, Vec<Entry>) = agents.into_iter().unzip();
        let mut keys = BTreeMap::new();
        for ((a, _), f) in parts {
            let place = places.binary_search(&a).ok();
            let Some((place, url)) = place.map(|p| (p, &entries[p].url)).filter(|p| !p.1.is_empty()) else {
                return Err("agents: keys without a url".into());
            };
            let get = |n: &str| f.get(n).map_or("", String::as_str);
            if get("kty") != "OKP" || get("crv") != "Ed25519" {
                return Err(format!("agents: {url}: only Ed25519 keys are supported"));
            }
            let x = get("x");
            let raw: [u8; 32] = URL_SAFE_NO_PAD.decode(x).ok().and_then(|r| r.try_into().ok())
                .ok_or_else(|| format!("agents: {url}: bad key"))?;
            let key = VerifyingKey::from_bytes(&raw).map_err(|_| format!("agents: {url}: bad key"))?;
            // RFC 8037 appendix A.3
            let print = Sha256::digest(format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#));
            keys.insert((url.clone(), URL_SAFE_NO_PAD.encode(print)), (key, place));
        }
        for e in &entries {
            if e.url.is_empty() && e.names.is_empty() {
                return Err("agents: an agent needs a url with keys, or names".into());
            }
            // Networks alone say nothing: people may use the same ones.
            if e.networks.is_some() && e.names.is_empty() {
                return Err(format!("agents: {}: networks without names", e.label()));
            }
        }
        let (all, named): (Vec<&str>, Vec<usize>) = entries.iter().enumerate()
            .flat_map(|(i, e)| e.names.iter().map(move |n| (n.as_str(), i))).unzip();
        let names = AhoCorasick::builder().ascii_case_insensitive(true).match_kind(MatchKind::LeftmostLongest)
            .build(&all).map_err(|e| format!("agents: {e}"))?;
        Ok(Registry { entries, keys, names, named, max_lifetime: 86_400 })
    }

    pub fn identify(&self, req: &Request, now: i64) -> Identity<'_> {
        let claimed = self.claimed(req);
        let claim = claimed.map_or("", |e| &e.kind[..]);
        let (agent, e) = match self.signed(req, now) {
            Ok(Some((url, e))) => (Agent::Verified(url), &self.entries[e]),
            Err(why) => return Identity { agent: Agent::Invalid(why), kind: "", claim },
            Ok(None) => match claimed {
                None => return Identity { agent: Agent::Anonymous, kind: "", claim },
                Some(e) => match (&e.networks, req.client.map(mapped)) {
                    (Some(n), Some(ip)) if n.has(ip) => (Agent::Verified(e.label()), e),
                    (Some(_), _) => return Identity { agent: Agent::Invalid("address does not belong to this agent"), kind: "", claim },
                    (None, _) => return Identity { agent: Agent::Claimed(e.label()), kind: "", claim },
                },
            },
        };
        Identity { agent, kind: &e.kind, claim: &e.kind }
    }

    /// The agent whose name is in User-Agent.
    fn claimed(&self, req: &Request) -> Option<&Entry> {
        req.headers.iter().filter(|h| h.0.eq_ignore_ascii_case(b"user-agent")).find_map(|(_, v)| {
            let word = |b: Option<&u8>| b.is_some_and(u8::is_ascii_alphanumeric);
            self.names.find_iter(v).find(|m| !word(m.start().checked_sub(1).and_then(|i| v.get(i))) && !word(v.get(m.end())))
        }).map(|m| &self.entries[self.named[m.pattern().as_usize()]])
    }

    /// The agent that signed this request, if any did.
    fn signed(&self, req: &Request, now: i64) -> Result<Option<(String, usize)>, &'static str> {
        let (Some(input), Some(sigs)) = (header(req, "signature-input"), header(req, "signature")) else {
            return Ok(None);
        };
        let (Some(input), Some(sigs)) = (dictionary(&input), dictionary(&sigs)) else {
            return Err("signature headers cannot be parsed");
        };
        let mut result = Ok(None);
        for (label, raw) in input.iter().take(4) {
            let Some(params) = Params::parse(raw) else { continue };
            if params.text("tag") != Some("web-bot-auth") {
                continue;
            }
            match self.check(req, label, raw, &params, &sigs, now) {
                Ok(agent) => return Ok(Some(agent)),
                Err(e) => result = Err(e),
            }
        }
        result
    }

    fn check(&self, req: &Request, label: &str, raw: &str, p: &Params, sigs: &[(String, String)], now: i64) -> Result<(String, usize), &'static str> {
        let created = p.number("created").ok_or("no created time")?;
        let expires = p.number("expires").ok_or("no expiry time")?;
        if created > now + 60 || expires <= now || expires <= created {
            return Err("signature is not valid at this time");
        }
        if expires.saturating_sub(created) > self.max_lifetime {
            return Err("signature lifetime is too long");
        }
        if p.text("alg").is_some_and(|a| a != "ed25519") {
            return Err("algorithm is not supported");
        }
        let covers = |n: &str| p.components.iter().any(|c| c.0 == n);
        if !covers("@authority") && !covers("@target-uri") {
            return Err("signature does not cover the host");
        }
        if !p.components.iter().any(|(n, k)| n == "signature-agent" && k.as_deref() == Some(label)) {
            return Err("signature does not cover signature-agent");
        }
        let agents = header(req, "signature-agent").and_then(|h| dictionary(&h)).ok_or("bad signature-agent")?;
        let url = agents.iter().find(|a| a.0 == label).and_then(|a| unquote(&a.1)).ok_or("bad signature-agent")?;
        let keyid = p.text("keyid").ok_or("no key id")?;
        // Look the key up before any signature arithmetic.
        let (key, entry) = self.keys.get(&(url.clone(), keyid.to_string())).ok_or("agent or key is not registered")?;
        let sig = sigs.iter().find(|s| s.0 == label)
            .and_then(|s| s.1.strip_prefix(':')?.strip_suffix(':')).and_then(|s| B64.decode(s).ok())
            .and_then(|s| Signature::from_slice(&s).ok()).ok_or("bad signature value")?;

        let mut base = Vec::new();
        let mut seen: Vec<&(String, Option<String>)> = Vec::new();
        for c in &p.components {
            if seen.contains(&c) {
                return Err("component listed twice");
            }
            seen.push(c);
            let (name, member) = c;
            let value: Vec<u8> = match (name.as_str(), member) {
                ("@authority", None) => req.authority.to_ascii_lowercase(),
                ("@method", None) => req.method.to_vec(),
                ("@scheme", None) => req.scheme.to_ascii_lowercase(),
                ("@path", None) => req.path.to_vec(),
                ("@query", None) => [b"?", req.query.unwrap_or(b"")].concat(),
                ("@request-target", None) => target(req),
                ("@target-uri", None) => {
                    [req.scheme, b"://", &req.authority.to_ascii_lowercase()[..], &target(req)[..]].concat()
                }
                (n, _) if n.starts_with('@') => return Err("component is not supported"),
                (n, None) => header(req, n).ok_or("covered header is missing")?.into_bytes(),
                (n, Some(k)) => {
                    let d = header(req, n).and_then(|h| dictionary(&h)).ok_or("covered header is missing")?;
                    d.into_iter().find(|m| &m.0 == k).ok_or("covered member is missing")?.1.into_bytes()
                }
            };
            base.extend_from_slice(format!("\"{name}\"").as_bytes());
            if let Some(k) = member {
                base.extend_from_slice(format!(";key=\"{k}\"").as_bytes());
            }
            base.extend_from_slice(b": ");
            base.extend_from_slice(&value);
            base.push(b'\n');
        }
        base.extend_from_slice(b"\"@signature-params\": ");
        base.extend_from_slice(raw.as_bytes());
        key.verify_strict(&base, &sig).map_err(|_| "signature does not match")?;
        Ok((url, *entry))
    }
}

fn mapped(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(a) => a.to_ipv6_mapped(),
        IpAddr::V6(a) => a,
    }
}

fn target(req: &Request) -> Vec<u8> {
    match req.query {
        Some(q) => [req.path, b"?", q].concat(),
        None => req.path.to_vec(),
    }
}

/// Field value as RFC 9421 section 2.1 combines it. None if absent or not ASCII.
fn header(req: &Request, name: &str) -> Option<String> {
    let all: Vec<&[u8]> = req.headers.iter().filter(|h| h.0.eq_ignore_ascii_case(name.as_bytes()))
        .map(|h| crate::transform::trim(&h.1, true, true)).collect();
    if all.is_empty() {
        return None;
    }
    String::from_utf8(all.join(&b", "[..])).ok().filter(|s| s.is_ascii() && s.len() < 16_384)
}

fn unquote(s: &str) -> Option<String> {
    let s = s.strip_prefix('"')?.strip_suffix('"')?;
    (!s.contains(['"', '\\'])).then(|| s.to_string())
}

/// Top-level members of a structured dictionary, values kept as written.
fn dictionary(s: &str) -> Option<Vec<(String, String)>> {
    let (mut out, mut depth, mut quoted, mut start) = (Vec::new(), 0i32, false, 0);
    let b = s.as_bytes();
    let mut add = |part: &str| -> Option<()> {
        let (k, v) = part.trim_matches([' ', '\t']).split_once('=')?;
        if k.is_empty() || !k.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-.*".contains(&c))
            || out.len() >= MAX_MEMBERS || out.iter().any(|(o, _): &(String, String)| o == k)
        {
            return None;
        }
        out.push((k.to_string(), v.to_string()));
        Some(())
    };
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' if quoted => i += 1,
            b'"' => quoted = !quoted,
            b'(' if !quoted => depth += 1,
            b')' if !quoted => depth -= 1,
            b',' if !quoted && depth == 0 => {
                add(&s[start..i])?;
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if quoted || depth != 0 {
        return None;
    }
    add(&s[start..])?;
    Some(out)
}

struct Params {
    components: Vec<(String, Option<String>)>,
    params: Vec<(String, String)>,
}
impl Params {
    /// `("@authority" "signature-agent";key="sig1");created=1;keyid="…"`
    fn parse(s: &str) -> Option<Params> {
        let inner = s.strip_prefix('(')?;
        let end = inner.find(')')?;
        let (mut components, params) = (Vec::new(), &inner[end + 1..]);
        for c in inner[..end].split(' ').filter(|c| !c.is_empty()) {
            let (name, key) = match c.split_once(';') {
                None => (c, None),
                Some((n, p)) => (n, Some(unquote(p.strip_prefix("key=")?)?)),
            };
            let name = unquote(name)?;
            if components.len() >= MAX_COMPONENTS || name.bytes().any(|b| b.is_ascii_uppercase()) {
                return None;
            }
            components.push((name, key));
        }
        let mut out: Vec<(String, String)> = Vec::new();
        if params.contains('\\') {
            return None; // escapes are legal but never needed here
        }
        // Split at semicolons outside quotes.
        let mut quoted = false;
        let parts = params.split(|c| {
            quoted ^= c == '"';
            c == ';' && !quoted
        });
        for p in parts.skip(1) {
            let (k, v) = p.trim_start_matches(' ').split_once('=')?;
            if out.len() >= MAX_PARAMS || out.iter().any(|o| o.0 == k) {
                return None;
            }
            out.push((k.to_string(), v.to_string()));
        }
        Some(Params { components, params: out })
    }
    fn raw(&self, name: &str) -> Option<&str> {
        self.params.iter().find(|p| p.0 == name).map(|p| p.1.as_str())
    }
    fn text(&self, name: &str) -> Option<&str> {
        self.raw(name)?.strip_prefix('"')?.strip_suffix('"')
    }
    fn number(&self, name: &str) -> Option<i64> {
        self.raw(name)?.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Key and vector from the test vector appendix of the draft (Ed25519).
    const KEYS: &str = r#"{"agents":[{"url":"https://signature-agent.test","keys":[{"kty":"OKP","crv":"Ed25519","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}]}]}"#;
    const NOW: i64 = 1_800_000_000;

    fn registry() -> Registry {
        Registry::from_json(KEYS.as_bytes()).unwrap()
    }
    fn run(reg: &Registry, authority: &str, input: &str, agent: &str, sig: &str, now: i64) -> Agent {
        let h = |a: &str, b: &str| (a.as_bytes().to_vec(), b.as_bytes().to_vec());
        reg.identify(&Request {
            method: b"GET", scheme: b"https", authority: authority.as_bytes(), path: b"/", query: None,
            headers: &[h("Signature-Input", input), h("Signature-Agent", agent), h("Signature", sig)], client: None,
        }, now).agent
    }

    #[test]
    fn thumbprint_matches_the_draft() {
        assert_eq!(registry().keys.keys().next().unwrap().1, "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U");
    }

    #[test]
    fn own_signatures_round_trip_and_changes_are_caught() {
        use ed25519_dalek::{Signer, SigningKey};
        let sk = SigningKey::from_bytes(&[7; 32]);
        let x = URL_SAFE_NO_PAD.encode(sk.verifying_key().as_bytes());
        let reg = Registry::from_json(format!(r#"{{"agents":[{{"url":"https://a.test","keys":[{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}]}}]}}"#).as_bytes()).unwrap();
        let id = &reg.keys.keys().next().unwrap().1;
        let make = |created: i64, expires: i64, comps: &str| {
            let params = format!("({comps});created={created};expires={expires};keyid=\"{id}\";alg=\"ed25519\";tag=\"web-bot-auth\"");
            let mut base = String::new();
            for c in comps.split(' ') {
                let v = match c { "\"@authority\"" => "example.com", "\"@method\"" => "GET", _ => "\"https://a.test\"" };
                base += &format!("{c}: {v}\n");
            }
            base += &format!("\"@signature-params\": {params}");
            (format!("s1={params}"), format!("s1=:{}:", B64.encode(sk.sign(base.as_bytes()).to_bytes())))
        };
        // A semicolon inside a quoted parameter is part of the value.
        let odd = Params::parse(r#"("@authority");created=1;nonce="a;tag=\"x";tag="web-bot-auth""#);
        assert!(odd.is_none(), "escaped quotes are refused");
        let odd = Params::parse(r#"("@authority");nonce="a;tag=b";tag="web-bot-auth""#).unwrap();
        assert_eq!((odd.text("nonce"), odd.text("tag")), (Some("a;tag=b"), Some("web-bot-auth")));
        let full = "\"@authority\" \"@method\" \"signature-agent\";key=\"s1\"";
        let agent = "s1=\"https://a.test\"";
        let (i, s) = make(NOW - 5, NOW + 300, full);
        assert_eq!(run(&reg, "example.com", &i, agent, &s, NOW), Agent::Verified("https://a.test".into()));
        assert_eq!(run(&reg, "EXAMPLE.com", &i, agent, &s, NOW), Agent::Verified("https://a.test".into()));
        for (host, input, ag, now) in [
            ("evil.com", i.as_str(), agent, NOW),
            ("example.com", &i, "s1=\"https://b.test\"", NOW),
            ("example.com", &i, agent, NOW + 301),
            ("example.com", &i, agent, NOW - 600),
            ("example.com", &i.replace("\"@method\" ", ""), agent, NOW),
        ] {
            assert!(matches!(run(&reg, host, input, ag, &s, now), Agent::Invalid(_)), "{host} {input} {ag} {now}");
        }
        for (c, e, comps) in [(NOW, NOW + 90_000, full), (NOW + 50, NOW + 20, full), (NOW, NOW + 60, "\"@method\" \"signature-agent\";key=\"s1\""), (NOW, NOW + 60, "\"@authority\"")] {
            let (i, s) = make(c, e, comps);
            assert!(matches!(run(&reg, "example.com", &i, agent, &s, NOW), Agent::Invalid(_)), "{comps}");
        }
        assert_eq!(run(&reg, "example.com", "s1=(\"@authority\");created=1", agent, &s, NOW), Agent::Anonymous);
    }

    #[test]
    fn a_name_is_a_claim_and_an_address_is_proof() {
        let reg = Registry::from_json(br#"{"agents":[
            {"kind":"training","names":["GPTBot","Other-Bot"],"networks":["192.0.2.0/24","2001:db8::/32"]},
            {"kind":"search","names":["Otherbot"]}, {"names":["Otherbot-Image"],"kind":"pictures"},
            {"url":"https://a.test","kind":"assistant","names":["A-User"],"keys":[]}]}"#).unwrap();
        let who = |ua: &str, ip: &str| {
            let i = reg.identify(&Request { method: b"GET", scheme: b"https", authority: b"x", path: b"/", query: None,
                headers: &[(b"user-agent".to_vec(), ua.as_bytes().to_vec())], client: ip.parse().ok() }, NOW);
            let state = match &i.agent { Agent::Anonymous => "none", Agent::Verified(_) => "verified", Agent::Invalid(_) => "invalid", Agent::Claimed(_) => "claimed" };
            format!("{state} {}/{}", i.kind, i.claim)
        };
        for (ua, ip, want) in [
            ("Mozilla/5.0 (compatible; GPTBot/1.2; +https://x)", "192.0.2.7", "verified training/training"),
            ("gptbot", "2001:db8::1", "verified training/training"), ("GPTBot", "::ffff:192.0.2.7", "verified training/training"),
            ("GPTBot", "198.51.100.1", "invalid /training"), ("GPTBot", "", "invalid /training"),
            ("Mozilla/5.0 Firefox/140.0", "192.0.2.7", "none /"), ("NotGPTBotty", "192.0.2.7", "none /"), ("xGPTBot GPTBot", "192.0.2.7", "verified training/training"),
            ("Otherbot/2", "192.0.2.7", "claimed /search"), ("Otherbot-Image/1", "192.0.2.7", "claimed /pictures"), ("A-User/1.0", "192.0.2.7", "claimed /assistant"),
        ] {
            assert_eq!(who(ua, ip), want, "{ua} {ip}");
        }
        for bad in [r#"{"names":["abc"]}"#, r#"{"names":["a bcd"]}"#, r#"{"kind":"x"}"#, r#"{"networks":["192.0.2.0/24"],"url":"https://a.test"}"#,
            r#"{"names":["Otherbot"],"networks":["192.0.2.0/33"]}"#, r#"{"names":["Otherbot"],"kind":"Search bot"}"#, r#"{"names":["Otherbot"],"keys":[{"x":"y"}]}"#] {
            assert!(Registry::from_json(format!(r#"{{"agents":[{bad}]}}"#).as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn published_test_vector() {
        let url = "https://signature-agent.test/.well-known/http-message-signatures-directory";
        let mut reg = Registry::from_json(KEYS.replace("https://signature-agent.test", url).as_bytes()).unwrap();
        let input = r#"sig2=("@authority" "signature-agent";key="sig2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth""#;
        let sig = "sig2=:K/yVRxeBAr93LLpXNu+7VJysBLJzHbx5ei/qkTDFY2qm0ogzJaAWn0p8j/7NoG3VpFpBehIHOGDkczVCm2epDw==:";
        let agent = format!("sig2=\"{url}\"");
        assert_eq!(run(&reg, "example.com", input, &agent, sig, NOW), Agent::Invalid("signature lifetime is too long"));
        reg.max_lifetime = i64::MAX;
        assert_eq!(run(&reg, "example.com", input, &agent, sig, NOW), Agent::Verified(url.into()));
        assert!(matches!(run(&reg, "example.org", input, &agent, sig, NOW), Agent::Invalid(_)));
    }

    /// Anyone can name a registered agent, so all of this runs before the
    /// signature proves anything.
    #[test]
    fn oversized_signature_headers_are_refused_early() {
        let list = |n: usize, f: &dyn Fn(usize) -> String| (0..n).map(f).collect::<Vec<_>>();
        assert!(dictionary(&list(MAX_MEMBERS, &|i| format!("a{i}=1")).join(",")).is_some());
        assert!(dictionary(&list(MAX_MEMBERS + 1, &|i| format!("a{i}=1")).join(",")).is_none());
        let input = |n| format!("({})", list(n, &|i| format!("\"x\";key=\"a{i}\"")).join(" "));
        assert!(Params::parse(&input(MAX_COMPONENTS)).is_some());
        assert!(Params::parse(&input(MAX_COMPONENTS + 1)).is_none());
        assert!(Params::parse(&format!("(){}", list(MAX_PARAMS + 1, &|i| format!(";p{i}=1")).concat())).is_none());
    }
}
