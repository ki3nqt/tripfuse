//! NAXSI rules (`MainRule`, `BasicRule`, `CheckRule`), compiled into the same
//! rule structures as SecLang. Written from the NAXSI documentation and
//! checked against the real module; contains no NAXSI code.
//!
//! A score `$SQL:8` becomes `tx.naxsi_sql=+8` per occurrence of the pattern.

use crate::prefilter::{required_bytes, required_literals};
use crate::seclang::*;

#[derive(Default)]
pub struct Naxsi {
    whitelists: Vec<Whitelist>,
    checks: Vec<Rule>,
    ids: Vec<u32>,
}

struct Whitelist {
    ids: Vec<u32>,
    /// Everything except `ids`.
    inverted: bool,
    url: Vec<(Sel, Var)>,
    zones: Vec<Target>,
}

struct Zones {
    url: Vec<(Sel, Var)>,
    targets: Vec<Target>,
}

fn target(var: Var, sel: Sel) -> Target {
    Target { var, sel, count: false, exclude: false }
}

fn zones(text: &str, whitelist: bool) -> Result<Zones, Error> {
    let mut z = Zones { url: vec![], targets: vec![] };
    let parts: Vec<&str> = text.split('|').map(str::trim).collect();
    let names_only = parts.contains(&"NAME");
    for p in &parts {
        let (zone, arg) = p.split_once(':').map_or((*p, None), |(a, b)| (a, Some(b)));
        let sel = || -> Result<Sel, Error> {
            let a = arg.ok_or_else(|| format!("{zone} needs a value"))?;
            Ok(if zone.ends_with("_X") { Sel::Re(regex(&format!("(?i){a}"))?) } else { Sel::Key(a.as_bytes().to_vec()) })
        };
        // A plain zone covers names and values in a rule. In a whitelist it
        // covers values, or names if NAME is given.
        let mut add = |value: Var, name: Var, sel: Sel| {
            if !names_only {
                z.targets.push(target(value, sel.clone()));
            }
            if names_only || !whitelist {
                z.targets.push(target(name, sel));
            }
        };
        match zone {
            "NAME" => {}
            "ARGS" => add(Var::ArgsGet, Var::ArgsGetNames, Sel::All),
            "BODY" => add(Var::ArgsPost, Var::ArgsPostNames, Sel::All),
            "HEADERS" => add(Var::ReqHeaders, Var::ReqHeadersNames, Sel::All),
            "$ARGS_VAR" | "$ARGS_VAR_X" => add(Var::ArgsGet, Var::ArgsGetNames, sel()?),
            "$BODY_VAR" | "$BODY_VAR_X" => add(Var::ArgsPost, Var::ArgsPostNames, sel()?),
            "$HEADERS_VAR" | "$HEADERS_VAR_X" => add(Var::ReqHeaders, Var::ReqHeadersNames, sel()?),
            "URL" => z.targets.push(target(Var::Filename, Sel::All)),
            "RAW_BODY" => z.targets.push(target(Var::Body, Sel::All)),
            "FILE_EXT" => z.targets.push(target(Var::Files, Sel::All)),
            "ANY" => {
                for (v, n) in [(Var::ArgsGet, Var::ArgsGetNames), (Var::ArgsPost, Var::ArgsPostNames), (Var::ReqHeaders, Var::ReqHeadersNames)] {
                    z.targets.extend([target(v, Sel::All), target(n, Sel::All)]);
                }
                z.targets.extend([Var::Filename, Var::Body, Var::Files].map(|v| target(v, Sel::All)));
            }
            "$URL" | "$URL_X" => z.url.push((sel()?, Var::Filename)),
            _ => return Err(format!("unsupported match zone {zone}")),
        }
    }
    Ok(z)
}

fn link(targets: Vec<Target>, op: Op) -> Link {
    Link { tx: UNKNOWN,
        targets, op, negate: false, transforms: vec![], chain_id: 0, multi: false, capture: false, setvars: vec![],
        ctls: vec![], bit: None, group: 0, needs: Needs::default(), count: false,
    }
}

fn rule(id: u32, msg: &str, links: Vec<Link>) -> Rule {
    Rule {
        id, phase: 2, links, msg: Macro(vec![Piece::Text(msg.as_bytes().into())]), logdata: Macro::default(),
        tags: vec!["naxsi".into()], severity: None, disruptive: Disruptive::None, status: 403, log: false, skip: 0,
        skip_after: None, jump: 0,
    }
}

/// Links that restrict a rule to URLs.
fn url_links(url: Vec<(Sel, Var)>) -> Result<Vec<Link>, Error> {
    url.into_iter().map(|(sel, var)| {
        let re = match sel {
            Sel::Re(r) => r,
            Sel::Key(k) => regex(&format!(r"(?i)\A{}\z", regex::escape(&String::from_utf8_lossy(&k))))?,
            Sel::All => return Err("bad URL".into()),
        };
        Ok(link(vec![target(var, Sel::All)], Op::Rx(re)))
    }).collect()
}

fn score_key(name: &str) -> Result<Macro, Error> {
    let n = name.strip_prefix('$').ok_or_else(|| format!("bad score name {name}"))?;
    Ok(Macro(vec![Piece::Text(format!("naxsi_{}", n.to_ascii_lowercase()).into_bytes().into())]))
}
fn number(n: u32) -> Macro {
    Macro(vec![Piece::Text(n.to_string().into_bytes().into())])
}

impl Naxsi {
    pub fn has_rules(&self) -> bool {
        !self.ids.is_empty()
    }

    /// `words` is the whole directive, without the final `;`.
    pub fn directive(&mut self, words: &[String]) -> Result<Option<Rule>, Error> {
        if words[0].eq_ignore_ascii_case("checkrule") {
            self.check(words)?;
            return Ok(None);
        }
        let (mut id, mut msg, mut mz, mut wl, mut negate) = (None, String::new(), None, None, false);
        let (mut op, mut literals, mut bytes, mut scores, mut deny) = (None, None, vec![], vec![], false);
        for w in &words[1..] {
            // nginx reads `\\` inside quotes as one backslash.
            let w = w.replace("\\\\", "\\");
            let (key, value) = w.split_once(':').map_or((w.as_str(), ""), |(a, b)| (a, b));
            match key {
                "id" => id = Some(value.parse::<u32>().map_err(|_| "bad id")?),
                "msg" => msg = value.to_string(),
                "mz" => mz = Some(value.to_string()),
                "wl" => wl = Some(value.to_string()),
                "negative" => negate = true,
                "str" => {
                    (literals, bytes) = (Some(vec![value.to_ascii_lowercase().into_bytes()]), vec![]);
                    op = Some(Op::Str(value.to_ascii_lowercase().into_bytes()));
                }
                "rx" => {
                    let p = format!("(?i){value}");
                    let pattern = normalize_pattern(&p);
                    (literals, bytes) = (required_literals(&pattern), required_bytes(&pattern));
                    op = Some(Op::Rx(regex(&p)?));
                }
                "d" => {
                    (literals, bytes) = (None, vec![]);
                    op = Some(match value {
                        "libinj_sql" => Op::SqlI,
                        "libinj_xss" => {
                            bytes = xss_bytes();
                            Op::Xss
                        }
                        _ => return Err(format!("unsupported d:{value}")),
                    });
                }
                "s" => {
                    for s in value.split(',').map(str::trim) {
                        if s.eq_ignore_ascii_case("BLOCK") || s.eq_ignore_ascii_case("DROP") {
                            deny = true;
                        } else {
                            let (name, n) = s.split_once(':').ok_or_else(|| format!("bad score {s}"))?;
                            scores.push(SetVar::Add(score_key(name)?.into(), number(n.parse().map_err(|_| "bad score")?), 1));
                        }
                    }
                }
                _ => return Err(format!("unsupported NAXSI parameter {w}")),
            }
        }
        if let Some(list) = wl {
            return self.whitelist(&list, mz.as_deref()).map(|_| None);
        }
        let id = id.ok_or("a rule needs an id")?;
        let op = op.ok_or("a rule needs str:, rx: or d:")?;
        let z = zones(&mz.ok_or("a rule needs mz:")?, false)?;
        if z.targets.is_empty() {
            return Err("mz: names no zone to search".into());
        }
        let mut last = link(z.targets, op);
        last.negate = negate;
        last.count = !negate;
        if !negate {
            last.needs = Needs { literals: literals.filter(|l| l.iter().all(|x| !x.is_empty())), bytes };
        }
        last.setvars = scores;
        let mut links = url_links(z.url)?;
        links.push(last);
        let mut r = rule(id, &msg, links);
        r.log = true;
        if deny {
            r.disruptive = Disruptive::Deny;
        }
        self.ids.push(id);
        Ok(Some(r))
    }

    fn check(&mut self, words: &[String]) -> Result<(), Error> {
        let text = words[1..].join(" ");
        let p: Vec<&str> = text.split_ascii_whitespace().collect();
        let [name, cmp, n, action] = p[..] else { return Err("expected CheckRule \"$NAME >= N\" ACTION".into()) };
        let cmp = match cmp {
            ">=" => Cmp::Ge,
            ">" => Cmp::Gt,
            "<=" => Cmp::Le,
            "<" => Cmp::Lt,
            _ => return Err(format!("bad comparison {cmp}")),
        };
        let key = score_key(name)?;
        let key = key.literal().unwrap_or_default().to_vec();
        let mut r = rule(4_200_000 + self.checks.len() as u32, &format!("NAXSI score {text}"),
                         vec![link(vec![target(Var::Tx, Sel::Key(key))], Op::Num(cmp, number(n.parse().map_err(|_| "bad number")?)))]);
        r.log = true;
        r.disruptive = match action.to_ascii_uppercase().as_str() {
            "BLOCK" => Disruptive::Deny,
            "DROP" => Disruptive::Drop,
            "ALLOW" => Disruptive::Allow(AllowScope::All),
            "LOG" => Disruptive::None,
            _ => return Err(format!("bad action {action}")),
        };
        self.checks.push(r);
        Ok(())
    }

    fn whitelist(&mut self, list: &str, mz: Option<&str>) -> Result<(), Error> {
        let mut ids = vec![];
        let mut inverted = false;
        for i in list.split(',').map(str::trim) {
            let (neg, digits) = i.strip_prefix('-').map_or((false, i), |d| (true, d));
            ids.push(digits.parse().map_err(|_| format!("bad wl:{list}"))?);
            inverted |= neg;
        }
        // Mixed lists have no agreed meaning, and guessing could switch off
        // every rule.
        let negative = list.split(',').filter(|i| i.trim().starts_with('-')).count();
        if (negative != 0 && negative != ids.len()) || (ids.contains(&0) && (ids.len() > 1 || inverted)) {
            return Err(format!("wl:{list} mixes ids that cannot be combined"));
        }
        if ids == [0] {
            ids.clear();
            inverted = true;
        }
        let z = mz.map_or(Ok(Zones { url: vec![], targets: vec![] }), |m| zones(m, true))?;
        self.whitelists.push(Whitelist { ids, inverted, url: z.url, zones: z.targets });
        Ok(())
    }

    /// Whitelists run before the rules, score checks after them.
    pub fn finish(self, phase2: &mut Vec<Item>) -> Result<(), Error> {
        let mut before = vec![];
        for (n, w) in self.whitelists.into_iter().enumerate() {
            let ids: Vec<(u32, u32)> = self.ids.iter().filter(|i| w.ids.contains(i) != w.inverted).map(|i| (*i, *i)).collect();
            let mut last = link(vec![], Op::Always);
            if w.zones.is_empty() {
                last.ctls.push(Ctl::Remove(Pick::Ids(ids), [].into()));
            } else {
                last.ctls = w.zones.into_iter().map(|t| Ctl::RemoveTarget(Pick::Ids(ids.clone()), [].into(), t)).collect();
            }
            let mut links = url_links(w.url)?;
            links.push(last);
            before.push(Item::Rule(Box::new(rule(4_300_000 + n as u32, "", links))));
        }
        if !self.checks.is_empty() {
            // NAXSI refuses null bytes, and bodies it cannot parse.
            let mut any = Box::new([true; 256]);
            any[0] = false;
            let zones = [Var::Args, Var::ArgsNames, Var::Filename].map(|v| target(v, Sel::All)).to_vec();
            let mut null = rule(4_200_998, "NAXSI: null byte", vec![link(zones, Op::ByteRange(any))]);
            null.disruptive = Disruptive::Deny;
            null.log = true;
            before.push(Item::Rule(Box::new(null)));
            let mut bad = rule(4_200_999, "NAXSI: request body cannot be parsed", vec![link(vec![target(Var::ReqbodyError, Sel::All)], Op::Num(Cmp::Eq, number(1)))]);
            bad.disruptive = Disruptive::Deny;
            bad.log = true;
            before.push(Item::Rule(Box::new(bad)));
        }
        before.append(phase2);
        before.extend(self.checks.into_iter().map(|r| Item::Rule(Box::new(r))));
        *phase2 = before;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::seclang::{Error, Parser, RuleSet};
    use crate::tx::Tx;
    use std::rc::Rc;

    fn load(rules: &str) -> Result<RuleSet, Error> {
        let mut p = Parser::default();
        p.text(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n{rules}"), ".".as_ref(), "t")?;
        p.finish()
    }
    /// Which rule stops the request; 0 for none.
    fn stopped_by(rules: &str, uri: &str, content_type: &str, body: &str) -> u32 {
        let mut t = Tx::new(Rc::new(load(rules).unwrap()), None);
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

    const RULE: &str = "MainRule \"str:evil\" \"msg:t\" \"mz:ARGS|BODY|URL\" \"s:$SQL:4\" id:1001;\n";
    const CHECK: &str = "CheckRule \"$SQL >= 8\" BLOCK;\n";

    #[test]
    fn scores_add_up_to_a_block() {
        let rules = format!("{RULE}{CHECK}");
        assert_eq!(stopped_by(&rules, "/?a=evil", "", ""), 0);
        assert_eq!(stopped_by(&rules, "/?a=evil+EVIL", "", ""), 4_200_000);
        assert_eq!(stopped_by(&rules, "/?a=evil", "application/x-www-form-urlencoded", "b=evil"), 4_200_000);
    }

    #[test]
    fn json_bodies_need_no_further_rule() {
        assert_eq!(stopped_by(&format!("{RULE}{CHECK}"), "/", "application/json", r#"{"a":["evil","evil"]}"#), 4_200_000);
    }

    #[test]
    fn whitelists_apply_where_they_say() {
        let rules = |wl: &str| format!("{RULE}{wl}\n{CHECK}");
        assert_eq!(stopped_by(&rules("BasicRule wl:1001 \"mz:$ARGS_VAR:a\";"), "/?a=evilevil", "", ""), 0);
        assert_eq!(stopped_by(&rules("BasicRule wl:1001 \"mz:$ARGS_VAR:a\";"), "/?b=evilevil", "", ""), 4_200_000);
        assert_eq!(stopped_by(&rules("BasicRule wl:0;"), "/?a=evilevil", "", ""), 0);
        assert_eq!(stopped_by(&rules("BasicRule wl:-1001;"), "/?a=evilevil", "", ""), 4_200_000);
    }

    #[test]
    fn mistakes_are_load_errors() {
        for bad in [
            "BasicRule wl:1000,-1015;", "BasicRule wl:0,1000;", "BasicRule wl:-0;", "BasicRule wl:x;", "CheckRule \"$SQL = 8\" BLOCK;",
            "CheckRule \"$SQL >= 8\" MAYBE;", "MainRule \"str:x\" \"mz:NOWHERE\" id:1;", "MainRule \"mz:ARGS\" id:1;", "MainRule \"str:x\" \"mz:ARGS\" id:1",
        ] {
            assert!(load(bad).is_err(), "{bad}");
        }
    }
}
