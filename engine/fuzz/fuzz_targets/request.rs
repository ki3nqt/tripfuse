//! A whole request against CRS at paranoia level 4: no panic, and the same
//! results with and without the prefilter. Needs CRS_DIR.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::{path::Path, rc::Rc};
use tripfuse::seclang::{Parser, RuleSet};
#[path = "../common.rs"]
mod common;

fn load(prefilter: bool) -> Rc<RuleSet> {
    let dir = std::env::var("CRS_DIR").expect("CRS_DIR");
    let mut p = Parser::new(prefilter);
    p.text(&format!(
        "SecRuleEngine DetectionOnly\nSecRequestBodyAccess On\nSecResponseBodyAccess On\nInclude {dir}/crs-setup.conf.example\n\
         SecAction \"id:1,phase:1,nolog,pass,setvar:tx.blocking_paranoia_level=4,setvar:tx.detection_paranoia_level=4\"\n\
         Include {dir}/rules/*.conf\n"), Path::new("."), "fuzz").unwrap();
    Rc::new(p.finish().unwrap())
}

thread_local!(static RULES: (Rc<RuleSet>, Rc<RuleSet>) = (load(true), load(false)));

fuzz_target!(|data: &[u8]| RULES.with(|(fast, slow)| common::same(fast, slow, data)));
