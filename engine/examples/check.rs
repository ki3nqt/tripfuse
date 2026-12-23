//! Loads rule files and reports problems: `check FILE...`
use tripfuse::seclang::Parser;
fn main() {
    let t = std::time::Instant::now();
    let mut p = Parser::default();
    for f in std::env::args().skip(1) {
        if let Err(e) = p.file(f.as_ref()) {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
    match p.finish() {
        Ok(r) => {
            for w in &r.warnings {
                eprintln!("warning: {w}");
            }
            let bits: Vec<_> = r.phases.iter().flatten().filter_map(|i| match i {
                tripfuse::seclang::Item::Rule(r) => Some(r),
                _ => None,
            }).collect();
            let rx = bits.iter().flat_map(|r| &r.links).filter(|l| matches!(l.op, tripfuse::seclang::Op::Rx(_))).count();
            let pre = bits.iter().flat_map(|r| &r.links).filter(|l| l.bit.is_some()).count();
            println!("{} rules, {} transform chains, {rx} regexes, {pre} operators behind the prefilter, {:?}", r.rules, r.chains.len(), t.elapsed());
            for l in bits.iter().flat_map(|r| r.links.iter().map(move |l| (r.id, l))) {
                if std::env::var("V").is_ok() && l.1.bit.is_none() && matches!(l.1.op, tripfuse::seclang::Op::Rx(_)) { println!("unfiltered {}", l.0); }
            }
        }
        Err(e) => { eprintln!("{e}"); std::process::exit(1) }
    }
}
