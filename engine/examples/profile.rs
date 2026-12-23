//! Time per rule for one request: `CRS_DIR=… profile BODY_FILE CONTENT_TYPE [URI]`
use std::rc::Rc;
use std::time::Instant;
use tripfuse::seclang::{Mode, Parser};
use tripfuse::tx::Tx;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dir = std::env::var("CRS_DIR").expect("CRS_DIR");
    let mut p = Parser::default();
    p.text(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n\
        SecRule REQUEST_HEADERS:Content-Type \"@rx ^application/json\" \"id:200001,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n\
        Include {dir}/crs-setup.conf.example\nInclude {dir}/rules/*.conf\n"), ".".as_ref(), "x").unwrap();
    let rules = Rc::new(p.finish().unwrap());
    let body = std::fs::read(&a[1]).unwrap();
    let uri = a.get(3).map_or("/f", |s| s);
    let mut cost: std::collections::HashMap<u32, u128> = Default::default();
    let n: u128 = std::env::var("N").ok().and_then(|n| n.parse().ok()).unwrap_or(200);
    let t0 = Instant::now();
    for _ in 0..n {
        let mut t = Tx::new(rules.clone(), Some(Mode::On));
        t.connection(b"192.0.2.1", 1024, 80, b"x");
        t.request_line(b"POST", uri.as_bytes(), b"HTTP/1.1", format!("POST {uri} HTTP/1.1").as_bytes());
        for (k, v) in [("Host", "shop.example"), ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/140.0"), ("Accept", "*/*"),
            ("Cookie", "session=8f14e45fceea167a5a36dedd4bea2543; theme=dark; lang=en"), ("Content-Type", &a[2]), ("Content-Length", &body.len().to_string())] {
            t.request_header(k.as_bytes(), v.as_bytes());
        }
        t.run(1);
        t.request_body(&body, false);
        t.run(2);
        for (k, v) in t.trace.borrow().iter() {
            *cost.entry(*k).or_default() += v;
        }
    }
    let total = t0.elapsed().as_nanos() / n;
    let mut c: Vec<_> = cost.into_iter().collect();
    c.sort_by_key(|x| std::cmp::Reverse(x.1));
    println!("{} us per request", total / 1000);
    for (id, ns) in c.iter().take(18) {
        println!("{id} {:.1} us", *ns as f64 / n as f64 / 1000.0);
    }
}
