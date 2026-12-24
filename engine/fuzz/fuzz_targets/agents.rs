//! Lists of agents, signatures, network lists and decoy files.
#![no_main]
use libfuzzer_sys::fuzz_target;
use tripfuse::{agent::{Registry, Request}, decoys::Decoys, lists::List};

const KNOWN: &str = r#"{"agents":[{"url":"https://a.example","keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}],"kind":"search","names":["examplebot"],"networks":["192.0.2.0/24"]}]}"#;
thread_local!(static REGISTRY: Registry = Registry::from_json(KNOWN.as_bytes()).unwrap());

fuzz_target!(|data: &[u8]| {
    let Some((kind, rest)) = data.split_first() else { return };
    match kind % 4 {
        0 => { let _ = Registry::from_json(rest); }
        1 => {
            let headers: Vec<(Vec<u8>, Vec<u8>)> = rest.split(|b| *b == b'\n')
                .filter_map(|l| l.iter().position(|b| *b == b':').map(|i| (l[..i].to_ascii_lowercase(), l[i + 1..].trim_ascii().to_vec()))).collect();
            let request = Request { method: b"GET", scheme: b"https", authority: b"shop.example", path: b"/a", query: Some(b"b=c"),
                headers: &headers, client: "192.0.2.1".parse().ok() };
            REGISTRY.with(|r| { r.identify(&request, 1_735_689_700); });
        }
        2 => if let Ok(text) = std::str::from_utf8(rest) { let _ = List::default().add(text); },
        _ => if let Ok(text) = std::str::from_utf8(rest) {
            let mut d = Decoys::new("0123456789abcdef0123456789abcdef").unwrap();
            if d.add("/.env", text, 0).is_ok() { let _ = d.finish(); }
        }
    }
});
