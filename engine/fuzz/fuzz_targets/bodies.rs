//! The body parsers never panic and keep to their limits.
#![no_main]
use libfuzzer_sys::fuzz_target;
use tripfuse::body;

const MAX: usize = 1000;

fuzz_target!(|data: &[u8]| {
    let Some((kind, rest)) = data.split_first() else { return };
    match kind % 4 {
        0 => {
            // The Content-Type up to the first line break, then the body.
            let i = rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
            let (ctype, body) = (&rest[..i], rest.get(i + 1..).unwrap_or(b""));
            let _ = (body::boundary(ctype), body::charset(ctype), body::media_type(ctype));
            if let Ok(m) = body::multipart(body, ctype, MAX) {
                assert!(m.fields.len() + m.files.len() <= MAX);
                assert!(m.files.iter().all(|f| f.2 <= body.len()));
            }
        }
        1 => if let Ok(list) = body::json(rest, 32, MAX) { assert!(list.len() <= MAX + 1) },
        2 => { let _ = body::xml(rest, 32, MAX); }
        _ => assert!(body::urlencoded(rest, b'&').count() <= rest.len()),
    }
});
