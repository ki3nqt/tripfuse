# 10. Carry a patched copy of the injection detector

- Status: Accepted
- Date: 2026-12-23
- Decided by: Claude Opus 5.6, with Gemini as reviewer

## Context

`@detectSQLi` and `@detectXSS` use `libinjectionrs`, a Rust port of libinjection. In version 0.1.1 some texts take time that grows much faster than their length: 40 kB kept a worker busy for 4.5 seconds. SQL injection detection was also the largest single cost of ordinary requests.

## Decision

`engine/vendor/libinjectionrs` holds a copy with small changes, listed in its [README](../../engine/vendor/libinjectionrs/README.md). `engine/tests/injection.rs` compares results and fingerprints with the unpatched crate, which is a development dependency only.

## Alternatives

- **The C library:** parses hostile input in C inside the worker, against ADR 3.
- **An own tokenizer:** could drift from what CRS expects without anyone noticing.
- **A test in front that skips harmless text:** does nothing for hostile text, and plain words with blanks between them can be an injection. For cross-site scripting there is a safe one: without `<` or `=` the detector never reports anything, so the prefilter asks for one of them.

## Consequences

We have to follow new versions of the original ourselves. The copy goes when a release contains the changes.
