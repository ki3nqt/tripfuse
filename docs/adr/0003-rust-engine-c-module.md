# 3. Rust engine, thin C module

- Status: Accepted
- Date: 2026-12-23
- Decided by: ki3nqt (left the choice of language to the agent), Claude Opus 5.6

## Context

The engine parses hostile input inside nginx workers. A memory error there is worse than the attacks it is meant to stop. Python, the language of the controller, cannot run there at a useful speed.

## Decision

- The engine is a Rust library with a small C interface (`engine/src/ffi.rs`, `nginx/tripfuse.h`).
- The nginx module is about 1,500 lines of C. It moves data between nginx and the engine and keeps the client table in shared memory. It does not parse request data.
- Regular expressions use the `regex` crate, which runs in linear time, so no pattern can be made to hang a worker.
- SQL injection and XSS detection use the `libinjectionrs` crate.

## Alternatives

- **Everything in Rust with `ngx-rust`.** Attractive, but the project describes itself as work in progress and unstable. To be reconsidered when it is stable.
- **Everything in C or C++.** Best fit with nginx, worst fit with hostile input.
- **An existing Rust engine.** [`zentinel-modsec`](https://codeberg.org/zentinelproxy/zentinel-modsec) is active, Apache-2.0 and close to what we need. We found it after the first version of this engine already passed the CRS tests. Our engine is built around the shared prefilter (ADR 5). A measured comparison is on the roadmap; if theirs is better, using it is the right outcome.

## Consequences

- Building needs a Rust toolchain besides the nginx sources.
- PCRE features without a linear-time implementation (look-around, back-references) are load errors. CRS does not use them.
- `libinjectionrs` describes itself as a mostly AI-made port of the C library that was fuzzed against it. It is memory-safe, but its detection quality rests on that fuzzing and on the CRS tests.
