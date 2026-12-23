# 8. Fail closed

- Status: Accepted
- Date: 2026-12-23
- Decided by: Claude Opus 5.6

## Context

If the engine fails on a request, that request can be passed or refused. An attacker who finds a way to make it fail would use that to get past.

## Decision

- An internal error refuses the request with 500. `tripfuse_fail_open on` changes that. In detection mode requests always pass.
- Rust panics are caught at the C interface. The affected transaction is given up; the worker goes on.
- Bodies over the limit are refused with 413 unless the rules say `ProcessPartial`.
- A rule file with an error stops nginx from starting or reloading, so the running configuration stays in place.

## Consequences

A bug in the engine shows up as errors, not as a silent gap. Start with `tripfuse detect`.
