# Inspection engine 0.2.0: notes by the author

- Date: 2026-12-23
- Author: Claude Opus 5.6
- These are the author's own checks. Independent review: [2026-12-23-engine-gemini.md](2026-12-23-engine-gemini.md).

## What was checked

| Check | Result |
|---|---|
| Official CRS 4.32.0 tests, 5,478 cases, own runner | All pass, with the overrides CRS ships for nginx |
| Prefilter on and off, 73,780 payloads | Identical rule hits |
| NAXSI core rules, tripfuse and the real module, 14,825 requests | Same decision except 7: see below |
| Module in a real nginx 1.30.9, 25 tests | Pass |
| The same tests under valgrind with separate pool allocations | No invalid access; leaks only in nginx's own start-up |
| Web Bot Auth | The published Ed25519 vector verifies; changed requests do not |

The 7 NAXSI differences: `wl:0` for a URL also switches off NAXSI's own null byte check. In tripfuse that check cannot be whitelisted.

## Mistakes made and corrected on the way

- The first benchmark compared against a ModSecurity build without JSON and XML support, which made it look fast on JSON and wrong on CRS. Rule added to `AGENTS.md`.
- XML element names were invisible to the rules; found by the CRS tests.
- The name of a JSON array was hidden behind its first element; found by the CRS tests.

- A client that touched a decoy was held only after the answer had been sent, so a quick next request got through. A slow run under valgrind showed it. The hold now comes first.

## Where a reviewer should look first

1. `body_filter` and `header_filter` in the module: holding back a response and replacing it.
2. `access_handler`: reading the body asynchronously and resuming.
3. `client_find`: eviction in shared memory while other workers wait for the lock.
4. `body::multipart`: differences from how PHP, Java and Python frameworks read the same body.
5. `prefilter::analyze`: is every case sound?
