# Review of the kinds of agents

- Date: 2026-12-24
- Reviewer: Gemini 4 Neon, reading the code without running it
- Author: Claude Opus 5.6
- About: `0568e66`

Verdict of the reviewer: not ready to merge. That was right.

| # | Severity | Finding | State |
|---|---|---|---|
| 1 | High | What a variable began early was used again after a rewrite | Fixed, but the example was wrong: rules always see the path and arguments the client sent, so arguments added by a rewrite are never inspected. The real effect was that the path of a decoy stayed hidden from rules. `test_early_look_does_not_hide_the_path_of_a_decoy_that_is_rewritten` |
| 2 | High | `limit_req` saw the kind proved by the address of a proxy after `real_ip_header` in a location had changed the address | Fixed, `test_early_look_is_taken_again_when_the_address_changes` |
| 3 | High | After an internal redirect, a client that the new location calls `invalid` kept the kind proved in the first one, also when its address had changed; rules and variables disagreed | Fixed, `test_redirect_does_not_lend_a_kind` and `test_kind_is_kept_where_there_is_no_list_of_agents` |
| 4 | Medium | With `log_subrequest`, a subrequest counted as a request of the client | Fixed, `test_logged_subrequests_do_not_count_as_requests` |

Nothing found: a kind without proof in `agent.rs`, and a request that escapes inspection because a variable looked at it first.

## Found by the author

- If the engine failed during the early look, half a request was inspected. Fixed, not tested: it takes a failed allocation.
- The test of the time limit across redirects failed on some runs, since the work it measured had become too fast. It now has rules that must read the whole body.
- The SQL detector goes back to the first token whenever it joins two. Going back only as far as the change can matter took 79 ms instead of 106 for the slowest text found. Not done: 25% for a rare attack, which the time limit ends anyway, is not worth a different order of steps in the detector.

## Delays

Asked to choose between a delay, a slow answer, linked decoys and nothing, the reviewer advised against both kinds of delay and for a directive that loads a directory of linked decoys. We agree on the first and leave out the directive, see [ADR 13](../adr/0013-no-delays.md).

## Runs by the author

- Before these fixes, on `0568e66`: 85,050 random requests with the same result as `2897d66`; fuzzing for 45 s each with CRS and NAXSI rules, no panic; NAXSI comparison with the same 7 known differences. The engine has not changed since.
- After them: module tests, also with AddressSanitizer; CRS through nginx, 5,478 of 5,478.
