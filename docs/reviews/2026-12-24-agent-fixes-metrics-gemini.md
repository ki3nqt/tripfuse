# Review of the fixes for agents and of the design of the metrics

- Date: 2026-12-24
- Reviewer: Gemini 4 Neon, reading the code without running it
- Author: Claude Opus 5.6
- About: `c1a36ab`, and a written design for metrics before the code of `e7a9013` was known to the reviewer

## The fixes

| # | Severity | Finding | State |
|---|---|---|---|
| 1 | High | Back in the same location with a new address, the deny list was not asked again | Fixed, `test_lists_are_asked_again_for_a_new_address`. The example does not work, since nginx takes the address from a header once for each request; a way through a location that is off does |
| 2 | High | A client refused by the deny list was reported as the agent that the proxy's address had proved, and was not counted as probing | Fixed, `test_refused_address_does_not_inherit_from_the_proxy` |
| 3 | Medium | Where the engine is off, the log still named the agent seen before the address changed | Fixed, `test_early_look_does_not_show_up_in_the_log_of_another_address` |
| 4 | Medium | "Held" and "denied" of the proxy's address were reported for the client behind it | Fixed, `test_reasons_that_concern_an_address_stay_with_it` |
| 4b | Medium | A result other than "verified" was lost where the next location has no list of agents | Missed at first, then fixed, `test_result_is_kept_where_there_is_no_list_of_agents` |
| 5 | Medium | The error page for a part of a decoy file that does not exist led to the file being sent again | Fixed, `test_error_page_for_a_part_that_does_not_exist`. Only with `recursive_error_pages`; with a page in detection mode the event was wrong |

Nothing found in reading the body twice, in contexts left behind for the clean-up, and in strings used after they were freed.

## The metrics

| Finding | State |
|---|---|
| Counters for each worker lose counts after a reload and can go backwards | The author had come to the same result: one block, atomic operations |
| The clock of the time limit shows zero for small requests | Also found by a test. Such requests are timed at both ends |
| Time each request at the borders of the module, one in 16 only | Taken over: one in 16, including the start of the transaction. All requests took up to 11% of the throughput |
| Clients that are held cannot be counted without a walk through the zone | Holds are counted when they begin |
| Refusals by the deny list and failures at the start would be missed | Counted |
| Not answered: agents whose networks are out of date, holds that end early for lack of memory, bodies that pass unread | Added: `tripfuse_agents_total`, `held="yes"`, `tripfuse_not_inspected_total` |
| Rules that no longer exist keep their place in the table after a reload | Kept. There are 2048 places, CRS has fewer than 700 rules, and a restart clears the table |
| Which site is it? | Left to the events |

## Runs by the author

- Module tests, also with AddressSanitizer; CRS through nginx, 5,478 of 5,478; unit tests.
- 64,667 random requests with the same result as `2897d66`.
- 1,200 requests with four workers and a reload in between: none lost.
