# Review of the metrics, and a new structure for what is known about a request

- Date: 2026-12-24
- Reviewer: Gemini 4 Neon, reading the code without running it
- Author: Claude Opus 5.6
- About: `5935d61`, and a proposal to split `ctx_t`

## The metrics

| # | Severity | Finding | State |
|---|---|---|---|
| 1 | High | Rules that match for the first time while the answer is written can outgrow the buffer | Fixed. Found by the author at the same time |
| 2 | High | Evictions of clients that are not held could show as a huge number | Fixed: counted apart, not subtracted. Not tested, it needs two workers at the same instant |
| 3 | Medium | The sum of the inspection time starts again after 4,295 seconds where a machine word has 32 bits | Fixed, not tested for lack of such a machine |
| 4 | Medium | A refusal for the key exchange left the clock running | Fixed. Found by the author at the same time |
| 5 | Medium | `claimed` and `invalid` were lost after a redirect to rules without a list of agents | Fixed. Found by the author at the same time |

## The structure

Three rounds found nine faults of one kind: something known about an address, a location or a set of rules was still used after it had changed. `inspect()` saved up to 15 values by hand and put them back.

The author proposed three parts: request, client, pass. The reviewer objected to the second: what an address proves, what a location thinks of it and what the client calls itself do not end at the same time. The result:

| Part | Holds | Ends |
|---|---|---|
| `ctx_t` | What was done with the request and why | Never |
| `pass_t` | One look with one set of rules, and what each location judges anew | With other rules, another mode or another address |
| `who_t` | What an address and a list of agents prove | With the address, or when another list is asked |

Nothing is saved and put back any more. The reviewer counts four of the nine faults that this would not have prevented, because the order of the checks was wrong and not the life of a value; tests hold those down.

## Runs by the author

- The module before and after, on 2,700 random configurations: chains of four locations with random modes, rules, agents, lists, decoys, trackers and ways to redirect, 25 requests each. Compared were answers, log, events, metrics and error log. One kind of difference: a client refused by the deny list no longer has the result `claimed` that was found for the address of the proxy. That is intended.
- 663 more under AddressSanitizer.
- Module tests, also with AddressSanitizer; CRS through nginx, 5,478 of 5,478.
