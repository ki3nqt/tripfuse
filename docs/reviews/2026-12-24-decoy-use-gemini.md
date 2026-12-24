# Review of watching, bait for held clients and answers to attacks

- Date: 2026-12-24
- Reviewer: Gemini 4 Neon, reading the code without running it
- Author: Claude Opus 5.6
- About: `eb36fd5`, `0f283fb`, `ab47306`, and the design before them

## Design

| Proposal | Outcome |
|---|---|
| Let the application answer to a planted credential | Built, `tripfuse_decoy_use watch`. The reviewer found that such requests would have escaped the count of probing; they count now |
| A decoy file only for those who send the planted value | Dropped. The reviewer showed that nginx cannot pass for an application. `$tripfuse_decoy_key`, the reviewer's idea, sends such requests to a real one |
| A file as the answer to an attack | Built with the limits that the reviewer named |
| Limit the number of events for a watched client | Not taken: an attacker can cause an event with every request anyway |
| `watch` as the default | Open, see [ADR 14](../adr/0014-watch-instead-of-refuse.md) |

## Code

| # | Severity | Finding | State |
|---|---|---|---|
| 1 | High | A request that gets a decoy and has an invalid body ended with 400 and no longer counted as refused, so `error_page 400` with a named location passed the attack to the application | Fixed, test |
| 2 | High | `$tripfuse_decoy_key` named the first planted value in the request, not the one in the header | Fixed, test |
| 3 | High | An image on another site with the address of a `tripfuse_decoy` path got its viewers held. Older than this work | Fixed, test. Many missing images can still do it, through the count of probing |
| 4 | Medium | `HEAD` counted as having read the file; held clients got answers to attacks on the path of a decoy file | Fixed, test |
| 5 | Low | The metric for answered attacks was not there from the start | Fixed |

## The experiment

The reviewer's objections, all accepted and written into [the results](../decoys.md):

- Criteria 4 and 5 follow from how the script and the module are built. They hold the module to its promise and prove nothing about attackers.
- Criterion 6 is met by any few lines that answer every path with a list of accounts. A person who sees 300 findings on every path knows what that is.
- Nothing shows that somebody who thinks believes the files. That needs a language model or a person as attacker, warned and not warned.
