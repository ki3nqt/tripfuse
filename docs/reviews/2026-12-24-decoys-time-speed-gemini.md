# Review of decoy files, the time limit and the second round of performance work

- Date: 2026-12-24
- Reviewer: Gemini 4 Neon, reading the code without running it, three rounds
- Author: Claude Opus 5.6
- About: `948d29c` to `6b12c28`

## Round 1, decoy files

| # | Severity | Finding | State |
|---|---|---|---|
| 1 | High | A held client got its 403 for a decoy file without being marked as refused | Fixed |
| 2 | High | A value that a rule had decoded before was not looked at again in the body | Fixed |
| 3 | High | `Basic` followed by a tab, and encoded cookies, were not searched | Fixed |
| 4 | High | Decoys were sent before the rules ran, which told them apart from real files | Fixed: the rules run first |
| 5 | High | Files of a `server` replace those of `http` without a word | Kept, like other nginx lists. In the README |
| 6 | Medium | Requests caused by another site counted as probing | Fixed |
| 7 | Medium | Older readers could push out a newer entry of the same address | Fixed |
| 8 | Medium | Some bytes are searched twice | Kept: within the noise with CRS, at most 3% with NAXSI rules |

## Round 2, time limit

| # | Severity | Finding | State |
|---|---|---|---|
| 1 | High | The first 16 kB of each phase are not measured | Rejected: at most 0.5 ms pass before the second reading, and a whole request with 15 kB takes 6 ms. The limit is 250 ms. Accepted in round 3 |
| 2 | High | Several loops did not look at the limit | Fixed |
| 3 | High | A redirect into other rules began with fresh time and lost who had read a file | Fixed |
| 4 | Medium | A request is refused although its last rule had finished | Kept: the next phase could not run, and by then the application may have acted. Accepted in round 3 |
| 5 | Medium | Uploaded files were copied to be counted | Fixed: 50 MB take 6 to 16 ms instead of 46 to 61 ms |
| 6 | Medium | Response bodies were held back with no time left, and the log said it three times | Fixed |
| 7 | Medium | Hiding the path of a decoy broke signatures that cover it, and `REQUEST_LINE` still showed it | Fixed |
| 8 | - | Byte sets also for rules with literals, estimated to save 35 to 50% for JSON | Not done: counted, it could save 3%. The profile pointed to copies and hash maps instead |

## Round 3, after the fixes

| # | Severity | Finding | State |
|---|---|---|---|
| 1 | Medium | Hiding the path of a decoy also hid the fragment, the host and `..` | Fixed, `test_only_the_path_of_a_decoy_file_is_hidden_from_rules` |
| 2 | Medium | After a redirect, requests caused by another site counted as probing again | Fixed, `test_a_redirect_does_not_forget_that_somebody_else_sent_it` |

No rule was found that is skipped although it could match.

## Runs by the author

- 111,532 random requests at paranoia level 4 with extra rules (`multiMatch`, exclusions, negation, chains, `TX`): same rules, variables and data as `df6187a`.
- Multipart parser, 6 million random bodies: same result as before the change.
- Detector: 160 s of random text and every keyword of several words, same as the original.
- Transformations that are skipped: every byte, every pair of bytes, and random texts of bytes said not to matter.
- CRS through nginx: 5,478 of 5,478. NAXSI comparison: the same 7 known differences.
- Fuzzing for 3 minutes with CRS and 45 s with NAXSI rules: no panic. The two slowest inputs led to `c0ed320`.
- Module tests, also with AddressSanitizer.
