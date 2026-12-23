# Review of the performance work

- Date: 2026-12-23
- Reviewer: Gemini 4 Neon, reading the code without running it
- Author: Claude Opus 5.6
- About: the patched injection detector ([ADR 10](../adr/0010-patched-injection-detector.md)) and the wider prefilter ([ADR 5](../adr/0005-prefilter.md))

| # | Severity | Finding | Checked by the author | State |
|---|---|---|---|---|
| 1 | High | Text made of short keywords and dots was still read again and again after the first patch | 40 kB took 4.5 s with the original, 0.2 s with the first patch, a few ms now | Fixed, `time_grows_with_length_only` |
| 2 | Medium | Long names with null bytes were compared in full with each of 300 entries | 40 kB took 15 ms | Fixed, same test |
| 3 | - | `@detectXSS` can be skipped without `<` or `=` | Followed in the code, and asserted on millions of random texts | Used in the prefilter |
| 4 | - | Look for capture groups only after the regex matched | Measured | Done |
| 5 | - | A DFA for the prefilter | Forms 8% faster, JSON 6% slower | Not done |
| 6 | Low | `one_word` rests on the present keyword table: `0b2union` is more than one token | True | More words in `single_words_are_never_injections` |

In a second round Gemini compared old and new behaviour (character classes, case, negation, `multiMatch`, macros, the limit of 128 byte sets) and found no rule that is now skipped although it could match.

The author's earlier fuzzing missed finding 1, because its fragments did not contain a keyword followed by a dot. They do now.

## Runs by the author

- Detector: 4.3 million random texts and every keyword, same result and fingerprint as the original.
- Prefilter on and off: same hits on the CRS payloads with `ROUNDS=20`.
- CRS through nginx: 5,478 of 5,478. NAXSI comparison: the same 7 known differences in 14,825 requests.
- Module tests, also with AddressSanitizer: no failure. The Rust library was not instrumented.
- 191,000 mutated transactions: no panic, the slowest took 0.22 s for 100 kB.
