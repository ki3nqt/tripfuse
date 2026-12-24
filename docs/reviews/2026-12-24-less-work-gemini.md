# Review of the faster engine

- Date: 2026-12-24
- Reviewer: Gemini 4 Neon, reading the code without running it
- Author: Claude Opus 5.6
- About: `f3cf89c`, less work around the rules

The reviewer looked for rules that are skipped by mistake, for TX variables stored in two places, and for anything of one request that is left for the next. It found nothing in these three. It found two ways in which the new version was worse than the old one:

| # | Severity | Finding | State |
|---|---|---|---|
| 1 | Medium | The prefilter looked for the first eight bytes of a string. Of `https://evil.example/` that is `https://`, so the rule ran for nearly every request | Fixed: it takes the first eight bytes that harmless requests are not full of. Test `the_prefilter_looks_for_what_is_not_ordinary` |
| 2 | Medium | The automaton had no limit. A list of 50,000 strings with `@pmFromFile` could take over 100 MB (estimate by the reviewer) | Fixed: above 16 MB the smaller and slower kind is used. Test `a_long_list_does_not_take_much_memory` |

Each set of rules still has its own automaton, 8 MB with CRS. This is now written down in [ADR 5](../adr/0005-prefilter.md).

## Ideas for the next round, not tried yet

- Five transformations make a copy although nothing changes: `normalizePathWin`, `removeComments`, `sqlHexDecode`, `compressWhitespace` and `trim`.
- A value with capital letters is scanned again after `lowercase`, although the prefilter does not tell capital letters apart.
